package features

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

const Topic = pipeline.Features

var (
	published = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_feature_rows_total", Help: "Client minutes published for scoring."})
	late      = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_feature_late_events_total", Help: "Events too late for their minute."})
)

// Live computes the same rows as Offline from the event stream, as each minute
// closes, for the scoring worker. Nothing waits for it: if it stops, models
// have nothing to score and everything else goes on.
type Live struct {
	Connect func(...kgo.Opt) (*kgo.Client, error)
	ready   atomic.Bool
}

func (l *Live) Ready() bool { return l.ready.Load() }

func (l *Live) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := l.work(ctx); err != nil && ctx.Err() == nil {
			l.ready.Store(false)
			slog.Warn("features interrupted", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (l *Live) work(ctx context.Context) error {
	// A new group starts at the end: models score what happens now, not last week.
	client, err := l.Connect(kgo.ConsumerGroup("features"), kgo.ConsumeTopics(pipeline.Standard.Raw), kgo.DisableAutoCommit(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()), kgo.FetchMaxWait(250*time.Millisecond))
	if err != nil {
		return err
	}
	defer client.Close()
	agg := NewAggregator()
	l.ready.Store(true)
	for {
		poll, cancel := context.WithTimeout(ctx, time.Second)
		fetches := client.PollRecords(poll, 2000)
		cancel()
		if ctx.Err() != nil {
			return nil
		}
		for _, f := range fetches.Errors() {
			if !errors.Is(f.Err, context.DeadlineExceeded) {
				return f.Err
			}
		}
		before := agg.Late
		var rows []Row
		for _, r := range fetches.Records() {
			// The processor deals with messages that cannot be read.
			if e, err := pipeline.Parse(r.Value); err == nil {
				rows = append(rows, agg.Add(e)...)
			}
		}
		// A quiet client's minute must close too, without waiting for its next request.
		rows = append(rows, agg.Close(time.Now().UTC().Add(-agg.Grace))...)
		late.Add(float64(agg.Late - before))
		if err := publish(ctx, client, rows); err != nil {
			return err
		}
		// Minutes still open when this stops are lost: scoring is best effort.
		if err := client.CommitUncommittedOffsets(ctx); err != nil {
			return err
		}
	}
}

func publish(ctx context.Context, client *kgo.Client, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}
	records := make([]*kgo.Record, 0, len(rows))
	for _, r := range rows {
		value, err := Message(r)
		if err != nil {
			return err
		}
		records = append(records, &kgo.Record{Topic: Topic, Key: []byte(r.Tenant + "|" + r.Kind + "|" + r.Entity), Value: value})
	}
	if err := client.ProduceSync(ctx, records...).FirstErr(); err != nil {
		return err
	}
	published.Add(float64(len(records)))
	return nil
}

// Message is a row as published: without the event IDs, which only datasets need.
func Message(r Row) ([]byte, error) {
	r.EventIDs = nil
	return json.Marshal(r)
}
