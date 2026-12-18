package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- only spreads retries
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

const (
	batchSize  = 1000
	maxMessage = 64 << 10
)

var (
	stored     = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_stored_total", Help: "New events written to the database."})
	duplicates = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_duplicate_total", Help: "Events that were already stored."})
	dead       = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_dead_total", Help: "Messages moved to the dead letter topic."})
	retries    = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_retries_total", Help: "Failed writes to the database or broker; they are repeated."})
	lag        = promauto.NewGauge(prometheus.GaugeOpts{Name: "aegis_events_lag", Help: "Messages waiting to be processed."})
	age        = promauto.NewHistogram(prometheus.HistogramOpts{Name: "aegis_events_age_seconds", Help: "Time from decision to storage.", Buckets: []float64{.1, .25, .5, 1, 2, 5, 10, 60, 600}})
)

// Processor moves events from the broker into the database. Positions are
// confirmed only after the write, so a crash repeats work and loses nothing.
type Processor struct {
	Client *kgo.Client // created with Consumer
	Pool   *pgxpool.Pool
	Topics Topics
	ready  atomic.Bool
}

// Consumer returns the options for the processor's client.
func (p *Processor) Consumer() []kgo.Opt {
	return []kgo.Opt{
		kgo.ConsumerGroup(p.Topics.Group), kgo.ConsumeTopics(p.Topics.Raw), kgo.DisableAutoCommit(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.FetchMaxWait(250 * time.Millisecond),
		kgo.FetchMaxBytes(16 << 20),
		kgo.OnPartitionsAssigned(func(context.Context, *kgo.Client, map[string][]int32) { p.ready.Store(true) }),
	}
}

// Ready reports whether the broker has given us work to do.
func (p *Processor) Ready() bool { return p.ready.Load() }

func (p *Processor) Run(ctx context.Context) {
	go p.watchLag(ctx)
	for ctx.Err() == nil {
		fetches := p.Client.PollRecords(ctx, batchSize)
		fetches.EachError(func(topic string, partition int32, err error) {
			if ctx.Err() == nil {
				slog.Warn("reading failed", "topic", topic, "partition", partition, "error", err)
			}
		})
		records := fetches.Records()
		if len(records) == 0 {
			continue
		}
		p.handle(ctx, records)
		if ctx.Err() != nil {
			return // not confirmed, so another processor repeats it
		}
		if err := p.Client.CommitRecords(ctx, records...); err != nil {
			slog.Warn("position not confirmed; some events will be read again", "error", err)
		}
	}
}

// rejected is a message that can never be stored as it is.
type rejected struct {
	record *kgo.Record
	reason string
}

func (p *Processor) handle(ctx context.Context, records []*kgo.Record) {
	var good []item
	var bad []rejected
	for _, r := range records {
		e, err := Parse(r.Value)
		if err != nil {
			bad = append(bad, rejected{r, err.Error()})
			continue
		}
		good = append(good, item{e, r})
	}
	p.keepTrying(ctx, "events not stored", func() error {
		refused, err := p.store(ctx, good)
		if err == nil {
			bad = append(bad, refused...)
		}
		return err
	})
	if len(bad) > 0 {
		p.keepTrying(ctx, "dead letters not written", func() error { return p.bury(ctx, bad) })
	}
}

// keepTrying blocks until the action succeeds. Later messages wait, because
// skipping them would lose them.
func (p *Processor) keepTrying(ctx context.Context, what string, action func() error) {
	for wait := 200 * time.Millisecond; ctx.Err() == nil; wait = min(2*wait, 10*time.Second) {
		err := action()
		if err == nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		retries.Inc()
		slog.Warn(what, "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(wait/2 + rand.N(wait/2)): // #nosec G404 -- spreads retries, not a secret
		}
	}
}

type item struct {
	event  events.Event
	record *kgo.Record
}

// store writes a batch. When the database refuses the data itself, the batch
// is split until only the offending messages are left out.
func (p *Processor) store(ctx context.Context, batch []item) ([]rejected, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	list := make([]events.Event, len(batch))
	for i := range batch {
		list[i] = batch[i].event
	}
	data, err := json.Marshal(list)
	if err != nil {
		return nil, err
	}
	limited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	done, err := p.Pool.Exec(limited, `INSERT INTO security_events
		SELECT * FROM jsonb_populate_recordset(NULL::security_events, $1::jsonb) ON CONFLICT DO NOTHING`, string(data))
	if err == nil {
		stored.Add(float64(done.RowsAffected()))
		duplicates.Add(float64(int64(len(batch)) - done.RowsAffected()))
		for _, e := range list {
			age.Observe(time.Since(e.OccurredAt).Seconds())
		}
		return nil, nil
	}
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || !strings.HasPrefix(pg.Code, "22") && !strings.HasPrefix(pg.Code, "23") {
		return nil, err
	}
	if len(batch) == 1 {
		return []rejected{{batch[0].record, "refused by the database: " + pg.Code}}, nil
	}
	first, err := p.store(ctx, batch[:len(batch)/2])
	if err != nil {
		return nil, err
	}
	second, err := p.store(ctx, batch[len(batch)/2:])
	return append(first, second...), err
}

// bury moves messages to the dead letter topic, with the reason.
func (p *Processor) bury(ctx context.Context, bad []rejected) error {
	var out []*kgo.Record
	for _, b := range bad {
		out = append(out, &kgo.Record{Topic: p.Topics.Dead, Key: b.record.Key, Value: b.record.Value, Headers: []kgo.RecordHeader{
			{Key: "reason", Value: []byte(b.reason)},
			{Key: "from", Value: fmt.Appendf(nil, "%s/%d/%d", b.record.Topic, b.record.Partition, b.record.Offset)},
		}})
	}
	if err := p.Client.ProduceSync(ctx, out...).FirstErr(); err != nil {
		return err
	}
	dead.Add(float64(len(bad)))
	for _, b := range bad {
		slog.Error("message moved to the dead letter topic", "reason", b.reason, "partition", b.record.Partition, "offset", b.record.Offset)
	}
	return nil
}

func (p *Processor) watchLag(ctx context.Context) {
	admin := kadm.NewClient(p.Client)
	for ctx.Err() == nil {
		limited, cancel := context.WithTimeout(ctx, 5*time.Second)
		if found, err := admin.Lag(limited, p.Topics.Group); err == nil {
			if group, ok := found[p.Topics.Group]; ok && group.Error() == nil {
				lag.Set(float64(group.Lag.Total()))
			}
		}
		cancel()
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
}

var (
	reasonCode = regexp.MustCompile(`^[A-Z_]{1,64}$`)
	ruleID     = regexp.MustCompile(`^[0-9]{1,10}$`)
	agentHash  = regexp.MustCompile(`^[0-9a-f]{16}$`)
	principals = []string{"user", "api_key", "backend"}
	allowedSet = map[string][]string{
		"event_type": {"REQUEST_ALLOWED", "PROTOCOL_VIOLATION", "UNKNOWN_ENDPOINT", "AUTHENTICATION_FAILURE", "AUTHORIZATION_FAILURE",
			"RATE_LIMIT_EXCEEDED", "SCHEMA_VIOLATION", "POLICY_BLOCK", "GATEWAY_ERROR", "EGRESS_VIOLATION"},
		"severity": {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"},
		"action":   {"ALLOWED", "BLOCKED", "MONITORED"},
	}
)

// Parse checks a message against schemas/security-event.v1.json. The errors
// name fields and never repeat their content.
func Parse(data []byte) (e events.Event, err error) {
	if len(data) > maxMessage {
		return e, errors.New("too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&e) != nil {
		return e, errors.New("not a security event")
	}
	if dec.More() {
		return e, errors.New("more than one value")
	}
	if e.SchemaVersion != 1 {
		return e, errors.New("unsupported schema version")
	}
	for name, value := range map[string]string{"event_type": e.EventType, "severity": e.Severity, "action": e.Action} {
		if !slices.Contains(allowedSet[name], value) {
			return e, errors.New("invalid " + name)
		}
	}
	for name, id := range map[string]*string{"tenant_id": e.TenantID, "api_id": e.APIID, "policy_id": e.PolicyID} {
		if id != nil && uuid.Validate(*id) != nil {
			return e, errors.New("invalid " + name)
		}
	}
	if e.PrincipalKind != nil && !slices.Contains(principals, *e.PrincipalKind) {
		return e, errors.New("invalid principal_kind")
	}
	if e.EventID == uuid.Nil || e.OccurredAt.IsZero() || !reasonCode.MatchString(e.ReasonCode) || e.GatewayID == "" {
		// Method, path and request ID can be empty: Envoy refuses some requests
		// before it has read that far.
		return e, errors.New("missing or invalid event_id, occurred_at, reason_code or gateway_id")
	}
	for name, f := range map[string]struct {
		value *string
		limit int
	}{
		"source_ip": {e.SourceIP, 64}, "principal_id": {e.PrincipalID, 256}, "route": {e.Route, 1024}, "http_method": {&e.HTTPMethod, 32},
		"path": {&e.Path, 1024}, "request_id": {&e.RequestID, 64}, "gateway_id": {&e.GatewayID, 64},
	} {
		if f.value != nil && len(*f.value) > f.limit {
			return e, errors.New(name + " is too long")
		}
	}
	if len(e.Rules) > 20 || slices.ContainsFunc(e.Rules, func(id string) bool { return !ruleID.MatchString(id) }) {
		return e, errors.New("invalid rules")
	}
	if e.RequestBytes != nil && *e.RequestBytes < 0 {
		return e, errors.New("invalid request_bytes")
	}
	if e.UserAgentHash != nil && !agentHash.MatchString(*e.UserAgentHash) {
		return e, errors.New("invalid user_agent_hash")
	}
	if e.LatencyUS < 0 {
		return e, errors.New("invalid latency_us")
	}
	return e, nil
}
