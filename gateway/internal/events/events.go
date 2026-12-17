// Package events records one security event per decision without slowing the
// request down.
package events

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Event mirrors schemas/security-event.v1.json.
type Event struct {
	SchemaVersion int       `json:"schema_version"`
	EventID       uuid.UUID `json:"event_id"`
	TenantID      *string   `json:"tenant_id"`
	OccurredAt    time.Time `json:"occurred_at"`
	EventType     string    `json:"event_type"`
	Severity      string    `json:"severity"`
	Action        string    `json:"action"`
	ReasonCode    string    `json:"reason_code"`
	SourceIP      *string   `json:"source_ip"`
	PrincipalKind *string   `json:"principal_kind"`
	PrincipalID   *string   `json:"principal_id"`
	// Roles make it possible to test a new policy against past requests.
	PrincipalRoles []string `json:"principal_roles"`
	APIID          *string  `json:"api_id"`
	Route          *string  `json:"route"`
	HTTPMethod     string   `json:"http_method"`
	Path           string   `json:"path"`
	StatusCode     int      `json:"status_code"`
	PolicyID       *string  `json:"policy_id"`
	RequestID      string   `json:"request_id"`
	GatewayID      string   `json:"gateway_id"`
	LatencyUS      int64    `json:"latency_us"`
}

// Ptr returns nil for an empty string.
func Ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Clean makes attacker-controlled text safe to store: no query string (it may
// hold secrets), valid UTF-8, no NUL, bounded length.
func Clean(s string, limit int) string {
	s, _, _ = strings.Cut(s, "?")
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

var (
	dropped = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_dropped_total", Help: "Events lost: buffer full, or refused by the database."})
	written = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_written_total", Help: "Events stored."})
	retries = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_write_failures_total", Help: "Failed batch writes; they are retried."})
)

type Sink interface{ Emit(Event) }

// Postgres writes batches. Kafka replaces it in G3 behind the same interface.
type Postgres struct {
	pool *pgxpool.Pool
	ch   chan Event
	stop chan struct{}
	done chan struct{}
}

func NewPostgres(pool *pgxpool.Pool) *Postgres {
	p := &Postgres{pool: pool, ch: make(chan Event, 50_000), stop: make(chan struct{}), done: make(chan struct{})}
	go p.run()
	return p
}

func (p *Postgres) Emit(e Event) {
	select {
	case p.ch <- e:
	default:
		dropped.Inc() // never block a request on telemetry
	}
}

// Close flushes what is buffered, for at most the context's lifetime.
func (p *Postgres) Close(ctx context.Context) {
	close(p.stop)
	select {
	case <-p.done:
	case <-ctx.Done():
	}
}

func (p *Postgres) run() {
	defer close(p.done)
	const size = 1000
	batch := make([]Event, 0, size)
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case e := <-p.ch:
			if batch = append(batch, e); len(batch) < size {
				continue
			}
		case <-tick.C:
		case <-p.stop:
			for len(p.ch) > 0 {
				batch = append(batch, <-p.ch)
			}
			p.flush(batch, 3)
			return
		}
		p.flush(batch, 0)
		batch = batch[:0]
	}
}

// flush retries until it succeeds, or up to attempts when that is positive.
// Replays are harmless: event_id is part of the primary key.
func (p *Postgres) flush(batch []Event, attempts int) {
	if len(batch) == 0 {
		return
	}
	data, err := json.Marshal(batch)
	if err != nil {
		slog.Error("event encoding failed", "error", err)
		return
	}
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err = p.pool.Exec(ctx, `INSERT INTO security_events
			SELECT * FROM jsonb_populate_recordset(NULL::security_events, $1::jsonb) ON CONFLICT DO NOTHING`, string(data))
		cancel()
		if err == nil {
			written.Add(float64(len(batch)))
			return
		}
		if refused(err) {
			// Retrying cannot help, and waiting would block every later event.
			// Split the batch until only the offending event is lost.
			if len(batch) == 1 {
				dropped.Inc()
				slog.Error("event refused by the database", "error", err, "reason", batch[0].ReasonCode, "request_id", batch[0].RequestID)
				return
			}
			p.flush(batch[:len(batch)/2], attempts)
			p.flush(batch[len(batch)/2:], attempts)
			return
		}
		retries.Inc()
		slog.Warn("event write failed", "error", err, "events", len(batch))
		stopping := false
		select {
		case <-p.stop:
			stopping = true
		default:
		}
		if (attempts > 0 || stopping) && try >= 3 {
			dropped.Add(float64(len(batch)))
			return
		}
		time.Sleep(min(time.Duration(try)*250*time.Millisecond, 3*time.Second))
	}
}

// refused reports errors caused by the data itself (SQLSTATE classes 22, 23).
func refused(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && (strings.HasPrefix(pg.Code, "22") || strings.HasPrefix(pg.Code, "23"))
}
