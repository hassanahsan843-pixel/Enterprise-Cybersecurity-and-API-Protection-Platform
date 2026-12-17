package events

import (
	"context"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	batchSize   = 1000
	sendTimeout = 2 * time.Second
	recheck     = 10 * time.Second // looks for files left by other gateways
)

// queueSize applies to each kind separately, so a flood of ordinary requests
// cannot push out the events about blocked ones.
var queueSize = 50_000

var (
	lost    = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_events_lost_total", Help: "Events that will never arrive, by kind and cause."}, []string{"kind", "cause"})
	sent    = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_sent_total", Help: "Events the broker confirmed."})
	spooled = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_events_spooled_total", Help: "Events written to disk because the broker was unavailable."})
)

func lose(e Event, cause string) {
	kind := "ordinary"
	if e.Important() {
		kind = "important"
	}
	lost.WithLabelValues(kind, cause).Inc()
}

// Sender delivers events to the broker.
type Sender interface {
	// Send returns the events that were not confirmed. They may still have
	// arrived; consumers recognise duplicates by event ID.
	Send(context.Context, []Event) (failed []Event)
	Ping(context.Context) error
}

// Queue delivers events without ever delaying a request. While the broker is
// away, important events go to disk and ordinary ones wait in memory.
type Queue struct {
	to                  Sender
	spool               *spool
	important, ordinary chan Event
	stop, done          chan struct{}
}

func NewQueue(to Sender, dir string) *Queue {
	q := &Queue{to: to, spool: newSpool(dir), important: make(chan Event, queueSize), ordinary: make(chan Event, queueSize),
		stop: make(chan struct{}), done: make(chan struct{})}
	go q.run()
	return q
}

func (q *Queue) Emit(e Event) {
	ch := q.ordinary
	if e.Important() {
		ch = q.important
	}
	select {
	case ch <- e:
	default:
		lose(e, "memory full")
	}
}

// Close delivers what is buffered, or saves the important part of it.
func (q *Queue) Close(ctx context.Context) {
	close(q.stop)
	select {
	case <-q.done:
	case <-ctx.Done():
	}
}

func (q *Queue) run() {
	defer close(q.done)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	var waiting []Event // ordinary events of a batch that failed
	var checked time.Time
	up := true
	for {
		stopping := false
		select {
		case <-tick.C:
		case <-q.stop:
			stopping = true
		}
		if !up {
			q.save(drain(q.important, queueSize))
			ctx, cancel := context.WithTimeout(context.Background(), sendTimeout/2)
			up = q.to.Ping(ctx) == nil
			cancel()
			if up {
				slog.Info("event broker is back")
			}
		}
		for up {
			batch := drain(q.important, batchSize)
			batch, waiting = append(batch, waiting...), nil
			batch = append(batch, drain(q.ordinary, batchSize-len(batch))...)
			if len(batch) == 0 {
				break
			}
			if waiting, up = q.deliver(batch); !up {
				slog.Warn("event broker unavailable; important events go to disk")
			}
		}
		if up && time.Since(checked) > recheck {
			checked, up = time.Now(), q.spool.recover(q.send)
		}
		if stopping {
			q.save(drain(q.important, queueSize))
			for _, e := range append(waiting, drain(q.ordinary, queueSize)...) {
				lose(e, "shutdown")
			}
			q.spool.close()
			return
		}
	}
}

func (q *Queue) send(batch []Event) []Event {
	ctx, cancel := context.WithTimeout(context.Background(), sendTimeout)
	defer cancel()
	failed := q.to.Send(ctx, batch)
	sent.Add(float64(len(batch) - len(failed)))
	return failed
}

// deliver keeps what failed: important events on disk, the others in memory.
func (q *Queue) deliver(batch []Event) (waiting []Event, ok bool) {
	failed := q.send(batch)
	var important []Event
	for _, e := range failed {
		if e.Important() {
			important = append(important, e)
		} else {
			waiting = append(waiting, e)
		}
	}
	q.save(important)
	return waiting, len(failed) == 0
}

func (q *Queue) save(list []Event) {
	if len(list) == 0 {
		return
	}
	if err := q.spool.append(list); err != nil {
		slog.Error("events could not be saved", "error", err, "events", len(list))
		for _, e := range list {
			lose(e, "disk")
		}
		return
	}
	spooled.Add(float64(len(list)))
}

func drain(ch chan Event, limit int) []Event {
	var out []Event
	for len(out) < limit {
		select {
		case e := <-ch:
			out = append(out, e)
		default:
			return out
		}
	}
	return out
}
