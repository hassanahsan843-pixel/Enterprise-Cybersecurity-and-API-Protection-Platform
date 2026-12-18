// Package features summarises what one client did in each minute, for machine
// learning. The same code builds training data and, later, live inputs, so a
// model never sees features computed in two different ways.
package features

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

// Width of a window. Short enough to notice an attack within a minute.
const Width = time.Minute

// Version of the definitions below. Change it with every change of meaning.
const Version = 2

// V1 follows the specification; V2 adds what v1 cannot see. Order matters: it
// is the order of a model's inputs.
var (
	V1 = []string{
		"request_frequency", "failed_auth_ratio", "unique_endpoints", "avg_request_size", "unique_ips",
		"denied_ratio", "mean_interval", "unusual_hour", "status_entropy", "distinct_user_agents",
	}
	V2 = append(slices.Clone(V1), "schema_violation_ratio", "distinct_object_ids", "id_sequentiality", "interval_cv")
)

// Row is one client in one window.
type Row struct {
	Version  int       `json:"features_version"`
	Tenant   string    `json:"tenant_id"`
	Kind     string    `json:"entity_kind"` // user, api_key or ip
	Entity   string    `json:"entity"`
	Start    time.Time `json:"window_start"`
	Requests int       `json:"requests"`
	// The event IDs, so that a dataset can attach labels. Not a model input.
	EventIDs []string           `json:"event_ids,omitempty"`
	Values   map[string]float64 `json:"features"`
}

type key struct{ tenant, kind, entity string }

type window struct {
	start                                  time.Time
	times                                  []time.Time
	ids                                    []string
	failedAuth, denied, schema, sized      int
	bytes                                  int64
	endpoints, ips, agents, statuses, objs map[string]int
	numbers                                []int64 // object IDs in the order they were asked for
}

// Aggregator collects events into windows. It is not safe for concurrent use.
type Aggregator struct {
	open map[key]*window
	// Events older than this behind the newest one are too late for their window.
	Grace time.Duration
	last  time.Time
	Late  int
}

func NewAggregator() *Aggregator {
	return &Aggregator{open: map[key]*window{}, Grace: 15 * time.Second}
}

// Counted says whether an event describes a client's request once. Monitored
// events repeat a request, and backends calling out are not clients.
func Counted(e events.Event) bool {
	return e.TenantID != nil && e.Action != "MONITORED" && e.EventType != "EGRESS_VIOLATION" &&
		(e.PrincipalKind == nil || *e.PrincipalKind != "backend") && (e.PrincipalID != nil || e.SourceIP != nil)
}

// Add takes one event and returns the windows that it closed.
func (a *Aggregator) Add(e events.Event) []Row {
	if !Counted(e) {
		return nil
	}
	at := e.OccurredAt.UTC()
	if at.After(a.last) {
		a.last = at
	}
	k := key{tenant: *e.TenantID, kind: "ip"}
	if e.PrincipalID != nil && e.PrincipalKind != nil {
		k.kind, k.entity = *e.PrincipalKind, *e.PrincipalID
	} else {
		k.entity = *e.SourceIP
	}
	start := at.Truncate(Width)
	horizon := a.last.Add(-a.Grace)
	if !start.Add(Width).After(horizon) {
		a.Late++ // its window has been handed on already
		return nil
	}
	var closed []Row
	if w := a.open[k]; w != nil && !w.start.Equal(start) {
		if start.Before(w.start) {
			a.Late++
			return nil
		}
		closed = append(closed, a.finish(k, w))
		delete(a.open, k)
	}
	w := a.open[k]
	if w == nil {
		w = a.newWindow(start)
		a.open[k] = w
	}
	w.add(e)
	return append(closed, a.Close(horizon)...)
}

// Close returns every window that ended before `before`, in a stable order.
func (a *Aggregator) Close(before time.Time) []Row {
	var done []Row
	for k, w := range a.open {
		if !w.start.Add(Width).After(before) {
			done = append(done, a.finish(k, w))
			delete(a.open, k)
		}
	}
	slices.SortFunc(done, func(x, y Row) int {
		if c := x.Start.Compare(y.Start); c != 0 {
			return c
		}
		return strings.Compare(x.Tenant+x.Kind+x.Entity, y.Tenant+y.Kind+y.Entity)
	})
	return done
}

// Flush closes every window.
func (a *Aggregator) Flush() []Row { return a.Close(time.Unix(1<<40, 0)) }

func (a *Aggregator) newWindow(start time.Time) *window {
	return &window{
		start: start, endpoints: map[string]int{}, ips: map[string]int{}, agents: map[string]int{},
		statuses: map[string]int{}, objs: map[string]int{},
	}
}

func (w *window) add(e events.Event) {
	w.times = append(w.times, e.OccurredAt.UTC())
	w.ids = append(w.ids, e.EventID.String())
	switch e.EventType {
	case "AUTHENTICATION_FAILURE":
		w.failedAuth++
	case "SCHEMA_VIOLATION":
		w.schema++
	}
	if e.Action == "BLOCKED" {
		w.denied++
	}
	if e.RequestBytes != nil {
		w.sized++
		w.bytes += *e.RequestBytes
	}
	endpoint := e.Path // unknown endpoints have no route; each path counts
	if e.Route != nil {
		endpoint = *e.Route
	}
	w.endpoints[e.HTTPMethod+" "+endpoint]++
	if e.SourceIP != nil {
		w.ips[*e.SourceIP]++
	}
	if e.UserAgentHash != nil {
		w.agents[*e.UserAgentHash]++
	}
	w.statuses[strconv.Itoa(e.StatusCode)]++
	if e.Route != nil {
		for _, id := range ObjectIDs(*e.Route, e.Path) {
			w.objs[id]++
			if n, ok := number(id); ok {
				w.numbers = append(w.numbers, n)
			}
		}
	}
}

func (a *Aggregator) finish(k key, w *window) Row {
	n := float64(len(w.times))
	slices.SortFunc(w.times, time.Time.Compare)
	var gaps []float64
	for i := 1; i < len(w.times); i++ {
		gaps = append(gaps, w.times[i].Sub(w.times[i-1]).Seconds())
	}
	mean, spread := stats(gaps)
	hour := w.start.Hour()
	v := map[string]float64{
		"request_frequency":      n, // per minute, since a window is one
		"failed_auth_ratio":      float64(w.failedAuth) / n,
		"unique_endpoints":       float64(len(w.endpoints)),
		"avg_request_size":       0,
		"unique_ips":             float64(len(w.ips)),
		"denied_ratio":           float64(w.denied) / n,
		"mean_interval":          Width.Seconds(), // one request: as calm as it gets
		"unusual_hour":           b2f(hour < 6 || hour >= 22),
		"status_entropy":         entropy(w.statuses),
		"distinct_user_agents":   float64(len(w.agents)),
		"schema_violation_ratio": float64(w.schema) / n,
		"distinct_object_ids":    float64(len(w.objs)),
		"id_sequentiality":       sequential(w.numbers),
		"interval_cv":            0,
	}
	if w.sized > 0 {
		v["avg_request_size"] = float64(w.bytes) / float64(w.sized)
	}
	if len(gaps) > 0 {
		v["mean_interval"] = mean
		if mean > 0 {
			v["interval_cv"] = spread / mean
		}
	}
	for name, x := range v {
		v[name] = math.Round(x*1e6) / 1e6 // the same text on every machine
	}
	return Row{
		Version: Version, Tenant: k.tenant, Kind: k.kind, Entity: k.entity, Start: w.start,
		Requests: len(w.times), EventIDs: w.ids, Values: v,
	}
}

// ObjectIDs returns the values that fill a route's parameters, such as
// "acc-1002" for /accounts/{account_id}.
func ObjectIDs(route, path string) []string {
	r, p := strings.Split(route, "/"), strings.Split(path, "/")
	if len(r) != len(p) {
		return nil
	}
	var ids []string
	for i, part := range r {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") && p[i] != "" {
			ids = append(ids, p[i])
		}
	}
	return ids
}

// number takes the digits at the end of an identifier: 1002 from "acc-1002".
func number(id string) (int64, bool) {
	end := len(id)
	for end > 0 && id[end-1] >= '0' && id[end-1] <= '9' {
		end--
	}
	if end == len(id) || len(id)-end > 15 {
		return 0, false
	}
	n, err := strconv.ParseInt(id[end:], 10, 64)
	return n, err == nil
}

// sequential is the share of steps from one object to the next by 1 or 2,
// which is how enumeration looks.
func sequential(numbers []int64) float64 {
	if len(numbers) < 2 {
		return 0
	}
	steps := 0
	for i := 1; i < len(numbers); i++ {
		if d := numbers[i] - numbers[i-1]; d != 0 && d >= -2 && d <= 2 {
			steps++
		}
	}
	return float64(steps) / float64(len(numbers)-1)
}

func entropy(counts map[string]int) float64 {
	total := 0
	for _, c := range counts {
		total += c
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

func stats(xs []float64) (mean, deviation float64) {
	if len(xs) == 0 {
		return 0, 0
	}
	for _, x := range xs {
		mean += x
	}
	mean /= float64(len(xs))
	for _, x := range xs {
		deviation += (x - mean) * (x - mean)
	}
	return mean, math.Sqrt(deviation / float64(len(xs)))
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}
