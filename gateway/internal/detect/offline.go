package detect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

// Hit is a finding in a form that can be compared with a model's output.
type Hit struct {
	Rule     string    `json:"rule"`
	Category string    `json:"category"`
	Tenant   string    `json:"tenant_id"`
	Kind     string    `json:"entity_kind"`
	Entity   string    `json:"entity"`
	At       time.Time `json:"at"`
}

// Offline runs the built-in rules over past events, as the detector would have
// seen them live, and writes each finding. Nothing is stored and nobody is told.
// Models are compared with this, on the same events.
func Offline(in io.Reader, out io.Writer) error {
	rules, err := Rules()
	if err != nil {
		return err
	}
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 1<<20)
	var all []events.Event
	for n := 1; lines.Scan(); n++ {
		e, err := pipeline.Parse(lines.Bytes())
		if err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		all = append(all, e)
	}
	if err := lines.Err(); err != nil {
		return err
	}
	slices.SortStableFunc(all, func(x, y events.Event) int {
		if c := x.OccurredAt.Compare(y.OccurredAt); c != 0 {
			return c
		}
		return slices.Compare(x.EventID[:], y.EventID[:])
	})
	g := NewEngine(rules)
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	for _, e := range all {
		for _, f := range g.Observe(e, true) {
			hit := Hit{Rule: f.Rule.ID, Category: f.Rule.Category, Tenant: f.Entity.Tenant, Kind: f.Entity.Kind, Entity: f.Entity.ID, At: f.At.UTC()}
			if err := enc.Encode(hit); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}
