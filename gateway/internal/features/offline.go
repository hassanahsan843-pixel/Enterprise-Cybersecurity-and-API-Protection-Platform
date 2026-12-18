package features

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

// Offline reads events, one JSON object per line, and writes one row per client
// and minute. Each event is checked as strictly as the processor checks it, so
// a dataset cannot contain what the platform would refuse.
func Offline(in io.Reader, out io.Writer) error {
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
	// In order of time, so that nothing is late; equal times by ID, so that the
	// result never depends on the input order.
	slices.SortStableFunc(all, func(x, y events.Event) int {
		if c := x.OccurredAt.Compare(y.OccurredAt); c != 0 {
			return c
		}
		return slices.Compare(x.EventID[:], y.EventID[:])
	})
	a := NewAggregator()
	w := bufio.NewWriter(out)
	enc := json.NewEncoder(w)
	write := func(rows []Row) error {
		for _, r := range rows {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	for _, e := range all {
		if err := write(a.Add(e)); err != nil {
			return err
		}
	}
	if err := write(a.Flush()); err != nil {
		return err
	}
	return w.Flush()
}
