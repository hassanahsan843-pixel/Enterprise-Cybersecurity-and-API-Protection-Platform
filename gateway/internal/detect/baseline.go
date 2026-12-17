package detect

import (
	"math"
	"slices"
	"time"
)

const (
	bucket     = 5 * time.Minute
	remembered = 48 // recent busy intervals, for median and spread
	// Nothing is called unusual before this many intervals.
	enough = 12
	// Learning is slow, so an attacker cannot quickly make an attack normal.
	alpha = 0.05
	// Two weeks of five-minute intervals in one hour of the week.
	enoughSlot = 24
)

// Stats describes a usual number of requests per interval.
type Stats struct {
	Mean float64 `json:"mean"`
	Var  float64 `json:"var"`
	N    int     `json:"n"`
}

func (s *Stats) learn(x float64) {
	if s.N == 0 {
		s.Mean = x
	} else {
		// A sudden jump counts only as far as it was plausible.
		x = min(x, s.Mean+3*s.deviation())
		a := max(alpha, 1/float64(s.N+1)) // average the first ones evenly
		d := x - s.Mean
		s.Mean += a * d
		s.Var = (1 - a) * (s.Var + a*d*d)
	}
	s.N++
}

// deviation never gets so small that ordinary variation looks extreme.
func (s *Stats) deviation() float64 { return max(math.Sqrt(s.Var), 0.2*s.Mean, 5) }

// Baseline combines a moving average, recent values and, for endpoints, the
// hour of the week, because traffic on Monday morning is not that of Sunday night.
type Baseline struct {
	All    Stats         `json:"all"`
	Recent []float64     `json:"recent"`
	Slots  map[int]Stats `json:"slots,omitempty"`
}

func slot(t time.Time) int { return int(t.UTC().Weekday())*24 + t.UTC().Hour() }

func (b *Baseline) learn(x float64, at time.Time, weekly bool) {
	b.All.learn(x)
	if b.Recent = append(b.Recent, x); len(b.Recent) > remembered {
		b.Recent = b.Recent[1:]
	}
	if weekly {
		if b.Slots == nil {
			b.Slots = map[int]Stats{}
		}
		s := b.Slots[slot(at)]
		s.learn(x)
		b.Slots[slot(at)] = s
	}
}

func median(list []float64) float64 {
	if len(list) == 0 {
		return 0
	}
	sorted := slices.Sorted(slices.Values(list))
	return sorted[len(sorted)/2]
}

// unusual needs both measures to agree: Z-scores overreact to skewed traffic,
// and the median alone ignores how much it normally varies.
func (b *Baseline) unusual(x float64, at time.Time) (bool, map[string]any) {
	base := b.All
	if s, ok := b.Slots[slot(at)]; ok && s.N >= enoughSlot {
		base = s
		z := (x - s.Mean) / s.deviation()
		return z > 5, map[string]any{"usual": math.Round(s.Mean), "z_score": round(z), "compared_with": "same hour of the week"}
	}
	if base.N < enough {
		return false, nil
	}
	z := (x - base.Mean) / base.deviation()
	mid := median(b.Recent)
	away := make([]float64, len(b.Recent))
	for i, v := range b.Recent {
		away[i] = math.Abs(v - mid)
	}
	robust := (x - mid) / max(1.4826*median(away), 0.2*mid, 5)
	return z > 5 && robust > 6, map[string]any{"usual": math.Round(mid), "z_score": round(z), "robust_score": round(robust), "compared_with": "own history"}
}

func round(x float64) float64 { return math.Round(x*10) / 10 }
