package detect

import (
	"math"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

var weights = map[string]float64{
	"authentication": 0.30, "authorization": 0.25, "traffic": 0.20, "request": 0.15, "reputation": 0.10,
	// An approved model. It has no floor, so on its own it adds at most 10
	// points: it can support what the rules find, never decide alone.
	ModelCategory: 0.10,
}

const ModelCategory = "model"

// Signal is the strongest recent finding of one kind.
type Signal struct {
	Rule  string    `json:"rule"`
	Value float64   `json:"value"`
	At    time.Time `json:"at"`
}

func (s Signal) now(t time.Time) float64 { return risk.Decay(s.Value, t.Sub(s.At)) }

// Risk explains itself: each part names the rule it came from.
type Risk struct {
	Categories map[string]Signal `json:"categories"`
	Floor      Signal            `json:"floor"`
}

func (r *Risk) apply(rule Rule, at time.Time) {
	if r.Categories == nil {
		r.Categories = map[string]Signal{}
	}
	if rule.Strength >= r.Categories[rule.Category].now(at) {
		r.Categories[rule.Category] = Signal{rule.ID, rule.Strength, at}
	}
	if rule.Floor >= r.Floor.now(at) {
		r.Floor = Signal{rule.ID, rule.Floor, at}
	}
}

// Score is the weighted sum, or the floor of the strongest single finding when
// that is higher. With the sum alone, a certain attack of one kind scores 25.
func (r *Risk) Score(at time.Time) int {
	sum := 0.0
	for category, s := range r.Categories {
		sum += weights[category] * s.now(at)
	}
	return int(math.Round(min(100, max(sum, r.Floor.now(at)))))
}

// since is the time of the latest finding that still counts.
func (r *Risk) since() time.Time {
	last := r.Floor.At
	for _, s := range r.Categories {
		if s.At.After(last) {
			last = s.At
		}
	}
	return last
}

// forget drops what was found up to a moment, because a person decided it was
// wrong. Later findings count as usual.
func (r *Risk) forget(until time.Time) (changed bool) {
	for category, s := range r.Categories {
		if !s.At.After(until) {
			delete(r.Categories, category)
			changed = true
		}
	}
	if r.Floor.Value > 0 && !r.Floor.At.After(until) {
		r.Floor, changed = Signal{}, true
	}
	return changed
}
