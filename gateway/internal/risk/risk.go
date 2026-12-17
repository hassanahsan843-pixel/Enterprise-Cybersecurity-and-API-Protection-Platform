// Package risk carries risk scores from the detector to the gateways.
package risk

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
)

// HalfLife: a score of 80 is 40 after this time without new findings. The
// control plane uses the same value to show scores.
const HalfLife = 15 * time.Minute

// Decay returns what is left of a value after some time.
func Decay(value float64, passed time.Duration) float64 {
	if passed <= 0 {
		return value
	}
	return value * math.Pow(0.5, float64(passed)/float64(HalfLife))
}

type Entity struct{ Tenant, Kind, ID string }

func (e Entity) key() string { return "aegis:{" + e.Tenant + "}:risk:" + e.Kind + ":" + e.ID }

// Score is a value at one moment. It decays from then.
type Score struct {
	Value int       `json:"value"`
	At    time.Time `json:"at"`
	// Since is the latest finding behind it. A login after that answers it.
	Since time.Time `json:"since"`
}

func (s Score) Now() int { return int(math.Round(Decay(float64(s.Value), time.Since(s.At)))) }

type Store struct {
	rdb     *redis.Client
	breaker ratelimit.Breaker
}

func NewStore(rdb *redis.Client) *Store { return &Store{rdb: rdb} }

// Publish is for the detector. A score of zero removes the entry.
func (s *Store) Publish(ctx context.Context, scores map[Entity]Score) error {
	_, err := s.rdb.Pipelined(ctx, func(p redis.Pipeliner) error {
		for e, score := range scores {
			if score.Value < 1 {
				p.Del(ctx, e.key())
				continue
			}
			data, err := json.Marshal(score)
			if err != nil {
				return err
			}
			p.Set(ctx, e.key(), data, 7*HalfLife) // 100 is below 1 by then
		}
		return nil
	})
	return err
}

// Current is for the gateways. No entry means no risk.
func (s *Store) Current(ctx context.Context, e Entity) (Score, error) {
	return ratelimit.Ask(ctx, &s.breaker, func(ctx context.Context) (score Score, err error) {
		data, err := s.rdb.Get(ctx, e.key()).Bytes()
		if errors.Is(err, redis.Nil) {
			return score, nil
		}
		if err == nil {
			err = json.Unmarshal(data, &score)
		}
		return score, err
	})
}
