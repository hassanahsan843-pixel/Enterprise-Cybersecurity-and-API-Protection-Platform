// Package ratelimit enforces limits shared by every gateway replica.
package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
)

// gcra allows `limit` requests at once, then refills evenly over the window.
// It runs atomically and uses the Redis clock, so replicas cannot race or
// disagree about the time.
var gcra = redis.NewScript(`
local t = redis.call('TIME')
local now = t[1] * 1000000 + t[2]
local step, burst = tonumber(ARGV[1]), tonumber(ARGV[2])
local tat = math.max(tonumber(redis.call('GET', KEYS[1]) or now), now)
local next_tat = tat + step
local wait = next_tat - burst - now
if wait > 0 then return wait end
redis.call('SET', KEYS[1], string.format('%.0f', next_tat), 'PX', math.ceil((next_tat - now) / 1000))
return 0`)

const (
	// Envoy gives a whole decision one second, so Redis gets a small part.
	redisBudget = 75 * time.Millisecond
	// After this many failures in a row, stop asking for a moment.
	failuresToOpen = 3
	openFor        = time.Second
)

// ErrUnavailable means the shared counter cannot be used right now.
var ErrUnavailable = errors.New("rate limit store unavailable")

type Limiter struct {
	rdb      *redis.Client
	fallback *Local

	failures  atomic.Int32
	openUntil atomic.Int64 // Unix nanoseconds
}

func New(rdb *redis.Client) *Limiter { return &Limiter{rdb: rdb, fallback: NewLocal()} }

// Allow returns how long to wait; zero means allowed. An error means the
// shared counter is unavailable and the caller must choose what to do.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (time.Duration, error) {
	if time.Now().UnixNano() < l.openUntil.Load() {
		return 0, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, redisBudget)
	defer cancel()
	step := max(1, window.Microseconds()/int64(limit))
	type answer struct {
		wait int64
		err  error
	}
	done := make(chan answer, 1)
	go func() { // a name lookup can ignore the deadline, so do not wait for it
		wait, err := gcra.Run(ctx, l.rdb, []string{key}, step, step*int64(limit)).Int64()
		done <- answer{wait, err}
	}()
	var a answer
	select {
	case a = <-done:
	case <-ctx.Done():
		a.err = ctx.Err()
	}
	if a.err != nil {
		if l.failures.Add(1) >= failuresToOpen {
			l.openUntil.Store(time.Now().Add(openFor).UnixNano())
		}
		return 0, fmt.Errorf("%w: %w", ErrUnavailable, a.err)
	}
	l.failures.Store(0)
	return time.Duration(a.wait) * time.Microsecond, nil
}

// AllowLocal is the conservative fallback when Redis is down: half the limit,
// counted separately by each replica.
func (l *Limiter) AllowLocal(key string, limit int, window time.Duration) time.Duration {
	half := max(1, limit/2)
	if l.fallback.Allow(key, rate.Limit(float64(half)/window.Seconds()), half) {
		return 0
	}
	return time.Duration(math.Ceil(window.Seconds()/float64(half))) * time.Second
}

// Local counts in memory. The table is bounded, so many addresses cannot
// exhaust it.
type Local struct {
	mu      sync.Mutex
	buckets *lru.Cache[string, *rate.Limiter]
}

func NewLocal() *Local {
	c, err := lru.New[string, *rate.Limiter](100_000)
	if err != nil {
		panic(err) // only for a non-positive size
	}
	return &Local{buckets: c}
}

func (l *Local) Allow(key string, r rate.Limit, burst int) bool {
	l.mu.Lock()
	b, ok := l.buckets.Get(key)
	if !ok {
		b = rate.NewLimiter(r, burst)
		l.buckets.Add(key, b)
	}
	l.mu.Unlock()
	return b.Allow()
}
