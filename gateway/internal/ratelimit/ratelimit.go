// Package ratelimit enforces limits shared by every gateway replica.
package ratelimit

import (
	"context"
	"math"
	"sync"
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

type Limiter struct {
	rdb      *redis.Client
	fallback *Local

	breaker Breaker
}

func New(rdb *redis.Client) *Limiter { return &Limiter{rdb: rdb, fallback: NewLocal()} }

// Allow returns how long to wait; zero means allowed. An error means the
// shared counter is unavailable and the caller must choose what to do.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (time.Duration, error) {
	step := max(1, window.Microseconds()/int64(limit))
	wait, err := Ask(ctx, &l.breaker, func(ctx context.Context) (int64, error) {
		return gcra.Run(ctx, l.rdb, []string{key}, step, step*int64(limit)).Int64()
	})
	return time.Duration(wait) * time.Microsecond, err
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
