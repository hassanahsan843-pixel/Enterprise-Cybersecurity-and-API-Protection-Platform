package labtls

import (
	"context"
	"crypto/tls"
	"time"

	"github.com/redis/go-redis/v9"
)

// RedisIdle is how many connections stay open before anyone needs them: all of
// them. With fewer, a burst of payments had to open more, and one was refused
// because that took too long.
const RedisIdle = 50

// Redis is a client for decisions, which wait at most 75 ms for an answer
// (ratelimit.Ask). A TLS handshake on a busy machine can take longer than that,
// so connections are opened ahead of the requests, with more time to do it.
func Redis(addr, password string, secure *tls.Config) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr: addr, Password: password, TLSConfig: secure,
		DialTimeout: time.Second, ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond,
		PoolSize: RedisIdle, MinIdleConns: RedisIdle, MaxRetries: -1, ContextTimeoutEnabled: true,
	})
}

// KeepWarm opens the connections again after Redis was away. The client does so
// only when somebody asks for one, so the first requests after an outage would
// each wait for a handshake, and be refused.
func KeepWarm(ctx context.Context, c *redis.Client) {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			// A failure is reported by the requests that meet it.
			ask, cancel := context.WithTimeout(ctx, time.Second)
			_ = c.Ping(ask).Err()
			cancel()
		}
	}
}
