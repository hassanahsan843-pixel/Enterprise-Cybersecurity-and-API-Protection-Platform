// Package labtest connects integration tests to the lab's services the way the
// services themselves connect: over TLS, trusting only the lab's authority
// (TEST_CA, base64 PEM). Only tests import it.
package labtest

import (
	"context"
	"crypto/tls"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
)

// TLS is the client settings for the lab, or a failed test.
func TLS(t testing.TB) *tls.Config {
	t.Helper()
	c, err := labtls.Client(os.Getenv("TEST_CA"))
	if err != nil {
		t.Fatal("TEST_CA: ", err)
	}
	return c
}

// Postgres connects to url over TLS.
func Postgres(t testing.TB, ctx context.Context, url string) *pgx.Conn {
	t.Helper()
	config, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	labtls.Postgres(&config.Config, TLS(t))
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

// Pool is Postgres with a pool.
func Pool(t testing.TB, ctx context.Context, url string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(url)
	if err != nil {
		t.Fatal(err)
	}
	labtls.Postgres(&config.ConnConfig.Config, TLS(t))
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// Redis connects to addr as the gateway does, and waits for the open connections.
func Redis(t testing.TB, addr, password string) *redis.Client {
	t.Helper()
	c := labtls.Redis(addr, password, TLS(t))
	t.Cleanup(func() { _ = c.Close() })
	for end := time.Now().Add(10 * time.Second); c.PoolStats().IdleConns < labtls.RedisIdle; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("only %d connections to Redis opened", c.PoolStats().IdleConns)
		}
	}
	return c
}
