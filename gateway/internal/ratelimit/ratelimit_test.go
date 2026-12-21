package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
)

func client(t *testing.T) *redis.Client {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set")
	}
	c := labtest.Redis(t, addr, os.Getenv("TEST_REDIS_PASSWORD"))
	return c
}

func TestReplicasShareOneLimit(t *testing.T) {
	replicas := []*Limiter{New(client(t)), New(client(t))}
	key := fmt.Sprintf("test:%d", time.Now().UnixNano())
	var passed atomic.Int32
	var wg sync.WaitGroup
	workers := make(chan struct{}, 20) // a busy machine cannot open 200 connections in time
	for i := range 200 {
		wg.Go(func() {
			workers <- struct{}{}
			defer func() { <-workers }()
			wait, err := replicas[i%2].Allow(context.Background(), key, 25, time.Hour)
			if err != nil {
				t.Error(err)
			} else if wait == 0 {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if passed.Load() != 25 {
		t.Errorf("%d of 200 passed, want exactly 25", passed.Load())
	}
}

func TestRefillsAndReportsWait(t *testing.T) {
	l, key := New(client(t)), fmt.Sprintf("test:%d", time.Now().UnixNano())
	allow := func() time.Duration {
		wait, err := l.Allow(context.Background(), key, 2, 400*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		return wait
	}
	if allow() != 0 || allow() != 0 {
		t.Fatal("the burst was refused")
	}
	wait := allow()
	if wait <= 0 || wait > 200*time.Millisecond {
		t.Fatalf("wait = %v, want up to 200ms", wait)
	}
	time.Sleep(wait + 10*time.Millisecond)
	if allow() != 0 {
		t.Error("refused after waiting as told")
	}
}

func TestUnreachableRedisIsAnError(t *testing.T) {
	l := New(redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1}))
	if _, err := l.Allow(context.Background(), "k", 1, time.Second); err == nil {
		t.Error("no error, so a caller would read this as allowed")
	}
	var passed int
	for range 20 {
		if l.AllowLocal("k", 10, time.Hour) == 0 {
			passed++
		}
	}
	if passed != 5 {
		t.Errorf("fallback passed %d, want half the limit", passed)
	}
}

// A server that accepts connections and never answers is the worst case.
func TestSilentRedisDoesNotHoldRequests(t *testing.T) {
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	l := New(redis.NewClient(&redis.Options{Addr: silent.Addr().String(), MaxRetries: -1}))
	began := time.Now()
	for range 50 {
		if _, err := l.Allow(context.Background(), "k", 1, time.Second); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("err = %v", err)
		}
	}
	if took := time.Since(began); took > 600*time.Millisecond {
		t.Errorf("50 requests took %v", took)
	}
}
