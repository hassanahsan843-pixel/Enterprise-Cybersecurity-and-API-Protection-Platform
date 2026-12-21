package flow

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
)

func store(t *testing.T) *Store {
	t.Helper()
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set")
	}
	c := labtest.Redis(t, addr, os.Getenv("TEST_REDIS_PASSWORD"))
	return NewStore(c)
}

func key() string { return "aegis:{test}:flow:" + uuid.NewString() }

func (s *Store) must(t *testing.T, want []int, checks ...Check) {
	t.Helper()
	got, err := s.Reserve(context.Background(), checks)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("broken rules %v, expected %v", got, want)
	}
}

func TestDistinct(t *testing.T) {
	s, c := store(t), Check{Key: key(), Kind: Distinct, Window: 300 * time.Millisecond, Limit: 2}
	to := func(v string) Check { c.Value = v; return c }
	s.must(t, nil, to("a"))
	s.must(t, nil, to("b"))
	s.must(t, []int{0}, to("c"))
	s.must(t, nil, to("a")) // a known one is always fine
	time.Sleep(350 * time.Millisecond)
	s.must(t, nil, to("c"))
}

func TestTotal(t *testing.T) {
	s, c := store(t), Check{Key: key(), Kind: Total, Window: 600 * time.Millisecond, Limit: 100}
	pay := func(v float64) Check { c.Amount = v; return c }
	s.must(t, nil, pay(60))
	s.must(t, []int{0}, pay(40.01))
	s.must(t, nil, pay(40)) // the refused one was not counted
	s.must(t, []int{0}, pay(0.01))
	s.must(t, nil, pay(0))
	time.Sleep(650 * time.Millisecond)
	s.must(t, nil, pay(100))
	s.must(t, []int{0}, Check{Key: key(), Kind: Total, Window: time.Hour, Limit: 100, Amount: 1e300})
}

func TestAfter(t *testing.T) {
	s, c := store(t), Check{Key: key(), Kind: After}
	s.must(t, []int{0}, c)
	if err := s.Done(context.Background(), c.Key, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	s.must(t, nil, c)
	time.Sleep(250 * time.Millisecond)
	s.must(t, []int{0}, c)
}

// A request that one rule refuses must not use up the others.
func TestAllOrNothing(t *testing.T) {
	s := store(t)
	payee := Check{Key: key(), Kind: Distinct, Window: time.Hour, Limit: 1, Value: "a"}
	sum := Check{Key: key(), Kind: Total, Window: time.Hour, Limit: 100, Amount: 101}
	s.must(t, []int{1}, payee, sum)
	payee.Value, sum.Amount = "b", 1
	s.must(t, nil, payee, sum)
	// Watching only: reported, not counted, and it does not stop the other.
	payee.Value, payee.Monitor, sum.Amount = "c", true, 99
	s.must(t, []int{0}, payee, sum)
	sum.Amount = 1
	s.must(t, []int{0, 1}, payee, sum)
}

func TestReplicasShareTheLastPlace(t *testing.T) {
	replicas := []*Store{store(t), store(t)}
	c := Check{Key: key(), Kind: Total, Window: time.Hour, Limit: 25, Amount: 1}
	d := Check{Key: key(), Kind: Distinct, Window: time.Hour, Limit: 40}
	var passed atomic.Int32
	var wg sync.WaitGroup
	workers := make(chan struct{}, 20)
	for i := range 100 {
		wg.Go(func() {
			workers <- struct{}{}
			defer func() { <-workers }()
			mine := d
			mine.Value = strconv.Itoa(i)
			broken, err := replicas[i%2].Reserve(context.Background(), []Check{c, mine})
			if err != nil {
				t.Error(err)
			} else if len(broken) == 0 {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if passed.Load() != 25 {
		t.Errorf("%d passed, expected 25", passed.Load())
	}
}

func TestRedisDown(t *testing.T) {
	s := NewStore(redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1}))
	for range 5 {
		began := time.Now()
		if _, err := s.Reserve(context.Background(), []Check{{Key: "x", Kind: After}}); !errors.Is(err, ratelimit.ErrUnavailable) {
			t.Error(err)
		}
		if took := time.Since(began); took > 200*time.Millisecond {
			t.Error("took ", took)
		}
	}
}
