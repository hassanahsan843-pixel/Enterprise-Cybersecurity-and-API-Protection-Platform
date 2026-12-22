package risk

import (
	"context"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
)

func TestDecay(t *testing.T) {
	for passed, want := range map[time.Duration]int{-time.Hour: 80, 0: 80, HalfLife: 40, 2 * HalfLife: 20, 24 * time.Hour: 0} {
		if got := (Score{Value: 80, At: time.Now().Add(-passed)}).Now(); got != want {
			t.Errorf("after %s: %d, expected %d", passed, got, want)
		}
	}
}

func TestStore(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set")
	}
	rdb := labtest.Redis(t, addr, os.Getenv("TEST_REDIS_PASSWORD"))
	s, ctx, now := NewStore(rdb), context.Background(), time.Now()
	me := Entity{uuid.NewString(), "user", "eve"}
	read := func(e Entity) Score {
		t.Helper()
		got, err := s.Current(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if read(me).Now() != 0 {
		t.Error("unknown callers have risk")
	}
	if err := s.Publish(ctx, map[Entity]Score{me: {Value: 85, At: now, Since: now}}); err != nil {
		t.Fatal(err)
	}
	if got := read(me); got.Now() != 85 || !got.Since.Equal(now) {
		t.Errorf("read %+v", got)
	}
	for _, other := range []Entity{{uuid.NewString(), "user", "eve"}, {me.Tenant, "api_key", "eve"}, {me.Tenant, "user", "adam"}} {
		if read(other).Now() != 0 {
			t.Errorf("%+v has the risk of someone else", other)
		}
	}
	if err := s.Publish(ctx, map[Entity]Score{me: {}}); err != nil || read(me).Now() != 0 {
		t.Error("a reset score is still there", err)
	}
	// Something unreadable must not look like "no risk".
	if err := rdb.Set(ctx, me.key(), "junk", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Current(ctx, me); err == nil {
		t.Error("junk was read as a score")
	}
}

// Without an answer, a caller known to be a risk still is one; nobody else is.
func TestStoreLost(t *testing.T) {
	addr := os.Getenv("TEST_REDIS_ADDR")
	if addr == "" {
		t.Skip("TEST_REDIS_ADDR is not set")
	}
	rdb := labtest.Redis(t, addr, os.Getenv("TEST_REDIS_PASSWORD"))
	s, ctx, now := NewStore(rdb), context.Background(), time.Now()
	tenant := uuid.NewString()
	eve, reset, faded := Entity{tenant, "user", "eve"}, Entity{tenant, "user", "reset"}, Entity{tenant, "user", "faded"}
	if err := s.Publish(ctx, map[Entity]Score{eve: {Value: 85, At: now, Since: now}, reset: {Value: 85, At: now, Since: now}}); err != nil {
		t.Fatal(err)
	}
	for _, e := range []Entity{eve, reset} {
		if got, err := s.Current(ctx, e); err != nil || got.Now() != 85 {
			t.Fatal(got, err)
		}
	}
	if err := s.Publish(ctx, map[Entity]Score{reset: {}}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(ctx, reset); err != nil || got.Now() != 0 {
		t.Fatal(got, err)
	}
	s.remember(faded, Score{Value: 85, At: now.Add(-24 * time.Hour)})
	_ = rdb.Close()
	if got, err := s.Current(ctx, eve); err != nil || got.Now() != 85 {
		t.Errorf("a blocked caller is forgotten: %+v %v", got, err)
	}
	for _, e := range []Entity{reset, faded, {tenant, "user", "adam"}, {uuid.NewString(), "user", "eve"}} {
		if got, err := s.Current(ctx, e); err == nil {
			t.Errorf("%+v: an answer without a store: %+v", e, got)
		}
	}
}

func TestMemoryIsBounded(t *testing.T) {
	s := NewStore(nil)
	for i := range remembered + 50 {
		s.remember(Entity{"t", "user", strconv.Itoa(i)}, Score{Value: 50, At: time.Now()})
	}
	if len(s.last) != remembered {
		t.Errorf("%d remembered, expected %d", len(s.last), remembered)
	}
}
