package events

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestClean(t *testing.T) {
	for _, c := range []struct {
		in    string
		limit int
		want  string
	}{
		{"/reset?token=secret", 99, "/reset"}, {"a\x00b", 99, "a?b"}, {"\xffx", 99, "?x"}, {"abcdef", 3, "abc"}, {"aé", 2, "a"},
	} {
		if got := Clean(c.in, c.limit); got != c.want {
			t.Errorf("Clean(%q, %d) = %q, want %q", c.in, c.limit, got, c.want)
		}
	}
}

func event(reason string) Event {
	return Event{SchemaVersion: 1, EventID: uuid.New(), OccurredAt: time.Now().UTC(), EventType: "POLICY_BLOCK", Severity: "LOW",
		Action: "BLOCKED", ReasonCode: reason, HTTPMethod: "GET", Path: "/", StatusCode: 403, RequestID: uuid.NewString(), GatewayID: "test"}
}

// One unacceptable event must not stop the others, or later batches.
func TestRefusedEventIsIsolated(t *testing.T) {
	url := os.Getenv("TEST_EVENTS_URL")
	if url == "" {
		t.Skip("TEST_EVENTS_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	before := counter(dropped)
	stored := counter(written)
	sink := NewPostgres(pool)
	for range 40 {
		sink.Emit(event("IP_BLOCKED"))
	}
	sink.Emit(event("not a reason code"))
	for range 40 {
		sink.Emit(event("IP_BLOCKED"))
	}
	sink.Close(ctx)
	if d, w := counter(dropped)-before, counter(written)-stored; d != 1 || w != 80 {
		t.Errorf("dropped %v and stored %v, want 1 and 80", d, w)
	}
}
