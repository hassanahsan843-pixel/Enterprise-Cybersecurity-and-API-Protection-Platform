package search

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

func event(tenant string, at time.Time) events.Event {
	ip := "198.51.100.9"
	return events.Event{SchemaVersion: 1, EventID: uuid.New(), TenantID: &tenant, OccurredAt: at, EventType: "AUTHORIZATION_FAILURE",
		Severity: "HIGH", Action: "BLOCKED", ReasonCode: "OBJECT_NOT_OWNED", SourceIP: &ip, HTTPMethod: "GET",
		Path: "/api/v1/accounts/7", StatusCode: 403, RequestID: uuid.NewString(), GatewayID: "test", LatencyUS: 12}
}

func TestDailyIndexByWhenItHappened(t *testing.T) {
	x := Indexer{Prefix: "events"}
	at := time.Date(2026, 12, 31, 23, 59, 0, 0, time.FixedZone("x", 5*3600))
	if got := x.IndexName(event("t", at)); got != "events-2026.12.31" {
		t.Fatal(got)
	}
}

func TestBulkRetriesOverloadAndSkipsRefused(t *testing.T) {
	answer := `{"errors":true,"items":[{"index":{"status":201}},{"index":{"status":400,"error":{"type":"mapper_parsing_exception"}}}]}`
	var lines []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		lines = strings.Split(strings.TrimSpace(string(body)), "\n")
		w.Write([]byte(answer))
	}))
	defer server.Close()
	x := Indexer{URL: server.URL, Prefix: "events"}
	batch := []events.Event{event("a", time.Now()), event("a", time.Now())}
	if err := x.Index(context.Background(), batch); err != nil {
		t.Fatal("a refused event must not stop indexing:", err)
	}
	var action map[string]map[string]string
	if json.Unmarshal([]byte(lines[0]), &action); action["index"]["_id"] != batch[0].EventID.String() {
		t.Fatal("the event ID must be the document ID, so a retry adds nothing:", lines[0])
	}
	answer = `{"errors":true,"items":[{"index":{"status":429}}]}`
	if err := x.Index(context.Background(), batch[:1]); err == nil {
		t.Fatal("an overloaded cluster must make the batch come again")
	}
}

// With a real OpenSearch (TEST_OPENSEARCH_URL), the mapping takes every field
// of an event and refuses unknown ones.
func TestWithOpenSearch(t *testing.T) {
	url := os.Getenv("TEST_OPENSEARCH_URL")
	if url == "" {
		t.Skip("TEST_OPENSEARCH_URL not set")
	}
	ctx := context.Background()
	prefix := "test-go-" + uuid.NewString()[:8]
	x := Indexer{URL: url, Prefix: prefix}
	defer x.send(ctx, http.MethodDelete, "/"+prefix+"-*", "application/json", nil)
	if err := x.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := x.Setup(ctx); err != nil {
		t.Fatal("setup must be repeatable:", err)
	}
	e := event(uuid.NewString(), time.Now().UTC())
	ua := "abc"
	e.UserAgentHash, e.Rules, e.PrincipalRoles = &ua, []string{"sqli"}, []string{"customer"}
	for range 2 {
		if err := x.Index(ctx, []events.Event{e}); err != nil {
			t.Fatal(err)
		}
	}
	x.send(ctx, http.MethodPost, "/"+prefix+"-*/_refresh", "application/json", nil)
	out, err := x.send(ctx, http.MethodGet, "/"+prefix+"-*/_count", "application/json", nil)
	var count struct{ Count int }
	if json.Unmarshal(out, &count); err != nil || count.Count != 1 {
		t.Fatalf("an event indexed twice must be there once: %s %v", out, err)
	}
	_, err = x.send(ctx, http.MethodPost, "/"+x.IndexName(e)+"/_doc", "application/json", []byte(`{"surprise":1}`))
	if err == nil {
		t.Fatal("unknown fields must be refused")
	}
}
