package search

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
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
	x := tester(t, url, prefix)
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
	// The retention policy attaches to new indices by itself. With the security
	// plugin it does so only if the index's creator may manage it: a missing
	// permission shows nowhere but here.
	var managed string
	for range 20 {
		out, _ = x.send(ctx, http.MethodGet, "/_plugins/_ism/explain/"+x.IndexName(e), "application/json", nil)
		var explain map[string]json.RawMessage
		json.Unmarshal(out, &explain)
		var index struct {
			PolicyID string `json:"policy_id"`
		}
		json.Unmarshal(explain[x.IndexName(e)], &index)
		if managed = index.PolicyID; managed != "" {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if managed != prefix+"-retention" {
		t.Fatalf("retention policy not attached: %s", out)
	}
}

// tester logs in as the integration tests' user, which may touch only test-*.
func tester(t *testing.T, url, prefix string) *Indexer {
	ca, err := base64.StdEncoding.DecodeString(os.Getenv("TEST_OPENSEARCH_CA"))
	if err != nil {
		t.Fatal(err)
	}
	return &Indexer{URL: url, Prefix: prefix, CA: ca, User: "tester", Password: os.Getenv("TEST_OPENSEARCH_PASSWORD")}
}

// The security plugin: TLS from the lab authority only, no anonymous access,
// no wrong password, and a user confined to its own indices.
func TestOpenSearchRefuses(t *testing.T) {
	url := os.Getenv("TEST_OPENSEARCH_URL")
	if url == "" {
		t.Skip("TEST_OPENSEARCH_URL not set")
	}
	ctx := context.Background()
	good := tester(t, url, "test-go-refuses")
	if _, err := good.send(ctx, http.MethodGet, "/_cluster/health", "application/json", nil); err != nil {
		t.Fatal("the tester must get in:", err)
	}
	status := func(x *Indexer, method, path string) int {
		_, err := x.send(ctx, method, path, "application/json", nil)
		var s statusError
		if errors.As(err, &s) {
			return int(s)
		}
		if err != nil {
			return -1 // no answer at all: TLS refused
		}
		return 200
	}
	cases := []struct {
		name         string
		x            *Indexer
		method, path string
		want         int
	}{
		{"anonymous", &Indexer{URL: url, CA: good.CA}, http.MethodGet, "/_cluster/health", 401},
		{"wrong password", &Indexer{URL: url, CA: good.CA, User: "tester", Password: "wrong"}, http.MethodGet, "/_cluster/health", 401},
		{"untrusted server certificate", &Indexer{URL: url, User: "tester", Password: good.Password}, http.MethodGet, "/_cluster/health", -1},
		{"plain HTTP", &Indexer{URL: strings.Replace(url, "https://", "http://", 1), User: "tester", Password: good.Password}, http.MethodGet, "/_cluster/health", -1},
		{"tester reads events", good, http.MethodGet, "/events-2026.01.01/_search", 403},
		{"tester deletes events", good, http.MethodDelete, "/events-2026.01.01", 403},
		{"tester reads the security index", good, http.MethodGet, "/.opendistro_security/_search", 403},
		{"tester changes users", good, http.MethodPut, "/_plugins/_security/api/internalusers/tester", 403},
	}
	for _, c := range cases {
		if got := status(c.x, c.method, c.path); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}
