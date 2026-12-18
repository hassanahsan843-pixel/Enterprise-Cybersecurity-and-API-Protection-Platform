package detect

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

func TestOffline(t *testing.T) {
	tenant := "11111111-1111-4111-8111-111111111111"
	start := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	var in bytes.Buffer
	for i := range 12 { // more than the threshold of credential_attack
		e := events.Event{
			SchemaVersion: 1, EventID: uuid.New(), TenantID: &tenant, OccurredAt: start.Add(time.Duration(11-i) * time.Second),
			EventType: "AUTHENTICATION_FAILURE", Severity: "MEDIUM", Action: "BLOCKED", ReasonCode: "API_KEY_INVALID",
			SourceIP: events.Ptr("2001:db8::1"), HTTPMethod: "GET", Path: "/", StatusCode: 401, RequestID: uuid.NewString(), GatewayID: "g",
		}
		line, _ := json.Marshal(e)
		in.Write(append(line, '\n')) // newest first: the order must not matter
	}
	var out bytes.Buffer
	if err := Offline(&in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d findings, want one for the 10th, 11th and 12th event", len(lines))
	}
	var hit Hit
	if err := json.Unmarshal([]byte(lines[0]), &hit); err != nil {
		t.Fatal(err)
	}
	if hit.Rule != "credential_attack" || hit.Kind != "ip" || hit.Entity != "2001:db8::1" || !hit.At.Equal(start.Add(9*time.Second)) {
		t.Errorf("%+v", hit)
	}
	if err := Offline(strings.NewReader("{}\n"), &out); err == nil {
		t.Error("accepted an invalid event")
	}
}
