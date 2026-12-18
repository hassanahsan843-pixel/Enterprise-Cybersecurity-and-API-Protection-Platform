package features

import (
	"bytes"
	"encoding/json"
	"math"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- a seeded, repeatable shuffle in a test
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

var t0 = time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)

const tenant = "11111111-1111-4111-8111-111111111111"

func ev(at time.Duration, who, kind, path string) events.Event {
	e := events.Event{
		SchemaVersion: 1, EventID: uuid.New(), TenantID: events.Ptr(tenant), OccurredAt: t0.Add(at),
		EventType: "REQUEST_ALLOWED", Severity: "INFO", Action: "ALLOWED", ReasonCode: "ALLOWED", HTTPMethod: "GET",
		Path: path, StatusCode: 200, RequestID: uuid.NewString(), GatewayID: "g", SourceIP: events.Ptr("198.51.100.7"),
	}
	if who != "" {
		e.PrincipalID, e.PrincipalKind = events.Ptr(who), events.Ptr("user")
	}
	switch kind {
	case "denied":
		e.EventType, e.Action, e.ReasonCode, e.StatusCode = "AUTHORIZATION_FAILURE", "BLOCKED", "BOLA_DENIED", 403
	case "login":
		e.EventType, e.Action, e.ReasonCode, e.StatusCode = "AUTHENTICATION_FAILURE", "BLOCKED", "TOKEN_INVALID", 401
	case "schema":
		e.EventType, e.Action, e.ReasonCode, e.StatusCode = "SCHEMA_VIOLATION", "BLOCKED", "SCHEMA_INVALID", 400
	}
	if strings.HasPrefix(path, "/accounts/") {
		e.Route = events.Ptr("/accounts/{account_id}")
	}
	return e
}

func all(a *Aggregator, list ...events.Event) []Row {
	var rows []Row
	for _, e := range list {
		rows = append(rows, a.Add(e)...)
	}
	return append(rows, a.Flush()...)
}

func TestEnumerationLooksLikeIt(t *testing.T) {
	var list []events.Event
	for i := range 20 {
		e := ev(time.Duration(i)*time.Second, "mallory", "denied", "/accounts/acc-"+itoa(1001+i))
		e.UserAgentHash = events.AgentHash("curl")
		list = append(list, e)
	}
	rows := all(NewAggregator(), list...)
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	v := rows[0].Values
	want := map[string]float64{
		"request_frequency": 20, "denied_ratio": 1, "distinct_object_ids": 20, "id_sequentiality": 1, "unique_endpoints": 1,
		"mean_interval": 1, "interval_cv": 0, "status_entropy": 0, "distinct_user_agents": 1, "unique_ips": 1, "unusual_hour": 0,
	}
	for name, x := range want {
		if v[name] != x {
			t.Errorf("%s = %v, want %v", name, v[name], x)
		}
	}
	if len(v) != len(V2) || rows[0].Kind != "user" || len(rows[0].EventIDs) != 20 {
		t.Errorf("row %+v", rows[0])
	}
}

func TestOrdinaryUse(t *testing.T) {
	list := []events.Event{
		ev(0, "alice", "", "/accounts/acc-1001"), ev(7*time.Second, "alice", "", "/accounts/acc-1001"),
		ev(30*time.Second, "alice", "login", "/me"), ev(50*time.Second, "alice", "schema", "/payments"),
	}
	size := int64(300)
	list[3].RequestBytes = &size
	v := all(NewAggregator(), list...)[0].Values
	if v["failed_auth_ratio"] != 0.25 || v["schema_violation_ratio"] != 0.25 || v["denied_ratio"] != 0.5 {
		t.Errorf("ratios %v", v)
	}
	if v["avg_request_size"] != 300 || v["distinct_object_ids"] != 1 || v["id_sequentiality"] != 0 {
		t.Errorf("sizes and objects %v", v)
	}
	if math.Abs(v["status_entropy"]-1.5) > 1e-9 || math.Abs(v["mean_interval"]-50.0/3) > 1e-5 {
		t.Errorf("entropy and interval %v", v)
	}
}

func TestWindowsAndClients(t *testing.T) {
	a := NewAggregator()
	night := ev(-11*time.Hour, "", "", "/") // 23:00, anonymous
	rows := all(a,
		night, ev(0, "alice", "", "/"), ev(59*time.Second, "alice", "", "/"), ev(61*time.Second, "alice", "", "/"),
		ev(2*time.Second, "bob", "", "/"),
	)
	got := map[string]int{}
	for _, r := range rows {
		got[r.Kind+" "+r.Entity+" "+r.Start.Format("15:04")] = r.Requests
	}
	want := map[string]int{"ip 198.51.100.7 23:00": 1, "user alice 10:00": 2, "user alice 10:01": 1, "user bob 10:00": 1}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s: %d, want %d", k, got[k], n)
		}
	}
	if rows[0].Values["unusual_hour"] != 1 || rows[0].Values["mean_interval"] != 60 {
		t.Errorf("night %v", rows[0].Values)
	}
}

func TestWhatIsNotCounted(t *testing.T) {
	monitored, outbound, nowhere := ev(0, "alice", "", "/"), ev(0, "bank", "", "/"), ev(0, "alice", "", "/")
	monitored.Action = "MONITORED"
	outbound.PrincipalKind, outbound.EventType = events.Ptr("backend"), "EGRESS_VIOLATION"
	nowhere.TenantID = nil
	if rows := all(NewAggregator(), monitored, outbound, nowhere); len(rows) != 0 {
		t.Errorf("%+v", rows)
	}
}

func TestLateEventsAreDroppedNotDoubled(t *testing.T) {
	a := NewAggregator()
	rows := all(a, ev(0, "alice", "", "/"), ev(2*time.Minute, "bob", "", "/"), ev(time.Second, "alice", "", "/"))
	if len(rows) != 2 || a.Late != 1 {
		t.Errorf("%d rows, %d late", len(rows), a.Late)
	}
}

func TestOfflineIsDeterministic(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var list []events.Event
	for i := range 500 {
		who := []string{"alice", "bob", "", "carol"}[r.IntN(4)]
		list = append(list, ev(time.Duration(r.IntN(600))*time.Second, who, []string{"", "denied", "login"}[r.IntN(3)], "/accounts/acc-"+itoa(i%30)))
	}
	encode := func(order []events.Event) string {
		var in, out bytes.Buffer
		for _, e := range order {
			line, _ := json.Marshal(e)
			in.Write(append(line, '\n'))
		}
		if err := Offline(&in, &out); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	first := encode(list)
	r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
	if encode(list) != first {
		t.Error("the input order changed the result")
	}
	if strings.Count(first, "\n") < 30 {
		t.Errorf("only %d rows", strings.Count(first, "\n"))
	}
}

func TestOfflineRefusesWhatTheProcessorRefuses(t *testing.T) {
	var out bytes.Buffer
	for _, bad := range []string{`{"schema_version":2}`, `not json`, `{"event_id":"x","password":"y"}`} {
		if err := Offline(strings.NewReader(bad+"\n"), &out); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestObjectIDs(t *testing.T) {
	cases := map[[2]string]string{
		{"/accounts/{id}", "/accounts/acc-7"}:      "acc-7",
		{"/a/{x}/b/{y}", "/a/1/b/2"}:               "1 2",
		{"/accounts/{id}", "/accounts/acc-7/more"}: "",
		{"/accounts", "/accounts"}:                 "",
	}
	for in, want := range cases {
		if got := strings.Join(ObjectIDs(in[0], in[1]), " "); got != want {
			t.Errorf("%v: %q", in, got)
		}
	}
	if n, ok := number("acc-0042"); !ok || n != 42 {
		t.Error(n)
	}
	if _, ok := number("abc"); ok {
		t.Error("no digits")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

func TestPublishedRowsCarryNoEventIDs(t *testing.T) {
	data, err := Message(Row{Version: Version, Tenant: "t", Kind: "user", Entity: "u", EventIDs: []string{"a"}, Values: map[string]float64{"denied_ratio": 1}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "event_ids") || !strings.Contains(string(data), `"denied_ratio":1`) {
		t.Errorf("%s", data)
	}
}
