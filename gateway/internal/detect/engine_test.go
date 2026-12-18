package detect

import (
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- repeatable test data
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

const tenant = "11111111-1111-4111-8111-111111111111"

var start = time.Date(2026, 3, 2, 9, 0, 0, 0, time.UTC)

type world struct {
	*Engine
	t     *testing.T
	fired map[string]int
}

func newWorld(t *testing.T) *world {
	t.Helper()
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	return &world{NewEngine(rules), t, map[string]int{}}
}

func ptr(s string) *string { return &s }

var types = map[string]string{
	"ALLOWED": "REQUEST_ALLOWED", "OBJECT_NOT_OWNED": "AUTHORIZATION_FAILURE", "ROLE_REQUIRED": "AUTHORIZATION_FAILURE",
	"TOKEN_SIGNATURE_INVALID": "AUTHENTICATION_FAILURE", "TOKEN_EXPIRED": "AUTHENTICATION_FAILURE", "RATE_LIMITED": "RATE_LIMIT_EXCEEDED",
	"BODY_SCHEMA_INVALID": "SCHEMA_VIOLATION", "UNKNOWN_ENDPOINT": "UNKNOWN_ENDPOINT", "RISK_BLOCKED": "POLICY_BLOCK", "RISK_CHALLENGE": "POLICY_BLOCK", "FLOW_LIMIT_EXCEEDED": "POLICY_BLOCK",
}

// who is "user:x", "api_key:x" or empty.
func (w *world) send(at time.Duration, who, ip, reason, path string) []Finding {
	e := events.Event{EventID: uuid.New(), TenantID: ptr(tenant), OccurredAt: start.Add(at), EventType: types[reason], Action: "BLOCKED",
		ReasonCode: reason, SourceIP: &ip, HTTPMethod: "GET", Path: path, Route: ptr("/accounts/{id}")}
	if e.EventType == "" {
		w.t.Fatal("unknown reason ", reason)
	}
	if reason == "ALLOWED" {
		e.Action = "ALLOWED"
	}
	if reason == "UNKNOWN_ENDPOINT" {
		e.Route = nil
	}
	if kind, id, ok := strings.Cut(who, ":"); ok {
		e.PrincipalKind, e.PrincipalID = &kind, &id
	}
	return w.see(e)
}

func (w *world) see(e events.Event) []Finding {
	found := w.Observe(e, true)
	for _, f := range found {
		w.fired[f.Rule.ID+" "+f.Entity.ID]++
	}
	return found
}

func (w *world) only(want ...string) {
	w.t.Helper()
	for _, name := range want {
		if w.fired[name] == 0 {
			w.t.Errorf("%s did not fire", name)
		}
		delete(w.fired, name)
	}
	if len(w.fired) > 0 {
		w.t.Errorf("unexpected: %v", w.fired)
	}
}

func (w *world) score(kind, id string, at time.Duration) int {
	r := w.Risk(Entity{tenant, kind, id})
	return r.Score(start.Add(at))
}

func TestAttacks(t *testing.T) {
	const ip = "198.51.100.7"
	for name, c := range map[string]struct {
		run  func(*world)
		want []string
	}{
		"object enumeration": {func(w *world) {
			for i := range 3 {
				w.send(time.Duration(i)*time.Minute, "user:eve", ip, "OBJECT_NOT_OWNED", fmt.Sprint("/accounts/", i))
			}
		}, []string{"object_enumeration eve"}},
		"one foreign object again and again": {func(w *world) {
			for i := range 10 {
				w.send(time.Duration(i)*time.Second, "user:eve", ip, "OBJECT_NOT_OWNED", "/accounts/1")
			}
		}, []string{"object_denials eve"}},
		"forged tokens": {func(w *world) {
			for i := range 10 {
				w.send(time.Duration(i)*time.Second, "", ip, "TOKEN_SIGNATURE_INVALID", "/accounts/1")
			}
		}, []string{"credential_attack " + ip}},
		"functions of administrators": {func(w *world) {
			for i := range 5 {
				w.send(time.Duration(i)*time.Second, "user:eve", ip, "ROLE_REQUIRED", "/admin")
			}
		}, []string{"function_abuse eve"}},
		"scan": {func(w *world) {
			for i := range 15 {
				w.send(time.Duration(i)*time.Second, "", ip, "UNKNOWN_ENDPOINT", fmt.Sprint("/", i))
			}
		}, []string{"endpoint_scan " + ip}},
	} {
		t.Run(name, func(t *testing.T) { w := newWorld(t); w.t = t; c.run(w); w.only(c.want...) })
	}
}

// Clumsy but harmless clients must not raise alerts.
func TestHarmless(t *testing.T) {
	const ip = "198.51.100.7"
	for name, run := range map[string]func(*world){
		"old bookmark": func(w *world) {
			for i := range 9 {
				w.send(time.Duration(i)*time.Second, "user:bob", ip, "OBJECT_NOT_OWNED", "/accounts/1")
			}
		},
		"two typing mistakes a day": func(w *world) {
			for i := range 60 {
				w.send(time.Duration(i)*12*time.Hour+time.Duration(i%2)*time.Minute, "user:bob", ip, "OBJECT_NOT_OWNED", fmt.Sprint("/accounts/", i))
			}
		},
		"app that does not renew its token": func(w *world) {
			for i := range 500 {
				w.send(time.Duration(i)*time.Second, "", ip, "TOKEN_EXPIRED", "/accounts/1")
			}
		},
		"client with one wrong field": func(w *world) {
			for i := range 200 {
				w.send(time.Duration(i)*time.Second, "user:bob", ip, "BODY_SCHEMA_INVALID", "/pay")
			}
		},
		"short burst over the limit": func(w *world) {
			for i := range 39 {
				w.send(time.Duration(i)*time.Second, "user:bob", ip, "RATE_LIMITED", "/pay")
			}
		},
		"user in a new network": func(w *world) {
			for i := range 300 {
				w.send(time.Duration(i)*time.Minute, "user:bob", fmt.Sprintf("198.51.%d.7", i/10), "ALLOWED", "/accounts/1")
			}
		},
	} {
		t.Run(name, func(t *testing.T) { w := newWorld(t); w.t = t; run(w); w.only() })
	}
}

// Nobody can raise the risk of a person whose name they put in a false token.
func TestVictimIsNotLockedOut(t *testing.T) {
	w := newWorld(t)
	for i := range 1000 {
		w.send(time.Duration(i)*time.Second, "", "198.51.100.7", "TOKEN_SIGNATURE_INVALID", "/accounts/1")
		w.send(time.Duration(i)*time.Second, "user:victim", "203.0.113.9", "ALLOWED", "/accounts/1")
	}
	if got := w.score("user", "victim", 1000*time.Second); got != 0 {
		t.Errorf("the victim's risk is %d", got)
	}
	if got := w.score("ip", "203.0.113.9", 1000*time.Second); got != 0 {
		t.Errorf("the victim's address has risk %d", got)
	}
	if got := w.score("ip", "198.51.100.7", 1000*time.Second); got < 70 {
		t.Errorf("the attacker's address has risk %d", got)
	}
}

func TestRisk(t *testing.T) {
	w := newWorld(t)
	for i := range 3 {
		w.send(time.Duration(i)*time.Second, "user:eve", "198.51.100.7", "OBJECT_NOT_OWNED", fmt.Sprint("/accounts/", i))
	}
	at := func(m int) int { return w.score("user", "eve", 2*time.Second+time.Duration(m)*time.Minute) }
	if at(0) != 85 || at(15) != 43 || at(120) != 0 {
		t.Errorf("risk over time: %d %d %d", at(0), at(15), at(120))
	}
	// Being refused because of the risk must not keep it high.
	for i := range 500 {
		for _, reason := range []string{"RISK_BLOCKED", "RISK_CHALLENGE"} {
			w.send(time.Duration(i)*time.Second, "user:eve", "198.51.100.7", reason, "/accounts/1")
		}
	}
	if at(15) != 43 {
		t.Errorf("our own refusals changed the risk to %d", at(15))
	}
	for i := range 5 {
		w.send(time.Duration(i)*time.Second, "user:mule", "198.51.100.7", "FLOW_LIMIT_EXCEEDED", "/pay")
	}
	if got := w.score("user", "mule", 4*time.Second); got != 55 {
		t.Errorf("running into a flow limit five times gives %d", got)
	}
	var r Risk
	for category := range weights {
		r.apply(Rule{Category: category, Strength: 100}, start)
	}
	if got := r.Score(start); got != 100 {
		t.Errorf("all signals together give %d", got)
	}
	var one Risk
	one.apply(Rule{Category: "reputation", Strength: 100}, start)
	one.apply(Rule{Category: "traffic", Strength: 100}, start)
	if got := one.Score(start); got >= 50 {
		t.Errorf("a new network and more traffic alone reach %d", got)
	}
}

func TestDuplicatesAndLateEvents(t *testing.T) {
	w := newWorld(t)
	e := events.Event{EventID: uuid.New(), TenantID: ptr(tenant), OccurredAt: start, EventType: "AUTHORIZATION_FAILURE", Action: "BLOCKED",
		ReasonCode: "OBJECT_NOT_OWNED", PrincipalKind: ptr("user"), PrincipalID: ptr("eve"), HTTPMethod: "GET", Path: "/1", Route: ptr("/{id}")}
	for range 50 {
		w.see(e)
	}
	w.only()
	// An attack during an outage arrives after newer events.
	for _, at := range []time.Duration{40 * time.Minute, 0, time.Minute, 2 * time.Minute} {
		w.send(at, "user:late", "198.51.100.7", "OBJECT_NOT_OWNED", "/accounts/"+at.String())
	}
	w.only("object_enumeration late")
	// Two gateways deliver in a different order. In none may the third be missed.
	for n, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		who := fmt.Sprint("mixed-", n)
		for _, i := range order {
			w.send(time.Duration(i)*time.Second, "user:"+who, "198.51.100.7", "OBJECT_NOT_OWNED", fmt.Sprint("/accounts/", i))
		}
		w.only("object_enumeration " + who)
	}
	// Too far apart for one window, in any order.
	for _, at := range []time.Duration{20 * time.Minute, 0, 10 * time.Minute} {
		w.send(at, "user:slow", "198.51.100.7", "OBJECT_NOT_OWNED", "/accounts/"+at.String())
	}
	w.only()
}

func TestSettings(t *testing.T) {
	w := newWorld(t)
	w.Settings = Settings{
		Off: map[[2]string]bool{{tenant, "function_abuse"}: true}, Threshold: map[[2]string]int{{tenant, "object_denials"}: 2},
		Suppressed: map[Suppression]time.Time{{Entity{tenant, "user", "tester"}, "object_denials"}: start.Add(time.Hour)},
		Deprecated: map[[2]string]bool{{tenant, "GET /accounts/{id}"}: true},
	}
	for i := range 20 {
		w.send(time.Duration(i)*time.Second, "user:eve", "198.51.100.7", "ROLE_REQUIRED", "/admin")
	}
	for range 2 {
		w.send(time.Minute, "user:eve", "198.51.100.7", "OBJECT_NOT_OWNED", "/accounts/1")
		w.send(time.Minute, "user:tester", "198.51.100.7", "OBJECT_NOT_OWNED", "/accounts/1")
	}
	w.only("object_denials eve", "deprecated_endpoint GET /accounts/{id}")
	if w.score("user", "tester", time.Minute) != 0 {
		t.Error("a suppressed finding raised the risk")
	}
	for range 2 {
		w.send(2*time.Hour, "user:tester", "198.51.100.7", "OBJECT_NOT_OWNED", "/accounts/1")
	}
	if w.fired["object_denials tester"] == 0 {
		t.Error("the suppression did not end")
	}
}

func TestNewNetworkForAnAPIKey(t *testing.T) {
	w := newWorld(t)
	for i := range 150 {
		w.send(time.Duration(i)*time.Second, "api_key:k", "198.51.100.7", "ALLOWED", "/accounts/1")
	}
	for i := range 4 { // clumsy, but from where it always comes
		w.send(time.Hour, "api_key:k", "198.51.100.9", "BODY_SCHEMA_INVALID", fmt.Sprint("/", i))
	}
	for range 50 { // new network, behaving well
		w.send(time.Hour, "api_key:k", "203.0.113.5", "ALLOWED", "/accounts/1")
	}
	w.only()
	for range 3 {
		w.send(time.Hour, "api_key:k", "203.0.113.5", "ROLE_REQUIRED", "/admin")
	}
	w.only("key_from_new_network k")
}

func TestVolume(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	w := newWorld(t)
	busy := func(who string, from, intervals, around int) {
		for i := range intervals {
			n := around + random.IntN(around/2+1)
			for j := range n {
				w.send(time.Duration(from+i)*bucket+time.Duration(j)*bucket/time.Duration(n), who, "198.51.100.7", "ALLOWED", "/accounts/1")
			}
		}
	}
	busy("user:steady", 0, 40, 8)
	busy("api_key:batch", 0, 40, 400) // always busy, and that is normal for it
	busy("user:steady", 40, 2, 40)    // a busy morning, below what counts
	w.only()
	busy("user:steady", 43, 1, 450) // the example in the specification
	w.only("unusual_volume steady")
	// Without habits of its own, an identity is compared with others.
	busy("user:new", 44, 1, 450)
	w.only("unusual_volume new")
	if got := w.score("user", "new", 45*bucket); got >= 30 {
		t.Errorf("volume alone gives risk %d", got)
	}
}

func TestBaselineLearnsSlowly(t *testing.T) {
	var b Baseline
	for i := range 100 {
		b.learn(10, start.Add(time.Duration(i)*bucket), true)
	}
	for i := range 12 { // one hour of attack
		b.learn(5000, start.Add(time.Duration(100+i)*bucket), true)
	}
	if odd, _ := b.unusual(5000, start.Add(time.Hour*24)); !odd {
		t.Error("an hour of attack became normal: ", b.All)
	}
	// Two Mondays at nine teach that Monday at nine is busy.
	var weekly Baseline
	for week := range 2 {
		for i := range 2016 {
			at := start.Add(time.Duration(week)*7*24*time.Hour + time.Duration(i)*bucket)
			n := 10.0
			if slot(at) == slot(start) {
				n = 3000
			}
			weekly.learn(n, at, true)
		}
	}
	monday := start.Add(14 * 24 * time.Hour)
	if odd, why := weekly.unusual(3200, monday); odd {
		t.Error("a normal Monday is unusual: ", why)
	}
	if odd, _ := weekly.unusual(3200, monday.Add(12*time.Hour)); !odd {
		t.Error("the same traffic at night is normal")
	}
}

func BenchmarkObserve(b *testing.B) {
	rules, err := Rules()
	if err != nil {
		b.Fatal(err)
	}
	g := NewEngine(rules)
	reasons := []string{"ALLOWED", "ALLOWED", "ALLOWED", "OBJECT_NOT_OWNED", "BODY_SCHEMA_INVALID"}
	for i := range b.N {
		reason, who, ip := reasons[i%len(reasons)], fmt.Sprint("u", i%5000), "198.51.100.7"
		g.Observe(events.Event{EventID: uuid.New(), TenantID: ptr(tenant), OccurredAt: start.Add(time.Duration(i) * time.Millisecond),
			EventType: types[reason], Action: "BLOCKED", ReasonCode: reason, SourceIP: &ip, PrincipalKind: ptr("user"), PrincipalID: &who,
			HTTPMethod: "GET", Path: fmt.Sprint("/accounts/", i), Route: ptr("/accounts/{id}")}, true)
	}
}

func TestModelSignalCannotDecideAlone(t *testing.T) {
	g := newWorld(t)
	who := Entity{tenant, "user", "u-model"}
	g.ModelSignal(who, "random_forest", 1.0, start)
	if got := score(g.Risk(who), start); got != 10 {
		t.Fatalf("a certain model alone scores %d, want 10", got)
	}
	if s := g.Risk(who).Categories[ModelCategory]; s.Rule != "model:random_forest" {
		t.Errorf("the score does not name the model: %+v", s)
	}
	// Supporting a rule's finding, it adds its share.
	g.state(who).risk.apply(Rule{ID: "function_abuse", Category: "authorization", Strength: 90, Floor: 70}, start)
	if got := score(g.Risk(who), start); got != 70 {
		t.Errorf("with a finding: %d, want the floor of 70 (32.5 weighted, below it)", got)
	}
	g.ModelSignal(who, "random_forest", 7, start) // out of range: counted as 1
	if s := g.Risk(who).Categories[ModelCategory]; s.Value != 100 {
		t.Errorf("strength %v", s.Value)
	}

	// A person's reset also forgets what a model said before it.
	other := Entity{tenant, "user", "u-reset"}
	g.Settings.Reset = map[Entity]time.Time{other: start}
	g.ModelSignal(other, "random_forest", 1, start)
	if got := score(g.Risk(other), start); got != 0 {
		t.Errorf("a signal from before a reset counted: %d", got)
	}
	g.ModelSignal(Entity{tenant, "endpoint", "GET /x"}, "random_forest", 1, start)
	if _, ok := g.states.Get(Entity{tenant, "endpoint", "GET /x"}); ok {
		t.Error("an endpoint got a risk score")
	}
}

func score(r Risk, at time.Time) int { return r.Score(at) }
