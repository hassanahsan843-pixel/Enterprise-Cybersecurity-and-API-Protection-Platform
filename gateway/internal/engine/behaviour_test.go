package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/flow"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

type fakeRisks struct {
	scores map[string]risk.Score // by kind and ID
	err    error
}

func (f *fakeRisks) Current(_ context.Context, e risk.Entity) (risk.Score, error) {
	if e.Tenant != "a" {
		return risk.Score{}, errors.New("wrong tenant")
	}
	return f.scores[e.Kind+":"+e.ID], f.err
}

type fakeFlows struct {
	asked  [][]flow.Check
	broken []int
	done   []string
	err    error
}

func (f *fakeFlows) Reserve(_ context.Context, c []flow.Check) ([]int, error) {
	f.asked = append(f.asked, c)
	return f.broken, f.err
}

func (f *fakeFlows) Done(_ context.Context, key string, _ time.Duration) error {
	f.done = append(f.done, key)
	return f.err
}

func (w *world) login(claims map[string]any) []string {
	w.t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: w.key}, (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "1"))
	if err != nil {
		w.t.Fatal(err)
	}
	all := map[string]any{"iss": w.issuer + "/a", "aud": "api", "sub": "someone", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
		"roles": []string{"user"}, "ids": []string{"a1"}}
	for k, v := range claims {
		all[k] = v
	}
	s, err := jwt.Signed(signer).Claims(all).Serialize()
	if err != nil {
		w.t.Fatal(err)
	}
	return []string{"Authorization", "Bearer " + s}
}

func with(policies string, more ...string) string {
	return strings.TrimSuffix(policies, "]") + "," + strings.Join(more, ",") + "]"
}

const riskRule = `{"id":"risk","definition":{"type":"risk","mode":"enforce","match":{"path":"/*"},"challenge_at":50,"block_at":70,"acr_values":["mfa","hardware"]}}`

func TestRiskPolicy(t *testing.T) {
	w := newWorld(t)
	risks := &fakeRisks{}
	w.engine.Risks = risks
	if err := w.load(w.tenant("a", with(standardPolicies, riskRule))); err != nil {
		t.Fatal(err)
	}
	found := time.Now().Add(-5 * time.Minute)
	user, key := w.login(nil), []string{"X-Api-Key", apiKey("k1", "right")}
	for _, c := range []struct {
		name    string
		score   int
		path    string
		headers []string
		want    string
	}{
		{"no risk", 0, "/accounts/a1", user, "ALLOWED"},
		{"no risk gives no access", 0, "/accounts/a2", user, "OBJECT_NOT_OWNED"},
		{"just below", 49, "/accounts/a1", user, "ALLOWED"},
		{"challenge", 50, "/accounts/a1", user, "RISK_CHALLENGE"},
		{"block", 70, "/accounts/a1", user, "RISK_BLOCKED"},
		{"strong login after the finding", 69, "/accounts/a1", w.login(map[string]any{"acr": "mfa", "auth_time": time.Now().Unix()}), "ALLOWED"},
		{"it does not undo a denial", 69, "/accounts/a2", w.login(map[string]any{"acr": "mfa", "auth_time": time.Now().Unix()}), "OBJECT_NOT_OWNED"},
		{"it does not undo a block", 70, "/accounts/a1", w.login(map[string]any{"acr": "mfa", "auth_time": time.Now().Unix()}), "RISK_BLOCKED"},
		{"strong login before the finding", 60, "/accounts/a1", w.login(map[string]any{"acr": "mfa", "auth_time": found.Add(-time.Second).Unix()}), "RISK_CHALLENGE"},
		{"in the same second", 60, "/accounts/a1", w.login(map[string]any{"acr": "mfa", "auth_time": found.Unix()}), "RISK_CHALLENGE"},
		{"new but weak login", 60, "/accounts/a1", w.login(map[string]any{"acr": "password", "auth_time": time.Now().Unix()}), "RISK_CHALLENGE"},
		{"strong login of unknown age", 60, "/accounts/a1", w.login(map[string]any{"acr": "mfa"}), "RISK_CHALLENGE"},
		{"age as text", 60, "/accounts/a1", w.login(map[string]any{"acr": "mfa", "auth_time": "9999999999"}), "RISK_CHALLENGE"},
		{"an API key cannot log in again", 50, "/accounts/a1", key, "RISK_BLOCKED"},
		{"anonymous", 100, "/open", nil, "ALLOWED"},
		{"a role that is missing is still the reason", 100, "/accounts/mine", user, "ROLE_REQUIRED"},
	} {
		s := risk.Score{Value: c.score, At: time.Now(), Since: found}
		risks.scores = map[string]risk.Score{"user:someone": s, "api_key:cred": s, "ip:198.51.100.7": {Value: 100, At: time.Now()}}
		got, r := w.do("GET", c.path, "", c.headers...)
		if got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
		if got == "RISK_CHALLENGE" && (r.StepUp.MaxAge < 299*time.Second || r.StepUp.MaxAge > 302*time.Second || len(r.StepUp.ACR) != 2) {
			t.Errorf("%s: %+v", c.name, r.StepUp)
		}
	}
	// The address alone has risk: 100 on the address must not touch this user.
	risks.scores = map[string]risk.Score{"ip:198.51.100.7": {Value: 100, At: time.Now()}}
	if got, _ := w.do("GET", "/accounts/a1", "", user...); got != "ALLOWED" {
		t.Error("a user is refused because of the address: ", got)
	}
	// Scores fade without anyone doing anything.
	risks.scores = map[string]risk.Score{"user:someone": {Value: 85, At: time.Now().Add(-risk.HalfLife), Since: found}}
	if got, _ := w.do("GET", "/accounts/a1", "", user...); got != "ALLOWED" {
		t.Error("an old score still counts: ", got)
	}

	risks.err = errors.New("redis is down")
	if got, _ := w.do("GET", "/accounts/a1", "", user...); got != "ALLOWED" {
		t.Error("standard route without scores: ", got)
	}
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "RISK_UNAVAILABLE" {
		t.Error("critical route without scores: ", got)
	}
}

func TestRiskPolicyThatWatches(t *testing.T) {
	w := newWorld(t)
	risks := &fakeRisks{scores: map[string]risk.Score{"user:someone": {Value: 90, At: time.Now()}}}
	w.engine.Risks = risks
	if err := w.load(w.tenant("a", with(standardPolicies, strings.Replace(riskRule, "enforce", "monitor", 1)))); err != nil {
		t.Fatal(err)
	}
	got, r := w.do("GET", "/accounts/a1", "", w.login(nil)...)
	if got != "ALLOWED" || len(r.Monitored) != 1 || r.Monitored[0] != (Monitored{"RISK_BLOCKED", "risk"}) {
		t.Error(got, r.Monitored)
	}
	risks.err = errors.New("redis is down")
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, w.login(nil)...); got != "ALLOWED" {
		t.Error("a policy that only watches refused a request: ", got)
	}
}

func TestFlowPolicies(t *testing.T) {
	w := newWorld(t)
	flows := &fakeFlows{}
	w.engine.Flows = flows
	payees := `{"id":"payees","definition":{"type":"flow","mode":"enforce","match":{"path":"/pay"},"window_seconds":600,"distinct":{"body":"from","limit":3}}}`
	first := `{"id":"first","definition":{"type":"flow","mode":"monitor","match":{"path":"/pay"},"window_seconds":60,"after":{"path":"/search","methods":["GET"]}}}`
	if err := w.load(w.tenant("a", with(standardPolicies, payees, first))); err != nil {
		t.Fatal(err)
	}
	user := w.login(nil)
	if got, _ := w.do("POST", "/pay", `{"from":"a2"}`, user...); got != "OBJECT_NOT_OWNED" || len(flows.asked) != 0 {
		t.Error("a refused request was counted: ", got, flows.asked)
	}
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "ALLOWED" || len(flows.asked) != 1 {
		t.Fatal(got, flows.asked)
	}
	c := flows.asked[0]
	if len(c) != 2 || c[0].Value != "a1" || c[0].Kind != flow.Distinct || c[0].Limit != 3 || c[0].Monitor || c[1].Kind != flow.After || !c[1].Monitor {
		t.Errorf("asked %+v", c)
	}
	flows.broken = []int{1}
	if got, r := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "ALLOWED" || len(r.Monitored) != 1 || r.Monitored[0].Reason != "FLOW_STEP_MISSING" {
		t.Error("monitored step: ", got, r.Monitored)
	}
	flows.broken = []int{0, 1}
	if got, r := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "FLOW_LIMIT_EXCEEDED" || r.PolicyID != "payees" {
		t.Error(got, r.PolicyID)
	}
	flows.err = errors.New("redis is down")
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "FLOW_UNAVAILABLE" {
		t.Error("without the counter: ", got)
	}

	flows.err = nil
	_, step := w.do("GET", "/search", "", user...)
	w.engine.Succeeded(context.Background(), step)
	if len(flows.done) != 1 || flows.done[0] != c[1].Key {
		t.Errorf("the step was remembered as %v, but asked for as %q", flows.done, c[1].Key)
	}
	_, other := w.do("GET", "/accounts/a1", "", user...)
	w.engine.Succeeded(context.Background(), other)
	if len(flows.done) != 1 {
		t.Error("another request counts as the step")
	}
}

func TestTotalReadsTheAmount(t *testing.T) {
	w := newWorld(t)
	flows := &fakeFlows{}
	w.engine.Flows = flows
	spec := w.tenant("a", `[{"id":"pay","definition":{"type":"authorization","mode":"enforce","match":{"path":"/pay"},"roles":["user"]}},
		{"id":"sum","definition":{"type":"flow","mode":"enforce","match":{"path":"/pay"},"window_seconds":600,"total":{"body":"amount","limit":100}}}]`)
	spec.APIs[0].Document = json.RawMessage(strings.ReplaceAll(strings.Replace(document, `"from":{"type":"string"}`, `"from":{"type":"string"},"amount":{"type":"number"}`, 1),
		`"required":["from"]`, `"required":["amount"]`))
	if err := w.load(spec); err != nil {
		t.Fatal(err)
	}
	user := w.login(nil)
	for body, want := range map[string]float64{`{"amount":12.5}`: 12.5, `{"amount":1e2}`: 100, `{"amount":-500}`: 0} {
		flows.asked = nil
		if got, _ := w.do("POST", "/pay", body, user...); got != "ALLOWED" || flows.asked[0][0].Amount != want {
			t.Errorf("%s: %s, %+v", body, got, flows.asked)
		}
	}
	for _, body := range []string{`{"amount":1e999}`, `{"amount":"5"}`, `{"amount":null}`, `{}`} {
		flows.asked = nil
		if got, _ := w.do("POST", "/pay", body, user...); got == "ALLOWED" || flows.asked != nil {
			t.Errorf("%s: %s", body, got)
		}
	}
}

// A rule that could be avoided must not load at all.
func TestPoliciesThatDoNotFit(t *testing.T) {
	w := newWorld(t)
	flowOn := func(rest string) string {
		return `{"id":"x","definition":{"type":"flow","mode":"enforce","match":{"path":"/pay"},"window_seconds":60,` + rest + `}}`
	}
	riskWith := func(rest string) string {
		return `{"id":"x","definition":{"type":"risk","mode":"enforce","match":{"path":"/*"},` + rest + `}}`
	}
	for _, bad := range []string{
		flowOn(`"distinct":{"body":"note","limit":3}`), flowOn(`"total":{"body":"from","limit":3}`), flowOn(`"distinct":{"body":"from","limit":0}`),
		flowOn(`"after":{"path":"/nowhere"}`), flowOn(`"after":{"path":"/open"},"distinct":{"body":"from","limit":3}`), flowOn(`"by":"ip"`),
		riskWith(`"block_at":20`), riskWith(`"block_at":101`), riskWith(`"challenge_at":60`), riskWith(`"by":"ip"`),
		riskWith(`"challenge_at":60,"acr_values":["a\" x=\""]`),
	} {
		if err := w.load(w.tenant("a", with(standardPolicies, bad))); err == nil {
			t.Error("accepted: ", bad)
		}
	}
}
