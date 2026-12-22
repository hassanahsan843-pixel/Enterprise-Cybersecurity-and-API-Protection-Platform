package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/auth"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
)

const document = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{
"/open":{"get":{"responses":{"200":{"description":"ok"}}}},
"/bare":{"get":{"responses":{"200":{"description":"ok"}}}},
"/search":{"get":{"parameters":[{"name":"page","in":"query","schema":{"type":"integer","minimum":1}}],"responses":{"200":{"description":"ok"}}}},
"/accounts/mine":{"get":{"responses":{"200":{"description":"ok"}}}},
"/accounts/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string","pattern":"^a[0-9]+$"}}],"responses":{"200":{"description":"ok"}}}},
"/pay":{"post":{"requestBody":{"required":true,"content":{"application/json":{"schema":{"type":"object","required":["from"],
 "properties":{"from":{"type":"string"},"note":{"type":"object","properties":{"text":{"type":"string"}}}}}}}},"responses":{"201":{"description":"ok"}}}}}}`

const standardPolicies = `[
{"id":"open","definition":{"type":"authorization","mode":"enforce","match":{"path":"/open"},"public":true}},
{"id":"search","definition":{"type":"authorization","mode":"enforce","match":{"path":"/search"},"roles":["user"]}},
{"id":"mine","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/mine"},"roles":["auditor"]}},
{"id":"own","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/{id}"},"roles":["user"],"bind":[{"param":"id","claim":"ids"}]}},
{"id":"audit","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/{id}"},"roles":["auditor"]}},
{"id":"pay","definition":{"type":"authorization","mode":"enforce","match":{"path":"/pay"},"roles":["user"],"bind":[{"body":"from","claim":"ids"}]}},
{"id":"limit","definition":{"type":"rate_limit","mode":"enforce","match":{"path":"/pay"},"requests":5,"window_seconds":60,"by":"identity"}},
{"id":"limit-search","definition":{"type":"rate_limit","mode":"enforce","match":{"path":"/search"},"requests":4,"window_seconds":3600,"by":"identity"}}]`

func apiKey(id, secret string) string { return "aegis_live_" + id + "_" + secret }

type fakeLimiter struct {
	*ratelimit.Limiter
	wait time.Duration
	err  error
}

func (f *fakeLimiter) Allow(context.Context, string, int, time.Duration) (time.Duration, error) {
	return f.wait, f.err
}

type world struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	issuer  string
	engine  *Engine
	limiter *fakeLimiter
	pepper  []byte
	life    time.Duration
}

func (w *world) tenant(id, policies string) policy.TenantSpec {
	s := policy.TenantSpec{
		ID: id, Slug: id, Hosts: []string{id + ".test"},
		Issuers:   []policy.Issuer{{Issuer: w.issuer + "/" + id, Audience: "api", JWKSURL: w.issuer}},
		Upstreams: []policy.Upstream{{Name: id + "-bank", Host: id, Port: 80}},
		APIs: []policy.APISpec{{ID: id + "-api", Name: "bank", Upstream: id + "-bank", Document: json.RawMessage(document),
			Classes: map[string]string{"POST /pay": "critical"}}},
		Credentials: []policy.Credential{{ID: "cred", KeyID: "k1", SecretHash: auth.HashKey(w.pepper, apiKey("k1", "right")), Roles: []string{"auditor"}}},
	}
	if err := json.Unmarshal([]byte(policies), &s.Policies); err != nil {
		w.t.Fatal(err)
	}
	return s
}

func (w *world) load(tenants ...policy.TenantSpec) error {
	var prev *policy.Snapshot
	if w.engine.Snapshot != nil {
		prev = w.engine.Snapshot()
	}
	snap, err := policy.Compile(&policy.Bundle{Tenants: tenants}, prev)
	w.engine.Snapshot = func() *policy.Snapshot { return snap }
	return err
}

func trusting(server *httptest.Server) *tls.Config {
	return server.Client().Transport.(*http.Transport).TLSClientConfig
}

func newWorld(t *testing.T) *world {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "1", Use: "sig", Algorithm: "ES256"}}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(rw).Encode(set) }))
	t.Cleanup(server.Close)
	w := &world{t: t, key: key, issuer: server.URL, limiter: &fakeLimiter{Limiter: ratelimit.New(nil)}, pepper: []byte("pepper"), life: time.Hour}
	w.engine = &Engine{Verifier: auth.NewVerifier(auth.NewKeys(trusting(server)), w.pepper), Limiter: w.limiter,
		Flood: ratelimit.NewLocal(), FloodRate: 1000, FloodBurst: 1000}
	if err := w.load(w.tenant("a", standardPolicies), w.tenant("b", standardPolicies)); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *world) token(tenant string, roles []string, ids ...string) string {
	opts := (&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", "1")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: w.key}, opts)
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := jwt.Signed(signer).Claims(map[string]any{
		"iss": w.issuer + "/" + tenant, "aud": "api", "sub": "someone", "exp": time.Now().Add(w.life).Unix(), "iat": time.Now().Unix(),
		"jti": "token-1", "sid": "session-1", "roles": roles, "ids": ids,
	}).Serialize()
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

// do runs the whole pipeline. Headers come in pairs.
func (w *world) do(method, path, body string, headers ...string) (string, *Request) {
	r := &Request{Method: method, RawPath: path, Host: "a.test", Header: http.Header{}, IP: netip.MustParseAddr("198.51.100.7"), HasBody: body != ""}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Content-Length", strconv.Itoa(len(body)))
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			r.Host = headers[i+1]
		} else {
			r.Header.Set(headers[i], headers[i+1])
		}
	}
	reason, needBody := w.engine.Headers(context.Background(), r)
	if needBody {
		reason = w.engine.Body(context.Background(), r, []byte(body))
	}
	return reason, r
}

func TestDecisions(t *testing.T) {
	w := newWorld(t)
	user := []string{"Authorization", "Bearer " + w.token("a", []string{"user"}, "a1", "a3")}
	auditor := []string{"Authorization", "Bearer " + w.token("a", []string{"auditor"})}
	nobody := []string{"Authorization", "Bearer " + w.token("a", nil, "a1")}
	foreign := []string{"Authorization", "Bearer " + w.token("b", []string{"user"}, "a1")}
	with := func(h []string, more ...string) []string { return append(append([]string{}, h...), more...) }

	for _, c := range []struct {
		name, method, path, body string
		headers                  []string
		want                     string
	}{
		{"public", "GET", "/open", "", nil, "ALLOWED"},
		{"public route still checks a token that is sent", "GET", "/open", "", []string{"Authorization", "Bearer junk"}, "TOKEN_INVALID"},
		{"documented but without policy", "GET", "/bare", "", user, "NO_POLICY"},
		{"unknown host", "GET", "/open", "", []string{"Host", "evil.test"}, "UNKNOWN_HOST"},
		{"host with port, case and final dot", "GET", "/open", "", []string{"Host", "A.TEST.:8080"}, "ALLOWED"},
		{"own object", "GET", "/accounts/a1", "", user, "ALLOWED"},
		{"other object", "GET", "/accounts/a2", "", user, "OBJECT_NOT_OWNED"},
		{"second grant covers it", "GET", "/accounts/a2", "", auditor, "ALLOWED"},
		{"no role, though the claim matches", "GET", "/accounts/a1", "", nobody, "ROLE_REQUIRED"},
		{"literal route wins over parameter", "GET", "/accounts/mine", "", user, "ROLE_REQUIRED"},
		{"trailing slash is another path", "GET", "/accounts/a1/", "", user, "UNKNOWN_ENDPOINT"},
		{"path case matters", "GET", "/Accounts/a1", "", user, "UNKNOWN_ENDPOINT"},
		{"HEAD is not silently GET", "HEAD", "/accounts/a1", "", user, "METHOD_NOT_ALLOWED"},
		{"foreign token", "GET", "/accounts/a1", "", foreign, "CROSS_TENANT_TOKEN"},
		{"basic auth", "GET", "/accounts/a1", "", []string{"Authorization", "Basic eA=="}, "TOKEN_INVALID"},
		{"two credentials", "GET", "/accounts/a1", "", with(user, "X-Api-Key", "x"), "CREDENTIALS_AMBIGUOUS"},
		{"API key", "GET", "/accounts/a2", "", []string{"X-Api-Key", apiKey("k1", "right")}, "ALLOWED"},
		{"API key, wrong secret", "GET", "/accounts/a2", "", []string{"X-Api-Key", apiKey("k1", "wrong")}, "API_KEY_INVALID"},
		{"API key, unknown ID", "GET", "/accounts/a2", "", []string{"X-Api-Key", apiKey("k2", "right")}, "API_KEY_INVALID"},
		{"API key has no claims to match", "POST", "/pay", `{"from":"a1"}`, []string{"X-Api-Key", apiKey("k1", "right")}, "ROLE_REQUIRED"},
		{"good query", "GET", "/search?page=2", "", user, "ALLOWED"},
		{"bad query", "GET", "/search?page=0", "", user, "PARAMETER_INVALID"},
		{"repeated query", "GET", "/search?page=1&page=2", "", user, "PARAMETER_INVALID"},
		{"unknown query", "GET", "/search?x=1", "", user, "PARAMETER_UNDECLARED"},
		{"pay from own", "POST", "/pay", `{"from":"a3"}`, user, "ALLOWED"},
		{"pay from other", "POST", "/pay", `{"from":"a2"}`, user, "OBJECT_NOT_OWNED"},
		{"no body", "POST", "/pay", "", user, "BODY_MISSING"},
		{"field missing", "POST", "/pay", `{}`, user, "BODY_SCHEMA_INVALID"},
		{"wrong type", "POST", "/pay", `{"from":["a1"]}`, user, "BODY_SCHEMA_INVALID"},
		{"undeclared field", "POST", "/pay", `{"from":"a1","admin":true}`, user, "BODY_PROPERTY_UNDECLARED"},
		{"undeclared nested field", "POST", "/pay", `{"from":"a1","note":{"admin":true}}`, user, "BODY_PROPERTY_UNDECLARED"},
		{"compressed", "POST", "/pay", `{"from":"a1"}`, with(user, "Content-Encoding", "gzip"), "BODY_ENCODED"},
		{"form body", "POST", "/pay", `from=a1`, with(user, "Content-Type", "application/x-www-form-urlencoded"), "BODY_TYPE_UNSUPPORTED"},
		{"other charset", "POST", "/pay", `{"from":"a1"}`, with(user, "Content-Type", "application/json; charset=utf-7"), "BODY_TYPE_UNSUPPORTED"},
		{"length missing", "POST", "/pay", `{"from":"a1"}`, with(user, "Content-Length", ""), "BODY_LENGTH_REQUIRED"},
		{"length too large", "POST", "/pay", `{"from":"a1"}`, with(user, "Content-Length", "65537"), "BODY_TOO_LARGE"},
	} {
		if got, _ := w.do(c.method, c.path, c.body, c.headers...); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

// A token verified for one tenant is cached. It must not be a hit for another.
func TestTokenCacheIsPerTenant(t *testing.T) {
	w := newWorld(t)
	token := "Bearer " + w.token("a", []string{"user"}, "a1")
	for range 2 {
		if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", token); got != "ALLOWED" {
			t.Fatal(got)
		}
		if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", token, "Host", "b.test"); got != "CROSS_TENANT_TOKEN" {
			t.Fatalf("tenant b answered %s", got)
		}
	}
}

func TestLimiter(t *testing.T) {
	w := newWorld(t)
	user := []string{"Authorization", "Bearer " + w.token("a", []string{"user"}, "a1")}
	w.limiter.wait = 3 * time.Second
	if got, r := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "RATE_LIMITED" || r.RetryAfter != 3*time.Second || r.PolicyID != "limit" {
		t.Errorf("got %s, retry %v, policy %s", got, r.RetryAfter, r.PolicyID)
	}
	w.limiter.wait, w.limiter.err = 0, errors.New("redis is down")
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "LIMITER_UNAVAILABLE" {
		t.Errorf("critical route without Redis: %s", got)
	}
	var got []string
	for range 3 {
		reason, _ := w.do("GET", "/search", "", user...)
		got = append(got, reason)
	}
	if got[0] != "ALLOWED" || got[1] != "ALLOWED" || got[2] != "RATE_LIMITED" {
		t.Errorf("standard route without Redis: %v, want half of 4 allowed", got)
	}
}

func TestIPRules(t *testing.T) {
	rule := func(effect, mode, cidr string) string {
		return `[{"id":"open","definition":{"type":"authorization","mode":"enforce","match":{"path":"/open"},"public":true}},
		{"id":"ip","definition":{"type":"ip","mode":"` + mode + `","match":{"path":"/*"},"effect":"` + effect + `","cidrs":["` + cidr + `"]}}]`
	}
	for _, c := range []struct{ effect, mode, cidr, want string }{
		{"deny", "enforce", "198.51.100.0/24", "IP_BLOCKED"},
		{"deny", "enforce", "203.0.113.0/24", "ALLOWED"},
		{"allow_only", "enforce", "198.51.100.0/24", "ALLOWED"},
		{"allow_only", "enforce", "203.0.113.0/24", "IP_BLOCKED"},
		{"deny", "monitor", "198.51.100.0/24", "ALLOWED"},
	} {
		w := newWorld(t)
		if err := w.load(w.tenant("a", rule(c.effect, c.mode, c.cidr))); err != nil {
			t.Fatal(err)
		}
		got, r := w.do("GET", "/open", "")
		if got != c.want || (c.mode == "monitor") != (len(r.Monitored) == 1) {
			t.Errorf("%+v: got %s, monitored %v", c, got, r.Monitored)
		}
	}
}

// Broken configuration must never open access, and must not delay revocation.
func TestBrokenConfiguration(t *testing.T) {
	key := apiKey("k1", "right")
	for name, broken := range map[string]string{
		"unknown type":            `[{"id":"x","definition":{"type":"allow_everything","mode":"enforce","match":{"path":"/*"}}}]`,
		"monitored permission":    `[{"id":"x","definition":{"type":"authorization","mode":"monitor","match":{"path":"/open"},"public":true}}]`,
		"neither role nor public": `[{"id":"x","definition":{"type":"authorization","mode":"enforce","match":{"path":"/bare"}}}]`,
		"bind to no parameter":    `[{"id":"x","definition":{"type":"authorization","mode":"enforce","match":{"path":"/search"},"roles":["user"],"bind":[{"param":"id","claim":"ids"}]}}]`,
		"bad network":             `[{"id":"x","definition":{"type":"ip","mode":"enforce","match":{"path":"/*"},"effect":"deny","cidrs":["10.0.0.0/33"]}}]`,
	} {
		w := newWorld(t)
		if got, _ := w.do("GET", "/accounts/a2", "", "X-Api-Key", key); got != "ALLOWED" {
			t.Fatal(got)
		}
		spec := w.tenant("a", broken)
		spec.Credentials = nil // revoked in the same update
		if err := w.load(spec); err == nil {
			t.Errorf("%s: compiled", name)
		}
		if got, _ := w.do("GET", "/open", ""); got != "ALLOWED" {
			t.Errorf("%s: the previous policies were dropped: %s", name, got)
		}
		if got, _ := w.do("GET", "/accounts/a2", "", "X-Api-Key", key); got != "API_KEY_INVALID" {
			t.Errorf("%s: a revoked key still works: %s", name, got)
		}
		fresh := newWorld(t)
		fresh.engine.Snapshot = nil
		_ = fresh.load(fresh.tenant("a", broken))
		if got, _ := fresh.do("GET", "/open", ""); got != "UNKNOWN_HOST" {
			t.Errorf("%s: served without a valid configuration: %s", name, got)
		}
	}
}

func TestNoConfigurationMeansNoAccess(t *testing.T) {
	w := newWorld(t)
	w.engine.Snapshot = func() *policy.Snapshot { return nil }
	if got, _ := w.do("GET", "/open", ""); got != "NOT_READY" {
		t.Error(got)
	}
}

func TestFlood(t *testing.T) {
	w := newWorld(t)
	w.engine.FloodRate, w.engine.FloodBurst = 0.001, 3
	var last string
	for range 4 {
		last, _ = w.do("GET", "/open", "")
	}
	if last != "FLOOD" {
		t.Error(last)
	}
}

func TestUnknownReasonIsAnError(t *testing.T) {
	if VerdictFor("SOMETHING_NEW").Status != 500 {
		t.Error("an unknown reason must not look like success")
	}
}

func TestRevocation(t *testing.T) {
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		r    policy.Revocation
		want string
	}{
		"token":                   {policy.Revocation{Kind: "token", Value: "token-1", At: now}, "TOKEN_REVOKED"},
		"session":                 {policy.Revocation{Kind: "session", Value: "session-1", At: now}, "TOKEN_REVOKED"},
		"user":                    {policy.Revocation{Kind: "subject", Value: "someone", At: now + 1}, "TOKEN_REVOKED"},
		"user, before the login":  {policy.Revocation{Kind: "subject", Value: "someone", At: now - 60}, "ALLOWED"},
		"other token":             {policy.Revocation{Kind: "token", Value: "token-2", At: now}, "ALLOWED"},
		"right value, other kind": {policy.Revocation{Kind: "session", Value: "token-1", At: now}, "ALLOWED"},
	} {
		w := newWorld(t)
		bearer := "Bearer " + w.token("a", []string{"user"}, "a1")
		// Use it once, so it is in the cache when the revocation arrives.
		if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", bearer); got != "ALLOWED" {
			t.Fatal(got)
		}
		spec := w.tenant("a", standardPolicies)
		spec.Revocations = []policy.Revocation{c.r}
		if err := w.load(spec); err != nil {
			t.Fatal(err)
		}
		if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", bearer); got != c.want {
			t.Errorf("%s: got %s, want %s", name, got, c.want)
		}
	}
}

// Revocations are kept for about a day, so no token may live longer.
func TestLongLivedTokensAreRefused(t *testing.T) {
	w := newWorld(t)
	w.life = 25 * time.Hour
	if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", "Bearer "+w.token("a", []string{"user"}, "a1")); got != "TOKEN_INVALID" {
		t.Error(got)
	}
}

func TestStalePoliciesCloseCriticalRoutes(t *testing.T) {
	w := newWorld(t)
	w.engine.Stale = func() bool { return true }
	user := []string{"Authorization", "Bearer " + w.token("a", []string{"user"}, "a1")}
	if got, _ := w.do("POST", "/pay", `{"from":"a1"}`, user...); got != "POLICY_STALE" {
		t.Errorf("critical: %s", got)
	}
	if got, _ := w.do("GET", "/accounts/a1", "", user...); got != "ALLOWED" {
		t.Errorf("standard: %s", got)
	}
}
