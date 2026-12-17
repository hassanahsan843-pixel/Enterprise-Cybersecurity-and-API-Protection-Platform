package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

type fakeOwners struct {
	owners map[string]string
	err    error
	asked  []string
}

func (f *fakeOwners) Owner(_ context.Context, t *policy.Tenant, _ *policy.Route, resource, id string) (string, error) {
	f.asked = append(f.asked, t.ID+"/"+resource+"/"+id)
	return f.owners[id], f.err
}

const lookupPolicies = `[
{"id":"own","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/{id}"},"roles":["user"],"bind":[{"param":"id","owner_of":"accounts","claim":"sub"}]}},
{"id":"pay","definition":{"type":"authorization","mode":"enforce","match":{"path":"/pay"},"roles":["user"],"bind":[{"body":"from","owner_of":"accounts","claim":"sub"}]}}]`

func (w *world) use(policies string) error { return w.load(w.tenant("a", policies)) }

func TestOwnerLookup(t *testing.T) {
	w := newWorld(t)
	f := &fakeOwners{owners: map[string]string{"a1": "someone", "a2": "another"}}
	w.engine.Owners = f
	if err := w.use(lookupPolicies); err != nil {
		t.Fatal(err)
	}
	user := []string{"Authorization", "Bearer " + w.token("a", []string{"user"})}
	for _, c := range []struct{ method, path, body, want, asked string }{
		{"GET", "/accounts/a1", "", "ALLOWED", "a/accounts/a1"},
		{"GET", "/accounts/a2", "", "OBJECT_NOT_OWNED", "a/accounts/a2"},
		{"GET", "/accounts/a9", "", "OBJECT_NOT_OWNED", "a/accounts/a9"}, // does not exist
		{"GET", "/accounts/x%22y", "", "PARAMETER_INVALID", ""},          // never reaches the backend
		{"POST", "/pay", `{"from":"a1"}`, "ALLOWED", "a/accounts/a1"},
		{"POST", "/pay", `{"from":"a2"}`, "OBJECT_NOT_OWNED", "a/accounts/a2"},
		{"POST", "/pay", `{"from":"a1","extra":1}`, "BODY_PROPERTY_UNDECLARED", ""},
	} {
		f.asked = nil
		if got, _ := w.do(c.method, c.path, c.body, user...); got != c.want || strings.Join(f.asked, " ") != c.asked {
			t.Errorf("%s %s %s: %s after asking %v", c.method, c.path, c.body, got, f.asked)
		}
	}
	f.asked = nil
	if got, _ := w.do("GET", "/accounts/a1", "", "Authorization", "Bearer "+w.token("a", []string{"other"})); got != "ROLE_REQUIRED" || f.asked != nil {
		t.Errorf("without the role: %s after asking %v", got, f.asked)
	}
	f.err = errors.New("backend is down")
	if got, _ := w.do("GET", "/accounts/a1", "", user...); got != "OWNER_UNAVAILABLE" {
		t.Errorf("a failed lookup gave %s", got)
	}
}

const replyPolicies = `[
{"id":"read","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/{id}"},"roles":["user"],"bind":[{"response":"owner","claim":"sub"}]}},
{"id":"all","definition":{"type":"authorization","mode":"enforce","match":{"path":"/accounts/{id}"},"roles":["auditor"]}},
{"id":"hide","definition":{"type":"response","mode":"enforce","match":{"path":"/*"},"fields":["secret"],"action":"remove","unless_roles":["auditor"]}},
{"id":"mask","definition":{"type":"response","mode":"enforce","match":{"path":"/*"},"fields":["Phone"],"action":"mask"}},
{"id":"watch","definition":{"type":"response","mode":"monitor","match":{"path":"/*"},"fields":["score"],"action":"remove"}}]`

func TestReply(t *testing.T) {
	w := newWorld(t)
	if err := w.use(replyPolicies); err != nil {
		t.Fatal(err)
	}
	ok := func(body string) Reply {
		return Reply{Status: 200, ContentType: "application/json; charset=utf-8", Body: []byte(body)}
	}
	for _, c := range []struct {
		name, role string
		in         Reply
		want, body string
	}{
		{"own object", "user", ok(`{"owner":"someone"}`), "ALLOWED", ""},
		{"foreign object", "user", ok(`{"owner":"another"}`), "OBJECT_NOT_OWNED", ""},
		{"no owner field", "user", ok(`{"id":"a1"}`), "OBJECT_NOT_OWNED", ""},
		{"owner is hidden deeper", "user", ok(`{"data":{"owner":"someone"}}`), "OBJECT_NOT_OWNED", ""},
		{"a list", "user", ok(`[{"owner":"someone"}]`), "OBJECT_NOT_OWNED", ""},
		{"two owners", "user", ok(`{"owner":"another","owner":"someone"}`), "RESPONSE_UNREADABLE", ""},
		{"missing object looks like a foreign one", "user", Reply{Status: 404}, "OBJECT_NOT_OWNED", ""},
		{"redirect", "user", Reply{Status: 302}, "OBJECT_NOT_OWNED", ""},
		{"not JSON", "user", Reply{Status: 200, ContentType: "text/html", Body: []byte("x")}, "RESPONSE_UNREADABLE", ""},
		{"compressed", "user", Reply{Status: 200, ContentType: "application/json", Encoding: "gzip", Body: []byte("x")}, "RESPONSE_UNREADABLE", ""},
		{"fields at any depth", "user", ok(`{"owner":"someone","secret":1,"list":[{"SECRET":2,"phone":"123","n":12345678901234567890}]}`),
			"ALLOWED", `{"list":[{"n":12345678901234567890,"phone":"***"}],"owner":"someone"}`},
		{"exempt role", "auditor", ok(`{"owner":"another","secret":1,"phone":"1"}`), "ALLOWED", `{"owner":"another","phone":"***","secret":1}`},
		{"errors are masked too", "auditor", Reply{Status: 400, ContentType: "application/problem+json", Body: []byte(`{"phone":"1"}`)}, "ALLOWED", `{"phone":"***"}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			reason, r := w.do("GET", "/accounts/a1", "", "Authorization", "Bearer "+w.token("a", []string{c.role}))
			if reason != "ALLOWED" || !r.InspectsReply() {
				t.Fatal("request: ", reason)
			}
			reason, body := w.engine.Reply(context.Background(), r, c.in)
			if reason != c.want || strings.TrimSpace(string(body)) != c.body {
				t.Errorf("got %s %s", reason, body)
			}
		})
	}
	_, r := w.do("GET", "/accounts/a1", "", "Authorization", "Bearer "+w.token("a", []string{"auditor"}))
	if reason, body := w.engine.Reply(context.Background(), r, ok(`{"score":7}`)); reason != "ALLOWED" || body != nil ||
		len(r.Monitored) != 1 || r.Monitored[0] != (Monitored{"FIELD_EXPOSED", "watch"}) {
		t.Errorf("monitor mode: %s %s %v", reason, body, r.Monitored)
	}
}

func TestRefusedConfiguration(t *testing.T) {
	policyFor := func(rest string) string {
		return `[{"id":"p","definition":{"type":"authorization","mode":"enforce",` + rest + `}}]`
	}
	w := newWorld(t)
	for name, p := range map[string]string{
		"reply check after a change":   policyFor(`"match":{"path":"/pay"},"roles":["user"],"bind":[{"response":"owner","claim":"sub"}]`),
		"owner of a reply":             policyFor(`"match":{"path":"/search"},"roles":["user"],"bind":[{"response":"x","owner_of":"y","claim":"sub"}]`),
		"two sources":                  policyFor(`"match":{"path":"/accounts/{id}"},"roles":["user"],"bind":[{"param":"id","response":"x","claim":"sub"}]`),
		"condition without a limit":    policyFor(`"match":{"path":"/search"},"roles":["user"],"when":[{"claim":"x"}]`),
		"public with a condition":      policyFor(`"match":{"path":"/search"},"public":true,"when":[{"claim":"x","one_of":["y"]}]`),
		"response without fields":      `[{"id":"p","definition":{"type":"response","mode":"enforce","match":{"path":"/*"},"action":"mask"}}]`,
		"response with unknown action": `[{"id":"p","definition":{"type":"response","mode":"enforce","match":{"path":"/*"},"fields":["x"],"action":"hide"}}]`,
	} {
		if err := w.use(p); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	// Another tenant's backend.
	spec := w.tenant("a", standardPolicies)
	spec.APIs[0].Upstream = "b-bank"
	if err := w.load(spec); err == nil {
		t.Error("an API may use a backend of another tenant")
	}
}

func TestReplay(t *testing.T) {
	w := newWorld(t)
	change := func(old, new string) policy.TenantSpec {
		if !strings.Contains(standardPolicies, old) {
			t.Fatal("nothing to replace: ", old)
		}
		return w.tenant("a", strings.Replace(standardPolicies, old, new, 1))
	}
	past := func(path, role string, n int) []Past {
		out := make([]Past, n)
		for i := range out {
			out[i] = Past{At: time.Unix(int64(1000+i), 0), Method: "GET", Path: path, IP: "198.51.100.7", Kind: "user", ID: "someone", Roles: []string{role}}
		}
		return out
	}
	noRoles := past("/search", "", 1)
	noRoles[0].Roles = nil
	for _, c := range []struct {
		name  string
		draft policy.TenantSpec
		past  []Past
		want  string
	}{
		{"nothing changes", change("", ""), past("/search", "user", 3), `{"requests":3,"unchanged":3,"unknown":0,"changes":[]}`},
		{"other role", change(`"/search"},"roles":["user"]`, `"/search"},"roles":["auditor"]`), past("/search", "user", 3),
			`{"requests":3,"unchanged":0,"unknown":0,"changes":[{"before":"ALLOWED","after":"ROLE_REQUIRED","count":3,"example":0}]}`},
		{"lower limit", change(`"requests":4`, `"requests":2`), past("/search", "user", 4),
			`{"requests":4,"unchanged":2,"unknown":0,"changes":[{"before":"ALLOWED","after":"RATE_LIMITED","count":2,"example":2}]}`},
		{"claims were not recorded", change(`"claim":"ids"`, `"claim":"other"`), past("/accounts/a1", "user", 2), `{"requests":2,"unchanged":0,"unknown":2,"changes":[]}`},
		{"role certainly refused", change(`"roles":["user"],"bind"`, `"roles":["other"],"bind"`), past("/accounts/a1", "nobody", 1),
			`{"requests":1,"unchanged":1,"unknown":0,"changes":[]}`},
		{"roles were not recorded", change(`"/search"},"roles":["user"]`, `"/search"},"roles":["auditor"]`), noRoles, `{"requests":1,"unchanged":0,"unknown":1,"changes":[]}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			report, err := Replay(context.Background(), w.tenant("a", standardPolicies), c.draft, c.past)
			got, _ := json.Marshal(report)
			if err != nil || string(got) != c.want {
				t.Errorf("got %s, %v", got, err)
			}
		})
	}
}
