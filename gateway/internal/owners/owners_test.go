package owners

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

func TestOwner(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	lis, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	asked, status, reply := []string{}, 200, `{"owner":"me"}`
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Header.Get("X-Aegis-Upstream")+" "+r.URL.EscapedPath()+" "+r.Header.Get("X-Aegis-Assertion"))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	backend.Listener = lis
	backend.Start()
	defer backend.Close()
	sign := func(t *policy.Tenant, upstream, path string) (string, error) {
		return t.ID + "|" + upstream + "|" + path, nil
	}
	c := New(socket, sign)
	a, b := &policy.Tenant{ID: "a"}, &policy.Tenant{ID: "b"}
	route := &policy.Route{Upstream: "bank", Class: policy.ClassStandard}
	ask := func(t *policy.Tenant, r *policy.Route, id string) string {
		owner, err := c.Owner(context.Background(), t, r, "accounts", id)
		if err != nil {
			return "error"
		}
		return owner
	}

	if got := ask(a, route, "x/../y?z"); got != "me" || asked[0] != "bank /_aegis/owner/accounts/x%2F..%2Fy%3Fz a|bank|/_aegis/owner/accounts/x%2F..%2Fy%3Fz" {
		t.Errorf("got %q after %q", got, asked)
	}
	reply = `{"owner":"other"}`
	if got := ask(a, route, "x/../y?z"); got != "me" || len(asked) != 1 {
		t.Error("the answer was not remembered")
	}
	if got := ask(b, route, "x/../y?z"); got != "other" {
		t.Error("another tenant got a remembered answer: ", got)
	}
	if got := ask(a, &policy.Route{Upstream: "bank", Class: policy.ClassCritical}, "x/../y?z"); got != "other" {
		t.Error("a critical route used a remembered answer")
	}
	for name, c := range map[string]struct {
		status      int
		reply, want string
	}{
		"nobody": {200, `{"owner":null}`, ""}, "not found": {404, `{}`, "error"}, "failure": {500, `{"owner":"me"}`, "error"},
		"junk": {200, `<html>`, "error"}, "redirect": {302, `{"owner":"me"}`, "error"},
	} {
		status, reply = c.status, c.reply
		if got := ask(a, route, name); got != c.want {
			t.Errorf("%s: got %q", name, got)
		}
	}
	backend.Close()
	if got := ask(a, route, "new"); got != "error" {
		t.Errorf("backend is down: got %q", got)
	}
}
