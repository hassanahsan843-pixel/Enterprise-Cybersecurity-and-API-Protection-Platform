package egress

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

type names map[string][]string

func (n names) LookupNetIP(_ context.Context, _, host string) (out []netip.Addr, err error) {
	for _, a := range n[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	if out == nil {
		err = errors.New("no such host")
	}
	return out, err
}

func server(t *testing.T, policies string) (*Server, names) {
	t.Helper()
	var list []policy.PolicySpec
	if err := json.Unmarshal([]byte(policies), &list); err != nil {
		t.Fatal(err)
	}
	up := func(n string) policy.Upstream { return policy.Upstream{Name: n, Host: n, Port: 80} }
	snap, err := policy.Compile(&policy.Bundle{Tenants: []policy.TenantSpec{
		{ID: "a", Slug: "a", Upstreams: []policy.Upstream{up("bank-a")}, Policies: list},
		{ID: "b", Slug: "b", Upstreams: []policy.Upstream{up("bank-b")}},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dns := names{"pay.example": {"8.8.8.8"}, "other.example": {"8.8.4.4"}, "lab.example": {"203.0.113.9"}}
	return &Server{
		Snapshot: func() *policy.Snapshot { return snap }, Resolver: dns, Lab: prefixes("203.0.113.0/24", "127.0.0.0/8", "10.0.0.0/8"),
		Backends: func(a netip.Addr) []string {
			return map[string][]string{"10.0.0.1": {"bank-a"}, "10.0.0.2": {"bank-b"}}[a.String()]
		},
	}, dns
}

const payments = `{"id":"p","definition":{"type":"egress","mode":"enforce","upstreams":["bank-a","bank-b"],"destinations":[
	{"host":"pay.example","ports":[443,80]},{"host":"lab.example","ports":[443]},{"host":"moves.example","ports":[443]},{"host":"gone.example","ports":[443]}]}}`

func TestDecide(t *testing.T) {
	s, dns := server(t, "["+payments+"]")
	for _, c := range []struct{ from, method, to, scheme, want string }{
		{"10.0.0.1", "CONNECT", "pay.example:443", "", Allowed},
		{"10.0.0.1", "CONNECT", "PAY.example.:443", "", Allowed},
		{"10.0.0.1", "GET", "pay.example", "http", Allowed},
		{"10.0.0.1", "CONNECT", "lab.example:443", "", Allowed},
		{"10.0.0.1", "CONNECT", "pay.example:22", "", NotAllowed},
		{"10.0.0.1", "CONNECT", "other.example:443", "", NotAllowed},
		{"10.0.0.1", "CONNECT", "pay.example.evil.example:443", "", NotAllowed},
		{"10.0.0.1", "CONNECT", "gone.example:443", "", Unresolved},
		{"10.0.0.1", "GET", "pay.example", "https", BadDestination},
		{"10.0.0.1", "CONNECT", "pay.example", "", BadDestination},
		{"10.0.0.1", "CONNECT", "8.8.8.8:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "134744072:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "0x8.8.8.8:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "[::1]:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "postgres:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "pay.example\x00.evil.example:443", "", BadDestination},
		{"10.0.0.1", "CONNECT", "", "", BadDestination},
		// Tenant A's policy names bank B, which must have no effect there.
		{"10.0.0.2", "CONNECT", "pay.example:443", "", NotAllowed},
		{"10.0.0.3", "CONNECT", "pay.example:443", "", UnknownSource},
	} {
		d := s.Decide(context.Background(), netip.MustParseAddr(c.from), c.method, c.to, c.scheme)
		if d.Reason != c.want || (c.want == Allowed) != d.Address.IsValid() {
			t.Errorf("%s from %s to %q: %+v, want %s", c.method, c.from, c.to, d, c.want)
		}
	}

	// A listed name whose owner points it inside, alone or among good answers.
	for _, a := range []string{"127.0.0.1", "10.0.0.9", "172.20.0.5", "192.168.1.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "224.0.0.1",
		"198.51.100.1", "::1", "::ffff:10.0.0.9", "fd00::1"} {
		for _, answer := range [][]string{{a}, {"8.8.8.8", a}} {
			dns["moves.example"] = answer
			if d := s.Decide(context.Background(), netip.MustParseAddr("10.0.0.1"), "CONNECT", "moves.example:443", ""); d.Reason != Forbidden || d.Address.IsValid() {
				t.Errorf("%v: %+v", answer, d)
			}
		}
	}
}

func TestWatchingPolicy(t *testing.T) {
	watch := `{"id":"w","definition":{"type":"egress","mode":"monitor","upstreams":["bank-a"],"destinations":[{"host":"pay.example","ports":[443]}]}}`
	ask := func(s *Server, to string) Decision {
		return s.Decide(context.Background(), netip.MustParseAddr("10.0.0.1"), "CONNECT", to, "")
	}
	s, dns := server(t, "["+watch+"]")
	if d := ask(s, "pay.example:443"); d.Reason != Allowed || d.Unlisted {
		t.Errorf("listed: %+v", d)
	}
	if d := ask(s, "other.example:443"); d.Reason != Allowed || !d.Unlisted || d.PolicyID != "w" {
		t.Errorf("unlisted: %+v", d)
	}
	dns["inside.example"] = []string{"10.0.0.9"}
	if d := ask(s, "inside.example:443"); d.Reason != Forbidden {
		t.Errorf("watching must not open internal addresses: %+v", d)
	}
	for _, both := range []string{"[" + watch + "," + payments + "]", "[" + payments + "," + watch + "]"} {
		s, _ = server(t, both)
		if d := ask(s, "other.example:443"); d.Reason != NotAllowed || d.PolicyID != "p" {
			t.Errorf("an enforced policy beside it: %+v", d)
		}
	}
}
