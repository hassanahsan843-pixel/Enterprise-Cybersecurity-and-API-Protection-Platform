package firewall

import (
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func request(method, uri, body string) Request {
	r := Request{Method: method, URI: uri, Host: "bank-a.lab.test", IP: "198.51.100.7", Body: []byte(body),
		Header: http.Header{"User-Agent": {"app/1.0"}, "Accept": {"application/json"}, "Authorization": {"Bearer ' OR 1=1 -- <script>"}}}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func TestInspect(t *testing.T) {
	f, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		r     Request
		group string // start of an expected rule ID
	}{
		{"plain read", request("GET", "/api/v1/accounts/acc-1001", ""), ""},
		{"payment", request("POST", "/api/v1/payments", `{"from_account":"acc-1002","to_account":"acc-1001","amount":25}`), ""},
		{"update", request("PATCH", "/api/v1/customers/cust-200", `{"email":"someone@example.com","phone":"+44 20 7946 0000"}`), ""},
		{"name with an apostrophe", request("PATCH", "/api/v1/customers/cust-200", `{"name":"Siobhan O'Brien"}`), ""},
		{"SQL in JSON", request("PATCH", "/api/v1/customers/cust-200", `{"name":"x' UNION SELECT password FROM users--"}`), "942"},
		{"script in JSON", request("PATCH", "/api/v1/customers/cust-200", `{"name":"<script>alert(document.cookie)</script>"}`), "941"},
		{"command in the query", request("GET", "/api/v1/search?q=;cat%20/etc/passwd", ""), "93"},
		{"path traversal", request("GET", "/api/v1/search?q=../../../../etc/passwd", ""), "930"},
	} {
		got, err := f.inspect(c.r)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.group == "" && len(got) > 0 || c.group != "" && !slices.ContainsFunc(got, func(id string) bool { return strings.HasPrefix(id, c.group) }) {
			t.Errorf("%s: rules %v, expected %q", c.name, got, c.group)
		}
	}
}

// When the workers are busy, requests must go on at once.
func TestNobodyWaits(t *testing.T) {
	f, err := New()
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now() // no workers run at all
	for range 3 * queue {
		f.Watch(request("GET", "/", ""), func([]string) { t.Error("reported without a worker") })
	}
	if took := time.Since(began); took > time.Second {
		t.Error("took ", took)
	}
}

func BenchmarkInspect(b *testing.B) {
	f, err := New()
	if err != nil {
		b.Fatal(err)
	}
	r := request("POST", "/api/v1/payments", `{"from_account":"acc-1002","to_account":"acc-1001","amount":25}`)
	for b.Loop() {
		if _, err := f.inspect(r); err != nil {
			b.Fatal(err)
		}
	}
}
