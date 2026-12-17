package bundle

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type control struct {
	t        *testing.T
	key      ed25519.PrivateKey
	url      string
	envelope envelope
	fresh    string
	status   int
}

func (p *control) sign(purpose, message string) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(p.key, []byte(purpose+"\n"+message)))
}

func (p *control) publish(seq int64, version string) {
	payload := fmt.Sprintf(`{"seq":%d,"version":%q,"tenants":[]}`, seq, version)
	p.envelope = envelope{Payload: payload, Signature: p.sign("aegis-bundle-v1", payload)}
	p.vouch(seq, time.Now())
	p.status = http.StatusOK
}

func (p *control) vouch(seq int64, at time.Time) {
	s := fmt.Sprintf("%d.%d", seq, at.Unix())
	p.fresh = s + "." + p.sign("aegis-fresh-v1", s)
}

func start(t *testing.T) (*control, *Client) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &control{t: t, key: private}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(freshHeader, p.fresh)
		w.WriteHeader(p.status)
		if p.status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(p.envelope)
		}
	}))
	t.Cleanup(server.Close)
	p.url = server.URL
	return p, p.client(public, filepath.Join(t.TempDir(), "bundle.json"))
}

func (p *control) client(key ed25519.PublicKey, file string) *Client {
	return &Client{URL: p.url, File: file, OnChange: func() {}, Key: key, MaxAge: time.Minute}
}

func (p *control) expect(c *Client, what string, ok bool, seq int64) {
	p.t.Helper()
	if err := c.poll(context.Background()); (err == nil) != ok {
		p.t.Errorf("%s: err = %v", what, err)
	}
	if got := c.Snapshot(); got == nil || got.Seq != seq {
		p.t.Errorf("%s: snapshot %+v, want number %d", what, got, seq)
	}
}

func TestOnlyNewerSignedBundlesAreAccepted(t *testing.T) {
	p, c := start(t)
	p.publish(5, "a")
	p.expect(c, "first", true, 5)
	p.publish(6, "b")
	p.expect(c, "newer", true, 6)
	p.publish(5, "a")
	p.expect(c, "older, correctly signed", false, 6)
	p.publish(6, "other")
	p.expect(c, "same number, other content", false, 6)

	p.publish(7, "c")
	p.envelope.Payload = `{"seq":7,"version":"c","tenants":[ ]}`
	p.expect(c, "altered by one space", false, 6)

	real := p.key
	_, p.key, _ = ed25519.GenerateKey(nil)
	p.publish(8, "d")
	p.expect(c, "another key", false, 6)
	p.key = real

	// A signature of one kind must not serve as the other.
	p.publish(9, "e")
	p.envelope.Signature = p.sign("aegis-fresh-v1", p.envelope.Payload)
	p.expect(c, "signature for another purpose", false, 6)
	p.publish(9, "e")
	p.expect(c, "recovers", true, 9)
}

// Someone between us and the control plane can always answer "not modified".
func TestFrozenPoliciesBecomeStale(t *testing.T) {
	p, c := start(t)
	p.publish(1, "a")
	p.expect(c, "first", true, 1)
	if c.Stale() {
		t.Fatal("fresh policies are called stale")
	}
	p.status = http.StatusNotModified
	p.expect(c, "vouched for", true, 1)
	for name, change := range map[string]func(){
		"no statement":         func() { p.fresh = "" },
		"replayed, old":        func() { p.vouch(1, time.Now().Add(-time.Hour)) },
		"far in the future":    func() { p.vouch(1, time.Now().Add(time.Hour)) },
		"about another number": func() { p.vouch(2, time.Now()) },
	} {
		change()
		p.expect(c, name, false, 1)
	}
	c.confirmed.Store(time.Now().Add(-2 * time.Minute).Unix())
	if !c.Stale() {
		t.Error("nobody vouched for two minutes, yet not stale")
	}
}

func TestDiskCopyIsVerified(t *testing.T) {
	p, c := start(t)
	p.publish(3, "a")
	p.expect(c, "first", true, 3)

	restarted := p.client(c.Key, c.File)
	if err := restarted.restore(read(t, c.File)); err != nil || restarted.Snapshot().Seq != 3 || restarted.Stale() {
		t.Errorf("restore: %v", err)
	}
	p.publish(2, "older")
	p.expect(restarted, "older after a restart", false, 3)

	var e envelope
	if err := json.Unmarshal(read(t, c.File), &e); err != nil {
		t.Fatal(err)
	}
	e.Payload = `{"seq":99,"version":"x","tenants":[]}`
	forged, _ := json.Marshal(e)
	victim := p.client(c.Key, c.File)
	if err := victim.restore(forged); err == nil || victim.Snapshot() != nil {
		t.Error("an altered file was loaded")
	}
}

func read(t *testing.T, name string) []byte {
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
