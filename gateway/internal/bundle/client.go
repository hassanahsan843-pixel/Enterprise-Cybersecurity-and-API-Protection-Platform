// Package bundle keeps the gateway's policy snapshot current.
package bundle

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

const maxBundle = 256 << 20

var (
	lastCheck = promauto.NewGauge(prometheus.GaugeOpts{Name: "aegis_bundle_last_check_timestamp_seconds", Help: "Last successful contact with the control plane."})
	failures  = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_bundle_failures_total", Help: "Failed bundle fetches or tenant compilations."})
)

// Client polls the control plane. If it is unreachable the current snapshot
// stays in force, and a copy on disk survives a restart.
type Client struct {
	URL, Token, File string
	Interval         time.Duration
	OnChange         func()
	Key              ed25519.PublicKey // the control plane's
	Node             string
	MaxAge           time.Duration
	// Spool, if set, says how full the event directory is, in percent.
	Spool func() int
	// TLS, if set, is used for the control plane: its authority alone is trusted.
	TLS *tls.Config

	http      http.Client
	etag      string
	current   atomic.Pointer[policy.Snapshot]
	confirmed atomic.Int64 // when the control plane last vouched for our policies
	file      envelope
	saved     time.Time
}

// envelope is a signed bundle. Payload is kept as text, since the signature
// covers its exact bytes. Fresh is stored with it for use after a restart.
type envelope struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
	Fresh     string `json:"fresh,omitempty"`
}

const (
	freshHeader = "X-Aegis-Fresh"
	// maxSkew limits how old a freshness statement may be when it arrives.
	maxSkew = 5 * time.Minute
)

var errSignature = errors.New("signature is not valid")

func (c *Client) verify(purpose, message, signature string) error {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(c.Key, []byte(purpose+"\n"+message), sig) {
		return fmt.Errorf("%s: %w", purpose, errSignature)
	}
	return nil
}

// freshness reads "<seq>.<unix time>.<signature>".
func (c *Client) freshness(s string) (seq, at int64, err error) {
	parts := strings.SplitN(s, ".", 3)
	if len(parts) != 3 {
		return 0, 0, errors.New("freshness statement is missing")
	}
	if err := c.verify("aegis-fresh-v1", parts[0]+"."+parts[1], parts[2]); err != nil {
		return 0, 0, err
	}
	if seq, err = strconv.ParseInt(parts[0], 10, 64); err != nil {
		return 0, 0, err
	}
	at, err = strconv.ParseInt(parts[1], 10, 64)
	return seq, at, err
}

// confirm accepts a freshness statement about the policies now in force.
func (c *Client) confirm(s string) error {
	seq, at, err := c.freshness(s)
	if err != nil {
		return err
	}
	if cur := c.current.Load(); cur == nil || cur.Seq != seq {
		return fmt.Errorf("freshness statement is about bundle %d, not ours", seq)
	}
	if age := time.Since(time.Unix(at, 0)); age > maxSkew || age < -maxSkew {
		return fmt.Errorf("freshness statement is %v old", age.Round(time.Second))
	}
	c.confirmed.Store(max(at, c.confirmed.Load()))
	lastCheck.Set(float64(at))
	c.file.Fresh = s
	return nil
}

// Stale reports that nobody has vouched for our policies within MaxAge.
func (c *Client) Stale() bool {
	return time.Since(time.Unix(c.confirmed.Load(), 0)) > c.MaxAge
}

// Snapshot returns nil until the first bundle has been loaded.
func (c *Client) Snapshot() *policy.Snapshot { return c.current.Load() }

func (c *Client) Run(ctx context.Context) {
	c.http.Timeout = 10 * time.Second
	if c.TLS != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = c.TLS.Clone()
		c.http.Transport = transport
	}
	if data, err := os.ReadFile(c.File); err == nil {
		if err := c.restore(data); err != nil {
			slog.Error("cached bundle has problems", "error", err)
		}
	}
	t := time.NewTicker(c.Interval)
	defer t.Stop()
	for {
		if err := c.poll(ctx); err != nil {
			failures.Inc()
			slog.Warn("bundle update failed; keeping the current one", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Client) poll(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("If-None-Match", c.etag)
	req.Header.Set("X-Aegis-Node", c.Node)
	// Token lifetimes depend on clocks agreeing; the control plane reports drift.
	req.Header.Set("X-Aegis-Clock", strconv.FormatInt(time.Now().UnixMilli(), 10))
	if c.Spool != nil {
		req.Header.Set("X-Aegis-Spool", strconv.Itoa(c.Spool()))
	}
	if cur := c.current.Load(); cur != nil {
		req.Header.Set("X-Aegis-Seq", strconv.FormatInt(cur.Seq, 10))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if err := c.confirm(resp.Header.Get(freshHeader)); err != nil {
			return err
		}
		// Keep the stored statement roughly current for a restart.
		if time.Since(c.saved) > time.Minute {
			return c.save()
		}
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("control plane returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle))
	if err != nil {
		return err
	}
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return err
	}
	loadErr := c.load(e)
	if errors.Is(loadErr, errRefused) {
		return loadErr
	}
	// Remember the version even if a tenant fails to compile, so the same
	// broken bundle is not downloaded on every poll.
	c.etag = resp.Header.Get("ETag")
	if err := c.confirm(resp.Header.Get(freshHeader)); err != nil {
		return errors.Join(loadErr, err)
	}
	return errors.Join(loadErr, c.save())
}

var errRefused = errors.New("bundle refused")

// restore loads the copy on disk. It is verified like any other bundle.
func (c *Client) restore(data []byte) error {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return err
	}
	if err := c.load(e); err != nil {
		return err
	}
	seq, at, err := c.freshness(e.Fresh)
	if err != nil {
		return err
	}
	if seq == c.current.Load().Seq {
		c.confirmed.Store(at)
		c.file.Fresh = e.Fresh
	}
	return nil
}

// load verifies a bundle and puts it in force. An older bundle is refused even
// with a valid signature: replaying one would bring back old permissions.
func (c *Client) load(e envelope) error {
	if err := c.verify("aegis-bundle-v1", e.Payload, e.Signature); err != nil {
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	var b policy.Bundle
	if err := json.Unmarshal([]byte(e.Payload), &b); err != nil {
		return fmt.Errorf("%w: %w", errRefused, err)
	}
	cur := c.current.Load()
	if cur != nil && (b.Seq < cur.Seq || b.Seq == cur.Seq && b.Version != cur.Version) {
		return fmt.Errorf("%w: it has number %d, and %d is in force", errRefused, b.Seq, cur.Seq)
	}
	snap, err := policy.Compile(&b, cur)
	c.current.Store(snap)
	c.file = envelope{Payload: e.Payload, Signature: e.Signature}
	c.OnChange()
	slog.Info("policy bundle applied", "seq", b.Seq, "version", b.Version, "tenants", len(b.Tenants))
	return err
}

// save writes a temporary file and renames it, so a crash cannot leave half.
func (c *Client) save() error {
	data, err := json.Marshal(c.file)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.File), "bundle-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	c.saved = time.Now()
	return os.Rename(f.Name(), c.File)
}
