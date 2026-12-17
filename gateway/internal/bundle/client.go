// Package bundle keeps the gateway's policy snapshot current.
package bundle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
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

	http    http.Client
	etag    string
	current atomic.Pointer[policy.Snapshot]
}

// Snapshot returns nil until the first bundle has been loaded.
func (c *Client) Snapshot() *policy.Snapshot { return c.current.Load() }

func (c *Client) Run(ctx context.Context) {
	c.http.Timeout = 10 * time.Second
	if data, err := os.ReadFile(c.File); err == nil {
		if err := c.apply(data); err != nil {
			slog.Error("cached bundle has problems", "error", err)
		}
	}
	t := time.NewTicker(c.Interval)
	defer t.Stop()
	for {
		if err := c.poll(ctx); err != nil {
			failures.Inc()
			slog.Warn("bundle update failed; keeping the current one", "error", err)
		} else {
			lastCheck.SetToCurrentTime()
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
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("control plane returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle))
	if err != nil {
		return err
	}
	// Remember the version even if a tenant fails to compile, so the same
	// broken bundle is not downloaded on every poll.
	c.etag = resp.Header.Get("ETag")
	if err := c.apply(data); err != nil {
		return err
	}
	return c.save(data)
}

func (c *Client) apply(data []byte) error {
	var b policy.Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return err
	}
	snap, err := policy.Compile(&b, c.current.Load())
	c.current.Store(snap)
	c.OnChange()
	slog.Info("policy bundle applied", "version", b.Version, "tenants", len(b.Tenants))
	return err
}

// save writes a temporary file and renames it, so a crash cannot leave half.
func (c *Client) save(data []byte) error {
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
	return os.Rename(f.Name(), c.File)
}
