// Package owners asks a backend who owns an object.
package owners

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

const (
	// Prefix of the one path that backends offer for this.
	Prefix   = "/_aegis/owner/"
	timeout  = 400 * time.Millisecond // must fit into Envoy's wait for a decision
	remember = 5 * time.Second
	maxID    = 256
)

// Client reaches backends through a private Envoy listener on a Unix socket.
// The gateway itself has no access to the backends' network.
type Client struct {
	http  http.Client
	sign  func(t *policy.Tenant, upstream, path string) (string, error)
	cache *expirable.LRU[string, string]
}

func New(socket string, sign func(t *policy.Tenant, upstream, path string) (string, error)) *Client {
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}
	return &Client{
		http: http.Client{
			Transport:     &http.Transport{DialContext: dial, MaxIdleConnsPerHost: 50, IdleConnTimeout: 30 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sign:  sign,
		cache: expirable.NewLRU[string, string](50_000, nil, remember),
	}
}

// Owner returns the owner, or "" when the object has none or does not exist.
func (c *Client) Owner(ctx context.Context, t *policy.Tenant, r *policy.Route, resource, id string) (string, error) {
	if len(id) > maxID {
		return "", nil
	}
	// The tenant is part of the key, so tenants never share an answer.
	key := t.ID + "\x00" + r.Upstream + "\x00" + resource + "\x00" + id
	critical := r.Class == policy.ClassCritical // always asks again
	if owner, ok := c.cache.Get(key); ok && !critical {
		return owner, nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	path := Prefix + url.PathEscape(resource) + "/" + url.PathEscape(id)
	assertion, err := c.sign(t, r.Upstream, path)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+r.Upstream+path, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Aegis-Upstream", r.Upstream)
	req.Header.Set("X-Aegis-Assertion", assertion)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		Owner *string `json:"owner"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("backend answered %d", resp.StatusCode)
	}
	// "No owner" must be said explicitly. An unexpected reply is a failure.
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&out); err != nil {
		return "", err
	}
	owner := ""
	if out.Owner != nil {
		owner = *out.Owner
	}
	c.cache.Add(key, owner)
	return owner, nil
}
