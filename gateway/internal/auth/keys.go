package auth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	keysFresh   = 5 * time.Minute
	keysRetry   = 5 * time.Second // at most one fetch per issuer in this time
	keysTimeout = 300 * time.Millisecond
)

// Keys caches signing keys by URL. Unknown key IDs trigger a refresh, but
// rarely enough that forged IDs cannot be used to flood the issuer.
type Keys struct {
	client *http.Client
	mu     sync.Mutex
	sets   map[string]*keySet
}

type keySet struct {
	mu      sync.Mutex
	set     *jose.JSONWebKeySet
	fetched time.Time
	tried   time.Time
}

// NewKeys trusts what secure trusts, and nothing else: whoever could answer in an
// issuer's place would decide which tokens are genuine.
func NewKeys(secure *tls.Config) *Keys {
	return &Keys{
		sets: map[string]*keySet{},
		client: &http.Client{
			Timeout:       keysTimeout,
			Transport:     &http.Transport{TLSClientConfig: secure, IdleConnTimeout: 90 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirect refused") },
		},
	}
}

func (k *Keys) Get(ctx context.Context, url, kid string) (*jose.JSONWebKey, error) {
	k.mu.Lock()
	s := k.sets[url]
	if s == nil {
		s = &keySet{}
		k.sets[url] = s
	}
	k.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.find(kid)
	if key != nil && time.Since(s.fetched) < keysFresh {
		return key, nil
	}
	if time.Since(s.tried) >= keysRetry {
		s.tried = time.Now()
		if set, err := k.fetch(ctx, url); err == nil {
			s.set, s.fetched = set, time.Now()
			key = s.find(kid)
		}
	}
	// If the issuer is down, keys already known keep working.
	switch {
	case key != nil:
		return key, nil
	case s.set == nil:
		return nil, ErrKeysUnavailable
	}
	return nil, errors.New("unknown key")
}

func (s *keySet) find(kid string) *jose.JSONWebKey {
	if s.set == nil || kid == "" {
		return nil
	}
	for _, key := range s.set.Key(kid) {
		if key.IsPublic() && key.Valid() && (key.Use == "" || key.Use == "sig") {
			return &key
		}
	}
	return nil
}

func (k *Keys) fetch(ctx context.Context, url string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	set := &jose.JSONWebKeySet{}
	return set, json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(set)
}
