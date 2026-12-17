// Package auth verifies credentials. It never decides what they may access.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

const (
	skew       = 30 * time.Second
	maxToken   = 8192
	maxCached  = 20_000
	maxLife    = 24 * time.Hour // revocations are kept a little longer than this
	KindUser   = "user"
	KindAPIKey = "api_key"
)

// Error carries a reason code for the event. Clients only ever see a status.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

var ErrKeysUnavailable = errors.New("signing keys unavailable")

type Principal struct {
	Kind, ID string
	Roles    []string
	Claims   map[string]any
	issued   time.Time
	expires  time.Time
	tokenID  string
	session  string
}

// "none" and the HMAC family are absent on purpose: both allow forged tokens.
var algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256, jose.EdDSA}

type Verifier struct {
	keys   *Keys
	pepper []byte
	cache  *lru.Cache[[sha256.Size]byte, *Principal]
	now    func() time.Time
}

func NewVerifier(keys *Keys, pepper []byte) *Verifier {
	cache, err := lru.New[[sha256.Size]byte, *Principal](maxCached)
	if err != nil {
		panic(err) // only for a non-positive size
	}
	return &Verifier{keys: keys, pepper: pepper, cache: cache, now: time.Now}
}

// Purge forgets verified tokens, so a changed issuer takes effect at once.
func (v *Verifier) Purge() { v.cache.Purge() }

// JWT verifies a bearer token for one tenant.
func (v *Verifier) JWT(ctx context.Context, snap *policy.Snapshot, t *policy.Tenant, token string) (*Principal, error) {
	p, err := v.verify(ctx, snap, t, token)
	if err != nil {
		return nil, err
	}
	// Checked on every request, also for tokens in the cache.
	if t.Revoked(p.tokenID, p.session, p.ID, p.issued) {
		return nil, &Error{"TOKEN_REVOKED"}
	}
	return p, nil
}

func (v *Verifier) verify(ctx context.Context, snap *policy.Snapshot, t *policy.Tenant, token string) (*Principal, error) {
	if len(token) > maxToken {
		return nil, &Error{"TOKEN_INVALID"}
	}
	// The tenant is part of the key: a token valid for one tenant must never
	// be a cache hit for another.
	id := sha256.Sum256([]byte(t.ID + "\x00" + token))
	if p, ok := v.cache.Get(id); ok {
		if v.now().After(p.expires.Add(skew)) {
			return nil, &Error{"TOKEN_EXPIRED"}
		}
		return p, nil
	}

	parsed, err := jwt.ParseSigned(token, algorithms)
	if err != nil || len(parsed.Headers) != 1 {
		return nil, &Error{"TOKEN_INVALID"}
	}
	var unverified jwt.Claims
	if err := parsed.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return nil, &Error{"TOKEN_INVALID"}
	}
	issuer, ok := t.Issuers[unverified.Issuer]
	if !ok {
		if snap.ByIssuer(unverified.Issuer) != nil {
			return nil, &Error{"CROSS_TENANT_TOKEN"}
		}
		return nil, &Error{"TOKEN_ISSUER_UNTRUSTED"}
	}
	key, err := v.keys.Get(ctx, issuer.JWKSURL, parsed.Headers[0].KeyID)
	if err != nil {
		if errors.Is(err, ErrKeysUnavailable) {
			return nil, err
		}
		return nil, &Error{"TOKEN_INVALID"}
	}
	var std jwt.Claims
	claims := map[string]any{}
	if err := parsed.Claims(key.Key, &std, &claims); err != nil {
		return nil, &Error{"TOKEN_SIGNATURE_INVALID"}
	}
	// Refuse ID and refresh tokens, which are signed by the same keys.
	header, _ := parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	if claims["typ"] != "Bearer" && !strings.EqualFold(header, "at+jwt") {
		return nil, &Error{"TOKEN_WRONG_TYPE"}
	}
	if std.Expiry == nil || std.IssuedAt == nil || std.Subject == "" || std.Expiry.Time().Sub(std.IssuedAt.Time()) > maxLife {
		return nil, &Error{"TOKEN_INVALID"}
	}
	err = std.ValidateWithLeeway(jwt.Expected{Issuer: issuer.Issuer, AnyAudience: jwt.Audience{issuer.Audience}, Time: v.now()}, skew)
	switch {
	case errors.Is(err, jwt.ErrExpired):
		return nil, &Error{"TOKEN_EXPIRED"}
	case errors.Is(err, jwt.ErrInvalidAudience):
		return nil, &Error{"TOKEN_WRONG_AUDIENCE"}
	case err != nil:
		return nil, &Error{"TOKEN_INVALID"}
	}
	session, _ := claims["sid"].(string)
	p := &Principal{Kind: KindUser, ID: std.Subject, Roles: roles(claims), Claims: claims, issued: std.IssuedAt.Time(),
		expires: std.Expiry.Time(), tokenID: std.ID, session: session}
	v.cache.Add(id, p)
	return p, nil
}

// roles reads a flat "roles" claim, or Keycloak's nested form.
func roles(claims map[string]any) (out []string) {
	list, ok := claims["roles"].([]any)
	if !ok {
		realm, _ := claims["realm_access"].(map[string]any)
		list, _ = realm["roles"].([]any)
	}
	for _, r := range list {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// APIKey verifies a key of the form aegis_<env>_<key id>_<secret>.
func (v *Verifier) APIKey(t *policy.Tenant, key string) (*Principal, error) {
	parts := strings.Split(key, "_")
	if len(key) > 256 || len(parts) != 4 || parts[0] != "aegis" {
		return nil, &Error{"API_KEY_INVALID"}
	}
	c, ok := t.Credentials[parts[2]]
	if !hmac.Equal([]byte(HashKey(v.pepper, key)), []byte(c.SecretHash)) || !ok {
		return nil, &Error{"API_KEY_INVALID"}
	}
	if c.ExpiresAt != nil && v.now().After(*c.ExpiresAt) {
		return nil, &Error{"API_KEY_EXPIRED"}
	}
	return &Principal{Kind: KindAPIKey, ID: c.ID, Roles: c.Roles}, nil
}

// HashKey must match the control plane. A fast hash is right here: the secret
// is 256 random bits, so it cannot be guessed offline.
func HashKey(pepper []byte, key string) string {
	m := hmac.New(sha256.New, pepper)
	m.Write([]byte(key))
	return hex.EncodeToString(m.Sum(nil))
}
