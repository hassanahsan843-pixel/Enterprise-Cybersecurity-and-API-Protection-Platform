package proxy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/engine"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

// assertionLife is short, yet longer than a body may take to arrive.
const assertionLife = 30 * time.Second

// Signer tells backends that the gateway approved one particular request. A
// backend that checks this cannot be used by going around the gateway.
type Signer struct{ signer jose.Signer }

func NewSigner(key ed25519.PrivateKey) (*Signer, error) {
	opts := (&jose.SignerOptions{}).WithType("aegis-assertion+jwt")
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, opts)
	return &Signer{signer: s}, err
}

// Assert binds the approval to the backend, method and full path, so it is
// useless for any other request.
func (s *Signer) Assert(id uuid.UUID, r *engine.Request) (string, error) {
	extra := map[string]any{}
	if r.Principal != nil {
		extra["sub"], extra["kind"] = r.Principal.ID, r.Principal.Kind
	}
	return s.sign(id, r.Tenant, r.Route.Upstream, r.Method+" "+r.RawPath, extra)
}

// OwnerLookup signs the gateway's own question to a backend. The extra claim
// keeps a customer's approved request from being used to ask it.
func (s *Signer) OwnerLookup(t *policy.Tenant, upstream, path string) (string, error) {
	return s.sign(uuid.New(), t, upstream, "GET "+path, map[string]any{"purpose": "owner-lookup"})
}

func (s *Signer) sign(id uuid.UUID, t *policy.Tenant, upstream, request string, claims map[string]any) (string, error) {
	now, hash := time.Now(), sha256.Sum256([]byte(request))
	maps.Copy(claims, map[string]any{
		"iss": "aegis-gateway", "aud": upstream, "jti": id.String(), "tenant": t.Slug,
		"iat": now.Unix(), "exp": now.Add(assertionLife).Unix(), "req": hex.EncodeToString(hash[:]),
	})
	return jwt.Signed(s.signer).Claims(claims).Serialize()
}
