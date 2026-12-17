package proxy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/google/uuid"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/engine"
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
	now := time.Now()
	request := sha256.Sum256([]byte(r.Method + " " + r.RawPath))
	claims := map[string]any{
		"iss": "aegis-gateway", "aud": r.Route.Upstream, "jti": id.String(), "tenant": r.Tenant.Slug,
		"iat": now.Unix(), "exp": now.Add(assertionLife).Unix(), "req": hex.EncodeToString(request[:]),
	}
	if r.Principal != nil {
		claims["sub"], claims["kind"] = r.Principal.ID, r.Principal.Kind
	}
	return jwt.Signed(s.signer).Claims(claims).Serialize()
}
