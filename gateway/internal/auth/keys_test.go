package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// Whoever answers in an issuer's place decides which tokens are genuine, so an
// answer counts only from a server whose certificate is trusted.
func TestKeysOnlyFromATrustedServer(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "1", Use: "sig", Algorithm: "ES256"}}}
	asked := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		asked++
		_ = json.NewEncoder(rw).Encode(set)
	}))
	defer server.Close()

	stranger := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	if _, err := NewKeys(stranger).Get(context.Background(), server.URL, "1"); !errors.Is(err, ErrKeysUnavailable) {
		t.Errorf("keys from an untrusted server: %v", err)
	}
	if asked != 0 {
		t.Error("the untrusted server was asked")
	}
	trusted := server.Client().Transport.(*http.Transport).TLSClientConfig
	if got, err := NewKeys(trusted).Get(context.Background(), server.URL, "1"); err != nil || got.KeyID != "1" {
		t.Errorf("keys from the trusted server: %v, %v", got, err)
	}
}
