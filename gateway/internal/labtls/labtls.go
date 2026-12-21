// Package labtls builds the TLS settings every service uses: clients trust only
// the lab's certificate authority, servers present a certificate it issued, and
// nothing falls back to plaintext.
//
// Certificates and keys arrive as base64-encoded PEM in the environment (from
// .env in Compose, from Secrets in Kubernetes), so read-only containers need no
// files.
package labtls

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgconn"
)

// MinVersion is the oldest protocol any service accepts.
const MinVersion = tls.VersionTLS12

func decode(name, value string) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	pem, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return pem, nil
}

// Client trusts only the authority given as base64 PEM. There is no fallback to
// the system's roots, and none to plaintext.
func Client(ca string) (*tls.Config, error) {
	pem, err := decode("certificate authority", ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("certificate authority: no certificate found")
	}
	return &tls.Config{MinVersion: MinVersion, RootCAs: pool}, nil
}

// ClientFromEnv is Client with AEGIS_CA_CERT.
func ClientFromEnv() (*tls.Config, error) { return Client(os.Getenv("AEGIS_CA_CERT")) }

// Server presents the certificate and key given as base64 PEM.
func Server(cert, key string) (*tls.Config, error) {
	certPEM, err := decode("certificate", cert)
	if err != nil {
		return nil, err
	}
	keyPEM, err := decode("key", key)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: MinVersion, Certificates: []tls.Certificate{pair}}, nil
}

// ServerFromEnv is Server with AEGIS_<NAME>_CERT and AEGIS_<NAME>_KEY.
func ServerFromEnv(name string) (*tls.Config, error) {
	return Server(os.Getenv("AEGIS_"+name+"_CERT"), os.Getenv("AEGIS_"+name+"_KEY"))
}

// Postgres makes a parsed connection require TLS with the given client settings,
// checking the server's name. Whatever sslmode the URL asked for, there is no
// plaintext fallback afterwards.
func Postgres(c *pgconn.Config, client *tls.Config) {
	secure := client.Clone()
	secure.ServerName = c.Host
	c.TLSConfig = secure
	c.Fallbacks = nil
}
