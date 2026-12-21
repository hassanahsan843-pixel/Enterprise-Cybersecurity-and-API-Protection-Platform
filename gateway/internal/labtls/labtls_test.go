package labtls_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/redis/go-redis/v9"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls/labtest"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

// stranger is an authority nobody in the lab trusts.
func stranger(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Aegis lab CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := labtls.Client(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// old is the lab's client settings limited to TLS 1.0 and 1.1, which no server may accept.
func old(t *testing.T) *tls.Config {
	t.Helper()
	c := labtest.TLS(t)
	c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	return c
}

func TestSettings(t *testing.T) {
	if _, err := labtls.Client(""); err == nil {
		t.Error("no authority, and still a client")
	}
	if _, err := labtls.Client(base64.StdEncoding.EncodeToString([]byte("not a certificate"))); err == nil {
		t.Error("an authority without a certificate")
	}
	if _, err := labtls.Server("", ""); err == nil {
		t.Error("a server without a certificate")
	}
	if c := stranger(t); c.MinVersion != tls.VersionTLS12 || c.InsecureSkipVerify {
		t.Error("weak client settings")
	}
}

// Every server refuses plaintext and a client that trusts another authority.
func TestServersRefuse(t *testing.T) {
	if os.Getenv("TEST_EVENTS_URL") == "" || os.Getenv("TEST_REDIS_ADDR") == "" || os.Getenv("TEST_KAFKA_ADDR") == "" {
		t.Skip("the lab's servers are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("postgres", func(t *testing.T) {
		url := os.Getenv("TEST_EVENTS_URL")
		labtest.Postgres(t, ctx, url) // the lab's own settings get in
		plain, err := pgx.ParseConfig(url)
		if err != nil {
			t.Fatal(err)
		}
		plain.TLSConfig, plain.Fallbacks = nil, nil
		if conn, err := pgx.ConnectConfig(ctx, plain); err == nil {
			conn.Close(ctx)
			t.Error("plaintext accepted")
		} else if !strings.Contains(err.Error(), "no encryption") {
			t.Error("plaintext refused for another reason: ", err)
		}
		outdated, _ := pgx.ParseConfig(url)
		labtls.Postgres(&outdated.Config, old(t))
		if conn, err := pgx.ConnectConfig(ctx, outdated); err == nil {
			conn.Close(ctx)
			t.Error("TLS 1.1 accepted")
		}
		other, _ := pgx.ParseConfig(url)
		labtls.Postgres(&other.Config, stranger(t))
		if conn, err := pgx.ConnectConfig(ctx, other); err == nil {
			conn.Close(ctx)
			t.Error("a server certificate from another authority was accepted")
		} else if !strings.Contains(err.Error(), "certificate") {
			t.Error("refused for another reason: ", err)
		}
	})

	t.Run("redis", func(t *testing.T) {
		addr, password := os.Getenv("TEST_REDIS_ADDR"), os.Getenv("TEST_REDIS_PASSWORD")
		if err := labtest.Redis(t, addr, password).Ping(ctx).Err(); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]*redis.Client{
			"plaintext":         redis.NewClient(&redis.Options{Addr: addr, Password: password, MaxRetries: -1}),
			"another authority": redis.NewClient(&redis.Options{Addr: addr, Password: password, MaxRetries: -1, TLSConfig: stranger(t)}),
			"TLS 1.1":           redis.NewClient(&redis.Options{Addr: addr, Password: password, MaxRetries: -1, TLSConfig: old(t)}),
		} {
			if err := c.Ping(ctx).Err(); err == nil {
				t.Errorf("%s accepted", name)
			}
			_ = c.Close()
		}
	})

	t.Run("kafka", func(t *testing.T) {
		addr, password := os.Getenv("TEST_KAFKA_ADDR"), os.Getenv("TEST_KAFKA_ADMIN")
		good, err := pipeline.Dial(addr, "admin", password, labtest.TLS(t))
		if err != nil {
			t.Fatal(err)
		}
		defer good.Close()
		if err := good.Ping(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := pipeline.Dial(addr, "admin", password, nil); err == nil {
			t.Error("a client without TLS settings")
		}
		// Built by hand: the password would go out in plaintext, and must find no listener for it.
		bare, err := kgo.NewClient(kgo.SeedBrokers(addr), kgo.SASL(plain.Auth{User: "admin", Pass: password}.AsMechanism()),
			kgo.DialTimeout(2*time.Second), kgo.RequestRetries(0))
		if err != nil {
			t.Fatal(err)
		}
		defer bare.Close()
		short, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		if err := bare.Ping(short); err == nil {
			t.Error("plaintext accepted")
		}
		for name, settings := range map[string]*tls.Config{"a server certificate from another authority": stranger(t), "TLS 1.1": old(t)} {
			other, err := pipeline.Dial(addr, "admin", password, settings, kgo.RequestRetries(0))
			if err != nil {
				t.Fatal(err)
			}
			short2, stop2 := context.WithTimeout(ctx, 5*time.Second)
			if err := other.Ping(short2); err == nil {
				t.Errorf("%s was accepted", name)
			}
			stop2()
			other.Close()
		}
	})
}
