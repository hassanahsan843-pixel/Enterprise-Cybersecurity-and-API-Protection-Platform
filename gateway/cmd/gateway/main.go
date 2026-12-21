// Command gateway is the decision point behind Envoy.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/redis/go-redis/v9"
	"golang.org/x/time/rate"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/auth"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/bundle"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/detect"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/engine"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/features"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/firewall"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/flow"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/owners"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/proxy"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

const (
	grpcAddr      = ":9000"
	adminAddr     = ":9002"
	processorAddr = ":9003"
)

func main() {
	start := run
	switch command := strings.Join(os.Args[1:], " "); command {
	case "":
	case "routes":
		start = runRoutes
	case "processor":
		start = runProcessor
	case "detector":
		start = runDetector
	case "featurizer":
		start = runFeaturizer
	case "indexer":
		start = runIndexer
	case "topics":
		start = pipeline.Prepare
	case "features":
		// Events on standard input, rows on standard output; used to build datasets.
		if err := features.Offline(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "features:", err)
			os.Exit(1)
		}
		return
	case "rules":
		// The built-in detection rules over past events: what a model is compared with.
		if err := detect.Offline(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "rules:", err)
			os.Exit(1)
		}
		return
	case "dlq":
		start = pipeline.ShowDead
	case "dlq replay":
		start = pipeline.ReplayDead
	case "healthcheck":
		os.Exit(healthcheck(adminAddr, "/readyz"))
	case "healthcheck processor", "healthcheck detector", "healthcheck featurizer", "healthcheck indexer":
		os.Exit(healthcheck(processorAddr, "/readyz"))
	case "healthcheck routes":
		os.Exit(routesHealthcheck())
	default:
		slog.Error("unknown command", "command", command)
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	profile()
	if err := start(); err != nil {
		slog.Error("gateway stopped", "error", err)
		os.Exit(1)
	}
}

func healthcheck(address, path string) int {
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return 1
	}
	c := http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: secure}}
	resp, err := c.Get("https://127.0.0.1" + address + path)
	if err != nil || resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// keyFromEnv reads 32 bytes written as hexadecimal.
func keyFromEnv(name string) ([]byte, error) {
	key, err := hex.DecodeString(os.Getenv(name))
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("%s must be 64 hexadecimal digits", name)
	}
	return key, nil
}

func redisFromEnv() (*redis.Client, error) {
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return nil, fmt.Errorf("redis: %w", err)
	}
	return redis.NewClient(&redis.Options{
		Addr: env("AEGIS_REDIS_ADDR", "redis:6379"), Password: os.Getenv("AEGIS_REDIS_PASSWORD"), TLSConfig: secure,
		DialTimeout: 100 * time.Millisecond, ReadTimeout: 100 * time.Millisecond, WriteTimeout: 100 * time.Millisecond,
		PoolSize: 50, MaxRetries: -1, ContextTimeoutEnabled: true,
	}), nil
}

func run() error {
	pepper, token := os.Getenv("AEGIS_KEY_PEPPER"), os.Getenv("AEGIS_GATEWAY_TOKEN")
	if len(pepper) < 32 || len(token) < 32 {
		return fmt.Errorf("AEGIS_KEY_PEPPER and AEGIS_GATEWAY_TOKEN must be at least 32 characters")
	}
	trusted, err := keyFromEnv("AEGIS_BUNDLE_PUBLIC_KEY")
	if err != nil {
		return err
	}
	seed, err := keyFromEnv("AEGIS_ASSERTION_KEY")
	if err != nil {
		return err
	}
	signer, err := proxy.NewSigner(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return err
	}
	maxAge, err := time.ParseDuration(env("AEGIS_POLICY_MAX_AGE", "1h"))
	if err != nil {
		return fmt.Errorf("AEGIS_POLICY_MAX_AGE: %w", err)
	}
	drain, err := time.ParseDuration(env("AEGIS_DRAIN", "3s"))
	if err != nil {
		return fmt.Errorf("AEGIS_DRAIN: %w", err)
	}
	flood, err := strconv.Atoi(env("AEGIS_FLOOD_RPS", "200"))
	if err != nil {
		return fmt.Errorf("AEGIS_FLOOD_RPS: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	broker, err := pipeline.Connect("gateway") // connects lazily
	if err != nil {
		return err
	}
	defer broker.Close()
	if limit := os.Getenv("AEGIS_SPOOL_LIMIT_BYTES"); limit != "" {
		n, err := strconv.ParseInt(limit, 10, 64)
		if err != nil || n <= 0 {
			return fmt.Errorf("AEGIS_SPOOL_LIMIT_BYTES: %q", limit)
		}
		events.SetSpoolLimit(n)
	}
	sink := events.NewQueue(pipeline.Sender{Client: broker}, env("AEGIS_SPOOL_DIR", "/data/spool"))

	rdb, err := redisFromEnv()
	if err != nil {
		return err
	}
	defer rdb.Close()

	host, err := os.Hostname()
	if err != nil {
		return err
	}
	verifier := auth.NewVerifier(auth.NewKeys(), []byte(pepper))
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return err
	}
	// Envoy, the control plane and Prometheus reach the gateway over TLS only.
	served, err := labtls.ServerFromEnv("GATEWAY")
	if err != nil {
		return err
	}
	policies := &bundle.Client{
		URL: env("AEGIS_BUNDLE_URL", "https://control-plane:8000/internal/v1/bundle"), Token: token, TLS: secure,
		File: env("AEGIS_BUNDLE_FILE", "/data/bundle.json"), Interval: 2 * time.Second, OnChange: verifier.Purge,
		Key: trusted, Node: host, MaxAge: maxAge, Spool: sink.SpoolPercent,
	}
	go policies.Run(ctx)

	watcher, err := firewall.New()
	if err != nil {
		return err
	}
	watcher.Run()

	var draining atomic.Bool
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(served)), grpc.MaxConcurrentStreams(10_000))
	extprocv3.RegisterExternalProcessorServer(server, &proxy.Server{
		Engine: &engine.Engine{
			Owners:   owners.New(env("AEGIS_OWNER_SOCKET", "/run/aegis/owners.sock"), signer.OwnerLookup),
			Snapshot: policies.Snapshot, Stale: policies.Stale, Verifier: verifier, Limiter: ratelimit.New(rdb),
			Risks: risk.NewStore(rdb), Flows: flow.NewStore(rdb),
			Flood: ratelimit.NewLocal(), FloodRate: rate.Limit(flood), FloodBurst: flood * 2,
		},
		Sink: sink, GatewayID: host, Signer: signer, Firewall: watcher,
	})
	accesslogv3.RegisterAccessLogServiceServer(server, &proxy.AccessLog{Snapshot: policies.Snapshot, Sink: sink, GatewayID: host})
	// Envoy asks this every second and sends requests only to gateways that
	// say they are serving: ready once policies are loaded, no longer once
	// stopping. That is what lets a gateway be replaced without a failed request.
	checks := health.NewServer()
	healthpb.RegisterHealthServer(server, checks)
	checks.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	go func() {
		for tick := time.NewTicker(500 * time.Millisecond); ; {
			if !draining.Load() && policies.Snapshot() != nil {
				checks.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
			}
			select {
			case <-ctx.Done():
				tick.Stop()
				return
			case <-tick.C:
			}
		}
	}()

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /healthz", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if draining.Load() || policies.Snapshot() == nil {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	mux.Handle("POST /replay", replay(token))
	admin := &http.Server{Addr: adminAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, TLSConfig: served}
	failed := make(chan error, 2)
	go func() { failed <- admin.ListenAndServeTLS("", "") }()

	// The container publishes no ports; only the internal network reaches this.
	// nosemgrep: go.lang.security.audit.net.bind_all.avoid-bind-to-all-interfaces
	lis, err := net.Listen("tcp", grpcAddr)
	if err != nil {
		return err
	}
	go func() { failed <- server.Serve(lis) }()
	slog.Info("gateway started", "id", host)

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Tell Envoy first and keep answering until it has stopped sending new
	// requests here; then finish those in flight and write what is buffered.
	draining.Store(true)
	checks.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)
	slog.Info("draining", "for", drain)
	time.Sleep(drain)
	done := make(chan struct{})
	go func() { server.GracefulStop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		server.Stop()
	}
	flush, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	sink.Close(flush)
	return admin.Shutdown(flush)
}
