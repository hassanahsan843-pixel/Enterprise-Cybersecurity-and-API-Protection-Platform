package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/detect"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/features"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/search"
)

// runProcessor stores events. Only it and the detector have database access.
func runProcessor() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	config, err := pgxpool.ParseConfig(os.Getenv("AEGIS_EVENTS_URL"))
	if err != nil {
		return err
	}
	labtls.Postgres(&config.ConnConfig.Config, secure)
	pool, err := pgxpool.NewWithConfig(ctx, config) // connects lazily
	if err != nil {
		return err
	}
	defer pool.Close()
	p := &pipeline.Processor{Pool: pool, Topics: pipeline.Standard}
	if p.Client, err = pipeline.Connect("processor", p.Consumer()...); err != nil {
		return err
	}
	defer p.Client.Close()
	return serve(ctx, "processor", p)
}

// runDetector looks for attacks in the same stream, independently of storing it.
func runDetector() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	rdb, err := redisFromEnv()
	if err != nil {
		return err
	}
	defer rdb.Close()
	return serve(ctx, "detector", &detect.Detector{
		Database: os.Getenv("AEGIS_EVENTS_URL"), TLS: secure, Topic: pipeline.Standard.Raw, Scores: risk.NewStore(rdb),
		Connect: func(opts ...kgo.Opt) (*kgo.Client, error) { return pipeline.Connect("detector", opts...) },
	})
}

// runFeaturizer turns the event stream into one row per client and minute, for
// the scoring worker. Nothing waits for it.
func runFeaturizer() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return serve(ctx, "featurizer", &features.Live{
		Connect: func(opts ...kgo.Opt) (*kgo.Client, error) { return pipeline.Connect("features", opts...) },
	})
}

// runIndexer copies events into OpenSearch for search. The database stays the record.
func runIndexer() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	url := os.Getenv("AEGIS_OPENSEARCH_URL")
	if url == "" {
		return errors.New("AEGIS_OPENSEARCH_URL is required")
	}
	ca, err := base64.StdEncoding.DecodeString(os.Getenv("AEGIS_CA_CERT"))
	if err != nil {
		return fmt.Errorf("AEGIS_CA_CERT: %w", err)
	}
	return serve(ctx, "indexer", &search.Indexer{
		Connect: func(opts ...kgo.Opt) (*kgo.Client, error) { return pipeline.Connect("indexer", opts...) },
		URL:     url, Prefix: "events", CA: ca,
		User: os.Getenv("AEGIS_OPENSEARCH_USER"), Password: os.Getenv("AEGIS_OPENSEARCH_PASSWORD"),
	})
}

type worker interface {
	Ready() bool
	Run(context.Context)
}

func serve(ctx context.Context, name string, w worker) error {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /readyz", func(out http.ResponseWriter, _ *http.Request) {
		if !w.Ready() {
			out.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	served, err := labtls.ServerFromEnv("WORKERS")
	if err != nil {
		return err
	}
	server := &http.Server{Addr: processorAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, TLSConfig: served}
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServeTLS("", "") }()
	slog.Info(name + " started")
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	select {
	case err := <-failed:
		return err
	case <-done:
		return server.Close()
	}
}
