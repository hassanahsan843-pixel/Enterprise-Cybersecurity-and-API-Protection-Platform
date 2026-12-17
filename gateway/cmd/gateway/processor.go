package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
)

// runProcessor stores events. It is the only process here with database access.
func runProcessor() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, os.Getenv("AEGIS_EVENTS_URL")) // connects lazily
	if err != nil {
		return err
	}
	defer pool.Close()
	p := &pipeline.Processor{Pool: pool, Topics: pipeline.Standard}
	if p.Client, err = pipeline.Connect("processor", p.Consumer()...); err != nil {
		return err
	}
	defer p.Client.Close()

	mux := http.NewServeMux()
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !p.Ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
	server := &http.Server{Addr: processorAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- server.ListenAndServe() }()
	slog.Info("processor started")
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	select {
	case err := <-failed:
		return err
	case <-done:
		return server.Close()
	}
}
