package main

import (
	"log/slog"
	"net/http"
	"net/http/pprof"
	"os"
	"time"
)

// profile serves Go's profiler, only when AEGIS_PPROF=1 and only on the
// container's own loopback: reached with `docker run --network container:...`,
// never through a published port. Used to find what a load test costs.
func profile() {
	if os.Getenv("AEGIS_PPROF") != "1" {
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	server := &http.Server{Addr: "127.0.0.1:6060", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	slog.Warn("profiler on", "address", server.Addr)
	go func() { slog.Error("profiler stopped", "error", server.ListenAndServe()) }()
}
