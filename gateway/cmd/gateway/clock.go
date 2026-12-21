package main

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// The process's clock, read at scrape time. Prometheus compares it with its own
// (AegisClockDrift): token expiry and replay windows depend on clocks agreeing.
var _ = promauto.NewGaugeFunc(prometheus.GaugeOpts{
	Name: "aegis_clock_seconds",
	Help: "This process's clock, as a Unix time, when scraped.",
}, func() float64 { return float64(time.Now().UnixNano()) / 1e9 })
