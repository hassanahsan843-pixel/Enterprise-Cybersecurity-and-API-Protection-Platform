package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/bundle"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/egress"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/routes"
)

// The route server has no network port. Envoy reaches it through this socket.
func routesSocket() string { return env("AEGIS_ROUTES_SOCKET", "/run/aegis/routes.sock") }

func routesHealthcheck() int {
	c, err := net.DialTimeout("unix", routesSocket(), time.Second)
	if err != nil {
		return 1
	}
	_ = c.Close()
	return 0
}

func networks(name string) (out []netip.Prefix, err error) {
	for _, text := range strings.Fields(strings.ReplaceAll(os.Getenv(name), ",", " ")) {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// runRoutes is a separate process because it must resolve names on the
// backends' network, where the decision engine has no business.
func runRoutes() error {
	trusted, err := keyFromEnv("AEGIS_BUNDLE_PUBLIC_KEY")
	if err != nil {
		return err
	}
	allowed, err := networks("AEGIS_UPSTREAM_NETWORKS")
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return errors.New("AEGIS_UPSTREAM_NETWORKS is empty")
	}
	lab, err := networks("AEGIS_EGRESS_LAB_NETWORKS")
	if err != nil {
		return err
	}
	secure, err := labtls.ClientFromEnv()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	config := &bundle.Client{
		URL: env("AEGIS_BUNDLE_URL", "https://control-plane:8000/internal/v1/bundle"), Token: os.Getenv("AEGIS_GATEWAY_TOKEN"), TLS: secure,
		File: env("AEGIS_BUNDLE_FILE", "/data/bundle.json"), Interval: 2 * time.Second, OnChange: func() {},
		Key: trusted, MaxAge: time.Hour,
	}
	go config.Run(ctx)

	socket := routesSocket()
	if err := os.Remove(socket); err != nil && !os.IsNotExist(err) {
		return err
	}
	lis, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	// Envoy runs as another user. Only its container shares this directory.
	if err := os.Chmod(socket, 0o666); err != nil { // #nosec G302
		return err
	}
	// No TLS: this is a Unix socket that only Envoy and the gateways can open.
	server := grpc.NewServer() // nosemgrep: go.grpc.security.grpc-server-insecure-connection.grpc-server-insecure-connection
	s := &routes.Server{
		Snapshot: config.Snapshot, Resolver: net.DefaultResolver, Allowed: allowed,
		Reserved: strings.Fields(os.Getenv("AEGIS_RESERVED_HOSTS")),
	}
	s.Register(ctx, server)
	extprocv3.RegisterExternalProcessorServer(server, &egress.Server{
		Snapshot: config.Snapshot, Backends: s.Backends, Resolver: net.DefaultResolver, Lab: lab,
	})
	go s.Run(ctx)
	go func() { <-ctx.Done(); server.Stop() }()
	slog.Info("route server started")
	return server.Serve(lis)
}
