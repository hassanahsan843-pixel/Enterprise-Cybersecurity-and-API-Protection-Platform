// Package routes tells Envoy where backends are.
//
// It resolves names itself and gives Envoy only addresses that passed a check.
// If Envoy resolved the names, whoever controls a backend's DNS could point it
// at our own database after the check.
package routes

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	httpv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/upstreams/http/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	"github.com/envoyproxy/go-control-plane/pkg/cache/types"
	"github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	serverv3 "github.com/envoyproxy/go-control-plane/pkg/server/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

const (
	interval  = 2 * time.Second
	protocols = "envoy.extensions.upstreams.http.v3.HttpProtocolOptions"
	// Envoy's own file (compose.yaml): the authorities whose backends it accepts.
	authorities = "/tls/ca.pem"
)

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Server struct {
	Snapshot func() *policy.Snapshot
	Resolver Resolver
	// Allowed lists the networks in which backends may be.
	Allowed []netip.Prefix
	// Reserved names hosts of the platform itself, such as Envoy.
	Reserved []string

	cache   cache.SnapshotCache
	known   map[policy.Upstream][]netip.Addr
	refused map[string]bool // already logged
	version int64
	current string
	names   atomic.Pointer[map[netip.Addr][]string]
}

// Every Envoy gets the same configuration.
type everyone struct{}

func (everyone) ID(*corev3.Node) string { return "edge" }

func (s *Server) Register(ctx context.Context, g *grpc.Server) {
	s.cache = cache.NewSnapshotCache(true, everyone{}, nil)
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(g, serverv3.NewServer(ctx, s.cache, nil))
}

func (s *Server) Run(ctx context.Context) {
	for {
		if err := s.update(ctx); err != nil {
			slog.Error("routes not updated", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (s *Server) update(ctx context.Context) error {
	snap := s.Snapshot()
	if snap == nil {
		return nil // Envoy waits, and has no routes meanwhile
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	reserved := map[netip.Addr]bool{}
	for _, host := range s.Reserved {
		found, err := s.Resolver.LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return fmt.Errorf("reserved host %s: %w", host, err) // without it the check would be incomplete
		}
		for _, a := range found {
			reserved[a.Unmap()] = true
		}
	}
	known, refused := map[policy.Upstream][]netip.Addr{}, map[string]bool{}
	for _, u := range snap.Upstreams {
		found, err := s.Resolver.LookupNetIP(ctx, "ip4", u.Host)
		if err != nil {
			slog.Warn("backend name did not resolve; keeping its last addresses", "upstream", u.Name, "error", err)
			found = s.known[u]
		}
		for _, a := range found {
			a = a.Unmap()
			if reserved[a] || !s.permitted(a) {
				key := u.Name + " " + a.String()
				if !s.refused[key] {
					slog.Error("backend address refused", "upstream", u.Name, "address", a)
				}
				refused[key] = true
				continue
			}
			if !slices.Contains(known[u], a) {
				known[u] = append(known[u], a)
			}
		}
		slices.SortFunc(known[u], netip.Addr.Compare)
	}
	s.known, s.refused = known, refused
	byAddress := map[netip.Addr][]string{}
	for u, addresses := range known {
		for _, a := range addresses {
			byAddress[a] = append(byAddress[a], u.Name)
		}
	}
	for _, list := range byAddress {
		slices.Sort(list)
	}
	s.names.Store(&byAddress)
	return s.publish(ctx, snap.Upstreams)
}

// Backends returns the names of the backends at an address.
func (s *Server) Backends(a netip.Addr) []string {
	if names := s.names.Load(); names != nil {
		return (*names)[a]
	}
	return nil
}

func (s *Server) permitted(a netip.Addr) bool {
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false // even if someone allows a network this wide
	}
	return slices.ContainsFunc(s.Allowed, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s *Server) publish(ctx context.Context, upstreams []policy.Upstream) error {
	upstreams = slices.Clone(upstreams)
	slices.SortFunc(upstreams, func(a, b policy.Upstream) int { return strings.Compare(a.Name, b.Name) })
	var text strings.Builder
	var clusters []types.Resource
	for _, u := range upstreams {
		fmt.Fprintln(&text, u, s.known[u])
		c, err := cluster(u, s.known[u])
		if err != nil {
			return err
		}
		clusters = append(clusters, c)
	}
	if text.String() == s.current && s.version > 0 {
		return nil
	}
	// Based on time, so that a restarted server never repeats a number.
	version := max(time.Now().UnixNano(), s.version+1)
	snapshot, err := cache.NewSnapshot(fmt.Sprint(version), map[resource.Type][]types.Resource{resource.ClusterType: clusters})
	if err != nil {
		return err
	}
	if err := s.cache.SetSnapshot(ctx, "edge", snapshot); err != nil {
		return err
	}
	s.version, s.current = version, text.String()
	slog.Info("routes published", "backends", len(clusters))
	return nil
}

// A backend that keeps failing (5xx from Envoy's point of view: refused
// connections, resets, timeouts, 502 to 504) is taken out for a while, so
// callers get a quick 503 instead of each waiting for the timeout. One host
// per backend in the lab, so all of it may be taken out.
var ejection = &clusterv3.OutlierDetection{
	ConsecutiveGatewayFailure:          wrapperspb.UInt32(5),
	EnforcingConsecutiveGatewayFailure: wrapperspb.UInt32(100),
	Consecutive_5Xx:                    wrapperspb.UInt32(1000), // the backend's own 500s are its answer
	Interval:                           durationpb.New(time.Second),
	BaseEjectionTime:                   durationpb.New(10 * time.Second),
	MaxEjectionPercent:                 wrapperspb.UInt32(100),
}

// Includes the TLS handshake, which takes a busy backend more than a second. When
// one connection is given up, Envoy also fails every request waiting for one, so
// a short limit turns a slow moment into dozens of refused customers.
const connectTimeout = 5 * time.Second

// A backend gets at most this many connections at once; further requests wait
// in a bounded queue, then fail fast with 503. Without a cap Envoy opens one
// connection per waiting request, and a backend that slows down is handed ever
// more connections, which slows it down further.
var breakers = &clusterv3.CircuitBreakers{Thresholds: []*clusterv3.CircuitBreakers_Thresholds{{
	MaxConnections:     wrapperspb.UInt32(64),
	MaxPendingRequests: wrapperspb.UInt32(1024),
	MaxRequests:        wrapperspb.UInt32(1024),
	MaxRetries:         wrapperspb.UInt32(3),
}}}

// secure makes Envoy talk TLS to a backend and check that its certificate is for
// the registered name. There is no plaintext alternative: a request carries the
// customer's token. It also means that an address someone else took over, even
// one in the permitted network, gets nothing.
func secure(host string) (*corev3.TransportSocket, error) {
	settings, err := anypb.New(&tlsv3.UpstreamTlsContext{
		Sni: host,
		CommonTlsContext: &tlsv3.CommonTlsContext{
			TlsParams: &tlsv3.TlsParameters{TlsMinimumProtocolVersion: tlsv3.TlsParameters_TLSv1_2},
			ValidationContextType: &tlsv3.CommonTlsContext_ValidationContext{ValidationContext: &tlsv3.CertificateValidationContext{
				TrustedCa: &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: authorities}},
				MatchTypedSubjectAltNames: []*tlsv3.SubjectAltNameMatcher{{
					SanType: tlsv3.SubjectAltNameMatcher_DNS,
					Matcher: &matcherv3.StringMatcher{MatchPattern: &matcherv3.StringMatcher_Exact{Exact: host}},
				}},
			}},
		},
	})
	if err != nil {
		return nil, err
	}
	return &corev3.TransportSocket{
		Name:       "envoy.transport_sockets.tls",
		ConfigType: &corev3.TransportSocket_TypedConfig{TypedConfig: settings},
	}, nil
}

func cluster(u policy.Upstream, addresses []netip.Addr) (*clusterv3.Cluster, error) {
	options, err := anypb.New(&httpv3.HttpProtocolOptions{
		// Drop idle connections before the backend does. Closing at the same
		// moment as a new request would lose that request.
		CommonHttpProtocolOptions: &corev3.HttpProtocolOptions{IdleTimeout: durationpb.New(3 * time.Second)},
		UpstreamProtocolOptions: &httpv3.HttpProtocolOptions_ExplicitHttpConfig_{ExplicitHttpConfig: &httpv3.HttpProtocolOptions_ExplicitHttpConfig{
			ProtocolConfig: &httpv3.HttpProtocolOptions_ExplicitHttpConfig_HttpProtocolOptions{HttpProtocolOptions: &corev3.Http1ProtocolOptions{}},
		}},
	})
	if err != nil {
		return nil, err
	}
	socket, err := secure(u.Host)
	if err != nil {
		return nil, err
	}
	var endpoints []*endpointv3.LbEndpoint
	for _, a := range addresses {
		endpoints = append(endpoints, &endpointv3.LbEndpoint{HostIdentifier: &endpointv3.LbEndpoint_Endpoint{Endpoint: &endpointv3.Endpoint{
			Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
				Address: a.String(), PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: uint32(u.Port)},
			}}},
		}}})
	}
	return &clusterv3.Cluster{
		Name:                          u.Name,
		ClusterDiscoveryType:          &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC},
		ConnectTimeout:                durationpb.New(connectTimeout),
		TypedExtensionProtocolOptions: map[string]*anypb.Any{protocols: options},
		TransportSocket:               socket,
		CircuitBreakers:               breakers,
		OutlierDetection:              ejection,
		LoadAssignment: &endpointv3.ClusterLoadAssignment{
			ClusterName: u.Name, Endpoints: []*endpointv3.LocalityLbEndpoints{{LbEndpoints: endpoints}},
		},
	}, nil
}
