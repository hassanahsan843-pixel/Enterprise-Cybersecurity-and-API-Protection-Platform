package routes

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	"github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

type names map[string]string

func (n names) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if n[host] == "" {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(n[host])}, nil
}

func TestOnlyCheckedAddressesReachEnvoy(t *testing.T) {
	dns := names{
		"edge.test": "10.9.0.2", "good.test": "10.9.0.10", "database.test": "172.20.0.5", "self.test": "10.9.0.2",
		"local.test": "127.0.0.1", "metadata.test": "169.254.169.254", "moves.test": "10.9.0.11",
	}
	snap := &policy.Snapshot{}
	for _, n := range []string{"good", "database", "self", "local", "metadata", "moves", "missing"} {
		snap.Upstreams = append(snap.Upstreams, policy.Upstream{Name: n, Host: n + ".test", Port: 8000})
	}
	s := &Server{Snapshot: func() *policy.Snapshot { return snap }, Resolver: dns, Reserved: []string{"edge.test"},
		// Deliberately too wide, to show that some addresses are never used.
		Allowed: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24"), netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16")}}
	s.Register(context.Background(), grpc.NewServer()) // nosemgrep: go.grpc.security.grpc-server-insecure-connection.grpc-server-insecure-connection -- never listens

	check := func(want map[string]string) string {
		t.Helper()
		if err := s.update(context.Background()); err != nil {
			t.Fatal(err)
		}
		got, err := s.cache.GetSnapshot("edge")
		if err != nil {
			t.Fatal(err)
		}
		for name, r := range got.GetResources(resource.ClusterType) {
			address := ""
			for _, e := range r.(*clusterv3.Cluster).GetLoadAssignment().GetEndpoints()[0].GetLbEndpoints() {
				address += e.GetEndpoint().GetAddress().GetSocketAddress().GetAddress()
			}
			if address != want[name] {
				t.Errorf("%s goes to %q, want %q", name, address, want[name])
			}
		}
		return got.GetVersion(resource.ClusterType)
	}
	want := map[string]string{"good": "10.9.0.10", "moves": "10.9.0.11"}
	first := check(want)
	if got := s.Backends(netip.MustParseAddr("10.9.0.10")); len(got) != 1 || got[0] != "good" {
		t.Error("the backend at 10.9.0.10 is called ", got)
	}
	if got := s.Backends(netip.MustParseAddr("172.20.0.5")); got != nil {
		t.Error("a refused address counts as a backend: ", got)
	}
	if check(want) != first {
		t.Error("an unchanged configuration was published again")
	}
	// Rebinding: a name that was fine now points at our database.
	dns["moves.test"] = "172.20.0.5"
	delete(dns, "good.test") // an outage of DNS keeps the last address
	if check(map[string]string{"good": "10.9.0.10"}) == first {
		t.Error("the change was not published")
	}
	// Without knowing our own addresses nothing may change.
	delete(dns, "edge.test")
	if s.update(context.Background()) == nil {
		t.Error("an incomplete check was accepted")
	}
}

// A slow or failing backend must not hold every caller until the timeout.
func TestBackendsAreCappedAndEjected(t *testing.T) {
	c, err := cluster(policy.Upstream{Name: "bank", Host: "bank.test", Port: 8000}, []netip.Addr{netip.MustParseAddr("10.9.0.10")})
	if err != nil {
		t.Fatal(err)
	}
	limits := c.GetCircuitBreakers().GetThresholds()
	if len(limits) != 1 || limits[0].GetMaxConnections().GetValue() == 0 || limits[0].GetMaxPendingRequests().GetValue() == 0 {
		t.Errorf("no connection cap: %v", limits)
	}
	if wait := c.GetConnectTimeout().AsDuration(); wait < 5*time.Second {
		t.Errorf("a connection is given up after %s, and every waiting request with it", wait)
	}
	out := c.GetOutlierDetection()
	if out.GetConsecutiveGatewayFailure().GetValue() == 0 || out.GetEnforcingConsecutiveGatewayFailure().GetValue() != 100 {
		t.Errorf("failing backends are not taken out: %v", out)
	}
	if out.GetMaxEjectionPercent().GetValue() != 100 {
		t.Errorf("a backend's only host could not be taken out: %v", out)
	}
}

// Requests carry customers' tokens: only TLS, and only to the registered name.
func TestBackendsMustProveTheirName(t *testing.T) {
	c, err := cluster(policy.Upstream{Name: "bank", Host: "bank.test", Port: 8000}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got tlsv3.UpstreamTlsContext
	if err := c.GetTransportSocket().GetTypedConfig().UnmarshalTo(&got); err != nil {
		t.Fatal("no TLS to the backend: ", err)
	}
	check := got.GetCommonTlsContext().GetValidationContext()
	names := check.GetMatchTypedSubjectAltNames()
	if len(names) != 1 || names[0].GetMatcher().GetExact() != "bank.test" || got.GetSni() != "bank.test" {
		t.Errorf("the backend's name is not checked: %v", names)
	}
	if check.GetTrustedCa().GetFilename() == "" || check.GetTrustChainVerification() != tlsv3.CertificateValidationContext_VERIFY_TRUST_CHAIN {
		t.Error("any certificate would do")
	}
	if got.GetCommonTlsContext().GetTlsParams().GetTlsMinimumProtocolVersion() < tlsv3.TlsParameters_TLSv1_2 {
		t.Error("old protocol versions are accepted")
	}
}
