// Package egress decides which outside servers a backend may talk to.
//
// It resolves the name itself and tells Envoy which address to connect to. If
// Envoy resolved the name again, its owner could answer with an internal
// address the second time.
package egress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

// Namespace is where Envoy finds our decision. Requests cannot write to it.
const Namespace = "aegis.egress"

const (
	Allowed        = "EGRESS_ALLOWED"
	NotAllowed     = "EGRESS_NOT_ALLOWED"       // no policy lists the destination
	Forbidden      = "EGRESS_ADDRESS_FORBIDDEN" // the name leads to an internal address
	UnknownSource  = "EGRESS_UNKNOWN_SOURCE"    // the caller is not a registered backend
	BadDestination = "EGRESS_DESTINATION_INVALID"
	Unresolved     = "EGRESS_UNRESOLVED"
)

// Decision is the outcome for one request or tunnel.
type Decision struct {
	Reason   string
	Upstream string // the backend that asks
	PolicyID string
	// Unlisted is set when a policy that only watches would have refused.
	Unlisted    bool
	Destination string         // host:port as asked for
	Address     netip.AddrPort // only if allowed
}

type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Snapshot func() *policy.Snapshot
	// Backends returns the names registered for an address.
	Backends func(netip.Addr) []string
	Resolver Resolver
	// Lab opens documentation networks, which the lab uses as its internet.
	Lab []netip.Prefix
}

// special lists networks that are not the public internet (IANA registry).
var special = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
	"192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
	"224.0.0.0/4", "240.0.0.0/4")

// documentation is the only part of it that configuration may open.
var documentation = prefixes("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")

func prefixes(list ...string) (out []netip.Prefix) {
	for _, p := range list {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func within(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (s *Server) public(a netip.Addr) bool {
	if !a.Is4() {
		return false // we ask for IPv4 only
	}
	return !within(special, a) || within(s.Lab, a) && within(documentation, a)
}

// name is strict: no addresses, in any notation, and nothing that another
// program could read differently.
var name = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{0,62}$`)

func parse(authority, method, scheme string) (string, uint16, error) {
	host, text, err := net.SplitHostPort(authority)
	if err != nil {
		if method == http.MethodConnect {
			return "", 0, errors.New("no port")
		}
		host, text = authority, "80"
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	port, err := strconv.ParseUint(text, 10, 16)
	if err != nil || port == 0 || len(host) > 253 || !name.MatchString(host) {
		return "", 0, errors.New("not a host name and port")
	}
	// An https address without a tunnel would be sent in the clear.
	if method != http.MethodConnect && scheme != "http" {
		return "", 0, errors.New("https needs a tunnel")
	}
	return host, uint16(port), nil
}

// Decide answers one question: may the backend at this address connect there?
func (s *Server) Decide(ctx context.Context, source netip.Addr, method, authority, scheme string) Decision {
	d := Decision{Reason: UnknownSource, Destination: authority}
	snap, backends := s.Snapshot(), s.Backends(source)
	if snap == nil || len(backends) == 0 {
		return d
	}
	d.Upstream = backends[0]
	host, port, err := parse(authority, method, scheme)
	if err != nil {
		d.Reason = BadDestination
		return d
	}
	d.Destination = net.JoinHostPort(host, strconv.Itoa(int(port)))

	// Without any policy nothing is allowed. A policy that only watches lets
	// unlisted names pass, unless another one enforces.
	d.Reason = NotAllowed
	listed, watching := false, ""
	for _, backend := range backends {
		for _, rule := range snap.Egress(backend) {
			switch {
			case slices.Contains(rule.Hosts[host], port):
				listed, d.Upstream, d.PolicyID = true, backend, rule.PolicyID
			case listed:
			case rule.Monitor:
				watching = rule.PolicyID
			default:
				d.Upstream, d.PolicyID = backend, rule.PolicyID
			}
		}
	}
	if !listed && d.PolicyID == "" && watching != "" {
		d.PolicyID, d.Unlisted = watching, true
	}
	if !listed && !d.Unlisted {
		return d
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	found, err := s.Resolver.LookupNetIP(ctx, "ip4", host)
	if err != nil || len(found) == 0 {
		d.Reason = Unresolved
		return d
	}
	for _, a := range found {
		// One internal address among others is no accident.
		if !s.public(a.Unmap()) {
			d.Reason = Forbidden
			return d
		}
	}
	d.Reason, d.Address = Allowed, netip.AddrPortFrom(found[0].Unmap(), port)
	return d
}

// Process handles one request. Envoy sends only its headers.
func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		headers := msg.GetRequestHeaders()
		if headers == nil {
			return status.Error(codes.InvalidArgument, "unexpected message")
		}
		var source netip.Addr
		for _, attrs := range msg.GetAttributes() {
			if a, err := netip.ParseAddrPort(attrs.GetFields()["source.address"].GetStringValue()); err == nil {
				source = a.Addr().Unmap()
			}
		}
		h := headers.GetHeaders()
		resp, err := answer(s.Decide(stream.Context(), source, value(h, ":method"), value(h, ":authority"), value(h, ":scheme")))
		if err != nil {
			return err
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func answer(d Decision) (*extprocv3.ProcessingResponse, error) {
	fields := map[string]any{"reason": d.Reason, "upstream": d.Upstream, "policy": d.PolicyID, "destination": d.Destination, "unlisted": d.Unlisted}
	resp := &extprocv3.ProcessingResponse{}
	if d.Reason == Allowed {
		fields["address"] = d.Address.String()
		resp.Response = &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}}
	} else {
		slog.Warn("outbound connection refused", "reason", d.Reason, "backend", d.Upstream, "destination", d.Destination)
		code := typev3.StatusCode_Forbidden
		if d.Reason == Unresolved {
			code = typev3.StatusCode_BadGateway
		}
		// The reader is a developer of the backend, who needs to know why.
		resp.Response = &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: code}, Body: []byte("outbound connection refused: " + d.Reason + "\n"), Details: "aegis_egress",
		}}
	}
	data, err := structpb.NewStruct(map[string]any{Namespace: fields})
	resp.DynamicMetadata = data
	return resp, err
}

func value(h *corev3.HeaderMap, key string) string {
	for _, kv := range h.GetHeaders() {
		if kv.GetKey() == key {
			return string(kv.GetRawValue()) + kv.GetValue()
		}
	}
	return ""
}
