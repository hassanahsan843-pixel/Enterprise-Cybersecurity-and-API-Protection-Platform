package proxy

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

// observed compares what Envoy handled with what the gateway decided.
// "uninspected" must stay at zero: it would mean a request got a reply that
// nobody can account for.
var observed = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_envoy_requests_total", Help: "Requests in Envoy's access log, by who handled them."}, []string{"handled_by"})

// AccessLog receives Envoy's access log. Requests that Envoy refuses while
// parsing never reach the processor, so their events are created here.
type AccessLog struct {
	accesslogv3.UnimplementedAccessLogServiceServer
	Snapshot  func() *policy.Snapshot
	Sink      events.Sink
	GatewayID string
}

func (a *AccessLog) StreamAccessLogs(stream accesslogv3.AccessLogService_StreamAccessLogsServer) error {
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&accesslogv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		for _, entry := range msg.GetHttpLogs().GetLogEntry() {
			a.observe(entry)
		}
	}
}

// classify says who handled a request, from Envoy's own account of it.
func classify(detail string, decided bool) (handledBy, reason string) {
	switch {
	case strings.HasPrefix(detail, "http1."), strings.HasPrefix(detail, "http2."), strings.HasPrefix(detail, "http3."),
		detail == "path_normalization_failed", detail == "missing_host_header", detail == "missing_path_rejected":
		return "envoy_refused", "PROTOCOL_ERROR"
	case strings.HasPrefix(detail, "ext_proc_error"):
		return "processor_failed", "PROCESSOR_FAILED"
	case strings.Contains(detail, "rate_limited"):
		return "envoy_refused", "EDGE_FLOOD"
	case decided, detail == blockedDetail:
		return "gateway", ""
	case strings.HasPrefix(detail, "downstream_"), detail == "request_overall_timeout", detail == "request_header_timeout", detail == "stream_idle_timeout":
		return "client_gone", "CLIENT_ABORTED"
	}
	return "uninspected", "UNINSPECTED"
}

func (a *AccessLog) observe(e *datav3.HTTPAccessLogEntry) {
	detail := e.GetResponse().GetResponseCodeDetails()
	handledBy, reason := classify(detail, e.GetRequest().GetRequestHeaders()[decisionHeader] != "")
	observed.WithLabelValues(handledBy).Inc()
	if reason == "" {
		return
	}
	ev := events.Event{
		SchemaVersion: 1, EventID: newID(), OccurredAt: time.Now().UTC(), EventType: "PROTOCOL_VIOLATION", Severity: "MEDIUM",
		Action: "BLOCKED", ReasonCode: reason, HTTPMethod: corev3.RequestMethod_name[int32(e.GetRequest().GetRequestMethod())],
		Path: events.Clean(e.GetRequest().GetPath(), 1024), StatusCode: int(e.GetResponse().GetResponseCode().GetValue()),
		RequestID: events.Clean(e.GetRequest().GetRequestId(), 64), GatewayID: a.GatewayID,
	}
	switch reason {
	case "EDGE_FLOOD":
		ev.EventType = "RATE_LIMIT_EXCEEDED"
	case "PROCESSOR_FAILED", "UNINSPECTED":
		ev.EventType, ev.Severity = "GATEWAY_ERROR", "CRITICAL"
	case "CLIENT_ABORTED":
		ev.Severity = "LOW"
	}
	if start := e.GetCommonProperties().GetStartTime(); start != nil {
		ev.OccurredAt = start.AsTime()
	}
	if ip, err := netip.ParseAddr(e.GetCommonProperties().GetDownstreamRemoteAddress().GetSocketAddress().GetAddress()); err == nil {
		ev.SourceIP = events.Ptr(ip.Unmap().String())
	}
	if snap := a.Snapshot(); snap != nil {
		if t := snap.ByHost(strings.ToLower(strings.Split(e.GetRequest().GetAuthority(), ":")[0])); t != nil {
			ev.TenantID = &t.ID
		}
	}
	a.Sink.Emit(ev)
}
