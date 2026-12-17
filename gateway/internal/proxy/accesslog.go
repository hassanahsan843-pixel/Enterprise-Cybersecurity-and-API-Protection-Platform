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

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/egress"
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
	log := ""
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&accesslogv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		if id := msg.GetIdentifier(); id != nil {
			log = id.GetLogName() // only the first message has it
		}
		for _, entry := range msg.GetHttpLogs().GetLogEntry() {
			if log == "egress" {
				a.outbound(entry)
				continue
			}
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

// outbound records a connection that a backend wanted to open. The decision was
// made by the route server, which has no access to the event stream.
func (a *AccessLog) outbound(e *datav3.HTTPAccessLogEntry) {
	common := e.GetCommonProperties()
	method := corev3.RequestMethod_name[int32(e.GetRequest().GetRequestMethod())]
	code := int(e.GetResponse().GetResponseCode().GetValue())
	// A tunnel is reported when it opens, so that a long one is seen at once.
	if method == "CONNECT" && code == 200 && common.GetAccessLogType() != datav3.AccessLogType_DownstreamTunnelSuccessfullyEstablished {
		return
	}
	decision := common.GetMetadata().GetFilterMetadata()[egress.Namespace].GetFields()
	text := func(name string) string { return decision[name].GetStringValue() }
	ev := events.Event{
		SchemaVersion: 1, EventID: newID(), OccurredAt: time.Now().UTC(), EventType: "EGRESS_VIOLATION", Severity: "HIGH", Action: "BLOCKED",
		ReasonCode: text("reason"), HTTPMethod: method, Path: events.Clean(text("destination"), 1024), StatusCode: code,
		RequestID: newID().String(), GatewayID: a.GatewayID, PolicyID: events.Ptr(text("policy")),
	}
	switch ev.ReasonCode {
	case egress.Allowed:
		ev.EventType, ev.Severity, ev.Action = "REQUEST_ALLOWED", "INFO", "ALLOWED"
	case egress.Forbidden:
		ev.Severity = "CRITICAL"
	case egress.Unresolved:
		ev.EventType, ev.Severity = "GATEWAY_ERROR", "LOW"
	case "":
		// Envoy refused it by itself, or could not ask.
		_, ev.ReasonCode = classify(e.GetResponse().GetResponseCodeDetails(), false)
		ev.EventType, ev.Path = "GATEWAY_ERROR", events.Clean(e.GetRequest().GetAuthority(), 1024)
	}
	if start := common.GetStartTime(); start != nil {
		ev.OccurredAt = start.AsTime()
	}
	if ip, err := netip.ParseAddr(common.GetDownstreamRemoteAddress().GetSocketAddress().GetAddress()); err == nil {
		ev.SourceIP = events.Ptr(ip.Unmap().String())
	}
	if snap, upstream := a.Snapshot(), text("upstream"); snap != nil && upstream != "" {
		ev.PrincipalKind, ev.PrincipalID = events.Ptr("backend"), &upstream
		if t := snap.Owner(upstream); t != nil {
			ev.TenantID = &t.ID
		}
	}
	a.Sink.Emit(ev)
	if decision["unlisted"].GetBoolValue() && ev.ReasonCode == egress.Allowed {
		ev.EventID, ev.EventType, ev.Severity, ev.Action, ev.ReasonCode = newID(), "EGRESS_VIOLATION", "MEDIUM", "MONITORED", egress.NotAllowed
		a.Sink.Emit(ev)
	}
}
