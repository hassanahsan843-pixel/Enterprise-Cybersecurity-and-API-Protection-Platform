// Package proxy adapts the decision engine to Envoy.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/google/uuid"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/engine"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/firewall"
)

const (
	// Envoy picks the backend from this header, so without a gateway
	// decision there is no route at all.
	upstreamHeader = "x-aegis-upstream"
	decisionHeader = "x-aegis-decision"
	// assertionHeader proves to the backend that we approved this request.
	assertionHeader = "x-aegis-assertion"
	// blockedDetail marks our replies in Envoy's access log.
	blockedDetail = "aegis_blocked"
	// maxReply is what Envoy can hold back: per_connection_buffer_limit_bytes.
	maxReply = 128 << 10
)

var (
	decisions  = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_decisions_total", Help: "Decisions by outcome."}, []string{"action", "reason"})
	decideTime = promauto.NewHistogram(prometheus.HistogramOpts{Name: "aegis_decision_seconds", Help: "Time in gateway logic per request.",
		Buckets: []float64{.0001, .00025, .0005, .001, .002, .003, .005, .01, .015, .03, .1, .5}})
)

type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Engine    *engine.Engine
	Sink      events.Sink
	GatewayID string
	Signer    *Signer
	Firewall  *firewall.Firewall
}

// exchange is the state of one HTTP request on one gRPC stream.
type exchange struct {
	req      engine.Request
	id       uuid.UUID
	started  time.Time
	spent    time.Duration
	reason   string // set once decided
	waiting  bool   // the body is still to come
	recorded bool
	reply    *engine.Reply // held back until its body is read
	body     []byte        // for the firewall
}

func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	x := &exchange{started: time.Now(), id: newID()}
	// A client that disconnects early still leaves a record.
	defer func() {
		if x.reason != "" && !x.recorded {
			if x.reply != nil {
				// The reply never reached the client: it was too large for
				// Envoy without announcing so, or one side went away.
				x.reason = "RESPONSE_INCOMPLETE"
				s.record(x, http.StatusBadGateway)
				return
			}
			s.record(x, 499)
		}
	}()
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) || status.Code(err) == codes.Canceled {
			return nil
		}
		if err != nil {
			return err
		}
		resp, err := s.handle(stream.Context(), x, msg)
		if err != nil {
			return err
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

func (s *Server) handle(ctx context.Context, x *exchange, msg *extprocv3.ProcessingRequest) (*extprocv3.ProcessingResponse, error) {
	begin := time.Now()
	defer func() { x.spent += time.Since(begin) }()
	switch m := msg.Request.(type) {
	case *extprocv3.ProcessingRequest_RequestHeaders:
		x.req = parse(m.RequestHeaders, msg)
		x.reason, x.waiting = s.Engine.Headers(ctx, &x.req)
		if x.reason != "ALLOWED" {
			return s.block(x, begin), nil
		}
		return s.forward(x)

	case *extprocv3.ProcessingRequest_RequestBody:
		if !x.waiting {
			x.reason = "BODY_UNEXPECTED"
			return s.block(x, begin), nil
		}
		x.waiting, x.body = false, m.RequestBody.GetBody()
		if x.reason = s.Engine.Body(ctx, &x.req, m.RequestBody.GetBody()); x.reason != "ALLOWED" {
			return s.block(x, begin), nil
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}}}, nil

	case *extprocv3.ProcessingRequest_ResponseHeaders:
		if x.reason == "" {
			// Envoy answered by itself before asking us, for instance because
			// the path was malformed. Its access log creates the event.
			return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}}, nil
		}
		code, _ := strconv.Atoi(header(m.ResponseHeaders.GetHeaders(), ":status"))
		x.spent += time.Since(begin)
		begin = time.Now()
		// Backend failures can carry stack traces and host names.
		if code >= 500 {
			if code != http.StatusServiceUnavailable && code != http.StatusGatewayTimeout {
				code = http.StatusBadGateway
			}
			if !x.recorded {
				s.record(x, code)
			}
			return reply(x, code), nil
		}
		remove := []string{"server", "x-powered-by"}
		if x.req.InspectsReply() {
			h := m.ResponseHeaders.GetHeaders()
			x.reply = &engine.Reply{Status: code, ContentType: header(h, "content-type"), Encoding: header(h, "content-encoding")}
			if n, _ := strconv.Atoi(header(h, "content-length")); n > maxReply && !m.ResponseHeaders.GetEndOfStream() {
				x.reason = "RESPONSE_TOO_LARGE"
				return s.block(x, begin), nil
			}
			if m.ResponseHeaders.GetEndOfStream() {
				if x.reason, _ = s.Engine.Reply(ctx, &x.req, *x.reply); x.reason != "ALLOWED" {
					return s.block(x, begin), nil
				}
				s.answered(ctx, x, code)
			}
			remove = append(remove, "etag") // it describes the original body
		} else if !x.recorded {
			s.answered(ctx, x, code)
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{
			Response: &extprocv3.CommonResponse{HeaderMutation: &extprocv3.HeaderMutation{
				SetHeaders:    []*corev3.HeaderValueOption{set("x-request-id", x.id.String())},
				RemoveHeaders: remove,
			}},
		}}}, nil

	case *extprocv3.ProcessingRequest_ResponseBody:
		if x.reply == nil {
			return nil, status.Error(codes.FailedPrecondition, "unexpected reply body")
		}
		x.reply.Body = m.ResponseBody.GetBody()
		var body []byte
		if x.reason, body = s.Engine.Reply(ctx, &x.req, *x.reply); x.reason != "ALLOWED" {
			return s.block(x, begin), nil
		}
		s.answered(ctx, x, x.reply.Status)
		out := &extprocv3.CommonResponse{}
		if body != nil {
			out.BodyMutation = &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: body}}
			// Envoy refuses a body that does not match the length it announces.
			out.HeaderMutation = &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{set("content-length", strconv.Itoa(len(body)))}}
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{Response: out}}}, nil
	}
	return nil, status.Errorf(codes.InvalidArgument, "unexpected message %T", msg.Request)
}

func parse(h *extprocv3.HttpHeaders, msg *extprocv3.ProcessingRequest) engine.Request {
	r := engine.Request{Header: http.Header{}, HasBody: !h.GetEndOfStream()}
	for _, kv := range h.GetHeaders().GetHeaders() {
		v := string(kv.GetRawValue())
		if v == "" {
			v = kv.GetValue()
		}
		switch kv.GetKey() {
		case ":method":
			r.Method = v
		case ":path":
			r.RawPath = v
		case ":authority":
			r.Host = v
		default:
			r.Header.Add(kv.GetKey(), v)
		}
	}
	// The peer address comes from Envoy, never from a client header.
	for _, attrs := range msg.GetAttributes() {
		if a, err := netip.ParseAddrPort(attrs.GetFields()["source.address"].GetStringValue()); err == nil {
			r.IP = a.Addr().Unmap()
		}
	}
	return r
}

func header(h *corev3.HeaderMap, name string) string {
	for _, kv := range h.GetHeaders() {
		if kv.GetKey() == name {
			return string(kv.GetRawValue()) + kv.GetValue()
		}
	}
	return ""
}

func set(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: k, RawValue: []byte(v)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

func (s *Server) forward(x *exchange) (*extprocv3.ProcessingResponse, error) {
	assertion, err := s.Signer.Assert(x.id, &x.req)
	if err != nil {
		return nil, err // the stream fails, and Envoy refuses the request
	}
	resp := &extprocv3.ProcessingResponse{
		Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{
			ClearRouteCache: true, // choose the backend from the header below
			HeaderMutation: &extprocv3.HeaderMutation{
				SetHeaders: []*corev3.HeaderValueOption{
					set(upstreamHeader, x.req.Route.Upstream),
					set(decisionHeader, "allow"),
					set(assertionHeader, assertion),
					set("x-request-id", x.id.String()),
				},
				RemoveHeaders: []string{"x-api-key"},
			},
		}}},
	}
	inspect := x.req.InspectsReply()
	if inspect {
		// The reply must be readable.
		h := resp.GetRequestHeaders().Response.HeaderMutation
		h.RemoveHeaders = append(h.RemoveHeaders, "accept-encoding", "range", "if-none-match", "if-modified-since")
	}
	if x.waiting || inspect {
		// Envoy holds the headers back too, until the body is approved.
		resp.ModeOverride = &filterv3.ProcessingMode{ResponseHeaderMode: filterv3.ProcessingMode_SEND}
		if x.waiting {
			resp.ModeOverride.RequestBodyMode = filterv3.ProcessingMode_BUFFERED
		}
		if inspect {
			resp.ModeOverride.ResponseBodyMode = filterv3.ProcessingMode_BUFFERED
		}
	}
	return resp, nil
}

func (s *Server) block(x *exchange, begin time.Time) *extprocv3.ProcessingResponse {
	x.spent += time.Since(begin)
	code := engine.VerdictFor(x.reason).Status
	s.record(x, code)
	resp := reply(x, code)
	out := resp.GetImmediateResponse()
	switch code {
	case http.StatusUnauthorized:
		challenge := "Bearer"
		if x.reason == "RISK_CHALLENGE" {
			// RFC 9470: which login would do, and how recent it must be.
			challenge = fmt.Sprintf(`Bearer error="insufficient_user_authentication", error_description="A new login is required", acr_values="%s", max_age="%d"`,
				strings.Join(x.req.StepUp.ACR, " "), max(0, int(x.req.StepUp.MaxAge.Seconds())))
		}
		out.Headers.SetHeaders = append(out.Headers.SetHeaders, set("www-authenticate", challenge))
	case http.StatusTooManyRequests:
		out.Headers.SetHeaders = append(out.Headers.SetHeaders, set("retry-after", strconv.Itoa(max(1, int(math.Ceil(x.req.RetryAfter.Seconds()))))))
	}
	return resp
}

// reply is deliberately vague. The request ID lets an analyst find the reason.
func reply(x *exchange, code int) *extprocv3.ProcessingResponse {
	return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
		Status: &typev3.HttpStatus{Code: typev3.StatusCode(code)}, // #nosec G115 -- HTTP status
		Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
			set("content-type", "application/problem+json"), set("x-request-id", x.id.String()),
		}},
		Body:    fmt.Appendf(nil, `{"title":%q,"status":%d,"request_id":%q}`, http.StatusText(code), code, x.id),
		Details: blockedDetail,
	}}}
}

// answered records a reply that goes to the client.
func (s *Server) answered(ctx context.Context, x *exchange, code int) {
	s.record(x, code)
	if x.reason == "ALLOWED" && code >= 200 && code < 300 {
		s.Engine.Succeeded(ctx, &x.req) // before the client can take the next step
	}
}

func (s *Server) record(x *exchange, code int) {
	x.recorded = true
	if x.waiting && x.reason == "ALLOWED" {
		// Only the headers were approved; nothing has reached the backend.
		x.reason = "BODY_INCOMPLETE"
	}
	v := engine.VerdictFor(x.reason)
	r := &x.req
	base := events.Event{
		SchemaVersion: 1, OccurredAt: x.started.UTC(), HTTPMethod: events.Clean(r.Method, 32), Path: events.Clean(r.RawPath, 1024),
		StatusCode: code, RequestID: x.id.String(), GatewayID: s.GatewayID, LatencyUS: x.spent.Microseconds(),
	}
	if r.IP.IsValid() {
		base.SourceIP = events.Ptr(r.IP.String())
	}
	base.UserAgentHash = events.AgentHash(r.Header.Get("user-agent"))
	if n, err := strconv.ParseInt(r.Header.Get("content-length"), 10, 64); err == nil && n >= 0 {
		base.RequestBytes = &n
	} else if x.body != nil || !r.HasBody {
		n := int64(len(x.body))
		base.RequestBytes = &n
	}
	if r.Tenant != nil {
		base.TenantID = &r.Tenant.ID
	}
	if r.Route != nil {
		base.APIID, base.Route = &r.Route.APIID, &r.Route.Template
	}
	if r.Principal != nil {
		base.PrincipalRoles = append([]string{}, r.Principal.Roles...) // never nil, which means unknown
		base.PrincipalKind, base.PrincipalID = &r.Principal.Kind, events.Ptr(events.Clean(r.Principal.ID, 256))
	}
	emit := func(action, reason, policyID string, v engine.Verdict) {
		e := base
		e.EventID, e.Action, e.ReasonCode, e.PolicyID = newID(), action, reason, events.Ptr(policyID)
		e.EventType, e.Severity = v.Type, v.Severity
		s.Sink.Emit(e)
	}
	action := "BLOCKED"
	if x.reason == "ALLOWED" {
		action = "ALLOWED"
	}
	emit(action, x.reason, r.PolicyID, v)
	for _, m := range r.Monitored {
		emit("MONITORED", m.Reason, m.PolicyID, engine.VerdictFor(m.Reason))
	}
	if action == "ALLOWED" && len(r.Route.Firewall) > 0 {
		s.Firewall.Watch(firewall.Request{Method: r.Method, URI: r.RawPath, Host: r.Host, IP: r.IP.String(), Header: r.Header, Body: x.body}, func(rules []string) {
			for _, policyID := range r.Route.Firewall {
				e := base
				e.EventID, e.Action, e.ReasonCode, e.PolicyID = newID(), "MONITORED", "WAF_MATCH", events.Ptr(policyID)
				e.EventType, e.Severity, e.Rules = "POLICY_BLOCK", "MEDIUM", rules
				s.Sink.Emit(e)
			}
		})
	}
	decisions.WithLabelValues(action, x.reason).Inc()
	decideTime.Observe(x.spent.Seconds())
}

func newID() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		slog.Error("random source failed", "error", err)
		return uuid.Nil
	}
	return id
}
