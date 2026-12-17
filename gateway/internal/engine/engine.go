// Package engine decides whether a request may reach a backend. It knows
// nothing about Envoy, so every decision can be tested directly.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"golang.org/x/time/rate"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/auth"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/normalize"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/ratelimit"
)

// MaxBody is enforced here because Envoy's limit is unreliable (ADR 0001).
const MaxBody = 64 << 10

// Verdict describes one outcome. Clients see only the status.
type Verdict struct {
	Status   int
	Type     string
	Severity string
}

var verdicts = map[string]Verdict{
	"ALLOWED":                  {200, "REQUEST_ALLOWED", "INFO"},
	"NOT_READY":                {503, "GATEWAY_ERROR", "HIGH"},
	"UNKNOWN_HOST":             {404, "UNKNOWN_ENDPOINT", "LOW"},
	"UNKNOWN_ENDPOINT":         {404, "UNKNOWN_ENDPOINT", "MEDIUM"},
	"METHOD_NOT_ALLOWED":       {405, "UNKNOWN_ENDPOINT", "LOW"},
	"AMBIGUOUS_PATH":           {400, "PROTOCOL_VIOLATION", "HIGH"},
	"FLOOD":                    {429, "RATE_LIMIT_EXCEEDED", "MEDIUM"},
	"IP_BLOCKED":               {403, "POLICY_BLOCK", "MEDIUM"},
	"CREDENTIALS_MISSING":      {401, "AUTHENTICATION_FAILURE", "LOW"},
	"CREDENTIALS_AMBIGUOUS":    {400, "AUTHENTICATION_FAILURE", "MEDIUM"},
	"TOKEN_INVALID":            {401, "AUTHENTICATION_FAILURE", "MEDIUM"},
	"TOKEN_SIGNATURE_INVALID":  {401, "AUTHENTICATION_FAILURE", "HIGH"},
	"TOKEN_EXPIRED":            {401, "AUTHENTICATION_FAILURE", "LOW"},
	"TOKEN_REVOKED":            {401, "AUTHENTICATION_FAILURE", "HIGH"},
	"POLICY_STALE":             {503, "GATEWAY_ERROR", "CRITICAL"},
	"TOKEN_WRONG_AUDIENCE":     {401, "AUTHENTICATION_FAILURE", "MEDIUM"},
	"TOKEN_WRONG_TYPE":         {401, "AUTHENTICATION_FAILURE", "MEDIUM"},
	"TOKEN_ISSUER_UNTRUSTED":   {401, "AUTHENTICATION_FAILURE", "HIGH"},
	"CROSS_TENANT_TOKEN":       {401, "AUTHENTICATION_FAILURE", "HIGH"},
	"API_KEY_INVALID":          {401, "AUTHENTICATION_FAILURE", "MEDIUM"},
	"API_KEY_EXPIRED":          {401, "AUTHENTICATION_FAILURE", "LOW"},
	"KEYS_UNAVAILABLE":         {503, "GATEWAY_ERROR", "HIGH"},
	"NO_POLICY":                {403, "AUTHORIZATION_FAILURE", "MEDIUM"},
	"ROLE_REQUIRED":            {403, "AUTHORIZATION_FAILURE", "HIGH"},
	"OBJECT_NOT_OWNED":         {403, "AUTHORIZATION_FAILURE", "HIGH"},
	"RATE_LIMITED":             {429, "RATE_LIMIT_EXCEEDED", "MEDIUM"},
	"LIMITER_UNAVAILABLE":      {503, "GATEWAY_ERROR", "HIGH"},
	"PARAMETER_INVALID":        {400, "SCHEMA_VIOLATION", "MEDIUM"},
	"PARAMETER_UNDECLARED":     {400, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_NOT_ALLOWED":         {400, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_MISSING":             {400, "SCHEMA_VIOLATION", "LOW"},
	"BODY_INCOMPLETE":          {408, "SCHEMA_VIOLATION", "LOW"},
	"BODY_LENGTH_REQUIRED":     {411, "SCHEMA_VIOLATION", "LOW"},
	"BODY_TOO_LARGE":           {413, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_ENCODED":             {415, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_TYPE_UNSUPPORTED":    {415, "SCHEMA_VIOLATION", "LOW"},
	"BODY_MALFORMED":           {400, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_SCHEMA_INVALID":      {422, "SCHEMA_VIOLATION", "MEDIUM"},
	"BODY_PROPERTY_UNDECLARED": {422, "SCHEMA_VIOLATION", "HIGH"},
	"BODY_UNEXPECTED":          {500, "GATEWAY_ERROR", "HIGH"},
}

// VerdictFor returns the outcome for a reason code.
func VerdictFor(reason string) Verdict {
	if v, ok := verdicts[reason]; ok {
		return v
	}
	return Verdict{500, "GATEWAY_ERROR", "HIGH"}
}

type Limiter interface {
	Allow(ctx context.Context, key string, limit int, window time.Duration) (time.Duration, error)
	AllowLocal(key string, limit int, window time.Duration) time.Duration
}

type Engine struct {
	Snapshot func() *policy.Snapshot
	// Stale reports that the policies could not be confirmed for too long.
	Stale    func() bool
	Verifier *auth.Verifier
	Limiter  Limiter
	// Flood caps requests per address and replica before any costly work.
	Flood      *ratelimit.Local
	FloodRate  rate.Limit
	FloodBurst int
}

// Request is one request as it moves through the pipeline.
type Request struct {
	Method, RawPath, Host string
	Header                http.Header
	IP                    netip.Addr
	HasBody               bool

	// Filled in by the engine.
	Tenant     *policy.Tenant
	Route      *policy.Route
	Principal  *auth.Principal
	PolicyID   string        // policy that decided
	RetryAfter time.Duration // for 429
	Monitored  []Monitored   // rules that matched in monitor mode
	pending    []policy.Grant
}

type Monitored struct{ Reason, PolicyID string }

const allowed = "ALLOWED"

// Headers runs every check that needs only headers. It returns a reason code
// and whether the body must also be inspected before forwarding.
func (e *Engine) Headers(ctx context.Context, r *Request) (reason string, needBody bool) {
	snap := e.Snapshot()
	if snap == nil {
		return "NOT_READY", false
	}
	if r.Tenant = snap.ByHost(hostname(r.Host)); r.Tenant == nil {
		return "UNKNOWN_HOST", false
	}
	if !e.Flood.Allow(r.IP.String(), e.FloodRate, e.FloodBurst) {
		r.RetryAfter = time.Second
		return "FLOOD", false
	}

	rawPath, query, _ := strings.Cut(r.RawPath, "?")
	segs, err := normalize.Path(rawPath)
	if err != nil {
		return "AMBIGUOUS_PATH", false
	}
	route, params, known := r.Tenant.Match(r.Method, segs)
	if route == nil {
		if known {
			return "METHOD_NOT_ALLOWED", false
		}
		return "UNKNOWN_ENDPOINT", false
	}
	r.Route = route
	if route.Class == policy.ClassCritical && e.Stale != nil && e.Stale() {
		return "POLICY_STALE", false
	}

	for _, rule := range route.IPs {
		if rule.Blocks(r.IP) {
			if !rule.Monitor {
				r.PolicyID = rule.PolicyID
				return "IP_BLOCKED", false
			}
			r.Monitored = append(r.Monitored, Monitored{"IP_BLOCKED", rule.PolicyID})
		}
	}
	if reason := e.authenticate(ctx, snap, r); reason != "" {
		return reason, false
	}
	if reason := r.authorize(params); reason != "" {
		return reason, false
	}
	if reason := e.limit(ctx, r); reason != "" {
		return reason, false
	}
	if reason := validateParams(ctx, r, params, query); reason != "" {
		return reason, false
	}
	return r.checkBodyHeaders()
}

func (e *Engine) authenticate(ctx context.Context, snap *policy.Snapshot, r *Request) string {
	bearer, key := r.Header.Get("Authorization"), r.Header.Get("X-Api-Key")
	var err error
	switch {
	case bearer != "" && key != "":
		return "CREDENTIALS_AMBIGUOUS"
	case bearer != "":
		scheme, token, _ := strings.Cut(bearer, " ")
		if !strings.EqualFold(scheme, "bearer") {
			return "TOKEN_INVALID"
		}
		r.Principal, err = e.Verifier.JWT(ctx, snap, r.Tenant, token)
	case key != "":
		r.Principal, err = e.Verifier.APIKey(r.Tenant, key)
	default:
		if slices.ContainsFunc(r.Route.Grants, func(g policy.Grant) bool { return g.Public }) {
			return ""
		}
		return "CREDENTIALS_MISSING"
	}
	var denied *auth.Error
	switch {
	case err == nil:
		return ""
	case errors.As(err, &denied):
		return denied.Reason
	case errors.Is(err, auth.ErrKeysUnavailable):
		return "KEYS_UNAVAILABLE"
	}
	return "TOKEN_INVALID"
}

// authorize allows the request only if some grant covers it. Grants that
// depend on the body are kept for later; nothing is forwarded until then.
func (r *Request) authorize(params map[string]string) string {
	if len(r.Route.Grants) == 0 {
		return "NO_POLICY"
	}
	reason := "ROLE_REQUIRED"
	for _, g := range r.Route.Grants {
		if !g.Public && (r.Principal == nil || !slices.ContainsFunc(g.Roles, func(role string) bool {
			return slices.Contains(r.Principal.Roles, role)
		})) {
			continue
		}
		owned, needsBody := true, false
		for _, b := range g.Bind {
			if b.Body != "" {
				needsBody = true
			} else if !r.owns(b.Claim, params[b.Param]) {
				owned = false
			}
		}
		if !owned {
			reason, r.PolicyID = "OBJECT_NOT_OWNED", g.PolicyID
			continue
		}
		if !needsBody {
			r.PolicyID, r.pending = g.PolicyID, nil
			return ""
		}
		r.pending = append(r.pending, g)
	}
	if len(r.pending) > 0 {
		return ""
	}
	return reason
}

func (r *Request) owns(claim, value string) bool {
	if r.Principal == nil || value == "" {
		return false
	}
	switch c := r.Principal.Claims[claim].(type) {
	case string:
		return c == value
	case []any:
		return slices.Contains(c, any(value))
	}
	return false
}

func (e *Engine) limit(ctx context.Context, r *Request) string {
	for _, l := range r.Route.Limits {
		who := "ip:" + r.IP.String()
		if !l.ByIP && r.Principal != nil {
			who = r.Principal.Kind + ":" + r.Principal.ID
		}
		key := "aegis:{" + r.Tenant.ID + "}:rl:" + l.PolicyID + ":" + who
		wait, err := e.Limiter.Allow(ctx, key, l.Requests, l.Window)
		if err != nil {
			// No shared counter: refuse critical routes, degrade the others.
			if r.Route.Class == policy.ClassCritical {
				r.PolicyID = l.PolicyID
				return "LIMITER_UNAVAILABLE"
			}
			wait = e.Limiter.AllowLocal(key, l.Requests, l.Window)
		}
		if wait <= 0 {
			continue
		}
		if l.Monitor {
			r.Monitored = append(r.Monitored, Monitored{"RATE_LIMITED", l.PolicyID})
			continue
		}
		r.PolicyID, r.RetryAfter = l.PolicyID, wait
		return "RATE_LIMITED"
	}
	return ""
}

func validateParams(ctx context.Context, r *Request, params map[string]string, rawQuery string) string {
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "PARAMETER_INVALID"
	}
	declared := map[string]*openapi3.Parameter{}
	for _, p := range r.Route.Params {
		if p.Value.In == openapi3.ParameterInQuery {
			declared[p.Value.Name] = p.Value
		}
	}
	for name, values := range query {
		p := declared[name]
		if p == nil {
			return "PARAMETER_UNDECLARED"
		}
		// Servers disagree about which repeated value wins, so refuse repeats.
		if len(values) > 1 && (p.Schema == nil || !p.Schema.Value.Type.Is("array")) {
			return "PARAMETER_INVALID"
		}
	}
	if len(r.Route.Params) == 0 {
		return ""
	}
	in := &openapi3filter.RequestValidationInput{
		Request:     &http.Request{Method: r.Method, URL: &url.URL{Path: "/", RawQuery: rawQuery}, Header: r.Header},
		PathParams:  params,
		QueryParams: query,
		Options:     &openapi3filter.Options{},
	}
	for _, p := range r.Route.Params {
		if err := openapi3filter.ValidateParameter(ctx, in, p.Value); err != nil {
			return "PARAMETER_INVALID"
		}
	}
	return ""
}

func (r *Request) checkBodyHeaders() (string, bool) {
	if !r.HasBody {
		if r.Route.BodyRequired || len(r.pending) > 0 {
			return "BODY_MISSING", false
		}
		return allowed, false
	}
	if r.Route.BodySchema == nil {
		return "BODY_NOT_ALLOWED", false
	}
	if r.Header.Get("Content-Encoding") != "" {
		return "BODY_ENCODED", false
	}
	media, attrs, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || !utf8Charset(attrs["charset"]) {
		return "BODY_TYPE_UNSUPPORTED", false
	}
	n, err := strconv.ParseInt(r.Header.Get("Content-Length"), 10, 64)
	if err != nil || n < 0 {
		return "BODY_LENGTH_REQUIRED", false
	}
	if n > MaxBody {
		return "BODY_TOO_LARGE", false
	}
	return allowed, true
}

func utf8Charset(s string) bool { return s == "" || strings.EqualFold(s, "utf-8") }

// Body finishes the decision for a request whose body was held back.
func (e *Engine) Body(r *Request, body []byte) string {
	if len(body) > MaxBody {
		return "BODY_TOO_LARGE"
	}
	v, err := normalize.JSON(body)
	if err != nil {
		return "BODY_MALFORMED"
	}
	if err := r.Route.BodySchema.VisitJSON(v, openapi3.EnableFormatValidation()); err != nil {
		var se *openapi3.SchemaError
		if errors.As(err, &se) && se.SchemaField == "properties" {
			return "BODY_PROPERTY_UNDECLARED"
		}
		return "BODY_SCHEMA_INVALID"
	}
	if len(r.pending) == 0 {
		return allowed
	}
	obj, _ := v.(map[string]any)
	for _, g := range r.pending {
		ok := true
		for _, b := range g.Bind {
			if b.Body != "" && !r.owns(b.Claim, text(obj[b.Body])) {
				ok = false
			}
		}
		if ok {
			r.PolicyID = g.PolicyID
			return allowed
		}
	}
	r.PolicyID = r.pending[0].PolicyID
	return "OBJECT_NOT_OWNED"
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return x.String()
	}
	return ""
}

func hostname(authority string) string {
	h := strings.ToLower(authority)
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
		h = h[:i]
	}
	return strings.TrimSuffix(h, ".")
}
