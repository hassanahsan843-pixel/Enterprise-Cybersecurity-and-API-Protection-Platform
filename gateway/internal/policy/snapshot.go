package policy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/open-policy-agent/opa/v1/ast"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/authz"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/flow"
)

const (
	ClassStandard = "standard"
	ClassCritical = "critical"
)

// Snapshot is immutable once built and is swapped atomically.
type Snapshot struct {
	Seq     int64
	Version string
	// Upstreams of all tenants. Names are unique across the platform.
	Upstreams []Upstream
	tenants   map[string]*Tenant // by ID
	hosts     map[string]*Tenant
	issuers   map[string]*Tenant
	owners    map[string]*Tenant // by upstream
}

type Tenant struct {
	ID, Slug    string
	Issuers     map[string]Issuer
	Credentials map[string]Credential
	revoked     map[string]int64        // latest time, by kind and value
	egress      map[string][]EgressRule // by upstream
	spec        TenantSpec
	root        *node
}

type Route struct {
	APIID, Upstream, Method, Template, Class string

	Params       openapi3.Parameters
	BodySchema   *openapi3.Schema // nil when the operation takes no JSON body
	BodyRequired bool

	Grants []Grant
	Limits []Limit
	IPs    []IPRule
	Masks  []Mask
	Risks  []RiskRule
	Flows  []Flow
	// Steps are flow policies that wait for this route to succeed.
	Steps []Step
	// Firewall names the policies that ask for an inspection.
	Firewall []string
	// Authz is the grants in the form the authorization policy reads.
	Authz ast.Value
	// ChecksReply is set when a grant depends on the backend's reply.
	ChecksReply bool

	names []string // template segments
}

type Grant struct {
	PolicyID string
	Public   bool
	rule     map[string]any
}

// Mask hides properties of a JSON reply, at any depth.
type Mask struct {
	PolicyID string
	Monitor  bool
	Remove   bool
	Fields   map[string]bool
	Unless   []string // roles that may see them
}

type Limit struct {
	PolicyID string
	Monitor  bool
	Requests int
	Window   time.Duration
	ByIP     bool
}

// RiskRule acts on the risk score of the caller. Zero means never.
type RiskRule struct {
	PolicyID             string
	Monitor              bool
	ChallengeAt, BlockAt int
	ACR                  []string
}

// Flow limits what a caller does over time.
type Flow struct {
	PolicyID string
	Monitor  bool
	Kind     flow.Kind
	Body     string // property that is counted
	Limit    float64
	Window   time.Duration
}

type Step struct {
	PolicyID string
	Within   time.Duration
}

// EgressRule lists where a backend may connect to.
type EgressRule struct {
	PolicyID string
	Monitor  bool
	Hosts    map[string][]uint16
}

type IPRule struct {
	PolicyID  string
	Monitor   bool
	AllowOnly bool
	Prefixes  []netip.Prefix
}

// Blocks reports whether the rule refuses this address.
func (r IPRule) Blocks(ip netip.Addr) bool {
	listed := slices.ContainsFunc(r.Prefixes, func(p netip.Prefix) bool { return p.Contains(ip) })
	return listed != r.AllowOnly
}

type node struct {
	literal map[string]*node
	param   *node
	routes  map[string]*Route
}

// ByHost returns the tenant that owns a host name, or nil.
func (s *Snapshot) ByHost(host string) *Tenant { return s.hosts[host] }

// Egress returns the outbound rules for a backend. Only policies of the tenant
// that owns the backend count.
func (s *Snapshot) Egress(upstream string) []EgressRule {
	if t := s.owners[upstream]; t != nil {
		return t.egress[upstream]
	}
	return nil
}

// Owner returns the tenant that a backend belongs to, or nil.
func (s *Snapshot) Owner(upstream string) *Tenant { return s.owners[upstream] }

// ByIssuer returns the tenant that owns a token issuer, or nil.
func (s *Snapshot) ByIssuer(iss string) *Tenant { return s.issuers[iss] }

// Compile builds a snapshot. A tenant whose configuration does not compile
// keeps its previous routes and policies, because silently dropping one bad
// deny rule would open access. Credentials and issuers are still replaced, so
// a broken policy cannot delay a revocation. With no previous version the
// tenant is not served.
func Compile(b *Bundle, prev *Snapshot) (*Snapshot, error) {
	s := &Snapshot{Seq: b.Seq, Version: b.Version, tenants: map[string]*Tenant{}, hosts: map[string]*Tenant{}, issuers: map[string]*Tenant{}, owners: map[string]*Tenant{}}
	var problems []error
	for _, spec := range b.Tenants {
		t, err := compileTenant(spec)
		if err != nil {
			problems = append(problems, fmt.Errorf("tenant %s: %w", spec.Slug, err))
			if prev == nil || prev.tenants[spec.ID] == nil {
				continue
			}
			old := *prev.tenants[spec.ID]
			old.setIdentities(spec)
			t = &old
		}
		s.tenants[t.ID] = t
		s.Upstreams = append(s.Upstreams, t.spec.Upstreams...)
		for _, u := range t.spec.Upstreams {
			s.owners[u.Name] = t
		}
		for _, h := range t.spec.Hosts {
			s.hosts[strings.ToLower(h)] = t
		}
		for iss := range t.Issuers {
			s.issuers[iss] = t
		}
	}
	return s, errors.Join(problems...)
}

func compileTenant(spec TenantSpec) (*Tenant, error) {
	t := &Tenant{ID: spec.ID, Slug: spec.Slug, spec: spec, root: &node{}, egress: map[string][]EgressRule{}}
	t.setIdentities(spec)
	var routes []*Route
	for _, api := range spec.APIs {
		// A tenant must not send its users to another tenant's backend.
		if !slices.ContainsFunc(spec.Upstreams, func(u Upstream) bool { return u.Name == api.Upstream }) {
			return nil, fmt.Errorf("api %s: upstream %q does not belong to this tenant", api.Name, api.Upstream)
		}
		r, err := compileAPI(api)
		if err != nil {
			return nil, fmt.Errorf("api %s: %w", api.Name, err)
		}
		routes = append(routes, r...)
	}
	for _, p := range spec.Policies {
		if p.Definition.Type == "egress" {
			if err := t.allowOutbound(p); err != nil {
				return nil, fmt.Errorf("policy %s: %w", p.Name, err)
			}
			continue
		}
		if err := attach(p, routes); err != nil {
			return nil, fmt.Errorf("policy %s: %w", p.Name, err)
		}
	}
	for _, r := range routes {
		rules := []map[string]any{}
		for _, g := range r.Grants {
			rules = append(rules, g.rule)
		}
		var err error
		if r.Authz, err = authz.Compile(rules); err != nil {
			return nil, err
		}
		if err := t.root.insert(r); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func (t *Tenant) allowOutbound(p PolicySpec) error {
	d := p.Definition
	if d.Mode != "enforce" && d.Mode != "monitor" {
		return fmt.Errorf("unknown mode %q", d.Mode)
	}
	rule := EgressRule{PolicyID: p.ID, Monitor: d.Mode == "monitor", Hosts: map[string][]uint16{}}
	for _, to := range d.Destinations {
		rule.Hosts[to.Host] = append(rule.Hosts[to.Host], to.Ports...)
	}
	if len(rule.Hosts) == 0 || len(d.Upstreams) == 0 {
		return errors.New("egress needs upstreams and destinations")
	}
	for _, u := range d.Upstreams {
		t.egress[u] = append(t.egress[u], rule)
	}
	return nil
}

func (t *Tenant) setIdentities(spec TenantSpec) {
	t.Issuers, t.Credentials, t.revoked = map[string]Issuer{}, map[string]Credential{}, map[string]int64{}
	for _, r := range spec.Revocations {
		key := r.Kind + "\x00" + r.Value
		t.revoked[key] = max(t.revoked[key], r.At)
	}
	for _, i := range spec.Issuers {
		t.Issuers[i.Issuer] = i
	}
	for _, c := range spec.Credentials {
		t.Credentials[c.KeyID] = c
	}
}

// Revoked reports whether a token was withdrawn. A user's revocation covers
// tokens issued up to that moment, so the user can log in again.
func (t *Tenant) Revoked(tokenID, session, subject string, issued time.Time) bool {
	if _, ok := t.revoked["token\x00"+tokenID]; ok && tokenID != "" {
		return true
	}
	if _, ok := t.revoked["session\x00"+session]; ok && session != "" {
		return true
	}
	at, ok := t.revoked["subject\x00"+subject]
	return ok && issued.Unix() <= at
}

func compileAPI(api APISpec) ([]*Route, error) {
	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = false
	doc, err := loader.LoadFromData(api.Document)
	if err != nil {
		return nil, err
	}
	if err := doc.Validate(context.Background(), openapi3.DisableExamplesValidation()); err != nil {
		return nil, err
	}
	var routes []*Route
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			r := &Route{
				APIID: api.ID, Upstream: api.Upstream, Method: method, Template: path,
				Class: api.Classes[method+" "+path],
				names: strings.Split(strings.TrimPrefix(path, "/"), "/"),
			}
			if r.Class == "" {
				r.Class = ClassStandard
			}
			// Operation parameters override path parameters of the same name.
			r.Params = append(r.Params, op.Parameters...)
			for _, p := range item.Parameters {
				if op.Parameters.GetByInAndName(p.Value.In, p.Value.Name) == nil {
					r.Params = append(r.Params, p)
				}
			}
			if op.RequestBody != nil {
				media := op.RequestBody.Value.Content["application/json"]
				if media == nil || media.Schema == nil || len(op.RequestBody.Value.Content) != 1 {
					return nil, fmt.Errorf("%s %s: only application/json bodies with a schema are supported", method, path)
				}
				closeObjects(media.Schema.Value, map[*openapi3.Schema]bool{})
				r.BodySchema, r.BodyRequired = media.Schema.Value, op.RequestBody.Value.Required
			}
			routes = append(routes, r)
		}
	}
	// Map order is random; keep the result stable.
	sort.Slice(routes, func(i, j int) bool {
		return routes[i].Template+" "+routes[i].Method < routes[j].Template+" "+routes[j].Method
	})
	return routes, nil
}

// closeObjects refuses undeclared properties unless the specification allows
// them explicitly. This is the defence against mass assignment. Schemas that
// use allOf, anyOf or oneOf are left alone: closing one branch would refuse
// properties declared in another.
func closeObjects(s *openapi3.Schema, seen map[*openapi3.Schema]bool) {
	if s == nil || seen[s] || len(s.AllOf)+len(s.AnyOf)+len(s.OneOf) > 0 {
		return
	}
	seen[s] = true
	if len(s.Properties) > 0 && s.AdditionalProperties.Has == nil && s.AdditionalProperties.Schema == nil {
		no := false
		s.AdditionalProperties.Has = &no
	}
	for _, p := range s.Properties {
		closeObjects(p.Value, seen)
	}
	if s.Items != nil {
		closeObjects(s.Items.Value, seen)
	}
}

func attach(p PolicySpec, routes []*Route) error {
	d := p.Definition
	if d.Mode != "enforce" && d.Mode != "monitor" {
		return fmt.Errorf("unknown mode %q", d.Mode)
	}
	monitor := d.Mode == "monitor"
	var apply func(*Route) error
	switch d.Type {
	case "authorization":
		if monitor {
			return errors.New("authorization policies cannot be in monitor mode")
		}
		if !d.Public && len(d.Roles) == 0 {
			return errors.New("authorization needs roles or public")
		}
		rule, err := d.grant()
		if err != nil {
			return err
		}
		apply = func(r *Route) error {
			for _, b := range d.Bind {
				if b.Param != "" && !slices.Contains(r.names, "{"+b.Param+"}") {
					return fmt.Errorf("%s has no path parameter %q", r.Template, b.Param)
				}
				if b.Body != "" && r.BodySchema == nil {
					return fmt.Errorf("%s has no body", r.Template)
				}
				if b.Response != "" {
					// Anything else would already have changed data.
					if r.Method != "GET" {
						return fmt.Errorf("%s %s: only GET can be checked by its reply", r.Method, r.Template)
					}
					r.ChecksReply = true
				}
			}
			r.Grants = append(r.Grants, Grant{PolicyID: p.ID, Public: d.Public, rule: rule})
			return nil
		}
	case "response":
		if d.Action != "mask" && d.Action != "remove" {
			return fmt.Errorf("unknown action %q", d.Action)
		}
		mask := Mask{PolicyID: p.ID, Monitor: monitor, Remove: d.Action == "remove", Unless: d.UnlessRoles, Fields: map[string]bool{}}
		for _, f := range d.Fields {
			mask.Fields[strings.ToLower(f)] = true
		}
		if len(mask.Fields) == 0 {
			return errors.New("response policy needs fields")
		}
		apply = func(r *Route) error { r.Masks = append(r.Masks, mask); return nil }
	case "rate_limit":
		if d.Requests < 1 || d.WindowSeconds < 1 {
			return errors.New("rate limit needs requests and window_seconds")
		}
		if d.By != "identity" && d.By != "ip" {
			return fmt.Errorf("unknown rate limit key %q", d.By)
		}
		apply = func(r *Route) error {
			r.Limits = append(r.Limits, Limit{PolicyID: p.ID, Monitor: monitor, Requests: d.Requests,
				Window: time.Duration(d.WindowSeconds) * time.Second, ByIP: d.By == "ip"})
			return nil
		}
	case "ip":
		if d.Effect != "deny" && d.Effect != "allow_only" {
			return fmt.Errorf("unknown effect %q", d.Effect)
		}
		rule := IPRule{PolicyID: p.ID, Monitor: monitor, AllowOnly: d.Effect == "allow_only"}
		for _, c := range d.CIDRs {
			prefix, err := netip.ParsePrefix(c)
			if err != nil {
				return err
			}
			rule.Prefixes = append(rule.Prefixes, prefix)
		}
		apply = func(r *Route) error { r.IPs = append(r.IPs, rule); return nil }
	case "waf":
		if !monitor {
			return errors.New("the firewall can only watch")
		}
		apply = func(r *Route) error { r.Firewall = append(r.Firewall, p.ID); return nil }
	case "risk":
		rule := RiskRule{PolicyID: p.ID, Monitor: monitor, ACR: d.ACRValues}
		for at, out := range map[*int]*int{d.ChallengeAt: &rule.ChallengeAt, d.BlockAt: &rule.BlockAt} {
			if at == nil {
				continue
			}
			if *at < minRisk || *at > 100 {
				return fmt.Errorf("risk thresholds must be from %d to 100", minRisk)
			}
			*out = *at
		}
		if rule.ChallengeAt == 0 && rule.BlockAt == 0 {
			return errors.New("risk needs challenge_at or block_at")
		}
		if (rule.ChallengeAt > 0) != (len(rule.ACR) > 0) {
			return errors.New("challenge_at and acr_values belong together")
		}
		for _, v := range rule.ACR {
			if !acrValue.MatchString(v) { // it is written into a header
				return errors.New("invalid acr value")
			}
		}
		apply = func(r *Route) error { r.Risks = append(r.Risks, rule); return nil }
	case "flow":
		f, err := d.flow(p.ID, monitor)
		if err != nil {
			return err
		}
		apply = func(r *Route) error {
			if f.Kind != flow.After && !countable(r, f) {
				return fmt.Errorf("%s %s: %q is not a required property of a fitting type", r.Method, r.Template, f.Body)
			}
			r.Flows = append(r.Flows, f)
			return nil
		}
		if f.Kind == flow.After {
			found := false
			for _, r := range routes {
				if d.After.covers(r) {
					r.Steps, found = append(r.Steps, Step{PolicyID: p.ID, Within: f.Window}), true
				}
			}
			if !found {
				return errors.New("the step that must come first matches no endpoint")
			}
		}
	default:
		return fmt.Errorf("unknown type %q", d.Type)
	}
	for _, r := range routes {
		if d.matches(r) {
			if err := apply(r); err != nil {
				return err
			}
		}
	}
	return nil
}

// minRisk keeps weak signals, such as a new network or more traffic alone,
// from ever stopping anyone: together they stay below it.
const minRisk = 50

var acrValue = regexp.MustCompile(`^[A-Za-z0-9:._/-]{1,200}$`)

func (d Definition) flow(id string, monitor bool) (Flow, error) {
	f := Flow{PolicyID: id, Monitor: monitor, Window: time.Duration(d.WindowSeconds) * time.Second}
	given := 0
	for kind, l := range map[flow.Kind]*FlowLimit{flow.Distinct: d.Distinct, flow.Total: d.Total} {
		if l != nil {
			f.Kind, f.Body, f.Limit, given = kind, l.Body, l.Limit, given+1
		}
	}
	if d.After != nil {
		f.Kind, given = flow.After, given+1
	} else if f.Limit <= 0 || f.Body == "" {
		return f, errors.New("a flow limit needs a body property and a positive limit")
	}
	if given != 1 || d.WindowSeconds < 1 {
		return f, errors.New("flow needs window_seconds and exactly one of distinct, total or after")
	}
	return f, nil
}

// countable makes sure the property is always there and can be counted, because
// a request without it would otherwise avoid the limit.
func countable(r *Route, f Flow) bool {
	if r.BodySchema == nil || !r.BodyRequired || !slices.Contains(r.BodySchema.Required, f.Body) {
		return false
	}
	p := r.BodySchema.Properties[f.Body]
	if p == nil || p.Value == nil || p.Value.Nullable {
		return false
	}
	number := p.Value.Type.Is("integer") || p.Value.Type.Is("number")
	return number || f.Kind == flow.Distinct && p.Value.Type.Is("string")
}

func (d Definition) matches(r *Route) bool { return d.Match.covers(r) }

func (m Match) covers(r *Route) bool {
	if len(m.Methods) > 0 && !slices.Contains(m.Methods, r.Method) {
		return false
	}
	if prefix, ok := strings.CutSuffix(m.Path, "*"); ok {
		return strings.HasPrefix(r.Template, prefix)
	}
	return m.Path == r.Template
}

func (n *node) insert(r *Route) error {
	for _, s := range r.names {
		var next *node
		if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
			if n.param == nil {
				n.param = &node{}
			}
			next = n.param
		} else if strings.ContainsAny(s, "{}") {
			return fmt.Errorf("%s: a parameter must be a whole path segment", r.Template)
		} else {
			if n.literal == nil {
				n.literal = map[string]*node{}
			}
			if next = n.literal[s]; next == nil {
				next = &node{}
				n.literal[s] = next
			}
		}
		n = next
	}
	if n.routes == nil {
		n.routes = map[string]*Route{}
	}
	if old := n.routes[r.Method]; old != nil {
		return fmt.Errorf("%s %s and %s overlap", r.Method, old.Template, r.Template)
	}
	n.routes[r.Method] = r
	return nil
}

// find prefers literal segments over parameters.
func (n *node) find(segs []string) *node {
	if len(segs) == 0 {
		if n.routes == nil {
			return nil
		}
		return n
	}
	if next := n.literal[segs[0]]; next != nil {
		if hit := next.find(segs[1:]); hit != nil {
			return hit
		}
	}
	if n.param != nil && segs[0] != "" {
		return n.param.find(segs[1:])
	}
	return nil
}

// Match finds a route. known is true when the path exists for another method.
func (t *Tenant) Match(method string, segs []string) (r *Route, params map[string]string, known bool) {
	n := t.root.find(segs)
	if n == nil {
		return nil, nil, false
	}
	if r = n.routes[method]; r == nil {
		return nil, nil, true
	}
	params = map[string]string{}
	for i, name := range r.names {
		if strings.HasPrefix(name, "{") {
			params[name[1:len(name)-1]] = segs[i]
		}
	}
	return r, params, true
}

// grant writes only what was given, because the policy tests for presence.
func (d Definition) grant() (map[string]any, error) {
	g := map[string]any{"public": d.Public, "roles": d.Roles}
	var when, bind []map[string]any
	for _, c := range d.When {
		if c.Claim == "" || (len(c.OneOf) == 0) == (c.AtLeast == nil) {
			return nil, errors.New("a condition needs a claim and exactly one of one_of or at_least")
		}
		if c.AtLeast != nil {
			when = append(when, map[string]any{"claim": c.Claim, "at_least": *c.AtLeast})
		} else {
			when = append(when, map[string]any{"claim": c.Claim, "one_of": c.OneOf})
		}
	}
	for _, b := range d.Bind {
		out := map[string]any{"claim": b.Claim}
		for name, v := range map[string]string{"param": b.Param, "body": b.Body, "response": b.Response} {
			if v != "" {
				out[name] = v
			}
		}
		if b.Claim == "" || len(out) != 2 {
			return nil, errors.New("bind needs a claim and exactly one of param, body or response")
		}
		if b.OwnerOf != "" {
			if b.Response != "" {
				return nil, errors.New("owner_of needs param or body")
			}
			out["owner_of"] = b.OwnerOf
		}
		bind = append(bind, out)
	}
	if d.Public && len(when)+len(bind) > 0 {
		return nil, errors.New("a public policy has no identity to check")
	}
	if when != nil {
		g["when"] = when
	}
	if bind != nil {
		g["bind"] = bind
	}
	return g, nil
}
