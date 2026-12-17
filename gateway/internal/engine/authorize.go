package engine

import (
	"context"
	"log/slog"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/authz"
)

// decide asks the authorization policy. It returns a reason only when the
// answer is already no.
func (r *Request) decide(ctx context.Context, response map[string]string) (authz.Decision, string) {
	in := authz.Input{Grants: r.Route.Authz, Params: r.params, Body: r.body, Owners: r.owners, Response: response}
	if r.Principal != nil {
		in.Roles, in.Claims = r.Principal.Roles, r.Principal.Claims
	}
	d, err := authz.Decide(ctx, in)
	if err != nil {
		slog.Error("authorization could not be evaluated", "error", err, "route", r.Route.Template)
		return d, "POLICY_ERROR"
	}
	if d.Grant >= 0 {
		r.PolicyID = r.Route.Grants[d.Grant].PolicyID
	}
	if d.Outcome == "deny" {
		return d, d.Reason
	}
	return d, ""
}

// lookupBudget covers all questions of one request, because Envoy waits one
// second at most.
const lookupBudget = 600 * time.Millisecond

// settle reaches the final decision once parameters and body are valid. Only
// here are owners looked up, so a malformed ID never reaches a backend.
func (e *Engine) settle(ctx context.Context, r *Request) string {
	ctx, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	for range 2 {
		d, reason := r.decide(ctx, nil)
		if reason != "" {
			return reason
		}
		switch d.Outcome {
		case "allow":
			return e.finish(ctx, r)
		case "verify":
			r.verify = true
			return e.finish(ctx, r)
		}
		for _, l := range d.Lookups {
			owner, err := e.Owners.Owner(ctx, r.Tenant, r.Route, l.Resource, l.ID)
			if err != nil {
				slog.Warn("owner lookup failed", "error", err, "resource", l.Resource, "upstream", r.Route.Upstream)
				return "OWNER_UNAVAILABLE"
			}
			if r.owners == nil {
				r.owners = map[authz.Lookup]string{}
			}
			r.owners[l] = owner
		}
	}
	return "OBJECT_NOT_OWNED"
}

// finish is the last step of every request that is otherwise allowed.
func (e *Engine) finish(ctx context.Context, r *Request) string {
	if reason := e.flows(ctx, r); reason != "" {
		return reason
	}
	return allowed
}
