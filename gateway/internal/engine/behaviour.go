package engine

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"time"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/auth"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/flow"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

// Risks knows the current risk of a caller.
type Risks interface {
	Current(ctx context.Context, e risk.Entity) (risk.Score, error)
}

// Flows remembers what callers did.
type Flows interface {
	Reserve(ctx context.Context, checks []flow.Check) ([]int, error)
	Done(ctx context.Context, key string, within time.Duration) error
}

// StepUp says which login would be good enough, and how recent it must be.
type StepUp struct {
	ACR    []string
	MaxAge time.Duration
}

// risk runs after the authorization policy has agreed. It can only refuse: a
// low score gives nobody access.
func (e *Engine) risk(ctx context.Context, r *Request) string {
	// Only the caller's own score counts. Many people can share an address, and
	// anyone can cause failures from it.
	if len(r.Route.Risks) == 0 || r.Principal == nil {
		return ""
	}
	score, err := e.Risks.Current(ctx, risk.Entity{Tenant: r.Tenant.ID, Kind: r.Principal.Kind, ID: r.Principal.ID})
	if err != nil {
		// As with limits: refuse critical routes, let others go on without.
		enforced := slices.IndexFunc(r.Route.Risks, func(p policy.RiskRule) bool { return !p.Monitor })
		if r.Route.Class == policy.ClassCritical && enforced >= 0 {
			r.PolicyID = r.Route.Risks[enforced].PolicyID
			return "RISK_UNAVAILABLE"
		}
		return ""
	}
	now, worst := score.Now(), ""
	for _, p := range r.Route.Risks {
		reason := ""
		switch {
		case p.BlockAt > 0 && now >= p.BlockAt:
			reason = "RISK_BLOCKED"
		case p.ChallengeAt == 0 || now < p.ChallengeAt || confirmed(r.Principal, p.ACR, score.Since):
			continue
		case r.Principal.Kind != auth.KindUser:
			reason = "RISK_BLOCKED" // a machine cannot log in again
		default:
			reason = "RISK_CHALLENGE"
		}
		if p.Monitor {
			r.Monitored = append(r.Monitored, Monitored{reason, p.PolicyID})
			continue
		}
		if worst == "" || reason == "RISK_BLOCKED" && worst != reason {
			worst, r.PolicyID = reason, p.PolicyID
			r.StepUp = StepUp{ACR: p.ACR, MaxAge: time.Since(score.Since)}
		}
	}
	return worst
}

// confirmed reports whether the user logged in strongly enough after the latest
// finding. An earlier login proves nothing: the token may have been stolen since.
func confirmed(p *auth.Principal, acr []string, since time.Time) bool {
	got, _ := p.Claims["acr"].(string)
	at, _ := p.Claims["auth_time"].(float64)
	return got != "" && slices.Contains(acr, got) && int64(at) > since.Unix()
}

// flows runs last, so only requests that would be forwarded are counted.
func (e *Engine) flows(ctx context.Context, r *Request) string {
	if len(r.Route.Flows) == 0 {
		return ""
	}
	checks, enforced := make([]flow.Check, len(r.Route.Flows)), -1
	for i, f := range r.Route.Flows {
		if !f.Monitor && enforced < 0 {
			enforced = i
		}
		checks[i] = flow.Check{Key: e.flowKey(r, f.PolicyID), Kind: f.Kind, Window: f.Window, Limit: f.Limit, Monitor: f.Monitor, Value: r.body[f.Body]}
		if f.Kind != flow.Total {
			continue
		}
		amount, err := strconv.ParseFloat(checks[i].Value, 64)
		if err != nil || math.IsInf(amount, 0) || math.IsNaN(amount) {
			return "BODY_SCHEMA_INVALID"
		}
		checks[i].Amount = max(0, amount) // a negative amount must not make room
	}
	broken, err := e.Flows.Reserve(ctx, checks)
	if err != nil {
		if enforced < 0 {
			return ""
		}
		// These rules protect money and stock, so without the counter we refuse.
		r.PolicyID = r.Route.Flows[enforced].PolicyID
		return "FLOW_UNAVAILABLE"
	}
	worst := ""
	for _, i := range broken {
		f, reason := r.Route.Flows[i], "FLOW_LIMIT_EXCEEDED"
		if f.Kind == flow.After {
			reason = "FLOW_STEP_MISSING"
		}
		if f.Monitor {
			r.Monitored = append(r.Monitored, Monitored{reason, f.PolicyID})
		} else if worst == "" {
			worst, r.PolicyID = reason, f.PolicyID
		}
	}
	return worst
}

func (e *Engine) flowKey(r *Request, policyID string) string {
	return "aegis:{" + r.Tenant.ID + "}:flow:" + policyID + ":" + r.caller()
}

// caller is who limits are counted for.
func (r *Request) caller() string {
	if r.Principal != nil {
		return r.Principal.Kind + ":" + r.Principal.ID
	}
	return "ip:" + r.IP.String()
}

// Succeeded is called when a backend has answered an approved request well.
func (e *Engine) Succeeded(ctx context.Context, r *Request) {
	if r.Route == nil {
		return
	}
	for _, s := range r.Route.Steps {
		if err := e.Flows.Done(ctx, e.flowKey(r, s.PolicyID), s.Within); err != nil {
			slog.Warn("a completed step was not remembered; the user has to repeat it", "error", err)
		}
	}
}
