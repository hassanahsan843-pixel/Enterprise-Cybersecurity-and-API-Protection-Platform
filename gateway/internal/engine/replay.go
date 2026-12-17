package engine

import (
	"context"
	"net/netip"
	"time"

	"golang.org/x/time/rate"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/authz"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/normalize"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

// Past is a recorded request. It has no token or body, so some decisions
// cannot be repeated; those are reported as unknown and never guessed.
type Past struct {
	At     time.Time `json:"at"`
	Method string    `json:"method"`
	Path   string    `json:"path"`
	IP     string    `json:"ip"`
	Kind   string    `json:"kind"` // user | api_key | empty
	ID     string    `json:"id"`
	Roles  []string  `json:"roles"` // nil when not recorded
}

type Change struct {
	Before string `json:"before"`
	After  string `json:"after"`
	Count  int    `json:"count"`
	// Example is the position of one such request in the input.
	Example int `json:"example"`
}

type Report struct {
	Requests  int      `json:"requests"`
	Unchanged int      `json:"unchanged"`
	Unknown   int      `json:"unknown"`
	Changes   []Change `json:"changes"`
}

const unknown = "UNKNOWN"

// Replay decides recorded requests under two configurations and compares.
// Requests must be in order of time.
func Replay(ctx context.Context, current, draft policy.TenantSpec, past []Past) (Report, error) {
	old, err := newReplayer(current)
	if err != nil {
		return Report{}, err
	}
	next, err := newReplayer(draft)
	if err != nil {
		return Report{}, err
	}
	report, index := Report{Requests: len(past), Changes: []Change{}}, map[[2]string]int{}
	for i, p := range past {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		before, after := old.decide(ctx, p), next.decide(ctx, p)
		switch {
		case before == unknown || after == unknown:
			report.Unknown++
		case before == after:
			report.Unchanged++
		default:
			key := [2]string{before, after}
			at, ok := index[key]
			if !ok {
				at = len(report.Changes)
				index[key] = at
				report.Changes = append(report.Changes, Change{Before: before, After: after, Example: i})
			}
			report.Changes[at].Count++
		}
	}
	return report, nil
}

type replayer struct {
	tenant *policy.Tenant
	limits map[string]*rate.Limiter
}

func newReplayer(spec policy.TenantSpec) (*replayer, error) {
	spec.Hosts = []string{"replay"}
	snap, err := policy.Compile(&policy.Bundle{Tenants: []policy.TenantSpec{spec}}, nil)
	if err != nil {
		return nil, err
	}
	return &replayer{tenant: snap.ByHost("replay"), limits: map[string]*rate.Limiter{}}, nil
}

// decide follows the same order as Headers.
func (t *replayer) decide(ctx context.Context, p Past) string {
	segs, err := normalize.Path(p.Path)
	if err != nil {
		return "AMBIGUOUS_PATH"
	}
	route, params, _ := t.tenant.Match(p.Method, segs)
	if route == nil {
		return "UNKNOWN_ENDPOINT"
	}
	ip, err := netip.ParseAddr(p.IP)
	for _, rule := range route.IPs {
		if err != nil {
			return unknown
		}
		if !rule.Monitor && rule.Blocks(ip) {
			return "IP_BLOCKED"
		}
	}
	in := authz.Input{Grants: route.Authz, Roles: p.Roles, Params: params, Partial: p.Kind != "api_key"}
	if p.Kind == "user" {
		in.Claims = map[string]any{"sub": p.ID}
	}
	d, err := authz.Decide(ctx, in)
	if err != nil {
		return "POLICY_ERROR"
	}
	switch {
	case d.Outcome == "deny" && (p.Roles != nil || d.Reason == "NO_POLICY"):
		return d.Reason
	case d.Outcome != "allow":
		return unknown
	}
	for _, l := range route.Limits {
		if l.Monitor {
			continue
		}
		who := "ip:" + p.IP
		if !l.ByIP && p.Kind != "" {
			who = p.Kind + ":" + p.ID
		}
		key := l.PolicyID + ":" + who
		if t.limits[key] == nil {
			t.limits[key] = rate.NewLimiter(rate.Limit(float64(l.Requests)/l.Window.Seconds()), l.Requests)
		}
		if !t.limits[key].AllowN(p.At, 1) {
			return "RATE_LIMITED"
		}
	}
	return allowed
}
