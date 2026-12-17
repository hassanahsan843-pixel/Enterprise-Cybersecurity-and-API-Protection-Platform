// Package detect finds attacks that no single request shows. It only observes:
// nothing here can allow or refuse a request.
package detect

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

//go:embed rules.json
var builtIn []byte

// Rule is data. A change to a rule needs a new version number.
type Rule struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
	Title   string `json:"title"`
	By      string `json:"by"` // identity | source | endpoint

	// What counts. Everything given must match.
	Types      []string `json:"types,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	NewNetwork bool     `json:"new_network,omitempty"` // an API key used from a network first seen recently
	Deprecated bool     `json:"deprecated,omitempty"`
	Volume     bool     `json:"volume,omitempty"` // compares with what is usual; Threshold is the least that counts

	Distinct  string `json:"distinct,omitempty"` // count different values: path | reason_route
	Threshold int    `json:"threshold"`
	WindowS   int    `json:"window_s"`
	CooldownS int    `json:"cooldown_s"` // a new alert only after this long without a match

	Severity   string `json:"severity"`
	Confidence int    `json:"confidence"`

	// Effect on the risk score. Endpoints have none.
	Category string  `json:"category,omitempty"`
	Strength float64 `json:"strength,omitempty"`
	Floor    float64 `json:"floor,omitempty"` // one certain signal must count on its own
}

func Rules() ([]Rule, error) {
	var rules []Rule
	if err := json.Unmarshal(builtIn, &rules); err != nil {
		return nil, err
	}
	for _, r := range rules {
		if r.Threshold < 1 || r.WindowS < 1 || r.WindowS > int(lookback.Seconds()) || !slices.Contains([]string{"identity", "source", "endpoint"}, r.By) {
			return nil, fmt.Errorf("rule %s is invalid", r.ID)
		}
		if _, known := weights[r.Category]; known == (r.By == "endpoint") {
			return nil, fmt.Errorf("rule %s: endpoints have no risk, and others need a category", r.ID)
		}
	}
	return rules, nil
}

// counted says whether an event says anything about behaviour.
func counted(e events.Event) bool {
	// Rules that only watch describe a request that has its own event. Refusals
	// because of the risk score must not raise it, or nobody could ever recover.
	for _, text := range []*string{e.PrincipalID, e.Route, e.SourceIP, &e.HTTPMethod} {
		if strings.ContainsRune(deref(text), 0) {
			return false // the database cannot store it, and retrying would stop detection
		}
	}
	return e.TenantID != nil && e.Action != "MONITORED" && !strings.HasPrefix(e.ReasonCode, "RISK_")
}

func (r Rule) matches(e events.Event) bool {
	if r.Types != nil && !slices.Contains(r.Types, e.EventType) || r.Reasons != nil && !slices.Contains(r.Reasons, e.ReasonCode) {
		return false
	}
	return r.Types != nil || r.Reasons != nil || r.Deprecated || r.Volume
}

func (r Rule) value(e events.Event) string {
	switch r.Distinct {
	case "path":
		return e.HTTPMethod + " " + e.Path
	case "reason_route":
		return e.ReasonCode + " " + deref(e.Route)
	}
	return ""
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
