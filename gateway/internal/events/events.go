// Package events records one security event per decision without slowing the
// request down.
package events

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Event mirrors schemas/security-event.v1.json.
type Event struct {
	SchemaVersion int       `json:"schema_version"`
	EventID       uuid.UUID `json:"event_id"`
	TenantID      *string   `json:"tenant_id"`
	OccurredAt    time.Time `json:"occurred_at"`
	EventType     string    `json:"event_type"`
	Severity      string    `json:"severity"`
	Action        string    `json:"action"`
	ReasonCode    string    `json:"reason_code"`
	SourceIP      *string   `json:"source_ip"`
	PrincipalKind *string   `json:"principal_kind"`
	PrincipalID   *string   `json:"principal_id"`
	// Roles make it possible to test a new policy against past requests.
	PrincipalRoles []string `json:"principal_roles"`
	APIID          *string  `json:"api_id"`
	Route          *string  `json:"route"`
	HTTPMethod     string   `json:"http_method"`
	Path           string   `json:"path"`
	StatusCode     int      `json:"status_code"`
	PolicyID       *string  `json:"policy_id"`
	RequestID      string   `json:"request_id"`
	GatewayID      string   `json:"gateway_id"`
	LatencyUS      int64    `json:"latency_us"`
	// For telling clients apart and measuring them, without keeping what they sent.
	RequestBytes  *int64  `json:"request_bytes,omitempty"`
	UserAgentHash *string `json:"user_agent_hash,omitempty"`
	// Rules names firewall rules. Never what they matched, which may be secret.
	Rules []string `json:"rules,omitempty"`
}

// AgentHash returns the start of the SHA-256 of a User-Agent header, or nil.
func AgentHash(agent string) *string {
	if agent == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(agent))
	return Ptr(hex.EncodeToString(sum[:8]))
}

// Ptr returns nil for an empty string.
func Ptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Clean makes attacker-controlled text safe to store: no query string (it may
// hold secrets), valid UTF-8, no NUL, bounded length.
func Clean(s string, limit int) string {
	s, _, _ = strings.Cut(s, "?")
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "?")
	if len(s) > limit {
		s = strings.ToValidUTF8(s[:limit], "")
	}
	return s
}

// Important events describe something other than an allowed request. They are
// kept in preference to the others when not all can be.
func (e Event) Important() bool { return e.Action != "ALLOWED" }

// Key keeps the events of one identity in order.
func (e Event) Key() string {
	who := "-"
	switch {
	case e.PrincipalID != nil && e.PrincipalKind != nil:
		who = *e.PrincipalKind + ":" + *e.PrincipalID
	case e.SourceIP != nil:
		who = "ip:" + *e.SourceIP
	}
	if e.TenantID == nil {
		return "-|" + who
	}
	return *e.TenantID + "|" + who
}

type Sink interface{ Emit(Event) }
