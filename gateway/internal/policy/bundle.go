// Package policy compiles the control plane's bundle into an immutable,
// fast-to-evaluate snapshot.
package policy

import (
	"encoding/json"
	"time"
)

// Bundle is the wire format produced by the control plane.
type Bundle struct {
	Seq     int64        `json:"seq"` // always increases
	Version string       `json:"version"`
	Tenants []TenantSpec `json:"tenants"`
}

type TenantSpec struct {
	ID          string       `json:"id"`
	Slug        string       `json:"slug"`
	Hosts       []string     `json:"hosts"`
	Issuers     []Issuer     `json:"issuers"`
	APIs        []APISpec    `json:"apis"`
	Policies    []PolicySpec `json:"policies"`
	Credentials []Credential `json:"credentials"`
	Revocations []Revocation `json:"revocations"`
	Upstreams   []Upstream   `json:"upstreams"`
}

// Upstream is a backend. Only the platform registers them, per tenant.
type Upstream struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Port uint16 `json:"port"`
}

// Revocation refuses tokens before they expire.
type Revocation struct {
	Kind  string `json:"kind"` // token | session | subject
	Value string `json:"value"`
	At    int64  `json:"at"` // Unix time
}

type Issuer struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	JWKSURL  string `json:"jwks_url"`
}

type APISpec struct {
	ID       string            `json:"id"`
	Name     string            `json:"name"`
	Upstream string            `json:"upstream"`
	Document json.RawMessage   `json:"document"`
	Classes  map[string]string `json:"classes"` // "GET /path" -> class
}

type Credential struct {
	ID         string     `json:"id"`
	KeyID      string     `json:"key_id"`
	SecretHash string     `json:"secret_hash"`
	Roles      []string   `json:"roles"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

type PolicySpec struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Definition Definition `json:"definition"`
}

type Match struct {
	Path    string   `json:"path"` // exact template, or a prefix ending in *
	Methods []string `json:"methods"`
}

type Definition struct {
	Type  string `json:"type"` // authorization | rate_limit | ip | response | risk | flow | egress | waf
	Mode  string `json:"mode"` // enforce | monitor
	Match Match  `json:"match"`

	// authorization
	Public bool        `json:"public"`
	Roles  []string    `json:"roles"`
	When   []Condition `json:"when"`
	Bind   []Bind      `json:"bind"`

	// rate_limit
	Requests      int    `json:"requests"`
	WindowSeconds int    `json:"window_seconds"`
	By            string `json:"by"` // identity | ip

	// ip
	Effect string   `json:"effect"` // deny | allow_only
	CIDRs  []string `json:"cidrs"`

	// response
	Fields      []string `json:"fields"`
	Action      string   `json:"action"` // mask | remove
	UnlessRoles []string `json:"unless_roles"`

	// risk
	ChallengeAt *int     `json:"challenge_at"`
	BlockAt     *int     `json:"block_at"`
	ACRValues   []string `json:"acr_values"` // logins that answer a challenge

	// flow, over window_seconds: exactly one of these
	Distinct *FlowLimit `json:"distinct"`
	Total    *FlowLimit `json:"total"`
	After    *Match     `json:"after"`

	// egress, which applies to backends instead of routes
	Upstreams    []string      `json:"upstreams"`
	Destinations []Destination `json:"destinations"`
}

// Destination is an outside server that backends may connect to.
type Destination struct {
	Host  string   `json:"host"`
	Ports []uint16 `json:"ports"`
}

// FlowLimit counts a required body property per caller.
type FlowLimit struct {
	Body  string  `json:"body"`
	Limit float64 `json:"limit"`
}

// Condition limits a grant by an attribute of the caller, from the token.
type Condition struct {
	Claim   string       `json:"claim"`
	OneOf   []string     `json:"one_of"`
	AtLeast *json.Number `json:"at_least"`
}

// Bind ties an object to a token claim: the claim must equal the value, or be a
// list that contains it. With OwnerOf, the owner of the object is compared
// instead of the object itself.
type Bind struct {
	Param string `json:"param"` // path parameter
	Body  string `json:"body"`  // top-level body property
	Claim string `json:"claim"`

	OwnerOf  string `json:"owner_of"` // kind of object the backend is asked about
	Response string `json:"response"` // top-level property of the reply
}
