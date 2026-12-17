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
	Type  string `json:"type"` // authorization | rate_limit | ip
	Mode  string `json:"mode"` // enforce | monitor
	Match Match  `json:"match"`

	// authorization
	Public bool     `json:"public"`
	Roles  []string `json:"roles"`
	Bind   []Bind   `json:"bind"`

	// rate_limit
	Requests      int    `json:"requests"`
	WindowSeconds int    `json:"window_seconds"`
	By            string `json:"by"` // identity | ip

	// ip
	Effect string   `json:"effect"` // deny | allow_only
	CIDRs  []string `json:"cidrs"`
}

// Bind ties a request value to a token claim: the claim must equal the value,
// or be a list that contains it.
type Bind struct {
	Param string `json:"param"` // path parameter
	Body  string `json:"body"`  // top-level body property
	Claim string `json:"claim"`
}
