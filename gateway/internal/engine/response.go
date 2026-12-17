package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"slices"
	"strings"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/normalize"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/policy"
)

// InspectsReply says whether the reply must be held back and read.
func (r *Request) InspectsReply() bool {
	return r.Route.ChecksReply || len(r.masks()) > 0
}

// masks returns the rules that apply to this caller.
func (r *Request) masks() []policy.Mask {
	var out []policy.Mask
	for _, m := range r.Route.Masks {
		exempt := r.Principal != nil && slices.ContainsFunc(m.Unless, func(role string) bool { return slices.Contains(r.Principal.Roles, role) })
		if !exempt {
			out = append(out, m)
		}
	}
	return out
}

// Reply is what the backend answered. Body is nil when there is none.
type Reply struct {
	Status                int
	ContentType, Encoding string
	Body                  []byte
}

// Reply decides whether a backend's answer may reach the client. It returns
// the body to send instead, or nil to leave it as it is.
func (e *Engine) Reply(ctx context.Context, r *Request, in Reply) (reason string, body []byte) {
	// The answer to a foreign object must not differ from the answer to one
	// that does not exist.
	if r.verify && (in.Status < 200 || in.Status > 299 || len(in.Body) == 0) {
		return "OBJECT_NOT_OWNED", nil
	}
	masks := r.masks()
	if len(in.Body) == 0 || !r.verify && len(masks) == 0 {
		return allowed, nil
	}
	media, _, err := mime.ParseMediaType(in.ContentType)
	if err != nil || media != "application/json" && !strings.HasSuffix(media, "+json") || in.Encoding != "" {
		return "RESPONSE_UNREADABLE", nil
	}
	v, err := normalize.JSON(in.Body)
	if err != nil {
		return "RESPONSE_UNREADABLE", nil
	}
	if r.verify {
		d, reason := r.decide(ctx, topLevel(v))
		if reason != "" {
			return reason, nil
		}
		if d.Outcome != "allow" {
			return "OBJECT_NOT_OWNED", nil
		}
	}
	changed := false
	for _, m := range masks {
		if !hide(v, m) {
			continue
		}
		if m.Monitor {
			r.Monitored = append(r.Monitored, Monitored{"FIELD_EXPOSED", m.PolicyID})
		} else {
			changed = true
		}
	}
	if !changed {
		return allowed, nil
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "RESPONSE_UNREADABLE", nil
	}
	return allowed, out.Bytes()
}

// hide applies a mask and reports whether anything matched.
func hide(v any, m policy.Mask) (found bool) {
	switch x := v.(type) {
	case map[string]any:
		for name, value := range x {
			if !m.Fields[strings.ToLower(name)] {
				found = hide(value, m) || found
				continue
			}
			found = true
			switch {
			case m.Monitor:
			case m.Remove:
				delete(x, name)
			default:
				x[name] = "***"
			}
		}
	case []any:
		for _, item := range x {
			found = hide(item, m) || found
		}
	}
	return found
}
