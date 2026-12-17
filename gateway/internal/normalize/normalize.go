// Package normalize turns untrusted paths and JSON into one unambiguous form,
// or refuses them. Anything a backend might read differently is refused.
package normalize

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"strings"
	"unicode/utf8"
)

const (
	maxPath     = 2048
	maxSegments = 64
	maxDepth    = 32
	maxValues   = 20_000
)

var ErrPath = errors.New("ambiguous path")

// Path splits a raw path into decoded segments. Envoy has normalized it
// already; this is the second, independent check.
func Path(raw string) ([]string, error) {
	if len(raw) == 0 || len(raw) > maxPath || raw[0] != '/' {
		return nil, ErrPath
	}
	if raw == "/" {
		return nil, nil
	}
	parts := strings.Split(raw[1:], "/")
	if len(parts) > maxSegments {
		return nil, ErrPath
	}
	for i, p := range parts {
		s, err := url.PathUnescape(p)
		if err != nil || !utf8.ValidString(s) || s == "." || s == ".." {
			return nil, ErrPath
		}
		for _, c := range s {
			// '%' means double encoding, ';' starts matrix parameters in
			// some servers, and slashes change the number of segments.
			if c < 0x20 || c == 0x7f || strings.ContainsRune(`/\%;`, c) {
				return nil, ErrPath
			}
		}
		// An empty segment is only tolerated at the end; it never matches a route.
		if s == "" && i != len(parts)-1 {
			return nil, ErrPath
		}
		parts[i] = s
	}
	return parts, nil
}

// JSON decodes one JSON value strictly. It refuses duplicate keys, including
// keys that differ only by case, as well as trailing data, invalid UTF-8 and
// excessive nesting.
func JSON(b []byte) (any, error) {
	if !utf8.Valid(b) {
		return nil, errors.New("invalid UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	budget := maxValues
	v, err := value(d, 0, &budget)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after JSON value")
	}
	return v, nil
}

func value(d *json.Decoder, depth int, budget *int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("nesting too deep")
	}
	if *budget--; *budget < 0 {
		return nil, errors.New("too many values")
	}
	t, err := d.Token()
	if err != nil {
		return nil, err
	}
	switch t {
	case json.Delim('{'):
		obj, seen := map[string]any{}, map[string]struct{}{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, errors.New("object key is not a string")
			}
			folded := strings.ToLower(key)
			if _, dup := seen[folded]; dup {
				return nil, errors.New("duplicate key")
			}
			seen[folded] = struct{}{}
			if obj[key], err = value(d, depth+1, budget); err != nil {
				return nil, err
			}
		}
		_, err := d.Token()
		return obj, err
	case json.Delim('['):
		arr := []any{}
		for d.More() {
			v, err := value(d, depth+1, budget)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		_, err := d.Token()
		return arr, err
	}
	return t, nil
}
