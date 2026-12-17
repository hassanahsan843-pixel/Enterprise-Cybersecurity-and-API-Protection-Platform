package normalize

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPath(t *testing.T) {
	for raw, want := range map[string]string{
		"/a/b": "a|b", "/a/b%20c": "a|b c", "/a/%41": "a|A", "/a/": "a|", "/": "",
	} {
		got, err := Path(raw)
		if err != nil || strings.Join(got, "|") != want {
			t.Errorf("Path(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"", "a", "//a", "/a//b", "/a/../b", "/a/./b", "/a/%2e%2e/b", "/a%2fb", "/a%5cb", `/a\b`, "/a;x=1/b",
		"/%2561", "/a%00", "/a%0d%0a", "/a%zz", "/%ff", "/" + strings.Repeat("a", maxPath), strings.Repeat("/a", maxSegments+1),
	} {
		if got, err := Path(raw); err == nil {
			t.Errorf("Path(%q) = %q; want an error", raw, got)
		}
	}
}

func TestJSON(t *testing.T) {
	for _, s := range []string{`{}`, `[]`, `1`, `null`, ` {"a":{"b":[1,2.5,"x",true,null]}} `} {
		if _, err := JSON([]byte(s)); err != nil {
			t.Errorf("JSON(%s): %v", s, err)
		}
	}
	for _, s := range []string{
		``, `{`, `{"a":1,}`, `{"a":1}{}`, `{"a":1} x`, `{"a":1,"a":2}`, `{"a":1,"A":2}`, `{"a":1,"a":2}`,
		`{"x":{"a":1,"a":2}}`, `[1,]`, `NaN`, `{a:1}`, "\"\xff\"",
		strings.Repeat("[", maxDepth+2) + strings.Repeat("]", maxDepth+2), "[" + strings.Repeat("1,", maxValues) + "1]",
	} {
		if _, err := JSON([]byte(s)); err == nil {
			t.Errorf("JSON(%.40s) was accepted", s)
		}
	}
	v, _ := JSON([]byte(`12345678901234567890`))
	if v != json.Number("12345678901234567890") {
		t.Errorf("large number lost precision: %v", v)
	}
}

// Whatever is accepted must contain nothing a backend could split differently.
func FuzzPath(f *testing.F) {
	for _, s := range []string{"/a/b", "/%2e%2e/x", "/a;b", "/%252f", "//"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		segs, err := Path(raw)
		if err != nil {
			return
		}
		for i, s := range segs {
			if s == "." || s == ".." || strings.ContainsAny(s, "/\\%;\x00\r\n") || (s == "" && i != len(segs)-1) {
				t.Fatalf("Path(%q) let through %q", raw, s)
			}
		}
	})
}

// Whatever is accepted must also be accepted, with the same meaning, by the
// standard decoder that most backends resemble.
func FuzzJSON(f *testing.F) {
	for _, s := range []string{`{"a":[1,"b"]}`, `{"a":1,"a":2}`, `"\ud800"`, `1e400`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ours, err := JSON(b)
		if err != nil {
			return
		}
		d := json.NewDecoder(strings.NewReader(string(b)))
		d.UseNumber()
		var theirs any
		if err := d.Decode(&theirs); err != nil {
			t.Fatalf("accepted %q, standard decoder says %v", b, err)
		}
		x, _ := json.Marshal(ours)
		y, _ := json.Marshal(theirs)
		if string(x) != string(y) {
			t.Fatalf("%q read as %s and %s", b, x, y)
		}
	})
}
