package authz

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func grants(t testing.TB, text string) []map[string]any {
	var g []map[string]any
	if err := json.Unmarshal([]byte(text), &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestDecide(t *testing.T) {
	const (
		role     = `{"roles":["user"]}`
		own      = `{"roles":["user"],"bind":[{"param":"id","claim":"ids"}]}`
		lookup   = `{"roles":["user"],"bind":[{"param":"id","owner_of":"accounts","claim":"sub"}]}`
		body     = `{"roles":["user"],"bind":[{"body":"from","claim":"ids"}]}`
		reply    = `{"roles":["user"],"bind":[{"response":"owner","claim":"sub"}]}`
		cleared  = `{"roles":["user"],"when":[{"claim":"clearance","at_least":3}]}`
		division = `{"roles":["user"],"when":[{"claim":"department","one_of":["fraud","audit"]}]}`
	)
	user := func(claims map[string]any) Input {
		return Input{Roles: []string{"user"}, Claims: claims, Params: map[string]string{"id": "a1"}}
	}
	with := func(in Input, change func(*Input)) Input { change(&in); return in }
	me := map[string]any{"sub": "me", "ids": []any{"a1"}}
	owner := func(o string) map[Lookup]string { return map[Lookup]string{{"accounts", "a1"}: o} }

	for _, c := range []struct {
		name, grants string
		in           Input
		outcome, why string
	}{
		{"nothing grants access", ``, user(me), "deny", "NO_POLICY"},
		{"role", role, user(nil), "allow", ""},
		{"other role", role, Input{Roles: []string{"users"}}, "deny", "ROLE_REQUIRED"},
		{"anonymous", role, Input{}, "deny", "ROLE_REQUIRED"},
		{"public", `{"public":true}`, Input{}, "allow", ""},

		{"object in a list", own, user(me), "allow", ""},
		{"object as text", own, user(map[string]any{"ids": "a1"}), "allow", ""},
		{"part of the text is not enough", own, user(map[string]any{"ids": "a12"}), "deny", "OBJECT_NOT_OWNED"},
		{"object as a value in a map", own, user(map[string]any{"ids": map[string]any{"x": "a1"}}), "deny", "OBJECT_NOT_OWNED"},
		{"claim is missing", own, user(nil), "deny", "OBJECT_NOT_OWNED"},
		{"claim is null", own, user(map[string]any{"ids": nil}), "deny", "OBJECT_NOT_OWNED"},
		{"empty value and empty claim", own, with(user(map[string]any{"ids": ""}), func(i *Input) { i.Params = map[string]string{"id": ""} }), "deny", "OBJECT_NOT_OWNED"},
		{"parameter is missing", own, with(user(me), func(i *Input) { i.Params = nil }), "deny", "OBJECT_NOT_OWNED"},

		{"body is not there yet", body, user(me), "pending", ""},
		{"body is right", body, with(user(me), func(i *Input) { i.Body = map[string]string{"from": "a1"} }), "allow", ""},
		{"body is wrong", body, with(user(me), func(i *Input) { i.Body = map[string]string{"from": "a2"} }), "deny", "OBJECT_NOT_OWNED"},
		{"body lacks the field", body, with(user(me), func(i *Input) { i.Body = map[string]string{} }), "deny", "OBJECT_NOT_OWNED"},

		{"owner must be asked", lookup, user(me), "pending", ""},
		{"owner is the caller", lookup, with(user(me), func(i *Input) { i.Owners = owner("me") }), "allow", ""},
		{"owner is another", lookup, with(user(me), func(i *Input) { i.Owners = owner("you") }), "deny", "OBJECT_NOT_OWNED"},
		{"nobody owns it", lookup, with(user(map[string]any{"sub": ""}), func(i *Input) { i.Owners = owner("") }), "deny", "OBJECT_NOT_OWNED"},
		{"no lookup without the role", lookup, Input{Params: map[string]string{"id": "a1"}}, "deny", "ROLE_REQUIRED"},

		{"reply is checked later", reply, user(me), "verify", ""},
		{"reply is right", reply, with(user(me), func(i *Input) { i.Response = map[string]string{"owner": "me"} }), "allow", ""},
		{"reply is another's", reply, with(user(me), func(i *Input) { i.Response = map[string]string{"owner": "you"} }), "deny", "OBJECT_NOT_OWNED"},
		{"reply lacks the field", reply, with(user(me), func(i *Input) { i.Response = map[string]string{} }), "deny", "OBJECT_NOT_OWNED"},

		{"clearance", cleared, user(map[string]any{"clearance": json.Number("3")}), "allow", ""},
		{"clearance too low", cleared, user(map[string]any{"clearance": 2}), "deny", "ATTRIBUTE_REQUIRED"},
		{"clearance is text", cleared, user(map[string]any{"clearance": "9"}), "deny", "ATTRIBUTE_REQUIRED"},
		{"clearance is missing", cleared, user(nil), "deny", "ATTRIBUTE_REQUIRED"},
		{"department", division, user(map[string]any{"department": "audit"}), "allow", ""},
		{"one of several departments", division, user(map[string]any{"department": []any{"sales", "fraud"}}), "allow", ""},
		{"wrong department", division, user(map[string]any{"department": "sales"}), "deny", "ATTRIBUTE_REQUIRED"},

		{"a second grant can allow", own + "," + `{"roles":["user"],"bind":[]}`, user(nil), "allow", ""},
		{"a certain grant needs no body", body + "," + own, user(me), "allow", ""},
		{"a possible grant beats a refusal", own + "," + body, user(map[string]any{"ids": []any{"a2"}}), "pending", ""},

		{"replay without the claim", own, with(user(nil), func(i *Input) { i.Partial = true }), "unknown", ""},
		{"replay still knows the role", own, Input{Partial: true}, "deny", "ROLE_REQUIRED"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			if c.in.Grants, err = Compile(grants(t, "["+c.grants+"]")); err != nil {
				t.Fatal(err)
			}
			d, err := Decide(context.Background(), c.in)
			if err != nil || d.Outcome != c.outcome || d.Reason != c.why {
				t.Errorf("got %+v, %v; want %s %s", d, err, c.outcome, c.why)
			}
		})
	}
}

func TestLookups(t *testing.T) {
	g, err := Compile(grants(t, `[{"roles":["user"],"bind":[{"param":"id","owner_of":"accounts","claim":"sub"}]},
		{"roles":["admin"],"bind":[{"param":"id","owner_of":"secrets","claim":"sub"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	d, err := Decide(context.Background(), Input{Grants: g, Roles: []string{"user"}, Params: map[string]string{"id": "a1"}})
	if err != nil || len(d.Lookups) != 1 || d.Lookups[0] != (Lookup{"accounts", "a1"}) || d.Body {
		t.Errorf("got %+v, %v", d, err)
	}
}

// The restriction must be real, not only a list that nobody applies.
func TestForbiddenFunctions(t *testing.T) {
	saved := module
	defer func() { module = saved }()
	for _, call := range []string{`http.send({"method": "GET", "url": "http://x.test"})`, `time.now_ns()`, `opa.runtime()`} {
		module = saved + "\nextra := " + call + "\n"
		func() {
			defer func() {
				if err, ok := recover().(error); !ok || !strings.Contains(err.Error(), "undefined function") {
					t.Errorf("%s was accepted: %v", call, err)
				}
			}()
			_ = prepare()
		}()
	}
}

func BenchmarkDecide(b *testing.B) {
	g, err := Compile(grants(b, `[{"roles":["customer"],"bind":[{"param":"id","claim":"ids"}]},{"roles":["reporting"]}]`))
	if err != nil {
		b.Fatal(err)
	}
	in := Input{Grants: g, Roles: []string{"customer"}, Params: map[string]string{"id": "a3"},
		Claims: map[string]any{"iss": "x", "sub": "me", "aud": "y", "roles": []any{"customer"}, "ids": []any{"a1", "a2", "a3"}}}
	for b.Loop() {
		if d, err := Decide(context.Background(), in); err != nil || d.Outcome != "allow" {
			b.Fatal(d, err)
		}
	}
}
