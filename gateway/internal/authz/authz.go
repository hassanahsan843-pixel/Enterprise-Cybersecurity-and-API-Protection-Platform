// Package authz evaluates our own Rego policy over administrators' grants.
package authz

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"slices"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

//go:embed authz.rego
var module string

// Everything the policy may call. Functions that reach the network, read the
// clock or run for long do not exist for it, so it cannot use them.
var builtins = []string{
	"eq", "equal", "neq", "gte", "min", "assign", "is_array", "is_number", "is_string",
	"internal.member_2", "internal.member_3", "object.keys",
}

var query = prepare()

func prepare() rego.PreparedEvalQuery {
	caps := ast.CapabilitiesForThisVersion()
	caps.AllowNet = []string{}
	caps.Builtins = slices.DeleteFunc(caps.Builtins, func(b *ast.Builtin) bool { return !slices.Contains(builtins, b.Name) })
	q, err := rego.New(
		rego.Query("data.aegis.authz.decision"), rego.Module("authz.rego", module), rego.Capabilities(caps),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(context.Background())
	if err != nil {
		panic(err) // the module is part of the program
	}
	return q
}

// Compile turns grants into the form the policy reads, once per configuration.
func Compile(grants []map[string]any) (ast.Value, error) { return ast.InterfaceToValue(grants) }

type Lookup struct{ Resource, ID string }

// Input is what is known about a request. A nil Body or Response means "not
// known yet", which is different from empty.
type Input struct {
	Grants   ast.Value
	Roles    []string
	Claims   map[string]any
	Params   map[string]string
	Body     map[string]string
	Response map[string]string
	Owners   map[Lookup]string
	// Partial says that claims may be missing, as in recorded requests.
	Partial bool
}

type Decision struct {
	Outcome string // allow | pending | verify | unknown | deny
	Reason  string // for deny
	Grant   int    // index of the grant that decided, or -1
	Body    bool   // for pending: the body is needed
	Lookups []Lookup
}

func Decide(ctx context.Context, in Input) (Decision, error) {
	doc := map[string]any{"roles": in.Roles, "claims": in.Claims, "params": in.Params, "partial": in.Partial}
	if in.Claims == nil {
		doc["claims"] = map[string]any{}
	}
	if in.Body != nil {
		doc["body"] = in.Body
	}
	if in.Response != nil {
		doc["response"] = in.Response
	}
	owners := map[string]map[string]string{}
	for l, owner := range in.Owners {
		if owners[l.Resource] == nil {
			owners[l.Resource] = map[string]string{}
		}
		owners[l.Resource][l.ID] = owner
	}
	doc["owners"] = owners
	value, err := ast.InterfaceToValue(doc)
	if err != nil {
		return Decision{}, err
	}
	obj, ok := value.(ast.Object)
	if !ok {
		return Decision{}, errors.New("input is not an object")
	}
	obj.Insert(ast.StringTerm("grants"), ast.NewTerm(in.Grants))

	rs, err := query.Eval(ctx, rego.EvalParsedInput(obj))
	if err != nil {
		return Decision{}, err
	}
	if len(rs) != 1 || len(rs[0].Expressions) != 1 {
		return Decision{}, errors.New("the policy gave no decision")
	}
	out, ok := rs[0].Expressions[0].Value.(map[string]any)
	if !ok {
		return Decision{}, errors.New("the policy gave no decision")
	}
	d := Decision{Grant: -1}
	d.Outcome, _ = out["outcome"].(string)
	d.Reason, _ = out["reason"].(string)
	d.Body, _ = out["body"].(bool)
	if n, ok := out["grant"].(fmt.Stringer); ok { // json.Number
		if _, err := fmt.Sscan(n.String(), &d.Grant); err != nil {
			return Decision{}, err
		}
	}
	list, _ := out["lookups"].([]any)
	for _, l := range list {
		m, _ := l.(map[string]any)
		resource, _ := m["resource"].(string)
		id, _ := m["id"].(string)
		d.Lookups = append(d.Lookups, Lookup{resource, id})
	}
	switch d.Outcome {
	case "allow", "pending", "verify", "unknown", "deny":
		return d, nil
	}
	return Decision{}, fmt.Errorf("unexpected outcome %q", d.Outcome)
}
