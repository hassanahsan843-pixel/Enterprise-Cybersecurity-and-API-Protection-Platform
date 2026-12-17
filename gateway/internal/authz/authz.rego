# The only authorization logic in the platform. Administrators write grants,
# which arrive here as data; nobody but us writes Rego.
#
# A request needs one grant whose role, conditions and object bindings all hold.
# What is not known yet (the body, an owner, the reply) is asked for, never
# assumed.
package aegis.authz

decision := {"outcome": "allow", "grant": first("allow")} if "allow" in states

else := {"outcome": "pending", "body": "body" in states, "lookups": lookups} if {
	some s in ["body", "lookup"]
	s in states
}

else := {"outcome": "verify", "grant": first("verify")} if "verify" in states

else := {"outcome": "unknown"} if "unknown" in states

else := {"outcome": "deny", "reason": "OBJECT_NOT_OWNED", "grant": first("object")} if "object" in states

else := {"outcome": "deny", "reason": "ATTRIBUTE_REQUIRED", "grant": first("attribute")} if "attribute" in states

else := {"outcome": "deny", "reason": "ROLE_REQUIRED"} if "role" in states

else := {"outcome": "deny", "reason": "NO_POLICY"}

states := [state(g) | some g in input.grants]

first(wanted) := min([i | some i, s in states; s == wanted])

lookups contains {"resource": b.owner_of, "id": value(b)} if {
	some g in input.grants
	state(g) in ["body", "lookup"]
	some b in g.bind
	binding(b) == "lookup"
}

# The first problem decides, worst first.
state(g) := "role" if not has_role(g)

else := "attribute" if "bad" in conditions(g)

else := "object" if "bad" in bindings(g)

else := "unknown" if "unknown" in conditions(g)

else := "unknown" if "unknown" in bindings(g)

else := "body" if "body" in bindings(g)

else := "lookup" if "lookup" in bindings(g)

else := "verify" if "verify" in bindings(g)

else := "allow"

has_role(g) if g.public

has_role(g) if {
	some role in g.roles
	role in input.roles
}

# --- attributes of the caller

conditions(g) := [condition(c) | some c in g.when]

condition(c) := "unknown" if hidden(c.claim)

else := "ok" if holds(c, input.claims[c.claim])

else := "bad"

holds(c, v) if v in c.one_of

holds(c, v) if {
	is_array(v)
	some item in v
	item in c.one_of
}

# Without the type check any text would count as larger than any number.
holds(c, v) if {
	is_number(v)
	v >= c.at_least
}

# --- the object

bindings(g) := [binding(b) | some b in g.bind]

binding(b) := "verify" if {
	b.response
	not input.response
}

else := "body" if {
	b.body
	not input.body
}

else := "bad" if not value(b)

else := "bad" if value(b) == ""

else := "lookup" if {
	b.owner_of
	not looked_up(b)
}

else := "unknown" if hidden(b.claim)

else := "ok" if owns(input.claims[b.claim], subject(b))

else := "bad"

value(b) := input.params[b.param]

value(b) := input.body[b.body]

value(b) := input.response[b.response]

looked_up(b) if is_string(input.owners[b.owner_of][value(b)])

subject(b) := input.owners[b.owner_of][value(b)] if b.owner_of

else := value(b)

# An object without an owner belongs to nobody, not to everybody.
owns(claim, subject) if {
	subject != ""
	claim == subject
}

owns(claim, subject) if {
	subject != ""
	is_array(claim)
	subject in claim
}

# A replayed request has no token, so its claims may be missing.
hidden(claim) if {
	input.partial
	not claim in object.keys(input.claims)
}
