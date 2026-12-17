# 0011: Risk can only refuse, and business flows are counted atomically

**Status:** accepted (G3)

## Context

The detector finds attackers, but until now nobody was stopped by it. Some abuse also consists of requests that are each valid: ten transfers of 10,000, or a new recipient every minute.

## Decision

### Risk policy

A `risk` policy names two thresholds. At `challenge_at` a user must log in again, at `block_at` the request is refused.

- **It can only refuse.** It runs after the authorization policy has agreed, and ownership is still checked afterwards. A score of 0 gives nobody access, and a new login does not either.
- **Only the caller's own score counts**, never that of the address. Many customers can share an address, and anyone can cause failures from it.
- **Thresholds start at 50.** Weak signals alone, such as a new network with more traffic, stay below that.
- **The default is monitor mode**, which records what would have happened. Nobody can choose thresholds well without seeing real traffic.

The challenge follows [RFC 9470](https://www.rfc-editor.org/rfc/rfc9470): the reply names the login that would do and how recent it must be. A token passes if its `acr` is accepted and its `auth_time` is later than the latest finding. An earlier strong login proves nothing, because the token may have been stolen since. API keys cannot log in, so they are refused.

The detector writes scores to Redis after saving them, and writes all of them again every 30 seconds, so a Redis restart heals by itself. Scores carry their time and decay in the gateway.

If an analyst finds that the findings were wrong, `POST /api/v1/risk/resets` drops them. It is audited, takes effect within seconds, and later findings count again.

### Flow policy

A `flow` policy limits one caller over a time window:

| Rule | Example |
|---|---|
| `total` | Payments add up to at most 50,000 a day |
| `distinct` | At most 5 different recipients in 10 minutes |
| `after` | A report only after an account was opened successfully |

- **One Redis script checks every rule and then counts**, so two gateways cannot both give away the last place, and a refused request uses up nothing.
- **It is the last check**, so only requests that would be forwarded are counted.
- **The property must be required** by the specification and have a fitting type. Otherwise leaving it out would avoid the limit. An import that takes it away is refused.
- **Without Redis the request is refused**, on every route with an enforced flow policy.

## Consequences

- Detection takes a moment, so an attacker's first requests are decided without it. Authorization does not depend on it.
- Without Redis, critical routes with an enforced risk policy are refused. Other routes continue without the score, as with rate limits.
- An amount counts when the request is approved, even if the backend then fails. Counting afterwards would let simultaneous requests pass together.
- Counters live only in Redis and start again from zero when it restarts. A limit that must never be exceeded belongs in the backend too.
- The limit is per caller. Someone with several accounts has several limits.
- A thief who knows the password and has the second factor passes the challenge, but not a block.
- A dry run cannot repeat these decisions, because they depend on what was known at that moment. It says so and points to monitor mode.
