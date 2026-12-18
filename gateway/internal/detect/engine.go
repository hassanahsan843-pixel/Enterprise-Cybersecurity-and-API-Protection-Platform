package detect

import (
	"net/netip"
	"slices"
	"time"

	"github.com/google/uuid"
	lru "github.com/hashicorp/golang-lru/v2"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
)

const (
	// lookback is how far windows reach, and what is read again after a restart.
	lookback = time.Hour
	// An API key needs this many requests before a network can be new to it.
	enoughRequests = 100
	newFor         = time.Hour
	maxNetworks    = 50
	maxSamples     = 20
	maxValues      = 1000
)

// Entity is whoever or whatever a finding is about.
type Entity struct{ Tenant, Kind, ID string }

// Profile is what is remembered for a long time.
type Profile struct {
	Requests int                  `json:"requests"`
	Networks map[string]time.Time `json:"networks,omitempty"` // and when each was first seen
	Baseline Baseline             `json:"baseline"`
	LastSeen time.Time            `json:"last_seen"`
}

type seen struct {
	at    time.Time
	value string
	event uuid.UUID
}

type state struct {
	windows map[string][]seen
	risk    Risk
	profile Profile

	interval time.Time // start of the interval being counted
	count    int
}

// Finding is an event that brought a rule to its threshold, or kept it there.
type Finding struct {
	Rule     Rule
	Entity   Entity
	Count    int // in the window
	First    time.Time
	At       time.Time
	Route    string
	Samples  []uuid.UUID
	Evidence map[string]any
	Risk     *int
}

// Settings are the tenants' choices.
type Settings struct {
	Off        map[[2]string]bool        // tenant, rule
	Threshold  map[[2]string]int         // tenant, rule
	Suppressed map[Suppression]time.Time // until
	Deprecated map[[2]string]bool        // tenant, "GET /path"
	Reset      map[Entity]time.Time      // earlier findings do not count as risk
}

type Suppression struct {
	Entity
	Rule string
}

// Engine holds all state in memory. It is not safe for concurrent use.
type Engine struct {
	rules    []Rule
	states   *lru.Cache[Entity, *state]
	recent   *lru.Cache[uuid.UUID, struct{}]
	Settings Settings

	RiskChanged    map[Entity]bool
	ProfileChanged map[Entity]bool
}

func NewEngine(rules []Rule) *Engine {
	states, err := lru.New[Entity, *state](200_000) // many addresses cannot exhaust the memory
	if err != nil {
		panic(err) // only for a non-positive size
	}
	recent, err := lru.New[uuid.UUID, struct{}](200_000)
	if err != nil {
		panic(err)
	}
	return &Engine{rules: rules, states: states, recent: recent, RiskChanged: map[Entity]bool{}, ProfileChanged: map[Entity]bool{}}
}

func (g *Engine) state(e Entity) *state {
	s, ok := g.states.Get(e)
	if !ok {
		s = &state{windows: map[string][]seen{}}
		if g.states.Add(e, s) {
			evicted.Inc()
		}
	}
	return s
}

// Observe takes one event. Events from before a restart only refill the
// windows: their findings and effects were already saved.
func (g *Engine) Observe(e events.Event, live bool) []Finding {
	if !counted(e) {
		return nil
	}
	if _, twice := g.recent.Get(e.EventID); twice {
		return nil
	}
	g.recent.Add(e.EventID, struct{}{})

	source := Entity{*e.TenantID, "ip", deref(e.SourceIP)}
	who := source
	if e.PrincipalID != nil && e.PrincipalKind != nil {
		who = Entity{*e.TenantID, *e.PrincipalKind, *e.PrincipalID}
	}
	endpoint := Entity{*e.TenantID, "endpoint", e.HTTPMethod + " " + deref(e.Route)}
	newNetwork := false
	if live {
		newNetwork = g.profile(who, e)
		if e.Route != nil {
			g.countRequest(endpoint, e.OccurredAt)
		}
	}

	var out []Finding
	for _, rule := range g.rules {
		about := who
		switch rule.By {
		case "source":
			about = source
		case "endpoint":
			if about = endpoint; e.Route == nil {
				continue
			}
		}
		if about.ID == "" || !rule.matches(e) || rule.NewNetwork && !newNetwork ||
			rule.Deprecated && !g.Settings.Deprecated[[2]string{*e.TenantID, endpoint.ID}] {
			continue
		}
		setting := [2]string{about.Tenant, rule.ID}
		if n, ok := g.Settings.Threshold[setting]; ok {
			rule.Threshold = n
		}
		f, fired := g.check(rule, about, e, live)
		if !fired || !live || g.Settings.Off[setting] || e.OccurredAt.Before(g.Settings.Suppressed[Suppression{about, rule.ID}]) {
			continue
		}
		if about.Kind != "endpoint" && e.OccurredAt.After(g.Settings.Reset[about]) {
			s := g.state(about)
			s.risk.apply(rule, e.OccurredAt)
			g.RiskChanged[about] = true
			score := s.risk.Score(e.OccurredAt)
			f.Risk = &score
		}
		out = append(out, f)
	}
	return out
}

func (g *Engine) check(rule Rule, about Entity, e events.Event, live bool) (Finding, bool) {
	s := g.state(about)
	f := Finding{Rule: rule, Entity: about, First: e.OccurredAt, At: e.OccurredAt, Route: deref(e.Route), Samples: []uuid.UUID{e.EventID},
		Evidence: map[string]any{"threshold": rule.Threshold, "window_s": rule.WindowS}}
	if rule.Volume {
		if !live || s.count < rule.Threshold || !e.OccurredAt.Truncate(bucket).Equal(s.interval) {
			return f, false
		}
		odd, why := s.profile.Baseline.unusual(float64(s.count), e.OccurredAt)
		if why == nil && rule.By == "identity" {
			// Too new to have habits, so compare with others of its kind.
			peers := &g.state(Entity{about.Tenant, "peers", about.Kind}).profile.Baseline
			if odd, why = peers.unusual(float64(s.count), e.OccurredAt); why != nil {
				why["compared_with"] = "others of its kind"
			}
		}
		for k, v := range why {
			f.Evidence[k] = v
		}
		f.Count, f.First = s.count, s.interval
		return f, odd
	}

	window := s.add(rule, seen{e.OccurredAt, rule.value(e), e.EventID})
	f.Count = len(window)
	if len(window) < rule.Threshold {
		return f, false
	}
	f.First, f.At, f.Samples = window[0].at, window[len(window)-1].at, nil
	for _, w := range window[max(0, len(window)-maxSamples):] {
		f.Samples = append(f.Samples, w.event)
	}
	if rule.Distinct != "" {
		f.Evidence["different"] = rule.Distinct
	}
	f.Evidence["count"] = len(window)
	return f, true
}

// add returns the fullest window that holds this event. Events can arrive late,
// for example after an outage, and are judged by when they happened.
func (s *state) add(rule Rule, n seen) []seen {
	list := s.windows[rule.ID]
	if rule.Distinct != "" {
		if i := slices.IndexFunc(list, func(o seen) bool { return o.value == n.value }); i >= 0 {
			if list[i].at.After(n.at) {
				n = list[i]
			}
			list = slices.Delete(list, i, i+1)
		}
	}
	at := len(list)
	for at > 0 && list[at-1].at.After(n.at) {
		at--
	}
	list = slices.Insert(list, at, n)
	newest := list[len(list)-1].at
	drop := max(0, len(list)-max(2*rule.Threshold, maxValues))
	for drop < len(list) && newest.Sub(list[drop].at) > lookback {
		drop++
	}
	list = slices.Delete(list, 0, drop)
	s.windows[rule.ID] = list

	// A late event can complete a window that ends after it, so look at every
	// window it belongs to and keep the fullest.
	var best []seen
	length := time.Duration(rule.WindowS) * time.Second
	for end := len(list); end > 0 && !list[end-1].at.Before(n.at); end-- {
		last := list[end-1].at
		if last.Sub(n.at) >= length {
			continue
		}
		first := slices.IndexFunc(list, func(o seen) bool { return last.Sub(o.at) < length })
		if end-first > len(best) {
			best = list[first:end]
		}
	}
	return best
}

// profile remembers habits, and reports whether an API key came from a network
// that became known only recently.
func (g *Engine) profile(who Entity, e events.Event) bool {
	s := g.countRequest(who, e.OccurredAt)
	p := &s.profile
	p.Requests++
	if who.Kind != "api_key" {
		return false
	}
	network := networkOf(deref(e.SourceIP))
	if network == "" {
		return false
	}
	if p.Networks == nil {
		p.Networks = map[string]time.Time{}
	}
	first, known := p.Networks[network]
	if !known && len(p.Networks) < maxNetworks {
		if first = e.OccurredAt; p.Requests <= enoughRequests {
			first = time.Time{} // still learning, so this one is normal
		}
		p.Networks[network] = first
	}
	return !first.IsZero() && e.OccurredAt.Sub(first) < newFor
}

// networkOf returns the surrounding network, because single addresses change often.
func networkOf(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	bits := 24
	if a = a.Unmap(); a.Is6() {
		bits = 48
	}
	p, err := a.Prefix(bits)
	if err != nil {
		return ""
	}
	return p.String()
}

func (g *Engine) countRequest(who Entity, at time.Time) *state {
	s := g.state(who)
	g.ProfileChanged[who] = true
	if at.After(s.profile.LastSeen) {
		s.profile.LastSeen = at
	}
	start := at.Truncate(bucket)
	switch {
	case start.Equal(s.interval):
		s.count++
	case start.After(s.interval):
		if s.count > 0 {
			s.profile.Baseline.learn(float64(s.count), s.interval, who.Kind == "endpoint")
			if who.Kind != "endpoint" {
				peers := Entity{who.Tenant, "peers", who.Kind}
				g.state(peers).profile.Baseline.learn(float64(s.count), s.interval, false)
				g.ProfileChanged[peers] = true
			}
		}
		s.interval, s.count = start, 1
	} // Late events are too few to matter here.
	return s
}

// ApplyResets forgets risk that a person has reset.
func (g *Engine) ApplyResets() {
	for e, at := range g.Settings.Reset {
		if s, ok := g.states.Get(e); ok && s.risk.forget(at) {
			g.RiskChanged[e] = true
		}
	}
}

// ModelSignal counts a flagged minute of an approved model towards the client's
// risk: score 0 to 1, in its own category, without a floor. Findings forgotten
// by a person's reset stay forgotten.
func (g *Engine) ModelSignal(e Entity, model string, score float64, at time.Time) {
	if e.Kind == "endpoint" || !at.After(g.Settings.Reset[e]) {
		return
	}
	rule := Rule{ID: "model:" + model, Category: ModelCategory, Strength: 100 * min(1, max(0, score))}
	g.state(e).risk.apply(rule, at)
	g.RiskChanged[e] = true
}

// Profile and Risk expose state for saving; the setters restore it.
func (g *Engine) Profile(e Entity) Profile       { return g.state(e).profile }
func (g *Engine) Risk(e Entity) Risk             { return g.state(e).risk }
func (g *Engine) SetProfile(e Entity, p Profile) { g.state(e).profile = p }
func (g *Engine) SetRisk(e Entity, r Risk)       { g.state(e).risk = r }
