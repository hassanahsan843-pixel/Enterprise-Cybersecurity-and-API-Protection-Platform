package detect

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/events"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

// lab is one topic, with a real Kafka and database.
type lab struct {
	t       *testing.T
	topic   string
	topicID string
	tenant  string
	who     string
	db      *pgx.Conn
	sender  pipeline.Sender
	scores  *scores // what gateways were told, if set
}

func dial(t *testing.T, user string, opts ...kgo.Opt) (*kgo.Client, error) {
	t.Helper()
	return pipeline.Dial(os.Getenv("TEST_KAFKA_ADDR"), user, os.Getenv("TEST_KAFKA_"+strings.ToUpper(user)), opts...)
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if os.Getenv("TEST_KAFKA_ADDR") == "" {
		t.Skip("TEST_KAFKA_ADDR is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	id := "test-" + uuid.NewString()
	l := &lab{t: t, topic: id, who: id}
	client, err := dial(t, "admin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	admin := kadm.NewClient(client)
	topics := pipeline.Topics{Raw: id, Dead: id + ".dlq", Group: id}
	if err := pipeline.Setup(ctx, admin, topics, 3, 1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.DeleteTopics(context.Background(), topics.Raw, topics.Dead) })
	details, err := admin.ListTopics(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	l.topicID = details[id].ID.String()
	if l.db, err = pgx.Connect(ctx, os.Getenv("TEST_EVENTS_URL")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.db.Close(context.Background()) })
	gateway, err := dial(t, "gateway")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.Close)
	l.sender = pipeline.Sender{Client: gateway, Topic: id}
	// The control plane tests leave tenants behind. One without own settings will do.
	if err := l.db.QueryRow(ctx, "SELECT id::text FROM tenants WHERE id NOT IN (SELECT tenant_id FROM rule_settings) LIMIT 1").Scan(&l.tenant); err != nil {
		t.Fatal("no tenant to test with: ", err)
	}
	return l
}

// start runs a detector until the returned function is called.
func (l *lab) start() (stop func()) {
	l.t.Helper()
	d := &Detector{Database: os.Getenv("TEST_EVENTS_URL"), Topic: l.topic, Connect: func(o ...kgo.Opt) (*kgo.Client, error) { return dial(l.t, "detector", o...) }}
	if l.scores != nil {
		d.Scores = l.scores
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.Run(ctx); close(done) }()
	l.until("detector ready", d.Ready)
	return func() { cancel(); <-done }
}

func (l *lab) until(what string, ok func() bool) {
	l.t.Helper()
	for end := time.Now().Add(20 * time.Second); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			l.t.Fatal("timed out waiting for ", what)
		}
	}
}

func (l *lab) denied(path string) events.Event {
	return events.Event{SchemaVersion: 1, EventID: uuid.New(), TenantID: &l.tenant, OccurredAt: time.Now().UTC(), EventType: "AUTHORIZATION_FAILURE",
		Severity: "HIGH", Action: "BLOCKED", ReasonCode: "OBJECT_NOT_OWNED", PrincipalKind: ptr("user"), PrincipalID: &l.who,
		HTTPMethod: "GET", Path: path, Route: ptr("/accounts/{id}"), StatusCode: 403, GatewayID: "test"}
}

func (l *lab) send(list ...events.Event) {
	l.t.Helper()
	if failed := l.sender.Send(context.Background(), list); len(failed) > 0 {
		l.t.Fatal("not sent")
	}
}

func (l *lab) alerts() (n, found int) {
	l.t.Helper()
	if err := l.db.QueryRow(context.Background(), "SELECT count(*), coalesce(sum(event_count), 0) FROM alerts WHERE entity_id = $1", l.who).Scan(&n, &found); err != nil {
		l.t.Fatal(err)
	}
	return n, found
}

// marker sends a harmless event with the same key as the others, and waits
// until it and so everything before it was processed.
func (l *lab) marker() {
	l.t.Helper()
	e := l.denied("/accounts/1")
	e.EventType, e.ReasonCode, e.Action = "REQUEST_ALLOWED", "ALLOWED", "ALLOWED"
	data, err := json.Marshal(e)
	if err != nil {
		l.t.Fatal(err)
	}
	sent, err := l.sender.Client.ProduceSync(context.Background(), &kgo.Record{Topic: l.topic, Key: []byte(e.Key()), Value: data}).First()
	if err != nil {
		l.t.Fatal(err)
	}
	l.until("the marker", func() bool {
		var next int64
		_ = l.db.QueryRow(context.Background(), "SELECT next_offset FROM detector_positions WHERE topic_id = $1 AND partition = $2", l.topicID, sent.Partition).Scan(&next)
		return next > sent.Offset
	})
}

func TestRestartInTheMiddleOfAnAttack(t *testing.T) {
	l := newLab(t)
	stop := l.start()
	first, second := l.denied("/accounts/1"), l.denied("/accounts/2")
	l.send(first, second)
	l.marker()
	if n, _ := l.alerts(); n != 0 {
		t.Fatal("alert below the threshold")
	}
	stop()
	// The third comes while nobody watches, together with one sent twice.
	l.send(second, l.denied("/accounts/3"))
	stop = l.start()
	l.marker()
	stop()
	for range 2 { // what was saved must not count again
		stop = l.start()
		l.marker()
		stop()
	}
	if n, found := l.alerts(); n != 1 || found != 3 {
		t.Errorf("%d alerts with %d events, expected 1 with 3", n, found)
	}
	var score, samples int
	if err := l.db.QueryRow(context.Background(), `SELECT r.score, cardinality(a.sample_events) FROM risk_scores r JOIN alerts a USING (tenant_id, entity_id)
		WHERE entity_id = $1`, l.who).Scan(&score, &samples); err != nil || score < 80 || samples != 3 {
		t.Errorf("risk %d, %d samples, %v", score, samples, err)
	}

	defer l.start()()
	l.send(l.denied("/accounts/4"), l.denied("/accounts/5"))
	l.marker()
	if n, found := l.alerts(); n != 1 || found != 5 {
		t.Errorf("%d alerts with %d events, expected 1 with 5", n, found)
	}
	// An hour later it is a new incident.
	if _, err := l.db.Exec(context.Background(), "UPDATE alerts SET last_seen = last_seen - interval '1 hour', first_seen = first_seen - interval '1 hour' WHERE entity_id = $1", l.who); err != nil {
		t.Fatal(err)
	}
	l.send(l.denied("/accounts/6"))
	l.marker()
	if n, _ := l.alerts(); n != 2 {
		t.Errorf("%d alerts, expected a second one", n)
	}
}

// Nothing a client can send may stop detection for everyone else.
func TestHostileContent(t *testing.T) {
	l := newLab(t)
	defer l.start()()
	nul, gone := l.who+"\x00", uuid.NewString()
	for _, name := range []string{"a", "b", "c"} {
		e, unknown, long := l.denied("/"+name), l.denied("/"+name), l.denied("/\x00"+strings.Repeat("é", 400)+name)
		e.PrincipalID, unknown.TenantID, long.PrincipalID = &nul, &gone, ptr(strings.Repeat("é", 128))
		l.send(e, unknown, long)
	}
	for _, junk := range []string{"", "not JSON", `{"schema_version":1}`} {
		for partition := range int32(3) {
			r := &kgo.Record{Topic: l.topic, Partition: partition, Value: []byte(junk)}
			if err := l.sender.Client.ProduceSync(context.Background(), r).FirstErr(); err != nil {
				t.Fatal(err)
			}
		}
	}
	l.send(l.denied("/1"), l.denied("/2"), l.denied("/3"))
	l.marker()
	if n, _ := l.alerts(); n != 1 {
		t.Errorf("%d alerts after the hostile events", n)
	}
}

func TestOnlyOneDetectorWorks(t *testing.T) {
	l := newLab(t)
	stopFirst := l.start()
	defer l.start()()
	l.send(l.denied("/1"), l.denied("/2"), l.denied("/3"))
	l.until("the alert", func() bool { n, _ := l.alerts(); return n == 1 })
	stopFirst()
	l.send(l.denied("/4"))
	l.marker()
	if n, found := l.alerts(); n != 1 || found != 4 {
		t.Errorf("%d alerts with %d events after the change, expected 1 with 4", n, found)
	}
}

func TestDetectorCannotWriteEvents(t *testing.T) {
	l := newLab(t)
	c, err := dial(t, "detector")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.ProduceSync(context.Background(), &kgo.Record{Topic: l.topic, Value: []byte("{}")}).FirstErr(); err == nil {
		t.Error("the detector may write events")
	}
}

// Habits must survive a restart, or every restart would start two hours of
// learning again.
func TestProfilesAreKept(t *testing.T) {
	l := newLab(t)
	stop := l.start()
	for n := range 2 * worthSaving {
		e := l.denied("/accounts/1")
		e.EventType, e.ReasonCode, e.Action = "REQUEST_ALLOWED", "ALLOWED", "ALLOWED"
		e.OccurredAt = e.OccurredAt.Add(time.Duration(n-2*worthSaving) * bucket)
		l.send(e)
	}
	l.marker()
	stop() // saves everything
	var data []byte
	if err := l.db.QueryRow(context.Background(), "SELECT data FROM behaviour_profiles WHERE entity_id = $1", l.who).Scan(&data); err != nil {
		t.Fatal(err)
	}
	var p Profile
	if err := json.Unmarshal(data, &p); err != nil || p.Requests != 2*worthSaving+1 || p.Baseline.All.N != 2*worthSaving {
		t.Errorf("profile %s, %v", data, err)
	}
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	s := &session{db: l.db, engine: NewEngine(rules), hot: map[Entity]bool{}}
	if err := s.load(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got := s.engine.Profile(Entity{l.tenant, "user", l.who}); got.Requests != p.Requests {
		t.Errorf("loaded %+v", got)
	}
}

func TestClosedAlerts(t *testing.T) {
	l := newLab(t)
	defer l.start()()
	l.send(l.denied("/1"), l.denied("/2"), l.denied("/3"))
	l.marker()
	for resolution, want := range map[string]int{"harmless": 0, "true_positive": 1} {
		before, _ := l.alerts()
		if _, err := l.db.Exec(context.Background(), "UPDATE alerts SET status = 'closed', resolution = $2 WHERE entity_id = $1", l.who, resolution); err != nil {
			t.Fatal(err)
		}
		l.send(l.denied("/4"))
		l.marker()
		if n, _ := l.alerts(); n-before != want {
			t.Errorf("%d new alerts after closing as %s, expected %d", n-before, resolution, want)
		}
		// Back to one open alert, whichever case comes first.
		if _, err := l.db.Exec(context.Background(), "UPDATE alerts SET status = 'open', resolution = NULL WHERE entity_id = $1", l.who); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBotnetCannotBuryTheList(t *testing.T) {
	l := newLab(t)
	defer l.start()()
	family := l.who
	t.Cleanup(func() { // or later tests of this tenant get no alerts
		_, _ = l.db.Exec(context.Background(), "UPDATE alerts SET created_at = created_at - interval '2 hours' WHERE entity_id LIKE $1", family+"%")
	})
	for n := range newAlertsPerHour + 20 {
		l.who = family + "-" + strconv.Itoa(n)
		l.send(l.denied("/1"), l.denied("/2"), l.denied("/3"))
	}
	for n := range newAlertsPerHour + 20 {
		l.who = family + "-" + strconv.Itoa(n)
		if n%50 == 0 || n > newAlertsPerHour {
			l.marker()
		}
	}
	var created, blamed int
	if err := l.db.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM alerts WHERE tenant_id = $1::uuid AND rule = 'object_enumeration' AND created_at > now() - interval '1 hour'),
		(SELECT count(*) FROM risk_scores WHERE entity_id LIKE $2)`, l.tenant, family+"%").Scan(&created, &blamed); err != nil {
		t.Fatal(err)
	}
	if created != newAlertsPerHour || blamed != newAlertsPerHour+20 {
		t.Errorf("%d alerts and %d risk scores for %d attackers", created, blamed, newAlertsPerHour+20)
	}
}

type scores struct {
	mu   sync.Mutex
	last map[risk.Entity]risk.Score
	fail bool
}

func (s *scores) Publish(_ context.Context, list map[risk.Entity]risk.Score) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("redis is down")
	}
	for e, v := range list {
		s.last[e] = v
	}
	return nil
}

func (s *scores) of(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	for e, v := range s.last {
		if e.ID == id {
			return v.Value
		}
	}
	return -1
}

func (s *scores) set(fail bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fail = fail
	s.last = map[risk.Entity]risk.Score{}
}

func TestGatewaysLearnTheRisk(t *testing.T) {
	l := newLab(t)
	out := &scores{last: map[risk.Entity]risk.Score{}, fail: true}
	l.scores = out
	stop := l.start()
	l.send(l.denied("/1"), l.denied("/2"), l.denied("/3"))
	l.marker()
	out.set(false) // Redis comes back, without any new event
	l.until("the score after an outage", func() bool { return out.of(l.who) == 85 })
	stop()
	out.set(false) // and here it lost everything while the detector was away
	defer l.start()()
	l.until("the score after a restart", func() bool { return out.of(l.who) >= 84 })
}

func TestReset(t *testing.T) {
	rules, err := Rules()
	if err != nil {
		t.Fatal(err)
	}
	w := &world{NewEngine(rules), t, map[string]int{}}
	attack := func(from time.Duration) {
		for i := range 3 {
			w.send(from+time.Duration(i)*time.Second, "user:eve", "198.51.100.7", "OBJECT_NOT_OWNED", from.String()+strconv.Itoa(i))
		}
	}
	attack(0)
	eve := Entity{tenant, "user", "eve"}
	clear(w.RiskChanged)
	w.Settings.Reset = map[Entity]time.Time{eve: start.Add(time.Minute)}
	w.ApplyResets()
	if w.score("user", "eve", time.Minute) != 0 || !w.RiskChanged[eve] {
		t.Error("the reset had no effect")
	}
	attack(30 * time.Second) // delivered late, but from before the reset
	if w.score("user", "eve", time.Minute) != 0 {
		t.Error("an old event brought the risk back")
	}
	attack(2 * time.Minute)
	if got := w.score("user", "eve", 2*time.Minute); got != 85 {
		t.Error("a new attack after the reset gives ", got)
	}
	clear(w.RiskChanged)
	w.ApplyResets() // runs every few seconds
	if len(w.RiskChanged) != 0 || w.score("user", "eve", 2*time.Minute) != 85 {
		t.Error("the same reset worked twice")
	}
}

// Only what an active model flagged reaches the risk score, and at most 10 points of it.
func TestModelSignals(t *testing.T) {
	l := newLab(t)
	if os.Getenv("TEST_PLATFORM_URL") == "" {
		t.Skip("TEST_PLATFORM_URL is not set")
	}
	ctx := context.Background()
	platform, err := pgx.Connect(ctx, os.Getenv("TEST_PLATFORM_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = platform.Close(context.Background()) })
	register := func(name, state string) string {
		var id string
		content := []byte(name + uuid.NewString())
		if err := platform.QueryRow(ctx, `INSERT INTO model_registry (name, version, sha256, content, output, inputs, classes, threshold,
			dataset, code_commit, uploaded_by) VALUES ($1, 1, encode(sha256($2), 'hex'), $2, 'probabilities', '{denied_ratio}', '{normal,scanning}',
			0.5, 'abcdef', 'test', 'someone') RETURNING id::text`, name, content).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, next := range map[string][]string{"shadow": {"shadow"}, "active": {"shadow", "active"}}[state] {
			if _, err := platform.Exec(ctx, `UPDATE model_registry SET state = $2, approved_by = 'another', reason = 'test' WHERE id = $1`, id, next); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	// Another test may have left a model active; there can be only one.
	if _, err := platform.Exec(ctx, `UPDATE model_registry SET state = 'retired', reason = 'test' WHERE state = 'active'`); err != nil {
		t.Fatal(err)
	}
	active, shadow := register("m_active_"+strconv.Itoa(int(time.Now().UnixNano()%1e9)), "active"), register("m_shadow_"+strconv.Itoa(int(time.Now().UnixNano()%1e9)), "shadow")
	t.Cleanup(func() {
		_, _ = platform.Exec(context.Background(), `UPDATE model_registry SET state = 'retired', reason = 'test' WHERE id IN ($1, $2)`, active, shadow)
	})
	window := time.Now().UTC().Truncate(time.Minute)
	for _, p := range []struct {
		model, who string
		active     bool
	}{{active, l.who, true}, {shadow, l.who + "-shadow", false}, {active, l.who + "-was-shadow", false}} {
		if _, err := l.db.Exec(ctx, `INSERT INTO model_predictions (tenant_id, model_id, entity_kind, entity_id, window_start, score, label, flagged, active)
			VALUES ($1, $2, 'user', $3, $4, 0.9, 'scanning', true, $5)`, l.tenant, p.model, p.who, window, p.active); err != nil {
			t.Fatal(err)
		}
	}
	defer l.start()()
	score := func(who string) (n int) {
		if err := l.db.QueryRow(ctx, "SELECT coalesce(max(score), 0) FROM risk_scores WHERE entity_id = $1", who).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	l.until("a model signal in the risk score", func() bool { return score(l.who) > 0 })
	if got := score(l.who); got != 9 {
		t.Errorf("risk %d, want 9 (0.9 of the model's 10 points)", got)
	}
	time.Sleep(2 * settingsEvery)
	if score(l.who+"-shadow") != 0 || score(l.who+"-was-shadow") != 0 {
		t.Error("a prediction made in shadow changed a risk score")
	}
}
