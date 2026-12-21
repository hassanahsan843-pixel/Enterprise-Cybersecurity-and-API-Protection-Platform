package detect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/labtls"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/pipeline"
	"github.com/hassanahsan843-pixel/Enterprise-Cybersecurity-and-API-Protection-Platform/gateway/internal/risk"
)

const (
	settingsEvery = 3 * time.Second
	profilesEvery = time.Minute
	publishEvery  = 30 * time.Second
	retryPublish  = 2 * time.Second
	// Limits what a botnet can do to the alert list.
	newAlertsPerHour = 200
	worthSaving      = 20
	lockID           = 0x61656769 // any constant: one detector works at a time
	// After a restart, model signals this recent count again. Taking one twice
	// changes nothing: a category keeps its strongest signal.
	signalsBack = 5 * time.Minute
	signalsMax  = 5000
)

var (
	evicted      = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_detector_evicted_total", Help: "Identities forgotten because too many were active."})
	findings     = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_findings_total", Help: "Events that met a rule's threshold."}, []string{"rule"})
	withheld     = promauto.NewCounterVec(prometheus.CounterOpts{Name: "aegis_alerts_withheld_total", Help: "Alerts not created because the rule already had too many this hour."}, []string{"rule"})
	modelSignals = promauto.NewCounter(prometheus.CounterOpts{Name: "aegis_model_signals_total", Help: "Flagged minutes of an approved model counted towards risk."})
	delay        = promauto.NewHistogram(prometheus.HistogramOpts{Name: "aegis_detection_seconds", Help: "Time from the last event of a finding to its saved alert.", Buckets: []float64{.1, .25, .5, 1, 2, 5, 10, 60, 600}})
)

type Detector struct {
	Database string
	TLS      *tls.Config // required for the database when set; trusted authority only
	Topic    string
	Connect  func(...kgo.Opt) (*kgo.Client, error)
	// Scores tells the gateways. Without it, scores are only stored.
	Scores interface {
		Publish(ctx context.Context, scores map[risk.Entity]risk.Score) error
	}
	ready atomic.Bool
}

// Ready is also true for a detector that waits to take over.
func (d *Detector) Ready() bool { return d.ready.Load() }

// Run works until the context ends. After any failure it starts again from
// what was saved, so memory and database cannot drift apart.
func (d *Detector) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := d.work(ctx); err != nil && ctx.Err() == nil {
			d.ready.Store(false)
			slog.Warn("detection interrupted; starting again from the last saved position", "error", err)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}
}

type session struct {
	db      *pgx.Conn
	engine  *Engine
	topicID string
	next    map[int32]int64 // first offset whose effects are not saved yet
	pending map[alertKey]*change
	// What changed since profiles were last saved, and when that was.
	profilesSaved, settingsRead time.Time

	hot       map[Entity]bool // has a risk score
	published time.Time       // when all scores were last sent to the gateways
	signals   time.Time       // the newest model prediction already taken
}

type alertKey struct {
	Entity
	Rule string
}

type change struct {
	Finding
	added  int // events since the last save
	routes []string
}

func (d *Detector) work(ctx context.Context) error {
	config, err := pgx.ParseConfig(d.Database)
	if err != nil {
		return err
	}
	if d.TLS != nil {
		labtls.Postgres(&config.Config, d.TLS)
	}
	db, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		return err
	}
	defer db.Close(context.Background())
	for {
		var mine bool
		if err := db.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", lockID).Scan(&mine); err != nil {
			return err
		}
		if mine {
			break
		}
		d.ready.Store(true)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}

	rules, err := Rules()
	if err != nil {
		return err
	}
	s := &session{db: db, engine: NewEngine(rules), next: map[int32]int64{}, pending: map[alertKey]*change{}, profilesSaved: time.Now(), hot: map[Entity]bool{},
		signals: time.Now().Add(-signalsBack)}
	if err := s.load(ctx, rules); err != nil {
		return err
	}
	client, err := d.Connect(kgo.FetchMaxWait(250 * time.Millisecond))
	if err != nil {
		return err
	}
	defer client.Close()
	if err := s.position(ctx, client, d.Topic); err != nil {
		return err
	}
	d.ready.Store(true)
	slog.Info("detector started", "rules", len(rules))

	for {
		if time.Since(s.settingsRead) > settingsEvery {
			if err := s.readSettings(ctx); err != nil {
				return err
			}
			if err := s.readSignals(ctx); err != nil {
				return err
			}
		}
		poll, cancel := context.WithTimeout(ctx, time.Second)
		fetches := client.PollRecords(poll, 2000)
		cancel()
		if ctx.Err() != nil {
			saving, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return s.save(saving, true)
		}
		for _, f := range fetches.Errors() {
			if !errors.Is(f.Err, context.DeadlineExceeded) {
				return fmt.Errorf("reading partition %d: %w", f.Partition, f.Err)
			}
		}
		moved := false
		for _, r := range fetches.Records() {
			live := r.Offset >= s.next[r.Partition]
			// The processor deals with messages that cannot be read.
			if e, err := pipeline.Parse(r.Value); err == nil {
				for _, f := range s.engine.Observe(e, live) {
					s.add(f)
				}
			}
			if live {
				s.next[r.Partition], moved = r.Offset+1, true
			}
		}
		all := time.Since(s.profilesSaved) > profilesEvery
		changed := slices.Collect(maps.Keys(s.engine.RiskChanged))
		if moved || all || len(changed) > 0 {
			if err := s.save(ctx, all); err != nil {
				return err
			}
		}
		if d.Scores != nil {
			d.publish(ctx, s, changed)
		}
	}
}

// publish sends new scores at once and all of them now and then, because Redis
// may have lost them. Failing here only means that gateways act later.
func (d *Detector) publish(ctx context.Context, s *session, changed []Entity) {
	for _, e := range changed {
		s.hot[e] = true
	}
	if time.Since(s.published) > publishEvery {
		changed = slices.Collect(maps.Keys(s.hot))
	}
	if len(changed) == 0 {
		return
	}
	now, scores := time.Now(), map[risk.Entity]risk.Score{}
	for _, e := range changed {
		r := s.engine.Risk(e)
		score := risk.Score{Value: r.Score(now), At: now, Since: r.since()}
		if score.Value < 1 {
			delete(s.hot, e)
		}
		scores[risk.Entity(e)] = score
	}
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	if err := d.Scores.Publish(ctx, scores); err != nil {
		slog.Warn("risk scores not sent to the gateways", "error", err, "scores", len(scores))
		s.published = now.Add(retryPublish - publishEvery) // send all of them soon
	} else if len(changed) >= len(s.hot) {
		s.published = now
	}
}

func (s *session) add(f Finding) {
	findings.WithLabelValues(f.Rule.ID).Inc()
	key := alertKey{f.Entity, f.Rule.ID}
	c := s.pending[key]
	if c == nil {
		c = &change{Finding: f}
		s.pending[key] = c
	}
	first := c.First
	c.Finding = f
	if first.Before(f.First) {
		c.First = first
	}
	c.added++
	if f.Route != "" && !slices.Contains(c.routes, f.Route) && len(c.routes) < maxSamples {
		c.routes = append(c.routes, f.Route)
	}
}

// position finds where to read: from the saved place, but at least an hour
// back, to fill the windows again.
func (s *session) position(ctx context.Context, client *kgo.Client, topic string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	admin := kadm.NewClient(client)
	topics, err := admin.ListTopics(ctx, topic)
	if err != nil {
		return err
	}
	if err := topics.Error(); err != nil {
		return err
	}
	s.topicID = topics[topic].ID.String()
	starts, err := admin.ListStartOffsets(ctx, topic)
	if err != nil {
		return err
	}
	back, err := admin.ListOffsetsAfterMilli(ctx, time.Now().Add(-lookback).UnixMilli(), topic)
	if err != nil {
		return err
	}
	rows, err := s.db.Query(ctx, "SELECT partition, next_offset FROM detector_positions WHERE topic_id = $1", s.topicID)
	if err != nil {
		return err
	}
	var partition int32
	var next int64
	if _, err := pgx.ForEachRow(rows, []any{&partition, &next}, func() error { s.next[partition] = next; return nil }); err != nil {
		return err
	}
	from := map[int32]kgo.Offset{}
	var failed error
	starts.Each(func(o kadm.ListedOffset) {
		hour, ok := back.Lookup(topic, o.Partition)
		if o.Err != nil || !ok || hour.Err != nil {
			failed = errors.Join(fmt.Errorf("partition %d has no position", o.Partition), o.Err, hour.Err)
			return
		}
		saved, known := s.next[o.Partition]
		if !known || saved < o.Offset {
			saved = o.Offset // everything still there is new to us
			s.next[o.Partition] = saved
		}
		from[o.Partition] = kgo.NewOffset().At(min(saved, hour.Offset))
	})
	if failed != nil {
		return failed
	}
	client.AddConsumePartitions(map[string]map[int32]kgo.Offset{topic: from})
	return nil
}

func (s *session) load(ctx context.Context, rules []Rule) error {
	for _, r := range rules {
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := s.db.Exec(ctx, `INSERT INTO detection_rules (id, version, definition) VALUES ($1, $2, $3)
			ON CONFLICT (id) DO UPDATE SET version = excluded.version, definition = excluded.definition, updated_at = now()
			WHERE detection_rules.definition <> excluded.definition`, r.ID, r.Version, string(data)); err != nil {
			return err
		}
	}
	// What has decayed or was not used for a month has no influence any more.
	if _, err := s.db.Exec(ctx, `DELETE FROM behaviour_profiles WHERE updated_at < now() - interval '30 days'`); err != nil {
		return err
	}
	if _, err := s.db.Exec(ctx, `DELETE FROM risk_scores WHERE scored_at < now() - interval '1 day'`); err != nil {
		return err
	}
	var e Entity
	var data []byte
	rows, err := s.db.Query(ctx, `SELECT tenant_id::text, entity_kind, entity_id, data FROM behaviour_profiles ORDER BY updated_at`)
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, []any{&e.Tenant, &e.Kind, &e.ID, &data}, func() error {
		var p Profile
		defer func() { data = nil }()
		if err := json.Unmarshal(data, &p); err != nil {
			return err
		}
		s.engine.SetProfile(e, p)
		return nil
	}); err != nil {
		return err
	}
	rows, err = s.db.Query(ctx, `SELECT tenant_id::text, entity_kind, entity_id, signals FROM risk_scores`)
	if err != nil {
		return err
	}
	_, err = pgx.ForEachRow(rows, []any{&e.Tenant, &e.Kind, &e.ID, &data}, func() error {
		var r Risk
		defer func() { data = nil }()
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		s.engine.SetRisk(e, r)
		s.hot[e] = true
		return nil
	})
	return err
}

func (s *session) readSettings(ctx context.Context) error {
	n := Settings{Off: map[[2]string]bool{}, Threshold: map[[2]string]int{}, Suppressed: map[Suppression]time.Time{}, Deprecated: map[[2]string]bool{}, Reset: map[Entity]time.Time{}}
	var tenant, rule, kind, id string
	var enabled bool
	var threshold *int
	rows, err := s.db.Query(ctx, "SELECT tenant_id::text, rule, enabled, threshold FROM rule_settings")
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &rule, &enabled, &threshold}, func() error {
		key := [2]string{tenant, rule}
		n.Off[key] = !enabled
		if threshold != nil {
			n.Threshold[key] = *threshold
		}
		return nil
	}); err != nil {
		return err
	}
	var until time.Time
	rows, err = s.db.Query(ctx, "SELECT tenant_id::text, rule, entity_kind, entity_id, expires_at FROM suppressions WHERE expires_at > now() ORDER BY expires_at")
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &rule, &kind, &id, &until}, func() error {
		n.Suppressed[Suppression{Entity{tenant, kind, id}, rule}] = until
		return nil
	}); err != nil {
		return err
	}
	rows, err = s.db.Query(ctx, "SELECT tenant_id::text, method || ' ' || path FROM api_endpoints WHERE deprecated")
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &id}, func() error { n.Deprecated[[2]string{tenant, id}] = true; return nil }); err != nil {
		return err
	}
	var at time.Time
	rows, err = s.db.Query(ctx, "SELECT tenant_id::text, entity_kind, entity_id, max(created_at) FROM risk_resets WHERE created_at > now() - interval '1 day' GROUP BY 1, 2, 3")
	if err != nil {
		return err
	}
	if _, err := pgx.ForEachRow(rows, []any{&tenant, &kind, &id, &at}, func() error { n.Reset[Entity{tenant, kind, id}] = at; return nil }); err != nil {
		return err
	}
	s.engine.Settings, s.settingsRead = n, time.Now()
	s.engine.ApplyResets()
	return nil
}

// readSignals takes what approved models flagged since the last look. Only a
// model that was active when it spoke counts; one in shadow is only recorded.
func (s *session) readSignals(ctx context.Context) error {
	rows, err := s.db.Query(ctx, `SELECT p.tenant_id::text, p.entity_kind, p.entity_id, m.name, p.score, p.window_start, p.created_at
		FROM model_predictions p JOIN model_registry m ON m.id = p.model_id
		WHERE p.flagged AND p.active AND m.state = 'active' AND p.created_at >= $1 ORDER BY p.created_at LIMIT $2`, s.signals, signalsMax)
	if err != nil {
		return err
	}
	var e Entity
	var model string
	var score float64
	var window, created time.Time
	_, err = pgx.ForEachRow(rows, []any{&e.Tenant, &e.Kind, &e.ID, &model, &score, &window, &created}, func() error {
		s.engine.ModelSignal(e, model, score, window.Add(time.Minute))
		modelSignals.Inc()
		s.signals = created
		return nil
	})
	return err
}

// save writes findings, scores and the position in one transaction: either all
// of it happened, or none.
func (s *session) save(ctx context.Context, profiles bool) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background()) //nolint:errcheck // harmless after a commit
	for _, c := range s.pending {
		if err := saveAlert(ctx, tx, c); err != nil {
			return err
		}
	}
	now, rows := time.Now(), &pgx.Batch{} // many rows in one round trip
	for e := range s.engine.RiskChanged {
		r := s.engine.Risk(e)
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		rows.Queue(`INSERT INTO risk_scores (tenant_id, entity_kind, entity_id, score, scored_at, signals)
			SELECT id, $2, $3, $4, $5, $6 FROM tenants WHERE id = $1::uuid
			ON CONFLICT (tenant_id, entity_kind, entity_id) DO UPDATE SET score = excluded.score, scored_at = excluded.scored_at, signals = excluded.signals`,
			e.Tenant, e.Kind, e.ID, r.Score(now), now, string(data))
	}
	if profiles {
		for e := range s.engine.ProfileChanged {
			p := s.engine.Profile(e)
			if p.Requests < worthSaving && p.Baseline.All.N == 0 {
				continue // seen briefly, such as most addresses
			}
			data, err := json.Marshal(p)
			if err != nil {
				return err
			}
			rows.Queue(`INSERT INTO behaviour_profiles (tenant_id, entity_kind, entity_id, data)
				SELECT id, $2, $3, $4 FROM tenants WHERE id = $1::uuid
				ON CONFLICT (tenant_id, entity_kind, entity_id) DO UPDATE SET data = excluded.data, updated_at = now()`,
				e.Tenant, e.Kind, e.ID, string(data))
		}
	}
	for partition, next := range s.next {
		rows.Queue(`INSERT INTO detector_positions VALUES ($1, $2, $3)
			ON CONFLICT (topic_id, partition) DO UPDATE SET next_offset = excluded.next_offset
			WHERE detector_positions.next_offset <> excluded.next_offset`, s.topicID, partition, next)
	}
	if err := tx.SendBatch(ctx, rows).Close(); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	for _, c := range s.pending {
		delay.Observe(time.Since(c.At).Seconds())
	}
	clear(s.pending)
	clear(s.engine.RiskChanged)
	if profiles {
		clear(s.engine.ProfileChanged)
		s.profilesSaved = now
	}
	return nil
}

// saveAlert adds to a recent alert or creates a new one. One that was closed as
// harmless stays quiet; a real attack that goes on needs attention again.
func saveAlert(ctx context.Context, tx pgx.Tx, c *change) error {
	evidence, err := json.Marshal(c.Evidence)
	if err != nil {
		return err
	}
	samples := make([]string, len(c.Samples))
	for i, id := range c.Samples {
		samples[i] = id.String()
	}
	if c.routes == nil {
		c.routes = []string{}
	}
	done, err := tx.Exec(ctx, `UPDATE alerts SET event_count = event_count + $5, last_seen = greatest(last_seen, $6),
			first_seen = least(first_seen, $7), evidence = $8, risk_score = greatest(risk_score, $9),
			routes = (SELECT coalesce(array_agg(x), '{}') FROM (SELECT DISTINCT x FROM unnest(routes || $10::text[]) x ORDER BY x LIMIT 20) y)
		WHERE (tenant_id, id) = (SELECT tenant_id, id FROM alerts WHERE tenant_id = $1::uuid AND rule = $2 AND entity_kind = $3 AND entity_id = $4
			AND (status <> 'closed' OR resolution <> 'true_positive') AND last_seen > $7::timestamptz - make_interval(secs => $11) ORDER BY last_seen DESC LIMIT 1)`,
		c.Entity.Tenant, c.Rule.ID, c.Entity.Kind, c.Entity.ID, c.added, c.At, c.First, string(evidence), c.Finding.Risk, c.routes, float64(c.Rule.CooldownS))
	if err != nil || done.RowsAffected() > 0 {
		return err
	}
	done, err = tx.Exec(ctx, `INSERT INTO alerts (id, tenant_id, rule, rule_version, title, severity, confidence, entity_kind, entity_id,
			event_count, first_seen, last_seen, routes, sample_events, evidence, risk_score)
		SELECT $1, t.id, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::uuid[], $15, $16 FROM tenants t WHERE t.id = $2::uuid
			AND (SELECT count(*) FROM alerts a WHERE a.tenant_id = t.id AND a.rule = $3 AND a.created_at > now() - interval '1 hour') < $17`,
		uuid.Must(uuid.NewV7()), c.Entity.Tenant, c.Rule.ID, c.Rule.Version, c.Rule.Title, c.Rule.Severity, c.Rule.Confidence, c.Entity.Kind, c.Entity.ID,
		c.Count, c.First, c.At, c.routes, samples, string(evidence), c.Finding.Risk, newAlertsPerHour)
	if err != nil {
		return err
	}
	if done.RowsAffected() == 0 {
		withheld.WithLabelValues(c.Rule.ID).Inc()
		return nil
	}
	slog.Info("alert created", "rule", c.Rule.ID, "severity", c.Rule.Severity, "tenant", c.Entity.Tenant, "entity_kind", c.Entity.Kind)
	return nil
}
