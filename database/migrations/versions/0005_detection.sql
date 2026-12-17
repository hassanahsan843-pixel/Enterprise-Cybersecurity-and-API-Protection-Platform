-- The detector publishes its built-in rules here, so people can see them.
CREATE TABLE detection_rules (
  id         text PRIMARY KEY,
  version    integer NOT NULL,
  definition jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- A tenant's own threshold, or the rule switched off.
CREATE TABLE rule_settings (
  tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  rule       text NOT NULL REFERENCES detection_rules (id),
  enabled    boolean NOT NULL,
  threshold  integer CHECK (threshold BETWEEN 1 AND 100000),
  updated_by text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, rule)
);

-- Silences a rule for a known harmless cause. Always ends.
CREATE TABLE suppressions (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  rule        text NOT NULL REFERENCES detection_rules (id),
  entity_kind text NOT NULL CHECK (entity_kind IN ('user', 'api_key', 'ip', 'endpoint')),
  entity_id   text NOT NULL,
  reason      text NOT NULL CHECK (length(reason) >= 10),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT thirty_days CHECK (expires_at <= created_at + interval '30 days')
);

CREATE TABLE alerts (
  id            uuid NOT NULL DEFAULT uuidv7(),
  tenant_id     uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  rule          text NOT NULL REFERENCES detection_rules (id),
  rule_version  integer NOT NULL,
  title         text NOT NULL,
  severity      text NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  confidence    integer NOT NULL CHECK (confidence BETWEEN 0 AND 100),
  entity_kind   text NOT NULL CHECK (entity_kind IN ('user', 'api_key', 'ip', 'endpoint')),
  entity_id     text NOT NULL,
  event_count   bigint NOT NULL,
  first_seen    timestamptz NOT NULL,
  last_seen     timestamptz NOT NULL,
  routes        text[] NOT NULL,
  sample_events uuid[] NOT NULL,
  evidence      jsonb NOT NULL, -- why the rule fired
  risk_score    integer CHECK (risk_score BETWEEN 0 AND 100),
  created_at    timestamptz NOT NULL DEFAULT now(),
  -- Set by people.
  status        text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'closed')),
  resolution    text CHECK (resolution IN ('true_positive', 'false_positive', 'harmless')),
  comment       text CHECK (length(comment) <= 2000),
  handled_by    text,
  handled_at    timestamptz,
  PRIMARY KEY (tenant_id, id),
  CHECK ((status = 'closed') = (resolution IS NOT NULL))
);
CREATE INDEX alerts_recent ON alerts (tenant_id, last_seen DESC, id DESC);
CREATE INDEX alerts_same ON alerts (tenant_id, rule, entity_kind, entity_id, last_seen DESC);
CREATE INDEX alerts_created ON alerts (tenant_id, rule, created_at);

CREATE TABLE risk_scores (
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  entity_kind text NOT NULL CHECK (entity_kind IN ('user', 'api_key', 'ip')),
  entity_id   text NOT NULL,
  score       integer NOT NULL CHECK (score BETWEEN 0 AND 100), -- at scored_at; it decays from then
  scored_at   timestamptz NOT NULL,
  signals     jsonb NOT NULL,
  PRIMARY KEY (tenant_id, entity_kind, entity_id)
);
CREATE INDEX risk_scores_recent ON risk_scores (tenant_id, scored_at DESC);

-- What is normal for an identity. Only the detector reads it.
CREATE TABLE behaviour_profiles (
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  entity_kind text NOT NULL,
  entity_id   text NOT NULL,
  data        jsonb NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, entity_kind, entity_id)
);

-- Saved together with the alerts, so a crash neither repeats nor loses any.
CREATE TABLE detector_positions (
  topic_id    text NOT NULL, -- a recreated topic starts again at zero
  partition   integer NOT NULL,
  next_offset bigint NOT NULL,
  PRIMARY KEY (topic_id, partition)
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['rule_settings', 'suppressions', 'alerts', 'risk_scores', 'behaviour_profiles'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
    EXECUTE format('CREATE POLICY detector ON %I TO aegis_ingest USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;
CREATE POLICY detector ON tenants FOR SELECT TO aegis_ingest USING (true);
CREATE POLICY detector ON api_endpoints FOR SELECT TO aegis_ingest USING (deprecated);

GRANT SELECT ON detection_rules, alerts, risk_scores TO aegis_app;
GRANT SELECT, INSERT, UPDATE ON rule_settings TO aegis_app;
GRANT SELECT, INSERT, UPDATE (expires_at) ON suppressions TO aegis_app;
-- People decide what becomes of an alert. They cannot change what was found.
GRANT UPDATE (status, resolution, comment, handled_by, handled_at) ON alerts TO aegis_app;

GRANT SELECT (id) ON tenants TO aegis_ingest;
GRANT SELECT (tenant_id, method, path, deprecated) ON api_endpoints TO aegis_ingest;
GRANT SELECT ON rule_settings, suppressions TO aegis_ingest;
GRANT SELECT, INSERT, UPDATE ON detection_rules, alerts, risk_scores, behaviour_profiles, detector_positions TO aegis_ingest;
GRANT DELETE ON risk_scores, behaviour_profiles TO aegis_ingest;
