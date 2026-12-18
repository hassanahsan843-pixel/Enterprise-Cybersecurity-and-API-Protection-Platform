-- An incident gathers alerts, evidence and the response to them.
CREATE TABLE incidents (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  title       text NOT NULL CHECK (length(title) BETWEEN 3 AND 200),
  severity    text NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  status      text NOT NULL DEFAULT 'open'
              CHECK (status IN ('open', 'investigating', 'contained', 'resolved', 'closed')),
  summary     text NOT NULL DEFAULT '' CHECK (length(summary) <= 5000),
  assignee    text,
  resolution  text CHECK (resolution IN ('true_positive', 'false_positive', 'harmless')),
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  closed_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  CHECK (status <> 'closed' OR resolution IS NOT NULL AND closed_at IS NOT NULL)
);
CREATE INDEX incidents_recent ON incidents (tenant_id, updated_at DESC);

CREATE TABLE incident_alerts (
  tenant_id   uuid NOT NULL,
  incident_id uuid NOT NULL,
  alert_id    uuid NOT NULL,
  added_by    text NOT NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, incident_id, alert_id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX incident_alerts_alert ON incident_alerts (tenant_id, alert_id);

-- Evidence is only ever added. Each entry carries the hash of the one before
-- it, so a changed or missing entry shows when the chain is checked.
CREATE TABLE incident_evidence (
  id          uuid NOT NULL DEFAULT uuidv7(),
  seq         bigint GENERATED ALWAYS AS IDENTITY,
  tenant_id   uuid NOT NULL,
  incident_id uuid NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('note', 'event', 'alert', 'search', 'status', 'action')),
  body        jsonb NOT NULL CHECK (octet_length(body::text) <= 65536),
  added_by    text NOT NULL,
  added_at    timestamptz NOT NULL DEFAULT now(),
  previous    text,
  hash        text NOT NULL DEFAULT '',
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX incident_evidence_chain ON incident_evidence (tenant_id, incident_id, seq);

CREATE FUNCTION evidence_hash(previous text, kind text, body jsonb, added_by text, added_at timestamptz)
  RETURNS text LANGUAGE sql IMMUTABLE
  AS $$ SELECT encode(sha256(convert_to(concat_ws(E'\n', coalesce(previous, ''), kind, body::text, added_by,
                                                  to_char(added_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US')),
                                        'UTF8')), 'hex') $$;

CREATE FUNCTION evidence_chain() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  -- One writer per incident at a time, so two entries never share a predecessor.
  PERFORM 1 FROM incidents WHERE tenant_id = NEW.tenant_id AND id = NEW.incident_id FOR UPDATE;
  SELECT hash INTO NEW.previous FROM incident_evidence
    WHERE tenant_id = NEW.tenant_id AND incident_id = NEW.incident_id ORDER BY seq DESC LIMIT 1;
  NEW.added_at := clock_timestamp();
  NEW.hash := evidence_hash(NEW.previous, NEW.kind, NEW.body, NEW.added_by, NEW.added_at);
  RETURN NEW;
END $$;
CREATE TRIGGER evidence_chain BEFORE INSERT ON incident_evidence FOR EACH ROW EXECUTE FUNCTION evidence_chain();

CREATE FUNCTION evidence_is_permanent() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'evidence cannot be changed or removed';
END $$;
CREATE TRIGGER evidence_is_permanent BEFORE UPDATE OR DELETE ON incident_evidence
  FOR EACH ROW WHEN (pg_trigger_depth() = 0) EXECUTE FUNCTION evidence_is_permanent();

-- A response changes what gateways enforce, so one person proposes it and
-- another approves it. It runs when approved, in the same transaction.
CREATE TABLE response_actions (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  incident_id uuid NOT NULL,
  kind        text NOT NULL
              CHECK (kind IN ('block_ip', 'revoke_subject', 'revoke_session', 'revoke_token', 'revoke_credential')),
  target      text NOT NULL CHECK (length(target) BETWEEN 1 AND 256),
  minutes     integer CHECK (minutes BETWEEN 5 AND 10080),
  reason      text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
  state       text NOT NULL DEFAULT 'proposed'
              CHECK (state IN ('proposed', 'executed', 'rejected', 'cancelled', 'failed')),
  proposed_by text NOT NULL,
  proposed_at timestamptz NOT NULL DEFAULT now(),
  decided_by  text,
  decided_at  timestamptz,
  comment     text CHECK (length(comment) <= 500),
  result      jsonb,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, id) ON DELETE CASCADE,
  CHECK ((kind = 'block_ip') = (minutes IS NOT NULL)),
  CHECK (state IN ('proposed', 'cancelled') OR decided_by IS NOT NULL AND decided_at IS NOT NULL),
  CHECK (state NOT IN ('executed', 'rejected', 'failed') OR decided_by <> proposed_by)
);
CREATE INDEX response_actions_incident ON response_actions (tenant_id, incident_id, proposed_at);

CREATE FUNCTION response_state_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.state <> 'proposed' THEN
    RAISE EXCEPTION 'a decided response cannot change';
  END IF;
  IF (NEW.kind, NEW.target, NEW.minutes, NEW.reason, NEW.proposed_by, NEW.incident_id)
     IS DISTINCT FROM (OLD.kind, OLD.target, OLD.minutes, OLD.reason, OLD.proposed_by, OLD.incident_id) THEN
    RAISE EXCEPTION 'a proposal cannot be edited';
  END IF;
  IF NEW.state = 'cancelled' AND NEW.decided_by IS DISTINCT FROM NEW.proposed_by THEN
    RAISE EXCEPTION 'only the proposer can cancel';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER response_state_change BEFORE UPDATE ON response_actions
  FOR EACH ROW EXECUTE FUNCTION response_state_change();

-- Temporary blocks of one address or network. Gateways get them in the
-- bundle as a deny policy until they expire.
CREATE TABLE ip_blocks (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  cidr        cidr NOT NULL,
  reason      text NOT NULL,
  action_id   uuid,
  created_by  text NOT NULL,
  approved_by text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CHECK (approved_by <> created_by),
  CHECK (expires_at >= created_at AND expires_at <= created_at + interval '7 days')
);
CREATE INDEX ip_blocks_live ON ip_blocks (tenant_id, expires_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['incidents', 'incident_alerts', 'incident_evidence', 'response_actions', 'ip_blocks'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
  END LOOP;
END $$;
-- The bundle reads blocks for every tenant.
CREATE POLICY platform ON ip_blocks FOR SELECT TO aegis_platform USING (true);

GRANT SELECT, INSERT ON incidents, incident_alerts, incident_evidence, response_actions, ip_blocks TO aegis_app;
GRANT UPDATE (title, severity, status, summary, assignee, resolution, updated_at, closed_at) ON incidents TO aegis_app;
GRANT DELETE ON incident_alerts TO aegis_app;
GRANT UPDATE (state, decided_by, decided_at, comment, result) ON response_actions TO aegis_app;
-- Ending a block early shortens it; it is never removed.
GRANT UPDATE (expires_at) ON ip_blocks TO aegis_app;
GRANT SELECT ON ip_blocks TO aegis_platform;
