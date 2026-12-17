-- Until then, unknown paths of this API are checked against the backend.
ALTER TABLE api_inventory ADD COLUMN discovery_until timestamptz;

-- Paths that clients asked for and no specification contains.
CREATE TABLE observed_endpoints (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  api_id      uuid NOT NULL,
  template    text NOT NULL CHECK (length(template) <= 200),
  sample_path text NOT NULL CHECK (length(sample_path) <= 200),
  state       text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'exists', 'absent', 'unclear')),
  methods     text[] NOT NULL DEFAULT '{}', -- undocumented ones that the backend offers
  requests    bigint NOT NULL,
  first_seen  timestamptz NOT NULL,
  last_seen   timestamptz NOT NULL,
  checked_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, api_id, template),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE posture_snapshots (
  tenant_id  uuid NOT NULL,
  api_id     uuid NOT NULL,
  day        date NOT NULL DEFAULT current_date,
  score      integer NOT NULL CHECK (score BETWEEN 0 AND 100),
  deductions jsonb NOT NULL,
  PRIMARY KEY (tenant_id, api_id, day),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['observed_endpoints', 'posture_snapshots'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, UPDATE ON observed_endpoints, posture_snapshots TO aegis_app;
CREATE INDEX security_events_endpoint ON security_events (tenant_id, api_id, occurred_at) WHERE action = 'ALLOWED';

-- The one kind of alert that the control plane may raise by itself.
INSERT INTO detection_rules (id, version, definition) VALUES ('shadow_endpoint', 1,
  '{"id": "shadow_endpoint", "title": "Backend has an endpoint that no specification mentions", "by": "endpoint", "severity": "MEDIUM", "confidence": 80}');
GRANT INSERT ON alerts TO aegis_app;
CREATE POLICY only_inventory ON alerts AS RESTRICTIVE FOR INSERT TO aegis_app WITH CHECK (rule = 'shadow_endpoint');
