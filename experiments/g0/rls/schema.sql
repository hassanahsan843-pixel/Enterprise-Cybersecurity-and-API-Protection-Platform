-- The application role owns nothing and cannot bypass RLS.
CREATE ROLE app LOGIN PASSWORD 'local-experiment-only' NOSUPERUSER NOBYPASSRLS;

-- NULLIF matters: once a transaction-local setting ends, Postgres reports ''
-- rather than NULL, and ''::uuid is an error instead of "no tenant".
CREATE FUNCTION current_tenant() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE TABLE events (
  id uuid DEFAULT uuidv7(),
  tenant_id uuid NOT NULL,
  at date NOT NULL DEFAULT '2026-12-17',
  note text NOT NULL,
  PRIMARY KEY (tenant_id, id, at)
) PARTITION BY RANGE (at);
CREATE TABLE events_2026_12 PARTITION OF events FOR VALUES FROM ('2026-12-01') TO ('2027-01-01');

ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON events
  USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON events TO app;

INSERT INTO events (tenant_id, note)
  SELECT ('00000000-0000-0000-0000-' || lpad(to_hex(t), 12, '0'))::uuid, 'tenant ' || t
  FROM generate_series(1, 20) t, generate_series(1, 10);

CREATE VIEW v_unsafe AS SELECT * FROM events;
CREATE VIEW v_safe WITH (security_invoker = true) AS SELECT * FROM events;
GRANT SELECT ON v_unsafe, v_safe TO app;

-- A partition exposed by mistake, to demonstrate the trap.
CREATE TABLE exposed (LIKE events) PARTITION BY RANGE (at);
CREATE TABLE exposed_p PARTITION OF exposed DEFAULT;
ALTER TABLE exposed ENABLE ROW LEVEL SECURITY;
ALTER TABLE exposed FORCE ROW LEVEL SECURITY;
CREATE POLICY p ON exposed USING (tenant_id = current_tenant());
INSERT INTO exposed SELECT * FROM events;
GRANT SELECT ON exposed, exposed_p TO app;
