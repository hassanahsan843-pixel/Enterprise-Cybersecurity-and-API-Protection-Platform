-- Permission to test a backend. Proven again at the start of every scan.
CREATE TABLE scan_targets (
  tenant_id    uuid NOT NULL,
  upstream     text NOT NULL,
  token        text NOT NULL, -- not a secret: the backend shows it to anyone
  requested_by text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  proven_at    timestamptz,
  PRIMARY KEY (tenant_id, upstream),
  FOREIGN KEY (tenant_id, upstream) REFERENCES upstreams (tenant_id, name) ON DELETE CASCADE
);

CREATE TABLE scans (
  id           uuid NOT NULL DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  api_id       uuid NOT NULL,
  upstream     text NOT NULL,
  route        text NOT NULL CHECK (route IN ('direct', 'gateway')),
  allow_writes boolean NOT NULL,
  max_requests integer NOT NULL CHECK (max_requests BETWEEN 1 AND 5000),
  state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed', 'cancelled')),
  reason       text,
  identities   text, -- encrypted, and deleted when the scan ends
  requests     integer NOT NULL DEFAULT 0,
  coverage     jsonb NOT NULL DEFAULT '[]',
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  heartbeat_at timestamptz,
  finished_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, upstream) REFERENCES scan_targets (tenant_id, upstream) ON DELETE CASCADE,
  CHECK (identities IS NULL OR state IN ('queued', 'running'))
);
CREATE UNIQUE INDEX scans_one_at_a_time ON scans (tenant_id, upstream) WHERE state IN ('queued', 'running');

CREATE TABLE findings (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL,
  scan_id    uuid NOT NULL,
  test       text NOT NULL,
  method     text NOT NULL,
  path       text NOT NULL,
  confirmed  boolean NOT NULL,
  evidence   jsonb NOT NULL, -- status codes and field names, never values
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, scan_id, test, method, path),
  FOREIGN KEY (tenant_id, scan_id) REFERENCES scans (tenant_id, id) ON DELETE CASCADE
);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['scan_targets', 'scans', 'findings'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
  END LOOP;
END $$;
GRANT SELECT, INSERT, DELETE, UPDATE (proven_at) ON scan_targets TO aegis_app;
GRANT SELECT, INSERT, UPDATE (state, reason, identities, requests, coverage, heartbeat_at, finished_at) ON scans TO aegis_app;
GRANT SELECT, INSERT ON findings TO aegis_app;
-- The platform role may see that work waits, not what it is.
CREATE POLICY platform ON scans FOR SELECT TO aegis_platform USING (true);
GRANT SELECT (tenant_id, state) ON scans TO aegis_platform;

-- The emergency stop for everything the scanner does, in all tenants.
CREATE TABLE scanner_switch (
  only_row   boolean PRIMARY KEY DEFAULT true CHECK (only_row),
  enabled    boolean NOT NULL,
  changed_by text NOT NULL,
  changed_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO scanner_switch (enabled, changed_by) VALUES (true, 'migration');
GRANT SELECT, UPDATE (enabled, changed_by, changed_at) ON scanner_switch TO aegis_platform;
