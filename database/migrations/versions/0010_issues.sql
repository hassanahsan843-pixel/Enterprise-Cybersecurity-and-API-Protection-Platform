ALTER TABLE scans ADD COLUMN tool text NOT NULL DEFAULT 'aegis' CHECK (tool IN ('aegis', 'zap'));
-- Title, severity and weakness number, for findings that our catalogue does not describe.
ALTER TABLE findings ADD COLUMN detail jsonb;
ALTER TABLE findings ADD CHECK ((detail IS NOT NULL) = (test LIKE 'zap-%'));

-- Withdrawing the permission to scan must not delete what was found.
ALTER TABLE scans DROP CONSTRAINT scans_tenant_id_upstream_fkey;
ALTER TABLE scans ADD FOREIGN KEY (tenant_id, upstream) REFERENCES upstreams (tenant_id, name) ON DELETE CASCADE;

-- A person's decision about an issue. It ends by itself.
CREATE TABLE issue_decisions (
  tenant_id  uuid NOT NULL,
  api_id     uuid NOT NULL,
  issue      text NOT NULL CHECK (issue ~ '^[0-9a-f]{16}$'),
  decision   text NOT NULL CHECK (decision IN ('accepted', 'false_positive')),
  reason     text NOT NULL CHECK (length(reason) BETWEEN 10 AND 1000),
  until      timestamptz NOT NULL,
  decided_by text NOT NULL,
  decided_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, api_id, issue),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE,
  CHECK (until <= decided_at + interval '366 days')
);
ALTER TABLE issue_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE issue_decisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON issue_decisions TO aegis_app
  USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
GRANT SELECT, INSERT, UPDATE, DELETE ON issue_decisions TO aegis_app;
