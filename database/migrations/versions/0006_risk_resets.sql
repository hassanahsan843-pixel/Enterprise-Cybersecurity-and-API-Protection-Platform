-- A person decided that the findings so far were wrong. The detector forgets
-- them; later findings count as usual.
CREATE TABLE risk_resets (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  entity_kind text NOT NULL CHECK (entity_kind IN ('user', 'api_key', 'ip')),
  entity_id   text NOT NULL,
  reason      text NOT NULL,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX risk_resets_recent ON risk_resets (created_at);
ALTER TABLE risk_resets ENABLE ROW LEVEL SECURITY;
ALTER TABLE risk_resets FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON risk_resets TO aegis_app
  USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
CREATE POLICY detector ON risk_resets FOR SELECT TO aegis_ingest USING (true);
-- The time comes from the database, so nobody can forgive the future.
GRANT SELECT, INSERT (tenant_id, entity_kind, entity_id, reason, created_by) ON risk_resets TO aegis_app;
GRANT SELECT ON risk_resets TO aegis_ingest;
