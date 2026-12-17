-- Keycloak proves who an operator is. This table decides what they may do.
CREATE TABLE operator_members (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  tenant_id  uuid REFERENCES tenants (id) ON DELETE CASCADE,
  email      text NOT NULL UNIQUE CHECK (email = lower(email)),
  -- Set at the first login and never changed, so a reused address gains nothing.
  subject    text UNIQUE,
  role       text NOT NULL CHECK (role IN ('super_admin', 'security_admin', 'security_analyst')),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((role = 'super_admin') = (tenant_id IS NULL))
);
ALTER TABLE operator_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE operator_members FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON operator_members FOR SELECT TO aegis_app USING (tenant_id = current_tenant());
-- A tenant administrator may manage analysts only. If they could add
-- administrators, one person with two accounts could approve their own changes.
CREATE POLICY tenant_adds_analysts ON operator_members FOR INSERT TO aegis_app
  WITH CHECK (tenant_id = current_tenant() AND role = 'security_analyst' AND subject IS NULL);
CREATE POLICY tenant_removes_analysts ON operator_members FOR DELETE TO aegis_app
  USING (tenant_id = current_tenant() AND role = 'security_analyst');
CREATE POLICY platform ON operator_members TO aegis_platform USING (true) WITH CHECK (true);
GRANT SELECT, INSERT, DELETE ON operator_members TO aegis_app;
GRANT SELECT, INSERT, DELETE, UPDATE (subject) ON operator_members TO aegis_platform;

-- Removing a member removes their sessions, so access ends at once.
CREATE TABLE operator_sessions (
  id_hash       text PRIMARY KEY, -- a copy of this table cannot be used to log in
  member_id     uuid NOT NULL REFERENCES operator_members (id) ON DELETE CASCADE,
  idp_session   text NOT NULL,
  csrf          text NOT NULL,
  refresh_token text NOT NULL, -- encrypted
  auth_time     timestamptz NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen     timestamptz NOT NULL DEFAULT now(),
  refreshed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX operator_sessions_idp ON operator_sessions (idp_session);
GRANT SELECT, INSERT, UPDATE, DELETE ON operator_sessions TO aegis_platform;

-- Emergency change by one person. It ends by itself and does not touch the
-- approved state, so the two-person rule in 0002 stays true.
CREATE TABLE policy_overrides (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL,
  policy_id  uuid NOT NULL,
  version_id uuid NOT NULL,
  reason     text NOT NULL CHECK (length(reason) >= 10),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ended_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  CONSTRAINT four_hours CHECK (expires_at <= created_at + interval '4 hours'),
  FOREIGN KEY (tenant_id, policy_id, version_id) REFERENCES policy_versions (tenant_id, policy_id, id)
);
-- One at a time per policy.
CREATE UNIQUE INDEX policy_overrides_open ON policy_overrides (tenant_id, policy_id) WHERE ended_at IS NULL;
ALTER TABLE policy_overrides ENABLE ROW LEVEL SECURITY;
ALTER TABLE policy_overrides FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policy_overrides TO aegis_app
  USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant());
CREATE POLICY platform ON policy_overrides TO aegis_platform USING (true) WITH CHECK (false);
GRANT SELECT, INSERT, UPDATE (ended_at) ON policy_overrides TO aegis_app;
GRANT SELECT ON policy_overrides TO aegis_platform;
-- The creation time must be the real one, or the limit means nothing.
CREATE FUNCTION override_now() RETURNS trigger LANGUAGE plpgsql AS
  $$ BEGIN NEW.created_at := now(); RETURN NEW; END $$;
CREATE TRIGGER override_now BEFORE INSERT ON policy_overrides FOR EACH ROW EXECUTE FUNCTION override_now();
