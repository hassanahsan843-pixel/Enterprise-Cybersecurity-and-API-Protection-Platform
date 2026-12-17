-- NULLIF: after a transaction-local setting ends Postgres reports '' rather
-- than NULL, and ''::uuid would be an error instead of "no tenant" (ADR 0002).
CREATE FUNCTION current_tenant() RETURNS uuid LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;

CREATE TABLE tenants (
  id         uuid PRIMARY KEY DEFAULT uuidv7(),
  slug       text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name       text NOT NULL,
  status     text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- A host belongs to exactly one tenant, so it can identify the tenant.
CREATE TABLE tenant_hosts (
  host      text PRIMARY KEY CHECK (host = lower(host)),
  tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE
);

-- An issuer belongs to exactly one tenant, so a token cannot cross tenants.
CREATE TABLE tenant_issuers (
  issuer    text PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  audience  text NOT NULL,
  jwks_url  text NOT NULL
);

CREATE TABLE users (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  subject    text NOT NULL,
  email      text,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, subject)
);

CREATE TABLE api_inventory (
  id             uuid NOT NULL DEFAULT uuidv7(),
  tenant_id      uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  name           text NOT NULL,
  upstream       text NOT NULL CHECK (upstream ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  owner_team     text,
  environment    text NOT NULL DEFAULT 'development' CHECK (environment IN ('development', 'staging', 'production')),
  classification text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);

CREATE TABLE api_specifications (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL,
  api_id     uuid NOT NULL,
  version    integer NOT NULL,
  sha256     text NOT NULL,
  document   jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, api_id, version),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE api_endpoints (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL,
  api_id      uuid NOT NULL,
  method      text NOT NULL,
  path        text NOT NULL,
  route_class text NOT NULL DEFAULT 'standard' CHECK (route_class IN ('public', 'standard', 'critical')),
  deprecated  boolean NOT NULL DEFAULT false,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, api_id, method, path),
  FOREIGN KEY (tenant_id, api_id) REFERENCES api_inventory (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE api_credentials (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  name        text NOT NULL,
  key_id      text NOT NULL UNIQUE,
  secret_hash text NOT NULL,
  roles       text[] NOT NULL DEFAULT '{}',
  expires_at  timestamptz,
  revoked_at  timestamptz,
  created_by  text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE security_policies (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  name       text NOT NULL,
  status     text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'disabled')),
  definition jsonb NOT NULL,
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, name)
);

-- Column names match schemas/security-event.v1.json.
CREATE TABLE security_events (
  schema_version integer NOT NULL,
  event_id       uuid NOT NULL,
  tenant_id      uuid,
  occurred_at    timestamptz NOT NULL,
  event_type     text NOT NULL,
  severity       text NOT NULL,
  action         text NOT NULL,
  reason_code    text NOT NULL CHECK (reason_code ~ '^[A-Z_]{1,64}$'),
  source_ip      text,
  principal_kind text,
  principal_id   text,
  api_id         uuid,
  route          text,
  http_method    text NOT NULL,
  path           text NOT NULL,
  status_code    integer NOT NULL,
  policy_id      uuid,
  request_id     text NOT NULL,
  gateway_id     text NOT NULL,
  latency_us     bigint NOT NULL,
  PRIMARY KEY (event_id, occurred_at)
) PARTITION BY RANGE (occurred_at);
CREATE INDEX security_events_tenant_time ON security_events (tenant_id, occurred_at DESC, event_id DESC);
CREATE INDEX security_events_request ON security_events (tenant_id, request_id);
-- Catches events with a badly wrong clock instead of losing them.
CREATE TABLE security_events_default PARTITION OF security_events DEFAULT;

-- Partitions get no grants: the parent's policy does not apply to them directly.
CREATE FUNCTION ensure_event_partitions(days_ahead integer) RETURNS void
  LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE d date;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('ensure_event_partitions'));
  FOR d IN SELECT generate_series(current_date - 1, current_date + days_ahead, interval '1 day')::date LOOP
    EXECUTE format('CREATE TABLE IF NOT EXISTS security_events_%s PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)',
      to_char(d, 'YYYYMMDD'), d::timestamp AT TIME ZONE 'UTC', (d + 1)::timestamp AT TIME ZONE 'UTC');
  END LOOP;
END $$;
REVOKE ALL ON FUNCTION ensure_event_partitions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_event_partitions(integer) TO aegis_platform;
SELECT ensure_event_partitions(7);

CREATE TABLE audit_logs (
  id          uuid NOT NULL DEFAULT uuidv7(),
  tenant_id   uuid,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  actor       text NOT NULL,
  action      text NOT NULL,
  target_type text NOT NULL,
  target_id   text NOT NULL,
  detail      jsonb NOT NULL DEFAULT '{}',
  PRIMARY KEY (id)
);
CREATE INDEX audit_logs_tenant_time ON audit_logs (tenant_id, occurred_at DESC);

-- Isolation. "platform" is limited by its grants below, not by tenant.
ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON tenants TO aegis_app USING (id = current_tenant());
CREATE POLICY platform ON tenants TO aegis_platform USING (true) WITH CHECK (true);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['tenant_hosts', 'tenant_issuers', 'users', 'api_inventory', 'api_specifications',
    'api_endpoints', 'api_credentials', 'security_policies', 'security_events', 'audit_logs'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
  END LOOP;
  FOREACH t IN ARRAY ARRAY['tenant_hosts', 'tenant_issuers', 'api_inventory', 'api_specifications',
    'api_endpoints', 'api_credentials', 'security_policies', 'audit_logs'] LOOP
    EXECUTE format('CREATE POLICY platform ON %I TO aegis_platform USING (true) WITH CHECK (true)', t);
  END LOOP;
END $$;
-- The platform role sees only events that belong to no tenant.
CREATE POLICY platform ON security_events TO aegis_platform USING (tenant_id IS NULL);
CREATE POLICY ingest ON security_events FOR INSERT TO aegis_ingest WITH CHECK (true);

GRANT SELECT ON tenants, tenant_hosts, tenant_issuers TO aegis_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON users, api_inventory, api_endpoints TO aegis_app;
GRANT SELECT, INSERT ON api_specifications TO aegis_app;
GRANT SELECT, INSERT, UPDATE ON api_credentials, security_policies TO aegis_app;
GRANT SELECT ON security_events TO aegis_app, aegis_platform;
GRANT SELECT, INSERT ON audit_logs TO aegis_app, aegis_platform;
GRANT SELECT, INSERT, UPDATE ON tenants, tenant_hosts, tenant_issuers TO aegis_platform;
GRANT SELECT ON api_inventory, api_specifications, api_endpoints, api_credentials, security_policies TO aegis_platform;
GRANT INSERT ON security_events TO aegis_ingest;
