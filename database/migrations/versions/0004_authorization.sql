-- Backends used to be one list for everybody, so a tenant could name another
-- tenant's backend. Now each belongs to one tenant, and the foreign key below
-- makes any other use impossible.
CREATE TABLE upstreams (
  name       text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
  tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  host       text NOT NULL CHECK (host ~ '^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$'),
  port       integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, name)
);

-- Keep what existing installations use. Their backends were fixed in Envoy's
-- file as host = name, port 8000. If two tenants share one, this stops here,
-- and a person must decide whose it is.
ALTER TABLE api_inventory NO FORCE ROW LEVEL SECURITY;
INSERT INTO upstreams (name, tenant_id, host, port, created_by)
  SELECT DISTINCT upstream, tenant_id, upstream, 8000, 'system:migration' FROM api_inventory;
ALTER TABLE api_inventory ADD CONSTRAINT own_upstream
  FOREIGN KEY (tenant_id, upstream) REFERENCES upstreams (tenant_id, name);
ALTER TABLE api_inventory FORCE ROW LEVEL SECURITY;

ALTER TABLE upstreams ENABLE ROW LEVEL SECURITY;
ALTER TABLE upstreams FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON upstreams FOR SELECT TO aegis_app USING (tenant_id = current_tenant());
CREATE POLICY platform ON upstreams TO aegis_platform USING (true) WITH CHECK (true);
GRANT SELECT ON upstreams TO aegis_app;
GRANT SELECT, INSERT, DELETE ON upstreams TO aegis_platform;

-- Lets a draft policy be tested against past requests. NULL: not recorded.
ALTER TABLE security_events ADD COLUMN principal_roles text[];
