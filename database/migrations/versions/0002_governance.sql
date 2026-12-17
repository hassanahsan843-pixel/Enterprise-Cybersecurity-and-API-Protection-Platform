-- FORCE applies to the owner too, so without this the data moves below would
-- silently find no rows. It is restored at the end.
ALTER TABLE security_policies NO FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs NO FORCE ROW LEVEL SECURITY;

-- PostgreSQL calls convert_to changeable because encodings can be added. UTF-8
-- is fixed, so this really is immutable.
CREATE FUNCTION policy_hash(enabled boolean, definition jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS
  $$ SELECT encode(sha256(convert_to(enabled::text || definition::text, 'UTF8')), 'hex') $$;

-- Versions are never changed: the application may only add and read them.
CREATE TABLE policy_versions (
  id           uuid NOT NULL DEFAULT uuidv7(),
  tenant_id    uuid NOT NULL,
  policy_id    uuid NOT NULL,
  version      integer NOT NULL CHECK (version > 0),
  definition   jsonb NOT NULL,
  -- Switching a policy off weakens protection, so it is a version too.
  enabled      boolean NOT NULL DEFAULT true,
  -- Computed here, so an approval always covers the real content.
  content_hash text NOT NULL GENERATED ALWAYS AS (policy_hash(enabled, definition)) STORED,
  reason       text NOT NULL CHECK (reason <> ''),
  created_by   text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, policy_id, version),
  UNIQUE (tenant_id, policy_id, id),
  UNIQUE (tenant_id, id, content_hash, created_by),
  FOREIGN KEY (tenant_id, policy_id) REFERENCES security_policies (tenant_id, id) ON DELETE CASCADE
);

-- The foreign key copies the author and content from the version, so the check
-- below cannot be avoided by naming another author.
CREATE TABLE policy_approvals (
  tenant_id    uuid NOT NULL,
  version_id   uuid NOT NULL,
  content_hash text NOT NULL,
  author       text NOT NULL,
  approver     text NOT NULL,
  decision     text NOT NULL CHECK (decision IN ('approved', 'rejected')),
  comment      text NOT NULL DEFAULT '',
  decided_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, version_id),
  UNIQUE (tenant_id, version_id, decision),
  CONSTRAINT two_people CHECK (approver <> author),
  FOREIGN KEY (tenant_id, version_id, content_hash, author)
    REFERENCES policy_versions (tenant_id, id, content_hash, created_by) ON DELETE CASCADE
);

-- Only an approved version of the same policy can ever be active.
ALTER TABLE security_policies
  ADD COLUMN active_version uuid,
  ADD COLUMN required_decision text NOT NULL GENERATED ALWAYS AS ('approved') STORED;

INSERT INTO policy_versions (tenant_id, policy_id, version, definition, enabled, reason, created_by, created_at)
  SELECT tenant_id, id, 1, definition, status <> 'disabled', 'Existed before versioning', created_by, created_at
  FROM security_policies;
INSERT INTO policy_approvals (tenant_id, version_id, content_hash, author, approver, decision, comment)
  SELECT v.tenant_id, v.id, v.content_hash, v.created_by, 'system:migration', 'approved', 'Existed before approvals'
  FROM policy_versions v JOIN security_policies p ON (p.tenant_id, p.id) = (v.tenant_id, v.policy_id)
  WHERE p.status <> 'draft';
UPDATE security_policies p SET active_version = v.id FROM policy_versions v
  WHERE (v.tenant_id, v.policy_id) = (p.tenant_id, p.id) AND p.status <> 'draft';

ALTER TABLE security_policies
  DROP COLUMN status, DROP COLUMN definition,
  ADD FOREIGN KEY (tenant_id, id, active_version) REFERENCES policy_versions (tenant_id, policy_id, id),
  ADD FOREIGN KEY (tenant_id, active_version, required_decision)
    REFERENCES policy_approvals (tenant_id, version_id, decision);

CREATE TABLE token_revocations (
  id         uuid NOT NULL DEFAULT uuidv7(),
  tenant_id  uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  -- subject: every token of that user issued up to revoked_at
  kind       text NOT NULL CHECK (kind IN ('token', 'session', 'subject')),
  value      text NOT NULL CHECK (value <> ''),
  reason     text NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT now(),
  -- Gateways refuse tokens that live longer than a day, so a day is enough.
  expires_at timestamptz NOT NULL DEFAULT now() + interval '25 hours',
  created_by text NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE INDEX token_revocations_live ON token_revocations (tenant_id, expires_at);

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['policy_versions', 'policy_approvals', 'token_revocations'] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON %I TO aegis_app
      USING (tenant_id = current_tenant()) WITH CHECK (tenant_id = current_tenant())', t);
    EXECUTE format('CREATE POLICY platform ON %I TO aegis_platform USING (true) WITH CHECK (false)', t);
    EXECUTE format('GRANT SELECT, INSERT ON %I TO aegis_app', t);
    EXECUTE format('GRANT SELECT ON %I TO aegis_platform', t);
  END LOOP;
END $$;

-- Platform-wide tables: no tenant data, and no access for the tenant role.
CREATE TABLE policy_bundles (
  seq        bigint PRIMARY KEY,
  version    text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE gateway_nodes (
  node_id    text PRIMARY KEY,
  bundle_seq bigint NOT NULL,
  last_seen  timestamptz NOT NULL
);
GRANT SELECT, INSERT ON policy_bundles TO aegis_platform;
GRANT SELECT, INSERT, UPDATE ON gateway_nodes TO aegis_platform;

-- Numbers follow the clock, so they still increase after restoring a backup.
CREATE FUNCTION bundle_seq(content text) RETURNS bigint LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE last policy_bundles;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('bundle_seq'));
  SELECT * INTO last FROM policy_bundles ORDER BY seq DESC LIMIT 1;
  IF last.version IS DISTINCT FROM content THEN
    INSERT INTO policy_bundles (seq, version)
      VALUES (greatest(coalesce(last.seq, 0) + 1, extract(epoch FROM clock_timestamp())::bigint), content)
      RETURNING * INTO last;
  END IF;
  RETURN last.seq;
END $$;

-- Audit chain: each entry includes the hash of the one before it, per tenant.
-- Nobody but the owner can touch the heads, so cutting off the end shows too.
CREATE TABLE audit_heads (
  chain uuid PRIMARY KEY,
  seq   bigint NOT NULL,
  hash  text NOT NULL
);
ALTER TABLE audit_logs ADD COLUMN seq bigint, ADD COLUMN prev_hash text, ADD COLUMN hash text;

CREATE FUNCTION audit_hash(a audit_logs) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT encode(sha256(convert_to(jsonb_build_array(a.seq, a.prev_hash, a.id, a.tenant_id,
    extract(epoch FROM a.occurred_at)::text, a.actor, a.action, a.target_type, a.target_id, a.detail)::text, 'UTF8')), 'hex')
$$;

CREATE FUNCTION audit_append() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE key uuid := coalesce(NEW.tenant_id, '00000000-0000-0000-0000-000000000000'); head audit_heads;
BEGIN
  INSERT INTO audit_heads VALUES (key, 0, '') ON CONFLICT DO NOTHING;
  SELECT * INTO head FROM audit_heads WHERE chain = key FOR UPDATE;
  NEW.seq := head.seq + 1;
  NEW.prev_hash := head.hash;
  NEW.hash := audit_hash(NEW);
  UPDATE audit_heads SET seq = NEW.seq, hash = NEW.hash WHERE chain = key;
  RETURN NEW;
END $$;

DO $$
DECLARE a audit_logs; heads jsonb := '{}'; key text;
BEGIN
  FOR a IN SELECT * FROM audit_logs ORDER BY occurred_at, id LOOP
    key := coalesce(a.tenant_id, '00000000-0000-0000-0000-000000000000')::text;
    a.seq := coalesce((heads -> key ->> 'seq')::bigint, 0) + 1;
    a.prev_hash := coalesce(heads -> key ->> 'hash', '');
    a.hash := audit_hash(a);
    UPDATE audit_logs SET seq = a.seq, prev_hash = a.prev_hash, hash = a.hash WHERE id = a.id;
    heads := heads || jsonb_build_object(key, jsonb_build_object('seq', a.seq, 'hash', a.hash));
  END LOOP;
  INSERT INTO audit_heads SELECT k::uuid, (v ->> 'seq')::bigint, v ->> 'hash' FROM jsonb_each(heads) AS h (k, v);
END $$;
ALTER TABLE audit_logs ALTER seq SET NOT NULL, ALTER prev_hash SET NOT NULL, ALTER hash SET NOT NULL;
CREATE UNIQUE INDEX audit_logs_chain ON audit_logs (tenant_id, seq) NULLS NOT DISTINCT;
CREATE TRIGGER audit_append BEFORE INSERT ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_append();

CREATE FUNCTION audit_head(OUT seq bigint, OUT hash text) LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = public, pg_temp AS
  $$ SELECT h.seq, h.hash FROM audit_heads h WHERE h.chain = current_tenant() $$;

-- Runs with the caller's rights, so a tenant can verify only its own chain.
CREATE FUNCTION audit_verify(OUT entries bigint, OUT first_broken bigint) LANGUAGE plpgsql STABLE AS $$
DECLARE a audit_logs; previous text := ''; head record;
BEGIN
  entries := 0;
  FOR a IN SELECT * FROM audit_logs WHERE tenant_id = current_tenant() ORDER BY audit_logs.seq LOOP
    entries := entries + 1;
    IF a.seq <> entries OR a.prev_hash <> previous OR a.hash <> audit_hash(a) THEN
      first_broken := entries;
      RETURN;
    END IF;
    previous := a.hash;
  END LOOP;
  SELECT * INTO head FROM audit_head();
  IF coalesce(head.seq, 0) <> entries OR coalesce(head.hash, '') <> previous THEN
    first_broken := entries + 1;
  END IF;
END $$;

REVOKE ALL ON FUNCTION audit_append(), audit_head(), bundle_seq(text), audit_verify() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bundle_seq(text) TO aegis_platform;
GRANT EXECUTE ON FUNCTION audit_head(), audit_verify() TO aegis_app;

ALTER TABLE security_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
