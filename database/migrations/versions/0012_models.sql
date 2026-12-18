-- Models leave training as ONNX, which is data, never as pickle. A model is used
-- only from here, checked against its hash each time it is loaded.
CREATE TABLE model_registry (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  name        text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_]{0,63}$'),
  version     integer NOT NULL CHECK (version > 0),
  sha256      text NOT NULL UNIQUE CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  content     bytea NOT NULL CHECK (octet_length(content) BETWEEN 1 AND 16777216),
  output      text NOT NULL CHECK (output IN ('probabilities', 'decision_function')),
  entity_kind text CHECK (entity_kind IN ('user', 'api_key', 'ip')), -- null: every kind of client
  inputs      text[] NOT NULL CHECK (cardinality(inputs) BETWEEN 1 AND 64),
  classes     text[],
  threshold   double precision NOT NULL,
  dataset     text NOT NULL,
  code_commit text NOT NULL,
  metrics     jsonb NOT NULL DEFAULT '{}',
  reference   jsonb NOT NULL DEFAULT '{}', -- training distribution of each input, for drift
  state       text NOT NULL DEFAULT 'candidate' CHECK (state IN ('candidate', 'shadow', 'active', 'retired')),
  uploaded_by text NOT NULL,
  approved_by text,
  approved_at timestamptz,
  reason      text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (name, version),
  CHECK (output <> 'probabilities' OR 'normal' = ANY (classes)),
  CHECK (encode(sha256(content), 'hex') = sha256),
  CHECK (state <> 'active' OR approved_by IS NOT NULL AND approved_by <> uploaded_by)
);
-- One model at a time adds to risk scores.
CREATE UNIQUE INDEX model_registry_one_active ON model_registry (state) WHERE state = 'active';

-- Shadow comes first, and nothing comes back from retirement. Checked here as
-- well as in the API, so no path around the API skips it.
CREATE FUNCTION model_state_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state <> OLD.state AND NOT (
       OLD.state = 'candidate' AND NEW.state IN ('shadow', 'retired')
    OR OLD.state = 'shadow' AND NEW.state IN ('active', 'retired')
    OR OLD.state = 'active' AND NEW.state IN ('shadow', 'retired')) THEN
    RAISE EXCEPTION 'model cannot go from % to %', OLD.state, NEW.state USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.content, NEW.sha256, NEW.inputs, NEW.output, NEW.threshold, NEW.uploaded_by)
     IS DISTINCT FROM (OLD.content, OLD.sha256, OLD.inputs, OLD.output, OLD.threshold, OLD.uploaded_by) THEN
    RAISE EXCEPTION 'a registered model cannot be changed; register a new version' USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END $$;
CREATE TRIGGER model_state_change BEFORE UPDATE ON model_registry FOR EACH ROW EXECUTE FUNCTION model_state_change();

-- What each model said about each client and minute, in shadow or active.
CREATE TABLE model_predictions (
  tenant_id    uuid NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  model_id     uuid NOT NULL REFERENCES model_registry (id),
  entity_kind  text NOT NULL CHECK (entity_kind IN ('user', 'api_key', 'ip')),
  entity_id    text NOT NULL,
  window_start timestamptz NOT NULL,
  score        double precision NOT NULL,
  label        text,
  flagged      boolean NOT NULL,
  active       boolean NOT NULL, -- whether it counted towards risk when it was made
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, model_id, entity_kind, entity_id, window_start)
);
CREATE INDEX model_predictions_recent ON model_predictions (created_at) WHERE flagged AND active;
CREATE INDEX model_predictions_entity ON model_predictions (tenant_id, entity_kind, entity_id, window_start DESC);

-- How far live inputs have moved from the training data: across tenants, as
-- numbers only.
CREATE TABLE model_drift (
  model_id     uuid NOT NULL REFERENCES model_registry (id),
  computed_at  timestamptz NOT NULL DEFAULT now(),
  rows         integer NOT NULL,
  psi          jsonb NOT NULL,
  flagged_share double precision NOT NULL,
  PRIMARY KEY (model_id, computed_at)
);

ALTER TABLE model_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_registry FORCE ROW LEVEL SECURITY;
CREATE POLICY platform ON model_registry TO aegis_platform USING (true) WITH CHECK (true);
CREATE POLICY worker ON model_registry FOR SELECT TO aegis_ingest USING (state IN ('shadow', 'active'));
-- Tenants see which model spoke about them, not the model itself.
CREATE POLICY tenant ON model_registry FOR SELECT TO aegis_app USING (state <> 'candidate');

ALTER TABLE model_predictions ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_predictions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON model_predictions TO aegis_app USING (tenant_id = current_tenant());
CREATE POLICY worker ON model_predictions TO aegis_ingest USING (true) WITH CHECK (true);

ALTER TABLE model_drift ENABLE ROW LEVEL SECURITY;
ALTER TABLE model_drift FORCE ROW LEVEL SECURITY;
CREATE POLICY platform ON model_drift FOR SELECT TO aegis_platform USING (true);
CREATE POLICY worker ON model_drift TO aegis_ingest USING (true) WITH CHECK (true);

GRANT SELECT, INSERT ON model_registry TO aegis_platform;
GRANT UPDATE (state, approved_by, approved_at, reason) ON model_registry TO aegis_platform;
GRANT SELECT ON model_drift TO aegis_platform;
GRANT SELECT (id, name, version, state) ON model_registry TO aegis_app;
GRANT SELECT ON model_predictions TO aegis_app;
-- The scoring worker and the detector share the pipeline's role.
GRANT SELECT (id, name, version, sha256, content, output, entity_kind, inputs, classes, threshold, reference, state)
  ON model_registry TO aegis_ingest;
GRANT SELECT, INSERT, DELETE ON model_predictions TO aegis_ingest;
GRANT SELECT, INSERT, DELETE ON model_drift TO aegis_ingest;
