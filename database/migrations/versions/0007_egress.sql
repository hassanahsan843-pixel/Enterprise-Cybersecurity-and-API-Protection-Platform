-- Backends can now be what a finding is about.
ALTER TABLE suppressions DROP CONSTRAINT suppressions_entity_kind_check,
  ADD CONSTRAINT suppressions_entity_kind_check CHECK (entity_kind IN ('user', 'api_key', 'ip', 'endpoint', 'backend'));
ALTER TABLE alerts DROP CONSTRAINT alerts_entity_kind_check,
  ADD CONSTRAINT alerts_entity_kind_check CHECK (entity_kind IN ('user', 'api_key', 'ip', 'endpoint', 'backend'));
ALTER TABLE risk_scores DROP CONSTRAINT risk_scores_entity_kind_check,
  ADD CONSTRAINT risk_scores_entity_kind_check CHECK (entity_kind IN ('user', 'api_key', 'ip', 'backend'));
ALTER TABLE risk_resets DROP CONSTRAINT risk_resets_entity_kind_check,
  ADD CONSTRAINT risk_resets_entity_kind_check CHECK (entity_kind IN ('user', 'api_key', 'ip', 'backend'));

-- Which firewall rules matched. Never what they matched.
ALTER TABLE security_events ADD COLUMN rules text[];
