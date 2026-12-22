-- A name for a session that is safe to show: id_hash stays inside.
ALTER TABLE operator_sessions ADD COLUMN id uuid NOT NULL DEFAULT uuidv7() UNIQUE;
-- What the browser says it is, so that its owner can recognise it. Never trusted.
ALTER TABLE operator_sessions ADD COLUMN client text NOT NULL DEFAULT '' CHECK (length(client) <= 200);
CREATE INDEX operator_sessions_member ON operator_sessions (member_id, last_seen DESC);
