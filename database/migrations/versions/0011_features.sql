-- Size of the body, and a hash of the client's User-Agent. Never the text itself.
ALTER TABLE security_events ADD COLUMN request_bytes bigint CHECK (request_bytes >= 0);
ALTER TABLE security_events ADD COLUMN user_agent_hash text CHECK (user_agent_hash ~ '^[0-9a-f]{16}$');
