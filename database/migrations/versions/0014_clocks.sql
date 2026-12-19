-- Milliseconds the gateway's clock is behind the control plane's (negative: ahead),
-- measured when it last asked for policies. Includes the network delay, a few ms.
ALTER TABLE gateway_nodes ADD COLUMN clock_offset_ms integer;
-- How full the gateway's event directory is, in percent: warns before events are lost.
ALTER TABLE gateway_nodes ADD COLUMN spool_pct smallint CHECK (spool_pct BETWEEN 0 AND 100);
