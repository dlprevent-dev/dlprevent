-- "Update agents from here" becomes a rollout plan with a time. On stays
-- "as soon as it is staged", off stays "only by hand".
INSERT INTO settings (key, value)
SELECT 'rollout', jsonb_build_object('mode', CASE WHEN value = 'true'::jsonb THEN 'now' ELSE 'manual' END)
FROM settings WHERE key = 'agent_update_enabled'
ON CONFLICT (key) DO NOTHING;
DELETE FROM settings WHERE key = 'agent_update_enabled';

-- When this agent was first told to fetch the program now staged, and which
-- one. Written once per program, not per report; cleared with the order.
-- Without it nobody sees that an agent was told and did nothing.
ALTER TABLE agents ADD COLUMN update_sent_at TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN update_sent_sha TEXT;
