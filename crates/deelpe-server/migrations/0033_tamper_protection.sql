-- Tamper protection (src/protection.rs). Switched on with the setting
-- `tamper_protection`; without it nothing changes on any device.
ALTER TABLE alerts DROP CONSTRAINT alerts_kind_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_kind_check CHECK (kind IN ('endpoint', 'access', 'tamper'));

-- Released from..until. The beginning counts too: what happened on an
-- offline device before the release stays an alarm when it is reported later.
ALTER TABLE agents ADD COLUMN maintenance_from TIMESTAMPTZ;
ALTER TABLE agents ADD COLUMN maintenance_until TIMESTAMPTZ;
-- This device's code, in clear: the dashboard has to be able to show it, and
-- it has to exist before the device goes offline. The device holds a hash.
ALTER TABLE agents ADD COLUMN release_code TEXT;
ALTER TABLE agents ADD COLUMN release_code_shown_at TIMESTAMPTZ;
-- 'shutdown' or 'stopped', from the agent's last words; NULL while it reports.
ALTER TABLE agents ADD COLUMN signed_off TEXT;
