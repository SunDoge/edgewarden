ALTER TABLE sends ADD COLUMN access_policy_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE send_recipient_codes ADD COLUMN access_policy_version INTEGER NOT NULL DEFAULT 0;
