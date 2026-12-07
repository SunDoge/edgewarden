CREATE TABLE account_action_otps (
  user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  security_stamp TEXT NOT NULL,
  proof TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  resend_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_account_action_otps_expiry ON account_action_otps(expires_at);
