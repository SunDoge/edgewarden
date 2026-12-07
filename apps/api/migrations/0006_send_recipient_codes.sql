CREATE TABLE send_recipient_codes (
  send_id TEXT NOT NULL REFERENCES sends(id) ON DELETE CASCADE,
  recipient TEXT NOT NULL,
  proof TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  resend_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
  PRIMARY KEY (send_id, recipient)
);
