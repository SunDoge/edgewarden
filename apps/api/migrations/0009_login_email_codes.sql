ALTER TABLE users ADD COLUMN two_factor_email TEXT;

CREATE TABLE login_email_codes (
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('enroll', 'email-login', 'new-device')),
  scope TEXT NOT NULL,
  recipient TEXT NOT NULL,
  security_stamp TEXT NOT NULL,
  proof TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  resend_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, purpose, scope)
);

CREATE INDEX idx_login_email_codes_expiry ON login_email_codes(expires_at);
