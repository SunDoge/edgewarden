CREATE TABLE emergency_access_invitations (
  id TEXT PRIMARY KEY NOT NULL,
  grantor_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recipient_id TEXT REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL CHECK (email = lower(trim(email))),
  code TEXT NOT NULL UNIQUE,
  type INTEGER NOT NULL CHECK (type IN (0, 1)),
  wait_time_days INTEGER NOT NULL CHECK (wait_time_days BETWEEN 1 AND 90),
  created_at INTEGER NOT NULL,
  sent_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  UNIQUE (grantor_id, email),
  CHECK (grantor_id <> recipient_id)
);
