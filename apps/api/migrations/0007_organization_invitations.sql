CREATE TABLE organization_invitations (
  member_id TEXT PRIMARY KEY NOT NULL REFERENCES org_members(id) ON DELETE CASCADE,
  code TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
