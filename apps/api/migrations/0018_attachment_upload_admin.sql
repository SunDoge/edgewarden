ALTER TABLE attachment_uploads ADD COLUMN organization_admin INTEGER NOT NULL DEFAULT 0
  CHECK (organization_admin IN (0, 1));
