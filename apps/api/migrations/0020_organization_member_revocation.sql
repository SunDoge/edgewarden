ALTER TABLE org_members ADD COLUMN prior_active_status TEXT
  CHECK (prior_active_status IN ('invited', 'accepted', 'confirmed'));
