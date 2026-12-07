ALTER TABLE sends ADD COLUMN deletion_synced_at INTEGER;

CREATE INDEX IF NOT EXISTS idx_sends_pending_deletion_sync
  ON sends(deletion_date, id)
  WHERE deletion_synced_at IS NULL AND purge_token IS NULL;
