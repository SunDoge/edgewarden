CREATE INDEX IF NOT EXISTS idx_ciphers_pending_trash_expiry
  ON ciphers(purge_after, id)
  WHERE purge_after > deleted_at AND purge_token IS NULL;
