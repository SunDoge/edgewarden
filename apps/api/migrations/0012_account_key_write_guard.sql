-- Check the request's account key in the same transaction as a vault write.
-- The trigger ignores successful inserts, so the guard never stores rows.
CREATE TABLE account_key_write_guard (
  user_id TEXT NOT NULL,
  expected_key_id TEXT,
  expected_stamp TEXT
);

CREATE TRIGGER account_key_write_guard_insert
BEFORE INSERT ON account_key_write_guard
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM users WHERE id = NEW.user_id AND (
      (NEW.expected_key_id IS NOT NULL AND user_key_id IS NEW.expected_key_id)
      OR (NEW.expected_key_id IS NULL AND security_stamp IS NEW.expected_stamp)
    )
  ) THEN RAISE(ABORT, 'account key changed before write') END;
  SELECT RAISE(IGNORE);
END;
