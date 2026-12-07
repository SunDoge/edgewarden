ALTER TABLE users ADD COLUMN account_key_rotation_id TEXT;
ALTER TABLE account_key_write_guard ADD COLUMN expected_rotation_id TEXT;

-- A V2 upgrade changes the encryption key even when the session stamp stays the same.
DROP TRIGGER account_key_write_guard_insert;
CREATE TRIGGER account_key_write_guard_insert
BEFORE INSERT ON account_key_write_guard
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM users WHERE id = NEW.user_id
      AND account_key_rotation_id IS NEW.expected_rotation_id
      AND (
        (NEW.expected_key_id IS NOT NULL AND user_key_id IS NEW.expected_key_id)
        OR (NEW.expected_key_id IS NULL AND security_stamp IS NEW.expected_stamp)
      )
  ) THEN RAISE(ABORT, 'account key changed before write') END;
  SELECT RAISE(IGNORE);
END;
