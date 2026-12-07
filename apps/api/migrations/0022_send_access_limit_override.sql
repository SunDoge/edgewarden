-- Keep the original storage constraint usable by older Workers while recording
-- a new limit that is below the historical access count.
ALTER TABLE sends ADD COLUMN max_access_count_override INTEGER
  CHECK (max_access_count_override IS NULL OR max_access_count_override >= 0);
