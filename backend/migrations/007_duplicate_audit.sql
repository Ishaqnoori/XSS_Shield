-- Schema version 7: reconcile duplicate learning samples from older versions WITHOUT deleting anything.
--   duplicate_of  set on a later copy of an earlier record with the SAME label (the copy is then
--                 ignored for training and validation, so nothing is counted twice)
--   conflict      1 when records with the same fingerprint have DIFFERENT labels: flagged for
--                 administrator review and kept out of training and validation until resolved
-- Resolving a conflict marks the wrong-label records as status 'discarded' (they stay in the table).
-- The fingerprint changed again (strict decoding), so stored values are recomputed by database.init().
ALTER TABLE learning_samples ADD COLUMN duplicate_of INTEGER;
ALTER TABLE learning_samples ADD COLUMN conflict INTEGER NOT NULL DEFAULT 0;
UPDATE learning_samples SET norm_hash = NULL;
