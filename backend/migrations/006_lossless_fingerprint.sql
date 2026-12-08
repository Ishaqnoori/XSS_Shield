-- Schema version 6: the duplicate fingerprint no longer uses the decoder's lossy cleanup (comments,
-- null bytes, Unicode folding, string joins are kept). Stored values are cleared here and recomputed
-- by database.init() before anything else runs.
UPDATE learning_samples SET norm_hash = NULL;
