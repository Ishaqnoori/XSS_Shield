-- Schema version 5: norm_hash becomes a CONSERVATIVE duplicate fingerprint (fully decoded text,
-- whitespace runs collapsed to one space; case, quotes, slashes and digits are kept), so different
-- inputs such as foo/bar and foobar are no longer treated as duplicates. The aggressive "skeleton"
-- is used only for leakage checks against the dataset. Old values are cleared and recomputed by
-- database.init() before anything else runs.
UPDATE learning_samples SET norm_hash = NULL;
