-- Schema version 4: normalised fingerprint of each learning sample, so differently encoded copies of
-- the same payload are recognised as duplicates (decoded, lower case, digits -> 0, spaces/quotes/slashes
-- removed - the same "skeleton" used to group samples for the train/test split).
ALTER TABLE learning_samples ADD COLUMN norm_hash TEXT;
CREATE INDEX IF NOT EXISTS idx_samples_norm ON learning_samples(norm_hash);
