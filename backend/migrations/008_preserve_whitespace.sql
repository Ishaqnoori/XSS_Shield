-- Schema version 8: conservative sample fingerprints must preserve all whitespace exactly.
-- Earlier versions collapsed whitespace and could merge inputs with different HTML/JavaScript
-- string values. Rebuild duplicate/conflict state from scratch using the stricter fingerprints:
-- conflicts caused only by the old whitespace collision will disappear, while real label conflicts
-- are detected and re-flagged by database.init() immediately after this migration.
UPDATE learning_samples SET norm_hash = NULL, duplicate_of = NULL, conflict = 0;
