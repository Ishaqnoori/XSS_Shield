-- Schema version 9: enforce exact whitespace preservation in conservative fingerprints.
-- Revision 8 introduced this rule, but some distributed builds still collapsed whitespace in
-- database.conservative(). Clear fingerprints and derived duplicate/conflict annotations so
-- database.init() recomputes them using the corrected implementation and audits the groups.
UPDATE learning_samples SET norm_hash = NULL, duplicate_of = NULL, conflict = 0;
