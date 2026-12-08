"""Regression tests for learning-sample duplicate reconciliation.

Run from the project root with:
    python -m unittest discover -s tests -p "test_learning_duplicates.py"
"""
import hashlib
import os
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

import database as db  # noqa: E402


class LearningDuplicateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="xss-shield-learning-")
        self.old_db_file = db.DB_FILE
        db.DB_FILE = os.path.join(self.tmp.name, "test.sqlite")
        db._ready.discard(db.DB_FILE)
        db.init()

    def tearDown(self):
        db._ready.discard(db.DB_FILE)
        db.DB_FILE = self.old_db_file
        self.tmp.cleanup()

    def insert_record(self, text, label=1, status="pending", norm=None, conflict=0, duplicate_of=None):
        stamp = db.now()
        with db.tx() as con:
            cur = con.execute(
                "INSERT INTO learning_samples "
                "(text_hash, norm_hash, text, label, source, status, created_at, updated_at, conflict, duplicate_of) "
                "VALUES (?, ?, ?, ?, 'test', ?, ?, ?, ?, ?)",
                (db.text_hash(text), norm if norm is not None else db.norm_hash(text), text,
                 int(label), status, stamp, stamp, int(conflict), duplicate_of),
            )
            return cur.lastrowid

    def test_canonical_prefers_learned_record_over_older_pending_record(self):
        pending_id = self.insert_record("%3Cb%3Eitem%3C/b%3E", status="pending")
        learned_id = self.insert_record("<b>item</b>", status="learned")

        with db.tx() as con:
            db._audit_duplicates(con)

        pending = db.one("SELECT duplicate_of FROM learning_samples WHERE id=?", (pending_id,))
        learned = db.one("SELECT duplicate_of FROM learning_samples WHERE id=?", (learned_id,))
        self.assertEqual(pending["duplicate_of"], learned_id)
        self.assertIsNone(learned["duplicate_of"])

    def test_add_sample_checks_all_matching_records_for_contradictory_labels(self):
        first_id = self.insert_record("foo", label=0, status="pending")
        second_id = self.insert_record("%66oo", label=1, status="pending")
        with self.assertRaises(db.ContradictoryLabel):
            db.add_learning_sample("foo", 0, "test", "pending")
        self.assertIsNotNone(db.one("SELECT id FROM learning_samples WHERE id=?", (first_id,)))
        self.assertIsNotNone(db.one("SELECT id FROM learning_samples WHERE id=?", (second_id,)))

    def test_database_insert_returns_existing_encoded_copy_without_duplicate(self):
        first_id, created = db.add_learning_sample("<b>hello</b>", 1, "test", "pending")
        duplicate_id, duplicate_created = db.add_learning_sample("%3Cb%3Ehello%3C/b%3E", 1, "test", "pending")
        self.assertTrue(created)
        self.assertFalse(duplicate_created)
        self.assertEqual(first_id, duplicate_id)
        self.assertEqual(db.one("SELECT COUNT(*) AS n FROM learning_samples WHERE norm_hash=?",
                                (db.norm_hash("<b>hello</b>"),))["n"], 1)

    def test_canonical_prefers_validation_over_pending_copy(self):
        pending_id = self.insert_record("%3Cspan%3Ex%3C/span%3E", status="pending")
        validation_id = self.insert_record("<span>x</span>", status="validation")

        with db.tx() as con:
            db._audit_duplicates(con)

        self.assertEqual(db.one("SELECT duplicate_of FROM learning_samples WHERE id=?", (pending_id,))["duplicate_of"], validation_id)
        self.assertIsNone(db.one("SELECT duplicate_of FROM learning_samples WHERE id=?", (validation_id,))["duplicate_of"])

    def test_conservative_fingerprint_preserves_whitespace_exactly(self):
        pairs = [
            ('<div title="a  b">', '<div title="a b">'),
            ('<div title="a\tb">', '<div title="a b">'),
            (" leading", "leading"),
            ("trailing ", "trailing"),
            ("line1\nline2", "line1 line2"),
        ]
        for left, right in pairs:
            with self.subTest(left=left, right=right):
                self.assertNotEqual(db.norm_hash(left), db.norm_hash(right))
        self.assertEqual(db.norm_hash("%20x"), db.norm_hash(" x"))
        self.assertEqual(db.norm_hash("%3Cb%3E"), db.norm_hash("<b>"))

    def test_v8_to_v9_migration_recomputes_old_whitespace_collapsed_fingerprints(self):
        """Simulate a revision-9 database whose fingerprint collapsed whitespace."""
        old_path = os.path.join(self.tmp.name, "upgrade-from-v7.sqlite")
        con = sqlite3.connect(old_path)
        try:
            migration_dir = ROOT / "backend" / "migrations"
            for migration in sorted(migration_dir.glob("00[1-7]_*.sql")):
                con.executescript(migration.read_text(encoding="utf-8"))
                version = int(migration.name.split("_", 1)[0])
                con.execute("INSERT OR IGNORE INTO schema_version(version, applied_at) VALUES (?, ?)", (version, db.now()))
            old_a, old_b = '<div title="a  b">', '<div title="a b">'
            # This is the old revision-9 rule: collapse whitespace and trim before hashing.
            legacy_a = hashlib.sha256(re.sub(r"[ \t\r\n\f\v]+", " ", old_a).strip().encode()).hexdigest()
            legacy_b = hashlib.sha256(re.sub(r"[ \t\r\n\f\v]+", " ", old_b).strip().encode()).hexdigest()
            self.assertEqual(legacy_a, legacy_b)
            for text, legacy_hash in ((old_a, legacy_a), (old_b, legacy_b)):
                stamp = db.now()
                con.execute(
                    "INSERT INTO learning_samples "
                    "(text_hash, norm_hash, text, label, source, status, created_at, updated_at, conflict) "
                    "VALUES (?, ?, ?, 0, 'legacy', 'pending', ?, ?, 1)",
                    (db.text_hash(text), legacy_hash, text, stamp, stamp),
                )
            con.commit()
        finally:
            con.close()

        db._ready.discard(old_path)
        db.init(old_path)  # applies migrations 008-009, recomputes hashes, then audits groups
        a_hash = db.one("SELECT norm_hash FROM learning_samples WHERE text=?", ('<div title="a  b">',), old_path)["norm_hash"]
        b_hash = db.one("SELECT norm_hash FROM learning_samples WHERE text=?", ('<div title="a b">',), old_path)["norm_hash"]
        self.assertNotEqual(a_hash, b_hash)
        self.assertEqual(db.one("SELECT COUNT(*) AS n FROM learning_samples WHERE conflict=1", path=old_path)["n"], 0,
                         "a conflict caused only by the old whitespace collision must be cleared by migration 009")


if __name__ == "__main__":
    unittest.main(verbosity=2)
