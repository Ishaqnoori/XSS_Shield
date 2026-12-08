"""
Shared persistence layer (SQLite, one file: logs/xss_shield.db).

All three engines - active scanning, passive monitoring and Attacker Watch - store their records
here instead of separate JSON files, so history survives restarts and records can be related
(site -> scan jobs -> results -> findings; site -> visitor sessions -> incidents -> evidence).

  - foreign keys ON, WAL mode (dashboard reads while background workers write)
  - parameterised SQL everywhere, one transaction per logical change
  - existing JSON/CSV logs are imported once (import_legacy) and kept as backups

Self-test:  python database.py
"""
import csv
import hashlib
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlparse

from config import DB_FILE, LOGS_DIR

HERE = os.path.dirname(os.path.abspath(__file__))
MIGRATIONS = os.path.join(HERE, "migrations")
_init_lock = threading.Lock()
_ready = set()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _connect(path):
    con = sqlite3.connect(path, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    return con


def init(path=None):
    path = path or DB_FILE
    with _init_lock:
        if path in _ready:
            return
        os.makedirs(os.path.dirname(path), exist_ok=True)
        con = _connect(path)
        try:
            for name in sorted(os.listdir(MIGRATIONS)):
                version = int(name.split("_")[0])
                if not con.execute("SELECT 1 FROM sqlite_master WHERE name='schema_version'").fetchone() or \
                        not con.execute("SELECT 1 FROM schema_version WHERE version=?", (version,)).fetchone():
                    with open(os.path.join(MIGRATIONS, name), encoding="utf-8") as migration_file:
                        con.executescript(migration_file.read())
                    con.execute("INSERT OR IGNORE INTO schema_version VALUES (?, ?)", (version, now()))
            _backfill(con)                       # fingerprints exist BEFORE seeding, learning or any API call
            _audit_duplicates(con)               # reconcile duplicate groups left by older versions
            con.commit()
        finally:
            con.close()
        _ready.add(path)


@contextmanager
def tx(path=None):
    """One transaction: commits on success, rolls back on any error."""
    path = path or DB_FILE
    init(path)
    con = _connect(path)
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def rows(sql, args=(), path=None):
    with tx(path) as c:
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def one(sql, args=(), path=None):
    r = rows(sql, args, path)
    return r[0] if r else None


# ---------------- sites ----------------
def site_id(url, site_type="external", con=None):
    domain = urlparse(url).netloc.lower()
    def do(c):
        c.execute("INSERT OR IGNORE INTO sites (url, domain, site_type, created_at) VALUES (?, ?, ?, ?)",
                  (url, domain, site_type, now()))
        return c.execute("SELECT id FROM sites WHERE url=?", (url,)).fetchone()["id"]
    if con is not None:
        return do(con)
    with tx() as c:
        return do(c)


# ---------------- audit ----------------
def audit(actor, action, details=None):
    with tx() as c:
        c.execute("INSERT INTO audit_events (actor, action, details, created_at) VALUES (?, ?, ?, ?)",
                  (actor, action, json.dumps(details) if details is not None else None, now()))


def set_status(table, row_id, status, allowed, actor="admin"):
    """Change the status of one incident or disclosure (table is a fixed name, never user input) and
    audit it. Returns False for an unknown status."""
    if status not in allowed:
        return False
    with tx() as c:
        c.execute(f"UPDATE {table} SET status=?, updated_at=? WHERE id=?", (status, now(), row_id))
    audit(actor, f"{table.rstrip('s')}_status", {"id": row_id, "status": status})
    return True


# ---------------- key/value ----------------
def kv_get(key, default=None):
    r = one("SELECT value FROM kv WHERE key=?", (key,))
    return r["value"] if r else default


def kv_set(key, value):
    with tx() as c:
        c.execute("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


# ---------------- learning samples / model versions ----------------
def text_hash(text):
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def skeleton(text):
    """Leakage-check normalisation (see decoder.skeleton)."""
    from decoder import skeleton as _skeleton
    return _skeleton(text)


def conservative(text):
    """Loss-minimising duplicate fingerprint input.

    Strict URL/HTML encodings are reversed so an encoded copy can match its literal form. All other
    characters are preserved exactly, including whitespace, comments, quotes, case, slashes, digits
    and null bytes. Do not trim or collapse whitespace: it can be significant in HTML/JS strings.
    """
    from decoder import decode_encodings
    return decode_encodings(str(text))


def norm_hash(text):
    return hashlib.sha256(conservative(text).encode("utf-8", "replace")).hexdigest()


class ContradictoryLabel(ValueError):
    """The same sample (same text, or an encoded copy) is already stored with a different label."""


def add_learning_sample(text, label, source, status):
    """Returns (id, created). Duplicates are detected HERE, for every caller: the same text OR the same
    conservative fingerprint (e.g. an encoded copy) returns the existing record instead of a new one,
    and a different label raises ContradictoryLabel. The check and the insert run in one write-locked
    transaction (BEGIN IMMEDIATE), so two requests at the same time cannot both insert the sample."""
    from decoder import valid_text
    text = valid_text(str(text))                 # SQLite stores UTF-8: no lone surrogates
    h, nh = text_hash(text), norm_hash(text)
    with tx() as c:
        c.execute("BEGIN IMMEDIATE")
        found = c.execute(f"SELECT id, label, conflict, duplicate_of FROM learning_samples WHERE (text_hash=? OR norm_hash=?) "
                          f"AND {ACTIVE} ORDER BY id", (h, nh)).fetchall()      # ALL matches, not just the first
        if found:
            if any(r["conflict"] for r in found):
                raise ContradictoryLabel("this sample has conflicting labels and is waiting for administrator review")
            other = [r for r in found if int(r["label"]) != int(label)]
            if other:
                raise ContradictoryLabel(f"already stored (sample {other[0]['id']}) with label {other[0]['label']}")
            first = next((r for r in found if r["duplicate_of"] is None), found[0])
            return first["id"], False
        cur = c.execute("INSERT INTO learning_samples (text_hash, norm_hash, text, label, source, status, created_at, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (h, nh, text, int(label), source, status, now(), now()))
        return cur.lastrowid, True


def sample_by_text(text):
    """The main stored record for this sample (same text or same fingerprint), or None.
    Use samples_matching() when every matching record matters (labels, conflicts)."""
    m = samples_matching(text)
    return next((r for r in m if r["duplicate_of"] is None), m[0]) if m else None


def _backfill(con):
    """Rows without a fingerprint (older databases, or after migration 005) get one."""
    for r in con.execute("SELECT id, text FROM learning_samples WHERE norm_hash IS NULL").fetchall():
        con.execute("UPDATE learning_samples SET norm_hash=? WHERE id=?", (norm_hash(r["text"]), r["id"]))


ACTIVE = "status != 'discarded'"            # records that still count (discarded = wrong label, resolved by the admin)


def _canonical_sample_key(record):
    """Prefer a record that already has the strongest useful history as a duplicate-group root."""
    priority = {
        "learned": 0,              # already used in an accepted model update
        "validation": 1,           # preserve the independent holdout rather than a pending copy
        "queued": 2,
        "pending_validation": 3,
        "pending": 4,
        "rejected": 5,
    }
    return (priority.get(record["status"], 6), record["created_at"], record["id"])


def _audit_duplicates(con):
    """Reconcile every active fingerprint group without deleting history.

    Same-label groups keep one canonical record, preferring learned, then validation, then queued and
    pending records. Conflicting-label groups are flagged for administrator review; no record is
    silently selected or hidden. Returns (duplicates marked, conflict groups).
    """
    marked = groups = 0
    old_links = {r["id"]: r["duplicate_of"] for r in con.execute(
        f"SELECT id, duplicate_of FROM learning_samples WHERE {ACTIVE} AND duplicate_of IS NOT NULL"
    ).fetchall()}
    con.execute(f"UPDATE learning_samples SET duplicate_of=NULL WHERE {ACTIVE}")
    fingerprints = con.execute(
        f"SELECT norm_hash FROM learning_samples WHERE norm_hash IS NOT NULL AND {ACTIVE} "
        "GROUP BY norm_hash HAVING COUNT(*) > 1"
    ).fetchall()
    for group in fingerprints:
        fingerprint = group["norm_hash"]
        records = con.execute(
            f"SELECT id, label, status, created_at, conflict FROM learning_samples "
            f"WHERE norm_hash=? AND {ACTIVE} ORDER BY id", (fingerprint,)
        ).fetchall()
        labels = {int(r["label"]) for r in records}
        if len(labels) > 1:
            # Every conflicting record stays visible to the administrator.
            con.execute(
                f"UPDATE learning_samples SET conflict=1, duplicate_of=NULL WHERE norm_hash=? AND {ACTIVE}",
                (fingerprint,)
            )
            if any(not r["conflict"] for r in records):
                groups += 1
            continue

        # Do not silently clear a previously flagged group; explicit admin resolution is required.
        if any(r["conflict"] for r in records):
            continue

        canonical = min(records, key=_canonical_sample_key)
        canonical_id = canonical["id"]
        con.execute("UPDATE learning_samples SET duplicate_of=NULL WHERE id=?", (canonical_id,))
        for record in records:
            if record["id"] == canonical_id:
                continue
            con.execute("UPDATE learning_samples SET duplicate_of=? WHERE id=?",
                        (canonical_id, record["id"]))
            if old_links.get(record["id"]) != canonical_id:
                marked += 1

    if marked or groups:
        con.execute("INSERT INTO audit_events (actor, action, details, created_at) VALUES ('system', 'duplicate_audit', ?, ?)",
                    (json.dumps({"duplicates_marked": marked, "conflict_groups_flagged": groups}), now()))
    return marked, groups


def samples_matching(text):
    """EVERY stored record (not discarded) with the same text or the same fingerprint, oldest first."""
    return rows(f"SELECT * FROM learning_samples WHERE (text_hash=? OR norm_hash=?) AND {ACTIVE} ORDER BY id",
                (text_hash(text), norm_hash(text)))


def conflicts():
    """Conflict groups waiting for administrator review."""
    out = {}
    for r in rows(f"SELECT id, norm_hash, text, label, status, source FROM learning_samples WHERE conflict=1 AND {ACTIVE} ORDER BY id"):
        out.setdefault(r["norm_hash"], []).append(r)
    return [{"fingerprint": k, "records": v} for k, v in out.items()]


def resolve_conflict(fingerprint, label, actor="admin"):
    """The administrator decides the correct label: records with the other label become 'discarded'
    (kept for history), the rest are unflagged. Returns the number of records changed, or None."""
    with tx() as c:
        c.execute("BEGIN IMMEDIATE")
        recs = c.execute(f"SELECT id, label FROM learning_samples WHERE norm_hash=? AND conflict=1 AND {ACTIVE}", (fingerprint,)).fetchall()
        if not recs:
            return None
        c.execute("UPDATE learning_samples SET status='discarded', updated_at=? WHERE norm_hash=? AND conflict=1 AND label != ?",
                  (now(), fingerprint, int(label)))
        c.execute("UPDATE learning_samples SET conflict=0, updated_at=? WHERE norm_hash=? AND conflict=1", (now(), fingerprint))
        _audit_duplicates(c)                     # the remaining same-label copies get duplicate_of
    audit(actor, "conflict_resolved", {"fingerprint": fingerprint, "label": int(label), "records": len(recs)})
    return len(recs)


def backfill_norm_hashes():
    """Kept for callers; init() already backfills before anything else can read the samples."""
    with tx() as c:
        _backfill(c)
        _audit_duplicates(c)


def set_sample_status(sid, status):
    with tx() as c:
        c.execute("UPDATE learning_samples SET status=?, updated_at=? WHERE id=?", (status, now(), sid))


def add_model_version(name, reason, metrics=None, backup_file=None):
    with tx() as c:
        v = (c.execute("SELECT MAX(version) AS v FROM model_versions WHERE model_name=?", (name,)).fetchone()["v"] or 0) + 1
        c.execute("UPDATE model_versions SET active=0 WHERE model_name=?", (name,))
        c.execute("INSERT INTO model_versions (model_name, version, reason, metrics_json, backup_file, active, created_at) "
                  "VALUES (?, ?, ?, ?, ?, 1, ?)", (name, v, reason, json.dumps(metrics or {}), backup_file, now()))
        return v


# ---------------- one-time import of the earlier JSON/CSV logs ----------------
def import_legacy():
    """Copy records from the earlier file-based logs into the database once. The files are kept."""
    if kv_get("legacy_imported"):
        return {"imported": False}
    counts = {"disclosures": 0, "learned_samples": 0, "monitor_results": 0}
    p = os.path.join(LOGS_DIR, "disclosures.json")
    if os.path.exists(p):
        with tx() as c:
            for d in json.load(open(p, encoding="utf-8")):
                sid = site_id(d["url"], con=c)
                c.execute("INSERT OR IGNORE INTO disclosures (id, site_id, url, domain, issues_json, grade, score, status, contact, via, "
                          "fallback, draft, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (d["id"], sid, d["url"], d["domain"], json.dumps(d.get("issues", [])), d.get("grade"), d.get("score"),
                           d.get("status", "Found"), d.get("contact"), d.get("via"), d.get("fallback"), d.get("draft"),
                           d.get("created", now()), d.get("updated", now())))
                counts["disclosures"] += 1
    p = os.path.join(LOGS_DIR, "learned_samples.csv")
    if os.path.exists(p):
        for r in csv.DictReader(open(p, encoding="utf-8")):
            try:
                add_learning_sample(r["text"], int(r["label"]), r.get("source", "legacy"), "learned")
                counts["learned_samples"] += 1
            except ContradictoryLabel:
                counts["skipped_contradictory"] = counts.get("skipped_contradictory", 0) + 1
    p = os.path.join(LOGS_DIR, "monitor", "latest.json")
    if os.path.exists(p):
        run = json.load(open(p, encoding="utf-8"))
        with tx() as c:
            rid = c.execute("INSERT INTO monitor_runs (started_at, finished_at, sites, scanned, seconds) VALUES (?,?,?,?,?)",
                            (run.get("run_at") or now(), run.get("run_at") or now(), run.get("sites", 0), run.get("scanned", 0),
                             run.get("seconds"))).lastrowid
            for r in run.get("results", []):
                sid = site_id(r["site"], con=c)
                ok = not r.get("error")
                jid = c.execute("INSERT INTO scan_jobs (run_id, site_id, scan_type, status, attempts, started_at, completed_at, error) "
                                "VALUES (?,?,?,?,1,?,?,?)", (rid, sid, "passive", "done" if ok else "failed", run.get("run_at"),
                                                            run.get("run_at"), r.get("error"))).lastrowid
                if ok:
                    c.execute("INSERT INTO scan_results (job_id, site_id, score, grade, result_json, changes_json, created_at) "
                              "VALUES (?,?,?,?,?,?,?)", (jid, sid, r.get("score"), r.get("grade"), json.dumps(r),
                                                        json.dumps(r.get("changes", [])), run.get("run_at") or now()))
                    counts["monitor_results"] += 1
    kv_set("legacy_imported", now())
    audit("system", "legacy_import", counts)
    return {"imported": True, **counts}


if __name__ == "__main__":
    init()
    print("tables:", [r["name"] for r in rows("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")])
    print(import_legacy())
