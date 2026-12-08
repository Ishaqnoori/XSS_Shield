-- Schema version 10: Attacker Watch reads REAL access logs registered by the user (one row per log file),
-- replacing the built-in demo shop and sample website. Results of the removed demo sites are kept as
-- history but disabled, so they no longer appear in the dashboard lists.
CREATE TABLE IF NOT EXISTS watch_sources (
    id INTEGER PRIMARY KEY,
    site_id INTEGER NOT NULL,
    log_path TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    FOREIGN KEY(site_id) REFERENCES sites(id)
);
UPDATE sites SET enabled = 0
 WHERE url LIKE 'http://localhost:8080/%' OR url LIKE 'http://127.0.0.1:8080/%'
    OR url LIKE 'http://localhost:8000/%' OR url LIKE 'http://127.0.0.1:8000/%';
-- Websites the user added to the passive monitoring list from the dashboard (checked by the scheduler).
ALTER TABLE sites ADD COLUMN monitored INTEGER NOT NULL DEFAULT 0;
