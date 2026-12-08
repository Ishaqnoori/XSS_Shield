-- XSS Shield database, schema version 1. All times are UTC ISO-8601 text.
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS sites (
    id INTEGER PRIMARY KEY,
    url TEXT NOT NULL UNIQUE,
    domain TEXT NOT NULL,
    site_type TEXT NOT NULL DEFAULT 'external',          -- external | own (permission to test)
    permission_verified INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitor_runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    sites INTEGER NOT NULL DEFAULT 0,
    scanned INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    seconds REAL
);

CREATE TABLE IF NOT EXISTS scan_jobs (
    id INTEGER PRIMARY KEY,
    run_id INTEGER,
    site_id INTEGER NOT NULL,
    scan_type TEXT NOT NULL,                              -- passive | active
    status TEXT NOT NULL,                                 -- queued | running | done | failed
    attempts INTEGER NOT NULL DEFAULT 0,
    started_at TEXT,
    completed_at TEXT,
    seconds REAL,
    error TEXT,
    FOREIGN KEY(run_id) REFERENCES monitor_runs(id),
    FOREIGN KEY(site_id) REFERENCES sites(id)
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY,
    job_id INTEGER NOT NULL,
    site_id INTEGER NOT NULL,
    score REAL,
    grade TEXT,
    result_json TEXT NOT NULL,
    changes_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    FOREIGN KEY(job_id) REFERENCES scan_jobs(id),
    FOREIGN KEY(site_id) REFERENCES sites(id)
);

CREATE TABLE IF NOT EXISTS security_findings (
    id INTEGER PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    category TEXT NOT NULL,                               -- possible_xss | config_advisory
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT,
    recommendation TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scan_results(id)
);

CREATE TABLE IF NOT EXISTS disclosures (
    id TEXT PRIMARY KEY,
    site_id INTEGER NOT NULL,
    url TEXT NOT NULL,
    domain TEXT NOT NULL,
    issues_json TEXT NOT NULL,
    grade TEXT, score REAL,
    status TEXT NOT NULL,                                 -- Found | Reported | Acknowledged | Fixed
    contact TEXT, via TEXT, fallback TEXT,
    draft TEXT,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    FOREIGN KEY(site_id) REFERENCES sites(id)
);

CREATE TABLE IF NOT EXISTS visitor_sessions (
    id INTEGER PRIMARY KEY,
    site_id INTEGER NOT NULL,
    session_key TEXT NOT NULL,                            -- salted hash of IP + User-Agent (no raw IPs stored)
    user_agent TEXT,
    first_seen REAL, last_seen REAL,
    request_count INTEGER NOT NULL DEFAULT 0,
    current_stage TEXT NOT NULL DEFAULT 'Normal',
    anomaly_score REAL,
    anomalous INTEGER NOT NULL DEFAULT 0,
    likely_target TEXT,
    features_json TEXT,
    UNIQUE(site_id, session_key),
    FOREIGN KEY(site_id) REFERENCES sites(id)
);

CREATE TABLE IF NOT EXISTS access_events (
    id INTEGER PRIMARY KEY,
    site_id INTEGER NOT NULL,
    session_id INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    method TEXT, path TEXT, status_code INTEGER,
    parameter_count INTEGER NOT NULL DEFAULT 0,           -- full query strings are NOT stored
    FOREIGN KEY(session_id) REFERENCES visitor_sessions(id)
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY,
    site_id INTEGER NOT NULL,
    session_id INTEGER NOT NULL,
    incident_type TEXT NOT NULL,                          -- reconnaissance | probing | xss_attempt | unusual_behaviour
    severity TEXT NOT NULL,
    confidence REAL,
    status TEXT NOT NULL DEFAULT 'Open',                  -- Open | Investigating | Closed
    summary TEXT,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    UNIQUE(session_id, incident_type),
    FOREIGN KEY(session_id) REFERENCES visitor_sessions(id)
);

CREATE TABLE IF NOT EXISTS incident_evidence (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL,
    rule_name TEXT NOT NULL,
    evidence TEXT NOT NULL,
    weight REAL,
    created_at TEXT NOT NULL,
    UNIQUE(incident_id, rule_name, evidence),
    FOREIGN KEY(incident_id) REFERENCES incidents(id)
);

CREATE TABLE IF NOT EXISTS model_versions (
    id INTEGER PRIMARY KEY,
    model_name TEXT NOT NULL,                             -- xss_stacking | behaviour_iforest
    version INTEGER NOT NULL,
    reason TEXT NOT NULL,                                 -- trained | self-learning update
    metrics_json TEXT,
    backup_file TEXT,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(model_name, version)
);

CREATE TABLE IF NOT EXISTS learning_samples (
    id INTEGER PRIMARY KEY,
    text_hash TEXT NOT NULL UNIQUE,
    text TEXT NOT NULL,
    label INTEGER NOT NULL,
    source TEXT NOT NULL,
    status TEXT NOT NULL,                                 -- pending | learned | rejected
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);

CREATE INDEX IF NOT EXISTS idx_jobs_run      ON scan_jobs(run_id);
CREATE INDEX IF NOT EXISTS idx_results_site  ON scan_results(site_id, created_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON security_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_events_time   ON access_events(site_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_sessions_site ON visitor_sessions(site_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents     ON incidents(site_id, status);
