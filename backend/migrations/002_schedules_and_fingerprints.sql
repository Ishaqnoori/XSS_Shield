-- Schema version 2: adaptive monitoring schedules, region, and access-event fingerprints.
ALTER TABLE sites ADD COLUMN region TEXT NOT NULL DEFAULT 'IN';            -- IN | GLOBAL (how the site was selected)
ALTER TABLE sites ADD COLUMN interval_h REAL NOT NULL DEFAULT 24;          -- current check interval in hours
ALTER TABLE sites ADD COLUMN next_check_at TEXT;                           -- when the site is due again (UTC)
ALTER TABLE sites ADD COLUMN schedule_reason TEXT NOT NULL DEFAULT 'normal';
ALTER TABLE sites ADD COLUMN hourly_until TEXT;                            -- temporary hourly rechecks end here
ALTER TABLE access_events ADD COLUMN fingerprint TEXT;                     -- sha256 of the raw log line
CREATE UNIQUE INDEX IF NOT EXISTS idx_events_fingerprint ON access_events(site_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_sites_due ON sites(enabled, next_check_at);
