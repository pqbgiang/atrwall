CREATE TABLE findings (
  source TEXT NOT NULL,            -- GitHub repository that ran the scan
  fingerprint TEXT NOT NULL,       -- provider + account + check + region + resource
  provider TEXT NOT NULL,
  account TEXT NOT NULL,
  check_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  service TEXT NOT NULL,
  region TEXT NOT NULL,
  resource_uid TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  detail TEXT NOT NULL,
  remediation TEXT NOT NULL,
  categories TEXT NOT NULL,        -- JSON array
  status TEXT NOT NULL CHECK (status IN ('open', 'muted', 'fixed', 'stale')),
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  fixed_at TEXT,
  last_scan_id TEXT NOT NULL,
  PRIMARY KEY (source, fingerprint)
);
CREATE INDEX findings_status ON findings (status, severity);
CREATE INDEX findings_scan ON findings (source, provider, account, last_scan_id);

CREATE TABLE scans (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  provider TEXT NOT NULL,
  account TEXT NOT NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  failed_count INTEGER
);
