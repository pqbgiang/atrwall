-- Findings now record which tool found them, so two tools can scan the same account.
CREATE TABLE findings_new (
  source TEXT NOT NULL,            -- GitHub repository that ran the scan
  tool TEXT NOT NULL,              -- prowler, gitleaks, ...
  fingerprint TEXT NOT NULL,       -- stable ID chosen by the tool's source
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
  url TEXT NOT NULL,
  categories TEXT NOT NULL,        -- JSON array
  status TEXT NOT NULL CHECK (status IN ('open', 'muted', 'fixed', 'stale')),
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  fixed_at TEXT,
  last_scan_id TEXT NOT NULL,
  PRIMARY KEY (source, tool, provider, account, fingerprint)
);
INSERT INTO findings_new SELECT source, 'prowler', fingerprint, provider, account, check_id, title, severity, service, region,
  resource_uid, resource_type, detail, remediation, '', categories, status, first_seen_at, last_seen_at, fixed_at, last_scan_id FROM findings;
DROP TABLE findings;
ALTER TABLE findings_new RENAME TO findings;
CREATE INDEX findings_status ON findings (status, severity);
CREATE INDEX findings_scan ON findings (source, tool, provider, account, last_scan_id);

ALTER TABLE scans ADD COLUMN tool TEXT NOT NULL DEFAULT 'prowler';
