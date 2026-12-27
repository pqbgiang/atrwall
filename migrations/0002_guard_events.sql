CREATE TABLE guard_events (
  app TEXT NOT NULL,               -- from the app's token
  hour TEXT NOT NULL,              -- 2026-12-27T07, UTC
  id TEXT NOT NULL,                -- hash of the text columns below
  rule TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('log', 'block')),
  reason TEXT NOT NULL,
  limit_name TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  ip TEXT NOT NULL,
  user_id TEXT NOT NULL,
  tenant TEXT NOT NULL,
  agent TEXT NOT NULL,
  tool TEXT NOT NULL,
  host TEXT NOT NULL,
  count INTEGER NOT NULL,
  first_at TEXT NOT NULL,
  last_at TEXT NOT NULL,
  PRIMARY KEY (app, hour, id)
);
CREATE INDEX guard_events_hour ON guard_events (hour);
