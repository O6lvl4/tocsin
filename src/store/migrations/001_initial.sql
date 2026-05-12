CREATE TABLE IF NOT EXISTS signals (
  id TEXT PRIMARY KEY,
  source_kind TEXT NOT NULL,
  source_id TEXT NOT NULL,
  source_url TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  author TEXT,
  created_at TEXT NOT NULL,
  fetched_at TEXT NOT NULL,
  metadata TEXT,
  filter_passed INTEGER,
  UNIQUE(source_kind, source_id)
);

CREATE TABLE IF NOT EXISTS verdicts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  signal_id TEXT NOT NULL REFERENCES signals(id),
  is_security_incident INTEGER NOT NULL,
  incident_type TEXT,
  severity TEXT,
  severity_score INTEGER,
  affected_packages TEXT,
  summary TEXT,
  reasoning TEXT,
  confidence REAL,
  llm_model TEXT,
  prompt_tokens INTEGER,
  completion_tokens INTEGER,
  analyzed_at TEXT NOT NULL,
  UNIQUE(signal_id)
);

CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  is_direct INTEGER NOT NULL,
  lockfile_path TEXT NOT NULL,
  parent_chain TEXT,
  scanned_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  verdict_id INTEGER REFERENCES verdicts(id),
  channel TEXT NOT NULL,
  sent_at TEXT NOT NULL,
  status TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watermarks (
  source_kind TEXT PRIMARY KEY,
  last_poll_at TEXT NOT NULL,
  last_item_at TEXT NOT NULL,
  cursor TEXT
);

CREATE INDEX IF NOT EXISTS idx_signals_source ON signals(source_kind, created_at);
CREATE INDEX IF NOT EXISTS idx_signals_filter ON signals(filter_passed);
CREATE INDEX IF NOT EXISTS idx_verdicts_severity ON verdicts(severity_score DESC);
CREATE INDEX IF NOT EXISTS idx_inventory_name ON inventory(name, ecosystem);
