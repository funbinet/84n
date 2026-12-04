CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  capability_id TEXT NOT NULL,
  operation_index INTEGER NOT NULL,
  operation_name TEXT NOT NULL,
  provider TEXT NOT NULL,
  command_preview TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  stdout TEXT,
  stderr TEXT,
  duration_ms INTEGER,
  parse_assets INTEGER DEFAULT 0,
  parse_findings INTEGER DEFAULT 0,
  parse_unparsed INTEGER DEFAULT 0,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  run_id TEXT,
  capability_id TEXT NOT NULL,
  operation_name TEXT NOT NULL,
  phase TEXT NOT NULL,
  status TEXT NOT NULL,
  dir_path TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
