CREATE TABLE IF NOT EXISTS credentials (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  key_name TEXT NOT NULL,
  value_enc TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(provider, key_name)
);

CREATE TABLE IF NOT EXISTS provider_installs (
  provider TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  method TEXT,
  version TEXT,
  path TEXT,
  log TEXT,
  updated_at TEXT NOT NULL
);
