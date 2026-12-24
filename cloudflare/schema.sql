PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS access_codes (
  code_key TEXT PRIMARY KEY CHECK (code_key IN ('A','B','C')),
  code_hash TEXT NOT NULL,
  permission TEXT NOT NULL CHECK (permission IN ('domestic','novels','overseas')),
  enabled INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE IF NOT EXISTS sessions (
  session_hash TEXT PRIMARY KEY,
  visitor_name TEXT NOT NULL,
  permissions_json TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('visitor','admin')),
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS access_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  visitor_name TEXT NOT NULL,
  event_type TEXT NOT NULL,
  section TEXT,
  page_path TEXT,
  duration_ms INTEGER,
  success INTEGER,
  ip_fingerprint TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_created ON access_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_visitor ON access_logs(visitor_name, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_logs_ip ON access_logs(ip_fingerprint, created_at DESC);
