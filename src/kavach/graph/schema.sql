PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
  path          TEXT PRIMARY KEY,
  lang          TEXT NOT NULL,
  hash          TEXT NOT NULL,
  size          INTEGER NOT NULL,
  extractor_ver TEXT NOT NULL,
  indexed_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS facts (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  file       TEXT NOT NULL REFERENCES files(path) ON DELETE CASCADE,
  kind       TEXT NOT NULL,
  data       TEXT NOT NULL,
  start_line INTEGER,
  end_line   INTEGER,
  snippet_sha256 TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_facts_kind ON facts(kind);
CREATE INDEX IF NOT EXISTS idx_facts_file ON facts(file);

CREATE TABLE IF NOT EXISTS nodes (
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,
  name       TEXT NOT NULL,
  file       TEXT,
  start_line INTEGER,
  end_line   INTEGER,
  lang       TEXT,
  attrs      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_nodes_kind ON nodes(kind);
CREATE INDEX IF NOT EXISTS idx_nodes_file ON nodes(file);

CREATE TABLE IF NOT EXISTS edges (
  id         TEXT PRIMARY KEY,
  src        TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  dst        TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,
  confidence REAL NOT NULL,
  provenance TEXT NOT NULL,
  resolver   TEXT NOT NULL,
  evidence   TEXT NOT NULL,
  attrs      TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src, kind);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst, kind);

CREATE TABLE IF NOT EXISTS unresolved (
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,
  site       TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  hint       TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open',
  resolution TEXT
);

CREATE TABLE IF NOT EXISTS audit_runs (
  id             TEXT PRIMARY KEY,
  started_at     TEXT NOT NULL,
  profile        TEXT NOT NULL,
  standards_lock TEXT NOT NULL,
  graph_scan_id  TEXT NOT NULL,
  status         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id       TEXT PRIMARY KEY,
  run_id   TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
  check_id TEXT NOT NULL,
  scope    TEXT NOT NULL,
  status   TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  payload  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_run ON tasks(run_id, status);

CREATE TABLE IF NOT EXISTS results (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id      TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  submitted_at TEXT NOT NULL,
  verdict      TEXT NOT NULL,
  raw          TEXT NOT NULL,
  validation   TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id         TEXT PRIMARY KEY,
  run_id     TEXT NOT NULL REFERENCES audit_runs(id) ON DELETE CASCADE,
  check_id   TEXT NOT NULL,
  severity   TEXT NOT NULL,
  verdict    TEXT NOT NULL,
  data       TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open',
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id);
