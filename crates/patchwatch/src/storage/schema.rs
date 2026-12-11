pub const DDL: &str = r#"
CREATE TABLE IF NOT EXISTS updates (
  update_id TEXT PRIMARY KEY,
  release_date TEXT,
  raw_sug_json TEXT,
  first_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS cves (
  cve_id TEXT PRIMARY KEY,
  revision TEXT,
  title TEXT,
  description TEXT,
  cvss_score REAL,
  cvss_vector TEXT,
  exploited INTEGER,
  products_json TEXT,
  cwe TEXT,
  raw_sug_json TEXT,
  first_seen_at TEXT,
  last_revised_at TEXT
);

CREATE TABLE IF NOT EXISTS cve_kbs (
  cve_id TEXT,
  kb_id TEXT,
  PRIMARY KEY (cve_id, kb_id)
);

CREATE TABLE IF NOT EXISTS kb_enumerations (
  kb_id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  csv_url TEXT,
  msu_path TEXT,
  tier1_fallback_reason TEXT,
  enumerated_at TEXT,
  file_list_hash TEXT
);

CREATE TABLE IF NOT EXISTS kb_files (
  kb_id TEXT,
  filename TEXT,
  arch TEXT,
  version TEXT,
  file_size INTEGER,
  date_stamp TEXT,
  source TEXT,
  PRIMARY KEY (kb_id, filename, arch),
  FOREIGN KEY (kb_id) REFERENCES kb_enumerations(kb_id)
);

CREATE TABLE IF NOT EXISTS cve_triage (
  cve_id TEXT,
  filename TEXT,
  confidence REAL,
  reasoning TEXT,
  cached_at TEXT,
  PRIMARY KEY (cve_id, filename)
);

-- One row per analyze run. A CVE can be analyzed many times; each run keeps its
-- own synthesis, findings and hint verdicts.
CREATE TABLE IF NOT EXISTS diff_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id TEXT NOT NULL,
  status TEXT,
    -- queued | fetching | awaiting_winbindex | diffing | synthesizing |
    -- deep_analyzing | reporting | done | failed
  started_at TEXT,
  finished_at TEXT,
  error TEXT,
  report_path TEXT,
  ghidriff_output_dir TEXT,
  created_by TEXT
);

-- Stage 1 LLM synthesis output (one row per run)
CREATE TABLE IF NOT EXISTS cve_synthesis (
  cve_id TEXT,
  diff_job_id INTEGER PRIMARY KEY,
  primary_binaries_json TEXT,
  overall_summary TEXT,
  ranked_functions_json TEXT,
  created_at TEXT
);

-- Per-binary assessment from synthesis (one row per (run, binary))
CREATE TABLE IF NOT EXISTS cve_synthesis_binaries (
  job_id INTEGER NOT NULL DEFAULT 0,
  cve_id TEXT,
  filename TEXT,
  security_relevant INTEGER,
  confidence REAL,
  reasoning TEXT,
  PRIMARY KEY (job_id, filename)
);

-- Stage 2 LLM deep-analysis findings (one row per (run, binary, function))
CREATE TABLE IF NOT EXISTS function_findings (
  job_id INTEGER NOT NULL DEFAULT 0,
  cve_id TEXT,
  filename TEXT,
  function_name TEXT,
  relevance REAL,
  summary TEXT,
  old_snippet TEXT,
  new_snippet TEXT,
  patch_summary TEXT,
  suggested_name TEXT,
  renames_json TEXT,
  created_at TEXT,
  PRIMARY KEY (job_id, filename, function_name)
);

-- Analyst guidance queued while a run is in progress. The pipeline consumes the
-- pending notes at the next LLM stage and appends them to that stage's prompt.
CREATE TABLE IF NOT EXISTS operator_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cve_id TEXT NOT NULL,
  note TEXT NOT NULL,
  created_at TEXT NOT NULL,
  consumed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_operator_notes_pending
  ON operator_notes(cve_id, consumed_at);

-- Deterministic verdicts for operator hints, checked against the diff set of the
-- last run: whether each named binary/symbol was actually found, absent, or in a
-- binary that was never diffed. Rewritten on every analyze pass.
CREATE TABLE IF NOT EXISTS hint_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id INTEGER NOT NULL DEFAULT 0,
  cve_id TEXT NOT NULL,
  entity TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  evidence TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hint_checks_cve ON hint_checks(cve_id);

CREATE TABLE IF NOT EXISTS triage_cache (
  cache_key TEXT PRIMARY KEY,
  response_json TEXT,
  created_at TEXT
);
"#;
