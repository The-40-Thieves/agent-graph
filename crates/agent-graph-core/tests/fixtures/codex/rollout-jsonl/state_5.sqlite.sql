-- Codex state DB (~/.codex/state_5.sqlite): thread index with titles.
-- The first thread has its rollout on disk, so the adapter defers to the rollout.
-- The second thread's rollout is gone, so the adapter emits it from this row alone.
CREATE TABLE threads (
  id TEXT PRIMARY KEY,
  rollout_path TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  source TEXT NOT NULL,
  model_provider TEXT NOT NULL,
  cwd TEXT NOT NULL,
  title TEXT NOT NULL,
  sandbox_policy TEXT NOT NULL,
  approval_mode TEXT NOT NULL,
  tokens_used INTEGER NOT NULL DEFAULT 0,
  has_user_event INTEGER NOT NULL DEFAULT 0,
  archived INTEGER NOT NULL DEFAULT 0,
  archived_at INTEGER,
  git_sha TEXT,
  git_branch TEXT,
  git_origin_url TEXT,
  cli_version TEXT NOT NULL DEFAULT '',
  first_user_message TEXT NOT NULL DEFAULT '',
  model TEXT
);
CREATE TABLE thread_spawn_edges (parent_thread_id TEXT NOT NULL, child_thread_id TEXT NOT NULL, status TEXT NOT NULL);
INSERT INTO threads VALUES ('0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b', '/home/dev/.codex/sessions/2026/11/03/rollout-2026-11-03T09-15-02-0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b.jsonl', 1793697302, 1793697318, 'cli', 'openai', '/work/demo-repo', 'parse_port in src/lib.rs panics on input with a trailing newline', 'workspace-write', 'on-request', 11052, 1, 0, NULL, '3f2a9c1d0e8b7a6f5e4d3c2b1a0f9e8d7c6b5a49', 'fix/port-parse', 'https://example.invalid/demo/demo-repo.git', '0.58.0', 'parse_port in src/lib.rs panics on input with a trailing newline; make it fall back to 8080', 'gpt-5-codex');
INSERT INTO threads VALUES ('0199a0f0-1111-7222-8333-944455566677', '/home/dev/.codex/sessions/2026/10/28/rollout-2026-10-28T16-40-11-0199a0f0-1111-7222-8333-944455566677.jsonl', 1793205611, 1793206020, 'cli', 'openai', '/work/demo-repo', 'add a --verbose flag to the demo CLI', 'workspace-write', 'on-request', 23940, 1, 1, 1793300000, '9b8a7c6d5e4f30211f0e9d8c7b6a594837261504', 'feat/verbose-flag', 'https://example.invalid/demo/demo-repo.git', '0.57.1', 'add a --verbose flag to the demo CLI and print each config path it loads', 'gpt-5-codex');
