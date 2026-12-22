CREATE TABLE session_v2 (
  id text PRIMARY KEY, project_id text NOT NULL, workspace_id text, parent_id text,
  fork_session_id text, fork_boundary text, slug text NOT NULL, directory text NOT NULL,
  path text, title text, version text NOT NULL, share_url text,
  summary_additions integer, summary_deletions integer, summary_files integer, summary_diffs text,
  metadata text, cost real DEFAULT 0 NOT NULL,
  tokens_input integer DEFAULT 0 NOT NULL, tokens_output integer DEFAULT 0 NOT NULL,
  tokens_reasoning integer DEFAULT 0 NOT NULL, tokens_cache_read integer DEFAULT 0 NOT NULL,
  tokens_cache_write integer DEFAULT 0 NOT NULL, revert text, permission text, agent text, model text,
  time_created integer NOT NULL, time_updated integer NOT NULL, time_compacting integer, time_archived integer
);
CREATE TABLE session_message (
  id text PRIMARY KEY, session_id text NOT NULL, type text NOT NULL, seq integer NOT NULL,
  time_created integer NOT NULL, time_updated integer NOT NULL, data text NOT NULL
);
CREATE TABLE session_part (
  message_id text NOT NULL, session_id text NOT NULL, ordinal integer NOT NULL, type text NOT NULL,
  call_id text, time_created integer NOT NULL, time_updated integer NOT NULL, data text NOT NULL,
  PRIMARY KEY (message_id, ordinal)
);
INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, title, version, cost, tokens_input, tokens_output, tokens_cache_read, tokens_cache_write, agent, model, time_created, time_updated) VALUES ('ses_01JDEMOPARENT0000000000', 'prj_demo0001', NULL, 'demo-repo-fix-parser', '/work/demo-repo', 'Fix off-by-one in the line parser', '1.4.2', 0.0123, 2140, 610, 18200, 900, 'build', 'anthropic/claude-sonnet-4-5', 1794319200000, 1794319390000);
INSERT INTO session_v2 (id, project_id, parent_id, slug, directory, title, version, cost, tokens_input, tokens_output, tokens_cache_read, tokens_cache_write, agent, model, time_created, time_updated) VALUES ('ses_01JDEMOCHILD00000000000', 'prj_demo0001', 'ses_01JDEMOPARENT0000000000', 'demo-repo-explore', '/work/demo-repo', 'Explore tests (@explore subagent)', '1.4.2', 0.0123, 820, 140, 0, 0, 'build', 'anthropic/claude-sonnet-4-5', 1794319260000, 1794319300000);
INSERT INTO session_message VALUES ('msg_01JDEMO0001', 'ses_01JDEMOPARENT0000000000', 'user', 1, 1794319205000, 1794319205000, '{"role":"user","time":{"created":1794319205000},"agent":"build","model":{"providerID":"anthropic","modelID":"claude-sonnet-4-5"}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0001', 'ses_01JDEMOPARENT0000000000', 0, 'text', NULL, 1794319205000, 1794319205000, '{"type":"text","text":"The parser in src/lib.rs drops the last line of input. Can you fix it?"}');
INSERT INTO session_message VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 'assistant', 2, 1794319220000, 1794319220000, '{"role":"assistant","time":{"created":1794319220000,"completed":1794319370000},"modelID":"claude-sonnet-4-5","providerID":"anthropic","mode":"build","path":{"cwd":"/work/demo-repo","root":"/work/demo-repo"},"cost":0.0123,"tokens":{"input":2140,"output":610,"reasoning":0,"cache":{"read":18200,"write":900}}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 0, 'step-start', NULL, 1794319220000, 1794319220000, '{"type":"step-start"}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 1, 'text', NULL, 1794319220000, 1794319220000, '{"type":"text","text":"I will read the parser first, then fix the loop bound."}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 2, 'tool', 'toolu_demo_read01', 1794319220000, 1794319220000, '{"type":"tool","callID":"toolu_demo_read01","tool":"read","state":{"status":"completed","input":{"filePath":"/work/demo-repo/src/lib.rs"},"output":"fn parse_lines(...)","title":"src/lib.rs","time":{"start":1794319230000,"end":1794319231000}}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 3, 'tool', 'toolu_demo_edit01', 1794319220000, 1794319220000, '{"type":"tool","callID":"toolu_demo_edit01","tool":"edit","state":{"status":"completed","input":{"filePath":"/work/demo-repo/src/lib.rs","oldString":"0..lines.len() - 1","newString":"0..lines.len()"},"output":"","title":"src/lib.rs","time":{"start":1794319310000,"end":1794319311000}}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 4, 'text', NULL, 1794319220000, 1794319220000, '{"type":"text","text":"Fixed: the loop now covers every line."}');
INSERT INTO session_part VALUES ('msg_01JDEMO0002', 'ses_01JDEMOPARENT0000000000', 5, 'step-finish', NULL, 1794319220000, 1794319220000, '{"type":"step-finish","reason":"stop","cost":0.0123,"tokens":{"input":2140,"output":610,"reasoning":0,"cache":{"read":18200,"write":900}}}');
INSERT INTO session_message VALUES ('msg_01JDEMO0101', 'ses_01JDEMOCHILD00000000000', 'user', 1, 1794319260000, 1794319260000, '{"role":"user","time":{"created":1794319260000},"agent":"explore"}');
INSERT INTO session_part VALUES ('msg_01JDEMO0101', 'ses_01JDEMOCHILD00000000000', 0, 'text', NULL, 1794319260000, 1794319260000, '{"type":"text","text":"Find the tests that cover parse_lines."}');
INSERT INTO session_message VALUES ('msg_01JDEMO0102', 'ses_01JDEMOCHILD00000000000', 'assistant', 2, 1794319270000, 1794319270000, '{"role":"assistant","time":{"created":1794319270000,"completed":1794319300000},"modelID":"claude-sonnet-4-5","providerID":"anthropic","mode":"explore","path":{"cwd":"/work/demo-repo","root":"/work/demo-repo"}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0102', 'ses_01JDEMOCHILD00000000000', 0, 'tool', 'toolu_demo_grep01', 1794319270000, 1794319270000, '{"type":"tool","callID":"toolu_demo_grep01","tool":"grep","state":{"status":"completed","input":{"pattern":"parse_lines","path":"tests"},"output":"tests/parse.rs:4","time":{"start":1794319272000,"end":1794319273000}}}');
INSERT INTO session_part VALUES ('msg_01JDEMO0102', 'ses_01JDEMOCHILD00000000000', 1, 'text', NULL, 1794319270000, 1794319270000, '{"type":"text","text":"tests/parse.rs covers parse_lines."}');
