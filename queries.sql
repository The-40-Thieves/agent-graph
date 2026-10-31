-- Worked queries against ~/.agent-graph/agentgraph.duckdb
--
--   duckdb ~/.agent-graph/agentgraph.duckdb
--
-- No comment in this file contains a statement separator, so splitting the file
-- on the separator to run one statement at a time is safe.


-- 1. THE PAYOFF. Everything any agent ever did to one file, in order.
--    This is the question no single vendor's history can answer.
SELECT agent, op, fidelity, collection_method, ts, raw_tool, git_branch, session_id
FROM file_history
WHERE path_key = lower('E:/Projects/obsidian-tc/packages/server/src/mcp/registry.ts')
ORDER BY ts;


-- 2. Files more than one agent has touched, busiest first.
SELECT path,
       count(DISTINCT agent)            AS agents,
       string_agg(DISTINCT agent, ', ') AS which,
       count(*)                         AS touches,
       min(ts)::DATE                    AS first_touch,
       max(ts)::DATE                    AS last_touch
FROM file_touches
GROUP BY path
HAVING count(DISTINCT agent) > 1
ORDER BY agents DESC, touches DESC
LIMIT 25;


-- 3. Which agent writes where. Useful for spotting overlap you did not intend.
SELECT s.project, f.agent, count(*) AS writes
FROM file_touches f
JOIN sessions s USING (session_id)
WHERE f.op IN ('write', 'edit')
GROUP BY 1, 2
ORDER BY s.project, writes DESC;


-- 4. Walk a session's message tree. Only Claude Code records a real parent
--    pointer. Codex and Antigravity are linear, so their chain is their order.
--    Takes one parameter: the session_id.
--
--    step_id is ours and positional, so this reaches every step in the session
--    exactly once. Do not anchor on a kind: the first user message often hangs
--    off an "attachment" record, so filtering the anchor loses the whole tree.
--    Add "AND NOT s.replay" to walk only one copy of a resumed conversation.
WITH RECURSIVE chain AS (
    SELECT step_id, prev_step_id, role, kind, ts, 1 AS depth
    FROM steps
    WHERE session_id = ? AND prev_step_id IS NULL
    UNION ALL
    SELECT s.step_id, s.prev_step_id, s.role, s.kind, s.ts, c.depth + 1
    FROM steps s
    JOIN chain c ON s.prev_step_id = c.step_id
)
SELECT depth, role, kind, ts FROM chain ORDER BY depth;


-- 5. Which MCP servers each agent actually calls. For Codex these are mined out
--    of its JS sandbox source, so they are the only record that exists.
SELECT agent,
       regexp_extract(raw_tool, '^mcp__([^_]+(?:_[^_]+)*?)__', 1) AS server,
       count(*) AS calls
FROM tool_calls
WHERE tool_class = 'mcp'
GROUP BY 1, 2
ORDER BY calls DESC
LIMIT 30;


-- 6. Failure rate by tool, per agent. Only rows where an outcome was recorded.
SELECT agent, tool_class,
       count(*)                                        AS calls,
       sum(CASE WHEN ok THEN 0 ELSE 1 END)             AS failures,
       round(100.0 * sum(CASE WHEN ok THEN 0 ELSE 1 END) / count(*), 1) AS pct
FROM tool_calls
WHERE ok IS NOT NULL
GROUP BY 1, 2
HAVING count(*) > 20
ORDER BY pct DESC;


-- 7. Find a session by what it was about, then expand into what it touched.
--    Requires --text redacted or raw at extraction time.
SELECT s.agent, s.session_id, s.title, s.started_at,
       count(DISTINCT f.path_key) AS files
FROM sessions s
JOIN steps st USING (session_id)
LEFT JOIN file_touches f ON f.session_id = s.session_id
WHERE st.text ILIKE '%connection pool%'
GROUP BY 1, 2, 3, 4
ORDER BY s.started_at DESC;


-- 8. Subagent fan-out: which parent sessions spawned the most work.
SELECT parent.agent, parent.session_id, parent.project,
       count(*)          AS subagents,
       sum(child.n_steps) AS subagent_steps
FROM sessions child
JOIN sessions parent ON child.parent_session_id = parent.session_id
GROUP BY 1, 2, 3
ORDER BY subagents DESC
LIMIT 15;


-- 9. Activity timeline across all three agents.
SELECT started_at::DATE AS day, agent, count(*) AS sessions, sum(n_steps) AS steps
FROM sessions
WHERE started_at IS NOT NULL
GROUP BY 1, 2
ORDER BY day DESC, agent
LIMIT 40;


-- 10. Trust check, on both axes. `fidelity` answers how much of the graph was
--     reported rather than derived; `collection_method` answers by what route,
--     which is the part that says whether a better extractor could fix it.
--     A tool_arg row that reads inferred was reported and then reconstructed:
--     we anchored a relative path to a cwd we only assume.
SELECT agent, fidelity, collection_method, count(*) AS touches,
       round(100.0 * count(*) / sum(count(*)) OVER (PARTITION BY agent), 1) AS pct
FROM file_touches
GROUP BY 1, 2, 3
ORDER BY agent, fidelity, collection_method;

-- 11. Identity invariants. Every join in this schema hangs off these ids, so
--     all four columns must read zero. The loader asserts the first three.
SELECT 'dup session_id' AS check,
       (SELECT count(*) FROM (SELECT session_id FROM sessions
          GROUP BY 1 HAVING count(*) > 1)) AS bad
UNION ALL SELECT 'dup step_id',
       (SELECT count(*) FROM (SELECT step_id FROM steps
          GROUP BY 1 HAVING count(*) > 1))
UNION ALL SELECT 'dup call_id',
       (SELECT count(*) FROM (SELECT call_id FROM tool_calls
          GROUP BY 1 HAVING count(*) > 1))
UNION ALL SELECT 'prev_step_id with no target',
       (SELECT count(*) FROM steps s WHERE s.prev_step_id IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM steps t WHERE t.step_id = s.prev_step_id));
