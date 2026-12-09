use agent_graph_core::adapters::{AGENT_CLAUDE, AGENT_CODEX};
use agent_graph_core::inventory::{
    LessonsMineConfig, MemoryScanConfig, SkillsScanConfig, build_memory_inventory,
    build_skills_inventory, build_task_brief, mine_lessons, query_top_skill_counts,
    query_top_skill_counts_filtered, submit_candidates_to_plur, write_plur_candidates,
};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::search::{
    SearchQuery, build_or_refresh_search_index_with_memory_config, default_search_index_path,
    is_index_fresh_with_memory_config, search_index,
};
use agent_graph_core::store::load_full;
use chrono::{Duration as ChronoDuration, Utc};
use std::process::Command;
use tempfile::tempdir;

fn dyn_bearer(tag: &str) -> String {
    ["Bearer", &format!("inv_{tag}_0123456789abcdef")].join(" ")
}

#[test]
fn skills_inventory_dedups_shared_attributes_plugins_pins_and_missing_unused() {
    let tmp = tempdir().unwrap();
    let shared_root = tmp.path().join("agents_skills");
    let claude_root = tmp.path().join("claude_skills");
    let plugin_cache = tmp.path().join("plugins_cache").join("my-plug").join("1.2.0");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    // 1. Alpha skill: shared across claude & codex via canonical folder + model pin frontmatter
    let alpha_dir = shared_root.join("alpha-skill");
    std::fs::create_dir_all(&alpha_dir).unwrap();
    std::fs::write(
        alpha_dir.join("SKILL.md"),
        "---\nname: alpha-skill\ndescription: Alpha workflow\nmodel: claude-opus-4-6\n---\n# Alpha\n",
    )
    .unwrap();

    // 2. Beta skill shipped by Claude plugin
    let beta_dir = plugin_cache.join("skills").join("beta-skill");
    std::fs::create_dir_all(&beta_dir).unwrap();
    std::fs::write(
        beta_dir.join("SKILL.md"),
        "---\nname: beta-skill\ndescription: Beta plugin skill\n---\n# Beta\n",
    )
    .unwrap();

    // 3. Unused skill installed on disk with 0 invocations
    let unused_dir = claude_root.join("unused-skill");
    std::fs::create_dir_all(&unused_dir).unwrap();
    std::fs::write(
        unused_dir.join("SKILL.md"),
        "---\nname: unused-skill\ndescription: Never called\n---\n# Unused\n",
    )
    .unwrap();

    // Optional real OS symlink if platform permits unprivileged symlinks, plus dual root registration
    #[cfg(unix)]
    {
        std::fs::create_dir_all(&claude_root).unwrap();
        let _ = std::os::unix::fs::symlink(&alpha_dir, claude_root.join("alpha-skill"));
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(&claude_root).unwrap();
        let _ = std::os::windows::fs::symlink_dir(&alpha_dir, claude_root.join("alpha-skill"));
    }

    let plugins_json = tmp.path().join("installed_plugins.json");
    std::fs::write(
        &plugins_json,
        serde_json::to_string_pretty(&serde_json::json!({
            "version": 2,
            "plugins": {
                "my-plug@official": [{
                    "scope": "user",
                    "installPath": plugin_cache.display().to_string(),
                    "version": "1.2.0"
                }]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "s-sk-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/sk1.jsonl".to_string(),
            title: Some("Skills test".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
            project: None,
            project_key: None,
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 3,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            StepRow {
                step_id: "st-sk-1".to_string(),
                session_id: "s-sk-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 10,
                text: Some("use skills".to_string()),
                usage: None,
            },
            StepRow {
                step_id: "st-sk-2".to_string(),
                session_id: "s-sk-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 2,
                prev_step_id: Some("st-sk-1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 10,
                text: Some("done".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![
            ToolCallRow {
                call_id: "tc-sk-1".to_string(),
                native_call_id: None,
                step_id: "st-sk-1".to_string(),
                session_id: "s-sk-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(now),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"skill":"alpha-skill"}"#.to_string()),
            },
            ToolCallRow {
                call_id: "tc-sk-2".to_string(),
                native_call_id: None,
                step_id: "st-sk-1".to_string(),
                session_id: "s-sk-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(now),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"skill":"my-plug:beta-skill"}"#.to_string()),
            },
            ToolCallRow {
                call_id: "tc-sk-3".to_string(),
                native_call_id: None,
                step_id: "st-sk-2".to_string(),
                session_id: "s-sk-1".to_string(),
                agent: AGENT_CODEX.to_string(),
                tool_class: "skill".to_string(),
                raw_tool: "Skill".to_string(),
                ts: Some(now),
                ok: Some(true),
                nested: false,
                arg_digest: None,
                arg_preview: Some(r#"{"skill":"ghost-skill"}"#.to_string()),
            },
        ],
        ..Default::default()
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let cfg = SkillsScanConfig {
        roots: vec![
            ("shared".to_string(), shared_root),
            (AGENT_CLAUDE.to_string(), claude_root),
            (AGENT_CODEX.to_string(), alpha_dir.parent().unwrap().to_path_buf()),
        ],
        installed_plugins_json: Some(plugins_json),
        gemini_plugins_dir: None,
        project_roots: Vec::new(),
    };
    let report = build_skills_inventory(Some(&db_path), &cfg).unwrap();

    // alpha-skill shares both shared + codex (and claude symlink if permitted) -> deduplicated to 1 canonical entry!
    let alpha = report
        .installed_skills
        .iter()
        .find(|s| s.name == "alpha-skill")
        .unwrap();
    assert_eq!(alpha.invocation_count, 1);
    assert_eq!(alpha.pinned_model.as_deref(), Some("claude-opus-4-6"));
    assert!(alpha.shared_agents.contains(&"shared".to_string()));
    assert!(alpha.shared_agents.contains(&AGENT_CODEX.to_string()));

    let beta = report
        .installed_skills
        .iter()
        .find(|s| s.name == "beta-skill")
        .unwrap();
    assert_eq!(beta.invocation_count, 1);
    assert_eq!(beta.plugin.as_deref(), Some("my-plug@official"));

    assert_eq!(report.unused_skills.len(), 1);
    assert_eq!(report.unused_skills[0].name, "unused-skill");

    assert_eq!(report.missing_skills.len(), 1);
    assert_eq!(report.missing_skills[0].name, "ghost-skill");

    assert_eq!(report.model_pinned_skills.len(), 1);
    assert_eq!(report.model_pinned_skills[0].name, "alpha-skill");

    let top = query_top_skill_counts(&db_path, None, 10).unwrap();
    assert_eq!(top.len(), 3);

    let future_since = (now + ChronoDuration::days(1)).format("%Y-%m-%d %H:%M:%S").to_string();
    let empty_window = query_top_skill_counts_filtered(&db_path, None, Some(&future_since), None, 10).unwrap();
    assert!(empty_window.is_empty());
}

#[test]
fn memory_inventory_and_search_content_filters_with_redaction_and_session_links() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let proj_dir = tmp.path().join("demo_repo");
    let claude_projects = tmp.path().join("claude_projects");
    let codex_memories = tmp.path().join("codex_memories");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(proj_dir.join(".github")).unwrap();
    std::fs::create_dir_all(codex_memories.join("rollout_summaries")).unwrap();

    let raw_secret = dyn_bearer("memory_leak_check");
    let claude_md = proj_dir.join("CLAUDE.md");
    std::fs::write(
        &claude_md,
        format!("# Rules\nNever hardcode {raw_secret}. Use UniqueInstrRuleToken.\n"),
    )
    .unwrap();
    std::fs::write(proj_dir.join("AGENTS.md"), "# Agent rules\nAlways verify FTS5.\n").unwrap();
    std::fs::write(
        proj_dir.join(".github").join("copilot-instructions.md"),
        "# Copilot\nKeep tests deterministic.\n",
    )
    .unwrap();

    // Canonicalize project to compute the Claude encoded folder slug cleanly
    let canon_proj = std::fs::canonicalize(&proj_dir).unwrap();
    let proj_norm = normalize_path(Some(&canon_proj.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let proj_key = path_key(&proj_norm);
    let encoded_slug: String = proj_norm
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    let claude_mem_dir = claude_projects.join(encoded_slug).join("memory");
    std::fs::create_dir_all(&claude_mem_dir).unwrap();
    std::fs::write(
        claude_mem_dir.join("debugging.md"),
        format!("# Debugging\nFix MemWalCheckpointBug without leaking {raw_secret}.\n"),
    )
    .unwrap();

    std::fs::write(
        codex_memories
            .join("rollout_summaries")
            .join("rollout-2026-12-08-cx99.md"),
        "# Codex Rollout Memory\nRemember UniqueCodexRolloutMemory when refactoring.\n",
    )
    .unwrap();

    let canon_clmd = normalize_path(Some(
        &std::fs::canonicalize(&claude_md)
            .unwrap()
            .to_string_lossy()
            .replace(r"\\?\", ""),
    ))
    .unwrap();

    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![
            SessionRow {
                session_id: "sess-instr-edit".to_string(),
                thread_id: None,
                agent: AGENT_CLAUDE.to_string(),
                source_path: "/tmp/s_cl.jsonl".to_string(),
                title: Some("Update CLAUDE.md".to_string()),
                started_at: Some(now),
                ended_at: Some(now),
                project: Some(proj_norm.clone()),
                project_key: Some(proj_key.clone()),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 1,
                cli_version: None,
                source_pruned: false,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
            SessionRow {
                session_id: "sess-cx-99".to_string(),
                thread_id: None,
                agent: AGENT_CODEX.to_string(),
                source_path: "/tmp/rollout-2026-12-08-cx99.jsonl".to_string(),
                title: Some("Codex session".to_string()),
                started_at: Some(now),
                ended_at: Some(now),
                project: Some(proj_norm.clone()),
                project_key: Some(proj_key),
                git_branch: None,
                model: None,
                parent_session_id: None,
                is_subagent: false,
                n_steps: 1,
                n_tool_calls: 0,
                cli_version: None,
                source_pruned: false,
                source_id: Some("local".to_string()),
                source_kind: Some("local".to_string()),
                workspace_original: None,
            },
        ],
        steps: vec![
            StepRow {
                step_id: "st-tr-1".to_string(),
                session_id: "sess-instr-edit".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 24,
                text: Some("TranscriptOnlyPhraseABC".to_string()),
                usage: None,
            },
        ],
        file_touches: vec![
            FileTouchRow {
                call_id: None,
                step_id: Some("st-tr-1".to_string()),
                session_id: "sess-instr-edit".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                path: canon_clmd.clone(),
                path_key: path_key(&canon_clmd),
                op: "edit".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(now),
            },
            // Subsequent read-only touch by another session must NOT overwrite last_changed_session_id
            FileTouchRow {
                call_id: None,
                step_id: None,
                session_id: "sess-cx-99".to_string(),
                agent: AGENT_CODEX.to_string(),
                path: canon_clmd.clone(),
                path_key: path_key(&canon_clmd),
                op: "read".to_string(),
                collection_method: "tool_arg".to_string(),
                fidelity: "observed".to_string(),
                ts: Some(now + ChronoDuration::seconds(30)),
            },
        ],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let mem_cfg = MemoryScanConfig {
        project_roots: vec![proj_dir.clone()],
        claude_projects_dir: Some(claude_projects),
        codex_memories_dir: Some(codex_memories),
        global_instruction_files: Vec::new(),
    };
    let report = build_memory_inventory(Some(&db_path), &mem_cfg).unwrap();
    assert_eq!(report.instruction_files.len(), 3);
    assert_eq!(report.agent_memories.len(), 2);

    let cl_entry = report
        .instruction_files
        .iter()
        .find(|i| i.path.ends_with("CLAUDE.md"))
        .unwrap();
    assert_eq!(cl_entry.last_changed_session_id.as_deref(), Some("sess-instr-edit"));
    assert!(!cl_entry.preview.contains(&raw_secret));
    assert!(cl_entry.preview.contains("[REDACTED:bearer]"));

    let cx_mem = report
        .agent_memories
        .iter()
        .find(|m| m.agent == AGENT_CODEX)
        .unwrap();
    assert_eq!(cx_mem.producing_session_id.as_deref(), Some("sess-cx-99"));

    // Index memories alongside transcripts and query with --content scopes
    let idx_path = default_search_index_path(&db_path);
    build_or_refresh_search_index_with_memory_config(
        &db_path,
        &idx_path,
        None,
        true,
        Some(&mem_cfg),
    )
    .unwrap();

    let mem_res = search_index(
        &db_path,
        &SearchQuery {
            query: "MemWalCheckpointBug".to_string(),
            content: Some("memories".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(mem_res.hits.len(), 1);
    assert_eq!(mem_res.hits[0].content_kind, "memory");
    assert!(!serde_json::to_string(&mem_res).unwrap().contains(&raw_secret));

    let cx_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "UniqueCodexRolloutMemory".to_string(),
            content: Some("memories".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(cx_hit.hits.len(), 1);
    assert_eq!(cx_hit.hits[0].session_id, "sess-cx-99");

    let instr_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "UniqueInstrRuleToken".to_string(),
            content: Some("instructions".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(instr_hit.hits.len(), 1);
    assert_eq!(instr_hit.hits[0].content_kind, "instruction");

    // Transcript filter excludes memory/instruction docs, while memories excludes transcripts
    let only_trans = search_index(
        &db_path,
        &SearchQuery {
            query: "MemWalCheckpointBug".to_string(),
            content: Some("transcripts".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(only_trans.hits.is_empty());

    let only_mem = search_index(
        &db_path,
        &SearchQuery {
            query: "TranscriptOnlyPhraseABC".to_string(),
            content: Some("memories".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(only_mem.hits.is_empty());

    // Live file edit/delete without changing DuckDB must invalidate freshness and refresh sidecar on force=false
    assert!(is_index_fresh_with_memory_config(&idx_path, &db_path, None, Some(&mem_cfg)));
    std::fs::write(
        &claude_md,
        "# Rules\nUpdatedLiveInstrRuleToken replaces old text.\n",
    )
    .unwrap();
    std::fs::remove_file(
        mem_cfg
            .codex_memories_dir
            .as_ref()
            .unwrap()
            .join("rollout_summaries")
            .join("rollout-2026-12-08-cx99.md"),
    )
    .unwrap();
    assert!(!is_index_fresh_with_memory_config(&idx_path, &db_path, None, Some(&mem_cfg)));
    let refreshed = build_or_refresh_search_index_with_memory_config(
        &db_path,
        &idx_path,
        None,
        false,
        Some(&mem_cfg),
    )
    .unwrap();
    assert!(refreshed.rebuilt);

    let updated_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "UpdatedLiveInstrRuleToken".to_string(),
            content: Some("instructions".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(updated_hit.hits.len(), 1);

    let deleted_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "UniqueCodexRolloutMemory".to_string(),
            content: Some("memories".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(deleted_hit.hits.is_empty());

    // Subsequent edit immediately picked up by ordinary `search_index` (honoring persisted custom MemoryScanConfig)
    std::fs::write(
        &claude_md,
        "# Rules\nAutoRefreshedBySearchIndexToken replaces previous rules.\n",
    )
    .unwrap();
    let auto_hit = search_index(
        &db_path,
        &SearchQuery {
            query: "AutoRefreshedBySearchIndexToken".to_string(),
            content: Some("instructions".to_string()),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(auto_hit.hits.len(), 1);
}

#[test]
fn lessons_mining_extracts_redacted_candidates_and_writes_plur_jsonl() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    // 1. Real git repo with a fix commit
    let git_init = Command::new("git")
        .args(["init", &repo_dir.display().to_string()])
        .status();
    if let Ok(st) = git_init
        && st.success()
    {
        std::fs::write(repo_dir.join("lib.rs"), "pub fn ok() {}\n").unwrap();
        let _ = Command::new("git")
            .args(["-C", &repo_dir.display().to_string(), "config", "user.email", "ci@example.com"])
            .status();
        let _ = Command::new("git")
            .args(["-C", &repo_dir.display().to_string(), "config", "user.name", "CI"])
            .status();
        let _ = Command::new("git")
            .args(["-C", &repo_dir.display().to_string(), "add", "lib.rs"])
            .status();
        let _ = Command::new("git")
            .args([
                "-C",
                &repo_dir.display().to_string(),
                "commit",
                "-m",
                "fix: avoid deadlock during mirror verify",
            ])
            .status();
    }

    // 2. Closed ticket JSON fixture
    let tickets_path = tmp.path().join("tickets.json");
    std::fs::write(
        &tickets_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "THE-999",
                "title": "Fix WAL checkpoint race",
                "status": "Done",
                "resolution": "Always vacuum SQLite snapshots atomically to staging temp before read"
            },
            {
                "id": "THE-998",
                "title": "Open WIP",
                "status": "Backlog",
                "resolution": "should not be mined"
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    // 3. Session with failed tool followed by redacted resolution
    let secret = dyn_bearer("lesson_secret");
    let now = Utc::now().naive_utc();
    let emit = Emit {
        sessions: vec![SessionRow {
            session_id: "sess-les-1".to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: "/tmp/les.jsonl".to_string(),
            title: Some("Resolve failing cargo check".to_string()),
            started_at: Some(now),
            ended_at: Some(now),
            project: Some(repo_dir.display().to_string()),
            project_key: None,
            git_branch: None,
            model: None,
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 1,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            StepRow {
                step_id: "st-les-1".to_string(),
                session_id: "sess-les-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 10,
                text: Some("running cargo".to_string()),
                usage: None,
            },
            StepRow {
                step_id: "st-les-2".to_string(),
                session_id: "sess-les-1".to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 2,
                prev_step_id: Some("st-les-1".to_string()),
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(now),
                text_len: 90,
                text: Some(format!(
                    "Root cause fixed by passing --locked and never storing {secret} inline."
                )),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: "tc-les-1".to_string(),
            native_call_id: None,
            step_id: "st-les-1".to_string(),
            session_id: "sess-les-1".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "shell".to_string(),
            raw_tool: "Bash".to_string(),
            ts: Some(now),
            ok: Some(false),
            nested: false,
            arg_digest: None,
            arg_preview: Some("cargo test".to_string()),
        }],
        ..Default::default()
    };

    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let cfg = LessonsMineConfig {
        repos: vec![repo_dir.clone()],
        tickets_json: Some(tickets_path),
        limit: 20,
        project_filter: None,
    };
    let report = mine_lessons(&db_path, &cfg).unwrap();
    assert_eq!(report.from_sessions, 1);
    assert_eq!(report.from_tickets, 1);
    assert!(report.total_candidates >= 2);

    let out_jsonl = out_dir.join("plur-candidates.jsonl");
    let written = write_plur_candidates(&out_jsonl, &report.candidates).unwrap();
    assert_eq!(written, report.total_candidates);
    let raw_jsonl = std::fs::read_to_string(&out_jsonl).unwrap();
    assert!(!raw_jsonl.contains(&secret));
    assert!(raw_jsonl.contains("plur-exp-"));
    assert!(raw_jsonl.contains("experiential"));
    assert!(!raw_jsonl.contains("should not be mined"));

    let submit = submit_candidates_to_plur(
        &out_jsonl,
        Some(&tmp.path().join("nonexistent-plur-bin")),
    )
    .unwrap();
    assert!(!submit.submitted);
    assert_eq!(submit.method, "deferred_file");
    assert_eq!(submit.candidate_count, written);

    let brief = build_task_brief(&out_dir, Some(&repo_dir), None, Some("fix test")).unwrap();
    assert!(!brief.relevant_lessons.is_empty());

    // 4. Redact complete git commit body before truncating at 600 chars (PEM closing delimiter past char 600)
    let long_pad = "x".repeat(650);
    let pem_begin = ["-----BEGIN ", "RSA PRIVATE KEY-----"].join("");
    let pem_end = ["-----END ", "RSA PRIVATE KEY-----"].join("");
    let pem_marker = "SYNTHETIC_PEM_BODY_SECRET_LINE";
    let pem_msg = format!(
        "fix: strip long secret safely\n\n{pem_begin}\n{pem_marker}\n{long_pad}\n{pem_end}\n"
    );
    std::fs::write(repo_dir.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    let _ = Command::new("git")
        .args(["-C", &repo_dir.display().to_string(), "add", "lib.rs"])
        .status();
    let _ = Command::new("git")
        .args(["-C", &repo_dir.display().to_string(), "commit", "-m", &pem_msg])
        .status();
    let pem_report = mine_lessons(&db_path, &cfg).unwrap();
    let pem_json = serde_json::to_string(&pem_report).unwrap();
    assert!(!pem_json.contains(pem_marker));
    assert!(pem_json.contains("[REDACTED:private_key]"));
}
