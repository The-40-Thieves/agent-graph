use agent_graph_core::adapters::{
    AGENT_ANTIGRAVITY, AGENT_CLAUDE, AGENT_CLAUDE_DESKTOP, AGENT_CODEX, AGENT_COPILOT,
    AGENT_CURSOR, AGENT_GEMINI_CLI, AGENT_JUNIE, AGENT_MUSE, AGENT_OPENCODE, ALL_AGENTS,
    iter_agent_files, parse_agent_file,
};
use agent_graph_core::discovery::{
    HostEnv, HostPlatform, RootSource, candidate_roots, containing_candidate_root,
    discover_all_vendors, discover_vendor, has_any_existing_root, iter_agent_files_with_env,
    path_is_within, resolve_default_root,
};
use agent_graph_core::manifest::{
    FileEntry, MANIFEST_VERSION, Manifest, build_plan_with_env, manifest_key,
};
use agent_graph_core::mirror::{GapState, compute_gaps_with_env};
use agent_graph_core::model::TextMode;
use std::collections::BTreeMap;
use std::path::Path;
use tempfile::tempdir;

fn touch_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, body).unwrap();
}

#[test]
fn detects_windows_pc_vendor_stores_and_msix_packages_without_noise() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("home");
    let roaming = tmp.path().join("AppDataRoaming");
    let local = tmp.path().join("AppDataLocal");
    let mut vars = BTreeMap::new();
    vars.insert("APPDATA".to_string(), roaming.display().to_string());
    vars.insert("LOCALAPPDATA".to_string(), local.display().to_string());

    // 1. Standard ~/.claude session + Roaming Claude Desktop + noisy Cache file ignored
    touch_file(&home.join(".claude/projects/demo/s1.jsonl"), "{}\n");
    touch_file(
        &roaming.join("Claude/claude-code-sessions/local_win1.json"),
        r#"{"sessionId":"win1"}"#,
    );
    touch_file(
        &roaming.join("Claude/Cache/local_ignored.json"),
        r#"{"sessionId":"ignored"}"#,
    );

    // 2. MSIX Windows Store Claude Desktop package
    touch_file(
        &local.join("Packages/Claude_testpkg/LocalCache/Roaming/Claude/claude-code-sessions/local_msix.json"),
        r#"{"sessionId":"msix1"}"#,
    );

    // 3. OpenCode in LOCALAPPDATA, Cursor in APPDATA (skipping GPUCache), Junie in Roaming JetBrains
    touch_file(&local.join("opencode/opencode.db"), "sqlite-placeholder");
    touch_file(
        &roaming.join("Cursor/projects/app/agent-transcripts/c1.jsonl"),
        "{}\n",
    );
    touch_file(
        &roaming.join("Cursor/projects/app/GPUCache/agent-transcripts/bad.jsonl"),
        "{}\n",
    );
    touch_file(&roaming.join("JetBrains/Junie/sessions/j1.jsonl"), "{}\n");

    let env = HostEnv::synthetic(HostPlatform::Windows, &home, vars);

    let cd_files = iter_agent_files_with_env(AGENT_CLAUDE_DESKTOP, &env, None);
    assert_eq!(
        cd_files.len(),
        2,
        "expected roaming + MSIX sessions: {cd_files:?}"
    );
    let cd_disc = discover_vendor(AGENT_CLAUDE_DESKTOP, &env, None);
    assert!(cd_disc.detected);
    assert!(
        cd_disc
            .probed
            .iter()
            .any(|r| r.source == RootSource::WindowsRoamingAppData && r.file_count == 1)
    );
    assert!(
        cd_disc
            .probed
            .iter()
            .any(|r| r.source == RootSource::WindowsMsixPackage && r.file_count == 1)
    );

    assert_eq!(iter_agent_files_with_env(AGENT_CLAUDE, &env, None).len(), 1);
    assert_eq!(
        iter_agent_files_with_env(AGENT_OPENCODE, &env, None).len(),
        1
    );
    assert_eq!(iter_agent_files_with_env(AGENT_CURSOR, &env, None).len(), 1);
    assert_eq!(iter_agent_files_with_env(AGENT_JUNIE, &env, None).len(), 1);
}

#[test]
fn detects_macos_application_support_and_dot_dir_vendors() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("mac_home");
    let app_sup = home.join("Library").join("Application Support");

    touch_file(
        &app_sup.join("Claude/claude-code-sessions/local_mac.json"),
        r#"{"sessionId":"mac1"}"#,
    );
    touch_file(
        &app_sup.join("Cursor/projects/work/agent-transcripts/cur_mac.jsonl"),
        "{}\n",
    );
    touch_file(&app_sup.join("opencode/opencode.db"), "sqlite-placeholder");
    touch_file(
        &app_sup.join("JetBrains/Junie/sessions/junie_mac.jsonl"),
        "{}\n",
    );
    touch_file(
        &app_sup.join("Antigravity/brain/b-mac/.system_generated/logs/transcript.jsonl"),
        "{}\n",
    );
    touch_file(
        &home.join(".codex/sessions/2026/12/11/rollout-2026-12-11T10-00-00-cx.jsonl"),
        "{}\n",
    );

    let env = HostEnv::synthetic(HostPlatform::MacOs, &home, BTreeMap::new());
    for (agent, expected_count) in [
        (AGENT_CLAUDE_DESKTOP, 1),
        (AGENT_CURSOR, 1),
        (AGENT_OPENCODE, 1),
        (AGENT_JUNIE, 1),
        (AGENT_ANTIGRAVITY, 1),
        (AGENT_CODEX, 1),
    ] {
        let files = iter_agent_files_with_env(agent, &env, None);
        assert_eq!(files.len(), expected_count, "agent={agent}: {files:?}");
        assert!(has_any_existing_root(agent, &env));
    }

    let resolved = resolve_default_root(AGENT_CLAUDE_DESKTOP, &env);
    assert_eq!(resolved, app_sup.join("Claude"));
}

#[test]
fn detects_linux_xdg_flatpak_and_home_stores() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("linux_home");
    let xdg_cfg = tmp.path().join("xdg_cfg");
    let xdg_data = tmp.path().join("xdg_data");
    let xdg_state = tmp.path().join("xdg_state");
    let mut vars = BTreeMap::new();
    vars.insert("XDG_CONFIG_HOME".to_string(), xdg_cfg.display().to_string());
    vars.insert("XDG_DATA_HOME".to_string(), xdg_data.display().to_string());
    vars.insert(
        "XDG_STATE_HOME".to_string(),
        xdg_state.display().to_string(),
    );

    touch_file(&xdg_cfg.join("claude/projects/p1/s1.jsonl"), "{}\n");
    touch_file(
        &xdg_cfg.join("Claude/claude-code-sessions/local_xdg.json"),
        r#"{"sessionId":"xdg"}"#,
    );
    touch_file(
        &home.join(
            ".var/app/com.anthropic.Claude/config/Claude/claude-code-sessions/local_flatpak.json",
        ),
        r#"{"sessionId":"fp"}"#,
    );
    touch_file(&xdg_data.join("opencode/opencode.db"), "sqlite-placeholder");
    touch_file(
        &xdg_state.join("copilot/session-state/uuid-1/events.jsonl"),
        "{}\n",
    );
    touch_file(
        &xdg_data.join("muse/sessions/2026/12/11/m1/session.jsonl"),
        "{}\n",
    );

    let env = HostEnv::synthetic(HostPlatform::Linux, &home, vars);

    assert_eq!(iter_agent_files_with_env(AGENT_CLAUDE, &env, None).len(), 1);
    assert_eq!(
        iter_agent_files_with_env(AGENT_CLAUDE_DESKTOP, &env, None).len(),
        2
    );
    assert_eq!(
        iter_agent_files_with_env(AGENT_OPENCODE, &env, None).len(),
        1
    );
    assert_eq!(
        iter_agent_files_with_env(AGENT_COPILOT, &env, None).len(),
        1
    );
    assert_eq!(iter_agent_files_with_env(AGENT_MUSE, &env, None).len(), 1);

    let claude_root = resolve_default_root(AGENT_CLAUDE, &env);
    assert_eq!(claude_root, xdg_cfg.join("claude"));
}

#[test]
fn honors_env_overrides_deduplicates_overlapping_roots_and_isolates_explicit_root() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("home");
    let custom_claude = tmp.path().join("custom_claude");
    let custom_codex = tmp.path().join("custom_codex");
    let custom_gemini = tmp.path().join("custom_gemini");
    let explicit_claude = tmp.path().join("explicit_claude");

    touch_file(&home.join(".claude/projects/default/s_home.jsonl"), "{}\n");
    touch_file(&custom_claude.join("projects/custom/s_env.jsonl"), "{}\n");
    touch_file(
        &explicit_claude.join("projects/explicit/s_only.jsonl"),
        "{}\n",
    );
    touch_file(
        &custom_codex.join("sessions/2026/12/11/rollout-cx.jsonl"),
        "{}\n",
    );
    touch_file(
        &custom_gemini.join("antigravity/brain/b1/.system_generated/logs/transcript.jsonl"),
        "{}\n",
    );
    touch_file(&custom_gemini.join("tmp/proj/chats/session-1.json"), "{}\n");

    // Point CLAUDE_CONFIG_DIR to both custom_claude and ~/.claude (overlapping) using OS separator
    let sep = if HostPlatform::current() == HostPlatform::Windows {
        ";"
    } else {
        ":"
    };
    let multi_claude = format!(
        "{}{}{}",
        custom_claude.display(),
        sep,
        home.join(".claude").display()
    );
    let mut vars = BTreeMap::new();
    vars.insert("CLAUDE_CONFIG_DIR".to_string(), multi_claude);
    vars.insert("CODEX_HOME".to_string(), custom_codex.display().to_string());
    vars.insert(
        "GEMINI_HOME".to_string(),
        custom_gemini.display().to_string(),
    );

    let env = HostEnv::synthetic(HostPlatform::current(), &home, vars);

    // Overlapping candidate (~/.claude via env + ~/.claude via home dot dir) must dedup!
    let cands = candidate_roots(AGENT_CLAUDE, &env);
    assert_eq!(
        cands
            .iter()
            .filter(|c| c.path == home.join(".claude"))
            .count(),
        1
    );

    let claude_disc = discover_vendor(AGENT_CLAUDE, &env, None);
    assert!(claude_disc.detected);
    assert_eq!(claude_disc.total_files, 2);

    // Explicit --root override must isolate strictly to explicit_claude (only s_only.jsonl)
    let overridden = iter_agent_files_with_env(AGENT_CLAUDE, &env, Some(&explicit_claude));
    assert_eq!(overridden.len(), 1);
    assert!(overridden[0].ends_with("s_only.jsonl"));

    assert_eq!(iter_agent_files_with_env(AGENT_CODEX, &env, None).len(), 1);
    assert_eq!(
        iter_agent_files_with_env(AGENT_ANTIGRAVITY, &env, None).len(),
        1
    );
    assert_eq!(
        iter_agent_files_with_env(AGENT_GEMINI_CLI, &env, None).len(),
        1
    );

    let all: Vec<String> = ALL_AGENTS.iter().map(|s| (*s).to_string()).collect();
    let mut overrides = BTreeMap::new();
    overrides.insert(AGENT_CLAUDE.to_string(), explicit_claude);
    let report = discover_all_vendors(&all, &overrides, &env);
    assert_eq!(report.total_vendors, ALL_AGENTS.len());
    assert_eq!(report.detected_vendors, 4);
    assert_eq!(report.total_files, 4);
}

#[test]
fn handles_unicode_msix_packages_case_insensitive_antigravity_and_deep_cursor_desktop_trees() {
    let tmp = tempdir().unwrap();
    let home = tmp.path().join("win_home");
    let local = tmp.path().join("AppDataLocal");
    let roaming = tmp.path().join("AppDataRoaming");

    // 1. Non-ASCII package name where byte index 7 falls inside a multi-byte UTF-8 sequence must not panic
    std::fs::create_dir_all(local.join("Packages").join("éééé_badpkg")).unwrap();
    touch_file(
        &local.join("Packages/Claude_ok/LocalCache/Roaming/Claude/claude-code-sessions/a/b/c/d/e/f/g/local_deep.json"),
        r#"{"sessionId":"deep-cd"}"#,
    );
    touch_file(
        &local.join("Packages/Claude_ok/LocalCache/Roaming/Claude/Cache/local_ignored.json"),
        r#"{"sessionId":"ignored"}"#,
    );

    let mut vars = BTreeMap::new();
    vars.insert("APPDATA".to_string(), roaming.display().to_string());
    vars.insert("LOCALAPPDATA".to_string(), local.display().to_string());
    let win_env = HostEnv::synthetic(HostPlatform::Windows, &home, vars);
    let cd_files = iter_agent_files_with_env(AGENT_CLAUDE_DESKTOP, &win_env, None);
    assert_eq!(
        cd_files.len(),
        1,
        "expected deep Claude Desktop sidecar: {cd_files:?}"
    );

    // 2. Deep Cursor transcript (>8 levels below root) still found while Cache/node_modules excluded
    let cursor_root = roaming.join("Cursor");
    touch_file(
        &cursor_root
            .join("projects/org/repo/sub1/sub2/sub3/sub4/sub5/sub6/agent-transcripts/deep.jsonl"),
        "{\"role\":\"user\",\"content\":\"deep\"}\n",
    );
    touch_file(
        &cursor_root.join("projects/org/node_modules/pkg/agent-transcripts/ignored.jsonl"),
        "{\"role\":\"user\",\"content\":\"skip\"}\n",
    );
    let cur_files = iter_agent_files(AGENT_CURSOR, &cursor_root);
    assert_eq!(
        cur_files.len(),
        1,
        "expected deep Cursor file: {cur_files:?}"
    );

    // 3. Antigravity handles capitalized `Antigravity` variant AND direct `<root>/brain` without
    // polluting cli_version with an arbitrary custom folder name.
    let cap_root = tmp.path().join("gemini_home");
    let cap_tx =
        cap_root.join("Antigravity/brain/sess-cap/.system_generated/logs/transcript.jsonl");
    touch_file(
        &cap_tx,
        "{\"step_index\":1,\"type\":\"USER_INPUT\",\"content\":\"hi\"}\n",
    );
    let cap_found = iter_agent_files(AGENT_ANTIGRAVITY, &cap_root);
    assert_eq!(
        cap_found.len(),
        1,
        "expected capitalized Antigravity dir match"
    );
    let cap_emit =
        parse_agent_file(AGENT_ANTIGRAVITY, &cap_found[0], TextMode::TieredRedacted).unwrap();
    assert_eq!(
        cap_emit.sessions[0].cli_version.as_deref(),
        Some("Antigravity")
    );

    let custom_root = tmp.path().join("custom_agy_store");
    let direct_tx = custom_root.join("brain/sess-direct/.system_generated/logs/transcript.jsonl");
    touch_file(
        &direct_tx,
        "{\"step_index\":1,\"type\":\"USER_INPUT\",\"content\":\"direct\"}\n",
    );
    let direct_found = iter_agent_files(AGENT_ANTIGRAVITY, &custom_root);
    assert_eq!(direct_found.len(), 1, "expected direct <root>/brain match");
    let direct_emit = parse_agent_file(
        AGENT_ANTIGRAVITY,
        &direct_found[0],
        TextMode::TieredRedacted,
    )
    .unwrap();
    assert_eq!(
        direct_emit.sessions[0].cli_version.as_deref(),
        Some("antigravity"),
        "direct <root>/brain must normalize variant instead of using root folder name"
    );
}

#[test]
fn offline_auto_detected_root_reports_source_unavailable_without_pruning_across_multi_roots() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let home = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("xdg_cfg");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(xdg_cfg.join("claude/projects/repo")).unwrap();

    // Two auto-detected candidate roots for claude_code on Linux:
    // 1) ~/.claude/projects/repo/offline.jsonl  (root ~/.claude gets deleted/unmounted)
    // 2) $XDG_CONFIG_HOME/claude/projects/repo/{live.jsonl, deleted.jsonl} (root stays present)
    let home_sess = home.join(".claude/projects/repo/offline.jsonl");
    let xdg_live = xdg_cfg.join("claude/projects/repo/live.jsonl");
    let xdg_deleted = xdg_cfg.join("claude/projects/repo/deleted.jsonl");
    touch_file(&xdg_live, "{}\n");

    let mut vars = BTreeMap::new();
    vars.insert("XDG_CONFIG_HOME".to_string(), xdg_cfg.display().to_string());
    let env = HostEnv::synthetic(HostPlatform::Linux, &home, vars);

    let cands = candidate_roots(AGENT_CLAUDE, &env);
    assert_eq!(
        containing_candidate_root(&cands, &home_sess, env.platform),
        Some(home.join(".claude"))
    );
    assert_eq!(
        containing_candidate_root(&cands, &xdg_deleted, env.platform),
        Some(xdg_cfg.join("claude"))
    );

    // Seed a manifest containing all 3 files (home_sess's ~/.claude is absent; xdg_deleted was deleted while XDG root is still online)
    let mut files = BTreeMap::new();
    for (p, sid) in [
        (&home_sess, "s-home"),
        (&xdg_live, "s-live"),
        (&xdg_deleted, "s-deleted"),
    ] {
        files.insert(
            manifest_key(p),
            FileEntry {
                dep_token: None,
                agent: AGENT_CLAUDE.to_string(),
                size: 3,
                mtime_ns: 1,
                sessions: vec![sid.to_string()],
                pruned: None,
                pruned_at: None,
            },
        );
    }
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "tiered-redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: "fp".to_string(),
        derivation_version: 1,
        provenance_fingerprint: None,
        built_at: "2026-12-11T00:00:00Z".to_string(),
        files,
    };

    // build_plan_with_env must mark ONLY xdg_deleted as pruned, NOT home_sess whose owner root ~/.claude is absent
    let plan = build_plan_with_env(
        &[AGENT_CLAUDE.to_string()],
        &BTreeMap::new(),
        true,
        true,
        Some(&manifest),
        "tiered-redacted",
        "fp",
        1,
        None,
        &env,
    );
    assert!(plan.pruned_paths.contains(&manifest_key(&xdg_deleted)));
    assert!(
        !plan.pruned_paths.contains(&manifest_key(&home_sess)),
        "session under unavailable root ~/.claude must not be marked pruned when XDG root exists"
    );

    // compute_gaps_with_env must classify home_sess as SourceUnavailable and xdg_deleted as SourcePruned
    let gaps = compute_gaps_with_env(&out_dir, &BTreeMap::new(), Some(&manifest), &env).unwrap();
    let home_gap = gaps
        .items
        .iter()
        .find(|g| g.source_key == manifest_key(&home_sess))
        .expect("home_sess gap");
    let xdg_del_gap = gaps
        .items
        .iter()
        .find(|g| g.source_key == manifest_key(&xdg_deleted))
        .expect("xdg_deleted gap");
    assert_eq!(home_gap.state, GapState::SourceUnavailable);
    assert_eq!(xdg_del_gap.state, GapState::SourcePruned);
}

#[test]
fn discovery_normalizes_missing_dotdot_missing_configured_root_and_outside_root_gaps() {
    let tmp = tempdir().unwrap();
    let base = tmp.path().join("workspace");
    let claude_root = base.join(".claude");
    std::fs::create_dir_all(&claude_root).unwrap();

    // 1. Non-existent intermediate dir followed by `..` must still match `claude_root`.
    let dotdot_child = base
        .join("missing_sub")
        .join("..")
        .join(".claude")
        .join("projects")
        .join("a.jsonl");
    assert!(
        path_is_within(&dotdot_child, &claude_root, HostPlatform::Linux),
        "expected {} to be within {}",
        dotdot_child.display(),
        claude_root.display()
    );
    // Drive-relative Windows `..` must never be dropped against `Prefix`.
    assert!(
        !path_is_within(
            Path::new(r"C:..\foo"),
            Path::new(r"C:\foo"),
            HostPlatform::Windows
        ),
        "drive-relative C:..\\foo must not match C:\\foo"
    );
    #[cfg(unix)]
    {
        let store_sub = tmp.path().join("store").join("sub");
        let link_base = tmp.path().join("link_base");
        std::fs::create_dir_all(&store_sub).unwrap();
        std::fs::create_dir_all(&link_base).unwrap();
        std::os::unix::fs::symlink(&store_sub, link_base.join("link")).unwrap();
        let sym_cand = link_base
            .join("link")
            .join("..")
            .join("offline")
            .join("a.jsonl");
        assert!(path_is_within(
            &sym_cand,
            &tmp.path().join("store"),
            HostPlatform::Linux
        ));
        assert!(!path_is_within(&sym_cand, &link_base, HostPlatform::Linux));
    }
    let cwd_abs_child = std::env::current_dir()
        .unwrap()
        .join("nonexistent_rel_root")
        .join("sub")
        .join("a.jsonl");
    assert!(
        path_is_within(
            &cwd_abs_child,
            Path::new("nonexistent_rel_root"),
            HostEnv::from_system().platform,
        ),
        "plain relative missing root should anchor to current_dir()"
    );

    // 2. Missing explicit configured root must be treated as unavailable (not pruned).
    let out_dir = tmp.path().join("out");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&out_dir).unwrap();
    let env = HostEnv::synthetic(HostPlatform::Linux, &home, BTreeMap::new());

    let missing_cfg_root = tmp.path().join("unmounted_cfg_root");
    let missing_cfg_sess = missing_cfg_root.join("projects/repo/cfg.jsonl");
    let outside_live = tmp.path().join("external/outside.jsonl");
    touch_file(&outside_live, "{}\n");

    let mut files = BTreeMap::new();
    for (p, sid) in [(&missing_cfg_sess, "s-cfg"), (&outside_live, "s-out")] {
        files.insert(
            manifest_key(p),
            FileEntry {
                dep_token: None,
                agent: AGENT_CLAUDE.to_string(),
                size: 3,
                mtime_ns: 1,
                sessions: vec![sid.to_string()],
                pruned: None,
                pruned_at: None,
            },
        );
    }
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: "tiered-redacted".to_string(),
        redaction_mode: "full".to_string(),
        schema_fingerprint: "fp".to_string(),
        derivation_version: 1,
        provenance_fingerprint: None,
        built_at: "2026-12-11T00:00:00Z".to_string(),
        files,
    };

    let mut explicit_roots = BTreeMap::new();
    explicit_roots.insert(AGENT_CLAUDE.to_string(), missing_cfg_root);
    let cfg_plan = build_plan_with_env(
        &[AGENT_CLAUDE.to_string()],
        &explicit_roots,
        true,
        true,
        Some(&manifest),
        "tiered-redacted",
        "fp",
        1,
        None,
        &env,
    );
    assert!(
        !cfg_plan
            .pruned_paths
            .contains(&manifest_key(&missing_cfg_sess)),
        "missing configured root must retain its entries instead of pruning them"
    );

    // 3. Outside-root transcript must not bypass missing-root availability checks.
    let gaps = compute_gaps_with_env(&out_dir, &BTreeMap::new(), Some(&manifest), &env).unwrap();
    let out_gap = gaps
        .items
        .iter()
        .find(|g| g.source_key == manifest_key(&outside_live))
        .expect("outside_live gap");
    assert_eq!(out_gap.state, GapState::SourceUnavailable);
}

#[test]
fn detects_five_new_ide_and_cli_harnesses_across_platforms_and_env_overrides() {
    use agent_graph_core::adapters::{
        AGENT_AIDER, AGENT_CLINE, AGENT_VSCODE_COPILOT, AGENT_WINDSURF, AGENT_ZED,
    };

    let tmp = tempdir().unwrap();

    // 1. Linux XDG + ~/.codeium/windsurf + ~/.aider
    let linux_home = tmp.path().join("linux_home");
    let xdg_cfg = tmp.path().join("xdg_cfg");
    let xdg_data = tmp.path().join("xdg_data");
    touch_file(
        &xdg_cfg.join("Code/User/workspaceStorage/w1/chatSessions/chat1.json"),
        "{}",
    );
    touch_file(
        &xdg_cfg.join(
            "Code/User/globalStorage/saoudrizwan.claude-dev/tasks/t1/api_conversation_history.json",
        ),
        "[]",
    );
    touch_file(&linux_home.join(".codeium/windsurf/cascade/c1.json"), "{}");
    touch_file(
        &linux_home.join(".aider/.aider.chat.history.md"),
        "# aider chat started at 2026-12-08 09:00:00\n#### hi\n",
    );
    touch_file(&xdg_data.join("zed/threads/threads.db"), "sqlite");
    let mut linux_vars = BTreeMap::new();
    linux_vars.insert("XDG_CONFIG_HOME".to_string(), xdg_cfg.display().to_string());
    linux_vars.insert("XDG_DATA_HOME".to_string(), xdg_data.display().to_string());
    let linux_env = HostEnv::synthetic(HostPlatform::Linux, &linux_home, linux_vars);

    for agent in [
        AGENT_VSCODE_COPILOT,
        AGENT_CLINE,
        AGENT_WINDSURF,
        AGENT_AIDER,
        AGENT_ZED,
    ] {
        let files = iter_agent_files_with_env(agent, &linux_env, None);
        assert_eq!(files.len(), 1, "linux agent={agent}: {files:?}");
    }

    // 2. macOS Library/Application Support roots
    let mac_home = tmp.path().join("mac_home");
    let app_sup = mac_home.join("Library/Application Support");
    touch_file(
        &app_sup.join("Code/User/workspaceStorage/w2/chatSessions/chat2.json"),
        "{}",
    );
    touch_file(
        &app_sup.join("Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks/t2/api_conversation_history.json"),
        "[]",
    );
    touch_file(&app_sup.join("Windsurf/cascade/c2.json"), "{}");
    touch_file(&app_sup.join("Zed/threads/t_mac.zed.json"), "{}");
    let mac_env = HostEnv::synthetic(HostPlatform::MacOs, &mac_home, BTreeMap::new());
    for agent in [AGENT_VSCODE_COPILOT, AGENT_CLINE, AGENT_WINDSURF, AGENT_ZED] {
        assert_eq!(
            iter_agent_files_with_env(agent, &mac_env, None).len(),
            1,
            "macos agent={agent}"
        );
    }

    // 3. Windows %APPDATA%/%LOCALAPPDATA% + env overrides
    let win_home = tmp.path().join("win_home");
    let roaming = tmp.path().join("win_roaming");
    let local = tmp.path().join("win_local");
    let aider_custom = tmp.path().join("aider_custom.md");
    touch_file(
        &roaming.join("Code/User/workspaceStorage/w3/chatSessions/chat3.json"),
        "{}",
    );
    touch_file(
        &roaming.join(
            "Code/User/globalStorage/kilocode.kilo-code/tasks/t3/api_conversation_history.json",
        ),
        "[]",
    );
    touch_file(&roaming.join("Windsurf/cascade/c3.json"), "{}");
    touch_file(&local.join("Zed/threads/threads.db"), "sqlite");
    touch_file(
        &aider_custom,
        "# aider chat started at 2026-12-08 09:00:00\n#### ping\n",
    );
    let mut win_vars = BTreeMap::new();
    win_vars.insert("APPDATA".to_string(), roaming.display().to_string());
    win_vars.insert("LOCALAPPDATA".to_string(), local.display().to_string());
    win_vars.insert(
        "AIDER_CHAT_HISTORY_FILE".to_string(),
        aider_custom.display().to_string(),
    );
    let win_env = HostEnv::synthetic(HostPlatform::Windows, &win_home, win_vars);
    for agent in [
        AGENT_VSCODE_COPILOT,
        AGENT_CLINE,
        AGENT_WINDSURF,
        AGENT_AIDER,
        AGENT_ZED,
    ] {
        assert_eq!(
            iter_agent_files_with_env(agent, &win_env, None).len(),
            1,
            "windows agent={agent}"
        );
    }
}
