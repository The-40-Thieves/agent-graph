use agent_graph_core::adapters::{
    AGENT_ANTIGRAVITY, AGENT_CLAUDE, AGENT_CLAUDE_DESKTOP, AGENT_CODEX, AGENT_COPILOT,
    AGENT_CURSOR, AGENT_GEMINI_CLI, AGENT_JUNIE, AGENT_MUSE, AGENT_OPENCODE, ALL_AGENTS,
};
use agent_graph_core::discovery::{
    HostEnv, HostPlatform, RootSource, candidate_roots, discover_all_vendors, discover_vendor,
    has_any_existing_root, iter_agent_files_with_env, resolve_default_root,
};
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
    touch_file(
        &home.join(".claude/projects/demo/s1.jsonl"),
        "{}\n",
    );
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
    touch_file(
        &roaming.join("JetBrains/Junie/sessions/j1.jsonl"),
        "{}\n",
    );

    let env = HostEnv::synthetic(HostPlatform::Windows, &home, vars);

    let cd_files = iter_agent_files_with_env(AGENT_CLAUDE_DESKTOP, &env, None);
    assert_eq!(cd_files.len(), 2, "expected roaming + MSIX sessions: {cd_files:?}");
    let cd_disc = discover_vendor(AGENT_CLAUDE_DESKTOP, &env, None);
    assert!(cd_disc.detected);
    assert!(cd_disc
        .probed
        .iter()
        .any(|r| r.source == RootSource::WindowsRoamingAppData && r.file_count == 1));
    assert!(cd_disc
        .probed
        .iter()
        .any(|r| r.source == RootSource::WindowsMsixPackage && r.file_count == 1));

    assert_eq!(iter_agent_files_with_env(AGENT_CLAUDE, &env, None).len(), 1);
    assert_eq!(iter_agent_files_with_env(AGENT_OPENCODE, &env, None).len(), 1);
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
    vars.insert("XDG_STATE_HOME".to_string(), xdg_state.display().to_string());

    touch_file(&xdg_cfg.join("claude/projects/p1/s1.jsonl"), "{}\n");
    touch_file(
        &xdg_cfg.join("Claude/claude-code-sessions/local_xdg.json"),
        r#"{"sessionId":"xdg"}"#,
    );
    touch_file(
        &home.join(".var/app/com.anthropic.Claude/config/Claude/claude-code-sessions/local_flatpak.json"),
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
    assert_eq!(iter_agent_files_with_env(AGENT_OPENCODE, &env, None).len(), 1);
    assert_eq!(iter_agent_files_with_env(AGENT_COPILOT, &env, None).len(), 1);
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
    touch_file(&explicit_claude.join("projects/explicit/s_only.jsonl"), "{}\n");
    touch_file(
        &custom_codex.join("sessions/2026/12/11/rollout-cx.jsonl"),
        "{}\n",
    );
    touch_file(
        &custom_gemini.join("antigravity/brain/b1/.system_generated/logs/transcript.jsonl"),
        "{}\n",
    );
    touch_file(
        &custom_gemini.join("tmp/proj/chats/session-1.json"),
        "{}\n",
    );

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
    vars.insert("GEMINI_HOME".to_string(), custom_gemini.display().to_string());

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
