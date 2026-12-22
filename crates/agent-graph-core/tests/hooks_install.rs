use agent_graph_core::hooks_install::{
    HooksEnv, HooksInstallOptions, HooksUninstallOptions, TargetOs, hooks_status, install_hooks,
    uninstall_hooks,
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn test_env(root: &std::path::Path, os: TargetOs) -> HooksEnv {
    let home = root.join("home");
    let out_dir = root.join("out");
    let claude_settings_path = home.join(".claude").join("settings.json");
    let bin_name = match os {
        TargetOs::Windows => "agent-graph.exe",
        TargetOs::Linux | TargetOs::Macos => "agent-graph",
    };
    HooksEnv {
        os,
        home_dir: home.clone(),
        out_dir,
        claude_settings_path,
        agent_graph_bin: root.join("bin").join(bin_name),
        xdg_config_home: Some(root.join("xdg_cfg")),
        activate_scheduler: false,
    }
}

#[test]
fn claude_install_is_idempotent_preserves_user_hooks_and_uninstalls_cleanly() {
    let tmp = tempdir().unwrap();
    let env = test_env(tmp.path(), TargetOs::Linux);
    std::fs::create_dir_all(env.claude_settings_path.parent().unwrap()).unwrap();

    let initial = json!({
        "model": "claude-sonnet-4-6",
        "permissions": {"allow": ["Read"]},
        "mcpServers": {"local": {"command": "echo"}},
        "hooks": {
            "PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo pre"}]}
            ],
            "SessionStart": [
                {"matcher": "", "hooks": [
                    {"type": "command", "command": "echo user-start"},
                    {"type": "command", "command": "bash /opt/other-tool/hooks/session-start.sh"}
                ]}
            ]
        }
    });
    let initial_raw = serde_json::to_string_pretty(&initial).unwrap();
    std::fs::write(&env.claude_settings_path, &initial_raw).unwrap();

    let opts = HooksInstallOptions {
        install_claude: true,
        install_scheduler: false,
        ..Default::default()
    };

    let rep1 = install_hooks(&env, &opts).unwrap();
    assert!(rep1.claude_settings_updated);
    assert!(rep1.claude_backup_path.is_some());
    assert_eq!(rep1.scripts_written.len(), 3);
    assert!(
        rep1.claude_hooks
            .iter()
            .all(|h| h.installed && h.script_exists)
    );

    // Re-running install must be a no-op with zero duplicate entries.
    let rep2 = install_hooks(&env, &opts).unwrap();
    assert!(!rep2.claude_settings_updated);

    // Mutate settings.json via an unrelated change + re-run install; original `.bak` must NOT be overwritten.
    let bak_path = std::path::PathBuf::from(rep1.claude_backup_path.as_deref().unwrap());
    assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), initial_raw);
    let mut mid: Value =
        serde_json::from_str(&std::fs::read_to_string(&env.claude_settings_path).unwrap()).unwrap();
    mid["extraFlag"] = json!(true);
    std::fs::write(
        &env.claude_settings_path,
        serde_json::to_string(&mid).unwrap(),
    )
    .unwrap();
    let rep3 = install_hooks(&env, &opts).unwrap();
    assert!(rep3.claude_settings_updated);
    assert!(rep3.claude_backup_path.is_none());
    assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), initial_raw);

    let after_install: Value =
        serde_json::from_str(&std::fs::read_to_string(&env.claude_settings_path).unwrap()).unwrap();
    assert_eq!(after_install["model"], json!("claude-sonnet-4-6"));
    assert_eq!(after_install["permissions"], json!({"allow": ["Read"]}));
    assert_eq!(
        after_install["mcpServers"],
        json!({"local": {"command": "echo"}})
    );
    assert_eq!(
        after_install["hooks"]["PreToolUse"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        after_install["hooks"]["SessionStart"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        after_install["hooks"]["SessionStart"][0]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        after_install["hooks"]["PreCompact"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        after_install["hooks"]["SessionEnd"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let st = hooks_status(&env).unwrap();
    assert!(st.claude_settings_exists);
    assert!(
        st.claude_hooks
            .iter()
            .all(|h| h.installed && h.script_exists)
    );

    let un_opts = HooksUninstallOptions {
        uninstall_claude: true,
        uninstall_scheduler: false,
        dry_run: false,
    };
    let un = uninstall_hooks(&env, &un_opts).unwrap();
    assert!(un.claude_settings_updated);
    assert!(un.claude_backup_path.is_none());
    assert_eq!(std::fs::read_to_string(&bak_path).unwrap(), initial_raw);
    assert_eq!(un.files_removed.len(), 3);

    let after_un: Value =
        serde_json::from_str(&std::fs::read_to_string(&env.claude_settings_path).unwrap()).unwrap();
    assert_eq!(after_un["model"], json!("claude-sonnet-4-6"));
    assert_eq!(after_un["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
    assert_eq!(
        after_un["hooks"]["SessionStart"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        after_un["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        json!("echo user-start")
    );
    assert_eq!(
        after_un["hooks"]["SessionStart"][0]["hooks"][1]["command"],
        json!("bash /opt/other-tool/hooks/session-start.sh")
    );
    assert!(after_un["hooks"].get("PreCompact").is_none());
    assert!(after_un["hooks"].get("SessionEnd").is_none());
}

#[test]
fn dry_run_leaves_no_files_and_corrupt_json_is_rejected() {
    let tmp = tempdir().unwrap();
    let env = test_env(tmp.path(), TargetOs::Macos);

    let dry_rep = install_hooks(
        &env,
        &HooksInstallOptions {
            install_claude: true,
            install_scheduler: true,
            interval_minutes: 10,
            nightly_verify: true,
            dry_run: true,
        },
    )
    .unwrap();
    assert!(dry_rep.dry_run);
    assert!(dry_rep.claude_settings_updated);
    assert!(!env.claude_settings_path.exists());
    assert!(!env.hooks_dir().exists());
    assert!(!env.launch_agents_dir().exists());

    // Corrupt user settings.json must fail cleanly without overwriting.
    std::fs::create_dir_all(env.claude_settings_path.parent().unwrap()).unwrap();
    std::fs::write(&env.claude_settings_path, "{ not valid json").unwrap();
    let err = install_hooks(&env, &HooksInstallOptions::default()).unwrap_err();
    assert!(err.to_string().contains("parsing"));
    assert_eq!(
        std::fs::read_to_string(&env.claude_settings_path).unwrap(),
        "{ not valid json"
    );
}

#[test]
fn cross_os_schedulers_generate_and_uninstall_cleanly() {
    let tmp = tempdir().unwrap();

    // 1. Linux systemd --user with special characters in path + nightly verify
    let linux_dir = tmp.path().join("linux test %dir");
    let linux_env = test_env(&linux_dir, TargetOs::Linux);
    let linux_rep = install_hooks(
        &linux_env,
        &HooksInstallOptions {
            install_claude: false,
            install_scheduler: true,
            interval_minutes: 20,
            nightly_verify: true,
            dry_run: false,
        },
    )
    .unwrap();
    let sched = linux_rep.scheduler.unwrap();
    assert_eq!(sched.backend, "systemd_user");
    assert_eq!(sched.files.len(), 4);
    let svc_body = std::fs::read_to_string(
        linux_env
            .systemd_user_dir()
            .join("agent-graph-refresh.service"),
    )
    .unwrap();
    assert!(svc_body.contains("%%dir"));
    let timer_body = std::fs::read_to_string(
        linux_env
            .systemd_user_dir()
            .join("agent-graph-refresh.timer"),
    )
    .unwrap();
    assert!(timer_body.contains("OnUnitActiveSec=20min"));

    let st = hooks_status(&linux_env).unwrap();
    assert!(st.scheduler.installed);
    assert!(st.scheduler.nightly_verify_installed);

    // Reinstalling with nightly_verify=false must remove stale nightly service/timer!
    let linux_rep_no_nightly = install_hooks(
        &linux_env,
        &HooksInstallOptions {
            install_claude: false,
            install_scheduler: true,
            interval_minutes: 20,
            nightly_verify: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(
        !linux_rep_no_nightly
            .scheduler
            .unwrap()
            .nightly_verify_installed
    );
    assert!(
        !linux_env
            .systemd_user_dir()
            .join("agent-graph-nightly-verify.service")
            .exists()
    );
    assert!(
        !linux_env
            .systemd_user_dir()
            .join("agent-graph-nightly-verify.timer")
            .exists()
    );
    assert!(
        !hooks_status(&linux_env)
            .unwrap()
            .scheduler
            .nightly_verify_installed
    );

    let un_linux = uninstall_hooks(
        &linux_env,
        &HooksUninstallOptions {
            uninstall_claude: false,
            uninstall_scheduler: true,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(un_linux.scheduler_removed);
    assert_eq!(un_linux.files_removed.len(), 2);

    // 2. macOS launchd with XML-sensitive '&' in path + nightly verify
    let mac_dir = tmp.path().join("mac & test");
    let mac_env = test_env(&mac_dir, TargetOs::Macos);
    let mac_rep = install_hooks(
        &mac_env,
        &HooksInstallOptions {
            install_claude: false,
            install_scheduler: true,
            interval_minutes: 15,
            nightly_verify: true,
            dry_run: false,
        },
    )
    .unwrap();
    let mac_sched = mac_rep.scheduler.unwrap();
    assert_eq!(mac_sched.backend, "launchd");
    assert_eq!(mac_sched.files.len(), 2);
    let plist_body = std::fs::read_to_string(
        mac_env
            .launch_agents_dir()
            .join("com.agent-graph.refresh.plist"),
    )
    .unwrap();
    assert!(plist_body.contains("mac &amp; test"));
    assert!(plist_body.contains("<integer>900</integer>"));

    // Reinstalling macOS without nightly_verify removes the nightly plist cleanly.
    let _ = install_hooks(
        &mac_env,
        &HooksInstallOptions {
            install_claude: false,
            install_scheduler: true,
            interval_minutes: 15,
            nightly_verify: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(
        !mac_env
            .launch_agents_dir()
            .join("com.agent-graph.nightly-verify.plist")
            .exists()
    );
    assert!(
        !hooks_status(&mac_env)
            .unwrap()
            .scheduler
            .nightly_verify_installed
    );

    // 3. Windows Task Scheduler runner + interval bounds checks
    let win_dir = tmp.path().join("win's path");
    let win_env = test_env(&win_dir, TargetOs::Windows);
    assert!(
        install_hooks(
            &win_env,
            &HooksInstallOptions {
                interval_minutes: 0,
                ..Default::default()
            }
        )
        .is_err()
    );
    assert!(
        install_hooks(
            &win_env,
            &HooksInstallOptions {
                interval_minutes: 1441,
                ..Default::default()
            }
        )
        .is_err()
    );

    let win_rep = install_hooks(
        &win_env,
        &HooksInstallOptions {
            install_claude: true,
            install_scheduler: true,
            interval_minutes: 15,
            nightly_verify: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(win_rep.scheduler.unwrap().installed);
    let ps_runner =
        std::fs::read_to_string(win_env.hooks_dir().join("scheduled-refresh.ps1")).unwrap();
    assert!(ps_runner.contains("win''s path"));
}

#[test]
fn scheduler_defaults_to_hourly() {
    assert_eq!(HooksInstallOptions::default().interval_minutes, 60);
}

#[cfg(unix)]
#[test]
fn settings_json_and_its_backup_keep_the_settings_mode() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let opts = HooksInstallOptions {
        install_claude: true,
        install_scheduler: false,
        ..Default::default()
    };

    // An existing 0600 settings.json stays 0600, and so does the backup taken of it.
    let tmp = tempdir().unwrap();
    let env = test_env(tmp.path(), TargetOs::Linux);
    let settings = &env.claude_settings_path;
    std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
    std::fs::write(settings, r#"{"env": {"API_TOKEN": "x"}}"#).unwrap();
    std::fs::set_permissions(settings, std::fs::Permissions::from_mode(0o600)).unwrap();
    let rep = install_hooks(&env, &opts).unwrap();
    let backup = std::path::PathBuf::from(rep.claude_backup_path.unwrap());
    assert_eq!(mode(settings), 0o600);
    assert_eq!(mode(&backup), 0o600);

    // A 0644 backup an earlier release left beside it is narrowed on the next rewrite.
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o644)).unwrap();
    let un = uninstall_hooks(
        &env,
        &HooksUninstallOptions {
            uninstall_claude: true,
            uninstall_scheduler: false,
            dry_run: false,
        },
    )
    .unwrap();
    assert!(un.claude_settings_updated);
    assert_eq!(mode(settings), 0o600);
    assert_eq!(mode(&backup), 0o600);

    // A 0640 settings.json keeps its group read; a new one is owner-only.
    std::fs::set_permissions(settings, std::fs::Permissions::from_mode(0o640)).unwrap();
    install_hooks(&env, &opts).unwrap();
    assert_eq!(mode(settings), 0o640);

    let fresh = tempdir().unwrap();
    let fresh_env = test_env(fresh.path(), TargetOs::Linux);
    install_hooks(&fresh_env, &opts).unwrap();
    assert_eq!(mode(&fresh_env.claude_settings_path), 0o600);
}
