use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{
    AnchorConfig, GIT_NOTES_REF, GitNotePayload, anchor_repo_commits,
};
use agent_graph_core::git_hooks::{
    NoteSignatureStatus, VerifyPrOptions, blame_file, handle_post_commit, handle_post_rewrite,
    install_git_hooks, load_or_create_signing_key, uninstall_git_hooks, verify_pr_range,
};
use agent_graph_core::host::{Ed25519Signer, ProvenanceSigner};
use agent_graph_core::model::{Emit, FileTouchRow, SessionRow, StepRow, ToolCallRow};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::store::load_full;
use chrono::DateTime;
use std::path::Path;
use std::process::Command;
use tempfile::tempdir;

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_with_message(repo: &Path, msg: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["commit", "-m", msg])
        .output()
        .expect("git commit should run");
    assert!(
        out.status.success(),
        "git commit failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    git(repo, &["rev-parse", "HEAD"])
}

fn build_session_edit_emit(
    repo_str: &str,
    session_id: &str,
    file_rel: &str,
    prompt_text: &str,
    agent_snippet: &str,
    commit_dt: chrono::NaiveDateTime,
) -> Emit {
    let repo_key = path_key(repo_str);
    let file_abs = format!("{repo_str}/{file_rel}");
    let edit_payload = serde_json::json!({
        "file_path": file_abs,
        "new_string": agent_snippet
    })
    .to_string();

    Emit {
        sessions: vec![SessionRow {
            session_id: session_id.to_string(),
            thread_id: None,
            agent: AGENT_CLAUDE.to_string(),
            source_path: format!("/tmp/{session_id}.jsonl"),
            title: Some(format!("Task {session_id}")),
            started_at: Some(commit_dt - chrono::Duration::seconds(40)),
            ended_at: Some(commit_dt),
            project: Some(repo_str.to_string()),
            project_key: Some(repo_key),
            git_branch: Some("main".to_string()),
            model: Some("claude-sonnet-4-5".to_string()),
            parent_session_id: None,
            is_subagent: false,
            n_steps: 2,
            n_tool_calls: 1,
            cli_version: None,
            source_pruned: false,
            source_id: Some("local-dev".to_string()),
            source_kind: Some("local".to_string()),
            workspace_original: None,
        }],
        steps: vec![
            StepRow {
                model: None,
                step_id: format!("st-{session_id}-user"),
                session_id: session_id.to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 0,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "user".to_string(),
                kind: "message".to_string(),
                ts: Some(commit_dt - chrono::Duration::seconds(35)),
                text_len: prompt_text.len() as i64,
                text: Some(prompt_text.to_string()),
                usage: None,
            },
            StepRow {
                model: None,
                step_id: format!("st-{session_id}-asst"),
                session_id: session_id.to_string(),
                agent: AGENT_CLAUDE.to_string(),
                seq: 1,
                prev_step_id: None,
                native_id: None,
                replay: false,
                role: "assistant".to_string(),
                kind: "message".to_string(),
                ts: Some(commit_dt),
                text_len: "Applied requested change.".len() as i64,
                text: Some("Applied requested change.".to_string()),
                usage: None,
            },
        ],
        tool_calls: vec![ToolCallRow {
            call_id: format!("tc-{session_id}-1"),
            native_call_id: None,
            step_id: format!("st-{session_id}-asst"),
            session_id: session_id.to_string(),
            agent: AGENT_CLAUDE.to_string(),
            tool_class: "edit".to_string(),
            raw_tool: "Edit".to_string(),
            ts: Some(commit_dt),
            ok: Some(true),
            nested: false,
            arg_digest: None,
            arg_preview: Some(edit_payload),
        }],
        file_touches: vec![FileTouchRow {
            call_id: Some(format!("tc-{session_id}-1")),
            step_id: Some(format!("st-{session_id}-asst")),
            session_id: session_id.to_string(),
            agent: AGENT_CLAUDE.to_string(),
            path: file_abs.clone(),
            path_key: path_key(&file_abs),
            op: "edit".to_string(),
            collection_method: "tool_arg".to_string(),
            fidelity: "observed".to_string(),
            ts: Some(commit_dt),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn seed_session_for_edit(
    db_path: &Path,
    repo_str: &str,
    session_id: &str,
    file_rel: &str,
    prompt_text: &str,
    agent_snippet: &str,
    commit_dt: chrono::NaiveDateTime,
) {
    let emit = build_session_edit_emit(
        repo_str,
        session_id,
        file_rel,
        prompt_text,
        agent_snippet,
        commit_dt,
    );
    load_full(db_path, &[emit], false).unwrap();
}

#[test]
fn install_and_uninstall_git_hooks_preserve_existing_custom_lines() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    git(&repo_dir, &["init"]);
    let hooks_dir = Path::new(&git(&repo_dir, &["rev-parse", "--git-path", "hooks"])).to_path_buf();
    let hooks_abs = if hooks_dir.is_absolute() {
        hooks_dir
    } else {
        repo_dir.join(hooks_dir)
    };
    std::fs::create_dir_all(&hooks_abs).unwrap();
    let custom_line = "echo custom-existing-hook";
    let post_commit_path = hooks_abs.join("post-commit");
    std::fs::write(
        &post_commit_path,
        format!("#!/usr/bin/env sh\n{custom_line}\n"),
    )
    .unwrap();

    let inst1 = install_git_hooks(&repo_dir, Some(&out_dir), None, true).unwrap();
    assert_eq!(inst1.installed_hooks, vec!["post-commit", "post-rewrite"]);
    assert!(inst1.signed);

    // Idempotent second install should not duplicate sentinel blocks
    let _inst2 = install_git_hooks(&repo_dir, Some(&out_dir), None, true).unwrap();
    let after_install = std::fs::read_to_string(&post_commit_path).unwrap();
    assert!(after_install.contains(custom_line));
    assert_eq!(
        after_install.matches("# >>> agent-graph hook >>>").count(),
        1
    );
    assert!(after_install.contains("git-hooks post-commit"));
    assert!(after_install.contains("--sign"));

    let uninst = uninstall_git_hooks(&repo_dir).unwrap();
    assert_eq!(uninst.removed_hooks, vec!["post-commit", "post-rewrite"]);
    let after_uninstall = std::fs::read_to_string(&post_commit_path).unwrap();
    assert!(after_uninstall.contains(custom_line));
    assert!(!after_uninstall.contains("# >>> agent-graph hook >>>"));
}

#[test]
fn post_commit_blame_and_verify_pr_enforce_signatures_and_protected_paths() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/billing")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let billing_file = repo_dir.join("src/billing/calc.rs");
    std::fs::write(&billing_file, "pub fn base_fee() -> i64 { 100 }\n").unwrap();
    git(&repo_dir, &["add", "src/billing/calc.rs"]);
    let base_sha = commit_with_message(&repo_dir, "chore: baseline billing");

    let agent_line_1 = "pub fn apply_tax(amount: i64, bps: i64) -> i64 {";
    let agent_line_2 = "    amount + (amount * bps) / 10_000";
    let human_line = "pub fn human_currency_tag() -> &'static str { \"USD\" }";
    std::fs::write(
        &billing_file,
        format!(
            "pub fn base_fee() -> i64 {{ 100 }}\n{agent_line_1}\n{agent_line_2}\n}}\n{human_line}\n"
        ),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/calc.rs"]);
    let feat_sha = commit_with_message(&repo_dir, "feat(billing): add tax helper");

    let canon_repo = std::fs::canonicalize(&repo_dir).unwrap();
    let repo_str =
        normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let feat_ts =
        DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &feat_sha]))
            .unwrap()
            .naive_utc();

    let db_path = out_dir.join("agentgraph.duckdb");
    seed_session_for_edit(
        &db_path,
        &repo_str,
        "sess-billing-1",
        "src/billing/calc.rs",
        "Add apply_tax helper using basis points",
        &format!("{agent_line_1}\n{agent_line_2}"),
        feat_ts,
    );

    let post_rep = handle_post_commit(&repo_dir, &db_path, &out_dir, Some("HEAD"), true).unwrap();
    assert_eq!(post_rep.commit_sha, feat_sha);
    assert_eq!(post_rep.sessions_matched, 1);
    assert_eq!(post_rep.agent_lines, 2);
    assert!(post_rep.human_lines >= 2);
    assert!(post_rep.signed);
    assert!(post_rep.note_written);

    let signer = load_or_create_signing_key(&out_dir).unwrap();
    let pubkey_b64 = signer.public_key_b64();

    // Blame full file
    let blame = blame_file(
        &repo_dir,
        "src/billing/calc.rs",
        None,
        None,
        Some(&db_path),
        std::slice::from_ref(&pubkey_b64),
    )
    .unwrap();
    assert_eq!(blame.total_lines, 5);
    assert_eq!(blame.agent_lines, 2);
    assert_eq!(blame.human_lines, 3);
    assert_eq!(blame.unknown_lines, 0);

    assert_eq!(blame.lines[0].author_kind, "human");
    assert_eq!(
        blame.lines[0].signature_status,
        NoteSignatureStatus::Unsigned
    );
    assert_eq!(blame.lines[1].author_kind, "agent");
    assert_eq!(blame.lines[1].session_id.as_deref(), Some("sess-billing-1"));
    assert_eq!(blame.lines[1].model.as_deref(), Some("claude-sonnet-4-5"));
    assert!(
        blame.lines[1]
            .prompt_preview
            .as_deref()
            .unwrap_or_default()
            .contains("apply_tax")
    );
    assert_eq!(
        blame.lines[1].signature_status,
        NoteSignatureStatus::Verified
    );
    assert_eq!(blame.lines[4].author_kind, "human");
    assert_eq!(
        blame.lines[4].signature_status,
        NoteSignatureStatus::Verified
    );

    // Blame line slice (lines 2..3)
    let sliced = blame_file(
        &repo_dir,
        "src/billing/calc.rs",
        Some(2),
        Some(3),
        None,
        std::slice::from_ref(&pubkey_b64),
    )
    .unwrap();
    assert_eq!(sliced.lines.len(), 2);
    assert!(sliced.lines.iter().all(|l| l.author_kind == "agent"));

    // verify-pr passes with matching key & protected glob
    let pass_rep = verify_pr_range(
        &repo_dir,
        &base_sha,
        &feat_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey_b64.clone()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: true,
        },
    )
    .unwrap();
    assert!(
        pass_rep.passed,
        "violations: {:?}",
        pass_rep.policy_violations
    );
    assert_eq!(pass_rep.verified_commits, 1);
    assert_eq!(pass_rep.agent_lines, 2);

    // Untrusted key check rejects the commit
    let other_signer = Ed25519Signer::from_seed_bytes("other", [7u8; 32]);
    let untrusted_rep = verify_pr_range(
        &repo_dir,
        &base_sha,
        &feat_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![other_signer.public_key_b64()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!untrusted_rep.passed);
    assert_eq!(untrusted_rep.untrusted_keys, 1);

    // With no trusted keys, a validly signed note proves nothing: the note can carry any key.
    let no_keys_rep = verify_pr_range(
        &repo_dir,
        &base_sha,
        &feat_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: Vec::new(),
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!no_keys_rep.passed);
    assert_eq!(no_keys_rep.verified_commits, 0);
    assert_eq!(no_keys_rep.untrusted_keys, 1);
    let no_keys_blame =
        blame_file(&repo_dir, "src/billing/calc.rs", None, None, None, &[]).unwrap();
    assert_eq!(
        no_keys_blame.lines[1].signature_status,
        NoteSignatureStatus::UntrustedKey
    );

    // Tamper with note JSON -> verify-pr catches InvalidSignature
    let note_raw = git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &feat_sha],
    );
    let mut payload: GitNotePayload = serde_json::from_str(&note_raw).unwrap();
    payload.sessions[0].agent_lines = 999;
    let tampered_path = tmp.path().join("tampered_note.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_string_pretty(&payload).unwrap(),
    )
    .unwrap();
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &tampered_path.display().to_string(),
            &feat_sha,
        ],
    );
    let tampered_rep = verify_pr_range(
        &repo_dir,
        &base_sha,
        &feat_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey_b64.clone()],
            require_signed_paths: vec![],
            strict: false,
        },
    )
    .unwrap();
    assert!(!tampered_rep.passed);
    assert_eq!(tampered_rep.invalid_signatures, 1);

    // Restore valid note, then add an unsigned commit touching protected path -> fails policy
    handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&feat_sha), true).unwrap();
    std::fs::write(
        &billing_file,
        format!(
            "pub fn base_fee() -> i64 {{ 100 }}\n{agent_line_1}\n{agent_line_2}\n}}\n{human_line}\npub fn unsigned_edit() -> i64 {{ 0 }}\n"
        ),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/calc.rs"]);
    let unsigned_sha = commit_with_message(&repo_dir, "chore: unsigned billing tweak");
    let prot_fail = verify_pr_range(
        &repo_dir,
        &base_sha,
        &unsigned_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey_b64.clone()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!prot_fail.passed);
    assert_eq!(prot_fail.unsigned_commits, 1);
    assert!(
        prot_fail
            .policy_violations
            .iter()
            .any(|v| v.contains("src/billing/calc.rs"))
    );

    // Copy validly signed note from feat_sha onto unsigned_sha -> cross-commit replay must fail!
    let valid_feat_note = git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &feat_sha],
    );
    let replay_note_path = tmp.path().join("replay_note.json");
    std::fs::write(&replay_note_path, valid_feat_note).unwrap();
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &replay_note_path.display().to_string(),
            &unsigned_sha,
        ],
    );
    let replay_rep = verify_pr_range(
        &repo_dir,
        &feat_sha,
        &unsigned_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey_b64],
            require_signed_paths: vec![],
            strict: false,
        },
    )
    .unwrap();
    assert!(!replay_rep.passed);
    assert_eq!(replay_rep.invalid_signatures, 1);
}

#[test]
fn post_rewrite_carries_and_merges_attribution_across_amend_and_squash() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let mod_a = repo_dir.join("src/a.rs");
    let mod_b = repo_dir.join("src/b.rs");
    std::fs::write(&mod_a, "// a header\n").unwrap();
    std::fs::write(&mod_b, "// b header\n").unwrap();
    git(&repo_dir, &["add", "src/a.rs", "src/b.rs"]);
    let base_sha = commit_with_message(&repo_dir, "chore: base");

    let canon_repo = std::fs::canonicalize(&repo_dir).unwrap();
    let repo_str =
        normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");

    // Commit 1 attributed to sess-a
    let line_a = "pub fn from_agent_a() -> i32 { 1 }";
    std::fs::write(&mod_a, format!("// a header\n{line_a}\n")).unwrap();
    git(&repo_dir, &["add", "src/a.rs"]);
    let sha_a = commit_with_message(&repo_dir, "feat: add a");
    let dt_a =
        DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &sha_a]))
            .unwrap()
            .naive_utc();
    seed_session_for_edit(
        &db_path,
        &repo_str,
        "sess-a",
        "src/a.rs",
        "Add helper in a.rs",
        line_a,
        dt_a,
    );
    handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&sha_a), true).unwrap();

    // Commit 2 attributed to sess-b
    let line_b = "pub fn from_agent_b() -> i32 { 2 }";
    std::fs::write(&mod_b, format!("// b header\n{line_b}\n")).unwrap();
    git(&repo_dir, &["add", "src/b.rs"]);
    let sha_b = commit_with_message(&repo_dir, "feat: add b");
    let dt_b =
        DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &sha_b]))
            .unwrap()
            .naive_utc();
    seed_session_for_edit(
        &db_path,
        &repo_str,
        "sess-b",
        "src/b.rs",
        "Add helper in b.rs",
        line_b,
        dt_b,
    );
    handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&sha_b), true).unwrap();

    // Test amend carry on sha_b (prepend a comment line so line_b shifts down by 1!)
    std::fs::write(
        &mod_b,
        format!("// shifted header\n// b header\n{line_b}\n"),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/b.rs"]);
    git(&repo_dir, &["commit", "--amend", "--no-edit"]);
    let amended_b = git(&repo_dir, &["rev-parse", "HEAD"]);
    let amend_rep = handle_post_rewrite(
        &repo_dir,
        &[(sha_b.clone(), amended_b.clone())],
        Some(&out_dir),
        true,
    )
    .unwrap();
    assert_eq!(amend_rep.target_commits_updated, 1);

    let signer = load_or_create_signing_key(&out_dir).unwrap();
    let blame_amended = blame_file(
        &repo_dir,
        "src/b.rs",
        None,
        None,
        None,
        std::slice::from_ref(&signer.public_key_b64()),
    )
    .unwrap();
    assert_eq!(blame_amended.lines[2].author_kind, "agent");
    assert_eq!(blame_amended.lines[2].session_id.as_deref(), Some("sess-b"));
    assert_eq!(
        blame_amended.lines[2].signature_status,
        NoteSignatureStatus::Verified
    );

    // Now simulate many-to-one squash of (sha_a + amended_b) into one commit
    git(&repo_dir, &["reset", "--soft", &base_sha]);
    let squashed = commit_with_message(&repo_dir, "feat: squashed a + b");
    let squash_rep = handle_post_rewrite(
        &repo_dir,
        &[
            (sha_a.clone(), squashed.clone()),
            (amended_b.clone(), squashed.clone()),
        ],
        Some(&out_dir),
        true,
    )
    .unwrap();
    assert_eq!(squash_rep.target_commits_updated, 1);
    assert_eq!(squash_rep.sessions_carried, 2);

    let note_raw = git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &squashed],
    );
    let note: GitNotePayload = serde_json::from_str(&note_raw).unwrap();
    assert_eq!(note.sessions.len(), 2);
    assert!(note.rewrite_from.contains(&sha_a));
    assert!(note.rewrite_from.contains(&amended_b));

    let verify = verify_pr_range(
        &repo_dir,
        &base_sha,
        &squashed,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![signer.public_key_b64()],
            require_signed_paths: vec!["src/**".to_string()],
            strict: true,
        },
    )
    .unwrap();
    assert!(verify.passed, "violations: {:?}", verify.policy_violations);
    assert_eq!(verify.verified_commits, 1);
}

#[test]
fn review_regressions_unclosed_hook_plus_plus_lines_zero_hit_utf8_merge_root_and_anchor_preserve() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/billing")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    // 1. Missing HOOK_END_MARK keeps user commands below HOOK_START_MARK intact.
    let hooks_dir_raw =
        Path::new(&git(&repo_dir, &["rev-parse", "--git-path", "hooks"])).to_path_buf();
    let hooks_abs = if hooks_dir_raw.is_absolute() {
        hooks_dir_raw
    } else {
        repo_dir.join(hooks_dir_raw)
    };
    std::fs::create_dir_all(&hooks_abs).unwrap();
    let post_commit_path = hooks_abs.join("post-commit");
    std::fs::write(
        &post_commit_path,
        "#!/usr/bin/env sh\n# >>> agent-graph hook >>>\necho user-line-after-broken-marker\n",
    )
    .unwrap();
    install_git_hooks(&repo_dir, Some(&out_dir), None, false).unwrap();
    let installed_hook = std::fs::read_to_string(&post_commit_path).unwrap();
    assert!(installed_hook.contains("user-line-after-broken-marker"));
    uninstall_git_hooks(&repo_dir).unwrap();
    let uninstalled_hook = std::fs::read_to_string(&post_commit_path).unwrap();
    assert!(uninstalled_hook.contains("user-line-after-broken-marker"));
    assert!(!uninstalled_hook.contains("git-hooks post-commit"));

    // 2. Added lines starting with `++` (like `++counter;`) are not dropped & don't shift line numbers.
    // Also test a second overlapping zero-hit candidate session gets human_lines == 0 (not total_human).
    let cpp_file = repo_dir.join("src/billing/core.rs");
    std::fs::write(&cpp_file, "// base\n").unwrap();
    git(&repo_dir, &["add", "src/billing/core.rs"]);
    let base_sha = commit_with_message(&repo_dir, "chore: base");

    let plus_plus_line = "++counter;";
    let after_plus_line = "pub fn after_plus() -> i32 { 7 }";
    let manual_line = "pub fn manual_top() -> i32 { 0 }";
    std::fs::write(
        &cpp_file,
        format!("// base\n{manual_line}\n{plus_plus_line}\n{after_plus_line}\n"),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/core.rs"]);
    let pp_sha = commit_with_message(&repo_dir, "feat: add ++counter line");

    let canon_repo = std::fs::canonicalize(&repo_dir).unwrap();
    let repo_str =
        normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let pp_dt =
        DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &pp_sha]))
            .unwrap()
            .naive_utc();
    let db_path = out_dir.join("agentgraph.duckdb");
    let emit_pp = build_session_edit_emit(
        &repo_str,
        "sess-plusplus",
        "src/billing/core.rs",
        "Add counter bump and helper",
        &format!("{plus_plus_line}\n{after_plus_line}"),
        pp_dt,
    );
    // Zero-hit overlapping session that touched core.rs with non-matching snippet:
    let emit_zero = build_session_edit_emit(
        &repo_str,
        "sess-zero-hit",
        "src/billing/core.rs",
        "Other check",
        "completely_absent_token_xyz()",
        pp_dt,
    );
    load_full(&db_path, &[emit_pp, emit_zero], false).unwrap();
    handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&pp_sha), true).unwrap();

    let signer = load_or_create_signing_key(&out_dir).unwrap();
    let pubkey = signer.public_key_b64();
    let blame_pp = blame_file(
        &repo_dir,
        "src/billing/core.rs",
        None,
        None,
        None,
        std::slice::from_ref(&pubkey),
    )
    .unwrap();
    assert_eq!(blame_pp.lines[1].author_kind, "human");
    assert_eq!(blame_pp.lines[2].text, plus_plus_line);
    assert_eq!(blame_pp.lines[2].author_kind, "agent");
    assert_eq!(blame_pp.lines[3].text, after_plus_line);
    assert_eq!(blame_pp.lines[3].author_kind, "agent");

    let pp_note: GitNotePayload = serde_json::from_str(&git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &pp_sha],
    ))
    .unwrap();
    let zero_hit = pp_note
        .sessions
        .iter()
        .find(|s| s.session_id == "sess-zero-hit")
        .expect("overlapping zero-hit session recorded");
    assert_eq!(zero_hit.human_lines, 0);

    // 3. `anchor --write-notes` must preserve signed notes and unparseable raw notes.
    let pp_raw_before = git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &pp_sha],
    );
    anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir.clone()],
            limit_commits: 50,
            write_notes: true,
        },
    )
    .unwrap();
    let pp_raw_after = git(
        &repo_dir,
        &["notes", "--ref", GIT_NOTES_REF, "show", &pp_sha],
    );
    assert_eq!(pp_raw_after, pp_raw_before);
    let verify_after_anchor = verify_pr_range(
        &repo_dir,
        &base_sha,
        &pp_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey.clone()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: true,
        },
    )
    .unwrap();
    assert!(verify_after_anchor.passed);

    // Unparseable existing note on base_sha must not be overwritten by anchor_repo_commits
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-m",
            "custom-legacy-unparseable-note",
            &base_sha,
        ],
    );
    anchor_repo_commits(
        &db_path,
        &AnchorConfig {
            repos: vec![repo_dir.clone()],
            limit_commits: 50,
            write_notes: true,
        },
    )
    .unwrap();
    assert_eq!(
        git(
            &repo_dir,
            &["notes", "--ref", GIT_NOTES_REF, "show", &base_sha]
        ),
        "custom-legacy-unparseable-note"
    );

    // 4. `handle_post_rewrite` preserves target commit attribution recorded by `post-commit` on --amend
    let amend_agent_line = "pub fn amend_agent_added() -> i32 { 99 }";
    std::fs::write(
        &cpp_file,
        format!(
            "// base\n{manual_line}\n{plus_plus_line}\n{after_plus_line}\n{amend_agent_line}\n"
        ),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/core.rs"]);
    git(&repo_dir, &["commit", "--amend", "--no-edit"]);
    let amended_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    let amend_dt = DateTime::parse_from_rfc3339(&git(
        &repo_dir,
        &["show", "-s", "--format=%cI", &amended_sha],
    ))
    .unwrap()
    .naive_utc();
    seed_session_for_edit(
        &db_path,
        &repo_str,
        "sess-amend-new",
        "src/billing/core.rs",
        "Add amend_agent_added",
        amend_agent_line,
        amend_dt,
    );
    // Simulate post-commit running on amended_sha before post-rewrite runs:
    handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&amended_sha), true).unwrap();
    handle_post_rewrite(
        &repo_dir,
        &[(pp_sha.clone(), amended_sha.clone())],
        Some(&out_dir),
        true,
    )
    .unwrap();
    let blame_amend = blame_file(
        &repo_dir,
        "src/billing/core.rs",
        None,
        None,
        None,
        std::slice::from_ref(&pubkey),
    )
    .unwrap();
    assert_eq!(blame_amend.lines[2].author_kind, "agent");
    assert_eq!(blame_amend.lines[4].text, amend_agent_line);
    assert_eq!(blame_amend.lines[4].author_kind, "agent");

    // 5. Protected-path detection with UTF-8 non-ASCII filename, merge resolution edit, and root commit.
    let utf8_file = repo_dir.join("src/billing/café.rs");
    std::fs::write(&utf8_file, "pub fn cafe() -> i32 { 1 }\n").unwrap();
    git(&repo_dir, &["add", "src/billing/café.rs"]);
    let utf8_sha = commit_with_message(&repo_dir, "chore: unsigned utf8 protected file");
    let utf8_verify = verify_pr_range(
        &repo_dir,
        &amended_sha,
        &utf8_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey.clone()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!utf8_verify.passed);
    assert!(
        utf8_verify.commits[0]
            .protected_files_hit
            .iter()
            .any(|p| p == "src/billing/café.rs")
    );

    // Merge commit introducing a merge-only edit to src/billing/merge_only.rs
    let main_branch = git(&repo_dir, &["rev-parse", "--abbrev-ref", "HEAD"]);
    git(&repo_dir, &["checkout", "-b", "side-branch", &amended_sha]);
    std::fs::write(repo_dir.join("src/side.rs"), "pub fn side() {}\n").unwrap();
    git(&repo_dir, &["add", "src/side.rs"]);
    commit_with_message(&repo_dir, "feat: side change");
    git(&repo_dir, &["checkout", &main_branch]);
    git(
        &repo_dir,
        &["merge", "--no-ff", "--no-commit", "side-branch"],
    );
    std::fs::write(
        repo_dir.join("src/billing/merge_only.rs"),
        "pub fn sneak_in_merge() -> i32 { 1 }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/merge_only.rs"]);
    let merge_sha = commit_with_message(&repo_dir, "merge side-branch with billing change");
    let merge_verify = verify_pr_range(
        &repo_dir,
        &amended_sha,
        &merge_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey.clone()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!merge_verify.passed);
    assert!(merge_verify.commits.iter().any(|c| {
        c.commit_sha == merge_sha
            && c.protected_files_hit
                .iter()
                .any(|p| p == "src/billing/merge_only.rs")
    }));

    // Root commit checked against an unrelated branch (git log base..orphan evaluates orphan root commit)
    git(&repo_dir, &["checkout", "--orphan", "orphan-root"]);
    git(&repo_dir, &["rm", "-rf", "."]);
    std::fs::create_dir_all(repo_dir.join("src/billing")).unwrap();
    std::fs::write(
        repo_dir.join("src/billing/root_only.rs"),
        "pub fn root_fee() -> i32 { 5 }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/root_only.rs"]);
    let root_sha = commit_with_message(&repo_dir, "chore: orphan root protected file");
    let root_verify = verify_pr_range(
        &repo_dir,
        &amended_sha,
        &root_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![pubkey],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: false,
        },
    )
    .unwrap();
    assert!(!root_verify.passed);
    assert!(root_verify.commits.iter().any(|c| {
        c.commit_sha == root_sha
            && c.protected_files_hit
                .iter()
                .any(|p| p == "src/billing/root_only.rs")
    }));
}

#[test]
fn codex_r2_empty_subject_utf8_attribution_and_relative_hook_out_dir() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join("src/billing")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    // Baseline commit
    std::fs::write(repo_dir.join("src/billing/café.rs"), "// init\n").unwrap();
    git(&repo_dir, &["add", "src/billing/café.rs"]);
    let base_sha = commit_with_message(&repo_dir, "chore: init");

    // 1. Relative out_dir passed to install_git_hooks is absolutized inside the hook script
    install_git_hooks(&repo_dir, Some(Path::new("rel-store")), None, false).unwrap();
    let hooks_dir_raw =
        Path::new(&git(&repo_dir, &["rev-parse", "--git-path", "hooks"])).to_path_buf();
    let hooks_abs = if hooks_dir_raw.is_absolute() {
        hooks_dir_raw
    } else {
        repo_dir.join(hooks_dir_raw)
    };
    let post_commit_script = std::fs::read_to_string(hooks_abs.join("post-commit")).unwrap();
    assert!(
        !post_commit_script.contains("--out 'rel-store'"),
        "relative --out leaked into hook script: {post_commit_script}"
    );
    assert!(
        post_commit_script.contains("/rel-store'"),
        "expected resolved absolute out_dir ending in /rel-store: {post_commit_script}"
    );

    // 2. Agent session edits UTF-8 path (src/billing/café.rs) with default quotePath=true on git!
    let utf8_agent_line = "pub fn latte() -> i32 { 77 }";
    std::fs::write(
        repo_dir.join("src/billing/café.rs"),
        format!("// init\n{utf8_agent_line}\n"),
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/café.rs"]);
    let utf8_sha = commit_with_message(&repo_dir, "feat: add latte");
    let canon_repo = std::fs::canonicalize(&repo_dir).unwrap();
    let repo_str =
        normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let dt_utf8 =
        DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &utf8_sha]))
            .unwrap()
            .naive_utc();
    let db_path = out_dir.join("agentgraph.duckdb");
    seed_session_for_edit(
        &db_path,
        &repo_str,
        "sess-utf8",
        "src/billing/café.rs",
        "Add latte function",
        utf8_agent_line,
        dt_utf8,
    );
    let post_rep =
        handle_post_commit(&repo_dir, &db_path, &out_dir, Some(&utf8_sha), true).unwrap();
    assert_eq!(post_rep.agent_lines, 1);

    let signer = load_or_create_signing_key(&out_dir).unwrap();
    let blame_utf8 = blame_file(
        &repo_dir,
        "src/billing/café.rs",
        None,
        None,
        None,
        std::slice::from_ref(&signer.public_key_b64()),
    )
    .unwrap();
    assert_eq!(blame_utf8.lines[1].author_kind, "agent");
    assert_eq!(
        blame_utf8.lines[1].signature_status,
        NoteSignatureStatus::Verified
    );

    // 3. Unsigned commit with an EMPTY commit message cannot bypass verify_pr_range
    std::fs::write(
        repo_dir.join("src/billing/empty_msg.rs"),
        "pub fn bypass() -> i32 { 0 }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "src/billing/empty_msg.rs"]);
    let empty_msg_status = Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["commit", "--allow-empty-message", "-m", ""])
        .status()
        .unwrap();
    assert!(empty_msg_status.success());
    let empty_sha = git(&repo_dir, &["rev-parse", "HEAD"]);

    let verify_empty = verify_pr_range(
        &repo_dir,
        &utf8_sha,
        &empty_sha,
        &VerifyPrOptions {
            trusted_pubkeys_b64: vec![signer.public_key_b64()],
            require_signed_paths: vec!["src/billing/**".to_string()],
            strict: true,
        },
    )
    .unwrap();
    assert!(!verify_empty.passed);
    assert_eq!(verify_empty.total_commits, 1);
    assert_eq!(verify_empty.unsigned_commits, 1);
    assert_eq!(verify_empty.commits[0].commit_sha, empty_sha);
    assert!(
        verify_empty.commits[0]
            .protected_files_hit
            .iter()
            .any(|p| p == "src/billing/empty_msg.rs")
    );
    let _ = base_sha;
}

#[test]
fn blame_reports_unknown_for_mixed_legacy_note_and_agent_for_pure_agent_legacy_note() {
    use agent_graph_core::git_anchor::GitNoteSessionEntry;

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();

    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "dev@example.com"]);
    git(&repo_dir, &["config", "user.name", "Dev"]);

    let target = repo_dir.join("src/legacy.rs");
    std::fs::write(
        &target,
        "pub fn mixed_agent() -> i32 { 1 }\npub fn mixed_human() -> i32 { 2 }\n",
    )
    .unwrap();
    git(&repo_dir, &["add", "src/legacy.rs"]);
    let mixed_sha = commit_with_message(&repo_dir, "feat: mixed legacy commit");

    // Legacy v1 note without line_ranges covering both agent (1) and human (1) lines
    let mixed_note = GitNotePayload {
        schema: "agent-graph.commit-link.v1".to_string(),
        commit_sha: mixed_sha.clone(),
        sessions: vec![GitNoteSessionEntry {
            session_id: "sess-mixed-legacy".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            confidence: 0.85,
            agent_lines: 1,
            human_lines: 1,
            status: "landed".to_string(),
            model: None,
            prompt_preview: None,
        }],
        line_ranges: Vec::new(),
        rewrite_from: Vec::new(),
        attestation: None,
    };
    let mixed_path = tmp.path().join("mixed_note.json");
    std::fs::write(
        &mixed_path,
        serde_json::to_string_pretty(&mixed_note).unwrap(),
    )
    .unwrap();
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &mixed_path.display().to_string(),
            &mixed_sha,
        ],
    );

    let pure_file = repo_dir.join("src/pure_legacy.rs");
    std::fs::write(&pure_file, "pub fn pure_agent() -> i32 { 3 }\n").unwrap();
    git(&repo_dir, &["add", "src/pure_legacy.rs"]);
    let pure_sha = commit_with_message(&repo_dir, "feat: pure legacy commit");
    let pure_note = GitNotePayload {
        schema: "agent-graph.commit-link.v1".to_string(),
        commit_sha: pure_sha.clone(),
        sessions: vec![GitNoteSessionEntry {
            session_id: "sess-pure-legacy".to_string(),
            agent: AGENT_CLAUDE.to_string(),
            confidence: 0.85,
            agent_lines: 1,
            human_lines: 0,
            status: "landed".to_string(),
            model: None,
            prompt_preview: None,
        }],
        line_ranges: Vec::new(),
        rewrite_from: Vec::new(),
        attestation: None,
    };
    let pure_path = tmp.path().join("pure_note.json");
    std::fs::write(
        &pure_path,
        serde_json::to_string_pretty(&pure_note).unwrap(),
    )
    .unwrap();
    git(
        &repo_dir,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &pure_path.display().to_string(),
            &pure_sha,
        ],
    );

    let mixed_blame = blame_file(&repo_dir, "src/legacy.rs", None, None, None, &[]).unwrap();
    assert_eq!(mixed_blame.unknown_lines, 2);
    assert_eq!(mixed_blame.agent_lines, 0);
    assert!(mixed_blame.lines.iter().all(|l| l.author_kind == "unknown"));

    let pure_blame = blame_file(&repo_dir, "src/pure_legacy.rs", None, None, None, &[]).unwrap();
    assert_eq!(pure_blame.agent_lines, 1);
    assert_eq!(pure_blame.lines[0].author_kind, "agent");
    assert_eq!(
        pure_blame.lines[0].session_id.as_deref(),
        Some("sess-pure-legacy")
    );
}

fn hooks_dir_of(repo_dir: &Path) -> std::path::PathBuf {
    let hooks_dir = Path::new(&git(repo_dir, &["rev-parse", "--git-path", "hooks"])).to_path_buf();
    let hooks_abs = if hooks_dir.is_absolute() {
        hooks_dir
    } else {
        repo_dir.join(hooks_dir)
    };
    std::fs::create_dir_all(&hooks_abs).unwrap();
    hooks_abs
}

#[test]
fn install_refuses_a_python_hook_and_leaves_both_hooks_untouched() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init"]);
    let hooks = hooks_dir_of(&repo_dir);
    let python_hook = "#!/usr/bin/env python3\nprint('custom')\n";
    std::fs::write(hooks.join("post-commit"), python_hook).unwrap();

    let err = install_git_hooks(&repo_dir, Some(&out_dir), None, false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("python3"), "{msg}");
    assert!(
        msg.contains("git-hooks post-commit"),
        "the message names the command to run: {msg}"
    );
    assert_eq!(
        std::fs::read_to_string(hooks.join("post-commit")).unwrap(),
        python_hook
    );
    assert!(
        !hooks.join("post-rewrite").exists(),
        "nothing is written when one hook is refused"
    );
}

#[test]
fn install_puts_the_block_before_an_early_exit_in_a_shell_hook() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init"]);
    let hooks = hooks_dir_of(&repo_dir);
    std::fs::write(
        hooks.join("post-commit"),
        "#!/bin/bash\necho before\nexit 0\n",
    )
    .unwrap();
    std::fs::write(hooks.join("post-rewrite"), "echo no-shebang\n").unwrap();

    install_git_hooks(&repo_dir, Some(&out_dir), None, false).unwrap();
    let post_commit = std::fs::read_to_string(hooks.join("post-commit")).unwrap();
    assert!(post_commit.starts_with("#!/bin/bash\n"), "{post_commit}");
    let block = post_commit.find("# >>> agent-graph hook >>>").unwrap();
    assert!(block < post_commit.find("exit 0").unwrap(), "{post_commit}");
    assert!(post_commit.contains("echo before"));

    let post_rewrite = std::fs::read_to_string(hooks.join("post-rewrite")).unwrap();
    assert!(
        post_rewrite.starts_with("#!"),
        "a shebang is added: {post_rewrite}"
    );
    assert!(post_rewrite.contains("echo no-shebang"));
    assert!(
        post_rewrite.find("# >>> agent-graph hook >>>").unwrap()
            < post_rewrite.find("echo no-shebang").unwrap()
    );

    uninstall_git_hooks(&repo_dir).unwrap();
    let restored = std::fs::read_to_string(hooks.join("post-commit")).unwrap();
    assert!(!restored.contains("agent-graph hook"));
    assert!(restored.contains("exit 0"));
}

#[test]
fn install_refuses_a_hooks_dir_tracked_in_the_repository() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(repo_dir.join(".husky")).unwrap();
    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "t@example.com"]);
    git(&repo_dir, &["config", "user.name", "t"]);
    std::fs::write(repo_dir.join(".husky/pre-commit"), "#!/bin/sh\nexit 0\n").unwrap();
    git(&repo_dir, &["add", ".husky/pre-commit"]);
    git(&repo_dir, &["commit", "-m", "husky"]);
    git(&repo_dir, &["config", "core.hooksPath", ".husky"]);

    let err = install_git_hooks(&repo_dir, Some(&out_dir), None, false).unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("core.hooksPath"), "{msg}");
    assert!(!repo_dir.join(".husky/post-commit").exists());
}

#[test]
fn concurrent_first_use_settles_on_one_signing_key() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let ids: Vec<String> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let out = out_dir.clone();
                scope.spawn(move || {
                    let signer = load_or_create_signing_key(&out).unwrap();
                    signer.key_id().unwrap().to_string()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(ids.windows(2).all(|w| w[0] == w[1]), "{ids:?}");
    let reloaded = load_or_create_signing_key(&out_dir).unwrap();
    assert_eq!(reloaded.key_id().unwrap(), ids[0]);
}

#[test]
fn an_existing_post_rewrite_hook_still_reads_the_rewritten_commits() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init"]);
    git(&repo_dir, &["config", "user.email", "t@example.com"]);
    git(&repo_dir, &["config", "user.name", "t"]);
    git(&repo_dir, &["config", "commit.gpgsign", "false"]);
    let hooks = hooks_dir_of(&repo_dir);
    std::fs::write(
        hooks.join("post-rewrite"),
        "#!/bin/sh\ncat > rewrite-input.txt\n",
    )
    .unwrap();
    // A stand-in for agent-graph that drains stdin, as the real post-rewrite handler does.
    let fake_bin = tmp.path().join("fake-agent-graph");
    std::fs::write(&fake_bin, "#!/bin/sh\ncat >/dev/null\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    install_git_hooks(&repo_dir, Some(&out_dir), Some(&fake_bin), false).unwrap();

    std::fs::write(repo_dir.join("a.txt"), "one\n").unwrap();
    git(&repo_dir, &["add", "a.txt"]);
    git(&repo_dir, &["commit", "-m", "first"]);
    let old_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    git(&repo_dir, &["commit", "--amend", "-m", "first, amended"]);
    let new_sha = git(&repo_dir, &["rev-parse", "HEAD"]);

    let seen = std::fs::read_to_string(repo_dir.join("rewrite-input.txt")).unwrap();
    assert!(seen.contains(&format!("{old_sha} {new_sha}")), "{seen:?}");
}

#[test]
fn a_failed_second_hook_write_puts_the_first_hook_back() {
    let tmp = tempdir().unwrap();
    let out_dir = tmp.path().join("out");
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();
    git(&repo_dir, &["init"]);
    let hooks = hooks_dir_of(&repo_dir);
    let original = "#!/bin/sh\necho original\n";
    std::fs::write(hooks.join("post-commit"), original).unwrap();
    // A directory where post-rewrite goes makes its write fail after post-commit's succeeded.
    std::fs::create_dir_all(hooks.join("post-rewrite")).unwrap();

    install_git_hooks(&repo_dir, Some(&out_dir), None, false).unwrap_err();
    assert_eq!(
        std::fs::read_to_string(hooks.join("post-commit")).unwrap(),
        original
    );
}
