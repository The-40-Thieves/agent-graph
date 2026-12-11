use agent_graph_core::adapters::AGENT_CLAUDE;
use agent_graph_core::git_anchor::{GIT_NOTES_REF, GitNotePayload};
use agent_graph_core::git_hooks::{
    NoteSignatureStatus, VerifyPrOptions, blame_file, handle_post_commit, handle_post_rewrite,
    install_git_hooks, load_or_create_signing_key, uninstall_git_hooks, verify_pr_range,
};
use agent_graph_core::host::Ed25519Signer;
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

fn seed_session_for_edit(
    db_path: &Path,
    repo_str: &str,
    session_id: &str,
    file_rel: &str,
    prompt_text: &str,
    agent_snippet: &str,
    commit_dt: chrono::NaiveDateTime,
) {
    let repo_key = path_key(repo_str);
    let file_abs = format!("{repo_str}/{file_rel}");
    let edit_payload = serde_json::json!({
        "file_path": file_abs,
        "new_string": agent_snippet
    })
    .to_string();

    let emit = Emit {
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
                text_len: 20,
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
        }],
        ..Default::default()
    };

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
    std::fs::write(&post_commit_path, format!("#!/usr/bin/env sh\n{custom_line}\n")).unwrap();

    let inst1 = install_git_hooks(&repo_dir, Some(&out_dir), None, true).unwrap();
    assert_eq!(inst1.installed_hooks, vec!["post-commit", "post-rewrite"]);
    assert!(inst1.signed);

    // Idempotent second install should not duplicate sentinel blocks
    let _inst2 = install_git_hooks(&repo_dir, Some(&out_dir), None, true).unwrap();
    let after_install = std::fs::read_to_string(&post_commit_path).unwrap();
    assert!(after_install.contains(custom_line));
    assert_eq!(after_install.matches("# >>> agent-graph hook >>>").count(), 1);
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
    let repo_str = normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let feat_ts = DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &feat_sha]))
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
    assert_eq!(blame.lines[0].signature_status, NoteSignatureStatus::Unsigned);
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
    assert_eq!(blame.lines[1].signature_status, NoteSignatureStatus::Verified);
    assert_eq!(blame.lines[4].author_kind, "human");
    assert_eq!(blame.lines[4].signature_status, NoteSignatureStatus::Verified);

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
    assert!(pass_rep.passed, "violations: {:?}", pass_rep.policy_violations);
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

    // Tamper with note JSON -> verify-pr catches InvalidSignature
    let note_raw = git(&repo_dir, &["notes", "--ref", GIT_NOTES_REF, "show", &feat_sha]);
    let mut payload: GitNotePayload = serde_json::from_str(&note_raw).unwrap();
    payload.sessions[0].agent_lines = 999;
    let tampered_path = tmp.path().join("tampered_note.json");
    std::fs::write(&tampered_path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();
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
    let valid_feat_note = git(&repo_dir, &["notes", "--ref", GIT_NOTES_REF, "show", &feat_sha]);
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
    let repo_str = normalize_path(Some(&canon_repo.to_string_lossy().replace(r"\\?\", ""))).unwrap();
    let db_path = out_dir.join("agentgraph.duckdb");

    // Commit 1 attributed to sess-a
    let line_a = "pub fn from_agent_a() -> i32 { 1 }";
    std::fs::write(&mod_a, format!("// a header\n{line_a}\n")).unwrap();
    git(&repo_dir, &["add", "src/a.rs"]);
    let sha_a = commit_with_message(&repo_dir, "feat: add a");
    let dt_a = DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &sha_a]))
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
    let dt_b = DateTime::parse_from_rfc3339(&git(&repo_dir, &["show", "-s", "--format=%cI", &sha_b]))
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
    std::fs::write(&mod_b, format!("// shifted header\n// b header\n{line_b}\n")).unwrap();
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
    assert_eq!(blame_amended.lines[2].signature_status, NoteSignatureStatus::Verified);

    // Now simulate many-to-one squash of (sha_a + amended_b) into one commit
    git(&repo_dir, &["reset", "--soft", &base_sha]);
    let squashed = commit_with_message(&repo_dir, "feat: squashed a + b");
    let squash_rep = handle_post_rewrite(
        &repo_dir,
        &[(sha_a.clone(), squashed.clone()), (amended_b.clone(), squashed.clone())],
        Some(&out_dir),
        true,
    )
    .unwrap();
    assert_eq!(squash_rep.target_commits_updated, 1);
    assert_eq!(squash_rep.sessions_carried, 2);

    let note_raw = git(&repo_dir, &["notes", "--ref", GIT_NOTES_REF, "show", &squashed]);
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
