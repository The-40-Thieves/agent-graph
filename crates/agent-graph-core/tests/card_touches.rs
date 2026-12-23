//! The `card_touches` tool: the repository files that sessions linked to a
//! board card touched, by repo key, with root isolation.

use agent_graph_core::host::{
    BuiltinRedactionPolicy, ConfigRootRegistry, Ed25519Signer, HostContext, LocalDuckDbStore,
    NoopEmbedder, RegisteredRoot, StaticKeyIdentity, StaticKeySpec,
};
use agent_graph_core::manifest::{MANIFEST_VERSION, Manifest, write_manifest};
use agent_graph_core::mcp_service::{BudgetOptions, CardTouchesRequest, McpService};
use agent_graph_core::model::{
    DERIVATION_VERSION, FileTouchRow, SessionRow, StepRow, TOUCH_SCOPE_EPHEMERAL, TOUCH_SCOPE_REPO,
    ToolCallRow,
};
use agent_graph_core::paths::{normalize_path, path_key};
use agent_graph_core::store::{current_fingerprint, load_full};
use agent_graph_core::{Emit, TextMode};
use chrono::{Duration, NaiveDateTime, Utc};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn ts(mins: i64) -> NaiveDateTime {
    (Utc::now() - Duration::days(1) + Duration::minutes(mins)).naive_utc()
}

fn session(id: &str, project: &str) -> SessionRow {
    SessionRow {
        session_id: id.to_string(),
        thread_id: None,
        agent: "claude".to_string(),
        source_path: format!("{project}/{id}.jsonl"),
        title: Some(format!("work on {id}")),
        started_at: Some(ts(0)),
        ended_at: Some(ts(30)),
        project: Some(project.to_string()),
        project_key: Some(path_key(project)),
        git_branch: None,
        model: None,
        parent_session_id: None,
        is_subagent: false,
        n_steps: 3,
        n_tool_calls: 1,
        cli_version: None,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    }
}

fn header_step(session_id: &str, board: &str) -> StepRow {
    let text = format!("caravanserai-card: C-1\ncaravanserai-board: {board}\n\nPick up the card.");
    StepRow {
        model: None,
        step_id: format!("{session_id}-st0"),
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        seq: 0,
        prev_step_id: None,
        native_id: None,
        replay: false,
        role: "user".to_string(),
        kind: "message".to_string(),
        ts: Some(ts(1)),
        text_len: text.len() as i64,
        text: Some(text),
        usage: None,
    }
}

fn claim(session_id: &str, board: &str, at: i64) -> ToolCallRow {
    ToolCallRow {
        call_id: format!("{session_id}-tc1"),
        native_call_id: None,
        step_id: format!("{session_id}-st1"),
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        tool_class: "other".to_string(),
        raw_tool: "mcp__caravanserai__claim".to_string(),
        ts: Some(ts(at)),
        ok: Some(true),
        nested: false,
        arg_digest: None,
        arg_preview: Some(format!(r#"{{"board":"{board}","card_id":"C-1"}}"#)),
    }
}

/// A touch of `rel` in the repository at `root`; `scope` None leaves the
/// touch outside any repository, with no key.
fn touch(
    session_id: &str,
    root: &str,
    rel: &str,
    scope: Option<&str>,
    fidelity: &str,
    at: i64,
) -> FileTouchRow {
    let path = format!("{root}/{rel}");
    let in_repo = scope.is_some();
    FileTouchRow {
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        path_key: path_key(&path),
        path,
        op: "edit".to_string(),
        collection_method: "tool_arg".to_string(),
        fidelity: fidelity.to_string(),
        ts: Some(ts(at)),
        touch_scope: Some(scope.unwrap_or("other").to_string()),
        repo_root: in_repo.then(|| root.to_string()),
        repo_path: in_repo.then(|| rel.to_string()),
        repo_key: in_repo.then(|| path_key(&format!("{root}::{rel}"))),
        ..Default::default()
    }
}

/// Root A holds `s-a1` (linked on board b1) and `s-a2` (linked on board
/// b2); root B holds `s-b1`. `extra` more files are touched by `s-a1`.
fn seed(tmp: &Path, extra: usize) -> (McpService, String) {
    let out_dir = tmp.join("ag_out");
    let repo_a = tmp.join("repo");
    let repo_b = tmp.join("repo2");
    for d in [&out_dir, &repo_a, &repo_b] {
        std::fs::create_dir_all(d).unwrap();
    }
    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_b = normalize_path(Some(&repo_b.to_string_lossy())).unwrap();
    let elsewhere = tmp.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let outside = normalize_path(Some(&elsewhere.to_string_lossy())).unwrap();

    let mut file_touches = vec![
        touch(
            "s-a1",
            &proj_a,
            "src/a.rs",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            3,
        ),
        // Not in a repository: no key, left out. (A touch outside every root
        // would hide the whole session, as it does for every other tool.)
        touch(
            "s-a1",
            &format!("{proj_a}/scratch"),
            "notes.txt",
            None,
            "observed",
            4,
        ),
        // Inferred, not observed: left out.
        touch(
            "s-a1",
            &proj_a,
            "src/guess.rs",
            Some(TOUCH_SCOPE_REPO),
            "inferred",
            5,
        ),
        // The same file from a worktree, later: one entry, the later touch.
        touch(
            "s-a2",
            &proj_a,
            "src/a.rs",
            Some(TOUCH_SCOPE_EPHEMERAL),
            "observed",
            8,
        ),
        touch(
            "s-a2",
            &proj_a,
            "src/b.rs",
            Some(TOUCH_SCOPE_EPHEMERAL),
            "observed",
            7,
        ),
        // Touched in a worktree, then in the main checkout: the scope is the
        // latest touch's, `repo`.
        touch(
            "s-a1",
            &proj_a,
            "src/c.rs",
            Some(TOUCH_SCOPE_EPHEMERAL),
            "observed",
            2,
        ),
        touch(
            "s-a1",
            &proj_a,
            "src/c.rs",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            6,
        ),
        // A worktree inside the root whose main checkout is outside it: the
        // key names that checkout, so it is left out.
        FileTouchRow {
            repo_root: Some(outside.clone()),
            repo_path: Some("src/x.rs".to_string()),
            repo_key: Some(path_key(&format!("{outside}::src/x.rs"))),
            ..touch(
                "s-a2",
                &format!("{proj_a}/wt"),
                "src/x.rs",
                Some(TOUCH_SCOPE_EPHEMERAL),
                "observed",
                9,
            )
        },
        // A path holding an access key ID: redacted.
        touch(
            "s-a2",
            &proj_a,
            "keys/AKIAABCDEFGHIJKLMNOP.txt",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            1,
        ),
        // In bob's root: never seen by alice.
        touch(
            "s-b1",
            &proj_b,
            "src/secret.rs",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            9,
        ),
        // One key spelled two ways: the latest spelling is reported.
        touch(
            "s-b1",
            &proj_b,
            "src/D.rs",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            2,
        ),
        touch(
            "s-b1",
            &proj_b,
            "src/d.rs",
            Some(TOUCH_SCOPE_REPO),
            "observed",
            5,
        ),
    ];
    file_touches.extend((0..extra).map(|i| {
        touch(
            "s-a1",
            &proj_a,
            &format!("gen/file{i:04}.rs"),
            Some(TOUCH_SCOPE_REPO),
            "observed",
            2,
        )
    }));
    let emit = Emit {
        sessions: vec![
            session("s-a1", &proj_a),
            session("s-a2", &proj_a),
            session("s-b1", &proj_b),
        ],
        steps: vec![header_step("s-a1", "b1"), header_step("s-b1", "b1")],
        tool_calls: vec![claim("s-a1", "b1", 5), claim("s-a2", "b2", 9)],
        file_touches,
        redactions: BTreeMap::new(),
        secret_findings: Vec::new(),
        skipped_lines: 0,
        bad_lines: 0,
    };
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        text_mode: TextMode::TieredRedacted.as_manifest_str().to_string(),
        schema_fingerprint: current_fingerprint(false),
        derivation_version: DERIVATION_VERSION,
        built_at: Utc::now().format("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
        files: BTreeMap::new(),
        ..Default::default()
    };
    write_manifest(&out_dir.join("manifest.json"), &manifest).unwrap();

    let spec = |subject: &str| StaticKeySpec {
        subject: subject.to_string(),
        secret: format!("{subject}-cred"),
        scopes: vec!["read".to_string()],
        persona: None,
    };
    let root = |id: &str, path: &Path, subject: &str| RegisteredRoot {
        id: id.to_string(),
        path: path.to_string_lossy().into_owned(),
        label: None,
        allow_subjects: vec![subject.to_string()],
        allow_inferred: true,
    };
    let ctx = HostContext {
        identity: Arc::new(StaticKeyIdentity::from_specs(vec![
            spec("alice"),
            spec("bob"),
        ])),
        roots: Arc::new(ConfigRootRegistry::from_roots(vec![
            root("root-a", &repo_a, "alice"),
            root("root-b", &repo_b, "bob"),
        ])),
        store: Arc::new(LocalDuckDbStore::new(db_path)),
        signer: Arc::new(Ed25519Signer::from_seed_bytes("k", [3u8; 32])),
        redactor: Arc::new(BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    (McpService::new(ctx, Some(out_dir)), proj_a)
}

fn request(subject: &str) -> CardTouchesRequest {
    CardTouchesRequest {
        credential: Some(format!("{subject}-cred")),
        card: "C-1".to_string(),
        budget: BudgetOptions {
            max_tokens: Some(32_000),
            fields: None,
        },
        ..Default::default()
    }
}

fn paths_of(data: &Value) -> Vec<String> {
    data["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["repo_path"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn card_touches_lists_observed_repo_files_once_per_key() {
    let tmp = TempDir::new().unwrap();
    let (svc, proj_a) = seed(tmp.path(), 0);

    let resp = svc.card_touches(&request("alice"));
    assert!(resp.ok, "{:?}", resp.error);
    assert!(!resp.meta.truncated);
    let data = resp.data.unwrap();
    // src/a.rs from the main checkout and from the worktree is one entry,
    // with the later touch; the inferred and the keyless touch are gone, and
    // so is src/x.rs, whose main checkout is outside alice's root.
    let paths = paths_of(&data);
    assert_eq!(paths[..3], ["src/a.rs", "src/b.rs", "src/c.rs"]);
    assert_eq!(paths.len(), 4);
    let a = &data["files"][0];
    assert_eq!(a["repo_key"], path_key(&format!("{proj_a}::src/a.rs")));
    assert_eq!(a["touch_scope"], TOUCH_SCOPE_EPHEMERAL);
    // The worktree touch came first, the main checkout one last.
    assert_eq!(data["files"][2]["touch_scope"], TOUCH_SCOPE_REPO);
    // The access key ID in the path is redacted, in the key as well.
    let key_file = &data["files"][3];
    assert!(!paths[3].contains("AKIA"), "{}", paths[3]);
    assert!(!key_file["repo_key"].as_str().unwrap().contains("akia"));
    assert!(resp.meta.redacted);

    let sessions: Vec<_> = data["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            (
                s["session_id"].as_str().unwrap(),
                s["steps"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(sessions, [("s-a2", 3), ("s-a1", 3)]);
}

#[test]
fn card_touches_reads_only_sessions_in_the_callers_roots() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 0);

    let resp = svc.card_touches(&request("bob"));
    assert!(resp.ok, "{:?}", resp.error);
    // src/D.rs and src/d.rs share a key; the later touch's spelling wins.
    assert_eq!(
        paths_of(resp.data.as_ref().unwrap()),
        ["src/secret.rs", "src/d.rs"]
    );
}

#[test]
fn card_touches_with_a_board_keeps_that_boards_sessions() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 0);

    let resp = svc.card_touches(&CardTouchesRequest {
        board: Some("b1".to_string()),
        ..request("alice")
    });
    assert!(resp.ok, "{:?}", resp.error);
    let data = resp.data.unwrap();
    assert_eq!(paths_of(&data), ["src/c.rs", "src/a.rs"]);
    // src/c.rs was touched in a worktree, then in the main checkout.
    assert_eq!(data["files"][0]["touch_scope"], TOUCH_SCOPE_REPO);
    assert_eq!(data["files"][1]["touch_scope"], TOUCH_SCOPE_REPO);
}

#[test]
fn a_cut_file_list_is_flagged_in_meta() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 200);

    let resp = svc.card_touches(&CardTouchesRequest {
        budget: BudgetOptions {
            max_tokens: Some(512),
            fields: None,
        },
        ..request("alice")
    });
    assert!(resp.ok, "{:?}", resp.error);
    assert!(resp.meta.truncated);
    assert_eq!(resp.meta.truncated_fields, ["files"]);
    let data = resp.data.unwrap();
    assert!(data["files"].as_array().unwrap().len() < 204);
    // The long file list is cut, not the short session list.
    assert_eq!(data["sessions"].as_array().unwrap().len(), 2);
}

#[test]
fn a_session_limit_that_cuts_sessions_is_flagged_in_meta() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 0);

    let cut = svc.card_touches(&CardTouchesRequest {
        limit: Some(1),
        ..request("alice")
    });
    assert!(cut.ok, "{:?}", cut.error);
    assert_eq!(cut.meta.truncated_fields, ["sessions"]);
    let data = cut.data.unwrap();
    assert_eq!(data["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(data["sessions"][0]["session_id"], "s-a2");

    let whole = svc.card_touches(&CardTouchesRequest {
        limit: Some(2),
        ..request("alice")
    });
    assert!(whole.ok, "{:?}", whole.error);
    assert!(!whole.meta.truncated);
}

#[test]
fn fields_select_inside_each_file() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 0);

    let resp = svc.card_touches(&CardTouchesRequest {
        budget: BudgetOptions {
            max_tokens: Some(32_000),
            fields: Some(vec!["repo_key".to_string()]),
        },
        ..request("alice")
    });
    assert!(resp.ok, "{:?}", resp.error);
    let files = resp.data.unwrap()["files"].as_array().unwrap().clone();
    assert_eq!(files.len(), 4);
    for f in files {
        let keys: Vec<_> = f.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, ["repo_key"]);
    }
}

#[test]
fn card_touches_refuses_an_id_outside_the_grammar() {
    let tmp = TempDir::new().unwrap();
    let (svc, _) = seed(tmp.path(), 0);

    let resp = svc.card_touches(&CardTouchesRequest {
        card: "C 1'; --".to_string(),
        ..request("alice")
    });
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().kind, "invalid_argument");
}
