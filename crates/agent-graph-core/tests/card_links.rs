//! Card links through the MCP service: the `card_sessions` tool and the
//! `cards` field of `get_session`, with root isolation.

use agent_graph_core::host::{
    ConfigRootRegistry, Ed25519Signer, HostContext, LocalDuckDbStore, NoopEmbedder, RegisteredRoot,
    StaticKeyIdentity, StaticKeySpec,
};
use agent_graph_core::manifest::{MANIFEST_VERSION, Manifest, write_manifest};
use agent_graph_core::mcp_service::{CardSessionsRequest, GetSessionRequest, McpService};
use agent_graph_core::model::{DERIVATION_VERSION, SessionRow, StepRow, ToolCallRow};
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
        n_steps: 1,
        n_tool_calls: 1,
        cli_version: None,
        source_pruned: false,
        source_id: None,
        source_kind: None,
        workspace_original: None,
    }
}

fn user_step(session_id: &str, seq: i64, text: &str, at: i64) -> StepRow {
    StepRow {
        model: None,
        step_id: format!("{session_id}-st{seq}"),
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        seq,
        prev_step_id: None,
        native_id: None,
        replay: false,
        role: "user".to_string(),
        kind: "message".to_string(),
        ts: Some(ts(at)),
        text_len: text.len() as i64,
        text: Some(text.to_string()),
        usage: None,
    }
}

fn call(session_id: &str, n: i64, raw_tool: &str, args: &str, at: i64) -> ToolCallRow {
    ToolCallRow {
        call_id: format!("{session_id}-tc{n}"),
        native_call_id: None,
        step_id: format!("{session_id}-st{n}"),
        session_id: session_id.to_string(),
        agent: "claude".to_string(),
        tool_class: "other".to_string(),
        raw_tool: raw_tool.to_string(),
        ts: Some(ts(at)),
        ok: Some(true),
        nested: false,
        arg_digest: None,
        arg_preview: Some(args.to_string()),
    }
}

/// Root A holds `s-a1` (header and tool call on board b1), `s-a2` (the same
/// card ID on board b2), and `s-a3` (the header text quoted mid-message, which
/// is not a link). Root B holds `s-b1`, a link to the same card, and `extra_b`
/// more sessions in root B that claim the card later than any in root A.
fn seed(tmp: &Path, extra_b: usize) -> McpService {
    let out_dir = tmp.join("ag_out");
    let repo_a = tmp.join("repo");
    let repo_b = tmp.join("repo2");
    for d in [&out_dir, &repo_a, &repo_b] {
        std::fs::create_dir_all(d).unwrap();
    }
    let proj_a = normalize_path(Some(&repo_a.to_string_lossy())).unwrap();
    let proj_b = normalize_path(Some(&repo_b.to_string_lossy())).unwrap();

    let extra: Vec<String> = (0..extra_b).map(|i| format!("s-bx{i}")).collect();
    let header = "caravanserai-card: C-1\ncaravanserai-board: b1\n\nPick up the card.";
    let emit = Emit {
        sessions: vec![
            session("s-a1", &proj_a),
            session("s-a2", &proj_a),
            session("s-a3", &proj_a),
            session("s-b1", &proj_b),
        ]
        .into_iter()
        .chain(extra.iter().map(|id| session(id, &proj_b)))
        .collect(),
        steps: vec![
            user_step("s-a1", 0, header, 1),
            user_step("s-a3", 0, "see caravanserai-card: C-1 for context", 1),
            user_step("s-b1", 0, header, 1),
        ],
        tool_calls: vec![
            call(
                "s-a1",
                1,
                "mcp__caravanserai__transition",
                r#"{"board":"b1","card_id":"C-1","to":"done"}"#,
                5,
            ),
            call(
                "s-a2",
                1,
                "mcp__caravanserai__claim",
                r#"{"board":"b2","card_id":"C-1"}"#,
                9,
            ),
            call("s-a3", 1, "Bash", r#"{"card_id":"C-1"}"#, 2),
        ]
        .into_iter()
        .chain(extra.iter().map(|id| {
            call(
                id,
                1,
                "mcp__caravanserai__claim",
                r#"{"board":"b1","card_id":"C-1"}"#,
                20,
            )
        }))
        .collect(),
        file_touches: Vec::new(),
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
        redactor: Arc::new(agent_graph_core::host::BuiltinRedactionPolicy),
        embedder: Arc::new(NoopEmbedder),
    };
    McpService::new(ctx, Some(out_dir))
}

fn cred(subject: &str) -> Option<String> {
    Some(format!("{subject}-cred"))
}

fn sessions_of(data: &Value) -> Vec<String> {
    data["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn card_sessions_lists_only_links_in_the_callers_roots() {
    let tmp = TempDir::new().unwrap();
    let svc = seed(tmp.path(), 0);

    let all = svc.card_sessions(&CardSessionsRequest {
        credential: cred("alice"),
        card: "C-1".to_string(),
        ..Default::default()
    });
    assert!(all.ok, "{:?}", all.error);
    // Newest last_seen first: s-a2's claim is at minute 9, s-a1's
    // transition at minute 5. s-a3 quotes the header and is no link;
    // s-b1 is in bob's root.
    assert_eq!(sessions_of(all.data.as_ref().unwrap()), ["s-a2", "s-a1"]);

    let bob = svc.card_sessions(&CardSessionsRequest {
        credential: cred("bob"),
        card: "C-1".to_string(),
        ..Default::default()
    });
    assert!(bob.ok, "{:?}", bob.error);
    assert_eq!(sessions_of(bob.data.as_ref().unwrap()), ["s-b1"]);
}

#[test]
fn links_in_other_roots_do_not_crowd_out_the_callers_own() {
    // More than 1,000 newer links sit in bob's root; alice's older ones
    // must still come back.
    let tmp = TempDir::new().unwrap();
    let svc = seed(tmp.path(), 1001);

    let resp = svc.card_sessions(&CardSessionsRequest {
        credential: cred("alice"),
        card: "C-1".to_string(),
        ..Default::default()
    });
    assert!(resp.ok, "{:?}", resp.error);
    assert_eq!(sessions_of(resp.data.as_ref().unwrap()), ["s-a2", "s-a1"]);
}

#[test]
fn card_sessions_with_a_board_keeps_that_boards_links() {
    let tmp = TempDir::new().unwrap();
    let svc = seed(tmp.path(), 0);

    let resp = svc.card_sessions(&CardSessionsRequest {
        credential: cred("alice"),
        card: "C-1".to_string(),
        board: Some("b1".to_string()),
        ..Default::default()
    });
    assert!(resp.ok, "{:?}", resp.error);
    let data = resp.data.unwrap();
    assert_eq!(sessions_of(&data), ["s-a1"]);
    let link = &data["sessions"][0];
    assert_eq!(link["board"], "b1");
    assert_eq!(link["methods"], serde_json::json!(["header", "tool_arg"]));
    assert_eq!(link["mentions"], 2);
    assert_eq!(link["root_id"], "root-a");
}

#[test]
fn card_sessions_refuses_an_id_outside_the_grammar() {
    let tmp = TempDir::new().unwrap();
    let svc = seed(tmp.path(), 0);

    let resp = svc.card_sessions(&CardSessionsRequest {
        credential: cred("alice"),
        card: "C 1'; --".to_string(),
        ..Default::default()
    });
    assert!(!resp.ok);
    assert_eq!(resp.error.unwrap().kind, "invalid_argument");
}

#[test]
fn get_session_names_the_cards_a_session_worked_on() {
    let tmp = TempDir::new().unwrap();
    let svc = seed(tmp.path(), 0);

    let resp = svc.get_session(&GetSessionRequest {
        credential: cred("alice"),
        session_id: "s-a1".to_string(),
        ..Default::default()
    });
    assert!(resp.ok, "{:?}", resp.error);
    let cards = resp.data.unwrap()["cards"].clone();
    assert_eq!(cards.as_array().unwrap().len(), 1);
    assert_eq!(cards[0]["card"], "C-1");
    assert_eq!(cards[0]["board"], "b1");

    let none = svc.get_session(&GetSessionRequest {
        credential: cred("alice"),
        session_id: "s-a3".to_string(),
        ..Default::default()
    });
    assert!(none.ok, "{:?}", none.error);
    assert_eq!(none.data.unwrap()["cards"], serde_json::json!([]));
}
