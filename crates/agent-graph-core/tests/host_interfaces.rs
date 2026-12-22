use agent_graph_core::adapters::parse_agent_file;
use agent_graph_core::host::{
    CallerIdentity, ConfigRootRegistry, Ed25519Signer, HostContext, Identity, LocalDuckDbStore,
    LocalIdentity, LocalWriterIdentity, NoopEmbedder, NoopSigner, PackRequest, ProvenanceSigner,
    RedactionOutcome, RedactionPolicy, RegisteredRoot, ResolvedRootPath, RootRegistryAcl,
    SignatureEnvelope, StaticKeyIdentity, StaticKeySpec, build_signed_pack, verify_evidence_pack,
};
use agent_graph_core::paths::normalize_path;
use agent_graph_core::store::load_full;
use agent_graph_core::{Emit, TextMode};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn make_codex_fixture(id: &str, abs_file: &str, assistant_text: &str) -> String {
    let lines = [
        serde_json::json!({
            "type": "session_meta",
            "timestamp": "2026-12-08T10:00:00Z",
            "ordinal": 0,
            "payload": {
                "session_id": format!("thread-{id}"),
                "cwd": abs_file,
                "cli_version": "0.1.0",
                "originator": "codex"
            }
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:01Z",
            "ordinal": 1,
            "payload": {
                "type": "function_call",
                "name": "apply_patch",
                "call_id": format!("c_{id}"),
                "status": "completed",
                "input": format!("*** Update File: {abs_file}/src/lib.rs\n@@\n+pub fn ok() {{}}")
            }
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:02Z",
            "ordinal": 2,
            "payload": {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": assistant_text}]
            }
        }),
    ];
    lines
        .into_iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn run_host_conformance(
    ctx: &HostContext,
    valid_cred: Option<&str>,
    project_root: &Path,
    signed: bool,
    forbidden_substring: &str,
) {
    let target_file = project_root.join("src/lib.rs");
    let req = PackRequest {
        credential: valid_cred,
        root_id: Some("repo-main"),
        path: &target_file.to_string_lossy(),
        observed_only: false,
        max_touches: 50,
        max_steps_per_session: 50,
    };

    let mut pack = build_signed_pack(ctx, &req).expect("pack build should succeed");
    assert_eq!(pack.root_id, "repo-main");
    assert_eq!(pack.subject_path, "src/lib.rs");
    assert!(!pack.touches.is_empty());
    assert!(!pack.steps.is_empty());
    assert!(
        pack.steps
            .iter()
            .filter_map(|s| s.text.as_deref())
            .all(|t| !t.contains(forbidden_substring)),
        "pack text must never expose unredacted marker"
    );

    if signed {
        assert!(pack.signature.is_some());
        assert!(verify_evidence_pack(ctx.signer.as_ref(), &pack).unwrap());
        pack.summary.push_str(" TAMPERED");
        assert!(!verify_evidence_pack(ctx.signer.as_ref(), &pack).unwrap());
    } else {
        assert!(pack.signature.is_none());
        assert!(!verify_evidence_pack(ctx.signer.as_ref(), &pack).unwrap());
    }

    // Path traversal outside registered root must fail cleanly.
    let escape_req = PackRequest {
        credential: valid_cred,
        root_id: Some("repo-main"),
        path: "../../etc/passwd",
        observed_only: false,
        max_touches: 10,
        max_steps_per_session: 10,
    };
    assert!(build_signed_pack(ctx, &escape_req).is_err());

    // Store queries must work directly.
    let counts = ctx.store.counts().unwrap();
    assert_eq!(counts.sessions, 1);
    let projects = ctx.store.list_projects(None, 10).unwrap();
    assert_eq!(projects.len(), 1);
    let sessions = ctx.store.list_sessions(&Default::default()).unwrap();
    assert_eq!(sessions.len(), 1);
}

#[test]
fn standalone_defaults_pass_conformance_without_external_host() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("demo-repo");
    let src_dir = repo_dir.join("src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("lib.rs"), "pub fn ok() {}\n").unwrap();

    let repo_norm = normalize_path(Some(&repo_dir.to_string_lossy())).unwrap();
    let raw_transcript = tmp.path().join("s-1.jsonl");
    let synthetic_bearer = "synthetic_test_bearer_token_12345";
    std::fs::write(
        &raw_transcript,
        make_codex_fixture(
            "s1",
            &repo_norm,
            &format!("Bearer {synthetic_bearer} fixed lib"),
        ),
    )
    .unwrap();
    let emit: Emit = parse_agent_file("codex", &raw_transcript, TextMode::TieredRedacted).unwrap();
    let out_dir = tmp.path().join("out");
    let db_path = out_dir.join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    // Write roots.json so HostContext::standalone loads it from disk.
    let roots_cfg = vec![RegisteredRoot {
        id: "repo-main".to_string(),
        path: repo_dir.to_string_lossy().into_owned(),
        label: Some("Demo".to_string()),
        allow_subjects: vec!["local".to_string()],
        allow_inferred: true,
    }];
    std::fs::write(
        out_dir.join("roots.json"),
        serde_json::to_string_pretty(&roots_cfg).unwrap(),
    )
    .unwrap();

    // Unsigned standalone NoopSigner path.
    let ctx_unsigned = HostContext::standalone(&out_dir).unwrap();
    assert!(ctx_unsigned.signer.key_id().is_none());
    run_host_conformance(&ctx_unsigned, None, &repo_dir, false, synthetic_bearer);

    // Signed standalone Ed25519 + StaticKeyIdentity path.
    let signer = Arc::new(Ed25519Signer::generate("local-ed25519").unwrap());
    let static_id = Arc::new(StaticKeyIdentity::from_specs(vec![StaticKeySpec {
        subject: "local".to_string(),
        secret: "synthetic-static-key-42".to_string(),
        scopes: vec!["read".to_string()],
        persona: Some("operator".to_string()),
    }]));
    let ctx_signed = HostContext::standalone(&out_dir)
        .unwrap()
        .with_identity(static_id)
        .with_signer(signer);
    run_host_conformance(
        &ctx_signed,
        Some("synthetic-static-key-42"),
        &repo_dir,
        true,
        synthetic_bearer,
    );

    // Invalid credential fails cleanly.
    let bad = PackRequest {
        credential: Some("wrong-token"),
        root_id: Some("repo-main"),
        path: "src/lib.rs",
        observed_only: false,
        max_touches: 5,
        max_steps_per_session: 5,
    };
    assert!(build_signed_pack(&ctx_signed, &bad).is_err());

    // LocalIdentity resolves directly too.
    let local = LocalIdentity::default().resolve_caller(None).unwrap();
    assert_eq!(local.subject, "local");
    // Read-only unless the host opts in.
    assert_eq!(local.scopes, ["read"]);
    let writer = LocalWriterIdentity::default().resolve_caller(None).unwrap();
    assert_eq!(writer.scopes, ["read", "write"]);
    // A subject-only literal still builds the read-only caller.
    let named = LocalIdentity {
        subject: "worker".into(),
    }
    .resolve_caller(None)
    .unwrap();
    assert_eq!(
        (named.subject.as_str(), named.scopes.as_slice()),
        ("worker", &["read".to_string()][..])
    );
    let _ = NoopSigner;
}

// Mock Reliquary-TC host implementations plugged into the exact same traits.
struct MockReliquaryIdentity;
impl Identity for MockReliquaryIdentity {
    fn resolve_caller(&self, credential: Option<&str>) -> anyhow::Result<CallerIdentity> {
        anyhow::ensure!(credential == Some("jwt:reliquary-user"), "unauthorized");
        Ok(CallerIdentity {
            subject: "user:alice@reliquary".to_string(),
            persona: Some("vault-admin".to_string()),
            scopes: vec!["vault:read".to_string()],
            auth_kind: "oauth_jwt".to_string(),
        })
    }
}

struct MockReliquaryVaultAcl {
    inner: ConfigRootRegistry,
}
impl RootRegistryAcl for MockReliquaryVaultAcl {
    fn list_roots(&self, caller: &CallerIdentity) -> anyhow::Result<Vec<RegisteredRoot>> {
        self.inner.list_roots(caller)
    }
    fn resolve_path(
        &self,
        caller: &CallerIdentity,
        requested_path: &str,
        root_id: Option<&str>,
    ) -> anyhow::Result<ResolvedRootPath> {
        self.inner.resolve_path(caller, requested_path, root_id)
    }
}

struct MockReliquarySigner {
    ed: Ed25519Signer,
}
impl ProvenanceSigner for MockReliquarySigner {
    fn key_id(&self) -> Option<&str> {
        self.ed.key_id()
    }
    fn sign_bytes(&self, payload: &[u8]) -> anyhow::Result<Option<SignatureEnvelope>> {
        self.ed.sign_bytes(payload)
    }
    fn verify_bytes(&self, payload: &[u8], envelope: &SignatureEnvelope) -> anyhow::Result<bool> {
        self.ed.verify_bytes(payload, envelope)
    }
}

struct MockReliquaryRedaction;
impl RedactionPolicy for MockReliquaryRedaction {
    fn policy_name(&self) -> &'static str {
        "reliquary-vault-dlp"
    }
    fn redact_text(&self, input: &str) -> RedactionOutcome {
        let mut counts = BTreeMap::new();
        let mut text = input.to_string();
        let mut hits = 0usize;
        for marker in ["VAULT_SECRET_MARKER", "vault_secret_marker"] {
            if text.contains(marker) {
                hits += 1;
                text = text.replace(marker, "[VAULT_REDACTED]");
            }
        }
        if hits > 0 {
            counts.insert("vault_dlp".to_string(), hits);
        }
        RedactionOutcome {
            text,
            redactions: counts,
            total_hits: hits,
        }
    }
}

#[test]
fn same_conformance_suite_passes_with_mock_reliquary_implementations() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("vault-repo");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    let repo_norm = normalize_path(Some(&repo_dir.to_string_lossy())).unwrap();

    let raw_transcript = tmp.path().join("s-2.jsonl");
    std::fs::write(
        &raw_transcript,
        make_codex_fixture("s2", &repo_norm, "payload=VAULT_SECRET_MARKER"),
    )
    .unwrap();
    let emit = parse_agent_file("codex", &raw_transcript, TextMode::TieredRedacted).unwrap();
    let db_path = tmp.path().join("agentgraph.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let registry = ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "repo-main".to_string(),
        path: repo_dir.to_string_lossy().into_owned(),
        label: Some("Reliquary Vault".to_string()),
        allow_subjects: vec!["user:alice@reliquary".to_string()],
        allow_inferred: true,
    }]);

    let ctx = HostContext {
        identity: Arc::new(MockReliquaryIdentity),
        roots: Arc::new(MockReliquaryVaultAcl { inner: registry }),
        store: Arc::new(LocalDuckDbStore::new(db_path)),
        signer: Arc::new(MockReliquarySigner {
            ed: Ed25519Signer::generate("reliquary-git-ledger-1").unwrap(),
        }),
        redactor: Arc::new(MockReliquaryRedaction),
        embedder: Arc::new(NoopEmbedder),
    };

    run_host_conformance(
        &ctx,
        Some("jwt:reliquary-user"),
        &repo_dir,
        true,
        "VAULT_SECRET_MARKER",
    );
}

#[test]
fn cross_root_sessions_do_not_leak_steps_and_path_metadata_is_redacted() {
    let tmp = TempDir::new().unwrap();
    let allowed_repo = tmp.path().join("allowed-repo");
    let denied_repo = tmp.path().join("denied-repo");
    std::fs::create_dir_all(allowed_repo.join("src")).unwrap();
    std::fs::create_dir_all(&denied_repo).unwrap();

    let allowed_norm = normalize_path(Some(&allowed_repo.to_string_lossy())).unwrap();
    let denied_norm = normalize_path(Some(&denied_repo.to_string_lossy())).unwrap();
    let secret_file = format!("{allowed_norm}/src/VAULT_SECRET_MARKER.rs");
    let denied_file = format!("{denied_norm}/secret.rs");

    // Cross-root session touches BOTH an authorized path (with secret token in filename)
    // and a denied root path.
    let lines = [
        serde_json::json!({
            "type": "session_meta",
            "timestamp": "2026-12-08T10:00:00Z",
            "ordinal": 0,
            "payload": {"session_id": "thread-cross", "cwd": allowed_norm, "cli_version": "0.1.0", "originator": "codex"}
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:01Z",
            "ordinal": 1,
            "payload": {"type": "function_call", "name": "apply_patch", "call_id": "c1", "status": "completed", "input": format!("*** Update File: {secret_file}\n@@\n+1")}
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:02Z",
            "ordinal": 2,
            "payload": {"type": "function_call", "name": "apply_patch", "call_id": "c2", "status": "completed", "input": format!("*** Update File: {denied_file}\n@@\n+2")}
        }),
        serde_json::json!({
            "type": "response_item",
            "timestamp": "2026-12-08T10:00:03Z",
            "ordinal": 3,
            "payload": {"type": "message", "role": "assistant", "content": [{"type": "text", "text": "touched denied-repo confidential details"}]}
        }),
    ];
    let body = lines
        .into_iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let raw = tmp.path().join("cross.jsonl");
    std::fs::write(&raw, body).unwrap();

    let emit = parse_agent_file("codex", &raw, TextMode::TieredRedacted).unwrap();
    let db_path = tmp.path().join("cross.duckdb");
    load_full(&db_path, &[emit], false).unwrap();

    let registry = ConfigRootRegistry::from_roots(vec![RegisteredRoot {
        id: "allowed".to_string(),
        path: allowed_repo.to_string_lossy().into_owned(),
        label: None,
        allow_subjects: vec!["user:alice@reliquary".to_string()],
        allow_inferred: true,
    }]);
    let ctx = HostContext {
        identity: Arc::new(MockReliquaryIdentity),
        roots: Arc::new(MockReliquaryVaultAcl { inner: registry }),
        store: Arc::new(LocalDuckDbStore::new(db_path)),
        signer: Arc::new(MockReliquarySigner {
            ed: Ed25519Signer::generate("k1").unwrap(),
        }),
        redactor: Arc::new(MockReliquaryRedaction),
        embedder: Arc::new(NoopEmbedder),
    };

    let pack = build_signed_pack(
        &ctx,
        &PackRequest {
            credential: Some("jwt:reliquary-user"),
            root_id: Some("allowed"),
            path: "src/VAULT_SECRET_MARKER.rs",
            observed_only: false,
            max_touches: 20,
            max_steps_per_session: 50,
        },
    )
    .unwrap();

    assert_eq!(pack.touches.len(), 1);
    assert!(
        pack.steps.is_empty(),
        "cross-root session steps must not be exported when session touched a denied root"
    );
    assert!(!pack.subject_path.contains("VAULT_SECRET_MARKER"));
    assert!(!pack.touches[0].path.contains("VAULT_SECRET_MARKER"));
    assert!(!pack.touches[0].path_key.contains("vault_secret_marker"));
    assert!(pack.redaction_hits > 0);
    assert!(verify_evidence_pack(ctx.signer.as_ref(), &pack).unwrap());
}
