//! Local read-only web UI bound strictly to loopback (`127.0.0.1`, `::1`)
//! or Tailscale tailnet addresses (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`).
//! Serves the project/session browser, threaded session reader with diffs and
//! find-in-session, analytics views, and the file-history graph view.

use crate::analytics::{AnalyticsQuery, AnalyticsReport, query_full_analytics};
use crate::git_anchor::{CommitTouchBadge, query_session_commit_badges, run_git};
use crate::git_hooks::{
    BlameLineEntry, NoteSignatureStatus, blame_file, inspect_commit_note_signature,
    load_signing_pubkey_if_present,
};
use crate::host::path_within_root;
use crate::inventory::{
    InstalledSkill, LessonLifecycleState, LessonsMineConfig, MissingSkill, ModelPinnedSkill,
    PlurCandidate, SkillsScanConfig, SkillsSummary, apply_lesson_lifecycle, build_skills_inventory,
    default_skills_scan_config, mine_lessons,
};
use crate::paths::path_key;
use crate::redact::{RedactionMode, redact_lines_for_mode, redact_text_for_mode};
use crate::session_ops::{AnnotationsStore, BookmarkEntry, load_annotations};
use crate::store::{con_has_provenance, is_schema_v1};
use anyhow::{Context, bail};
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderValue, Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::Utc;
use duckdb::types::Value as DuckVal;
use duckdb::{AccessMode, Config, Connection, params, params_from_iter};
use futures_core::Stream;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("../assets/index.html");
const STYLES_CSS: &str = include_str!("../assets/styles.css");
const APP_JS: &str = include_str!("../assets/app.js");

const MAX_LIST_LIMIT: usize = 200;
const MAX_STEP_LIMIT: usize = 500;
const MAX_DIFF_LINES: usize = 160;

// ---------------------------------------------------------------------------
// 1. Strict Localhost / Tailnet Bind Guard
// ---------------------------------------------------------------------------

/// Return `true` iff `ip` is a loopback (`127.0.0.0/8`, `::1`) or Tailscale tailnet
/// address (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`). Rejects `0.0.0.0`, `::`, LAN, and public IPs.
#[must_use]
pub fn is_allowed_local_or_tailnet_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4),
        IpAddr::V6(v6) => is_allowed_ipv6(v6),
    }
}

fn is_allowed_ipv4(v4: Ipv4Addr) -> bool {
    if v4.is_loopback() {
        return true;
    }
    // Tailscale CGNAT space: 100.64.0.0/10
    let bits = u32::from(v4);
    (bits & 0xFFC0_0000) == 0x6440_0000
}

fn is_allowed_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_allowed_ipv4(mapped);
    }
    let segs = v6.segments();
    // Tailscale ULA prefix: fd7a:115c:a1e0::/48
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

/// Parse and validate `--bind` host/IP strictly against loopback or Tailscale ranges.
pub fn parse_and_validate_bind_ip(raw: &str) -> anyhow::Result<IpAddr> {
    let trimmed = raw.trim();
    let candidate = if trimmed.eq_ignore_ascii_case("localhost") {
        "127.0.0.1"
    } else {
        trimmed
    };
    let ip: IpAddr = candidate.parse().with_context(|| {
        format!("invalid bind IP '{raw}' (expected 127.0.0.1, ::1, or tailnet IP)")
    })?;
    if !is_allowed_local_or_tailnet_ip(ip) {
        bail!(
            "refusing non-local bind address '{ip}': UI may bind only to loopback (127.0.0.1, ::1) or Tailscale tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48)"
        );
    }
    Ok(ip)
}

// ---------------------------------------------------------------------------
// 2. App State & Server Construction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WebUiConfig {
    pub db_path: PathBuf,
    pub out_dir: PathBuf,
    pub bind_ip: IpAddr,
    pub port: u16,
    pub redaction: RedactionMode,
    /// Optional API bearer/header token. Required automatically (CSPRNG-generated
    /// if omitted) when binding a non-loopback tailnet interface.
    pub auth_token: Option<String>,
}

#[derive(Clone)]
pub struct UiState {
    pub db_path: PathBuf,
    pub out_dir: PathBuf,
    pub redaction: RedactionMode,
    pub auth_token: Option<String>,
}

impl UiState {
    fn redact(&self, s: &str) -> String {
        redact_text_for_mode(s, self.redaction)
    }

    fn redact_opt(&self, s: Option<String>) -> Option<String> {
        s.map(|v| self.redact(&v))
    }
}

fn generate_ephemeral_token() -> anyhow::Result<String> {
    let mut buf = [0u8; 24];
    getrandom::fill(&mut buf)
        .map_err(|e| anyhow::anyhow!("CSPRNG failed generating UI auth token: {e}"))?;
    let mut hex = String::with_capacity(buf.len() * 2);
    for b in buf {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

fn resolve_ui_auth_token(
    bind_ip: IpAddr,
    provided: Option<String>,
) -> anyhow::Result<(Option<String>, bool)> {
    if let Some(raw) = provided {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok((Some(trimmed.to_string()), false));
        }
    }
    if !bind_ip.is_loopback() {
        return Ok((Some(generate_ephemeral_token()?), true));
    }
    Ok((None, false))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn extract_request_token(req: &Request<axum::body::Body>) -> Option<&str> {
    if let Some(val) = req
        .headers()
        .get("x-agent-graph-token")
        .and_then(|v| v.to_str().ok())
    {
        let t = val.trim();
        if !t.is_empty() {
            return Some(t);
        }
    }
    if let Some(val) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = val.trim();
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            let tok = trimmed[7..].trim();
            if !tok.is_empty() {
                return Some(tok);
            }
        }
    }
    None
}

fn is_loopback_authority(authority: &str) -> bool {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return false;
        };
        let Ok(v6) = inside.parse::<Ipv6Addr>() else {
            return false;
        };
        if !v6.is_loopback() {
            return false;
        }
        return after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok());
    }
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        return v6.is_loopback();
    }
    let host = match trimmed.split_once(':') {
        Some((h, port)) => {
            if port.is_empty() || port.parse::<u16>().is_err() {
                return false;
            }
            h
        }
        None => trimmed,
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let after_scheme = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else {
        return false;
    };
    is_loopback_authority(after_scheme)
}

async fn api_auth_mw(
    State(st): State<Arc<UiState>>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    if req.uri().path().starts_with("/api/") {
        if let Some(ref expected) = st.auth_token {
            let authorized = extract_request_token(&req)
                .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()));
            if !authorized {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "authentication required: supply Authorization: Bearer <token> or X-Agent-Graph-Token"
                    })),
                )
                    .into_response();
            }
        } else {
            // Protect unauthenticated loopback mode against DNS rebinding and cross-site requests.
            let host_ok = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .is_some_and(is_loopback_authority);
            let origin_ok = req
                .headers()
                .get(header::ORIGIN)
                .is_none_or(|v| v.to_str().ok().is_some_and(is_loopback_origin));
            let cross_site = req
                .headers()
                .get("sec-fetch-site")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("cross-site"));
            if !host_ok || !origin_ok || cross_site {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "forbidden: non-loopback Host/Origin rejected on unauthenticated local API"
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// Validate config, resolve tailnet/configured auth token, and construct the router.
pub fn build_web_ui_router(cfg: WebUiConfig) -> anyhow::Result<(Router, Option<String>)> {
    if !is_allowed_local_or_tailnet_ip(cfg.bind_ip) {
        bail!("refusing disallowed bind IP {}", cfg.bind_ip);
    }
    if !cfg.db_path.is_file() {
        bail!("DuckDB store not found at {}", cfg.db_path.display());
    }
    let (auth_token, _) = resolve_ui_auth_token(cfg.bind_ip, cfg.auth_token)?;
    let state = Arc::new(UiState {
        db_path: cfg.db_path,
        out_dir: cfg.out_dir,
        redaction: cfg.redaction,
        auth_token: auth_token.clone(),
    });
    Ok((build_router(state), auth_token))
}

/// Bind TCP listener and return `(SocketAddr, TcpListener, Router)` cleanly for tests & CLI.
pub async fn prepare_web_ui(cfg: WebUiConfig) -> anyhow::Result<(SocketAddr, TcpListener, Router)> {
    let bind_ip = cfg.bind_ip;
    let port = cfg.port;
    let (app, _) = build_web_ui_router(cfg)?;
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, port)).await?;
    let local_addr = listener.local_addr()?;
    Ok((local_addr, listener, app))
}

/// Start the read-only local web UI server blocking on a multi-threaded Tokio runtime.
pub fn run_web_ui_blocking(mut cfg: WebUiConfig) -> anyhow::Result<()> {
    let (token, generated) = resolve_ui_auth_token(cfg.bind_ip, cfg.auth_token.take())?;
    cfg.auth_token = token.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let (addr, listener, app) = prepare_web_ui(cfg).await?;
        eprintln!("agent-graph UI listening (read-only) on http://{addr}");
        if generated && let Some(ref tok) = token {
            eprintln!("Tailnet bind detected; ephemeral /api/* auth token: {tok}");
        } else if token.is_some() {
            eprintln!("UI /api/* authentication enabled (configured token)");
        }
        axum::serve(listener, app).await?;
        Ok(())
    })
}

/// Build the strictly read-only GET router with CSP, security headers, and optional token auth.
pub fn build_router(state: Arc<UiState>) -> Router {
    Router::new()
        .route("/", get(handle_index))
        .route("/styles.css", get(handle_styles))
        .route("/app.js", get(handle_js))
        .route("/api/overview", get(handle_overview))
        .route("/api/sessions", get(handle_sessions))
        .route("/api/sessions/{session_id}", get(handle_session_detail))
        .route("/api/analytics", get(handle_analytics))
        .route("/api/files", get(handle_files))
        .route("/api/file-history", get(handle_file_history))
        .route("/api/lessons", get(handle_lessons))
        .route("/api/skills", get(handle_skills))
        .route("/api/blame", get(handle_blame))
        .route("/api/live", get(handle_live_sse))
        .layer(middleware::from_fn_with_state(state.clone(), api_auth_mw))
        .layer(middleware::from_fn(security_headers_mw))
        .with_state(state)
}

async fn security_headers_mw(req: Request<axum::body::Body>, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

async fn handle_index() -> impl IntoResponse {
    Html(INDEX_HTML)
}

async fn handle_styles() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLES_CSS,
    )
}

async fn handle_js() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "application/javascript; charset=utf-8",
        )],
        APP_JS,
    )
}

struct ApiError(anyhow::Error, StatusCode);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.1, Json(json!({ "error": format!("{:#}", self.0) }))).into_response()
    }
}

fn open_ro(db_path: &Path) -> anyhow::Result<Connection> {
    Ok(Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?)
}

fn table_exists(con: &Connection, table: &str) -> bool {
    con.query_row(
        "SELECT COUNT(*) FROM information_schema.tables WHERE lower(table_name) = lower(?)",
        params![table],
        |r| r.get::<_, i64>(0),
    )
    .unwrap_or(0)
        > 0
}

fn has_step_cost(con: &Connection) -> bool {
    con.prepare("SELECT cost_usd FROM steps LIMIT 0").is_ok()
}

fn opt_duck(s: Option<&str>) -> DuckVal {
    match s.filter(|v| !v.trim().is_empty()) {
        Some(v) => DuckVal::Text(v.to_string()),
        None => DuckVal::Null,
    }
}

// ---------------------------------------------------------------------------
// 3. Handlers: Overview & Sessions Browser
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct OverviewPayload {
    pub sessions: i64,
    pub steps: i64,
    pub tool_calls: i64,
    pub file_touches: i64,
    pub commit_links: i64,
    pub bookmarks: usize,
    pub redaction_mode: String,
    pub agents: Vec<String>,
    pub sources: Vec<String>,
    pub projects: Vec<String>,
    pub tags: Vec<String>,
}

async fn handle_overview(
    State(st): State<Arc<UiState>>,
) -> Result<Json<OverviewPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || compute_overview(&st))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|e| ApiError(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(payload))
}

pub fn compute_overview(st: &UiState) -> anyhow::Result<OverviewPayload> {
    let con = open_ro(&st.db_path)?;
    let v1 = is_schema_v1(&st.db_path)?;
    let has_prov = con_has_provenance(&con)?;
    let ann = load_annotations(&st.out_dir)?;
    let mut bookmark_tags_by_sid: HashMap<String, BTreeSet<String>> = HashMap::new();
    for bm in &ann.bookmarks {
        let entry = bookmark_tags_by_sid
            .entry(bm.session_id.clone())
            .or_default();
        for t in &bm.tags {
            entry.insert(t.clone());
        }
    }

    let sessions: i64 = con.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?;
    let steps: i64 = con.query_row("SELECT COUNT(*) FROM steps", [], |r| r.get(0))?;
    let tool_calls: i64 = con.query_row("SELECT COUNT(*) FROM tool_calls", [], |r| r.get(0))?;
    let file_touches: i64 = con.query_row("SELECT COUNT(*) FROM file_touches", [], |r| r.get(0))?;
    let commit_links: i64 = if table_exists(&con, "commit_links") {
        con.query_row("SELECT COUNT(*) FROM commit_links", [], |r| r.get(0))
            .unwrap_or(0)
    } else {
        0
    };

    let mut agents = BTreeSet::new();
    let mut stmt = con.prepare("SELECT DISTINCT agent FROM sessions WHERE agent IS NOT NULL")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        if let Ok(a) = r.get::<_, String>(0) {
            agents.insert(a);
        }
    }

    let mut sources = BTreeSet::new();
    if !v1 && has_prov {
        let mut s_stmt =
            con.prepare("SELECT DISTINCT coalesce(source_id, 'local') FROM sessions")?;
        let mut s_rows = s_stmt.query([])?;
        while let Some(r) = s_rows.next()? {
            if let Ok(src) = r.get::<_, String>(0) {
                sources.insert(src);
            }
        }
    } else {
        sources.insert("local".to_string());
    }

    let mut projects = BTreeSet::new();
    let mut p_stmt = con.prepare(
        "SELECT DISTINCT project FROM sessions WHERE project IS NOT NULL AND project != ''",
    )?;
    let mut p_rows = p_stmt.query([])?;
    while let Some(r) = p_rows.next()? {
        if let Ok(p) = r.get::<_, String>(0) {
            projects.insert(st.redact(&p));
        }
    }
    for sa in ann.sessions.values() {
        if let Some(ref mp) = sa.manual_project {
            projects.insert(st.redact(mp));
        }
    }

    let mut tags = BTreeSet::new();
    for bm in &ann.bookmarks {
        for t in &bm.tags {
            tags.insert(st.redact(t));
        }
    }
    for sa in ann.sessions.values() {
        for t in &sa.tags {
            tags.insert(st.redact(t));
        }
    }

    Ok(OverviewPayload {
        sessions,
        steps,
        tool_calls,
        file_touches,
        commit_links,
        bookmarks: ann.bookmarks.len(),
        redaction_mode: st.redaction.as_str().to_string(),
        agents: agents.into_iter().collect(),
        sources: sources.into_iter().collect(),
        projects: projects.into_iter().collect(),
        tags: tags.into_iter().collect(),
    })
}

#[derive(Debug, Deserialize)]
pub struct SessionsParams {
    pub project: Option<String>,
    pub agent: Option<String>,
    pub source_id: Option<String>,
    pub q: Option<String>,
    pub tag: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct SessionCard {
    pub session_id: String,
    pub agent: String,
    pub source_id: String,
    pub source_kind: String,
    pub title: Option<String>,
    pub project: Option<String>,
    pub model: Option<String>,
    pub git_branch: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub is_subagent: bool,
    pub parent_session_id: Option<String>,
    pub n_steps: i64,
    pub n_tool_calls: i64,
    pub source_pruned: bool,
    pub tags: Vec<String>,
    pub commit_badge: Option<CommitTouchBadge>,
}

#[derive(Debug, Serialize)]
pub struct SessionsPayload {
    pub sessions: Vec<SessionCard>,
}

async fn handle_sessions(
    State(st): State<Arc<UiState>>,
    Query(q): Query<SessionsParams>,
) -> Result<Json<SessionsPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_sessions_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|e| ApiError(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(payload))
}

pub fn query_sessions_ui(st: &UiState, q: SessionsParams) -> anyhow::Result<SessionsPayload> {
    let con = open_ro(&st.db_path)?;
    let v1 = is_schema_v1(&st.db_path)?;
    let has_prov = con_has_provenance(&con)?;
    let ann = load_annotations(&st.out_dir)?;
    let mut bookmark_tags_by_sid: HashMap<String, BTreeSet<String>> = HashMap::new();
    for bm in &ann.bookmarks {
        let entry = bookmark_tags_by_sid
            .entry(bm.session_id.clone())
            .or_default();
        for t in &bm.tags {
            entry.insert(t.clone());
        }
    }

    let limit = q.limit.unwrap_or(60).clamp(1, MAX_LIST_LIMIT);
    let offset = q.offset.unwrap_or(0);
    let q_low =
        q.q.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
    let proj_low = q
        .project
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let tag_low = q
        .tag
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let extra_cols = if v1 {
        "FALSE AS is_subagent, NULL::VARCHAR AS parent_session_id, FALSE AS source_pruned"
    } else {
        "coalesce(is_subagent, FALSE), parent_session_id, coalesce(source_pruned, FALSE)"
    };
    let prov_cols = if !v1 && has_prov {
        "coalesce(source_id, 'local'), coalesce(source_kind, 'local')"
    } else {
        "'local', 'local'"
    };
    let src_col = if !v1 && has_prov {
        "coalesce(source_id, 'local')"
    } else {
        "'local'"
    };

    let sql = format!(
        "SELECT session_id, agent, title, project, model, git_branch, \
                started_at::VARCHAR, ended_at::VARCHAR, \
                coalesce(n_steps, 0)::BIGINT, coalesce(n_tool_calls, 0)::BIGINT, \
                {extra_cols}, {prov_cols} \
         FROM sessions \
         WHERE (? IS NULL OR agent = ?) \
           AND (? IS NULL OR {src_col} = ?) \
         ORDER BY ended_at DESC NULLS LAST, session_id ASC"
    );

    let params_vec = vec![
        opt_duck(q.agent.as_deref()),
        opt_duck(q.agent.as_deref()),
        opt_duck(q.source_id.as_deref()),
        opt_duck(q.source_id.as_deref()),
    ];
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(params_vec))?;

    let mut candidates = Vec::new();
    let mut skipped = 0usize;
    while let Some(r) = rows.next()? {
        let sid: String = r.get(0)?;
        let agent: String = r.get(1)?;
        let title: Option<String> = r.get(2)?;
        let project: Option<String> = r.get(3)?;
        let model: Option<String> = r.get(4)?;
        let git_branch: Option<String> = r.get(5)?;
        let started_at: Option<String> = r.get(6)?;
        let ended_at: Option<String> = r.get(7)?;
        let n_steps: i64 = r.get(8)?;
        let n_tool_calls: i64 = r.get(9)?;
        let is_subagent: bool = r.get(10)?;
        let parent_session_id: Option<String> = r.get(11)?;
        let source_pruned: bool = r.get(12)?;
        let source_id: String = r.get(13)?;
        let source_kind: String = r.get(14)?;

        let s_ann = ann.sessions.get(&sid);
        let eff_proj = s_ann.and_then(|a| a.manual_project.clone()).or(project);
        let mut combined_tags = BTreeSet::new();
        if let Some(a) = s_ann {
            for t in &a.tags {
                combined_tags.insert(st.redact(t));
            }
        }
        if let Some(b_tags) = bookmark_tags_by_sid.get(&sid) {
            for t in b_tags {
                combined_tags.insert(st.redact(t));
            }
        }
        let tags: Vec<String> = combined_tags.into_iter().collect();

        if let Some(ref pf) = proj_low {
            let matched = eff_proj
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(pf));
            if !matched {
                continue;
            }
        }
        if let Some(ref tf) = tag_low
            && !tags.iter().any(|t| t.to_ascii_lowercase() == *tf)
        {
            continue;
        }
        if let Some(ref ql) = q_low {
            let hay = format!(
                "{} {} {} {} {}",
                sid,
                title.as_deref().unwrap_or(""),
                model.as_deref().unwrap_or(""),
                git_branch.as_deref().unwrap_or(""),
                eff_proj.as_deref().unwrap_or(""),
            )
            .to_ascii_lowercase();
            if !hay.contains(ql) {
                continue;
            }
        }

        if skipped < offset {
            skipped += 1;
            continue;
        }
        candidates.push((
            sid,
            agent,
            source_id,
            source_kind,
            title,
            eff_proj,
            model,
            git_branch,
            started_at,
            ended_at,
            is_subagent,
            parent_session_id,
            n_steps,
            n_tool_calls,
            source_pruned,
            tags,
        ));
        if candidates.len() >= limit {
            break;
        }
    }

    let sids: Vec<String> = candidates.iter().map(|c| c.0.clone()).collect();
    let badges = query_session_commit_badges(&st.db_path, Some(&sids));

    let sessions = candidates
        .into_iter()
        .map(
            |(
                session_id,
                agent,
                source_id,
                source_kind,
                title,
                project,
                model,
                git_branch,
                started_at,
                ended_at,
                is_subagent,
                parent_session_id,
                n_steps,
                n_tool_calls,
                source_pruned,
                tags,
            )| {
                let mut cb = badges.get(&session_id).cloned();
                if let Some(ref mut badge) = cb {
                    badge.subject = st.redact(&badge.subject);
                }
                SessionCard {
                    session_id,
                    agent,
                    source_id,
                    source_kind,
                    title: st.redact_opt(title),
                    project: st.redact_opt(project),
                    model: st.redact_opt(model),
                    git_branch: st.redact_opt(git_branch),
                    started_at,
                    ended_at,
                    is_subagent,
                    parent_session_id,
                    n_steps,
                    n_tool_calls,
                    source_pruned,
                    tags,
                    commit_badge: cb,
                }
            },
        )
        .collect();

    Ok(SessionsPayload { sessions })
}

// ---------------------------------------------------------------------------
// 4. Handler: Threaded Session Reader (Diffs, Subagents, Tokens, Commits)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct SessionDetailParams {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub around_seq: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct UiToolCall {
    pub call_id: String,
    pub raw_tool: String,
    pub tool_class: String,
    pub ok: Option<bool>,
    pub nested: bool,
    pub arg_preview: Option<String>,
    pub diff_lines: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct UiFileTouch {
    pub path: String,
    pub op: String,
    pub fidelity: String,
}

#[derive(Debug, Serialize)]
pub struct UiStep {
    pub step_id: String,
    pub seq: i64,
    pub role: String,
    pub kind: String,
    pub ts: Option<String>,
    pub is_thinking: bool,
    pub text: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub cost_usd: Option<f64>,
    pub tool_calls: Vec<UiToolCall>,
    pub file_touches: Vec<UiFileTouch>,
}

#[derive(Debug, Serialize)]
pub struct SubagentSummary {
    pub session_id: String,
    pub agent: String,
    pub title: Option<String>,
    pub n_steps: i64,
}

#[derive(Debug, Serialize)]
pub struct SessionCommitSummary {
    pub commit_sha: String,
    pub status: String,
    pub subject: String,
    pub agent_lines: i64,
    pub human_lines: i64,
    pub confidence: f64,
    pub signature_status: String,
}

#[derive(Debug, Serialize)]
pub struct SessionDetailPayload {
    pub session_id: String,
    pub agent: String,
    pub source_id: String,
    pub source_kind: String,
    pub title: Option<String>,
    pub project: Option<String>,
    pub model: Option<String>,
    pub git_branch: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub parent_session_id: Option<String>,
    pub tags: Vec<String>,
    pub bookmarks: Vec<BookmarkEntry>,
    pub subagents: Vec<SubagentSummary>,
    pub commits: Vec<SessionCommitSummary>,
    pub total_steps: i64,
    pub offset: i64,
    pub has_more: bool,
    pub steps: Vec<UiStep>,
}

fn extract_tool_diff_lines(
    preview: Option<&str>,
    redact_fn: &dyn Fn(&str) -> String,
) -> Vec<String> {
    let Some(raw) = preview else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    if let Ok(val) = serde_json::from_str::<Value>(raw) {
        if let Some(patch) = val
            .get("patch")
            .or_else(|| val.get("diff"))
            .and_then(Value::as_str)
        {
            for l in patch.lines().take(MAX_DIFF_LINES) {
                lines.push(redact_fn(l));
            }
            return lines;
        }
        let old_s = val
            .get("old_string")
            .or_else(|| val.get("TargetContent"))
            .and_then(Value::as_str);
        let new_s = val
            .get("new_string")
            .or_else(|| val.get("ReplacementContent"))
            .and_then(Value::as_str);
        if old_s.is_some() || new_s.is_some() {
            lines.push("@@ edit @@".to_string());
            if let Some(o) = old_s {
                for l in o.lines().take(MAX_DIFF_LINES / 2) {
                    lines.push(format!("-{}", redact_fn(l)));
                }
            }
            if let Some(n) = new_s {
                for l in n.lines().take(MAX_DIFF_LINES / 2) {
                    lines.push(format!("+{}", redact_fn(l)));
                }
            }
            return lines;
        }
        if let Some(edits) = val.get("edits").and_then(Value::as_array) {
            for (idx, ed) in edits.iter().enumerate() {
                if lines.len() >= MAX_DIFF_LINES {
                    break;
                }
                lines.push(format!("@@ edit {} @@", idx + 1));
                if let Some(o) = ed
                    .get("Target")
                    .or_else(|| ed.get("old_string"))
                    .and_then(Value::as_str)
                {
                    for l in o.lines().take(40) {
                        lines.push(format!("-{}", redact_fn(l)));
                    }
                }
                if let Some(n) = ed
                    .get("Replacement")
                    .or_else(|| ed.get("new_string"))
                    .and_then(Value::as_str)
                {
                    for l in n.lines().take(40) {
                        lines.push(format!("+{}", redact_fn(l)));
                    }
                }
            }
            return lines;
        }
        if let Some(content) = val
            .get("content")
            .or_else(|| val.get("file_text"))
            .and_then(Value::as_str)
        {
            lines.push("@@ write @@".to_string());
            for l in content.lines().take(MAX_DIFF_LINES - 1) {
                lines.push(format!("+{}", redact_fn(l)));
            }
        }
    } else if raw.contains("+++") || raw.contains("--- ") || raw.contains("@@") {
        for l in raw.lines().take(MAX_DIFF_LINES) {
            lines.push(redact_fn(l));
        }
    }
    lines
}

async fn handle_session_detail(
    State(st): State<Arc<UiState>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<SessionDetailParams>,
) -> Result<Json<SessionDetailPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_session_detail(&st, &session_id, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?;
    match payload {
        Ok(Some(v)) => Ok(Json(v)),
        Ok(None) => Err(ApiError(
            anyhow::anyhow!("session not found"),
            StatusCode::NOT_FOUND,
        )),
        Err(e) => Err(ApiError(e, StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

pub fn query_session_detail(
    st: &UiState,
    session_id: &str,
    q: SessionDetailParams,
) -> anyhow::Result<Option<SessionDetailPayload>> {
    let con = open_ro(&st.db_path)?;
    let v1 = is_schema_v1(&st.db_path)?;
    let has_prov = con_has_provenance(&con)?;
    let has_cost = !v1 && has_step_cost(&con);
    let ann: AnnotationsStore = load_annotations(&st.out_dir)?;

    let extra_cols = if v1 {
        "NULL::VARCHAR AS parent_session_id"
    } else {
        "parent_session_id"
    };
    let prov_cols = if !v1 && has_prov {
        "coalesce(source_id, 'local'), coalesce(source_kind, 'local')"
    } else {
        "'local', 'local'"
    };
    let sess_sql = format!(
        "SELECT session_id, agent, title, project, model, git_branch, \
                started_at::VARCHAR, ended_at::VARCHAR, {extra_cols}, {prov_cols} \
         FROM sessions WHERE session_id = ?"
    );
    let meta = con.query_row(&sess_sql, params![session_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, Option<String>>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, Option<String>>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, String>(9)?,
            r.get::<_, String>(10)?,
        ))
    });
    let Ok((
        sid,
        agent,
        title,
        project,
        model,
        git_branch,
        started_at,
        ended_at,
        parent_session_id,
        source_id,
        source_kind,
    )) = meta
    else {
        return Ok(None);
    };

    let s_ann = ann.sessions.get(&sid);
    let eff_proj = s_ann.and_then(|a| a.manual_project.clone()).or(project);
    let tags: Vec<String> = s_ann
        .map(|a| a.tags.iter().map(|t| st.redact(t)).collect())
        .unwrap_or_default();
    let bookmarks: Vec<BookmarkEntry> = ann
        .bookmarks
        .into_iter()
        .filter(|b| b.session_id == sid)
        .map(|mut b| {
            b.note = st.redact(&b.note);
            b.tags = b.tags.into_iter().map(|t| st.redact(&t)).collect();
            b
        })
        .collect();

    let mut subagents = Vec::new();
    if !v1 {
        let mut sub_stmt = con.prepare(
            "SELECT session_id, agent, title, coalesce(n_steps, 0)::BIGINT \
             FROM sessions WHERE parent_session_id = ? ORDER BY started_at ASC NULLS LAST",
        )?;
        let mut sub_rows = sub_stmt.query(params![&sid])?;
        while let Some(r) = sub_rows.next()? {
            subagents.push(SubagentSummary {
                session_id: r.get(0)?,
                agent: r.get(1)?,
                title: st.redact_opt(r.get(2)?),
                n_steps: r.get(3)?,
            });
        }
    }

    let mut commits = Vec::new();
    if table_exists(&con, "commit_links") {
        let trusted_pubkeys: Vec<String> = load_signing_pubkey_if_present(&st.out_dir)
            .into_iter()
            .collect();
        let mut sig_cache: HashMap<(String, String), NoteSignatureStatus> = HashMap::new();
        let mut c_stmt = con.prepare(
            "SELECT commit_sha, coalesce(status, 'landed'), coalesce(subject, ''), \
                    coalesce(agent_lines, 0)::BIGINT, coalesce(human_lines, 0)::BIGINT, \
                    coalesce(confidence, 0.0), coalesce(repo_path, '') \
             FROM commit_links WHERE session_id = ? ORDER BY commit_ts DESC NULLS LAST",
        )?;
        let mut c_rows = c_stmt.query(params![&sid])?;
        while let Some(r) = c_rows.next()? {
            let sha: String = r.get(0)?;
            let repo_path: String = r.get(6)?;
            let sig_status = *sig_cache
                .entry((repo_path.clone(), sha.clone()))
                .or_insert_with(|| {
                    inspect_commit_note_signature(Path::new(&repo_path), &sha, &trusted_pubkeys)
                });
            commits.push(SessionCommitSummary {
                commit_sha: sha,
                status: r.get(1)?,
                subject: st.redact(&r.get::<_, String>(2)?),
                agent_lines: r.get(3)?,
                human_lines: r.get(4)?,
                confidence: r.get(5)?,
                signature_status: sig_status.as_str().to_string(),
            });
        }
    }

    let limit = q.limit.unwrap_or(400).clamp(1, MAX_STEP_LIMIT) as i64;
    let offset = if let Some(explicit_offset) = q.offset {
        explicit_offset as i64
    } else if let Some(around_seq) = q.around_seq {
        let before_count: i64 = con
            .query_row(
                "SELECT COUNT(*)::BIGINT FROM steps WHERE session_id = ? AND seq < ?",
                params![&sid, around_seq],
                |r| r.get(0),
            )
            .unwrap_or(0);
        before_count.saturating_sub(limit / 2).max(0)
    } else {
        0
    };
    let total_steps: i64 = con
        .query_row(
            "SELECT COUNT(*)::BIGINT FROM steps WHERE session_id = ?",
            params![&sid],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let tok_sql = if v1 {
        "NULL::BIGINT, NULL::BIGINT, NULL::BIGINT, NULL::BIGINT"
    } else {
        "input_tokens, output_tokens, cache_write_tokens, cache_read_tokens"
    };
    let cost_sql = if has_cost { "cost_usd" } else { "NULL::DOUBLE" };
    let step_sql = format!(
        "SELECT step_id, seq, coalesce(role, ''), coalesce(kind, ''), ts::VARCHAR, text, {tok_sql}, {cost_sql} \
         FROM steps WHERE session_id = ? ORDER BY seq ASC LIMIT ? OFFSET ?"
    );
    let mut step_stmt = con.prepare(&step_sql)?;
    let mut step_rows = step_stmt.query(params![&sid, limit, offset])?;

    let mut steps = Vec::new();
    let mut idx_map = HashMap::new();
    while let Some(r) = step_rows.next()? {
        let step_id: String = r.get(0)?;
        let kind: String = r.get(3)?;
        let is_thinking = kind.contains("thinking") || kind.contains("reasoning");
        idx_map.insert(step_id.clone(), steps.len());
        steps.push(UiStep {
            step_id,
            seq: r.get(1)?,
            role: r.get(2)?,
            kind,
            ts: r.get(4)?,
            is_thinking,
            text: st.redact_opt(r.get(5)?),
            input_tokens: r.get(6)?,
            output_tokens: r.get(7)?,
            cache_write_tokens: r.get(8)?,
            cache_read_tokens: r.get(9)?,
            cost_usd: r.get(10)?,
            tool_calls: Vec::new(),
            file_touches: Vec::new(),
        });
    }

    if !steps.is_empty() {
        let mut tc_stmt = con.prepare(
            "SELECT step_id, call_id, coalesce(raw_tool, ''), coalesce(tool_class, ''), \
                    ok, coalesce(nested, FALSE), arg_preview \
             FROM tool_calls WHERE session_id = ? ORDER BY ts ASC NULLS LAST, call_id ASC",
        )?;
        let mut tc_rows = tc_stmt.query(params![&sid])?;
        let red_fn = |line: &str| st.redact(line);
        while let Some(r) = tc_rows.next()? {
            let st_id: String = r.get(0)?;
            if let Some(&idx) = idx_map.get(&st_id) {
                let raw_prev: Option<String> = r.get(6)?;
                let diff_lines = extract_tool_diff_lines(raw_prev.as_deref(), &red_fn);
                steps[idx].tool_calls.push(UiToolCall {
                    call_id: r.get(1)?,
                    raw_tool: r.get(2)?,
                    tool_class: r.get(3)?,
                    ok: r.get(4)?,
                    nested: r.get(5)?,
                    arg_preview: st.redact_opt(raw_prev),
                    diff_lines,
                });
            }
        }

        let ft_sql = "SELECT step_id, path, coalesce(op, ''), coalesce(fidelity, '') FROM file_touches WHERE session_id = ?";
        let mut ft_stmt = con.prepare(ft_sql)?;
        let mut ft_rows = ft_stmt.query(params![&sid])?;
        while let Some(r) = ft_rows.next()? {
            let st_opt: Option<String> = r.get(0)?;
            if let Some(ref st_id) = st_opt
                && let Some(&idx) = idx_map.get(st_id)
            {
                steps[idx].file_touches.push(UiFileTouch {
                    path: st.redact(&r.get::<_, String>(1)?),
                    op: r.get(2)?,
                    fidelity: r.get(3)?,
                });
            }
        }
    }

    let has_more = offset.saturating_add(steps.len() as i64) < total_steps;

    Ok(Some(SessionDetailPayload {
        session_id: sid,
        agent,
        source_id,
        source_kind,
        title: st.redact_opt(title),
        project: st.redact_opt(eff_proj),
        model: st.redact_opt(model),
        git_branch: st.redact_opt(git_branch),
        started_at,
        ended_at,
        parent_session_id,
        tags,
        bookmarks,
        subagents,
        commits,
        total_steps,
        offset,
        has_more,
        steps,
    }))
}

// ---------------------------------------------------------------------------
// 5. Handler: Analytics View
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AnalyticsParams {
    pub days: Option<u32>,
    pub agent: Option<String>,
    pub source_id: Option<String>,
    pub project: Option<String>,
}

async fn handle_analytics(
    State(st): State<Arc<UiState>>,
    Query(q): Query<AnalyticsParams>,
) -> Result<Json<AnalyticsReport>, ApiError> {
    let report = tokio::task::spawn_blocking(move || {
        let since = q.days.filter(|&d| d > 0).map(|d| {
            (Utc::now() - chrono::Duration::days(i64::from(d)))
                .naive_utc()
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        });
        query_full_analytics(
            &st.db_path,
            &AnalyticsQuery {
                project_prefix: q.project,
                agent: q.agent,
                source_id: q.source_id,
                since,
                until: None,
                include_pruned: false,
                session_ids: None,
                incident_limit: 20,
                skill_limit: 25,
                mcp_limit: 25,
            },
        )
    })
    .await
    .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
    .map_err(|e| ApiError(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(report))
}

// ---------------------------------------------------------------------------
// 6. Handlers: File Picker & File-History Graph View
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct FilesParams {
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct FileEntrySummary {
    pub path: String,
    pub touches: i64,
    pub commits: i64,
}

#[derive(Debug, Serialize)]
pub struct FilesPayload {
    pub files: Vec<FileEntrySummary>,
}

async fn handle_files(
    State(st): State<Arc<UiState>>,
    Query(q): Query<FilesParams>,
) -> Result<Json<FilesPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_files_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|e| ApiError(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(payload))
}

pub fn query_files_ui(st: &UiState, q: FilesParams) -> anyhow::Result<FilesPayload> {
    let con = open_ro(&st.db_path)?;
    let has_cfl = table_exists(&con, "commit_file_links");
    let limit = q.limit.unwrap_or(25).clamp(1, MAX_LIST_LIMIT) as i64;
    let q_low =
        q.q.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

    let mut commit_counts: HashMap<String, i64> = HashMap::new();
    if has_cfl {
        let mut cstmt = con.prepare(
            "SELECT lower(path_key), COUNT(DISTINCT commit_sha)::BIGINT FROM commit_file_links GROUP BY 1",
        )?;
        let mut crows = cstmt.query([])?;
        while let Some(r) = crows.next()? {
            if let (Ok(pk), Ok(cnt)) = (r.get::<_, String>(0), r.get::<_, i64>(1)) {
                commit_counts.insert(pk, cnt);
            }
        }
    }

    let sql = "SELECT min(path), lower(path_key), COUNT(*)::BIGINT AS cnt \
               FROM file_touches \
               WHERE (? IS NULL OR lower(path) LIKE '%' || ? || '%') \
               GROUP BY lower(path_key) \
               ORDER BY cnt DESC LIMIT ?";
    let mut stmt = con.prepare(sql)?;
    let mut rows = stmt.query(params![
        opt_duck(q_low.as_deref()),
        opt_duck(q_low.as_deref()),
        limit
    ])?;
    let mut files = Vec::new();
    while let Some(r) = rows.next()? {
        let p: String = r.get(0)?;
        let pk: String = r.get(1)?;
        let touches: i64 = r.get(2)?;
        let commits = commit_counts.get(&pk).copied().unwrap_or(0);
        files.push(FileEntrySummary {
            path: st.redact(&p),
            touches,
            commits,
        });
    }
    Ok(FilesPayload { files })
}

#[derive(Debug, Deserialize)]
pub struct FileHistoryParams {
    pub path: String,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct FileGraphTouch {
    pub session_id: String,
    pub session_title: Option<String>,
    pub agent: String,
    pub source_id: String,
    pub path: String,
    pub op: String,
    pub fidelity: String,
    pub ts: Option<String>,
    pub raw_tool: Option<String>,
    pub step_id: Option<String>,
    pub step_seq: Option<i64>,
    pub commit_sha: Option<String>,
    pub commit_status: Option<String>,
    pub commit_subject: Option<String>,
    pub agent_lines: Option<i64>,
    pub human_lines: Option<i64>,
    pub diff_preview: Option<String>,
    pub commit_signature_status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct FileHistoryPayload {
    pub query: String,
    pub touches: Vec<FileGraphTouch>,
}

async fn handle_file_history(
    State(st): State<Arc<UiState>>,
    Query(q): Query<FileHistoryParams>,
) -> Result<Json<FileHistoryPayload>, ApiError> {
    if q.path.trim().is_empty() {
        return Err(ApiError(
            anyhow::anyhow!("path query parameter is required"),
            StatusCode::BAD_REQUEST,
        ));
    }
    let payload = tokio::task::spawn_blocking(move || query_file_history_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|e| ApiError(e, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(payload))
}

#[derive(Debug, Clone)]
struct FileCommitMatch {
    commit_sha: String,
    commit_status: String,
    commit_subject: String,
    agent_lines: i64,
    human_lines: i64,
    diff_preview: Option<String>,
    repo_path: String,
}

pub fn query_file_history_ui(
    st: &UiState,
    q: FileHistoryParams,
) -> anyhow::Result<FileHistoryPayload> {
    let con = open_ro(&st.db_path)?;
    let v1 = is_schema_v1(&st.db_path)?;
    let has_prov = con_has_provenance(&con)?;
    let has_cfl = table_exists(&con, "commit_file_links") && table_exists(&con, "commit_links");

    let limit = q.limit.unwrap_or(80).clamp(1, MAX_LIST_LIMIT) as i64;
    let needle = path_key(&q.path.trim().replace('\\', "/"));

    let mut commit_map: BTreeMap<(String, String), FileCommitMatch> = BTreeMap::new();
    if has_cfl {
        let mut cstmt = con.prepare(
            "SELECT f.session_id, lower(f.path_key), f.commit_sha, coalesce(f.status, 'landed'), \
                    coalesce(l.subject, ''), coalesce(f.agent_lines, 0)::BIGINT, \
                    coalesce(f.human_lines, 0)::BIGINT, f.diff_preview, coalesce(l.repo_path, '') \
             FROM commit_file_links f \
             JOIN commit_links l ON l.link_id = f.link_id \
             ORDER BY CASE WHEN f.status = 'reverted' THEN 0 ELSE 1 END ASC, l.commit_ts DESC NULLS LAST",
        )?;
        let mut crows = cstmt.query([])?;
        while let Some(r) = crows.next()? {
            if let (
                Ok(sid),
                Ok(pk),
                Ok(sha),
                Ok(status),
                Ok(subj),
                Ok(al),
                Ok(hl),
                Ok(dp),
                Ok(repo_path),
            ) = (
                r.get::<_, String>(0),
                r.get::<_, String>(1),
                r.get::<_, String>(2),
                r.get::<_, String>(3),
                r.get::<_, String>(4),
                r.get::<_, i64>(5),
                r.get::<_, i64>(6),
                r.get::<_, Option<String>>(7),
                r.get::<_, String>(8),
            ) {
                commit_map.entry((sid, pk)).or_insert(FileCommitMatch {
                    commit_sha: sha,
                    commit_status: status,
                    commit_subject: subj,
                    agent_lines: al,
                    human_lines: hl,
                    diff_preview: dp,
                    repo_path,
                });
            }
        }
    }

    let fid_col = "coalesce(ft.fidelity, '')";
    let src_col = if !v1 && has_prov {
        "coalesce(s.source_id, 'local')"
    } else {
        "'local'"
    };
    let sql = format!(
        "SELECT ft.session_id, s.title, ft.agent, {src_col}, ft.path, lower(ft.path_key), \
                coalesce(ft.op, ''), {fid_col}, ft.ts::VARCHAR, tc.raw_tool, \
                ft.step_id, stp.seq::BIGINT \
         FROM file_touches ft \
         JOIN sessions s ON s.session_id = ft.session_id \
         LEFT JOIN tool_calls tc ON tc.call_id = ft.call_id \
         LEFT JOIN steps stp ON stp.step_id = ft.step_id \
         WHERE lower(ft.path_key) = ? \
            OR ends_with(lower(ft.path_key), '/' || ?) \
            OR lower(ft.path) LIKE '%' || ? || '%' \
         ORDER BY ft.ts DESC NULLS LAST \
         LIMIT ?"
    );
    let mut stmt = con.prepare(&sql)?;
    let mut rows = stmt.query(params![&needle, &needle, &needle, limit])?;
    let mut touches = Vec::new();
    let trusted_pubkeys: Vec<String> = load_signing_pubkey_if_present(&st.out_dir)
        .into_iter()
        .collect();
    let mut sig_cache: HashMap<(String, String), NoteSignatureStatus> = HashMap::new();

    while let Some(r) = rows.next()? {
        let sid: String = r.get(0)?;
        let s_title: Option<String> = r.get(1)?;
        let agent: String = r.get(2)?;
        let source_id: String = r.get(3)?;
        let path: String = r.get(4)?;
        let pk: String = r.get(5)?;
        let op: String = r.get(6)?;
        let fidelity: String = r.get(7)?;
        let ts: Option<String> = r.get(8)?;
        let raw_tool: Option<String> = r.get(9)?;
        let step_id: Option<String> = r.get(10)?;
        let step_seq: Option<i64> = r.get(11)?;

        let c_match = commit_map.get(&(sid.clone(), pk.clone()));
        let commit_signature_status = c_match.map(|m| {
            let status = *sig_cache
                .entry((m.repo_path.clone(), m.commit_sha.clone()))
                .or_insert_with(|| {
                    inspect_commit_note_signature(
                        Path::new(&m.repo_path),
                        &m.commit_sha,
                        &trusted_pubkeys,
                    )
                });
            status.as_str().to_string()
        });

        touches.push(FileGraphTouch {
            session_id: sid,
            session_title: st.redact_opt(s_title),
            agent,
            source_id,
            path: st.redact(&path),
            op,
            fidelity,
            ts,
            raw_tool: st.redact_opt(raw_tool),
            step_id,
            step_seq,
            commit_sha: c_match.map(|m| m.commit_sha.clone()),
            commit_status: c_match.map(|m| m.commit_status.clone()),
            commit_subject: c_match.map(|m| st.redact(&m.commit_subject)),
            agent_lines: c_match.map(|m| m.agent_lines),
            human_lines: c_match.map(|m| m.human_lines),
            diff_preview: c_match.and_then(|m| st.redact_opt(m.diff_preview.clone())),
            commit_signature_status,
        });
    }

    Ok(FileHistoryPayload {
        query: st.redact(&q.path),
        touches,
    })
}

// ---------------------------------------------------------------------------
// 6b. Handlers: Lessons, Skills Inventory & AI Git Blame Views
// ---------------------------------------------------------------------------

fn strip_verbatim_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

fn canonicalize_if_exists(p: &Path) -> Option<PathBuf> {
    std::fs::canonicalize(p)
        .ok()
        .map(|c| strip_verbatim_path(&c))
}

fn path_within_canon(root: &Path, cand: &Path) -> Option<String> {
    let root_canon = canonicalize_if_exists(root);
    let cand_canon = canonicalize_if_exists(cand);
    // When `cand` exists on disk (or is a symlink, including a dangling symlink), check
    // canonicalized containment strictly so symlinks escaping `root` are always rejected.
    if std::fs::symlink_metadata(cand).is_ok() {
        return match (root_canon.as_deref(), cand_canon.as_deref()) {
            (Some(rc), Some(cc)) => path_within_root(rc, cc),
            _ => None,
        };
    }
    if let Some(rel) = path_within_root(root, cand) {
        return Some(rel);
    }
    if let Some(ref rc) = root_canon {
        if let Some(rel) = path_within_root(rc, cand) {
            return Some(rel);
        }
        if let Some(ref cc) = cand_canon
            && let Some(rel) = path_within_root(rc, cc)
        {
            return Some(rel);
        }
    }
    if let Some(ref cc) = cand_canon
        && let Some(rel) = path_within_root(root, cc)
    {
        return Some(rel);
    }
    None
}

fn has_parent_dir_or_nul(raw: &str) -> bool {
    raw.contains('\0')
        || Path::new(raw)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
}

fn collect_indexed_repo_roots(con: &Connection, ann: &AnnotationsStore) -> Vec<PathBuf> {
    let mut seen = BTreeSet::<String>::new();
    let mut roots = Vec::new();
    let mut push_raw = |raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let key = path_key(&trimmed.replace('\\', "/"));
        if seen.insert(key) {
            roots.push(PathBuf::from(trimmed));
        }
    };
    if let Ok(mut stmt) = con.prepare(
        "SELECT DISTINCT project FROM sessions WHERE project IS NOT NULL AND trim(project) <> ''",
    ) && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(p) = r.get::<_, String>(0) {
                push_raw(&p);
            }
        }
    }
    if table_exists(con, "commit_links")
        && let Ok(mut stmt) = con.prepare(
            "SELECT DISTINCT repo_path FROM commit_links WHERE repo_path IS NOT NULL AND trim(repo_path) <> ''",
        )
        && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(p) = r.get::<_, String>(0) {
                push_raw(&p);
            }
        }
    }
    for sa in ann.sessions.values() {
        if let Some(ref mp) = sa.manual_project {
            push_raw(mp);
        }
    }
    roots
}

fn root_owns_git_toplevel(root: &Path) -> bool {
    let Ok(Some(top_raw)) = run_git(root, &["rev-parse", "--show-toplevel"]) else {
        return false;
    };
    let top_trimmed = top_raw.trim();
    if top_trimmed.is_empty() {
        return false;
    }
    path_within_canon(root, Path::new(top_trimmed)).is_some()
}

#[derive(Debug, Default, Deserialize)]
pub struct LessonsApiParams {
    pub project: Option<String>,
    pub state: Option<String>,
    pub include_deprecated: Option<bool>,
    pub q: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct LessonsApiPayload {
    pub total: usize,
    pub verified: usize,
    pub candidate: usize,
    pub deprecated: usize,
    pub candidates: Vec<PlurCandidate>,
}

async fn handle_lessons(
    State(st): State<Arc<UiState>>,
    Query(q): Query<LessonsApiParams>,
) -> Result<Json<LessonsApiPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_lessons_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|(code, err)| ApiError(err, code))?;
    Ok(Json(payload))
}

pub fn query_lessons_ui(
    st: &UiState,
    q: LessonsApiParams,
) -> Result<LessonsApiPayload, (StatusCode, anyhow::Error)> {
    let state_filter = match q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            Some(LessonLifecycleState::parse(raw).map_err(|e| (StatusCode::BAD_REQUEST, e))?)
        }
        None => None,
    };
    let limit = q.limit.unwrap_or(80).clamp(1, MAX_LIST_LIMIT);
    let include_deprecated = q.include_deprecated.unwrap_or(false)
        || state_filter == Some(LessonLifecycleState::Deprecated);
    let project_filter = q
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let q_low =
        q.q.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

    let con = open_ro(&st.db_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let ann = load_annotations(&st.out_dir).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let indexed_repos = collect_indexed_repo_roots(&con, &ann);

    let repos: Vec<PathBuf> = if let Some(ref pf) = project_filter {
        let pf_path = Path::new(pf);
        indexed_repos
            .iter()
            .find(|r| path_within_canon(r, pf_path).is_some() && root_owns_git_toplevel(r))
            .cloned()
            .into_iter()
            .collect()
    } else {
        indexed_repos
            .iter()
            .filter(|r| root_owns_git_toplevel(r))
            .cloned()
            .collect()
    };

    let cfg = LessonsMineConfig {
        repos,
        tickets_json: None,
        limit: MAX_LIST_LIMIT,
        project_filter: project_filter.clone(),
    };
    let mined =
        mine_lessons(&st.db_path, &cfg).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut list = apply_lesson_lifecycle(
        &st.out_dir,
        mined.candidates,
        project_filter.as_deref(),
        include_deprecated,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    if let Some(sf) = state_filter {
        list.retain(|c| c.lifecycle_state == sf);
    }

    for c in &mut list {
        c.title = st.redact(&c.title);
        c.lesson = st.redact(&c.lesson);
        c.project = st.redact_opt(c.project.take());
        c.ticket_id = st.redact_opt(c.ticket_id.take());
        c.state_note = st.redact_opt(c.state_note.take());
        c.files = c.files.drain(..).map(|f| st.redact(&f)).collect();
    }

    // Search intentionally runs post-redaction so query terms cannot probe unredacted secrets.
    if let Some(ref needle) = q_low {
        list.retain(|c| {
            c.candidate_id.to_ascii_lowercase().contains(needle)
                || c.title.to_ascii_lowercase().contains(needle)
                || c.lesson.to_ascii_lowercase().contains(needle)
                || c.project
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(needle))
                || c.files
                    .iter()
                    .any(|f| f.to_ascii_lowercase().contains(needle))
        });
    }

    let mut verified = 0usize;
    let mut candidate = 0usize;
    let mut deprecated = 0usize;
    for c in &list {
        match c.lifecycle_state {
            LessonLifecycleState::Verified => verified += 1,
            LessonLifecycleState::Candidate => candidate += 1,
            LessonLifecycleState::Deprecated => deprecated += 1,
        }
    }
    let total = list.len();
    list.truncate(limit);

    Ok(LessonsApiPayload {
        total,
        verified,
        candidate,
        deprecated,
        candidates: list,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct SkillsApiParams {
    pub q: Option<String>,
    pub filter: Option<String>,
    pub agent: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct SkillsApiPayload {
    pub generated_at: String,
    pub filter: String,
    pub summary: SkillsSummary,
    pub installed_skills: Vec<InstalledSkill>,
    pub missing_skills: Vec<MissingSkill>,
    pub model_pinned_skills: Vec<ModelPinnedSkill>,
}

async fn handle_skills(
    State(st): State<Arc<UiState>>,
    Query(q): Query<SkillsApiParams>,
) -> Result<Json<SkillsApiPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_skills_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|(code, err)| ApiError(err, code))?;
    Ok(Json(payload))
}

pub fn query_skills_ui(
    st: &UiState,
    q: SkillsApiParams,
) -> Result<SkillsApiPayload, (StatusCode, anyhow::Error)> {
    let con = open_ro(&st.db_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut extra_projects = Vec::new();
    if let Ok(mut stmt) = con.prepare(
        "SELECT project FROM sessions WHERE project IS NOT NULL AND trim(project) <> '' \
         GROUP BY project ORDER BY max(ended_at) DESC NULLS LAST LIMIT 64",
    ) && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(p) = r.get::<_, String>(0) {
                let pb = PathBuf::from(p.trim());
                if pb.is_dir() {
                    extra_projects.push(pb);
                }
            }
        }
    }
    let cfg = default_skills_scan_config(&extra_projects);
    query_skills_ui_with_config(st, q, &cfg)
}

pub fn query_skills_ui_with_config(
    st: &UiState,
    q: SkillsApiParams,
    cfg: &SkillsScanConfig,
) -> Result<SkillsApiPayload, (StatusCode, anyhow::Error)> {
    let filter_mode = q
        .filter
        .as_deref()
        .unwrap_or("all")
        .trim()
        .to_ascii_lowercase();
    if !matches!(
        filter_mode.as_str(),
        "all" | "used" | "unused" | "missing" | "pinned"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!(
                "invalid skills filter '{filter_mode}' (expected all, used, unused, missing, or pinned)"
            ),
        ));
    }

    let limit = q.limit.unwrap_or(MAX_LIST_LIMIT).clamp(1, MAX_LIST_LIMIT);
    let q_low =
        q.q.as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
    let agent_filter = q
        .agent
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut report = build_skills_inventory(Some(&st.db_path), cfg)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let matches_agent = |shared: &[String], used: &[String]| -> bool {
        let Some(ref ag) = agent_filter else {
            return true;
        };
        shared.iter().any(|s| s.eq_ignore_ascii_case(ag))
            || used.iter().any(|s| s.eq_ignore_ascii_case(ag))
    };

    for sk in &mut report.installed_skills {
        sk.canonical_path = st.redact(&sk.canonical_path);
        sk.link_paths = sk.link_paths.drain(..).map(|p| st.redact(&p)).collect();
        sk.plugin = st.redact_opt(sk.plugin.take());
        sk.description = st.redact_opt(sk.description.take());
    }
    for sk in &mut report.model_pinned_skills {
        sk.canonical_path = st.redact(&sk.canonical_path);
        sk.plugin = st.redact_opt(sk.plugin.take());
    }

    let mut installed = match filter_mode.as_str() {
        "missing" => Vec::new(),
        "used" => report
            .installed_skills
            .into_iter()
            .filter(|s| s.invocation_count > 0)
            .collect(),
        "unused" => report
            .installed_skills
            .into_iter()
            .filter(|s| s.invocation_count == 0)
            .collect(),
        "pinned" => report
            .installed_skills
            .into_iter()
            .filter(|s| s.pinned_model.is_some())
            .collect(),
        _ => report.installed_skills,
    };

    installed.retain(|s| matches_agent(&s.shared_agents, &s.agents_used));
    if let Some(ref needle) = q_low {
        installed.retain(|s| {
            s.name.to_ascii_lowercase().contains(needle)
                || s.canonical_path.to_ascii_lowercase().contains(needle)
                || s.plugin
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(needle))
                || s.pinned_model
                    .as_deref()
                    .is_some_and(|m| m.to_ascii_lowercase().contains(needle))
                || s.description
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(needle))
        });
    }
    installed.truncate(limit);

    let mut missing = if matches!(filter_mode.as_str(), "all" | "missing") {
        report.missing_skills
    } else {
        Vec::new()
    };
    missing.retain(|s| matches_agent(&[], &s.agents_used));
    if let Some(ref needle) = q_low {
        missing.retain(|s| s.name.to_ascii_lowercase().contains(needle));
    }
    missing.truncate(limit);

    let mut pinned = if matches!(filter_mode.as_str(), "all" | "pinned") {
        report.model_pinned_skills
    } else {
        Vec::new()
    };
    pinned.retain(|s| matches_agent(&s.shared_agents, &[]));
    if let Some(ref needle) = q_low {
        pinned.retain(|s| {
            s.name.to_ascii_lowercase().contains(needle)
                || s.pinned_model.to_ascii_lowercase().contains(needle)
                || s.canonical_path.to_ascii_lowercase().contains(needle)
                || s.plugin
                    .as_deref()
                    .is_some_and(|p| p.to_ascii_lowercase().contains(needle))
        });
    }
    pinned.truncate(limit);

    Ok(SkillsApiPayload {
        generated_at: report.generated_at,
        filter: filter_mode,
        summary: report.summary,
        installed_skills: installed,
        missing_skills: missing,
        model_pinned_skills: pinned,
    })
}

#[derive(Debug, Default, Deserialize)]
pub struct BlameApiParams {
    pub path: String,
    pub repo: Option<String>,
    pub start_line: Option<u32>,
    pub end_line: Option<u32>,
    pub pubkey: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BlameApiPayload {
    pub repo_root: String,
    pub file: String,
    pub total_lines: usize,
    pub shown_lines: usize,
    pub truncated: bool,
    pub agent_lines: usize,
    pub human_lines: usize,
    pub unknown_lines: usize,
    pub verified_lines: usize,
    pub invalid_lines: usize,
    pub untrusted_lines: usize,
    pub unsigned_lines: usize,
    pub lines: Vec<BlameLineEntry>,
}

async fn handle_blame(
    State(st): State<Arc<UiState>>,
    Query(q): Query<BlameApiParams>,
) -> Result<Json<BlameApiPayload>, ApiError> {
    let payload = tokio::task::spawn_blocking(move || query_blame_ui(&st, q))
        .await
        .map_err(|e| ApiError(anyhow::anyhow!(e), StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(|(code, err)| ApiError(err, code))?;
    Ok(Json(payload))
}

fn resolve_indexed_file_for_blame(
    con: &Connection,
    indexed_repos: &[PathBuf],
    raw_path: &str,
    raw_repo: Option<&str>,
) -> Result<(PathBuf, PathBuf), (StatusCode, anyhow::Error)> {
    let req_path = Path::new(raw_path);
    if req_path.is_absolute() {
        for r in indexed_repos {
            if path_within_canon(r, req_path).is_some() {
                if !req_path.is_file() {
                    return Err((
                        StatusCode::NOT_FOUND,
                        anyhow::anyhow!("file '{}' not found inside indexed repository", raw_path),
                    ));
                }
                return Ok((r.clone(), req_path.to_path_buf()));
            }
        }
        return Err((
            StatusCode::FORBIDDEN,
            anyhow::anyhow!("forbidden: requested file is outside indexed repositories"),
        ));
    }

    if let Some(repo_str) = raw_repo.map(str::trim).filter(|s| !s.is_empty()) {
        let req_repo = Path::new(repo_str);
        let Some(enclosing_root) = indexed_repos
            .iter()
            .find(|r| path_within_canon(r, req_repo).is_some())
        else {
            return Err((
                StatusCode::FORBIDDEN,
                anyhow::anyhow!(
                    "forbidden: repository '{repo_str}' is outside indexed repositories"
                ),
            ));
        };
        let matched_repo =
            canonicalize_if_exists(req_repo).unwrap_or_else(|| req_repo.to_path_buf());
        if !matched_repo.is_dir() {
            return Err((
                StatusCode::NOT_FOUND,
                anyhow::anyhow!("repository '{repo_str}' not found"),
            ));
        }
        let cand = matched_repo.join(req_path);
        if path_within_canon(&matched_repo, &cand).is_none()
            || path_within_canon(enclosing_root, &cand).is_none()
        {
            return Err((
                StatusCode::FORBIDDEN,
                anyhow::anyhow!("forbidden: resolved path escapes indexed repository"),
            ));
        }
        if !cand.is_file() {
            return Err((
                StatusCode::NOT_FOUND,
                anyhow::anyhow!("file '{}' not found in repository", raw_path),
            ));
        }
        return Ok((matched_repo, cand));
    }

    for r in indexed_repos {
        let cand = r.join(req_path);
        if cand.is_file() && path_within_canon(r, &cand).is_some() {
            return Ok((r.clone(), cand));
        }
    }

    let needle = path_key(&raw_path.replace('\\', "/"));
    if let Ok(mut stmt) = con.prepare(
        "SELECT DISTINCT path FROM file_touches \
         WHERE lower(path_key) = ? OR ends_with(lower(path_key), '/' || ?) \
         LIMIT 8",
    ) && let Ok(mut rows) = stmt.query(params![&needle, &needle])
    {
        while let Ok(Some(row)) = rows.next() {
            if let Ok(touched) = row.get::<_, String>(0) {
                let touched_pb = PathBuf::from(&touched);
                if touched_pb.is_file()
                    && let Some(owner) = indexed_repos
                        .iter()
                        .find(|r| path_within_canon(r, &touched_pb).is_some())
                {
                    return Ok((owner.clone(), touched_pb));
                }
            }
        }
    }

    Err((
        StatusCode::NOT_FOUND,
        anyhow::anyhow!("file '{}' not found in any indexed repository", raw_path),
    ))
}

pub fn query_blame_ui(
    st: &UiState,
    q: BlameApiParams,
) -> Result<BlameApiPayload, (StatusCode, anyhow::Error)> {
    let raw_path = q.path.trim();
    if raw_path.is_empty() || has_parent_dir_or_nul(raw_path) {
        return Err((
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!("invalid or missing file path for blame"),
        ));
    }
    if let Some(ref repo_raw) = q.repo
        && has_parent_dir_or_nul(repo_raw.trim())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!("invalid repository path parameter"),
        ));
    }
    if matches!(q.start_line, Some(0)) || matches!(q.end_line, Some(0)) {
        return Err((
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!("start_line and end_line must be >= 1"),
        ));
    }
    let (eff_start, eff_end) = match (q.start_line, q.end_line) {
        (Some(s), Some(e)) => (Some(s), Some(e)),
        (None, Some(e)) => (Some(1), Some(e)),
        (Some(s), None) => (Some(s), Some(s.saturating_add(999))),
        (None, None) => (None, None),
    };
    if let (Some(s), Some(e)) = (eff_start, eff_end) {
        if s > e {
            return Err((
                StatusCode::BAD_REQUEST,
                anyhow::anyhow!("invalid line range {s}..{e} (start_line > end_line)"),
            ));
        }
        if e - s + 1 > 2000 {
            return Err((
                StatusCode::BAD_REQUEST,
                anyhow::anyhow!("requested line range exceeds 2000 lines"),
            ));
        }
    }

    let con = open_ro(&st.db_path).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let ann = load_annotations(&st.out_dir).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let indexed_repos = collect_indexed_repo_roots(&con, &ann);

    let (matched_repo, target_file) =
        resolve_indexed_file_for_blame(&con, &indexed_repos, raw_path, q.repo.as_deref())?;

    // Ask the file's own directory: a nested repository under an indexed root owns its files.
    let file_dir = target_file
        .parent()
        .filter(|d| d.is_dir())
        .unwrap_or(matched_repo.as_path());
    let top_raw = match run_git(file_dir, &["rev-parse", "--show-toplevel"]) {
        Ok(Some(s)) if !s.trim().is_empty() => s,
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                anyhow::anyhow!("matched repository is not a git working tree"),
            ));
        }
    };
    let top = PathBuf::from(top_raw.trim());
    // Only a repository a session worked in is readable. An indexed folder that merely holds
    // other work trees (a projects folder, the home directory) does not open them.
    if !indexed_repos
        .iter()
        .any(|r| path_within_canon(&top, r).is_some())
    {
        return Err((
            StatusCode::FORBIDDEN,
            anyhow::anyhow!("forbidden: no indexed session worked in this file's repository"),
        ));
    }
    let git_rel = path_within_canon(&top, &target_file).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!("target file is outside the git repository working tree"),
        )
    })?;
    if git_rel.is_empty() || git_rel == "." {
        return Err((
            StatusCode::BAD_REQUEST,
            anyhow::anyhow!("path must point to a file inside the repository"),
        ));
    }

    let mut pubkeys: Vec<String> = q
        .pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .map(ToString::to_string)
        .collect();
    if pubkeys.is_empty()
        && let Some(local_pk) = load_signing_pubkey_if_present(&st.out_dir)
    {
        pubkeys.push(local_pk);
    }

    const MAX_BLAME_REDACT_BYTES: u64 = 16 * 1024 * 1024;
    let file_scan = if std::fs::metadata(&target_file)
        .ok()
        .is_some_and(|m| m.len() <= MAX_BLAME_REDACT_BYTES)
        && let Ok(raw) = std::fs::read_to_string(&target_file)
    {
        let raw_lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
        let line_count = raw_lines.len();
        let clean = if st.redaction == RedactionMode::Full {
            Some(redact_lines_for_mode(&raw_lines, RedactionMode::Full))
        } else {
            None
        };
        Some((line_count, clean))
    } else {
        None
    };

    let file_line_count_opt = file_scan.as_ref().map(|(c, _)| *c);
    if let Some(file_line_count) = file_line_count_opt
        && (file_line_count == 0 || eff_start.is_some_and(|s| s as usize > file_line_count))
    {
        return Ok(BlameApiPayload {
            repo_root: st.redact(&top.display().to_string()),
            file: st.redact(&git_rel),
            total_lines: 0,
            shown_lines: 0,
            truncated: false,
            agent_lines: 0,
            human_lines: 0,
            unknown_lines: 0,
            verified_lines: 0,
            invalid_lines: 0,
            untrusted_lines: 0,
            unsigned_lines: 0,
            lines: Vec::new(),
        });
    }

    let (blame_start, blame_end) = match (eff_start, eff_end, file_line_count_opt) {
        (Some(s), Some(e), Some(fc)) => (Some(s), Some(e.min(fc as u32))),
        (Some(s), Some(e), None) => (Some(s), Some(e)),
        (None, None, Some(fc)) if fc > 1000 => (Some(1), Some(1000)),
        _ => (eff_start, eff_end),
    };

    let mut report = blame_file(
        &top,
        &git_rel,
        blame_start,
        blame_end,
        Some(&st.db_path),
        &pubkeys,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    if st.redaction == RedactionMode::Full {
        if let Some((_, Some(ref clean_lines))) = file_scan {
            for line in &mut report.lines {
                line.text = clean_lines
                    .get(line.line_number.saturating_sub(1) as usize)
                    .cloned()
                    .unwrap_or_else(|| st.redact(&line.text));
            }
        } else {
            let raw_texts: Vec<String> = report.lines.iter().map(|l| l.text.clone()).collect();
            let clean_texts = redact_lines_for_mode(&raw_texts, RedactionMode::Full);
            for (line, clean) in report.lines.iter_mut().zip(clean_texts) {
                line.text = clean;
            }
        }
    }

    let mut agent_lines = 0usize;
    let mut human_lines = 0usize;
    let mut unknown_lines = 0usize;
    let mut verified_lines = 0usize;
    let mut invalid_lines = 0usize;
    let mut untrusted_lines = 0usize;
    let mut unsigned_lines = 0usize;
    for line in &mut report.lines {
        if pubkeys.is_empty() && line.signature_status == NoteSignatureStatus::Verified {
            line.signature_status = NoteSignatureStatus::UntrustedKey;
        }
        match line.author_kind.as_str() {
            "agent" => agent_lines += 1,
            "human" => human_lines += 1,
            _ => unknown_lines += 1,
        }
        match line.signature_status {
            NoteSignatureStatus::Verified => verified_lines += 1,
            NoteSignatureStatus::InvalidSignature => invalid_lines += 1,
            NoteSignatureStatus::UntrustedKey => untrusted_lines += 1,
            NoteSignatureStatus::Unsigned => unsigned_lines += 1,
        }
    }

    let total_lines = if eff_start.is_none() && eff_end.is_none() {
        file_line_count_opt.unwrap_or(report.lines.len())
    } else {
        report.lines.len()
    };
    let truncated = report.lines.len() > 1000 || total_lines > report.lines.len();
    if report.lines.len() > 1000 {
        report.lines.truncate(1000);
    }
    for line in &mut report.lines {
        line.git_author = st.redact(&line.git_author);
        line.prompt_preview = st.redact_opt(line.prompt_preview.take());
    }

    Ok(BlameApiPayload {
        repo_root: st.redact(&report.repo_root),
        file: st.redact(&report.file),
        total_lines,
        shown_lines: report.lines.len(),
        truncated,
        agent_lines,
        human_lines,
        unknown_lines,
        verified_lines,
        invalid_lines,
        untrusted_lines,
        unsigned_lines,
        lines: report.lines,
    })
}

// ---------------------------------------------------------------------------
// 7. Handler: Read-Only Live Session Tail (SSE)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct LiveStreamParams {
    pub agent: Option<String>,
    pub session_id: Option<String>,
    pub limit: Option<usize>,
    pub poll_ms: Option<u64>,
    pub since_rowid: Option<i64>,
    pub db_generation: Option<String>,
    pub once: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiveStepItem {
    pub rowid: i64,
    pub session_id: String,
    pub session_title: Option<String>,
    pub agent: String,
    pub step_id: String,
    pub seq: i64,
    pub role: String,
    pub kind: String,
    pub ts: Option<String>,
    pub preview: String,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cost_usd: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct LiveSnapshotPayload {
    pub latest_rowid: i64,
    pub db_generation: String,
    pub reset: bool,
    pub items: Vec<LiveStepItem>,
}

const MAX_KNOWN_LIVE_STEPS: usize = 20_000;

struct KnownStepCache {
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl KnownStepCache {
    fn new() -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }

    fn insert(&mut self, step_id: String) -> bool {
        if !self.set.insert(step_id.clone()) {
            return false;
        }
        self.order.push_back(step_id);
        while self.order.len() > MAX_KNOWN_LIVE_STEPS {
            if let Some(oldest) = self.order.pop_front() {
                self.set.remove(&oldest);
            }
        }
        true
    }
}

fn db_file_generation(db_path: &Path) -> String {
    let Ok(meta) = std::fs::metadata(db_path) else {
        return "missing".to_string();
    };
    #[cfg(unix)]
    {
        format!("ino:{}:{}", meta.dev(), meta.ino())
    }
    #[cfg(not(unix))]
    {
        let created = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos());
        format!("cr:{created}")
    }
}

fn db_generation_for_connection(con: &Connection, db_path: &Path) -> String {
    if table_exists(con, "agent_graph_meta")
        && let Ok(val) = con.query_row(
            "SELECT value FROM agent_graph_meta WHERE key = 'db_generation'",
            [],
            |r| r.get::<_, String>(0),
        )
        && !val.trim().is_empty()
    {
        return val;
    }
    db_file_generation(db_path)
}

fn truncate_live_preview(text: &str, max_chars: usize) -> String {
    let mut out: String = text.chars().take(max_chars).collect();
    if text.chars().count() > max_chars {
        out.push('…');
    }
    out
}

fn seed_known_step_ids(con: &Connection, cache: &mut KnownStepCache) {
    cache.clear();
    let sql = format!(
        "SELECT step_id FROM (SELECT step_id, rowid FROM steps ORDER BY rowid DESC LIMIT {MAX_KNOWN_LIVE_STEPS}) sub ORDER BY rowid ASC"
    );
    if let Ok(mut stmt) = con.prepare(&sql)
        && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            if let Ok(step_id) = r.get::<_, String>(0) {
                cache.insert(step_id);
            }
        }
    }
}

pub fn query_live_steps(
    st: &UiState,
    q: &LiveStreamParams,
    since_rowid: Option<i64>,
) -> anyhow::Result<LiveSnapshotPayload> {
    query_live_steps_internal(st, q, since_rowid, None)
}

fn query_live_steps_internal(
    st: &UiState,
    q: &LiveStreamParams,
    since_rowid: Option<i64>,
    mut cache: Option<&mut KnownStepCache>,
) -> anyhow::Result<LiveSnapshotPayload> {
    let con = open_ro(&st.db_path)?;
    let db_generation = db_generation_for_connection(&con, &st.db_path);
    let v1 = is_schema_v1(&st.db_path)?;
    let has_cost = !v1 && has_step_cost(&con);
    let max_rowid: i64 = con
        .query_row(
            "SELECT COALESCE(MAX(rowid), -1)::BIGINT FROM steps",
            [],
            |r| r.get(0),
        )
        .unwrap_or(-1);

    let gen_mismatch = q
        .db_generation
        .as_deref()
        .is_some_and(|g| !g.is_empty() && g != db_generation);

    // If DuckDB was replaced (file generation changed or fewer rows), fall back to a fresh snapshot.
    let effective_since = if gen_mismatch {
        None
    } else {
        since_rowid.filter(|&rid| rid <= max_rowid)
    };
    let reset = since_rowid.is_some() && effective_since.is_none();

    let tok_sql = if v1 {
        "NULL::BIGINT, NULL::BIGINT"
    } else {
        "stp.input_tokens, stp.output_tokens"
    };
    let cost_sql = if has_cost {
        "stp.cost_usd"
    } else {
        "NULL::DOUBLE"
    };
    let agent_filter = q
        .agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let session_filter = q
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let Some(start_rid) = effective_since else {
        if let Some(c) = cache.as_deref_mut() {
            seed_known_step_ids(&con, c);
        }

        let mut wheres = Vec::new();
        let mut bind_vals: Vec<DuckVal> = Vec::new();
        if let Some(ref agent) = agent_filter {
            wheres.push("s.agent = ?".to_string());
            bind_vals.push(DuckVal::Text(agent.clone()));
        }
        if let Some(ref sid) = session_filter {
            wheres.push("stp.session_id = ?".to_string());
            bind_vals.push(DuckVal::Text(sid.clone()));
        }
        let where_sql = if wheres.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", wheres.join(" AND "))
        };
        let limit = q.limit.unwrap_or(40).clamp(1, 200) as i64;
        let sql = format!(
            "SELECT stp.rowid::BIGINT, stp.session_id, s.title, s.agent, stp.step_id, \
                    stp.seq::BIGINT, coalesce(stp.role, ''), coalesce(stp.kind, ''), \
                    stp.ts::VARCHAR, coalesce(stp.text, ''), {tok_sql}, {cost_sql} \
             FROM steps stp \
             JOIN sessions s ON s.session_id = stp.session_id \
             {where_sql} \
             ORDER BY coalesce(stp.ts, s.started_at) DESC NULLS LAST, stp.rowid DESC \
             LIMIT ?"
        );
        bind_vals.push(DuckVal::BigInt(limit));

        let mut stmt = con.prepare(&sql)?;
        let mut rows = stmt.query(params_from_iter(bind_vals.iter()))?;
        let mut items = Vec::new();
        while let Some(r) = rows.next()? {
            let raw_text: String = r.get(9)?;
            let redacted = st.redact(raw_text.trim());
            let preview = truncate_live_preview(&redacted, 240);
            items.push(LiveStepItem {
                rowid: r.get(0)?,
                session_id: r.get(1)?,
                session_title: st.redact_opt(r.get(2)?),
                agent: r.get(3)?,
                step_id: r.get(4)?,
                seq: r.get(5)?,
                role: r.get(6)?,
                kind: r.get(7)?,
                ts: r.get(8)?,
                preview,
                input_tokens: r.get(10)?,
                output_tokens: r.get(11)?,
                cost_usd: r.get(12)?,
            });
        }
        items.reverse();
        return Ok(LiveSnapshotPayload {
            latest_rowid: max_rowid,
            db_generation,
            reset,
            items,
        });
    };

    // Incremental tail: scan unfiltered chunks by physical rowid so filtered-out rows and
    // re-inserted historical steps from replace_batch advance the cursor without replaying.
    let want_limit = q.limit.unwrap_or(50).clamp(1, 200);
    let mut scan_cursor = start_rid;
    let mut items = Vec::new();
    let chunk_sql = format!(
        "SELECT stp.rowid::BIGINT, stp.session_id, s.title, s.agent, stp.step_id, \
                stp.seq::BIGINT, coalesce(stp.role, ''), coalesce(stp.kind, ''), \
                stp.ts::VARCHAR, coalesce(stp.text, ''), {tok_sql}, {cost_sql} \
         FROM steps stp \
         JOIN sessions s ON s.session_id = stp.session_id \
         WHERE stp.rowid > ? \
         ORDER BY stp.rowid ASC \
         LIMIT 256"
    );
    let mut chunk_stmt = con.prepare(&chunk_sql)?;

    while scan_cursor < max_rowid && items.len() < want_limit {
        let mut rows = chunk_stmt.query(params![scan_cursor])?;
        let mut scanned_in_chunk = 0usize;
        while let Some(r) = rows.next()? {
            scanned_in_chunk += 1;
            let rowid: i64 = r.get(0)?;
            scan_cursor = rowid;
            let sid: String = r.get(1)?;
            let agent: String = r.get(3)?;
            let step_id: String = r.get(4)?;

            if let Some(c) = cache.as_deref_mut()
                && !c.insert(step_id.clone())
            {
                continue;
            }
            if agent_filter.as_ref().is_some_and(|a| a != &agent) {
                continue;
            }
            if session_filter.as_ref().is_some_and(|s| s != &sid) {
                continue;
            }

            let raw_text: String = r.get(9)?;
            let redacted = st.redact(raw_text.trim());
            let preview = truncate_live_preview(&redacted, 240);
            items.push(LiveStepItem {
                rowid,
                session_id: sid,
                session_title: st.redact_opt(r.get(2)?),
                agent,
                step_id,
                seq: r.get(5)?,
                role: r.get(6)?,
                kind: r.get(7)?,
                ts: r.get(8)?,
                preview,
                input_tokens: r.get(10)?,
                output_tokens: r.get(11)?,
                cost_usd: r.get(12)?,
            });
            if items.len() >= want_limit {
                break;
            }
        }
        if scanned_in_chunk < 256 && items.len() < want_limit {
            scan_cursor = max_rowid;
            break;
        }
    }

    Ok(LiveSnapshotPayload {
        latest_rowid: scan_cursor,
        db_generation,
        reset,
        items,
    })
}

struct ReceiverStream {
    rx: tokio::sync::mpsc::Receiver<Result<Event, Infallible>>,
}

impl Stream for ReceiverStream {
    type Item = Result<Event, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.rx).poll_recv(cx)
    }
}

async fn handle_live_sse(
    State(st): State<Arc<UiState>>,
    Query(q): Query<LiveStreamParams>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(32);
    let poll_ms = q.poll_ms.unwrap_or(1500).clamp(250, 15_000);
    let once = q.once.unwrap_or(false);
    let initial_since = q.since_rowid;

    tokio::spawn(async move {
        let mut known_cache = KnownStepCache::new();
        let st_init = Arc::clone(&st);
        let q_init = q.clone();
        let (initial, mut known_cache) = tokio::task::spawn_blocking(move || {
            let res = query_live_steps_internal(
                &st_init,
                &q_init,
                initial_since,
                (!once).then_some(&mut known_cache),
            );
            (res, known_cache)
        })
        .await
        .unwrap_or_else(|e| (Err(anyhow::anyhow!("{e}")), KnownStepCache::new()));

        let mut db_gen = q.db_generation.clone();
        let mut cursor: Option<i64> = match initial {
            Ok(snap) => {
                let next_cursor = snap.latest_rowid;
                db_gen = Some(snap.db_generation.clone());
                let data = serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string());
                if tx
                    .send(Ok(Event::default().event("snapshot").data(data)))
                    .await
                    .is_err()
                {
                    return;
                }
                Some(next_cursor)
            }
            Err(err) => {
                let data = json!({ "error": format!("{err:#}") }).to_string();
                let _ = tx
                    .send(Ok(Event::default().event("error").data(data)))
                    .await;
                if once {
                    return;
                }
                initial_since
            }
        };

        if once {
            return;
        }

        loop {
            tokio::time::sleep(Duration::from_millis(poll_ms)).await;
            if tx.is_closed() {
                break;
            }
            let st_poll = Arc::clone(&st);
            let mut q_poll = q.clone();
            q_poll.db_generation = db_gen.clone();
            let poll_cursor = cursor;
            let (poll_res, next_cache) = tokio::task::spawn_blocking(move || {
                let res = query_live_steps_internal(
                    &st_poll,
                    &q_poll,
                    poll_cursor,
                    Some(&mut known_cache),
                );
                (res, known_cache)
            })
            .await
            .unwrap_or_else(|e| (Err(anyhow::anyhow!("{e}")), KnownStepCache::new()));
            known_cache = next_cache;

            match poll_res {
                Ok(delta) => {
                    let is_snapshot = cursor.is_none() || delta.reset;
                    cursor = Some(delta.latest_rowid);
                    db_gen = Some(delta.db_generation.clone());
                    if is_snapshot || !delta.items.is_empty() {
                        let event_name = if is_snapshot { "snapshot" } else { "steps" };
                        let data =
                            serde_json::to_string(&delta).unwrap_or_else(|_| "{}".to_string());
                        if tx
                            .send(Ok(Event::default().event(event_name).data(data)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
                Err(err) => {
                    let data = json!({ "error": format!("{err:#}") }).to_string();
                    if tx
                        .send(Ok(Event::default().event("error").data(data)))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    Sse::new(ReceiverStream { rx }).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}
