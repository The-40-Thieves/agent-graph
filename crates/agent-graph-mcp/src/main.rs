//! Standalone and host-pluggable MCP server surface for agent-graph.

use agent_graph_core::adapters::home_dir;
use agent_graph_core::host::{
    ConfigRootRegistry, Ed25519Signer, HostContext, LocalHttpEmbedder, LocalWriterIdentity,
    StaticKeyIdentity, StaticKeySpec,
};
use agent_graph_core::mcp_service::{
    AnalyticsRequest, BlameRequest, BriefRequest, BudgetOptions, CardSessionsRequest,
    CardTouchesRequest, DescribeSurfaceRequest, DiscoverRequest, FileHistoryRequest,
    GetMemoryRequest, GetSessionRequest, GraphStatusRequest, HandoffRequest, LessonsRequest,
    ListProjectsRequest, ListSessionsRequest, McpPackRequest, McpService, SearchRequest,
    ToolResponse, VerifyPrRequest,
};
use anyhow::Context as _;
use rmcp::{ServiceExt, handler::server::wrapper::Parameters, tool, tool_router, transport::stdio};
use schemars::JsonSchema;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Deserialize, JsonSchema)]
struct StaticKeyMapEntry {
    subject: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    persona: Option<String>,
}

fn decode_hex_32(raw: &str) -> anyhow::Result<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        anyhow::bail!("AGENT_GRAPH_ED25519_SEED_HEX must be 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .context("invalid hex character in Ed25519 seed")?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .context("invalid hex character in Ed25519 seed")?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

/// Whether an environment variable is set to a true value (`1`, `true`, `yes` or `on`).
fn env_flag(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

fn build_host_context(out_dir: &std::path::Path) -> anyhow::Result<HostContext> {
    let mut ctx = HostContext::standalone(out_dir)?;

    // The local caller is read-only unless the host opts in to writes.
    if env_flag("AGENT_GRAPH_MCP_ALLOW_WRITES") {
        ctx = ctx.with_identity(Arc::new(LocalWriterIdentity::default()));
    }

    if let Some(roots_override) = std::env::var_os("AGENT_GRAPH_ROOTS_CONFIG") {
        let path = PathBuf::from(roots_override);
        ctx = ctx.with_roots(Arc::new(ConfigRootRegistry::load_or_empty(&path)?));
    }

    if let Ok(seed_hex) = std::env::var("AGENT_GRAPH_ED25519_SEED_HEX")
        && !seed_hex.trim().is_empty()
    {
        let seed = decode_hex_32(&seed_hex)?;
        let key_id = std::env::var("AGENT_GRAPH_ED25519_KEY_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "local-ed25519".to_string());
        ctx = ctx.with_signer(Arc::new(Ed25519Signer::from_seed_bytes(key_id, seed)));
    }

    if let Ok(static_json) = std::env::var("AGENT_GRAPH_STATIC_KEYS")
        && !static_json.trim().is_empty()
    {
        let specs: Vec<StaticKeySpec> = if static_json.trim_start().starts_with('[') {
            serde_json::from_str(&static_json).context("parsing AGENT_GRAPH_STATIC_KEYS array")?
        } else {
            let map: BTreeMap<String, StaticKeyMapEntry> = serde_json::from_str(&static_json)
                .context("parsing AGENT_GRAPH_STATIC_KEYS object map")?;
            map.into_iter()
                .map(|(secret, entry)| StaticKeySpec {
                    subject: entry.subject,
                    secret,
                    scopes: entry.scopes,
                    persona: entry.persona,
                })
                .collect()
        };
        ctx = ctx.with_identity(Arc::new(StaticKeyIdentity::from_specs(specs)));
    }

    if let Ok(embed_url) = std::env::var("AGENT_GRAPH_EMBED_URL")
        && !embed_url.trim().is_empty()
    {
        let model = std::env::var("AGENT_GRAPH_EMBED_MODEL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "embeddinggemma".to_string());
        ctx = ctx.with_embedder(Arc::new(LocalHttpEmbedder::new(embed_url, model)?));
    }

    Ok(ctx)
}

fn serialize_response(tool: &str, resp: &ToolResponse) -> String {
    match &resp.error {
        Some(err) => tracing::warn!("{tool}: {} ({})", err.message, err.kind),
        None => tracing::debug!("{tool}: ok"),
    }
    serde_json::to_string_pretty(resp)
        .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":{{\"kind\":\"internal\",\"message\":\"{e}\",\"retryable\":false}}}}"))
}

// ---------------------------------------------------------------------------
// Tool Parameter Schemas (schemars 1.x)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct CommonBudgetParams {
    credential: Option<String>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct ListProjectsParams {
    credential: Option<String>,
    root_id: Option<String>,
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct ListSessionsParams {
    credential: Option<String>,
    root_id: Option<String>,
    agent: Option<String>,
    source_id: Option<String>,
    include_subagents: Option<bool>,
    include_pruned: Option<bool>,
    limit: Option<usize>,
    offset: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CardSessionsParams {
    credential: Option<String>,
    root_id: Option<String>,
    /// The card ID as the board shows it.
    card: String,
    /// Only links that name this board. Leave out to match the card on every board.
    board: Option<String>,
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct CardTouchesParams {
    credential: Option<String>,
    root_id: Option<String>,
    /// The card ID as the board shows it.
    card: String,
    /// Only sessions linked through this board. Leave out to match the card on every board.
    board: Option<String>,
    /// The most sessions to read, 1 to 100; 100 when left out.
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetSessionParams {
    credential: Option<String>,
    root_id: Option<String>,
    session_id: String,
    start_seq: Option<i64>,
    around_step: Option<i64>,
    tail: Option<usize>,
    limit: Option<usize>,
    max_tool_chars: Option<usize>,
    include_markdown: Option<bool>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct FileHistoryParams {
    credential: Option<String>,
    root_id: Option<String>,
    path: String,
    #[serde(default)]
    include_inferred: bool,
    agent: Option<String>,
    source_id: Option<String>,
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PackParams {
    credential: Option<String>,
    root_id: Option<String>,
    path: String,
    #[serde(default)]
    include_inferred: bool,
    source_id: Option<String>,
    max_touches: Option<usize>,
    max_steps_per_session: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct SearchParams {
    credential: Option<String>,
    root_id: Option<String>,
    #[serde(default)]
    query: String,
    mode: Option<String>,
    content: Option<String>,
    rank_by: Option<String>,
    agent: Option<String>,
    source_id: Option<String>,
    role: Option<String>,
    session_id: Option<String>,
    session_ids: Option<Vec<String>>,
    file_path: Option<String>,
    #[serde(default)]
    include_inferred: bool,
    related_to_session: Option<String>,
    #[serde(default)]
    failed_tools_only: bool,
    #[serde(default)]
    case_sensitive: bool,
    include_aggregations: Option<bool>,
    #[serde(default)]
    include_pruned: bool,
    limit: Option<usize>,
    offset: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct AnalyticsParams {
    credential: Option<String>,
    root_id: Option<String>,
    agent: Option<String>,
    source_id: Option<String>,
    #[serde(default)]
    include_pruned: bool,
    since: Option<String>,
    until: Option<String>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct GetMemoryParams {
    credential: Option<String>,
    root_id: Option<String>,
    include_rules: Option<bool>,
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct BriefParams {
    credential: Option<String>,
    root_id: Option<String>,
    file: Option<String>,
    task: Option<String>,
    #[serde(default)]
    include_deprecated: bool,
    include_live_git_context: Option<bool>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct LessonsParams {
    credential: Option<String>,
    root_id: Option<String>,
    action: Option<String>,
    candidate_id: Option<String>,
    note: Option<String>,
    state: Option<String>,
    #[serde(default)]
    include_deprecated: bool,
    limit: Option<usize>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct BlameParams {
    credential: Option<String>,
    root_id: Option<String>,
    path: String,
    start_line: Option<u32>,
    end_line: Option<u32>,
    pubkeys: Option<Vec<String>>,
    #[serde(default)]
    require_signed: bool,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct VerifyPrParams {
    credential: Option<String>,
    root_id: Option<String>,
    base: Option<String>,
    head: Option<String>,
    pubkeys: Option<Vec<String>>,
    require_signed_paths: Option<Vec<String>>,
    #[serde(default)]
    strict: bool,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct HandoffParams {
    credential: Option<String>,
    root_id: Option<String>,
    session_id: String,
    target_agent: Option<String>,
    mode: Option<String>,
    max_steps: Option<usize>,
    redact_home_paths: Option<bool>,
    include_markdown: Option<bool>,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
struct DiscoverParams {
    credential: Option<String>,
    agents: Option<Vec<String>>,
    #[serde(default)]
    include_missing: bool,
    max_tokens: Option<usize>,
    fields: Option<Vec<String>>,
}

struct AgentGraphMcp {
    service: McpService,
}

#[tool_router(server_handler)]
impl AgentGraphMcp {
    fn new(service: McpService) -> Self {
        Self { service }
    }

    #[tool(
        description = "Self-describe the agent-graph MCP surface, tools, token budget contract, trust tiers, and error kinds."
    )]
    fn describe_surface(&self, Parameters(p): Parameters<CommonBudgetParams>) -> String {
        serialize_response(
            "describe_surface",
            &self.service.describe_surface(&DescribeSurfaceRequest {
                credential: p.credential,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Return agent-graph store health, table counts, freshness manifest, schema version, and caller-authorized roots."
    )]
    fn graph_status(&self, Parameters(p): Parameters<CommonBudgetParams>) -> String {
        serialize_response(
            "graph_status",
            &self.service.graph_status(&GraphStatusRequest {
                credential: p.credential,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "List indexed projects strictly contained in the caller's authorized registered roots."
    )]
    fn list_projects(&self, Parameters(p): Parameters<ListProjectsParams>) -> String {
        serialize_response(
            "list_projects",
            &self.service.list_projects(&ListProjectsRequest {
                credential: p.credential,
                root_id: p.root_id,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "List sessions strictly scoped to the caller's authorized registered roots with advisory trust tiers."
    )]
    fn list_sessions(&self, Parameters(p): Parameters<ListSessionsParams>) -> String {
        serialize_response(
            "list_sessions",
            &self.service.list_sessions(&ListSessionsRequest {
                credential: p.credential,
                root_id: p.root_id,
                agent: p.agent,
                source_id: p.source_id,
                include_subagents: p.include_subagents,
                include_pruned: p.include_pruned,
                limit: p.limit,
                offset: p.offset,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Return a windowed, redacted Markdown/JSON slice of a session (supports tail, around_step, start_seq, pagination, and tool payload truncation)."
    )]
    fn get_session(&self, Parameters(p): Parameters<GetSessionParams>) -> String {
        serialize_response(
            "get_session",
            &self.service.get_session(&GetSessionRequest {
                credential: p.credential,
                root_id: p.root_id,
                session_id: p.session_id,
                start_seq: p.start_seq,
                around_step: p.around_step,
                tail: p.tail,
                limit: p.limit,
                max_tool_chars: p.max_tool_chars,
                include_markdown: p.include_markdown,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "List sessions inside the caller's authorized roots that worked on a caravanserai board card, read from wake prompt headers, board tool arguments and the caravanserai daemon's event log."
    )]
    fn card_sessions(&self, Parameters(p): Parameters<CardSessionsParams>) -> String {
        serialize_response(
            "card_sessions",
            &self.service.card_sessions(&CardSessionsRequest {
                credential: p.credential,
                root_id: p.root_id,
                card: p.card,
                board: p.board,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "List the repository files that sessions linked to a caravanserai board card touched (observed only), as repo keys that match across a worktree and its main checkout. meta.truncated is set when the list was cut."
    )]
    fn card_touches(&self, Parameters(p): Parameters<CardTouchesParams>) -> String {
        serialize_response(
            "card_touches",
            &self.service.card_touches(&CardTouchesRequest {
                credential: p.credential,
                root_id: p.root_id,
                card: p.card,
                board: p.board,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Return everything any agent did to a file path inside an authorized root (observed touches by default)."
    )]
    fn file_history(&self, Parameters(p): Parameters<FileHistoryParams>) -> String {
        serialize_response(
            "file_history",
            &self.service.file_history(&FileHistoryRequest {
                credential: p.credential,
                root_id: p.root_id,
                path: p.path,
                include_inferred: p.include_inferred,
                agent: p.agent,
                source_id: p.source_id,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Build a cited, redacted, token-budgeted, optionally Ed25519-signed EvidencePack for handing work to another agent."
    )]
    fn pack(&self, Parameters(p): Parameters<PackParams>) -> String {
        serialize_response(
            "pack",
            &self.service.pack(&McpPackRequest {
                credential: p.credential,
                root_id: p.root_id,
                path: p.path,
                include_inferred: p.include_inferred,
                source_id: p.source_id,
                max_touches: p.max_touches,
                max_steps_per_session: p.max_steps_per_session,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Ranked search strictly inside authorized roots (BM25, hybrid RRF with lexical fail-open, exact incl. failed tool output, auto-fuzzy, aggregations, chaining, file-scoped & related sessions)."
    )]
    fn search(&self, Parameters(p): Parameters<SearchParams>) -> String {
        serialize_response(
            "search",
            &self.service.search(&SearchRequest {
                credential: p.credential,
                root_id: p.root_id,
                query: p.query,
                mode: p.mode,
                content: p.content,
                rank_by: p.rank_by,
                agent: p.agent,
                source_id: p.source_id,
                role: p.role,
                session_id: p.session_id,
                session_ids: p.session_ids,
                file_path: p.file_path,
                include_inferred: p.include_inferred,
                related_to_session: p.related_to_session,
                failed_tools_only: p.failed_tools_only,
                case_sensitive: p.case_sensitive,
                include_aggregations: p.include_aggregations,
                include_pruned: p.include_pruned,
                limit: p.limit,
                offset: p.offset,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Aggregate session, step, token, and tool call analytics scoped strictly to authorized roots."
    )]
    fn get_analytics(&self, Parameters(p): Parameters<AnalyticsParams>) -> String {
        serialize_response(
            "get_analytics",
            &self.service.get_analytics(&AnalyticsRequest {
                credential: p.credential,
                root_id: p.root_id,
                agent: p.agent,
                source_id: p.source_id,
                include_pruned: p.include_pruned,
                since: p.since,
                until: p.until,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Read instruction files (AGENTS.md, CLAUDE.md, GEMINI.md, MEMORY.md, .claude/{memory,rules}) strictly inside authorized roots."
    )]
    fn get_memory(&self, Parameters(p): Parameters<GetMemoryParams>) -> String {
        serialize_response(
            "get_memory",
            &self.service.get_memory(&GetMemoryRequest {
                credential: p.credential,
                root_id: p.root_id,
                include_rules: p.include_rules,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Build a token-budgeted, redacted pre-task context brief (verified lessons, live git state, recent sessions, instructions) scoped to an authorized root."
    )]
    fn brief(&self, Parameters(p): Parameters<BriefParams>) -> String {
        serialize_response(
            "brief",
            &self.service.brief(&BriefRequest {
                credential: p.credential,
                root_id: p.root_id,
                file: p.file,
                task: p.task,
                include_deprecated: p.include_deprecated,
                include_live_git_context: p.include_live_git_context,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Mine and list redacted experiential lessons inside authorized roots, or deprecate a lesson or reset it to candidate with write scope. Lessons are verified from the agent-graph CLI only."
    )]
    fn lessons(&self, Parameters(p): Parameters<LessonsParams>) -> String {
        serialize_response(
            "lessons",
            &self.service.lessons(&LessonsRequest {
                credential: p.credential,
                root_id: p.root_id,
                action: p.action,
                candidate_id: p.candidate_id,
                note: p.note,
                state: p.state,
                include_deprecated: p.include_deprecated,
                limit: p.limit,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Line-level AI + human git blame with model, session provenance, and Ed25519 note signature verification strictly inside an authorized root."
    )]
    fn blame(&self, Parameters(p): Parameters<BlameParams>) -> String {
        serialize_response(
            "blame",
            &self.service.blame(&BlameRequest {
                credential: p.credential,
                root_id: p.root_id,
                path: p.path,
                start_line: p.start_line,
                end_line: p.end_line,
                pubkeys: p.pubkeys,
                require_signed: p.require_signed,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Verify Ed25519 provenance notes and protected-path signing policies across a git commit range (base..head) inside an authorized root."
    )]
    fn verify_pr(&self, Parameters(p): Parameters<VerifyPrParams>) -> String {
        serialize_response(
            "verify_pr",
            &self.service.verify_pr(&VerifyPrRequest {
                credential: p.credential,
                root_id: p.root_id,
                base: p.base,
                head: p.head,
                pubkeys: p.pubkeys,
                require_signed_paths: p.require_signed_paths,
                strict: p.strict,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Generate a read-only, redacted cross-agent handoff packet (v2 JSON + Markdown, or compact/strict transcript) for an authorized session."
    )]
    fn handoff(&self, Parameters(p): Parameters<HandoffParams>) -> String {
        serialize_response(
            "handoff",
            &self.service.handoff(&HandoffRequest {
                credential: p.credential,
                root_id: p.root_id,
                session_id: p.session_id,
                target_agent: p.target_agent,
                mode: p.mode,
                max_steps: p.max_steps,
                redact_home_paths: p.redact_home_paths,
                include_markdown: p.include_markdown,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }

    #[tool(
        description = "Auto-detect installed vendor agent session directories and file counts on the host (requires local caller or host:discover/admin scope)."
    )]
    fn discover(&self, Parameters(p): Parameters<DiscoverParams>) -> String {
        serialize_response(
            "discover",
            &self.service.discover(&DiscoverRequest {
                credential: p.credential,
                agents: p.agents,
                include_missing: p.include_missing,
                budget: BudgetOptions {
                    max_tokens: p.max_tokens,
                    fields: p.fields,
                },
            }),
        )
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // `~/.agent-graph` holds the database and the mirror's raw transcripts: keep it to its
    // owner. stdout carries the protocol, so a failure is only reported on stderr.
    // RUST_LOG sets the level; without it, progress and warnings show.
    agent_graph_core::logging::init_logging(0, false, "agent-graph-mcp: ");
    if let Err(err) = agent_graph_core::tighten_private_dir(&home_dir().join(".agent-graph")) {
        tracing::warn!("{err:#}");
    }
    let out_dir = std::env::var_os("AGENT_GRAPH_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".agent-graph"));
    let ctx = build_host_context(&out_dir)?;
    tracing::info!("serving {} on stdio", out_dir.display());
    let server = AgentGraphMcp::new(McpService::new(ctx, Some(out_dir)));
    let running = server.serve(stdio()).await.inspect_err(|err| {
        tracing::error!("could not start the MCP session: {err}");
    })?;
    let reason = running.waiting().await?;
    tracing::debug!("session ended: {reason:?}");
    Ok(())
}

#[cfg(test)]
mod project_facts;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_32_accepts_64_hex_characters_in_either_case() {
        let lower = "00ff".repeat(16);
        let upper = lower.to_uppercase();
        let expected: [u8; 32] = std::array::from_fn(|i| if i % 2 == 0 { 0x00 } else { 0xff });
        assert_eq!(decode_hex_32(&lower).unwrap(), expected);
        assert_eq!(decode_hex_32(&format!("  {upper}\n")).unwrap(), expected);
    }

    #[test]
    fn decode_hex_32_rejects_the_wrong_length_and_non_hex() {
        assert!(decode_hex_32(&"ab".repeat(31)).is_err());
        assert!(decode_hex_32(&"ab".repeat(33)).is_err());
        assert!(decode_hex_32(&format!("{}zz", "ab".repeat(31))).is_err());
        assert!(decode_hex_32("").is_err());
    }
}
