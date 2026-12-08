//! Minimal MCP stdio server skeleton for agent-graph (full surface ships in THE-1939 + THE-1832).

use agent_graph_core::adapters::home_dir;
use agent_graph_core::manifest::load_manifest;
use agent_graph_core::store::{TableCounts, is_schema_v1, read_counts};
use rmcp::{ServiceExt, tool, tool_router, transport::stdio};
use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone)]
struct AgentGraphMcp {
    out_dir: PathBuf,
}

#[derive(Debug, Serialize)]
struct StatusPayload {
    out_dir: String,
    db_path: String,
    db_exists: bool,
    schema_v1: Option<bool>,
    built_at: Option<String>,
    text_mode: Option<String>,
    derivation_version: Option<i64>,
    schema_fingerprint: Option<String>,
    tracked_files: usize,
    pruned_files: usize,
    counts: Option<TableCounts>,
}

#[tool_router(server_handler)]
impl AgentGraphMcp {
    fn new(out_dir: PathBuf) -> Self {
        Self { out_dir }
    }

    #[tool(description = "Return agent-graph store path, freshness metadata, and table row counts.")]
    fn graph_status(&self) -> String {
        let db_path = self.out_dir.join("agentgraph.duckdb");
        let manifest = load_manifest(&self.out_dir.join("manifest.json"));
        let db_exists = db_path.exists();
        let counts = if db_exists {
            read_counts(&db_path).ok()
        } else {
            None
        };
        let schema_v1 = if db_exists {
            is_schema_v1(&db_path).ok()
        } else {
            None
        };
        let pruned_files = manifest
            .as_ref()
            .map_or(0, |m| m.files.values().filter(|f| f.pruned == Some(true)).count());
        let payload = StatusPayload {
            out_dir: self.out_dir.to_string_lossy().into_owned(),
            db_path: db_path.to_string_lossy().into_owned(),
            db_exists,
            schema_v1,
            built_at: manifest.as_ref().map(|m| m.built_at.clone()),
            text_mode: manifest.as_ref().map(|m| m.text_mode.clone()),
            derivation_version: manifest.as_ref().map(|m| m.derivation_version),
            schema_fingerprint: manifest.as_ref().map(|m| m.schema_fingerprint.clone()),
            tracked_files: manifest.as_ref().map_or(0, |m| m.files.len()),
            pruned_files,
            counts,
        };
        serde_json::to_string_pretty(&payload).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let out_dir = std::env::var_os("AGENT_GRAPH_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir().join(".agent-graph"));
    let server = AgentGraphMcp::new(out_dir);
    let running = server.serve(stdio()).await?;
    running.waiting().await?;
    Ok(())
}
