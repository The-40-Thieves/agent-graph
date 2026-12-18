//! Check the site claim against the same registries the CLI and MCP server use.
use super::AgentGraphMcp;
use agent_graph_core::adapters::ALL_AGENTS;
use chrono::{NaiveDate, Utc};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, path::Path};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const REFRESH: &str = "cargo test -p agent-graph-mcp refresh_hub_claim -- --ignored";

fn facts() -> (usize, BTreeSet<String>) {
    let adapters: BTreeSet<_> = ALL_AGENTS.iter().copied().collect();
    assert_eq!(adapters.len(), ALL_AGENTS.len(), "duplicate adapter ID");
    let registered = AgentGraphMcp::tool_router().list_all();
    let tools: BTreeSet<_> = registered
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(tools.len(), registered.len(), "duplicate MCP tool name");
    assert!(!adapters.is_empty() && !tools.is_empty());
    (adapters.len(), tools)
}

fn claim(adapters: usize, tools: usize) -> String {
    format!(
        "Agent Graph supports {adapters} harness adapters and exposes {tools} tools through its MCP server."
    )
}

fn metadata() -> Value {
    serde_json::from_str(&fs::read_to_string(Path::new(ROOT).join("hub.json")).unwrap()).unwrap()
}

#[test]
fn published_facts_match_registries() {
    let (adapters, tools) = facts();
    let hub = metadata();
    assert_eq!(
        hub["claim"]["text"],
        claim(adapters, tools.len()),
        "run {REFRESH}"
    );
    let measured: NaiveDate = hub["claim"]["measured_on"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(measured <= Utc::now().date_naive(), "future measurement");
    let readme = fs::read_to_string(Path::new(ROOT).join("README.md")).unwrap();
    assert!(
        readme.contains(&format!(", {adapters} harness adapters,")),
        "refresh README adapter count"
    );
    let server = readme
        .lines()
        .find(|line| line.starts_with("- `agent-graph-mcp` ("))
        .unwrap();
    assert!(
        server.contains(&format!("(`{}` root-isolated tools", tools.len())),
        "refresh README tool count"
    );
    let names: BTreeSet<_> = server
        .split_once("trust tiers: ")
        .unwrap()
        .1
        .split('`')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect();
    assert_eq!(tools, names, "refresh the README tool list");
}

#[test]
#[ignore = "explicitly refresh the measured claim before submitting a registry change"]
fn refresh_hub_claim() {
    let (adapters, tools) = facts();
    let mut hub = metadata();
    hub["claim"]["text"] = json!(claim(adapters, tools.len()));
    hub["claim"]["measured_on"] = json!(Utc::now().date_naive().to_string());
    fs::write(
        Path::new(ROOT).join("hub.json"),
        serde_json::to_string_pretty(&hub).unwrap() + "\n",
    )
    .unwrap();
    println!(
        "Measured {adapters} adapters and {} tools: {tools:?}",
        tools.len()
    );
}
