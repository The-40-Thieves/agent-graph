//! Discovery of installed harnesses and the local web UI.

use crate::*;

#[derive(Debug, Args)]
pub(crate) struct DiscoverArgs {
    #[arg(long, num_args = 1.., value_delimiter = ',')]
    pub(crate) agents: Option<Vec<String>>,
    #[arg(long = "root")]
    pub(crate) roots: Vec<String>,
    /// Show all queried vendors and missing candidate paths, not just detected ones.
    #[arg(long)]
    pub(crate) all: bool,
    /// Emit structured JSON discovery report.
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct UiCliArgs {
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    #[arg(long)]
    pub(crate) db: Option<PathBuf>,
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) bind: String,
    #[arg(long, default_value = "8787")]
    pub(crate) port: u16,
    #[arg(long, default_value = "full")]
    pub(crate) redaction: String,
    /// Optional token required on /api/* (falls back to AGENT_GRAPH_UI_TOKEN; auto-generated on tailnet bind).
    #[arg(long)]
    pub(crate) token: Option<String>,
}

pub(crate) fn run_discover_cmd(args: DiscoverArgs) -> anyhow::Result<ExitCode> {
    let agents: Vec<String> = match args.agents {
        Some(list) => {
            for a in &list {
                if !ALL_AGENTS.contains(&a.as_str()) {
                    bail!("unknown agent '{a}' (expected one of {ALL_AGENTS:?})");
                }
            }
            list
        }
        None => ALL_AGENTS.iter().map(|s| (*s).to_string()).collect(),
    };
    let roots = parse_roots(&args.roots)?;
    let env = HostEnv::from_system();
    let report = discover_all_vendors(&agents, &roots, &env);

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(ExitCode::SUCCESS);
    }

    println!(
        "Platform: {} | Home: {}\nDetected: {}/{} vendors ({} session files)",
        report.platform.as_str(),
        report.home_dir.display(),
        report.detected_vendors,
        report.total_vendors,
        report.total_files
    );
    for v in &report.vendors {
        if !args.all && !v.detected {
            continue;
        }
        println!("\n  {} ({} files):", v.agent, v.total_files);
        for p in &v.probed {
            if !args.all && !p.exists && p.file_count == 0 {
                continue;
            }
            let status = if p.exists { "found" } else { "absent" };
            println!(
                "    [{:<8}] {} ({}) — {} ({} files)",
                p.source.as_str(),
                p.path.display(),
                p.detail,
                status,
                p.file_count
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

pub(crate) fn run_ui_cmd(args: UiCliArgs) -> anyhow::Result<ExitCode> {
    let out_dir = args.out.unwrap_or_else(default_out_dir);
    let db_path = args.db.unwrap_or_else(|| out_dir.join("agentgraph.duckdb"));
    let bind_ip = parse_and_validate_bind_ip(&args.bind)?;
    let redaction = RedactionMode::parse(&args.redaction).map_err(|e| anyhow::anyhow!(e))?;
    let auth_token = args.token.or_else(|| {
        std::env::var("AGENT_GRAPH_UI_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    run_web_ui_blocking(WebUiConfig {
        db_path,
        out_dir,
        bind_ip,
        port: args.port,
        redaction,
        auth_token,
    })?;
    Ok(ExitCode::SUCCESS)
}
