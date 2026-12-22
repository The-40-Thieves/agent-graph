//! Diagnostics on stderr for the `agent-graph` and `agent-graph-mcp` binaries.
//!
//! Errors print as `error: ...` and warnings as `warning: ...`. Progress (info)
//! prints as the bare message, as the CLI always has. Debug and trace lines carry
//! their level and module. `RUST_LOG` overrides the level these flags choose.
//! Nothing is ever written to stdout, which carries command output and, for the
//! MCP server, the protocol.

use std::fmt;

use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::registry::LookupSpan;

const CRATES: [&str; 3] = ["agent_graph", "agent_graph_core", "agent_graph_mcp"];

/// The filter for `-v` (`verbose`, counted) and `-q` (`quiet`): this project's
/// crates at info by default, debug with `-v` and trace with `-vv`; other crates
/// at warn (info with `-vv`); everything but errors silenced by `-q`.
pub fn filter_directives(verbose: u8, quiet: bool) -> String {
    if quiet {
        return "error".to_string();
    }
    let (ours, others) = match verbose {
        0 => ("info", "warn"),
        1 => ("debug", "warn"),
        _ => ("trace", "info"),
    };
    let mut directives = others.to_string();
    for krate in CRATES {
        directives.push_str(&format!(",{krate}={ours}"));
    }
    directives
}

/// Install the stderr logger. `prefix` starts every line (the MCP server names
/// itself, since its stderr is often merged into a host's log). Does nothing if
/// a logger is already installed.
pub fn init_logging(verbose: u8, quiet: bool, prefix: &'static str) {
    let filter = std::env::var("RUST_LOG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .and_then(|v| EnvFilter::try_new(v).ok())
        .unwrap_or_else(|| EnvFilter::new(filter_directives(verbose, quiet)));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .event_format(CliFormat { prefix })
        .try_init();
}

struct CliFormat {
    prefix: &'static str,
}

impl<S, N> FormatEvent<S, N> for CliFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        write!(writer, "{}", self.prefix)?;
        match *meta.level() {
            Level::ERROR => write!(writer, "error: ")?,
            Level::WARN => write!(writer, "warning: ")?,
            Level::INFO => {}
            level => write!(
                writer,
                "{} {}: ",
                level.as_str().to_ascii_lowercase(),
                meta.target()
            )?,
        }
        ctx.field_format().format_fields(writer.by_ref(), event)?;
        writeln!(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::filter_directives;

    #[test]
    fn quiet_keeps_only_errors() {
        assert_eq!(filter_directives(0, true), "error");
        assert_eq!(filter_directives(3, true), "error");
    }

    #[test]
    fn verbosity_raises_this_projects_crates_first() {
        assert_eq!(
            filter_directives(0, false),
            "warn,agent_graph=info,agent_graph_core=info,agent_graph_mcp=info"
        );
        assert!(filter_directives(1, false).starts_with("warn,agent_graph=debug"));
        assert!(filter_directives(2, false).starts_with("info,agent_graph=trace"));
    }
}
