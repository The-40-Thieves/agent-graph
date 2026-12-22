//! End-to-end test of the agent-graph-mcp binary over stdio: the MCP handshake, the tool
//! list, a tool call against an empty store, and a clean exit when the client hangs up.

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(60);

struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
}

impl Server {
    fn start(home: &std::path::Path) -> Self {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent-graph-mcp"));
        cmd.env("HOME", home)
            .env("USERPROFILE", home)
            .env("AGENT_GRAPH_OUT", home.join(".agent-graph"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("AGENT_GRAPH_") && key != "AGENT_GRAPH_OUT" {
                cmd.env_remove(key);
            }
        }
        let mut child = cmd.spawn().expect("spawn agent-graph-mcp");
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            lines,
        }
    }

    fn send(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    }

    /// Send a request and return the response with the same id, skipping notifications.
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self
                .lines
                .recv_timeout(TIMEOUT)
                .unwrap_or_else(|_| panic!("no response to {method}"));
            let msg: Value = serde_json::from_str(&line)
                .unwrap_or_else(|e| panic!("stdout carried a non-JSON line {line:?}: {e}"));
            if msg["id"] == json!(id) {
                return msg;
            }
        }
    }

    /// Close stdin and wait for the process to exit.
    fn hang_up(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = std::time::Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            if std::time::Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("agent-graph-mcp did not exit after stdin closed");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn tool_text(resp: &Value) -> String {
    let content = &resp["result"]["content"];
    assert!(content.is_array(), "tool call failed: {resp}");
    content[0]["text"].as_str().unwrap_or_default().to_string()
}

#[test]
fn stdio_handshake_tool_list_and_calls_then_clean_exit() {
    let home = tempfile::tempdir().unwrap();
    let mut server = Server::start(home.path());

    let init = server.request(
        1,
        "initialize",
        json!({
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "stdio-test", "version": "0"}
        }),
    );
    assert!(
        init["result"]["serverInfo"]["name"].is_string(),
        "initialize: {init}"
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let list = server.request(2, "tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .expect("tools/list returns tools")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    for expected in [
        "describe_surface",
        "graph_status",
        "list_projects",
        "search",
    ] {
        assert!(
            names.contains(&expected),
            "{expected} missing from {names:?}"
        );
    }
    for tool in list["result"]["tools"].as_array().unwrap() {
        assert!(
            tool["inputSchema"].is_object(),
            "{} has no input schema",
            tool["name"]
        );
    }

    let surface = server.request(
        3,
        "tools/call",
        json!({"name": "describe_surface", "arguments": {}}),
    );
    let surface: Value = serde_json::from_str(&tool_text(&surface)).expect("JSON tool output");
    assert_eq!(surface["ok"], true, "describe_surface failed: {surface}");
    assert_eq!(surface["data"]["surface"], "agent-graph-mcp");

    // An empty store answers with a structured response rather than crashing the server.
    let status = server.request(
        4,
        "tools/call",
        json!({"name": "graph_status", "arguments": {}}),
    );
    let status: Value = serde_json::from_str(&tool_text(&status)).expect("JSON tool output");
    assert_eq!(status["ok"], true, "graph_status failed: {status}");
    assert_eq!(status["data"]["database_ready"], false);

    let unknown = server.request(
        5,
        "tools/call",
        json!({"name": "no_such_tool", "arguments": {}}),
    );
    assert!(
        unknown.get("error").is_some() || unknown["result"]["isError"] == json!(true),
        "an unknown tool is refused: {unknown}"
    );

    let exit = server.hang_up();
    assert!(exit.success(), "exit status {exit:?}");
}
