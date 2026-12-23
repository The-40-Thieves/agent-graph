//! Claude Desktop sidecar adapter (`claude-code-sessions/**/local_*.json`).
//! Preserves title, workspace, model, branch, PR metadata, and CLI session IDs after CLI JSONL pruning.

use super::{AGENT_CLAUDE_DESKTOP, sort_paths, value_to_opt_str};
use crate::model::{Emit, SessionRow, StepRow, TextMode};
use crate::paths::{normalize_path, path_key};
use crate::redact::apply_text_policy;
use crate::timestamp::parse_ts;
use serde_json::Value;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Default Claude Desktop AppData root by platform.
#[must_use]
pub fn default_claude_desktop_root(home: &Path) -> PathBuf {
    if cfg!(windows) {
        std::env::var_os("APPDATA")
            .map(|a| PathBuf::from(a).join("Claude"))
            .unwrap_or_else(|| home.join("AppData").join("Roaming").join("Claude"))
    } else if cfg!(target_os = "macos") {
        home.join("Library")
            .join("Application Support")
            .join("Claude")
    } else {
        home.join(".config").join("Claude")
    }
}

const DESKTOP_NOISY_DIRS: &[&str] = &[
    "Cache",
    "CachedData",
    "Code Cache",
    "GPUCache",
    "DawnCache",
    "Crashpad",
    "Service Worker",
    "IndexedDB",
    "Local Storage",
    "Session Storage",
    "blob_storage",
    "logs",
    "Dictionaries",
    "Network",
    "node_modules",
];

/// Yield Claude Desktop sidecar metadata files (`local_*.json`).
#[must_use]
pub fn iter_claude_desktop(root: &Path) -> Vec<PathBuf> {
    let base = if root.join("claude-code-sessions").is_dir() {
        root.join("claude-code-sessions")
    } else {
        root.to_path_buf()
    };
    if !base.is_dir() {
        return Vec::new();
    }
    let mut found = Vec::new();
    for entry in WalkDir::new(&base)
        .into_iter()
        .filter_entry(|e| {
            !e.file_type().is_dir()
                || e.file_name()
                    .to_str()
                    .is_none_or(|n| !DESKTOP_NOISY_DIRS.contains(&n))
        })
        .flatten()
    {
        let p = entry.path();
        if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
            && name.starts_with("local_")
            && name.ends_with(".json")
        {
            found.push(p.to_path_buf());
        }
    }
    sort_paths(&mut found);
    found
}

/// Parse a Claude Desktop `local_*.json` sidecar file into a metadata-preserving `Emit`.
pub fn parse_claude_desktop(path: &Path, text_mode: TextMode) -> std::io::Result<Emit> {
    let text = super::read_capped_to_string(path, super::MAX_SESSION_FILE_BYTES)?;
    let val: Value = serde_json::from_str(&text)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let Some(obj) = val.as_object() else {
        return Ok(Emit::default());
    };

    let raw_id = value_to_opt_str(obj.get("sessionId")).unwrap_or_else(|| {
        path.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let session_id = format!("claude-desktop:{raw_id}");
    let cli_session_id = value_to_opt_str(obj.get("cliSessionId"));
    let title = value_to_opt_str(obj.get("title"));
    let model = value_to_opt_str(obj.get("model"));
    let raw_cwd =
        value_to_opt_str(obj.get("cwd")).or_else(|| value_to_opt_str(obj.get("originCwd")));
    let project = raw_cwd.as_deref().and_then(|c| normalize_path(Some(c)));
    let project_key = project.as_deref().map(path_key);
    let created_at = parse_ts(obj.get("createdAt"));
    let ended_at = parse_ts(
        obj.get("lastActivityAt")
            .or_else(|| obj.get("lastFocusedAt")),
    );
    let is_archived = obj.get("isArchived").and_then(Value::as_bool) == Some(true);

    let git_branch = obj
        .get("writtenBranches")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_str)
        .map(ToString::to_string);

    let mut summary_lines = Vec::new();
    if let Some(ref t) = title {
        summary_lines.push(format!("title: {t}"));
    }
    if let Some(ref p) = project {
        summary_lines.push(format!("workspace: {p}"));
    }
    if let Some(ref cid) = cli_session_id {
        summary_lines.push(format!("cliSessionId: {cid}"));
    }
    if let Some(ref pr_url) = value_to_opt_str(obj.get("prUrl")) {
        summary_lines.push(format!("pr: {pr_url}"));
    }
    if let Some(branches) = obj.get("writtenBranches").and_then(Value::as_array) {
        let bs: Vec<&str> = branches.iter().filter_map(Value::as_str).collect();
        if !bs.is_empty() {
            summary_lines.push(format!("branches: {}", bs.join(", ")));
        }
    }

    let mut emit = Emit::default();
    let summary_text = summary_lines.join("\n");
    let (stored, len) = apply_text_policy(
        if summary_text.is_empty() {
            None
        } else {
            Some(&summary_text)
        },
        text_mode,
        "system",
        false,
        &mut emit,
    );
    let n_steps = i64::from(!summary_text.is_empty());
    if n_steps > 0 {
        emit.steps.push(StepRow {
            model: None,
            step_id: format!("{session_id}:0"),
            session_id: session_id.clone(),
            agent: AGENT_CLAUDE_DESKTOP.to_string(),
            seq: 0,
            prev_step_id: None,
            native_id: Some(raw_id),
            replay: false,
            role: "system".to_string(),
            kind: "sidecar_metadata".to_string(),
            ts: created_at,
            text_len: len,
            text: stored,
            usage: None,
        });
    }

    emit.sessions.push(SessionRow {
        session_id,
        thread_id: cli_session_id,
        agent: AGENT_CLAUDE_DESKTOP.to_string(),
        source_path: path.to_string_lossy().into_owned(),
        title,
        started_at: created_at,
        ended_at,
        project: project.clone(),
        project_key,
        git_branch,
        model,
        parent_session_id: None,
        is_subagent: false,
        n_steps,
        n_tool_calls: 0,
        cli_version: None,
        source_pruned: is_archived,
        source_id: None,
        source_kind: None,
        workspace_original: project,
    });
    Ok(emit)
}
