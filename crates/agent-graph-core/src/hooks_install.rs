//! One-command installer for agent-graph Claude Code session hooks and OS refresh schedulers.
//!
//! Supports Linux (`systemd --user`), macOS (`launchd`), and Windows (Task Scheduler) using
//! injectable [`HooksEnv`] paths so cross-OS unit and integration tests can exercise all targets
//! deterministically without mutating host daemons.

use crate::adapters::home_dir;
use crate::paths::{normalize_path, path_key};
use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

const SESSION_START_SH: &str = include_str!("../../../hooks/session-start.sh");
const PRE_COMPACT_SH: &str = include_str!("../../../hooks/pre-compact.sh");
const SESSION_END_SH: &str = include_str!("../../../hooks/session-end.sh");

const SESSION_START_PS1: &str = include_str!("../../../hooks/session-start.ps1");
const PRE_COMPACT_PS1: &str = include_str!("../../../hooks/pre-compact.ps1");
const SESSION_END_PS1: &str = include_str!("../../../hooks/session-end.ps1");

const SCHEDULED_REFRESH_PS1_TEMPLATE: &str = r#"# Managed by `agent-graph hooks install`. Safe to regenerate.
[CmdletBinding()]
param(
    [switch]$NightlyVerify
)

$ErrorActionPreference = 'Stop'
$BinPath = '__AG_BIN__'
$OutDir = '__AG_OUT__'
$LogPath = Join-Path $OutDir 'refresh.log'

try {
    [System.Diagnostics.Process]::GetCurrentProcess().PriorityClass = [System.Diagnostics.ProcessPriorityClass]::BelowNormal
} catch {}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$prior = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    $output = & $BinPath refresh --out $OutDir --quiet 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0 -and $NightlyVerify) {
        $verifyOut = & $BinPath mirror verify --out $OutDir 2>&1
        if ($LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }
        $doctorOut = & $BinPath doctor --out $OutDir --json 2>&1
        if ($LASTEXITCODE -ne 0) { $code = $LASTEXITCODE }
        $output = @($output) + @($verifyOut) + @($doctorOut)
    }
}
finally {
    $ErrorActionPreference = $prior
}

$stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$summary = ($output | Select-String -Pattern 'incremental:|full rebuild|Nothing changed|rows:|search_index|verified' |
    Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }) -join ' | '
if (-not $summary) {
    $summary = (($output | Select-Object -Last 1) | Out-String).Trim()
}
$modeTag = if ($NightlyVerify) { 'nightly ' } else { '' }
Add-Content -Path $LogPath -Value "$stamp [${modeTag}exit $code] $summary"

$lines = @(Get-Content $LogPath -ErrorAction SilentlyContinue)
if ($lines.Count -gt 2000) {
    Set-Content -Path $LogPath -Value ($lines | Select-Object -Last 1000)
}

exit $code
"#;

const SYSTEMD_REFRESH_SERVICE_NAME: &str = "agent-graph-refresh.service";
const SYSTEMD_REFRESH_TIMER_NAME: &str = "agent-graph-refresh.timer";
const SYSTEMD_NIGHTLY_SERVICE_NAME: &str = "agent-graph-nightly-verify.service";
const SYSTEMD_NIGHTLY_TIMER_NAME: &str = "agent-graph-nightly-verify.timer";

const LAUNCHD_REFRESH_LABEL: &str = "com.agent-graph.refresh";
const LAUNCHD_NIGHTLY_LABEL: &str = "com.agent-graph.nightly-verify";

const WINDOWS_REFRESH_TASK_NAME: &str = "agent-graph refresh";
const WINDOWS_NIGHTLY_TASK_NAME: &str = "agent-graph nightly verify";
const WINDOWS_SCHEDULED_SCRIPT_NAME: &str = "scheduled-refresh.ps1";

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetOs {
    Linux,
    Macos,
    Windows,
}

impl TargetOs {
    #[must_use]
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else if cfg!(windows) {
            Self::Windows
        } else {
            Self::Linux
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Windows => "windows",
        }
    }
}

#[derive(Debug, Clone)]
pub struct HooksEnv {
    pub os: TargetOs,
    pub home_dir: PathBuf,
    pub out_dir: PathBuf,
    pub claude_settings_path: PathBuf,
    pub agent_graph_bin: PathBuf,
    pub xdg_config_home: Option<PathBuf>,
    pub activate_scheduler: bool,
}

impl HooksEnv {
    /// Build a live CLI [`HooksEnv`] from standard host paths and explicit overrides.
    pub fn for_cli(
        out_dir: Option<PathBuf>,
        claude_settings_path: Option<PathBuf>,
        dry_run: bool,
    ) -> anyhow::Result<Self> {
        let os = TargetOs::current();
        let home = absolutize_path(home_dir())?;
        let effective_out = absolutize_path(
            out_dir
                .or_else(|| {
                    std::env::var_os("AGENT_GRAPH_OUT")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                })
                .unwrap_or_else(|| home.join(".agent-graph")),
        )?;
        let effective_claude = absolutize_path(claude_settings_path.unwrap_or_else(|| {
            let base = std::env::var_os("CLAUDE_CONFIG_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".claude"));
            base.join("settings.json")
        }))?;
        let bin_fallback = if os == TargetOs::Windows {
            "agent-graph.exe"
        } else {
            "agent-graph"
        };
        let raw_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(bin_fallback));
        let agent_graph_bin = if raw_bin.components().count() > 1 {
            absolutize_path(raw_bin)?
        } else {
            raw_bin
        };
        let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(absolutize_path)
            .transpose()?;
        Ok(Self {
            os,
            home_dir: home,
            out_dir: effective_out,
            claude_settings_path: effective_claude,
            agent_graph_bin,
            xdg_config_home,
            activate_scheduler: !dry_run,
        })
    }

    #[must_use]
    pub fn hooks_dir(&self) -> PathBuf {
        self.out_dir.join("hooks")
    }

    #[must_use]
    pub fn systemd_user_dir(&self) -> PathBuf {
        self.xdg_config_home
            .clone()
            .unwrap_or_else(|| self.home_dir.join(".config"))
            .join("systemd")
            .join("user")
    }

    #[must_use]
    pub fn launch_agents_dir(&self) -> PathBuf {
        self.home_dir.join("Library").join("LaunchAgents")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksInstallOptions {
    pub install_claude: bool,
    pub install_scheduler: bool,
    pub interval_minutes: u32,
    pub nightly_verify: bool,
    pub dry_run: bool,
}

impl Default for HooksInstallOptions {
    fn default() -> Self {
        Self {
            install_claude: true,
            install_scheduler: true,
            interval_minutes: 60,
            nightly_verify: false,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksUninstallOptions {
    pub uninstall_claude: bool,
    pub uninstall_scheduler: bool,
    pub dry_run: bool,
}

impl Default for HooksUninstallOptions {
    fn default() -> Self {
        Self {
            uninstall_claude: true,
            uninstall_scheduler: true,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeHookStatus {
    pub event: String,
    pub installed: bool,
    pub script_path: String,
    pub script_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerStatus {
    pub backend: String,
    pub installed: bool,
    pub nightly_verify_installed: bool,
    pub active: Option<bool>,
    pub files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksInstallReport {
    pub os: String,
    pub dry_run: bool,
    pub out_dir: String,
    pub claude_settings_path: String,
    pub claude_settings_updated: bool,
    pub claude_backup_path: Option<String>,
    pub scripts_written: Vec<String>,
    pub claude_hooks: Vec<ClaudeHookStatus>,
    pub scheduler: Option<SchedulerStatus>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksStatusReport {
    pub os: String,
    pub out_dir: String,
    pub claude_settings_path: String,
    pub claude_settings_exists: bool,
    pub claude_hooks: Vec<ClaudeHookStatus>,
    pub scheduler: SchedulerStatus,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HooksUninstallReport {
    pub os: String,
    pub dry_run: bool,
    pub out_dir: String,
    pub claude_settings_path: String,
    pub claude_settings_updated: bool,
    pub claude_backup_path: Option<String>,
    pub files_removed: Vec<String>,
    pub scheduler_removed: bool,
    pub warnings: Vec<String>,
}

struct ManagedHookSpec {
    event: &'static str,
    stem: &'static str,
    timeout_secs: u64,
    sh_body: &'static str,
    ps1_body: &'static str,
}

const MANAGED_HOOKS: &[ManagedHookSpec] = &[
    ManagedHookSpec {
        event: "SessionStart",
        stem: "session-start",
        timeout_secs: 15,
        sh_body: SESSION_START_SH,
        ps1_body: SESSION_START_PS1,
    },
    ManagedHookSpec {
        event: "PreCompact",
        stem: "pre-compact",
        timeout_secs: 30,
        sh_body: PRE_COMPACT_SH,
        ps1_body: PRE_COMPACT_PS1,
    },
    ManagedHookSpec {
        event: "SessionEnd",
        stem: "session-end",
        timeout_secs: 15,
        sh_body: SESSION_END_SH,
        ps1_body: SESSION_END_PS1,
    },
];

impl ManagedHookSpec {
    fn script_filename(&self, os: TargetOs) -> String {
        match os {
            TargetOs::Windows => format!("{}.ps1", self.stem),
            TargetOs::Linux | TargetOs::Macos => format!("{}.sh", self.stem),
        }
    }

    fn script_body(&self, os: TargetOs) -> &'static str {
        match os {
            TargetOs::Windows => self.ps1_body,
            TargetOs::Linux | TargetOs::Macos => self.sh_body,
        }
    }
}

/// Render the self-contained Windows PowerShell runner executed by Task Scheduler.
#[must_use]
pub fn render_windows_scheduled_refresh_ps1(bin_path: &Path, out_dir: &Path) -> String {
    let bin_escaped = ps_single_quoted_inner(&bin_path.to_string_lossy());
    let out_escaped = ps_single_quoted_inner(&out_dir.to_string_lossy());
    SCHEDULED_REFRESH_PS1_TEMPLATE
        .replace("__AG_BIN__", &bin_escaped)
        .replace("__AG_OUT__", &out_escaped)
}

/// Install Claude Code hooks and/or the OS-native refresh scheduler cleanly and idempotently.
pub fn install_hooks(
    env: &HooksEnv,
    opts: &HooksInstallOptions,
) -> anyhow::Result<HooksInstallReport> {
    if opts.install_scheduler && !(1..=1440).contains(&opts.interval_minutes) {
        bail!(
            "interval_minutes must be between 1 and 1440 (got {})",
            opts.interval_minutes
        );
    }

    let env = &resolve_env_paths(env)?;
    let mut warnings = Vec::new();
    let mut scripts_written = Vec::new();
    let mut claude_settings_updated = false;
    let mut claude_backup_path = None;
    let hooks_dir = env.hooks_dir();

    if opts.install_claude {
        let existing_raw = if env.claude_settings_path.exists() {
            Some(
                fs::read_to_string(&env.claude_settings_path).with_context(|| {
                    format!(
                        "reading Claude settings {}",
                        env.claude_settings_path.display()
                    )
                })?,
            )
        } else {
            None
        };

        let mut settings_val = match existing_raw.as_deref() {
            Some(raw) if !raw.trim().is_empty() => serde_json::from_str::<Value>(raw)
                .with_context(|| {
                    format!(
                        "parsing {} as JSON; fix syntax before running `hooks install`",
                        env.claude_settings_path.display()
                    )
                })?,
            _ => json!({}),
        };

        if !settings_val.is_object() {
            bail!(
                "expected top-level JSON object in {}",
                env.claude_settings_path.display()
            );
        }

        for spec in MANAGED_HOOKS {
            let script_path = hooks_dir.join(spec.script_filename(env.os));
            let body = normalize_script_line_endings(spec.script_body(env.os), env.os);
            let cmd = build_claude_hook_command(env, &script_path);
            upsert_claude_event_hook(
                &mut settings_val,
                spec.event,
                spec.stem,
                &hooks_dir,
                &cmd,
                spec.timeout_secs,
            )?;

            if !opts.dry_run {
                atomic_write_text(&script_path, &body)?;
                if env.os != TargetOs::Windows {
                    make_executable(&script_path);
                }
            }
            scripts_written.push(script_path.display().to_string());
        }

        let formatted = format!("{}\n", serde_json::to_string_pretty(&settings_val)?);
        let unchanged = existing_raw.as_deref() == Some(formatted.as_str());
        if !unchanged {
            claude_settings_updated = true;
            if !opts.dry_run {
                let mode = settings_mode(&env.claude_settings_path);
                if let Some(ref prev) = existing_raw {
                    let backup = backup_path_for(&env.claude_settings_path);
                    if backup.exists() {
                        restrict_to(&backup, mode)?;
                    } else {
                        atomic_write_text_mode(&backup, prev, mode)?;
                        claude_backup_path = Some(backup.display().to_string());
                    }
                }
                atomic_write_text_mode(&env.claude_settings_path, &formatted, mode)?;
            }
        }
    }

    let scheduler = if opts.install_scheduler {
        Some(install_scheduler_for_os(env, opts)?)
    } else {
        None
    };

    let claude_hooks = inspect_claude_hooks(env, &mut warnings);

    Ok(HooksInstallReport {
        os: env.os.as_str().to_string(),
        dry_run: opts.dry_run,
        out_dir: env.out_dir.display().to_string(),
        claude_settings_path: env.claude_settings_path.display().to_string(),
        claude_settings_updated,
        claude_backup_path,
        scripts_written,
        claude_hooks,
        scheduler,
        warnings,
    })
}

/// Inspect installed Claude Code hooks and OS scheduler configuration without mutating files.
pub fn hooks_status(env: &HooksEnv) -> anyhow::Result<HooksStatusReport> {
    let env = &resolve_env_paths(env)?;
    let mut warnings = Vec::new();
    let claude_hooks = inspect_claude_hooks(env, &mut warnings);
    let scheduler = inspect_scheduler_status(env);
    Ok(HooksStatusReport {
        os: env.os.as_str().to_string(),
        out_dir: env.out_dir.display().to_string(),
        claude_settings_path: env.claude_settings_path.display().to_string(),
        claude_settings_exists: env.claude_settings_path.exists(),
        claude_hooks,
        scheduler,
        warnings,
    })
}

/// Remove only agent-graph-managed Claude Code hooks, scripts, and scheduler entries.
pub fn uninstall_hooks(
    env: &HooksEnv,
    opts: &HooksUninstallOptions,
) -> anyhow::Result<HooksUninstallReport> {
    let env = &resolve_env_paths(env)?;
    let mut warnings = Vec::new();
    let mut files_removed = Vec::new();
    let mut claude_settings_updated = false;
    let mut claude_backup_path = None;
    let hooks_dir = env.hooks_dir();

    if opts.uninstall_claude {
        if env.claude_settings_path.exists() {
            let raw = fs::read_to_string(&env.claude_settings_path).with_context(|| {
                format!(
                    "reading Claude settings {}",
                    env.claude_settings_path.display()
                )
            })?;
            if !raw.trim().is_empty() {
                let mut val: Value = serde_json::from_str(&raw).with_context(|| {
                    format!(
                        "parsing {} as JSON; refusing destructive edit",
                        env.claude_settings_path.display()
                    )
                })?;
                if remove_managed_claude_hooks(&mut val, &hooks_dir) {
                    claude_settings_updated = true;
                    if !opts.dry_run {
                        let mode = settings_mode(&env.claude_settings_path);
                        let backup = backup_path_for(&env.claude_settings_path);
                        if backup.exists() {
                            restrict_to(&backup, mode)?;
                        } else {
                            atomic_write_text_mode(&backup, &raw, mode)?;
                            claude_backup_path = Some(backup.display().to_string());
                        }
                        let formatted = format!("{}\n", serde_json::to_string_pretty(&val)?);
                        atomic_write_text_mode(&env.claude_settings_path, &formatted, mode)?;
                    }
                }
            }
        }

        for spec in MANAGED_HOOKS {
            for ext in ["sh", "ps1"] {
                let script = hooks_dir.join(format!("{}.{ext}", spec.stem));
                if script.exists() {
                    if !opts.dry_run {
                        fs::remove_file(&script)
                            .with_context(|| format!("removing {}", script.display()))?;
                    }
                    files_removed.push(script.display().to_string());
                }
            }
        }
    }

    let mut scheduler_removed = false;
    if opts.uninstall_scheduler {
        scheduler_removed =
            uninstall_scheduler_for_os(env, opts.dry_run, &mut files_removed, &mut warnings)?;
    }

    if !opts.dry_run && hooks_dir.exists() {
        let is_empty = fs::read_dir(&hooks_dir)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if is_empty {
            let _ = fs::remove_dir(&hooks_dir);
        }
    }

    Ok(HooksUninstallReport {
        os: env.os.as_str().to_string(),
        dry_run: opts.dry_run,
        out_dir: env.out_dir.display().to_string(),
        claude_settings_path: env.claude_settings_path.display().to_string(),
        claude_settings_updated,
        claude_backup_path,
        files_removed,
        scheduler_removed,
        warnings,
    })
}

fn build_claude_hook_command(env: &HooksEnv, script_path: &Path) -> String {
    let default_out = env.home_dir.join(".agent-graph");
    let custom_out = path_identity_key(&env.out_dir) != path_identity_key(&default_out);

    match env.os {
        TargetOs::Linux | TargetOs::Macos => {
            let script_str = script_path.to_string_lossy();
            let out_str = env.out_dir.to_string_lossy();
            format!(
                "AGENT_GRAPH_OUT='{}' bash '{}'",
                posix_single_quoted_inner(&out_str),
                posix_single_quoted_inner(&script_str)
            )
        }
        TargetOs::Windows => {
            let script_str = script_path.to_string_lossy().replace('\\', "/");
            if custom_out {
                let out_str = env.out_dir.to_string_lossy().replace('\\', "/");
                format!(
                    "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"$env:AGENT_GRAPH_OUT='{}'; & '{}'\"",
                    ps_single_quoted_inner(&out_str),
                    ps_single_quoted_inner(&script_str)
                )
            } else {
                format!(
                    "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\"",
                    script_str.replace('"', "")
                )
            }
        }
    }
}

fn path_identity_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let norm = normalize_path(Some(&raw)).unwrap_or_else(|| raw.replace('\\', "/"));
    path_key(&norm)
}

fn posix_single_quoted_inner(raw: &str) -> String {
    raw.replace('\'', "'\\''")
}

fn ps_single_quoted_inner(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn normalize_script_line_endings(body: &str, os: TargetOs) -> String {
    match os {
        TargetOs::Windows => body.replace("\r\n", "\n").replace('\n', "\r\n"),
        TargetOs::Linux | TargetOs::Macos => body.replace("\r\n", "\n"),
    }
}

fn absolutize_path(path: PathBuf) -> anyhow::Result<PathBuf> {
    let joined = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .context("resolving current working directory")?
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

fn resolve_env_paths(env: &HooksEnv) -> anyhow::Result<HooksEnv> {
    let agent_graph_bin = if env.agent_graph_bin.components().count() > 1 {
        absolutize_path(env.agent_graph_bin.clone())?
    } else {
        env.agent_graph_bin.clone()
    };
    Ok(HooksEnv {
        os: env.os,
        home_dir: absolutize_path(env.home_dir.clone())?,
        out_dir: absolutize_path(env.out_dir.clone())?,
        claude_settings_path: absolutize_path(env.claude_settings_path.clone())?,
        agent_graph_bin,
        xdg_config_home: env
            .xdg_config_home
            .clone()
            .map(absolutize_path)
            .transpose()?,
        activate_scheduler: env.activate_scheduler,
    })
}

fn is_agent_graph_hook_command(cmd: &str, script_stem: &str, hooks_dir: &Path) -> bool {
    let norm_cmd = cmd
        .replace('\\', "/")
        .replace("'\\''", "'")
        .replace("''", "'")
        .to_ascii_lowercase();
    let hooks_norm = hooks_dir
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase();

    for ext in ["sh", "ps1"] {
        let exact = format!("{hooks_norm}/{script_stem}.{ext}");
        for (idx, _) in norm_cmd.match_indices(&exact) {
            let left_ok = idx == 0
                || matches!(
                    norm_cmd.as_bytes()[idx - 1],
                    b' ' | b'\t' | b'\'' | b'"' | b'='
                );
            let end = idx + exact.len();
            let right_ok = end == norm_cmd.len()
                || matches!(
                    norm_cmd.as_bytes()[end],
                    b' ' | b'\t' | b'\'' | b'"' | b';' | b'\n' | b'\r'
                );
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

fn upsert_claude_event_hook(
    root: &mut Value,
    event: &str,
    stem: &str,
    hooks_dir: &Path,
    desired_cmd: &str,
    timeout_secs: u64,
) -> anyhow::Result<()> {
    let root_obj = root
        .as_object_mut()
        .context("Claude settings root must be a JSON object")?;
    let hooks_entry = root_obj
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks_entry.is_object() {
        bail!("Claude settings field `hooks` must be a JSON object");
    }
    let hooks_obj = hooks_entry.as_object_mut().expect("checked object");
    let event_entry = hooks_obj
        .entry(event.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !event_entry.is_array() {
        bail!("Claude settings field `hooks.{event}` must be a JSON array");
    }
    let groups = event_entry.as_array_mut().expect("checked array");

    let desired_hook = json!({
        "type": "command",
        "command": desired_cmd,
        "timeout": timeout_secs,
    });

    let mut placed = false;
    groups.retain_mut(|group| {
        let Some(group_obj) = group.as_object_mut() else {
            return true;
        };
        let Some(inner_arr) = group_obj.get_mut("hooks").and_then(Value::as_array_mut) else {
            return true;
        };

        let mut kept = Vec::with_capacity(inner_arr.len());
        for item in inner_arr.drain(..) {
            let is_ours = item
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(|cmd| is_agent_graph_hook_command(cmd, stem, hooks_dir));
            if is_ours {
                if !placed {
                    kept.push(desired_hook.clone());
                    placed = true;
                }
            } else {
                kept.push(item);
            }
        }
        *inner_arr = kept;
        !inner_arr.is_empty()
    });

    if !placed {
        groups.push(json!({
            "matcher": "",
            "hooks": [desired_hook],
        }));
    }

    Ok(())
}

fn remove_managed_claude_hooks(root: &mut Value, hooks_dir: &Path) -> bool {
    let Some(root_obj) = root.as_object_mut() else {
        return false;
    };
    let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(Value::as_object_mut) else {
        return false;
    };

    let mut changed = false;
    for spec in MANAGED_HOOKS {
        let Some(groups) = hooks_obj.get_mut(spec.event).and_then(Value::as_array_mut) else {
            continue;
        };

        groups.retain_mut(|group| {
            let Some(group_obj) = group.as_object_mut() else {
                return true;
            };
            let Some(inner_arr) = group_obj.get_mut("hooks").and_then(Value::as_array_mut) else {
                return true;
            };
            let before = inner_arr.len();
            inner_arr.retain(|item| {
                !item
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|cmd| is_agent_graph_hook_command(cmd, spec.stem, hooks_dir))
            });
            if inner_arr.len() != before {
                changed = true;
            }
            !inner_arr.is_empty()
        });

        if groups.is_empty() {
            hooks_obj.remove(spec.event);
        }
    }

    changed
}

fn inspect_claude_hooks(env: &HooksEnv, warnings: &mut Vec<String>) -> Vec<ClaudeHookStatus> {
    let hooks_dir = env.hooks_dir();
    let parsed = if env.claude_settings_path.exists() {
        match fs::read_to_string(&env.claude_settings_path) {
            Ok(raw) if !raw.trim().is_empty() => match serde_json::from_str::<Value>(&raw) {
                Ok(v) => Some(v),
                Err(e) => {
                    warnings.push(format!(
                        "Could not parse {}: {e}",
                        env.claude_settings_path.display()
                    ));
                    None
                }
            },
            Ok(_) => Some(json!({})),
            Err(e) => {
                warnings.push(format!(
                    "Could not read {}: {e}",
                    env.claude_settings_path.display()
                ));
                None
            }
        }
    } else {
        None
    };

    let mut out = Vec::with_capacity(MANAGED_HOOKS.len());
    for spec in MANAGED_HOOKS {
        let script_path = hooks_dir.join(spec.script_filename(env.os));
        let mut matched_cmd = None;
        if let Some(groups) = parsed
            .as_ref()
            .and_then(|v| v.get("hooks"))
            .and_then(|v| v.get(spec.event))
            .and_then(Value::as_array)
        {
            'outer: for group in groups {
                if let Some(inner) = group.get("hooks").and_then(Value::as_array) {
                    for item in inner {
                        if let Some(cmd) = item.get("command").and_then(Value::as_str)
                            && is_agent_graph_hook_command(cmd, spec.stem, &hooks_dir)
                        {
                            matched_cmd = Some(cmd.to_string());
                            break 'outer;
                        }
                    }
                }
            }
        }
        out.push(ClaudeHookStatus {
            event: spec.event.to_string(),
            installed: matched_cmd.is_some(),
            script_exists: script_path.is_file(),
            script_path: script_path.display().to_string(),
            command: matched_cmd,
        });
    }
    out
}

fn backup_path_for(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "settings.json".to_string());
    path.with_file_name(format!("{name}.bak"))
}

/// The mode a rewritten Claude `settings.json`, and its backup, keep: the file's own mode, or
/// owner-only (0600) for a new one, since its `env` block often holds API tokens. Unix only;
/// Windows ignores it.
fn settings_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            return meta.permissions().mode() & 0o7777;
        }
    }
    let _ = path;
    0o600
}

/// Take from an existing file any permission bit `mode` lacks, such as a `settings.json.bak`
/// an earlier release wrote 0644 beside a 0600 `settings.json`.
fn restrict_to(path: &Path, mode: u32) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let current = fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode()
            & 0o7777;
        if current & !mode != 0 {
            fs::set_permissions(path, fs::Permissions::from_mode(current & mode))
                .with_context(|| format!("restricting {}", path.display()))?;
        }
    }
    let _ = (path, mode);
    Ok(())
}

fn atomic_write_text(path: &Path, body: &str) -> anyhow::Result<()> {
    atomic_write_text_mode(path, body, 0o644)
}

/// Replace `path` with `body` atomically, leaving it with `mode` on Unix.
fn atomic_write_text_mode(path: &Path, body: &str, mode: u32) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("creating parent directory for {}", path.display()))?;
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp file in {}", parent.display()))?;
    tmp.write_all(body.as_bytes())
        .with_context(|| format!("writing temp file for {}", path.display()))?;
    tmp.flush()
        .with_context(|| format!("flushing temp file for {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = mode;
    tmp.persist(path)
        .map_err(|e| anyhow::anyhow!("persisting {}: {}", path.display(), e.error))?;
    Ok(())
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o755);
            let _ = fs::set_permissions(path, perms);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn systemd_quote_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg.chars().any(|c| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '%' | ';' | '&' | '|')
        });
    let escaped = arg
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    if needs_quotes {
        format!("\"{escaped}\"")
    } else {
        escaped
    }
}

fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}

fn render_systemd_refresh_service(env: &HooksEnv) -> String {
    let bin = systemd_quote_arg(&env.agent_graph_bin.to_string_lossy());
    let out = systemd_quote_arg(&env.out_dir.to_string_lossy());
    format!(
        "[Unit]\nDescription=agent-graph incremental transcript and search index refresh\n\n[Service]\nType=oneshot\nNice=15\nIOSchedulingClass=idle\nExecStart={bin} refresh --out {out} --quiet\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_systemd_refresh_timer(interval_minutes: u32) -> String {
    format!(
        "[Unit]\nDescription=Run agent-graph refresh every {interval_minutes} minutes\n\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec={interval_minutes}min\nPersistent=true\nUnit={SYSTEMD_REFRESH_SERVICE_NAME}\n\n[Install]\nWantedBy=timers.target\n"
    )
}

fn render_systemd_nightly_service(env: &HooksEnv) -> String {
    let bin = systemd_quote_arg(&env.agent_graph_bin.to_string_lossy());
    let out = systemd_quote_arg(&env.out_dir.to_string_lossy());
    format!(
        "[Unit]\nDescription=agent-graph nightly mirror integrity verification and doctor check\n\n[Service]\nType=oneshot\nNice=15\nIOSchedulingClass=idle\nExecStart={bin} mirror verify --out {out}\nExecStart={bin} doctor --out {out} --json\n\n[Install]\nWantedBy=default.target\n"
    )
}

fn render_systemd_nightly_timer() -> String {
    format!(
        "[Unit]\nDescription=Run agent-graph nightly verify and doctor check\n\n[Timer]\nOnCalendar=*-*-* 03:30:00\nPersistent=true\nUnit={SYSTEMD_NIGHTLY_SERVICE_NAME}\n\n[Install]\nWantedBy=timers.target\n"
    )
}

fn render_launchd_refresh_plist(env: &HooksEnv, interval_minutes: u32) -> String {
    let bin = xml_escape(&env.agent_graph_bin.to_string_lossy());
    let out = xml_escape(&env.out_dir.to_string_lossy());
    let log_path = xml_escape(&env.out_dir.join("refresh.log").to_string_lossy());
    let interval_secs = u64::from(interval_minutes) * 60;
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{LAUNCHD_REFRESH_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>{bin}</string>\n\
    <string>refresh</string>\n\
    <string>--out</string>\n\
    <string>{out}</string>\n\
    <string>--quiet</string>\n\
  </array>\n\
  <key>StartInterval</key>\n\
  <integer>{interval_secs}</integer>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>ProcessType</key>\n\
  <string>Background</string>\n\
  <key>LowPriorityIO</key>\n\
  <true/>\n\
  <key>LowPriorityBackgroundIO</key>\n\
  <true/>\n\
  <key>Nice</key>\n\
  <integer>15</integer>\n\
  <key>StandardOutPath</key>\n\
  <string>{log_path}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log_path}</string>\n\
</dict>\n\
</plist>\n"
    )
}

fn render_launchd_nightly_plist(env: &HooksEnv) -> String {
    let bin = xml_escape(&env.agent_graph_bin.to_string_lossy());
    let out = xml_escape(&env.out_dir.to_string_lossy());
    let log_path = xml_escape(&env.out_dir.join("refresh.log").to_string_lossy());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{LAUNCHD_NIGHTLY_LABEL}</string>\n\
  <key>EnvironmentVariables</key>\n\
  <dict>\n\
    <key>AG_BIN</key>\n\
    <string>{bin}</string>\n\
    <key>AG_OUT</key>\n\
    <string>{out}</string>\n\
  </dict>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
    <string>/bin/sh</string>\n\
    <string>-c</string>\n\
    <string>&quot;$AG_BIN&quot; mirror verify --out &quot;$AG_OUT&quot; &amp;&amp; &quot;$AG_BIN&quot; doctor --out &quot;$AG_OUT&quot; --json</string>\n\
  </array>\n\
  <key>StartCalendarInterval</key>\n\
  <dict>\n\
    <key>Hour</key>\n\
    <integer>3</integer>\n\
    <key>Minute</key>\n\
    <integer>30</integer>\n\
  </dict>\n\
  <key>ProcessType</key>\n\
  <string>Background</string>\n\
  <key>LowPriorityIO</key>\n\
  <true/>\n\
  <key>LowPriorityBackgroundIO</key>\n\
  <true/>\n\
  <key>Nice</key>\n\
  <integer>15</integer>\n\
  <key>StandardOutPath</key>\n\
  <string>{log_path}</string>\n\
  <key>StandardErrorPath</key>\n\
  <string>{log_path}</string>\n\
</dict>\n\
</plist>\n"
    )
}

fn run_bounded_cmd(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> anyhow::Result<(bool, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning `{program}`"))?;
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let stdout_bytes = stdout_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let stderr_bytes = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&stdout_bytes),
                String::from_utf8_lossy(&stderr_bytes)
            )
            .trim()
            .to_string();
            return Ok((status.success(), combined));
        }
        if start.elapsed() >= SUBPROCESS_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            bail!(
                "timed out waiting for `{program}` after {}s",
                SUBPROCESS_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn install_scheduler_for_os(
    env: &HooksEnv,
    opts: &HooksInstallOptions,
) -> anyhow::Result<SchedulerStatus> {
    match env.os {
        TargetOs::Linux => {
            let unit_dir = env.systemd_user_dir();
            let svc_path = unit_dir.join(SYSTEMD_REFRESH_SERVICE_NAME);
            let timer_path = unit_dir.join(SYSTEMD_REFRESH_TIMER_NAME);
            let nightly_svc_path = unit_dir.join(SYSTEMD_NIGHTLY_SERVICE_NAME);
            let nightly_timer_path = unit_dir.join(SYSTEMD_NIGHTLY_TIMER_NAME);

            let mut files = vec![
                svc_path.display().to_string(),
                timer_path.display().to_string(),
            ];
            if !opts.dry_run {
                atomic_write_text(&svc_path, &render_systemd_refresh_service(env))?;
                atomic_write_text(
                    &timer_path,
                    &render_systemd_refresh_timer(opts.interval_minutes),
                )?;
            }
            if opts.nightly_verify {
                files.push(nightly_svc_path.display().to_string());
                files.push(nightly_timer_path.display().to_string());
                if !opts.dry_run {
                    atomic_write_text(&nightly_svc_path, &render_systemd_nightly_service(env))?;
                    atomic_write_text(&nightly_timer_path, &render_systemd_nightly_timer())?;
                }
            } else if !opts.dry_run {
                if env.activate_scheduler && cfg!(target_os = "linux") {
                    let _ = run_bounded_cmd(
                        "systemctl",
                        &["--user", "disable", "--now", SYSTEMD_NIGHTLY_TIMER_NAME],
                        &[],
                    );
                }
                for stale in [&nightly_svc_path, &nightly_timer_path] {
                    if stale.exists() {
                        fs::remove_file(stale)
                            .with_context(|| format!("removing stale {}", stale.display()))?;
                    }
                }
            }

            let mut active = None;
            let mut sched_warnings = Vec::new();
            if env.activate_scheduler && !opts.dry_run && cfg!(target_os = "linux") {
                match run_bounded_cmd("systemctl", &["--user", "daemon-reload"], &[]) {
                    Ok((true, _)) => {
                        let mut enable_args =
                            vec!["--user", "enable", "--now", SYSTEMD_REFRESH_TIMER_NAME];
                        if opts.nightly_verify {
                            enable_args.push(SYSTEMD_NIGHTLY_TIMER_NAME);
                        }
                        match run_bounded_cmd("systemctl", &enable_args, &[]) {
                            Ok((true, _)) => active = Some(true),
                            Ok((false, out)) => {
                                active = Some(false);
                                sched_warnings.push(format!(
                                    "systemd unit files written to {}, but `systemctl --user enable --now` failed ({}); enable manually when a user session is active.",
                                    unit_dir.display(),
                                    out
                                ));
                            }
                            Err(e) => {
                                active = Some(false);
                                sched_warnings.push(format!(
                                    "systemd unit files written to {}, but activation errored ({e}); activate with: systemctl --user daemon-reload && systemctl --user enable --now {SYSTEMD_REFRESH_TIMER_NAME}",
                                    unit_dir.display()
                                ));
                            }
                        }
                    }
                    Ok((false, out)) => {
                        active = Some(false);
                        sched_warnings.push(format!(
                            "systemd --user unavailable ({out}); unit files written to {}. Activate later with: systemctl --user daemon-reload && systemctl --user enable --now {SYSTEMD_REFRESH_TIMER_NAME}",
                            unit_dir.display()
                        ));
                    }
                    Err(e) => {
                        active = Some(false);
                        sched_warnings.push(format!(
                            "systemctl unavailable ({e}); unit files written to {}.",
                            unit_dir.display()
                        ));
                    }
                }
            }
            Ok(SchedulerStatus {
                backend: "systemd_user".to_string(),
                installed: true,
                nightly_verify_installed: opts.nightly_verify,
                active,
                files,
                warnings: sched_warnings,
            })
        }
        TargetOs::Macos => {
            let agents_dir = env.launch_agents_dir();
            let refresh_plist = agents_dir.join(format!("{LAUNCHD_REFRESH_LABEL}.plist"));
            let nightly_plist = agents_dir.join(format!("{LAUNCHD_NIGHTLY_LABEL}.plist"));
            let mut files = vec![refresh_plist.display().to_string()];
            if !opts.dry_run {
                atomic_write_text(
                    &refresh_plist,
                    &render_launchd_refresh_plist(env, opts.interval_minutes),
                )?;
            }
            if opts.nightly_verify {
                files.push(nightly_plist.display().to_string());
                if !opts.dry_run {
                    atomic_write_text(&nightly_plist, &render_launchd_nightly_plist(env))?;
                }
            } else if !opts.dry_run && nightly_plist.exists() {
                if env.activate_scheduler && cfg!(target_os = "macos") {
                    let plist_s = nightly_plist.to_string_lossy().into_owned();
                    if let Ok((true, uid_val)) = run_bounded_cmd("id", &["-u"], &[]) {
                        let domain = format!("gui/{uid_val}");
                        let _ = run_bounded_cmd("launchctl", &["bootout", &domain, &plist_s], &[]);
                    }
                    let _ = run_bounded_cmd("launchctl", &["unload", "-w", &plist_s], &[]);
                }
                fs::remove_file(&nightly_plist)
                    .with_context(|| format!("removing stale {}", nightly_plist.display()))?;
            }

            let mut active = None;
            let mut sched_warnings = Vec::new();
            if env.activate_scheduler && !opts.dry_run && cfg!(target_os = "macos") {
                let mut plists_to_load = vec![refresh_plist.as_path()];
                if opts.nightly_verify {
                    plists_to_load.push(nightly_plist.as_path());
                }
                let uid = run_bounded_cmd("id", &["-u"], &[])
                    .ok()
                    .filter(|(ok, _)| *ok)
                    .map(|(_, s)| s);
                let mut loaded_all = true;
                for plist in plists_to_load {
                    let plist_s = plist.to_string_lossy();
                    let ok = if let Some(ref uid_val) = uid {
                        let domain = format!("gui/{uid_val}");
                        let _ = run_bounded_cmd("launchctl", &["bootout", &domain, &plist_s], &[]);
                        match run_bounded_cmd("launchctl", &["bootstrap", &domain, &plist_s], &[]) {
                            Ok((true, _)) => true,
                            _ => matches!(
                                run_bounded_cmd("launchctl", &["load", "-w", &plist_s], &[]),
                                Ok((true, _))
                            ),
                        }
                    } else {
                        matches!(
                            run_bounded_cmd("launchctl", &["load", "-w", &plist_s], &[]),
                            Ok((true, _))
                        )
                    };
                    if !ok {
                        loaded_all = false;
                        sched_warnings.push(format!(
                            "launchd plist written to {}, but `launchctl` load failed (headless session?); load manually with: launchctl load -w '{}'",
                            plist.display(),
                            posix_single_quoted_inner(&plist_s)
                        ));
                    }
                }
                active = Some(loaded_all);
            }
            Ok(SchedulerStatus {
                backend: "launchd".to_string(),
                installed: true,
                nightly_verify_installed: opts.nightly_verify,
                active,
                files,
                warnings: sched_warnings,
            })
        }
        TargetOs::Windows => {
            let script_path = env.hooks_dir().join(WINDOWS_SCHEDULED_SCRIPT_NAME);
            let files = vec![script_path.display().to_string()];
            if !opts.dry_run {
                let rendered =
                    render_windows_scheduled_refresh_ps1(&env.agent_graph_bin, &env.out_dir);
                atomic_write_text(&script_path, &rendered)?;
            }

            let mut active = None;
            let mut sched_warnings = Vec::new();
            if env.activate_scheduler && !opts.dry_run && cfg!(windows) {
                let script_s = script_path.to_string_lossy().into_owned();
                let workdir_s = env.out_dir.to_string_lossy().into_owned();
                let interval_s = opts.interval_minutes.to_string();

                let register_refresh_ps = r#"
$ErrorActionPreference = 'Stop'
$scriptPath = $env:AG_HOOK_SCRIPT
$workdir = $env:AG_HOOK_WORKDIR
$taskName = $env:AG_HOOK_TASK_NAME
$intervalMin = [int]$env:AG_HOOK_INTERVAL_MINUTES
$conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
$psArgs = "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`""
$action = New-ScheduledTaskAction -Execute $conhost -Argument $psArgs -WorkingDirectory $workdir
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $intervalMin)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Priority 7 -ExecutionTimeLimit (New-TimeSpan -Hours 4)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force -Description 'Low-priority incremental agent-graph refresh.' | Out-Null
"#;
                let res = run_bounded_cmd(
                    "powershell.exe",
                    &[
                        "-NoProfile",
                        "-NonInteractive",
                        "-Command",
                        register_refresh_ps,
                    ],
                    &[
                        ("AG_HOOK_SCRIPT", &script_s),
                        ("AG_HOOK_WORKDIR", &workdir_s),
                        ("AG_HOOK_TASK_NAME", WINDOWS_REFRESH_TASK_NAME),
                        ("AG_HOOK_INTERVAL_MINUTES", &interval_s),
                    ],
                );
                let mut ok_all = match res {
                    Ok((true, _)) => true,
                    Ok((false, out)) => {
                        sched_warnings.push(format!(
                            "Task Scheduler registration for '{WINDOWS_REFRESH_TASK_NAME}' failed ({out}); runner script written to {}.",
                            script_path.display()
                        ));
                        false
                    }
                    Err(e) => {
                        sched_warnings.push(format!(
                            "Could not invoke PowerShell for Task Scheduler ({e}); runner script written to {}.",
                            script_path.display()
                        ));
                        false
                    }
                };

                if opts.nightly_verify {
                    let register_nightly_ps = r#"
$ErrorActionPreference = 'Stop'
$scriptPath = $env:AG_HOOK_SCRIPT
$workdir = $env:AG_HOOK_WORKDIR
$taskName = $env:AG_HOOK_TASK_NAME
$conhost = Join-Path $env:SystemRoot 'System32\conhost.exe'
$psArgs = "--headless powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$scriptPath`" -NightlyVerify"
$action = New-ScheduledTaskAction -Execute $conhost -Argument $psArgs -WorkingDirectory $workdir
$trigger = New-ScheduledTaskTrigger -Daily -At 3:30AM
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Priority 7 -ExecutionTimeLimit (New-TimeSpan -Minutes 60)
Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -Force -Description 'Nightly low-priority agent-graph mirror verification and doctor check.' | Out-Null
"#;
                    let n_res = run_bounded_cmd(
                        "powershell.exe",
                        &[
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            register_nightly_ps,
                        ],
                        &[
                            ("AG_HOOK_SCRIPT", &script_s),
                            ("AG_HOOK_WORKDIR", &workdir_s),
                            ("AG_HOOK_TASK_NAME", WINDOWS_NIGHTLY_TASK_NAME),
                        ],
                    );
                    if !matches!(n_res, Ok((true, _))) {
                        ok_all = false;
                        sched_warnings.push(format!(
                            "Task Scheduler registration for '{WINDOWS_NIGHTLY_TASK_NAME}' failed; re-run `agent-graph hooks install --nightly-verify` or register a task for `{} -NightlyVerify`.",
                            script_path.display()
                        ));
                    }
                } else {
                    let unreg_nightly_ps = r#"
if (Get-ScheduledTask -TaskName $env:AG_HOOK_NIGHTLY -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $env:AG_HOOK_NIGHTLY -Confirm:$false
}
"#;
                    if let Ok((false, out)) = run_bounded_cmd(
                        "powershell.exe",
                        &[
                            "-NoProfile",
                            "-NonInteractive",
                            "-Command",
                            unreg_nightly_ps,
                        ],
                        &[("AG_HOOK_NIGHTLY", WINDOWS_NIGHTLY_TASK_NAME)],
                    ) {
                        sched_warnings.push(format!(
                            "Could not unregister stale '{WINDOWS_NIGHTLY_TASK_NAME}' task: {out}"
                        ));
                    }
                }

                active = Some(ok_all);
            }
            Ok(SchedulerStatus {
                backend: "task_scheduler".to_string(),
                installed: true,
                nightly_verify_installed: opts.nightly_verify,
                active,
                files,
                warnings: sched_warnings,
            })
        }
    }
}

fn inspect_scheduler_status(env: &HooksEnv) -> SchedulerStatus {
    let mut sched_warnings = Vec::new();
    match env.os {
        TargetOs::Linux => {
            let unit_dir = env.systemd_user_dir();
            let svc = unit_dir.join(SYSTEMD_REFRESH_SERVICE_NAME);
            let timer = unit_dir.join(SYSTEMD_REFRESH_TIMER_NAME);
            let n_svc = unit_dir.join(SYSTEMD_NIGHTLY_SERVICE_NAME);
            let n_timer = unit_dir.join(SYSTEMD_NIGHTLY_TIMER_NAME);

            let mut files = Vec::new();
            for p in [&svc, &timer, &n_svc, &n_timer] {
                if p.is_file() {
                    files.push(p.display().to_string());
                }
            }
            let installed = svc.is_file() && timer.is_file();
            let nightly_verify_installed = n_svc.is_file() && n_timer.is_file();
            let active = if installed && env.activate_scheduler && cfg!(target_os = "linux") {
                match run_bounded_cmd(
                    "systemctl",
                    &["--user", "is-active", SYSTEMD_REFRESH_TIMER_NAME],
                    &[],
                ) {
                    Ok((true, _)) => Some(true),
                    Ok((false, _)) => Some(false),
                    Err(e) => {
                        sched_warnings.push(format!("`systemctl --user is-active` failed: {e}"));
                        None
                    }
                }
            } else {
                None
            };
            SchedulerStatus {
                backend: "systemd_user".to_string(),
                installed,
                nightly_verify_installed,
                active,
                files,
                warnings: sched_warnings,
            }
        }
        TargetOs::Macos => {
            let agents_dir = env.launch_agents_dir();
            let refresh_plist = agents_dir.join(format!("{LAUNCHD_REFRESH_LABEL}.plist"));
            let nightly_plist = agents_dir.join(format!("{LAUNCHD_NIGHTLY_LABEL}.plist"));
            let mut files = Vec::new();
            if refresh_plist.is_file() {
                files.push(refresh_plist.display().to_string());
            }
            if nightly_plist.is_file() {
                files.push(nightly_plist.display().to_string());
            }
            let installed = refresh_plist.is_file();
            let nightly_verify_installed = nightly_plist.is_file();
            let active = if installed && env.activate_scheduler && cfg!(target_os = "macos") {
                match run_bounded_cmd("launchctl", &["list", LAUNCHD_REFRESH_LABEL], &[]) {
                    Ok((ok, _)) => Some(ok),
                    Err(e) => {
                        sched_warnings.push(format!("`launchctl list` failed: {e}"));
                        None
                    }
                }
            } else {
                None
            };
            SchedulerStatus {
                backend: "launchd".to_string(),
                installed,
                nightly_verify_installed,
                active,
                files,
                warnings: sched_warnings,
            }
        }
        TargetOs::Windows => {
            let script_path = env.hooks_dir().join(WINDOWS_SCHEDULED_SCRIPT_NAME);
            let mut files = Vec::new();
            if script_path.is_file() {
                files.push(script_path.display().to_string());
            }
            let mut installed = script_path.is_file();
            let mut nightly_verify_installed = false;
            let mut active = None;
            if env.activate_scheduler && cfg!(windows) {
                let query_ps = r#"
$r = Get-ScheduledTask -TaskName $env:AG_HOOK_REFRESH -ErrorAction SilentlyContinue
$n = Get-ScheduledTask -TaskName $env:AG_HOOK_NIGHTLY -ErrorAction SilentlyContinue
$rOn = ($null -ne $r)
$nOn = ($null -ne $n)
$rActive = ($rOn -and $r.State -ne 'Disabled')
Write-Output "$rOn|$nOn|$rActive"
"#;
                if let Ok((true, out)) = run_bounded_cmd(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", query_ps],
                    &[
                        ("AG_HOOK_REFRESH", WINDOWS_REFRESH_TASK_NAME),
                        ("AG_HOOK_NIGHTLY", WINDOWS_NIGHTLY_TASK_NAME),
                    ],
                ) {
                    let parts: Vec<&str> = out.trim().split('|').collect();
                    if parts.len() == 3 {
                        let r_on = parts[0].eq_ignore_ascii_case("true");
                        let n_on = parts[1].eq_ignore_ascii_case("true");
                        let r_active = parts[2].eq_ignore_ascii_case("true");
                        installed = installed || r_on;
                        nightly_verify_installed = n_on;
                        active = Some(r_active);
                    }
                }
            }
            SchedulerStatus {
                backend: "task_scheduler".to_string(),
                installed,
                nightly_verify_installed,
                active,
                files,
                warnings: sched_warnings,
            }
        }
    }
}

fn uninstall_scheduler_for_os(
    env: &HooksEnv,
    dry_run: bool,
    files_removed: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> anyhow::Result<bool> {
    let mut removed_any = false;
    match env.os {
        TargetOs::Linux => {
            if !dry_run && env.activate_scheduler && cfg!(target_os = "linux") {
                for timer in [SYSTEMD_REFRESH_TIMER_NAME, SYSTEMD_NIGHTLY_TIMER_NAME] {
                    if let Ok((true, _)) =
                        run_bounded_cmd("systemctl", &["--user", "disable", "--now", timer], &[])
                    {
                        removed_any = true;
                    }
                }
            }
            let unit_dir = env.systemd_user_dir();
            for name in [
                SYSTEMD_REFRESH_SERVICE_NAME,
                SYSTEMD_REFRESH_TIMER_NAME,
                SYSTEMD_NIGHTLY_SERVICE_NAME,
                SYSTEMD_NIGHTLY_TIMER_NAME,
            ] {
                let p = unit_dir.join(name);
                if p.exists() {
                    if !dry_run {
                        fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
                    }
                    files_removed.push(p.display().to_string());
                    removed_any = true;
                }
            }
            if !dry_run && removed_any && env.activate_scheduler && cfg!(target_os = "linux") {
                let _ = run_bounded_cmd("systemctl", &["--user", "daemon-reload"], &[]);
            }
        }
        TargetOs::Macos => {
            let agents_dir = env.launch_agents_dir();
            let uid = if !dry_run && env.activate_scheduler && cfg!(target_os = "macos") {
                run_bounded_cmd("id", &["-u"], &[])
                    .ok()
                    .filter(|(ok, _)| *ok)
                    .map(|(_, s)| s)
            } else {
                None
            };
            for label in [LAUNCHD_REFRESH_LABEL, LAUNCHD_NIGHTLY_LABEL] {
                let p = agents_dir.join(format!("{label}.plist"));
                if p.exists() {
                    let p_str = p.to_string_lossy().into_owned();
                    if !dry_run && env.activate_scheduler && cfg!(target_os = "macos") {
                        if let Some(ref uid_val) = uid {
                            let domain = format!("gui/{uid_val}");
                            let _ =
                                run_bounded_cmd("launchctl", &["bootout", &domain, &p_str], &[]);
                        }
                        let _ = run_bounded_cmd("launchctl", &["unload", "-w", &p_str], &[]);
                    }
                    if !dry_run {
                        fs::remove_file(&p).with_context(|| format!("removing {}", p.display()))?;
                    }
                    files_removed.push(p_str);
                    removed_any = true;
                }
            }
        }
        TargetOs::Windows => {
            let script_path = env.hooks_dir().join(WINDOWS_SCHEDULED_SCRIPT_NAME);
            if !dry_run && env.activate_scheduler && cfg!(windows) {
                let unreg_ps = r#"
$removed = $false
foreach ($name in @($env:AG_HOOK_REFRESH, $env:AG_HOOK_NIGHTLY)) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        $removed = $true
    }
}
Write-Output $removed
"#;
                match run_bounded_cmd(
                    "powershell.exe",
                    &["-NoProfile", "-NonInteractive", "-Command", unreg_ps],
                    &[
                        ("AG_HOOK_REFRESH", WINDOWS_REFRESH_TASK_NAME),
                        ("AG_HOOK_NIGHTLY", WINDOWS_NIGHTLY_TASK_NAME),
                    ],
                ) {
                    Ok((true, out)) => {
                        if out.trim().eq_ignore_ascii_case("true") {
                            removed_any = true;
                        }
                    }
                    Ok((false, out)) => warnings.push(format!(
                        "Could not unregister scheduled tasks via PowerShell: {out}"
                    )),
                    Err(e) => warnings.push(format!("PowerShell unregister error: {e}")),
                }
            }
            if script_path.exists() {
                if !dry_run {
                    fs::remove_file(&script_path)
                        .with_context(|| format!("removing {}", script_path.display()))?;
                }
                files_removed.push(script_path.display().to_string());
                removed_any = true;
            }
        }
    }

    // Deduplicate file list cleanly in case of future extensions.
    let dedup: BTreeSet<String> = files_removed.drain(..).collect();
    files_removed.extend(dedup);
    Ok(removed_any)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_env_paths_absolutizes_relative_out_dir_for_persisted_hooks() {
        let env = HooksEnv {
            os: TargetOs::Linux,
            home_dir: PathBuf::from("./tmp-home"),
            out_dir: PathBuf::from("./tmp-a/../tmp-out"),
            claude_settings_path: PathBuf::from("./tmp-cfg/settings.json"),
            agent_graph_bin: PathBuf::from("./bin/agent-graph"),
            xdg_config_home: Some(PathBuf::from("./xdg")),
            activate_scheduler: false,
        };
        let resolved = resolve_env_paths(&env).unwrap();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(resolved.out_dir, cwd.join("tmp-out"));
        assert!(resolved.claude_settings_path.is_absolute());
        assert!(resolved.agent_graph_bin.is_absolute());
        let cmd =
            build_claude_hook_command(&resolved, &resolved.hooks_dir().join("session-start.sh"));
        assert!(cmd.contains(&cwd.join("tmp-out").to_string_lossy().into_owned()));
        assert!(!cmd.contains(".."));
    }

    #[test]
    fn run_bounded_cmd_drains_large_output_without_deadlocking() {
        #[cfg(windows)]
        let res = run_bounded_cmd(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Write-Output ('x' * 204800)",
            ],
            &[],
        );
        #[cfg(not(windows))]
        let res = run_bounded_cmd("sh", &["-c", "printf '%0.s x' $(seq 1 110000)"], &[]);

        let (ok, out) = res.expect("large output command should finish cleanly");
        assert!(ok, "command should succeed: {out}");
        assert!(
            out.len() >= 150_000,
            "expected >=150KB drained output, got {}",
            out.len()
        );
    }
}
