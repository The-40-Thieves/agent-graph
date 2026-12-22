//! Cross-platform vendor session auto-detection across Linux, Windows (PC), and macOS.
//!
//! Resolves standard home dot-directories, XDG base directories (`XDG_CONFIG_HOME`,
//! `XDG_DATA_HOME`, `XDG_STATE_HOME`), macOS `~/Library/Application Support`, Windows
//! `%APPDATA%` / `%LOCALAPPDATA%` / MSIX package stores, Flatpak directories, and
//! vendor-specific environment overrides (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, etc.)
//! without mutating process-wide environment variables.

use crate::adapters::{
    AGENT_AIDER, AGENT_ANTIGRAVITY, AGENT_CHAT_EXPORT, AGENT_CLAUDE, AGENT_CLAUDE_DESKTOP,
    AGENT_CLINE, AGENT_CODEX, AGENT_COPILOT, AGENT_CURSOR, AGENT_DROID, AGENT_GEMINI_CLI,
    AGENT_GROK, AGENT_HERMES, AGENT_JUNIE, AGENT_MUSE, AGENT_OPENCODE, AGENT_QWEN,
    AGENT_VSCODE_COPILOT, AGENT_WINDSURF, AGENT_ZED, home_dir, iter_agent_files, sort_paths,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

const TRACKED_ENV_VARS: &[&str] = &[
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "GEMINI_HOME",
    "GEMINI_CLI_HOME",
    "ANTIGRAVITY_HOME",
    "HERMES_HOME",
    "GROK_HOME",
    "MUSE_HOME",
    "FACTORY_HOME",
    "DROID_HOME",
    "CLAUDE_DESKTOP_HOME",
    "OPENCODE_DATA_DIR",
    "OPENCODE_HOME",
    "COPILOT_HOME",
    "CARAVANSERAI_EVENT_LOG",
    "CURSOR_HOME",
    "QWEN_HOME",
    "JUNIE_HOME",
    "VSCODE_COPILOT_HOME",
    "VSCODE_USER_DIR",
    "CLINE_HOME",
    "ROO_CODE_HOME",
    "WINDSURF_HOME",
    "CODEIUM_HOME",
    "AIDER_HOME",
    "AIDER_CHAT_HISTORY_FILE",
    "ZED_DATA_DIR",
    "ZED_HOME",
    "AGENT_GRAPH_OUT",
    "AGENT_GRAPH_EXPORTS_DIR",
];

/// Host OS family used when resolving vendor storage locations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HostPlatform {
    Linux,
    MacOs,
    Windows,
}

impl HostPlatform {
    /// Detect the compiled runtime platform.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }

    /// Lowercase identifier for CLI/JSON display.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::MacOs => "macos",
            Self::Windows => "windows",
        }
    }
}

/// Classification describing how a candidate vendor root was discovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RootSource {
    ExplicitOverride,
    EnvVar,
    HomeDotDir,
    XdgConfig,
    XdgData,
    XdgState,
    MacOsAppSupport,
    WindowsRoamingAppData,
    WindowsLocalAppData,
    WindowsMsixPackage,
    FlatpakAppData,
    JetBrainsConfig,
    DefaultExports,
}

impl RootSource {
    /// Short snake_case label matching serialized JSON.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ExplicitOverride => "explicit_override",
            Self::EnvVar => "env_var",
            Self::HomeDotDir => "home_dot_dir",
            Self::XdgConfig => "xdg_config",
            Self::XdgData => "xdg_data",
            Self::XdgState => "xdg_state",
            Self::MacOsAppSupport => "mac_os_app_support",
            Self::WindowsRoamingAppData => "windows_roaming_app_data",
            Self::WindowsLocalAppData => "windows_local_app_data",
            Self::WindowsMsixPackage => "windows_msix_package",
            Self::FlatpakAppData => "flatpak_app_data",
            Self::JetBrainsConfig => "jet_brains_config",
            Self::DefaultExports => "default_exports",
        }
    }
}

/// Snapshot of host platform, home directory, and relevant environment variables.
#[derive(Debug, Clone)]
pub struct HostEnv {
    pub platform: HostPlatform,
    pub home: PathBuf,
    pub vars: BTreeMap<String, String>,
}

impl HostEnv {
    /// Capture platform, home directory, and known vendor environment overrides from the OS.
    #[must_use]
    pub fn from_system() -> Self {
        let mut vars = BTreeMap::new();
        for &key in TRACKED_ENV_VARS {
            if let Ok(val) = std::env::var(key) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    vars.insert(key.to_string(), trimmed.to_string());
                }
            }
        }
        Self {
            platform: HostPlatform::current(),
            home: home_dir(),
            vars,
        }
    }

    /// Construct a deterministic environment snapshot for cross-OS tests.
    #[must_use]
    pub fn synthetic(
        platform: HostPlatform,
        home: impl Into<PathBuf>,
        vars: BTreeMap<String, String>,
    ) -> Self {
        Self {
            platform,
            home: home.into(),
            vars,
        }
    }

    fn expand_home(&self, raw: &str) -> PathBuf {
        let trimmed = raw.trim();
        if trimmed == "~" {
            return self.home.clone();
        }
        if let Some(rest) = trimmed
            .strip_prefix("~/")
            .or_else(|| trimmed.strip_prefix("~\\"))
        {
            return self.home.join(rest);
        }
        PathBuf::from(trimmed)
    }

    fn var_path(&self, key: &str) -> Option<PathBuf> {
        self.vars
            .get(key)
            .map(String::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| self.expand_home(v))
    }

    pub(crate) fn env_paths(&self, key: &str) -> Vec<PathBuf> {
        let Some(raw) = self.vars.get(key).map(String::as_str).map(str::trim) else {
            return Vec::new();
        };
        if raw.is_empty() {
            return Vec::new();
        }
        let single = self.expand_home(raw);
        if single.exists() {
            return vec![single];
        }
        let sep = match self.platform {
            HostPlatform::Windows => ';',
            HostPlatform::Linux | HostPlatform::MacOs => ':',
        };
        if raw.contains(sep) {
            return raw
                .split(sep)
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(|part| self.expand_home(part))
                .collect();
        }
        vec![single]
    }

    /// Effective `$XDG_CONFIG_HOME` or `<home>/.config`.
    #[must_use]
    pub fn xdg_config_home(&self) -> PathBuf {
        self.var_path("XDG_CONFIG_HOME")
            .unwrap_or_else(|| self.home.join(".config"))
    }

    /// Effective `$XDG_DATA_HOME` or `<home>/.local/share`.
    #[must_use]
    pub fn xdg_data_home(&self) -> PathBuf {
        self.var_path("XDG_DATA_HOME")
            .unwrap_or_else(|| self.home.join(".local").join("share"))
    }

    /// Effective `$XDG_STATE_HOME` or `<home>/.local/state`.
    #[must_use]
    pub fn xdg_state_home(&self) -> PathBuf {
        self.var_path("XDG_STATE_HOME")
            .unwrap_or_else(|| self.home.join(".local").join("state"))
    }

    /// macOS `~/Library/Application Support`.
    #[must_use]
    pub fn macos_app_support(&self) -> PathBuf {
        self.home.join("Library").join("Application Support")
    }

    /// Windows `%APPDATA%` or `<home>/AppData/Roaming`.
    #[must_use]
    pub fn windows_roaming_appdata(&self) -> PathBuf {
        self.var_path("APPDATA")
            .unwrap_or_else(|| self.home.join("AppData").join("Roaming"))
    }

    /// Windows `%LOCALAPPDATA%` or `<home>/AppData/Local`.
    #[must_use]
    pub fn windows_local_appdata(&self) -> PathBuf {
        self.var_path("LOCALAPPDATA")
            .unwrap_or_else(|| self.home.join("AppData").join("Local"))
    }
}

/// Candidate directory where a vendor may store transcripts/databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateRoot {
    pub path: PathBuf,
    pub source: RootSource,
    pub detail: String,
}

/// Probed vendor directory with existence and transcript counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedRoot {
    pub path: PathBuf,
    pub source: RootSource,
    pub detail: String,
    pub exists: bool,
    pub file_count: usize,
}

/// Auto-detection result for a single vendor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorDiscovery {
    pub agent: String,
    pub detected: bool,
    pub total_files: usize,
    pub active_roots: Vec<PathBuf>,
    pub probed: Vec<DetectedRoot>,
}

/// Auto-detection summary across all queried vendors on this host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub platform: HostPlatform,
    pub home_dir: PathBuf,
    pub detected_vendors: usize,
    pub total_vendors: usize,
    pub total_files: usize,
    pub vendors: Vec<VendorDiscovery>,
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    let is_plain_relative = !path.is_absolute()
        && !matches!(
            path.components().next(),
            Some(std::path::Component::Prefix(_) | std::path::Component::RootDir)
        );
    let (mut prefix, mut rooted) = if is_plain_relative {
        match std::env::current_dir() {
            Ok(cwd) => (std::fs::canonicalize(&cwd).unwrap_or(cwd), true),
            Err(_) => (PathBuf::new(), false),
        }
    } else {
        (PathBuf::new(), false)
    };
    let mut tail: Vec<std::path::Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(_) => tail.push(comp),
            std::path::Component::RootDir => {
                if !rooted && tail.len() == 1 && matches!(tail[0], std::path::Component::Prefix(_))
                {
                    let mut cand = PathBuf::new();
                    cand.push(tail.remove(0).as_os_str());
                    cand.push(comp.as_os_str());
                    rooted = true;
                    prefix = std::fs::canonicalize(&cand).unwrap_or(cand);
                } else if !rooted && tail.is_empty() {
                    let cand = PathBuf::from(comp.as_os_str());
                    rooted = true;
                    prefix = std::fs::canonicalize(&cand).unwrap_or(cand);
                } else {
                    tail.push(comp);
                }
            }
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if rooted && tail.is_empty() {
                    let cand = prefix.join("..");
                    if let Ok(real) = std::fs::canonicalize(&cand) {
                        prefix = real;
                    } else {
                        tail.push(comp);
                    }
                } else {
                    match tail.last() {
                        Some(std::path::Component::Normal(_)) => {
                            tail.pop();
                        }
                        Some(std::path::Component::RootDir) => {}
                        _ => tail.push(comp),
                    }
                }
            }
            std::path::Component::Normal(_) => {
                if rooted && tail.is_empty() {
                    let cand = prefix.join(comp.as_os_str());
                    if let Ok(real) = std::fs::canonicalize(&cand) {
                        prefix = real;
                    } else {
                        tail.push(comp);
                    }
                } else {
                    tail.push(comp);
                }
            }
        }
    }
    if prefix.as_os_str().is_empty() && tail.is_empty() {
        return PathBuf::from(".");
    }
    for comp in tail {
        prefix.push(comp.as_os_str());
    }
    prefix
}

fn path_dedup_key(path: &Path, platform: HostPlatform) -> String {
    let resolved = canonicalize_best_effort(path);
    let mut s = resolved.to_string_lossy().into_owned();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{stripped}");
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    let normalized = s.replace('\\', "/");
    let trimmed = normalized.trim_end_matches('/');
    let base = if trimmed.is_empty() {
        normalized.as_str()
    } else {
        trimmed
    };
    if platform == HostPlatform::Windows {
        base.to_ascii_lowercase()
    } else {
        base.to_string()
    }
}

/// Return `true` iff `path` is an existing readable directory or regular file.
#[must_use]
pub fn is_root_accessible(path: &Path) -> bool {
    if path.is_file() {
        return true;
    }
    path.is_dir() && std::fs::read_dir(path).is_ok()
}

/// Return `true` iff `child` is equal to or nested beneath `parent`.
#[must_use]
pub fn path_is_within(child: &Path, parent: &Path, platform: HostPlatform) -> bool {
    let ck = path_dedup_key(child, platform);
    let pk = path_dedup_key(parent, platform);
    if ck == pk {
        return true;
    }
    if pk == "/" {
        return ck.starts_with('/');
    }
    ck.len() > pk.len() && ck.starts_with(&pk) && ck.as_bytes()[pk.len()] == b'/'
}

/// Return the most specific candidate root directory containing `source_path`.
#[must_use]
pub fn containing_candidate_root(
    candidates: &[CandidateRoot],
    source_path: &Path,
    platform: HostPlatform,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for cand in candidates {
        if path_is_within(source_path, &cand.path, platform) {
            let klen = path_dedup_key(&cand.path, platform).len();
            if best.as_ref().is_none_or(|(blen, _)| klen > *blen) {
                best = Some((klen, cand.path.clone()));
            }
        }
    }
    best.map(|(_, p)| p)
}

fn push_unique(
    out: &mut Vec<CandidateRoot>,
    seen: &mut HashSet<String>,
    platform: HostPlatform,
    path: PathBuf,
    source: RootSource,
    detail: impl Into<String>,
) {
    let key = path_dedup_key(&path, platform);
    if seen.insert(key) {
        out.push(CandidateRoot {
            path,
            source,
            detail: detail.into(),
        });
    }
}

fn windows_msix_claude_roots(local_appdata: &Path) -> Vec<PathBuf> {
    let packages = local_appdata.join("Packages");
    let Ok(entries) = std::fs::read_dir(packages) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.get(..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("claude_"))
            })
        {
            found.push(p.join("LocalCache").join("Roaming").join("Claude"));
        }
    }
    sort_paths(&mut found);
    found
}

/// Ordered candidate transcript store roots for `agent` under `env`, deduplicated.
#[must_use]
pub fn candidate_roots(agent: &str, env: &HostEnv) -> Vec<CandidateRoot> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let p = env.platform;
    let home = &env.home;

    match agent {
        AGENT_CLAUDE => {
            for path in env.env_paths("CLAUDE_CONFIG_DIR") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "CLAUDE_CONFIG_DIR",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".claude"),
                RootSource::HomeDotDir,
                "~/.claude",
            );
            match p {
                HostPlatform::Linux | HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("claude"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/claude",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("claude"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/claude",
                    );
                }
            }
        }
        AGENT_CODEX => {
            for path in env.env_paths("CODEX_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "CODEX_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".codex"),
                RootSource::HomeDotDir,
                "~/.codex",
            );
            match p {
                HostPlatform::Linux | HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("codex"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/codex",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("codex"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/codex",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("codex"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/codex",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("codex"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/codex",
                    );
                }
            }
        }
        AGENT_ANTIGRAVITY => {
            for path in env.env_paths("ANTIGRAVITY_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "ANTIGRAVITY_HOME",
                );
            }
            for path in env.env_paths("GEMINI_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "GEMINI_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".gemini"),
                RootSource::HomeDotDir,
                "~/.gemini",
            );
            match p {
                HostPlatform::MacOs => {
                    let app_sup = env.macos_app_support();
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        app_sup.join("Antigravity"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Antigravity",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        app_sup.join("Gemini"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Gemini",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("Antigravity"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/Antigravity",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("Antigravity"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/Antigravity",
                    );
                }
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("antigravity"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/antigravity",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("antigravity"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/antigravity",
                    );
                }
            }
        }
        AGENT_GEMINI_CLI => {
            for path in env.env_paths("GEMINI_CLI_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("tmp"),
                    RootSource::EnvVar,
                    "GEMINI_CLI_HOME/tmp",
                );
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "GEMINI_CLI_HOME",
                );
            }
            for path in env.env_paths("GEMINI_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("tmp"),
                    RootSource::EnvVar,
                    "GEMINI_HOME/tmp",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".gemini").join("tmp"),
                RootSource::HomeDotDir,
                "~/.gemini/tmp",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("gemini").join("tmp"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/gemini/tmp",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("gemini").join("tmp"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/gemini/tmp",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("gemini-cli").join("tmp"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/gemini-cli/tmp",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("gemini-cli").join("tmp"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/gemini-cli/tmp",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("gemini-cli").join("tmp"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/gemini-cli/tmp",
                    );
                }
            }
        }
        AGENT_CLAUDE_DESKTOP => {
            for path in env.env_paths("CLAUDE_DESKTOP_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "CLAUDE_DESKTOP_HOME",
                );
            }
            match p {
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("Claude"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/Claude",
                    );
                    let local = env.windows_local_appdata();
                    for msix in windows_msix_claude_roots(&local) {
                        push_unique(
                            &mut out,
                            &mut seen,
                            p,
                            msix,
                            RootSource::WindowsMsixPackage,
                            "%LOCALAPPDATA%/Packages/Claude_*/LocalCache/Roaming/Claude",
                        );
                    }
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("Claude"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Claude",
                    );
                }
                HostPlatform::Linux => {
                    let xdg = env.xdg_config_home();
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        xdg.join("Claude"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/Claude",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        xdg.join("claude"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/claude",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".var")
                            .join("app")
                            .join("com.anthropic.Claude")
                            .join("config")
                            .join("Claude"),
                        RootSource::FlatpakAppData,
                        "Flatpak com.anthropic.Claude",
                    );
                }
            }
        }
        AGENT_CURSOR => {
            for path in env.env_paths("CURSOR_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "CURSOR_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".cursor"),
                RootSource::HomeDotDir,
                "~/.cursor",
            );
            match p {
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("Cursor"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/Cursor",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("Cursor"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/Cursor",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("Cursor"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Cursor",
                    );
                }
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("Cursor"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/Cursor",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("Cursor"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/Cursor",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".var")
                            .join("app")
                            .join("com.cursor.Cursor")
                            .join("config")
                            .join("Cursor"),
                        RootSource::FlatpakAppData,
                        "Flatpak com.cursor.Cursor",
                    );
                }
            }
        }
        AGENT_COPILOT => {
            for path in env.env_paths("COPILOT_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "COPILOT_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".copilot"),
                RootSource::HomeDotDir,
                "~/.copilot",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_state_home().join("copilot"),
                        RootSource::XdgState,
                        "XDG_STATE_HOME/copilot",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("copilot"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/copilot",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("copilot"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/copilot",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("copilot"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/copilot",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("copilot"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/copilot",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("copilot"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/copilot",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("copilot"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/copilot",
                    );
                }
            }
        }
        AGENT_OPENCODE => {
            for path in env.env_paths("OPENCODE_DATA_DIR") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "OPENCODE_DATA_DIR",
                );
            }
            for path in env.env_paths("OPENCODE_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "OPENCODE_HOME",
                );
            }
            match p {
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("opencode"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("opencode"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".local").join("share").join("opencode"),
                        RootSource::XdgData,
                        "~/.local/share/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".opencode"),
                        RootSource::HomeDotDir,
                        "~/.opencode",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("opencode"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("opencode"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".opencode"),
                        RootSource::HomeDotDir,
                        "~/.opencode",
                    );
                }
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("opencode"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/opencode",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".opencode"),
                        RootSource::HomeDotDir,
                        "~/.opencode",
                    );
                }
            }
        }
        AGENT_HERMES => {
            for path in env.env_paths("HERMES_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "HERMES_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".hermes"),
                RootSource::HomeDotDir,
                "~/.hermes",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("hermes"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/hermes",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("hermes"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/hermes",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("hermes"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/hermes",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("hermes"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/hermes",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("hermes"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/hermes",
                    );
                }
            }
        }
        AGENT_GROK => {
            for path in env.env_paths("GROK_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "GROK_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".grok"),
                RootSource::HomeDotDir,
                "~/.grok",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("grok"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/grok",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("grok"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/grok",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("grok"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/grok",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("grok"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/grok",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("grok"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/grok",
                    );
                }
            }
        }
        AGENT_MUSE => {
            for path in env.env_paths("MUSE_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "MUSE_HOME",
                );
            }
            match p {
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("muse"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("muse"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".local").join("share").join("muse"),
                        RootSource::XdgData,
                        "~/.local/share/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".muse"),
                        RootSource::HomeDotDir,
                        "~/.muse",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("muse"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("muse"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".muse"),
                        RootSource::HomeDotDir,
                        "~/.muse",
                    );
                }
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("muse"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/muse",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        home.join(".muse"),
                        RootSource::HomeDotDir,
                        "~/.muse",
                    );
                }
            }
        }
        AGENT_DROID => {
            for path in env.env_paths("FACTORY_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "FACTORY_HOME",
                );
            }
            for path in env.env_paths("DROID_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "DROID_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".factory"),
                RootSource::HomeDotDir,
                "~/.factory",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("factory"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/factory",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("factory"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/factory",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("Factory"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Factory",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("Factory"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/Factory",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("Factory"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/Factory",
                    );
                }
            }
        }
        AGENT_QWEN => {
            for path in env.env_paths("QWEN_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "QWEN_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".qwen"),
                RootSource::HomeDotDir,
                "~/.qwen",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("qwen"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/qwen",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("qwen"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/qwen",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("qwen"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/qwen",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("qwen"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/qwen",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("qwen"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/qwen",
                    );
                }
            }
        }
        AGENT_JUNIE => {
            for path in env.env_paths("JUNIE_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "JUNIE_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".junie"),
                RootSource::HomeDotDir,
                "~/.junie",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("junie"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/junie",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("junie"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/junie",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("JetBrains").join("Junie"),
                        RootSource::JetBrainsConfig,
                        "XDG_DATA_HOME/JetBrains/Junie",
                    );
                }
                HostPlatform::MacOs => {
                    let app_sup = env.macos_app_support();
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        app_sup.join("JetBrains").join("Junie"),
                        RootSource::JetBrainsConfig,
                        "Library/Application Support/JetBrains/Junie",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        app_sup.join("junie"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/junie",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata()
                            .join("JetBrains")
                            .join("Junie"),
                        RootSource::JetBrainsConfig,
                        "%APPDATA%/JetBrains/Junie",
                    );
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("JetBrains").join("Junie"),
                        RootSource::JetBrainsConfig,
                        "%LOCALAPPDATA%/JetBrains/Junie",
                    );
                }
            }
        }
        AGENT_CHAT_EXPORT => {
            for path in env.env_paths("AGENT_GRAPH_EXPORTS_DIR") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "AGENT_GRAPH_EXPORTS_DIR",
                );
            }
            for path in env.env_paths("AGENT_GRAPH_OUT") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("exports"),
                    RootSource::EnvVar,
                    "AGENT_GRAPH_OUT/exports",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".agent-graph").join("exports"),
                RootSource::DefaultExports,
                "~/.agent-graph/exports",
            );
        }
        AGENT_VSCODE_COPILOT => {
            for path in env.env_paths("VSCODE_COPILOT_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "VSCODE_COPILOT_HOME",
                );
            }
            for path in env.env_paths("VSCODE_USER_DIR") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("workspaceStorage"),
                    RootSource::EnvVar,
                    "VSCODE_USER_DIR/workspaceStorage",
                );
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("globalStorage").join("emptyWindowChatSessions"),
                    RootSource::EnvVar,
                    "VSCODE_USER_DIR/globalStorage/emptyWindowChatSessions",
                );
            }
            let base = match p {
                HostPlatform::Linux => env.xdg_config_home().join("Code").join("User"),
                HostPlatform::MacOs => env.macos_app_support().join("Code").join("User"),
                HostPlatform::Windows => env.windows_roaming_appdata().join("Code").join("User"),
            };
            let src = match p {
                HostPlatform::Linux => RootSource::XdgConfig,
                HostPlatform::MacOs => RootSource::MacOsAppSupport,
                HostPlatform::Windows => RootSource::WindowsRoamingAppData,
            };
            push_unique(
                &mut out,
                &mut seen,
                p,
                base.join("workspaceStorage"),
                src,
                "Code/User/workspaceStorage",
            );
            push_unique(
                &mut out,
                &mut seen,
                p,
                base.join("globalStorage").join("emptyWindowChatSessions"),
                src,
                "Code/User/globalStorage/emptyWindowChatSessions",
            );
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".vscode").join("chatSessions"),
                RootSource::HomeDotDir,
                "~/.vscode/chatSessions",
            );
        }
        AGENT_CLINE => {
            for path in env.env_paths("CLINE_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "CLINE_HOME",
                );
            }
            for path in env.env_paths("ROO_CODE_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "ROO_CODE_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".cline"),
                RootSource::HomeDotDir,
                "~/.cline",
            );
            let gs_base = match p {
                HostPlatform::Linux => env
                    .xdg_config_home()
                    .join("Code")
                    .join("User")
                    .join("globalStorage"),
                HostPlatform::MacOs => env
                    .macos_app_support()
                    .join("Code")
                    .join("User")
                    .join("globalStorage"),
                HostPlatform::Windows => env
                    .windows_roaming_appdata()
                    .join("Code")
                    .join("User")
                    .join("globalStorage"),
            };
            let src = match p {
                HostPlatform::Linux => RootSource::XdgConfig,
                HostPlatform::MacOs => RootSource::MacOsAppSupport,
                HostPlatform::Windows => RootSource::WindowsRoamingAppData,
            };
            for ext in [
                "saoudrizwan.claude-dev",
                "rooveterinaryinc.roo-cline",
                "kilocode.kilo-code",
            ] {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    gs_base.join(ext).join("tasks"),
                    src,
                    format!("Code/User/globalStorage/{ext}/tasks"),
                );
            }
        }
        AGENT_WINDSURF => {
            for path in env.env_paths("WINDSURF_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "WINDSURF_HOME",
                );
            }
            for path in env.env_paths("CODEIUM_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path.join("windsurf"),
                    RootSource::EnvVar,
                    "CODEIUM_HOME/windsurf",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".codeium").join("windsurf"),
                RootSource::HomeDotDir,
                "~/.codeium/windsurf",
            );
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_config_home().join("Windsurf"),
                        RootSource::XdgConfig,
                        "XDG_CONFIG_HOME/Windsurf",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("Windsurf"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Windsurf",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_roaming_appdata().join("Windsurf"),
                        RootSource::WindowsRoamingAppData,
                        "%APPDATA%/Windsurf",
                    );
                }
            }
        }
        AGENT_AIDER => {
            for path in env.env_paths("AIDER_CHAT_HISTORY_FILE") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "AIDER_CHAT_HISTORY_FILE",
                );
            }
            for path in env.env_paths("AIDER_HOME") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "AIDER_HOME",
                );
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".aider"),
                RootSource::HomeDotDir,
                "~/.aider",
            );
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".aider.chat.history.md"),
                RootSource::HomeDotDir,
                "~/.aider.chat.history.md",
            );
        }
        AGENT_ZED => {
            for path in env.env_paths("ZED_DATA_DIR") {
                push_unique(
                    &mut out,
                    &mut seen,
                    p,
                    path,
                    RootSource::EnvVar,
                    "ZED_DATA_DIR",
                );
            }
            for path in env.env_paths("ZED_HOME") {
                push_unique(&mut out, &mut seen, p, path, RootSource::EnvVar, "ZED_HOME");
            }
            match p {
                HostPlatform::Linux => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.xdg_data_home().join("zed").join("threads"),
                        RootSource::XdgData,
                        "XDG_DATA_HOME/zed/threads",
                    );
                }
                HostPlatform::MacOs => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.macos_app_support().join("Zed").join("threads"),
                        RootSource::MacOsAppSupport,
                        "Library/Application Support/Zed/threads",
                    );
                }
                HostPlatform::Windows => {
                    push_unique(
                        &mut out,
                        &mut seen,
                        p,
                        env.windows_local_appdata().join("Zed").join("threads"),
                        RootSource::WindowsLocalAppData,
                        "%LOCALAPPDATA%/Zed/threads",
                    );
                }
            }
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(".zed").join("threads"),
                RootSource::HomeDotDir,
                "~/.zed/threads",
            );
        }
        other => {
            push_unique(
                &mut out,
                &mut seen,
                p,
                home.join(format!(".{other}")),
                RootSource::HomeDotDir,
                format!("~/.{other}"),
            );
        }
    }

    out
}

/// Discover and deduplicate all transcript files for `agent` using `explicit_override` or auto-detection under `env`.
#[must_use]
pub fn iter_agent_files_with_env(
    agent: &str,
    env: &HostEnv,
    explicit_override: Option<&Path>,
) -> Vec<PathBuf> {
    if let Some(root) = explicit_override {
        return iter_agent_files(agent, root);
    }

    let mut out = Vec::new();
    let mut seen_files = HashSet::new();
    for cand in candidate_roots(agent, env) {
        if !cand.path.exists() {
            continue;
        }
        for file in iter_agent_files(agent, &cand.path) {
            let key = path_dedup_key(&file, env.platform);
            if seen_files.insert(key) {
                out.push(file);
            }
        }
    }
    sort_paths(&mut out);
    out
}

/// Auto-discover transcript files for `agent` across all platform locations on the current host.
#[must_use]
pub fn iter_agent_files_auto(agent: &str) -> Vec<PathBuf> {
    iter_agent_files_with_env(agent, &HostEnv::from_system(), None)
}

/// Resolve the best single default root directory for `agent` under `env`.
#[must_use]
pub fn resolve_default_root(agent: &str, env: &HostEnv) -> PathBuf {
    let candidates = candidate_roots(agent, env);
    let mut first_existing: Option<PathBuf> = None;
    for cand in &candidates {
        if cand.path.exists() {
            if first_existing.is_none() {
                first_existing = Some(cand.path.clone());
            }
            if !iter_agent_files(agent, &cand.path).is_empty() {
                return cand.path.clone();
            }
        }
    }
    first_existing
        .or_else(|| candidates.into_iter().next().map(|c| c.path))
        .unwrap_or_else(|| env.home.join(format!(".{agent}")))
}

/// Return `true` if at least one candidate root directory/file exists on disk for `agent`.
#[must_use]
pub fn has_any_existing_root(agent: &str, env: &HostEnv) -> bool {
    candidate_roots(agent, env)
        .into_iter()
        .any(|c| c.path.exists())
}

/// Probe candidate roots (or an explicit `--root` override) and report detected files per root.
#[must_use]
pub fn discover_vendor(
    agent: &str,
    env: &HostEnv,
    explicit_override: Option<&Path>,
) -> VendorDiscovery {
    let candidates = if let Some(root) = explicit_override {
        vec![CandidateRoot {
            path: root.to_path_buf(),
            source: RootSource::ExplicitOverride,
            detail: "--root override".to_string(),
        }]
    } else {
        candidate_roots(agent, env)
    };

    let mut probed = Vec::with_capacity(candidates.len());
    let mut active_roots = Vec::new();
    let mut unique_files = HashSet::new();

    for cand in candidates {
        let exists = cand.path.exists();
        let files = if exists {
            iter_agent_files(agent, &cand.path)
        } else {
            Vec::new()
        };
        let file_count = files.len();
        if exists && file_count > 0 {
            active_roots.push(cand.path.clone());
        }
        for file in files {
            unique_files.insert(path_dedup_key(&file, env.platform));
        }
        probed.push(DetectedRoot {
            path: cand.path,
            source: cand.source,
            detail: cand.detail,
            exists,
            file_count,
        });
    }

    let total_files = unique_files.len();
    VendorDiscovery {
        agent: agent.to_string(),
        detected: total_files > 0 || !active_roots.is_empty(),
        total_files,
        active_roots,
        probed,
    }
}

/// Probe every vendor in `agents` using optional `--root` overrides and build a summary report.
#[must_use]
pub fn discover_all_vendors(
    agents: &[String],
    overrides: &BTreeMap<String, PathBuf>,
    env: &HostEnv,
) -> DiscoveryReport {
    let mut vendors = Vec::with_capacity(agents.len());
    let mut detected_vendors = 0usize;
    let mut total_files = 0usize;

    for agent in agents {
        let override_path = overrides.get(agent).map(PathBuf::as_path);
        let item = discover_vendor(agent, env, override_path);
        if item.detected {
            detected_vendors += 1;
        }
        total_files += item.total_files;
        vendors.push(item);
    }

    DiscoveryReport {
        platform: env.platform,
        home_dir: env.home.clone(),
        detected_vendors,
        total_vendors: vendors.len(),
        total_files,
        vendors,
    }
}
