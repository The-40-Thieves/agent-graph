//! Live Git-hook attribution (`post-commit`, `post-rewrite` carryover across
//! amends/rebases/squashes), line-level AI `blame`, and Ed25519 commit verification.

use crate::git_anchor::{
    AttributedLineRange, GIT_NOTES_REF, GitNotePayload, GitNoteSessionEntry, canon_norm,
    collect_file_pool, extract_agent_lines_for_session, file_evidence_truncated,
    parse_naive_ts_str, run_git,
};
use crate::host::{Ed25519Signer, ProvenanceSigner};
use crate::model::take_chars;
use crate::redact::redact;
use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{NaiveDateTime, Utc};
use duckdb::{AccessMode, Config, Connection, params};
use ed25519_dalek::{Signature, VerifyingKey};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const HOOK_START_MARK: &str = "# >>> agent-graph hook >>>";
const HOOK_END_MARK: &str = "# <<< agent-graph hook <<<";
const LIVE_NOTE_SCHEMA: &str = "agent-graph.commit-link.v2";
const SIGNING_KEY_FILE: &str = "signing-key.json";
const HOOK_COMMIT_BEFORE_SECS: i64 = 120;
const HOOK_COMMIT_AFTER_SECS: i64 = 7_200;

// ---------------------------------------------------------------------------
// 1. Ed25519 Signing & Verification for Git Notes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredSigningKey {
    schema: String,
    key_id: String,
    seed_b64: String,
    public_key_b64: String,
    created_at: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NoteSignatureStatus {
    Verified,
    InvalidSignature,
    UntrustedKey,
    Unsigned,
}

impl NoteSignatureStatus {
    /// Short snake_case label matching serialized JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::InvalidSignature => "invalid_signature",
            Self::UntrustedKey => "untrusted_key",
            Self::Unsigned => "unsigned",
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    crate::hex_lower(&h.finalize())
}

fn canonical_note_bytes(payload: &GitNotePayload) -> anyhow::Result<Vec<u8>> {
    let mut unsigned = payload.clone();
    unsigned.attestation = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

fn resolve_signing_key_path(out_dir: &Path) -> PathBuf {
    if let Ok(explicit) = std::env::var("AGENT_GRAPH_SIGNING_KEY_FILE")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit.trim());
    }
    out_dir.join(SIGNING_KEY_FILE)
}

/// Read the Ed25519 public key (base64) from an existing signing key file without creating
/// or mutating any files on disk.
#[must_use]
pub fn load_signing_pubkey_if_present(out_dir: &Path) -> Option<String> {
    let path = resolve_signing_key_path(out_dir);
    let raw = fs::read_to_string(path).ok()?;
    let parsed: StoredSigningKey = serde_json::from_str(&raw).ok()?;
    let pk = parsed.public_key_b64.trim();
    if pk.is_empty() {
        None
    } else {
        Some(pk.to_string())
    }
}

/// Load existing Ed25519 key from `<out_dir>/signing-key.json` (or `AGENT_GRAPH_SIGNING_KEY_FILE`),
/// or generate and persist a fresh CSPRNG keypair with strict permissions.
pub fn load_or_create_signing_key(out_dir: &Path) -> anyhow::Result<Ed25519Signer> {
    let key_path = resolve_signing_key_path(out_dir);
    if key_path.is_file() {
        return read_signing_key(&key_path);
    }

    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| anyhow::anyhow!("CSPRNG failed generating signing key: {e}"))?;
    let key_id = format!("ag-{}", &sha256_hex(&seed)[..12]);
    let signer = Ed25519Signer::from_seed_bytes(&key_id, seed);
    let stored = StoredSigningKey {
        schema: "agent-graph.signing-key.v1".to_string(),
        key_id: key_id.clone(),
        seed_b64: BASE64_STD.encode(seed),
        public_key_b64: signer.public_key_b64(),
        created_at: Utc::now().to_rfc3339(),
    };
    let json = serde_json::to_string_pretty(&stored)?;
    let parent = key_path.parent().unwrap_or(out_dir);
    let tmp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut f = OpenOptions::new().write(true).open(tmp.path())?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
    }
    // Never replace a key: two hooks starting at once may both get here, and the one that
    // loses must use the key the other wrote, or its notes would be signed by a lost key.
    match tmp.persist_noclobber(&key_path) {
        Ok(_) => Ok(signer),
        Err(e) if key_path.is_file() => read_signing_key(&key_path)
            .with_context(|| format!("another process created {} first", key_path.display()))
            .map_err(|err| err.context(e.error)),
        Err(e) => Err(anyhow::anyhow!(
            "persisting {}: {}",
            key_path.display(),
            e.error
        )),
    }
}

fn read_signing_key(key_path: &Path) -> anyhow::Result<Ed25519Signer> {
    let raw = fs::read_to_string(key_path)
        .with_context(|| format!("reading signing key {}", key_path.display()))?;
    let parsed: StoredSigningKey = serde_json::from_str(&raw)
        .with_context(|| format!("parsing signing key {}", key_path.display()))?;
    let seed_raw = BASE64_STD
        .decode(parsed.seed_b64.as_bytes())
        .context("decoding signing key seed_b64")?;
    let seed: [u8; 32] = seed_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid signing key seed length"))?;
    Ok(Ed25519Signer::from_seed_bytes(parsed.key_id, seed))
}

/// Sign a `GitNotePayload` in place using `signer`.
pub fn sign_git_note_payload(
    payload: &mut GitNotePayload,
    signer: &Ed25519Signer,
) -> anyhow::Result<()> {
    let canonical = canonical_note_bytes(payload)?;
    payload.attestation = signer.sign_bytes(&canonical)?;
    Ok(())
}

/// Verify a `GitNotePayload`'s embedded Ed25519 attestation against its canonical fields and
/// `trusted_pubkeys_b64`.
///
/// A note can carry its own public key, so a valid signature alone proves nothing about who
/// signed it. `Verified` therefore needs the key to be in `trusted_pubkeys_b64`: a valid
/// signature by any other key, or with no trusted keys given, is `UntrustedKey`.
#[must_use]
pub fn verify_git_note_payload(
    payload: &GitNotePayload,
    trusted_pubkeys_b64: &[String],
) -> NoteSignatureStatus {
    let Some(ref env) = payload.attestation else {
        return NoteSignatureStatus::Unsigned;
    };
    if env.algorithm != "ed25519" {
        return NoteSignatureStatus::InvalidSignature;
    }
    let Some(ref pk_b64) = env.public_key_b64 else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let Ok(canonical) = canonical_note_bytes(payload) else {
        return NoteSignatureStatus::InvalidSignature;
    };
    if sha256_hex(&canonical) != env.payload_sha256 {
        return NoteSignatureStatus::InvalidSignature;
    }
    let Ok(pk_raw) = BASE64_STD.decode(pk_b64.as_bytes()) else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pk_raw.try_into() else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let Ok(sig_raw) = BASE64_STD.decode(env.signature_b64.as_bytes()) else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
        return NoteSignatureStatus::InvalidSignature;
    };
    let sig = Signature::from_bytes(&sig_arr);
    if vk.verify_strict(&canonical, &sig).is_err() {
        return NoteSignatureStatus::InvalidSignature;
    }
    if trusted_pubkeys_b64.iter().any(|k| k == pk_b64) {
        NoteSignatureStatus::Verified
    } else {
        NoteSignatureStatus::UntrustedKey
    }
}

/// Verify a `GitNotePayload` against `expected_commit_sha` so validly signed notes from one
/// commit cannot be replayed onto another commit.
#[must_use]
pub fn verify_git_note_for_commit(
    payload: &GitNotePayload,
    expected_commit_sha: &str,
    trusted_pubkeys_b64: &[String],
) -> NoteSignatureStatus {
    if payload.attestation.is_some()
        && !payload
            .commit_sha
            .eq_ignore_ascii_case(expected_commit_sha.trim())
    {
        return NoteSignatureStatus::InvalidSignature;
    }
    verify_git_note_payload(payload, trusted_pubkeys_b64)
}

enum GitNoteRead {
    Missing,
    Corrupt,
    Parsed(Box<GitNotePayload>),
}

fn read_git_note_status(repo: &Path, commit_sha: &str) -> anyhow::Result<GitNoteRead> {
    let Some(raw) = run_git(repo, &["notes", "--ref", GIT_NOTES_REF, "show", commit_sha])? else {
        return Ok(GitNoteRead::Missing);
    };
    match serde_json::from_str::<GitNotePayload>(&raw) {
        Ok(p) => Ok(GitNoteRead::Parsed(Box::new(p))),
        Err(_) => Ok(GitNoteRead::Corrupt),
    }
}

fn read_git_note(repo: &Path, commit_sha: &str) -> anyhow::Result<Option<GitNotePayload>> {
    match read_git_note_status(repo, commit_sha)? {
        GitNoteRead::Parsed(p) => Ok(Some(*p)),
        GitNoteRead::Missing | GitNoteRead::Corrupt => Ok(None),
    }
}

/// Inspect `refs/notes/agent-graph` on `commit_sha` in `repo` and verify any embedded
/// Ed25519 attestation.
///
/// Returns `Unsigned` when `repo` is missing, unreadable, or has no note, `InvalidSignature`
/// when a note is malformed JSON or fails cryptographic verification, and `UntrustedKey` when
/// cryptographically valid but no matching key is in `trusted_pubkeys_b64` (including when
/// `trusted_pubkeys_b64` is empty).
#[must_use]
pub fn inspect_commit_note_signature(
    repo: &Path,
    commit_sha: &str,
    trusted_pubkeys_b64: &[String],
) -> NoteSignatureStatus {
    let sha = commit_sha.trim();
    if sha.is_empty() || !repo.exists() {
        return NoteSignatureStatus::Unsigned;
    }
    match read_git_note_status(repo, sha) {
        Ok(GitNoteRead::Corrupt) => NoteSignatureStatus::InvalidSignature,
        Ok(GitNoteRead::Parsed(payload)) => {
            verify_git_note_for_commit(&payload, sha, trusted_pubkeys_b64)
        }
        Ok(GitNoteRead::Missing) | Err(_) => NoteSignatureStatus::Unsigned,
    }
}

fn write_git_note(repo: &Path, commit_sha: &str, payload: &GitNotePayload) -> anyhow::Result<bool> {
    let tmp = tempfile::NamedTempFile::new()?;
    fs::write(tmp.path(), serde_json::to_string_pretty(payload)?)?;
    let note_arg = tmp.path().display().to_string();
    Ok(run_git(
        repo,
        &[
            "notes",
            "--ref",
            GIT_NOTES_REF,
            "add",
            "-f",
            "-F",
            &note_arg,
            commit_sha,
        ],
    )?
    .is_some())
}

// ---------------------------------------------------------------------------
// 2. Git Hook Installation / Removal (`post-commit`, `post-rewrite`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHookInstallReport {
    pub repo_root: String,
    pub hooks_dir: String,
    pub signed: bool,
    pub installed_hooks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitHookUninstallReport {
    pub repo_root: String,
    pub hooks_dir: String,
    pub removed_hooks: Vec<String>,
}

fn resolve_repo_and_hooks_dir(repo: &Path) -> anyhow::Result<(PathBuf, PathBuf)> {
    let top = run_git(repo, &["rev-parse", "--show-toplevel"])?
        .map(|s| PathBuf::from(s.trim()))
        .context("target directory is not inside a git repository")?;
    let hooks_raw = run_git(&top, &["rev-parse", "--git-path", "hooks"])?
        .context("failed resolving git hooks directory")?;
    let hooks_rel = PathBuf::from(hooks_raw.trim());
    let hooks_dir = if hooks_rel.is_absolute() {
        hooks_rel
    } else {
        top.join(hooks_rel)
    };
    Ok((top, hooks_dir))
}

fn shell_quote_single(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}

fn strip_managed_hook_block(existing: &str) -> String {
    let lines: Vec<&str> = existing.lines().collect();
    let mut kept: Vec<&str> = Vec::with_capacity(lines.len());
    let mut pending_block: Vec<&str> = Vec::new();
    let mut in_block = false;
    for line in lines {
        let trimmed = line.trim();
        if !in_block && trimmed == HOOK_START_MARK {
            in_block = true;
            pending_block.clear();
            pending_block.push(line);
            continue;
        }
        if in_block {
            if trimmed == HOOK_START_MARK {
                // Previous start marker had no closing end marker; preserve those lines and restart here.
                kept.append(&mut pending_block);
                pending_block.push(line);
                continue;
            }
            pending_block.push(line);
            if trimmed == HOOK_END_MARK {
                in_block = false;
                pending_block.clear();
            }
            continue;
        }
        kept.push(line);
    }
    // Missing end marker: keep lines intact rather than truncating user commands below start mark.
    if in_block {
        kept.extend(pending_block);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// The interpreters a managed shell block can run under.
const SHELL_INTERPRETERS: [&str; 6] = ["sh", "bash", "dash", "zsh", "ksh", "ash"];

/// The interpreter a hook's shebang names (`python3` for `#!/usr/bin/env python3`), or
/// `None` without a shebang.
fn hook_interpreter(script: &str) -> Option<String> {
    let first = script.lines().next()?.strip_prefix("#!")?;
    let mut words = first.split_whitespace();
    let prog = words.next()?;
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    if base == "env" {
        // `env -S sh -e` and the like: the first word that is not an option.
        return words.find(|w| !w.starts_with('-')).map(str::to_string);
    }
    Some(base.to_string())
}

/// `existing` (with any managed block already removed) with `block` added.
///
/// The block goes right after the shebang, so an `exit` or `exec` later in the hook cannot
/// skip it; it ends in `|| true`, so it never changes what the rest of the hook does. A hook
/// in another language (Python, Node) cannot run shell lines, so it is refused.
fn hook_with_managed_block(existing: &str, block: &str) -> anyhow::Result<String> {
    if existing.trim().is_empty() {
        return Ok(format!("#!/usr/bin/env sh\n{block}"));
    }
    let Some(interp) = hook_interpreter(existing) else {
        // Git runs a hook without a shebang with sh.
        return Ok(format!("#!/usr/bin/env sh\n{block}{existing}"));
    };
    if !SHELL_INTERPRETERS.contains(&interp.as_str()) {
        let cmd = block
            .lines()
            .filter(|l| !l.starts_with("# "))
            .collect::<Vec<_>>()
            .join("\n");
        anyhow::bail!(
            "the existing hook is a {interp} script, which cannot run the shell line agent-graph adds; \
             leave it as it is and run this from it yourself:\n  {cmd}"
        );
    }
    let (shebang, rest) = existing.split_once('\n').unwrap_or((existing, ""));
    Ok(format!("{shebang}\n{block}{rest}"))
}

/// Refuse a hooks directory that git tracks (husky's `.husky`, a `core.hooksPath` in the
/// work tree): the managed block holds absolute paths of this machine, which would be
/// committed for everyone.
fn refuse_tracked_hooks_dir(top: &Path, hooks_dir: &Path) -> anyhow::Result<()> {
    let top_c = fs::canonicalize(top).unwrap_or_else(|_| top.to_path_buf());
    let hooks_c = fs::canonicalize(hooks_dir).unwrap_or_else(|_| hooks_dir.to_path_buf());
    let Ok(rel) = hooks_c.strip_prefix(&top_c) else {
        return Ok(());
    };
    let rel = rel.to_string_lossy().replace('\\', "/");
    if rel.is_empty() || rel == ".git" || rel.starts_with(".git/") {
        return Ok(());
    }
    let tracked = run_git(top, &["ls-files", "--", &rel])?.unwrap_or_default();
    if !tracked.trim().is_empty() {
        anyhow::bail!(
            "the hooks directory {} is tracked by git (core.hooksPath, husky): installing would \
             commit this machine's paths into the repository; add the agent-graph hook call \
             through that tool's own config instead",
            hooks_dir.display()
        );
    }
    Ok(())
}

/// Replace `path` with `contents` through a temp file and a rename, so a hook is never seen
/// half written, and leave it executable.
fn write_hook_atomic(path: &Path, contents: &str) -> anyhow::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("creating a temp file in {}", parent.display()))?;
    tmp.write_all(contents.as_bytes())
        .and_then(|()| tmp.as_file().sync_all())
        .with_context(|| format!("writing {}", path.display()))?;
    make_hook_executable(tmp.path());
    tmp.persist(path).map_err(|e| {
        anyhow::Error::new(e.error).context(format!("replacing {}", path.display()))
    })?;
    Ok(())
}

fn make_hook_executable(path: &Path) {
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

fn absolutize_hook_path_str(cwd: &Path, path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut comps: Vec<std::path::Component<'_>> = Vec::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if matches!(comps.last(), Some(std::path::Component::Normal(_))) {
                    comps.pop();
                } else {
                    comps.push(c);
                }
            }
            _ => comps.push(c),
        }
    }
    let clean: PathBuf = comps.iter().collect();
    let s = clean.display().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).replace('\\', "/")
}

/// Install fail-open `post-commit` and `post-rewrite` hook blocks into `repo`.
pub fn install_git_hooks(
    repo: &Path,
    out_dir: Option<&Path>,
    bin_path: Option<&Path>,
    sign: bool,
) -> anyhow::Result<GitHookInstallReport> {
    let (top, hooks_dir) = resolve_repo_and_hooks_dir(repo)?;
    refuse_tracked_hooks_dir(&top, &hooks_dir)?;
    fs::create_dir_all(&hooks_dir)?;
    let cwd = std::env::current_dir().context("resolving current working directory")?;
    let resolved_bin = match bin_path {
        Some(p) => PathBuf::from(absolutize_hook_path_str(&cwd, p)),
        None => std::env::current_exe().unwrap_or_else(|_| PathBuf::from("agent-graph")),
    };
    let bin_str = resolved_bin.display().to_string();
    let bin_str = bin_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&bin_str)
        .replace('\\', "/");
    let resolved_out_dir = out_dir.map(|d| PathBuf::from(absolutize_hook_path_str(&cwd, d)));
    let out_flag = resolved_out_dir
        .as_ref()
        .map(|d| {
            format!(
                " --out {}",
                shell_quote_single(&d.display().to_string().replace('\\', "/"))
            )
        })
        .unwrap_or_default();
    let sign_flag = if sign { " --sign" } else { "" };

    if sign && let Some(ref dir) = resolved_out_dir {
        let _ = load_or_create_signing_key(dir)?;
    }

    let post_commit_cmd = format!(
        "{}\n{} git-hooks post-commit --repo . --commit HEAD{}{} >/dev/null 2>&1 || true\n{}\n",
        HOOK_START_MARK,
        shell_quote_single(&bin_str),
        out_flag,
        sign_flag,
        HOOK_END_MARK
    );
    // git passes the rewritten commits on stdin, which the hook's own lines may read too:
    // buffer them, hand them to agent-graph, then put them back on stdin for the rest.
    let post_rewrite_cmd = format!(
        "{}\n\
         __agent_graph_rewrites=$(cat)\n\
         printf '%s\\n' \"$__agent_graph_rewrites\" | {} git-hooks post-rewrite --repo .{}{} >/dev/null 2>&1 || true\n\
         if [ -n \"$__agent_graph_rewrites\" ]; then\n\
         exec <<__AGENT_GRAPH_REWRITES__\n\
         $__agent_graph_rewrites\n\
         __AGENT_GRAPH_REWRITES__\n\
         else\n\
         exec </dev/null\n\
         fi\n\
         unset __agent_graph_rewrites\n\
         {}\n",
        HOOK_START_MARK,
        shell_quote_single(&bin_str),
        out_flag,
        sign_flag,
        HOOK_END_MARK
    );

    // Every hook is checked before any is written, so a refusal leaves both as they were.
    let mut planned = Vec::new();
    for (name, block) in [
        ("post-commit", post_commit_cmd),
        ("post-rewrite", post_rewrite_cmd),
    ] {
        let hook_path = hooks_dir.join(name);
        let prev = if hook_path.is_file() {
            fs::read_to_string(&hook_path)?
        } else {
            String::new()
        };
        let updated = hook_with_managed_block(&strip_managed_hook_block(&prev), &block)
            .with_context(|| format!("installing into {}", hook_path.display()))?;
        let existed = hook_path.is_file();
        planned.push((name, hook_path, updated, existed.then_some(prev)));
    }
    // A write that fails puts back the hooks already written, so the two never disagree.
    let mut installed = Vec::new();
    let mut written: Vec<(&PathBuf, &Option<String>)> = Vec::new();
    for (name, hook_path, updated, prev) in &planned {
        if let Err(e) = write_hook_atomic(hook_path, updated) {
            for (done_path, done_prev) in written.into_iter().rev() {
                let _ = match done_prev {
                    Some(text) => write_hook_atomic(done_path, text),
                    None => fs::remove_file(done_path).map_err(Into::into),
                };
            }
            return Err(e.context(format!("writing {}", hook_path.display())));
        }
        written.push((hook_path, prev));
        installed.push((*name).to_string());
    }

    Ok(GitHookInstallReport {
        repo_root: canon_norm(&top).0,
        hooks_dir: hooks_dir.display().to_string(),
        signed: sign,
        installed_hooks: installed,
    })
}

/// Remove only `agent-graph` managed sentinel blocks from `post-commit` and `post-rewrite`.
pub fn uninstall_git_hooks(repo: &Path) -> anyhow::Result<GitHookUninstallReport> {
    let (top, hooks_dir) = resolve_repo_and_hooks_dir(repo)?;
    let mut removed = Vec::new();
    for name in ["post-commit", "post-rewrite"] {
        let hook_path = hooks_dir.join(name);
        if !hook_path.is_file() {
            continue;
        }
        let prev = fs::read_to_string(&hook_path)?;
        if !prev.contains(HOOK_START_MARK) {
            continue;
        }
        let cleaned = strip_managed_hook_block(&prev);
        let only_shebang = cleaned.trim() == "#!/usr/bin/env sh" || cleaned.trim().is_empty();
        if only_shebang {
            fs::remove_file(&hook_path)?;
        } else {
            write_hook_atomic(&hook_path, &cleaned)?;
        }
        removed.push(name.to_string());
    }
    Ok(GitHookUninstallReport {
        repo_root: canon_norm(&top).0,
        hooks_dir: hooks_dir.display().to_string(),
        removed_hooks: removed,
    })
}

// ---------------------------------------------------------------------------
// 3. Diff Hunk Line Parsing, Live `post-commit` Attribution & Carryover
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct AddedDiffLine {
    new_line: u32,
    content: String,
}

fn unquote_git_path(raw: &str) -> String {
    let s = raw.trim();
    if !(s.len() >= 2 && s.starts_with('"') && s.ends_with('"')) {
        return s.to_string();
    }
    let bytes = &s.as_bytes()[1..s.len() - 1];
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            match next {
                b'a' => {
                    out.push(0x07);
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0c);
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'v' => {
                    out.push(0x0b);
                    i += 2;
                }
                b'\\' | b'"' => {
                    out.push(next);
                    i += 2;
                }
                b'0'..=b'3'
                    if i + 3 < bytes.len()
                        && (b'0'..=b'7').contains(&bytes[i + 2])
                        && (b'0'..=b'7').contains(&bytes[i + 3]) =>
                {
                    let val =
                        ((next - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
                    out.push(val);
                    i += 4;
                }
                _ => {
                    out.push(next);
                    i += 2;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_unified_zero_diff(raw: &str) -> BTreeMap<String, Vec<AddedDiffLine>> {
    let mut by_file: BTreeMap<String, Vec<AddedDiffLine>> = BTreeMap::new();
    let mut cur_file: Option<String> = None;
    let mut next_new_line: u32 = 0;
    let mut in_hunk = false;

    for raw_line in raw.lines() {
        if raw_line.starts_with("diff --git ") {
            in_hunk = false;
            next_new_line = 0;
            continue;
        }
        if !in_hunk && raw_line.starts_with("--- ") {
            next_new_line = 0;
            continue;
        }
        if !in_hunk && let Some(rest) = raw_line.strip_prefix("+++ ") {
            let trimmed = unquote_git_path(rest);
            if trimmed == "/dev/null" {
                cur_file = None;
            } else {
                let norm = trimmed.replace('\\', "/");
                let rel = norm.strip_prefix("b/").unwrap_or(&norm).to_string();
                cur_file = Some(rel);
            }
            next_new_line = 0;
            continue;
        }
        if let Some(rest) = raw_line.strip_prefix("@@ ") {
            // `@@ -old[,count] +new_start[,new_count] @@`
            if let Some(plus_part) = rest.split(" +").nth(1) {
                let num_part = plus_part.split([' ', '@']).next().unwrap_or("");
                let start_str = num_part.split(',').next().unwrap_or("0");
                if let Ok(start) = start_str.parse::<u32>() {
                    next_new_line = start;
                }
            }
            in_hunk = true;
            continue;
        }
        if in_hunk
            && let Some(added) = raw_line.strip_prefix('+')
            && let Some(ref f) = cur_file
            && next_new_line > 0
        {
            by_file.entry(f.clone()).or_default().push(AddedDiffLine {
                new_line: next_new_line,
                content: added.to_string(),
            });
            next_new_line += 1;
        }
    }
    by_file
}

type LineAttributionItem = (u32, String, Option<String>, Option<String>, Option<String>);

fn collapse_line_attributions(
    path: &str,
    items: &[LineAttributionItem],
) -> Vec<AttributedLineRange> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<AttributedLineRange> = Vec::new();
    for (line_no, kind, sid, agent, model) in items {
        if let Some(last) = out.last_mut()
            && last.path == path
            && last.end_line + 1 == *line_no
            && last.author_kind == *kind
            && last.session_id == *sid
            && last.agent == *agent
            && last.model == *model
        {
            last.end_line = *line_no;
            continue;
        }
        out.push(AttributedLineRange {
            path: path.to_string(),
            start_line: *line_no,
            end_line: *line_no,
            author_kind: kind.clone(),
            session_id: sid.clone(),
            agent: agent.clone(),
            model: model.clone(),
        });
    }
    out
}

#[derive(Debug, Clone)]
struct LiveCandidateSession {
    session_id: String,
    agent: String,
    model: Option<String>,
    project_key: String,
    prompt_preview: Option<String>,
    ended_at: NaiveDateTime,
    modified_keys: HashSet<String>,
}

fn load_live_candidate_sessions(
    db_path: &Path,
    repo_key: &str,
    commit_ts: NaiveDateTime,
) -> anyhow::Result<Vec<LiveCandidateSession>> {
    if !db_path.is_file() {
        return Ok(Vec::new());
    }
    let con = Connection::open_with_flags(
        db_path,
        Config::default().access_mode(AccessMode::ReadOnly)?,
    )?;

    let mut touches_by_sess: HashMap<String, HashSet<String>> = HashMap::new();
    if let Ok(mut stmt) = con.prepare(
        "SELECT session_id, lower(coalesce(path_key, '')) FROM file_touches \
         WHERE lower(coalesce(op, '')) IN ('write', 'edit', 'patch', 'create', 'delete', 'rename', 'modify', 'write_file', 'edit_file')",
    ) && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            let sid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            if !pk.is_empty() {
                touches_by_sess.entry(sid).or_default().insert(pk);
            }
        }
    }

    let mut first_prompts: HashMap<String, String> = HashMap::new();
    if let Ok(mut stmt) = con.prepare(
        "SELECT session_id, text FROM steps WHERE role = 'user' AND text IS NOT NULL ORDER BY seq ASC",
    ) && let Ok(mut rows) = stmt.query([])
    {
        while let Ok(Some(r)) = rows.next() {
            let sid: String = r.get(0)?;
            if let std::collections::hash_map::Entry::Vacant(e) = first_prompts.entry(sid) {
                let txt: String = r.get(1)?;
                let cleaned = redact(txt.trim()).0;
                if !cleaned.is_empty() {
                    e.insert(take_chars(&cleaned, 200).to_string());
                }
            }
        }
    }

    let repo_tail = repo_key.rsplit('/').next().unwrap_or("");
    let mut out = Vec::new();
    let mut stmt = con.prepare(
        "SELECT session_id, agent, model, coalesce(project_key, ''), started_at::VARCHAR, ended_at::VARCHAR \
         FROM sessions",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let sid: String = r.get(0)?;
        let agent: String = r.get(1)?;
        let model: Option<String> = r.get(2)?;
        let pkey = r.get::<_, String>(3)?.to_ascii_lowercase();
        let s_str: Option<String> = r.get(4)?;
        let e_str: Option<String> = r.get(5)?;
        let Some(sa) = s_str
            .as_deref()
            .and_then(parse_naive_ts_str)
            .or_else(|| e_str.as_deref().and_then(parse_naive_ts_str))
        else {
            continue;
        };
        let Some(ea) = e_str.as_deref().and_then(parse_naive_ts_str).or(Some(sa)) else {
            continue;
        };
        if commit_ts < sa - chrono::Duration::seconds(HOOK_COMMIT_BEFORE_SECS)
            || commit_ts > ea + chrono::Duration::seconds(HOOK_COMMIT_AFTER_SECS)
        {
            continue;
        }
        let keys = touches_by_sess.remove(&sid).unwrap_or_default();
        if keys.is_empty() {
            continue;
        }
        let repo_matches = pkey == repo_key
            || (!pkey.is_empty() && pkey.starts_with(&format!("{repo_key}/")))
            || (!pkey.is_empty()
                && !repo_tail.is_empty()
                && pkey.ends_with(&format!("/{repo_tail}")))
            || keys
                .iter()
                .any(|mk| mk.starts_with(&format!("{repo_key}/")));
        if !repo_matches {
            continue;
        }
        let prompt_preview = first_prompts.remove(&sid);
        out.push(LiveCandidateSession {
            session_id: sid,
            agent,
            model,
            project_key: pkey,
            prompt_preview,
            ended_at: ea,
            modified_keys: keys,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostCommitReport {
    pub repo_root: String,
    pub commit_sha: String,
    pub sessions_matched: usize,
    pub agent_lines: i64,
    pub human_lines: i64,
    pub line_ranges: usize,
    pub signed: bool,
    pub note_written: bool,
}

/// Live `post-commit` hook handler: attributes exact added line spans to matching
/// agent sessions vs. human edits, writes/merges `refs/notes/agent-graph`, and signs if enabled.
pub fn handle_post_commit(
    repo: &Path,
    db_path: &Path,
    out_dir: &Path,
    commit_ref: Option<&str>,
    sign: bool,
) -> anyhow::Result<PostCommitReport> {
    let target_ref = commit_ref.unwrap_or("HEAD");
    let top = run_git(repo, &["rev-parse", "--show-toplevel"])?
        .map(|s| PathBuf::from(s.trim()))
        .context("directory is not inside a git repository")?;
    let (_, repo_key) = canon_norm(&top);

    let meta_raw = run_git(&top, &["show", "-s", "--format=%H%n%cI", target_ref])?
        .with_context(|| format!("failed resolving commit '{target_ref}'"))?;
    let mut meta_lines = meta_raw.lines();
    let commit_sha = meta_lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("missing commit SHA")?
        .to_string();
    let commit_ts = meta_lines
        .next()
        .and_then(parse_naive_ts_str)
        .unwrap_or_else(|| Utc::now().naive_utc());

    let diff_raw = run_git(
        &top,
        &[
            "-c",
            "core.quotePath=false",
            "show",
            "--unified=0",
            "--no-color",
            "--format=",
            &commit_sha,
        ],
    )?
    .unwrap_or_default();
    let added_by_file = parse_unified_zero_diff(&diff_raw);

    let candidates = load_live_candidate_sessions(db_path, &repo_key, commit_ts)?;
    let ro_con = if db_path.is_file() && !candidates.is_empty() {
        Some(Connection::open_with_flags(
            db_path,
            Config::default().access_mode(AccessMode::ReadOnly)?,
        )?)
    } else {
        None
    };

    let mut evidences = Vec::new();
    for cand in &candidates {
        let ev = if let Some(ref con) = ro_con {
            extract_agent_lines_for_session(con, &cand.session_id)
        } else {
            Default::default()
        };
        evidences.push((cand, ev));
    }

    let mut session_counts: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut all_ranges = Vec::new();
    let mut total_agent = 0i64;
    let mut total_human = 0i64;
    let repo_tail = repo_key.rsplit('/').next().unwrap_or("");

    for (rel_path, added_lines) in &added_by_file {
        let rel_low = rel_path.to_ascii_lowercase();
        let full_key = format!("{repo_key}/{rel_low}");

        // Gather mutable file pools for sessions whose touched files overlap rel_path.
        let mut matching_pools: Vec<(&LiveCandidateSession, HashMap<String, usize>, bool)> =
            Vec::new();
        for (cand, ev) in &evidences {
            let touched = cand.modified_keys.contains(&full_key)
                || (cand.project_key == repo_key
                    && (cand.modified_keys.contains(&rel_low)
                        || cand
                            .modified_keys
                            .iter()
                            .any(|mk| mk.ends_with(&format!("/{rel_low}")))))
                || (!repo_tail.is_empty()
                    && cand
                        .modified_keys
                        .iter()
                        .any(|mk| mk.ends_with(&format!("/{repo_tail}/{rel_low}"))));
            if touched {
                let pool = collect_file_pool(&ev.by_file, &repo_key, &full_key, &rel_low);
                let trunc = file_evidence_truncated(ev, &full_key, &rel_low);
                matching_pools.push((cand, pool, trunc));
            }
        }

        let mut per_line = Vec::new();
        for line in added_lines {
            let norm = line.content.trim();
            if norm.is_empty() {
                continue;
            }
            let mut matched_cand: Option<&LiveCandidateSession> = None;
            for (cand, pool, _) in &mut matching_pools {
                if let Some(cnt) = pool.get_mut(norm)
                    && *cnt > 0
                {
                    *cnt -= 1;
                    matched_cand = Some(cand);
                    break;
                }
            }
            if let Some(cand) = matched_cand {
                total_agent += 1;
                session_counts
                    .entry(cand.session_id.clone())
                    .or_insert((0, 0))
                    .0 += 1;
                per_line.push((
                    line.new_line,
                    "agent".to_string(),
                    Some(cand.session_id.clone()),
                    Some(cand.agent.clone()),
                    cand.model.clone(),
                ));
            } else if matching_pools.iter().any(|(_, _, trunc)| *trunc) {
                per_line.push((
                    line.new_line,
                    "unknown".to_string(),
                    matching_pools.first().map(|(c, _, _)| c.session_id.clone()),
                    matching_pools.first().map(|(c, _, _)| c.agent.clone()),
                    matching_pools.first().and_then(|(c, _, _)| c.model.clone()),
                ));
            } else {
                total_human += 1;
                per_line.push((line.new_line, "human".to_string(), None, None, None));
            }
        }
        all_ranges.extend(collapse_line_attributions(rel_path, &per_line));
    }

    // Also include candidate sessions overlapping modified files even if truncated / zero pool hits
    for cand in &candidates {
        let overlaps = added_by_file.keys().any(|rel| {
            let rel_low = rel.to_ascii_lowercase();
            let full_key = format!("{repo_key}/{rel_low}");
            cand.modified_keys.contains(&full_key)
                || cand
                    .modified_keys
                    .iter()
                    .any(|mk| mk.ends_with(&format!("/{rel_low}")))
        });
        if overlaps {
            session_counts
                .entry(cand.session_id.clone())
                .or_insert((0, 0));
        }
    }

    let existing = read_git_note(&top, &commit_sha)?;
    let mut sess_map: BTreeMap<String, GitNoteSessionEntry> = BTreeMap::new();
    let mut merged_ranges = all_ranges.clone();
    let mut rewrite_from = Vec::new();
    if let Some(prev) = existing {
        for s in prev.sessions {
            sess_map.insert(s.session_id.clone(), s);
        }
        if merged_ranges.is_empty() {
            merged_ranges = prev.line_ranges;
        }
        rewrite_from = prev.rewrite_from;
    }

    for cand in &candidates {
        if let Some(&(a_cnt, h_cnt)) = session_counts.get(&cand.session_id) {
            let secs = (commit_ts - cand.ended_at).num_seconds().abs();
            let conf = if secs <= 300 { 0.85 } else { 0.65 };
            sess_map.insert(
                cand.session_id.clone(),
                GitNoteSessionEntry {
                    session_id: cand.session_id.clone(),
                    agent: cand.agent.clone(),
                    confidence: conf,
                    agent_lines: a_cnt,
                    human_lines: h_cnt.max(0),
                    status: "landed".to_string(),
                    model: cand.model.clone(),
                    prompt_preview: cand.prompt_preview.clone(),
                },
            );
        }
    }

    let mut payload = GitNotePayload {
        schema: LIVE_NOTE_SCHEMA.to_string(),
        commit_sha: commit_sha.clone(),
        sessions: sess_map.into_values().collect(),
        line_ranges: merged_ranges,
        rewrite_from,
        attestation: None,
    };

    let signed = if sign {
        let signer = load_or_create_signing_key(out_dir)?;
        sign_git_note_payload(&mut payload, &signer)?;
        true
    } else {
        false
    };

    let note_written = if payload.sessions.is_empty() && payload.line_ranges.is_empty() && !signed {
        false
    } else {
        write_git_note(&top, &commit_sha, &payload)?
    };

    Ok(PostCommitReport {
        repo_root: canon_norm(&top).0,
        commit_sha,
        sessions_matched: payload.sessions.len(),
        agent_lines: total_agent,
        human_lines: total_human,
        line_ranges: payload.line_ranges.len(),
        signed,
        note_written,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewriteCarryReport {
    pub repo_root: String,
    pub mappings_processed: usize,
    pub target_commits_updated: usize,
    pub sessions_carried: usize,
    pub signed: bool,
}

/// Live `post-rewrite` hook handler: carries & union-merges `refs/notes/agent-graph` across
/// `git commit --amend`, `git rebase`, and many-to-one `squash` rewrites, remapping line spans.
pub fn handle_post_rewrite(
    repo: &Path,
    mappings: &[(String, String)],
    out_dir: Option<&Path>,
    sign: bool,
) -> anyhow::Result<RewriteCarryReport> {
    let top = run_git(repo, &["rev-parse", "--show-toplevel"])?
        .map(|s| PathBuf::from(s.trim()))
        .context("directory is not inside a git repository")?;

    // Group all old commit SHAs by target new commit SHA so many-to-one squashes merge cleanly.
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (old_sha, new_sha) in mappings {
        let o = old_sha.trim();
        let n = new_sha.trim();
        if !o.is_empty() && !n.is_empty() {
            grouped
                .entry(n.to_string())
                .or_default()
                .push(o.to_string());
        }
    }

    let signer = if sign {
        let dir = out_dir.context("--out <DIR> is required when --sign is set")?;
        Some(load_or_create_signing_key(dir)?)
    } else {
        None
    };

    let mut targets_updated = 0usize;
    let mut total_sessions_carried = 0usize;

    for (new_sha, old_shas) in &grouped {
        let mut sess_map: BTreeMap<String, GitNoteSessionEntry> = BTreeMap::new();
        let mut carried_ranges: Vec<AttributedLineRange> = Vec::new();
        let mut old_commit_ranges: Vec<(String, Vec<AttributedLineRange>)> = Vec::new();
        let mut rewrite_from: BTreeSet<String> = BTreeSet::new();

        let mut existing_target_ranges: Vec<AttributedLineRange> = Vec::new();
        if let Some(existing) = read_git_note(&top, new_sha)? {
            for s in existing.sessions {
                sess_map.insert(s.session_id.clone(), s);
            }
            existing_target_ranges = existing.line_ranges.clone();
            carried_ranges.extend(existing.line_ranges);
            for rf in existing.rewrite_from {
                rewrite_from.insert(rf);
            }
        }

        let mut old_notes_found = 0usize;
        for old_sha in old_shas {
            rewrite_from.insert(old_sha.clone());
            if let Some(old_note) = read_git_note(&top, old_sha)? {
                old_notes_found += 1;
                for s in old_note.sessions {
                    sess_map.entry(s.session_id.clone()).or_insert(s);
                }
                carried_ranges.extend(old_note.line_ranges.clone());
                old_commit_ranges.push((old_sha.clone(), old_note.line_ranges));
                for rf in old_note.rewrite_from {
                    rewrite_from.insert(rf);
                }
            }
        }
        if old_notes_found == 0 && sess_map.is_empty() && carried_ranges.is_empty() {
            continue;
        }

        // Remap carried ranges against new_sha's unified diff lines where available (especially squash/rebase).
        let new_diff_raw = run_git(
            &top,
            &[
                "-c",
                "core.quotePath=false",
                "show",
                "--unified=0",
                "--no-color",
                "--format=",
                new_sha,
            ],
        )?
        .unwrap_or_default();
        let new_added = parse_unified_zero_diff(&new_diff_raw);
        let old_added_by_content = collect_content_attribution(&top, &old_commit_ranges)?;

        let remapped_ranges = if !new_added.is_empty()
            && (!old_added_by_content.is_empty() || !existing_target_ranges.is_empty())
        {
            let mut remapped = Vec::new();
            for (rel_path, new_lines) in &new_added {
                let mut pool = old_added_by_content
                    .get(rel_path)
                    .cloned()
                    .unwrap_or_default();
                let mut per_line = Vec::new();
                for line in new_lines {
                    let norm = line.content.trim().to_string();
                    if norm.is_empty() {
                        continue;
                    }
                    if let Some(vec_attr) = pool.get_mut(&norm)
                        && !vec_attr.is_empty()
                    {
                        let (kind, sid, agent, model) = vec_attr.remove(0);
                        per_line.push((line.new_line, kind, sid, agent, model));
                    } else if let Some(target_range) = existing_target_ranges.iter().find(|r| {
                        r.path == *rel_path
                            && line.new_line >= r.start_line
                            && line.new_line <= r.end_line
                    }) {
                        // Preserve attribution recorded on the target commit itself (e.g. post-commit on --amend).
                        per_line.push((
                            line.new_line,
                            target_range.author_kind.clone(),
                            target_range.session_id.clone(),
                            target_range.agent.clone(),
                            target_range.model.clone(),
                        ));
                    } else {
                        // Fall back cleanly to human if newly introduced during squash resolution.
                        per_line.push((line.new_line, "human".to_string(), None, None, None));
                    }
                }
                remapped.extend(collapse_line_attributions(rel_path, &per_line));
            }
            if remapped.is_empty() {
                carried_ranges
            } else {
                remapped
            }
        } else {
            carried_ranges
        };

        total_sessions_carried += sess_map.len();
        let mut payload = GitNotePayload {
            schema: LIVE_NOTE_SCHEMA.to_string(),
            commit_sha: new_sha.clone(),
            sessions: sess_map.into_values().collect(),
            line_ranges: remapped_ranges,
            rewrite_from: rewrite_from.into_iter().collect(),
            attestation: None,
        };
        if let Some(ref s) = signer {
            sign_git_note_payload(&mut payload, s)?;
        }
        if write_git_note(&top, new_sha, &payload)? {
            targets_updated += 1;
        }
    }

    Ok(RewriteCarryReport {
        repo_root: canon_norm(&top).0,
        mappings_processed: mappings.len(),
        target_commits_updated: targets_updated,
        sessions_carried: total_sessions_carried,
        signed: signer.is_some(),
    })
}

type LineAttrTuple = (String, Option<String>, Option<String>, Option<String>);

fn collect_content_attribution(
    repo: &Path,
    old_commit_ranges: &[(String, Vec<AttributedLineRange>)],
) -> anyhow::Result<HashMap<String, HashMap<String, Vec<LineAttrTuple>>>> {
    let mut by_file: HashMap<String, HashMap<String, Vec<LineAttrTuple>>> = HashMap::new();
    for (old_sha, old_ranges) in old_commit_ranges {
        let Some(diff) = run_git(
            repo,
            &[
                "-c",
                "core.quotePath=false",
                "show",
                "--unified=0",
                "--no-color",
                "--format=",
                old_sha,
            ],
        )?
        else {
            continue;
        };
        let added = parse_unified_zero_diff(&diff);
        for (rel_path, lines) in added {
            for dl in lines {
                let norm = dl.content.trim().to_string();
                if norm.is_empty() {
                    continue;
                }
                if let Some(range) = old_ranges.iter().find(|r| {
                    r.path == rel_path && dl.new_line >= r.start_line && dl.new_line <= r.end_line
                }) {
                    by_file
                        .entry(rel_path.clone())
                        .or_default()
                        .entry(norm)
                        .or_default()
                        .push((
                            range.author_kind.clone(),
                            range.session_id.clone(),
                            range.agent.clone(),
                            range.model.clone(),
                        ));
                }
            }
        }
    }
    Ok(by_file)
}

// ---------------------------------------------------------------------------
// 4. AI-Aware `blame` & Cryptographic `verify-pr`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameLineEntry {
    pub line_number: u32,
    pub commit_sha: String,
    pub git_author: String,
    pub author_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_preview: Option<String>,
    pub signature_status: NoteSignatureStatus,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameReport {
    pub repo_root: String,
    pub file: String,
    pub total_lines: usize,
    pub agent_lines: usize,
    pub human_lines: usize,
    pub unknown_lines: usize,
    pub lines: Vec<BlameLineEntry>,
}

/// Line-level AI + human blame combining `git blame --line-porcelain` with `refs/notes/agent-graph`.
pub fn blame_file(
    repo: &Path,
    file: &str,
    start_line: Option<u32>,
    end_line: Option<u32>,
    db_path: Option<&Path>,
    trusted_pubkeys_b64: &[String],
) -> anyhow::Result<BlameReport> {
    let top = run_git(repo, &["rev-parse", "--show-toplevel"])?
        .map(|s| PathBuf::from(s.trim()))
        .context("directory is not inside a git repository")?;
    let rel_norm = file.trim().replace('\\', "/");

    let mut args = vec![
        "-c".to_string(),
        "core.quotePath=false".to_string(),
        "blame".to_string(),
        "--line-porcelain".to_string(),
    ];
    if let (Some(s), Some(e)) = (start_line, end_line) {
        args.push("-L".to_string());
        args.push(format!("{s},{e}"));
    } else if let Some(s) = start_line {
        args.push("-L".to_string());
        args.push(format!("{s},{s}"));
    }
    args.push("--".to_string());
    args.push(rel_norm.clone());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let porcelain =
        run_git(&top, &arg_refs)?.with_context(|| format!("git blame failed for '{rel_norm}'"))?;

    let db_con = match db_path {
        Some(p) if p.is_file() => {
            Connection::open_with_flags(p, Config::default().access_mode(AccessMode::ReadOnly)?)
                .ok()
        }
        _ => None,
    };

    let mut note_cache: HashMap<String, Option<GitNotePayload>> = HashMap::new();
    let mut db_cache: HashMap<String, Option<(String, String, i64, i64)>> = HashMap::new();
    let mut entries = Vec::new();

    let mut cur_sha = String::new();
    let mut orig_line = 0u32;
    let mut final_line = 0u32;
    let mut cur_author = String::new();
    let mut cur_orig_file = rel_norm.clone();

    for line in porcelain.lines() {
        if line.starts_with('\t') {
            let content = line.strip_prefix('\t').unwrap_or("").to_string();
            let note = note_cache
                .entry(cur_sha.clone())
                .or_insert_with(|| read_git_note(&top, &cur_sha).ok().flatten())
                .clone();

            let (
                sig_status,
                mut author_kind,
                mut agent,
                mut model,
                mut session_id,
                mut prompt_preview,
            ) = if let Some(ref p) = note {
                let st = verify_git_note_for_commit(p, &cur_sha, trusted_pubkeys_b64);
                let matched_range = p.line_ranges.iter().find(|r| {
                    (r.path == cur_orig_file || r.path == rel_norm)
                        && orig_line >= r.start_line
                        && orig_line <= r.end_line
                });
                if let Some(r) = matched_range {
                    let s_meta = r
                        .session_id
                        .as_deref()
                        .and_then(|sid| p.sessions.iter().find(|s| s.session_id == sid));
                    (
                        st,
                        r.author_kind.clone(),
                        r.agent.clone().or_else(|| s_meta.map(|s| s.agent.clone())),
                        r.model
                            .clone()
                            .or_else(|| s_meta.and_then(|s| s.model.clone())),
                        r.session_id.clone(),
                        s_meta.and_then(|s| s.prompt_preview.clone()),
                    )
                } else if let Some(s) = p.sessions.first() {
                    let total_al: i64 = p
                        .sessions
                        .iter()
                        .map(|entry| entry.agent_lines.max(0))
                        .sum();
                    let total_hl: i64 = p
                        .sessions
                        .iter()
                        .map(|entry| entry.human_lines.max(0))
                        .sum();
                    let kind = if total_al > 0 && total_hl == 0 {
                        "agent"
                    } else if total_al == 0 {
                        "human"
                    } else {
                        "unknown"
                    };
                    if kind == "human" {
                        (st, "human".to_string(), None, None, None, None)
                    } else if p.sessions.len() == 1 {
                        (
                            st,
                            kind.to_string(),
                            Some(s.agent.clone()),
                            s.model.clone(),
                            Some(s.session_id.clone()),
                            s.prompt_preview.clone(),
                        )
                    } else {
                        (st, kind.to_string(), None, None, None, None)
                    }
                } else {
                    (st, "human".to_string(), None, None, None, None)
                }
            } else {
                (
                    NoteSignatureStatus::Unsigned,
                    "human".to_string(),
                    None,
                    None,
                    None,
                    None,
                )
            };

            if note.is_none()
                && let Some(ref con) = db_con
            {
                let db_hit = db_cache
                    .entry(cur_sha.clone())
                    .or_insert_with(|| {
                        con.query_row(
                            "SELECT session_id, agent, coalesce(agent_lines, 0)::BIGINT, coalesce(human_lines, 0)::BIGINT \
                             FROM commit_links WHERE commit_sha = ? ORDER BY confidence DESC LIMIT 1",
                            params![&cur_sha],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                        )
                        .ok()
                    })
                    .clone();
                if let Some((sid, ag, al, hl)) = db_hit {
                    session_id = Some(sid);
                    agent = Some(ag);
                    if al > 0 && hl == 0 {
                        author_kind = "agent".to_string();
                    } else if al > 0 {
                        author_kind = "unknown".to_string();
                    }
                    model = None;
                    prompt_preview = None;
                }
            }

            entries.push(BlameLineEntry {
                line_number: final_line,
                commit_sha: cur_sha.clone(),
                git_author: cur_author.clone(),
                author_kind,
                agent,
                model,
                session_id,
                prompt_preview,
                signature_status: sig_status,
                text: content,
            });
            continue;
        }

        if let Some(rest) = line.strip_prefix("author ") {
            cur_author = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("filename ") {
            cur_orig_file = unquote_git_path(rest).replace('\\', "/");
        } else if line.len() >= 40 && line.as_bytes()[..40].iter().all(|b| b.is_ascii_hexdigit()) {
            let mut parts = line.split_whitespace();
            if let Some(sha) = parts.next() {
                cur_sha = sha.to_string();
                orig_line = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                final_line = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(orig_line);
            }
        }
    }

    let agent_lines = entries.iter().filter(|e| e.author_kind == "agent").count();
    let human_lines = entries.iter().filter(|e| e.author_kind == "human").count();
    let unknown_lines = entries
        .iter()
        .filter(|e| e.author_kind == "unknown")
        .count();

    Ok(BlameReport {
        repo_root: canon_norm(&top).0,
        file: rel_norm,
        total_lines: entries.len(),
        agent_lines,
        human_lines,
        unknown_lines,
        lines: entries,
    })
}

#[derive(Debug, Clone, Default)]
pub struct VerifyPrOptions {
    pub trusted_pubkeys_b64: Vec<String>,
    pub require_signed_paths: Vec<String>,
    pub strict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPrCommitEntry {
    pub commit_sha: String,
    pub subject: String,
    pub signature_status: NoteSignatureStatus,
    pub sessions: usize,
    pub agent_lines: i64,
    pub human_lines: i64,
    pub files: Vec<String>,
    pub protected_files_hit: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyPrReport {
    pub repo_root: String,
    pub base_ref: String,
    pub head_ref: String,
    pub passed: bool,
    pub total_commits: usize,
    pub verified_commits: usize,
    pub unsigned_commits: usize,
    pub invalid_signatures: usize,
    pub untrusted_keys: usize,
    pub agent_lines: i64,
    pub human_lines: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_ratio: Option<f64>,
    pub policy_violations: Vec<String>,
    pub commits: Vec<VerifyPrCommitEntry>,
}

fn compile_globs(patterns: &[String]) -> anyhow::Result<Option<GlobSet>> {
    if patterns.is_empty() {
        return Ok(None);
    }
    let mut b = GlobSetBuilder::new();
    for pat in patterns {
        let g = Glob::new(pat.trim()).with_context(|| format!("invalid path glob '{pat}'"))?;
        b.add(g);
    }
    Ok(Some(b.build()?))
}

fn commit_changed_files_nul(repo: &Path, commit_sha: &str) -> anyhow::Result<Vec<String>> {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(repo)
        .args([
            "-c",
            "core.quotePath=false",
            "diff-tree",
            "--root",
            "-c",
            "--no-commit-id",
            "--name-only",
            "-z",
            "-r",
            commit_sha,
        ])
        .output()
        .context("running git diff-tree -z")?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let mut dedup = BTreeSet::new();
    for raw in out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let s = String::from_utf8_lossy(raw).replace('\\', "/");
        if !s.is_empty() {
            dedup.insert(s);
        }
    }
    Ok(dedup.into_iter().collect())
}

/// Verify provenance notes, Ed25519 signatures, and protected-path policies across `base_ref..head_ref`.
pub fn verify_pr_range(
    repo: &Path,
    base_ref: &str,
    head_ref: &str,
    opts: &VerifyPrOptions,
) -> anyhow::Result<VerifyPrReport> {
    let top = run_git(repo, &["rev-parse", "--show-toplevel"])?
        .map(|s| PathBuf::from(s.trim()))
        .context("directory is not inside a git repository")?;
    let protected_set = compile_globs(&opts.require_signed_paths)?;

    let range_spec = format!("{base_ref}..{head_ref}");
    let log_raw = run_git(&top, &["log", "--format=%H%x09%s", &range_spec])?
        .with_context(|| format!("failed inspecting git range '{range_spec}'"))?;

    let mut commits = Vec::new();
    let mut verified_commits = 0usize;
    let mut unsigned_commits = 0usize;
    let mut invalid_signatures = 0usize;
    let mut untrusted_keys = 0usize;
    let mut total_agent = 0i64;
    let mut total_human = 0i64;
    let mut violations = Vec::new();

    for line in log_raw.lines() {
        let rec = line.trim_end_matches('\r');
        if rec.trim().is_empty() {
            continue;
        }
        let (sha, subj) = match rec.split_once('\t') {
            Some((s, subj)) => (s.trim(), subj.trim()),
            None => (rec.trim(), ""),
        };
        if sha.is_empty() {
            continue;
        }
        let files = commit_changed_files_nul(&top, sha)?;

        let protected_hit: Vec<String> = match &protected_set {
            Some(gs) => files
                .iter()
                .filter(|f| gs.is_match(f.as_str()))
                .cloned()
                .collect(),
            None => Vec::new(),
        };

        let note = read_git_note(&top, sha)?;
        let (sig_status, sess_cnt, al, hl) = match note {
            Some(ref p) => {
                let st = verify_git_note_for_commit(p, sha, &opts.trusted_pubkeys_b64);
                let (mut a, mut h) = if !p.line_ranges.is_empty() {
                    let al_r = p
                        .line_ranges
                        .iter()
                        .filter(|r| r.author_kind == "agent")
                        .map(|r| {
                            if r.end_line >= r.start_line {
                                i64::from(r.end_line.saturating_sub(r.start_line)) + 1
                            } else {
                                0
                            }
                        })
                        .sum::<i64>();
                    let hl_r = p
                        .line_ranges
                        .iter()
                        .filter(|r| r.author_kind == "human")
                        .map(|r| {
                            if r.end_line >= r.start_line {
                                i64::from(r.end_line.saturating_sub(r.start_line)) + 1
                            } else {
                                0
                            }
                        })
                        .sum::<i64>();
                    (al_r, hl_r)
                } else {
                    (
                        p.sessions.iter().map(|s| s.agent_lines).sum(),
                        p.sessions.iter().map(|s| s.human_lines).sum(),
                    )
                };
                if a == 0 && h == 0 {
                    a = p.sessions.iter().map(|s| s.agent_lines).sum();
                    h = p.sessions.iter().map(|s| s.human_lines).sum();
                }
                (st, p.sessions.len(), a, h)
            }
            None => (NoteSignatureStatus::Unsigned, 0, 0, 0),
        };

        match sig_status {
            NoteSignatureStatus::Verified => verified_commits += 1,
            NoteSignatureStatus::Unsigned => unsigned_commits += 1,
            NoteSignatureStatus::InvalidSignature => {
                invalid_signatures += 1;
                violations.push(format!(
                    "commit {} failed Ed25519 signature verification",
                    &sha[..sha.len().min(8)]
                ));
            }
            NoteSignatureStatus::UntrustedKey => {
                untrusted_keys += 1;
                violations.push(format!(
                    "commit {} signed by untrusted Ed25519 key",
                    &sha[..sha.len().min(8)]
                ));
            }
        }
        if !protected_hit.is_empty() && sig_status != NoteSignatureStatus::Verified {
            violations.push(format!(
                "commit {} modifies protected path(s) [{}] without a verified Ed25519 provenance note (status={:?})",
                &sha[..sha.len().min(8)],
                protected_hit.join(", "),
                sig_status
            ));
        }

        total_agent += al;
        total_human += hl;
        commits.push(VerifyPrCommitEntry {
            commit_sha: sha.to_string(),
            subject: subj.to_string(),
            signature_status: sig_status,
            sessions: sess_cnt,
            agent_lines: al,
            human_lines: hl,
            files,
            protected_files_hit: protected_hit,
        });
    }

    if opts.strict && unsigned_commits > 0 {
        violations.push(format!(
            "strict mode enabled: {unsigned_commits} commit(s) lack a verified signed provenance note"
        ));
    }

    let tot = total_agent + total_human;
    let ai_ratio = if tot > 0 {
        Some((total_agent as f64 / tot as f64).clamp(0.0, 1.0))
    } else {
        None
    };

    let passed = violations.is_empty();
    Ok(VerifyPrReport {
        repo_root: canon_norm(&top).0,
        base_ref: base_ref.to_string(),
        head_ref: head_ref.to_string(),
        passed,
        total_commits: commits.len(),
        verified_commits,
        unsigned_commits,
        invalid_signatures,
        untrusted_keys,
        agent_lines: total_agent,
        human_lines: total_human,
        ai_ratio,
        policy_violations: violations,
        commits,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_unified_zero_diff;

    #[test]
    fn parse_unified_zero_diff_decodes_c_quoted_utf8_headers() {
        let diff = concat!(
            "diff --git \"a/src/billing/caf\\303\\251.rs\" \"b/src/billing/caf\\303\\251.rs\"\n",
            "--- \"a/src/billing/caf\\303\\251.rs\"\n",
            "+++ \"b/src/billing/caf\\303\\251.rs\"\n",
            "@@ -1,0 +2,1 @@\n",
            "+pub fn espresso() -> i32 { 42 }\n",
        );
        let parsed = parse_unified_zero_diff(diff);
        let lines = parsed
            .get("src/billing/café.rs")
            .expect("decoded UTF-8 key present");
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].new_line, 2);
        assert_eq!(lines[0].content, "pub fn espresso() -> i32 { 42 }");
    }
}
