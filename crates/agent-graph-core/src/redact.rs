//! Secret redaction, SHA-256 argument digest, and text-retention policy enforcement.

use crate::model::{Emit, TextMode, take_chars, take_last_chars};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

const COMPAT_PREVIEW_CHARS: usize = 2_000;
const CHAT_TIER_MAX_CHARS: usize = 65_536;
const FAILED_TOOL_HALF_CHARS: usize = 8_192;
const FAILED_TOOL_MAX_CHARS: usize = FAILED_TOOL_HALF_CHARS * 2;

/// Explicit index-time and export-time credential redaction mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RedactionMode {
    /// Redact matching secrets across all persisted or exported text fields.
    #[default]
    Full,
    /// Disable secret redaction (recorded explicitly with the dataset / export).
    Off,
}

impl RedactionMode {
    /// Return the persisted manifest/metadata string identifier.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Off => "off",
        }
    }

    /// Parse a CLI, config, or manifest redaction mode.
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "full" | "redacted" | "on" => Ok(Self::Full),
            "off" | "none" | "raw" => Ok(Self::Off),
            other => Err(format!(
                "unknown redaction mode '{other}' (expected full or off)"
            )),
        }
    }
}

/// Non-secret record of a matched credential (`kind` + truncated SHA-256 hex prefix).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SecretFinding {
    pub kind: String,
    pub fingerprint_prefix: String,
}

/// Aggregated rotation candidate in a per-run secret report (zero raw secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationItem {
    pub kind: String,
    pub fingerprint_prefix: String,
    pub occurrences: usize,
    pub agents: Vec<String>,
    pub sessions: Vec<String>,
    pub source_paths: Vec<String>,
}

/// Structured report of secret detections encountered during an extraction pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecretRotationReport {
    pub generated_at: String,
    pub redaction_mode: String,
    pub total_findings: usize,
    pub unique_secrets: usize,
    pub items: Vec<RotationItem>,
}

#[derive(Default)]
struct RotationBucket {
    occurrences: usize,
    agents: BTreeSet<String>,
    sessions: BTreeSet<String>,
    source_paths: BTreeSet<String>,
}

/// Incremental builder for [`SecretRotationReport`].
#[derive(Default)]
pub struct SecretRotationBuilder {
    buckets: BTreeMap<(String, String), RotationBucket>,
    total_findings: usize,
}

impl SecretRotationBuilder {
    /// Record credential findings from an extracted transcript batch.
    pub fn record(
        &mut self,
        findings: &[SecretFinding],
        agent: &str,
        sessions: &[String],
        source_path: Option<&str>,
    ) {
        for f in findings {
            self.total_findings += 1;
            let entry = self
                .buckets
                .entry((f.kind.clone(), f.fingerprint_prefix.clone()))
                .or_default();
            entry.occurrences += 1;
            if !agent.is_empty() {
                entry.agents.insert(agent.to_string());
            }
            for sid in sessions {
                if !sid.is_empty() {
                    entry.sessions.insert(sid.clone());
                }
            }
            if let Some(src) = source_path
                && !src.is_empty()
            {
                entry.source_paths.insert(src.to_string());
            }
        }
    }

    /// Finalize a deterministic rotation report sorted by `(occurrences desc, kind, fingerprint)`.
    #[must_use]
    pub fn finish(
        self,
        generated_at: impl Into<String>,
        redaction_mode: RedactionMode,
    ) -> SecretRotationReport {
        let mut items: Vec<RotationItem> = self
            .buckets
            .into_iter()
            .map(|((kind, fingerprint_prefix), b)| RotationItem {
                kind,
                fingerprint_prefix,
                occurrences: b.occurrences,
                agents: b.agents.into_iter().collect(),
                sessions: b.sessions.into_iter().collect(),
                source_paths: b.source_paths.into_iter().collect(),
            })
            .collect();
        items.sort_by(|a, b| {
            b.occurrences
                .cmp(&a.occurrences)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.fingerprint_prefix.cmp(&b.fingerprint_prefix))
        });
        SecretRotationReport {
            generated_at: generated_at.into(),
            redaction_mode: redaction_mode.as_str().to_string(),
            total_findings: self.total_findings,
            unique_secrets: items.len(),
            items,
        }
    }
}

/// Write `report` atomically as pretty JSON to `path`.
pub fn write_rotation_report(path: &Path, report: &SecretRotationReport) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(report)?;
    std::fs::write(&tmp, body)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

struct SecretRule {
    kind: &'static str,
    regex: Regex,
    assigned: bool,
}

fn secret_rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: [(&str, &str, bool); 16] = [
            (
                "private_key",
                r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                false,
            ),
            ("anthropic_key", r"sk-ant-[A-Za-z0-9_\-]{20,}", false),
            ("openai_key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}", false),
            ("aws_akid", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", false),
            (
                "github_token",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
                false,
            ),
            ("github_pat", r"\bgithub_pat_[A-Za-z0-9_]{50,}\b", false),
            ("gitlab_token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b", false),
            ("google_key", r"\bAIza[0-9A-Za-z_\-]{35}\b", false),
            ("slack_token", r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b", false),
            ("stripe_key", r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b", false),
            ("npm_token", r"\bnpm_[A-Za-z0-9]{36,}\b", false),
            ("hf_token", r"\bhf_[A-Za-z0-9]{30,}\b", false),
            (
                "jwt",
                r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b",
                false,
            ),
            (
                "conn_string",
                r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s:@/]+:[^\s:@/]+@[^\s/]+",
                false,
            ),
            ("bearer", r"\bBearer\s+[A-Za-z0-9_\-.=]{20,}", false),
            (
                "assigned_secret",
                // A quoted value may hold any symbol; an unquoted one stops at `&` and `#`
                // so a `token=` inside a URL leaves the next query parameter alone.
                r#"(?i)\b([a-z0-9_\-]*(?:api[_\-]?key|secret|passwd|password|token|credential)s?)\s*[:=]\s*(?:"([^"\s]{16,})"|'([^'\s]{16,})'|["']?([A-Za-z0-9/_+=\-!@$%^*~]{16,})["']?)"#,
                true,
            ),
        ];
        specs
            .into_iter()
            .map(|(kind, pat, assigned)| SecretRule {
                kind,
                regex: Regex::new(pat).expect("valid secret regex"),
                assigned,
            })
            .collect()
    })
}

/// The value of an `assigned_secret` match: double-quoted, single-quoted or bare.
fn assigned_value<'t>(caps: &regex::Captures<'t>) -> Option<regex::Match<'t>> {
    caps.get(2).or_else(|| caps.get(3)).or_else(|| caps.get(4))
}

/// Redact whole assigned values that merely contain a token-shaped part.
///
/// Token rules run before `assigned_secret`, so in `PASSWORD=npm_<36 chars>/rest` the token
/// rule would replace only its part, and the marker would keep `assigned_secret` from matching
/// the value: `/rest` would survive. A value that is exactly a token is left to its token rule,
/// which names the kind more precisely.
fn redact_assignments_enclosing_tokens(
    text: &str,
    hits: &mut BTreeMap<String, usize>,
    findings: &mut Vec<SecretFinding>,
) -> String {
    let rules = secret_rules();
    let Some(assigned) = rules.iter().find(|r| r.assigned) else {
        return text.to_string();
    };
    let mut count = 0usize;
    let replaced = assigned
        .regex
        .replace_all(text, |caps: &regex::Captures<'_>| {
            let whole = caps.get(0).map_or("", |m| m.as_str());
            let Some(value) = assigned_value(caps) else {
                return whole.to_string();
            };
            let value = value.as_str();
            let encloses_token = rules
                .iter()
                .filter(|r| !r.assigned)
                .any(|r| r.regex.find_iter(value).any(|m| m.len() < value.len()));
            if !encloses_token {
                return whole.to_string();
            }
            count += 1;
            findings.push(SecretFinding {
                kind: assigned.kind.to_string(),
                fingerprint_prefix: digest(Some(value), 8)
                    .unwrap_or_else(|| "00000000".to_string()),
            });
            let var = caps.get(1).map_or("", |m| m.as_str());
            format!("{var}=[REDACTED:assigned_secret]")
        });
    if count > 0 {
        *hits.entry(assigned.kind.to_string()).or_insert(0) += count;
    }
    replaced.into_owned()
}

/// Strip credentials from `text`.
/// Returns `(clean_text, {kind: hits}, non_secret_findings)`.
#[must_use]
pub fn redact_with_findings(text: &str) -> (String, BTreeMap<String, usize>, Vec<SecretFinding>) {
    let mut hits = BTreeMap::new();
    let mut findings = Vec::new();
    let mut current = redact_assignments_enclosing_tokens(text, &mut hits, &mut findings);
    for rule in secret_rules() {
        let mut count = 0usize;
        if rule.assigned {
            let replaced = rule
                .regex
                .replace_all(&current, |caps: &regex::Captures<'_>| {
                    count += 1;
                    let secret_val = assigned_value(caps).map_or("", |m| m.as_str());
                    findings.push(SecretFinding {
                        kind: rule.kind.to_string(),
                        fingerprint_prefix: digest(Some(secret_val), 8)
                            .unwrap_or_else(|| "00000000".to_string()),
                    });
                    let var = caps.get(1).map_or("", |m| m.as_str());
                    format!("{var}=[REDACTED:assigned_secret]")
                });
            if count > 0 {
                current = replaced.into_owned();
            }
        } else {
            let marker = format!("[REDACTED:{}]", rule.kind);
            let replaced = rule
                .regex
                .replace_all(&current, |caps: &regex::Captures<'_>| {
                    count += 1;
                    let secret_val = caps.get(0).map_or("", |m| m.as_str());
                    findings.push(SecretFinding {
                        kind: rule.kind.to_string(),
                        fingerprint_prefix: digest(Some(secret_val), 8)
                            .unwrap_or_else(|| "00000000".to_string()),
                    });
                    marker.as_str()
                });
            if count > 0 {
                current = replaced.into_owned();
            }
        }
        if count > 0 {
            *hits.entry(rule.kind.to_string()).or_insert(0) += count;
        }
    }
    (current, hits, findings)
}

/// Strip credentials from `text`. Returns `(clean_text, {kind: hits})`.
#[must_use]
pub fn redact(text: &str) -> (String, BTreeMap<String, usize>) {
    let (clean, hits, _) = redact_with_findings(text);
    (clean, hits)
}

/// Apply `mode` to an arbitrary output string (export/slice/MCP), independent of storage policy.
#[must_use]
pub fn redact_text_for_mode(text: &str, mode: RedactionMode) -> String {
    match mode {
        RedactionMode::Full => redact(text).0,
        RedactionMode::Off => text.to_string(),
    }
}

/// Apply `mode` across an ordered slice of source lines while preserving 1-to-1 line
/// alignment, ensuring multiline secret blocks (such as PEM private keys) are redacted even
/// across line boundaries.
#[must_use]
pub fn redact_lines_for_mode(lines: &[String], mode: RedactionMode) -> Vec<String> {
    if mode == RedactionMode::Off || lines.is_empty() {
        return lines.to_vec();
    }

    let mut joined = String::new();
    let mut line_spans: Vec<(usize, usize)> = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if idx > 0 {
            joined.push('\n');
        }
        let start = joined.len();
        joined.push_str(line);
        let end = joined.len();
        line_spans.push((start, end));
    }

    // Collect any secret match that spans multiple lines (contains '\n').
    let mut multiline_masks: Vec<(usize, usize, String)> = Vec::new();
    for rule in secret_rules() {
        for caps in rule.regex.captures_iter(&joined) {
            let Some(whole) = caps.get(0) else {
                continue;
            };
            if !whole.as_str().contains('\n') {
                continue;
            }
            if rule.assigned
                && let Some(val) = caps.get(2)
            {
                multiline_masks.push((val.start(), val.end(), format!("[REDACTED:{}]", rule.kind)));
            } else {
                multiline_masks.push((
                    whole.start(),
                    whole.end(),
                    format!("[REDACTED:{}]", rule.kind),
                ));
            }
        }
    }
    multiline_masks.sort_by_key(|(s, e, _)| (*s, *e));

    let mut out = Vec::with_capacity(lines.len());
    let mut mask_idx = 0usize;
    for (idx, raw_line) in lines.iter().enumerate() {
        let (ls, le) = line_spans[idx];
        while mask_idx < multiline_masks.len() && multiline_masks[mask_idx].1 <= ls {
            mask_idx += 1;
        }
        let mut masked = String::new();
        let mut cursor = ls;
        let mut touched = false;
        for &(ms, me, ref marker) in &multiline_masks[mask_idx..] {
            if ms > le || (ms == le && ls < le) {
                break;
            }
            if me <= ls || ms >= le {
                // Check for empty intermediate lines strictly inside a multiline secret span.
                if ls == le && ms < ls && ls < me {
                    masked = marker.clone();
                    touched = true;
                    break;
                }
                continue;
            }
            let ov_start = ms.max(ls);
            let ov_end = me.min(le);
            if ov_end < cursor {
                continue;
            }
            if ov_start > cursor {
                masked.push_str(&joined[cursor..ov_start]);
            }
            if ov_end >= cursor {
                masked.push_str(marker);
                cursor = ov_end;
                touched = true;
            }
        }
        let combined = if touched {
            if cursor < le && ls < le {
                masked.push_str(&joined[cursor..le]);
            }
            masked
        } else {
            raw_line.clone()
        };
        out.push(redact_text_for_mode(&combined, RedactionMode::Full));
    }
    out
}

/// Enforce `mode` across every persisted text field in `emit` (`sessions.title`, `steps.text`,
/// `tool_calls.arg_preview`). When `mode == RedactionMode::Off`, existing fields are untouched,
/// while secret detections are still collected into `emit.secret_findings` for auditing.
pub fn enforce_emit_redaction(emit: &mut Emit, mode: RedactionMode) {
    let mut all_hits: Vec<BTreeMap<String, usize>> = Vec::new();
    let mut all_findings: Vec<SecretFinding> = Vec::new();

    for session in &mut emit.sessions {
        if let Some(title) = session.title.as_deref() {
            let (clean, hits, findings) = redact_with_findings(title);
            if !hits.is_empty() {
                all_findings.extend(findings);
                if mode == RedactionMode::Full {
                    all_hits.push(hits);
                    session.title = Some(clean);
                }
            }
        }
    }
    for step in &mut emit.steps {
        if let Some(text) = step.text.as_deref() {
            let (clean, hits, findings) = redact_with_findings(text);
            if !hits.is_empty() {
                all_findings.extend(findings);
                if mode == RedactionMode::Full {
                    all_hits.push(hits);
                    step.text = Some(clean);
                }
            }
        }
    }
    for call in &mut emit.tool_calls {
        if let Some(preview) = call.arg_preview.as_deref() {
            let (clean, hits, findings) = redact_with_findings(preview);
            if !hits.is_empty() {
                all_findings.extend(findings);
                if mode == RedactionMode::Full {
                    all_hits.push(hits);
                    call.arg_preview = Some(clean);
                }
            }
        }
    }

    for hits in all_hits {
        emit.note_redactions(hits);
    }
    emit.note_findings(all_findings);
}

/// Stable short SHA-256 hex digest (16 chars) for correlating identical tool arguments.
#[must_use]
pub fn digest(text: Option<&str>, length: usize) -> Option<String> {
    let s = text?;
    if s.is_empty() {
        return None;
    }
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let hex = crate::hex_lower(&hasher.finalize());
    Some(hex.chars().take(length).collect())
}

/// Apply the configured text-retention policy. Returns `(stored_text, original_char_len)`.
pub fn apply_text_policy(
    text: Option<&str>,
    mode: TextMode,
    role: &str,
    is_failed_tool: bool,
    emit: &mut Emit,
) -> (Option<String>, i64) {
    let Some(text) = text else {
        return (None, 0);
    };
    if text.is_empty() {
        return (None, 0);
    }
    let length = text.chars().count() as i64;
    match mode {
        TextMode::None => (None, length),
        TextMode::Raw => (
            Some(take_chars(text, COMPAT_PREVIEW_CHARS).to_string()),
            length,
        ),
        TextMode::CompatPreview => {
            // Redact the whole text before cutting it, so a secret that straddles the cut
            // cannot survive as a fragment too short for its rule to match.
            let (clean, hits, findings) = redact_with_findings(text);
            emit.note_redactions(hits);
            emit.note_findings(findings);
            (
                Some(take_chars(&clean, COMPAT_PREVIEW_CHARS).to_string()),
                length,
            )
        }
        TextMode::TieredRedacted => {
            let (clean, hits, findings) = redact_with_findings(text);
            emit.note_redactions(hits);
            emit.note_findings(findings);
            let clean_len = clean.chars().count();
            let stored: String = if is_failed_tool {
                if clean_len <= FAILED_TOOL_MAX_CHARS {
                    clean
                } else {
                    format!(
                        "{}\n...[truncated]...\n{}",
                        take_chars(&clean, FAILED_TOOL_HALF_CHARS),
                        take_last_chars(&clean, FAILED_TOOL_HALF_CHARS)
                    )
                }
            } else if role == "user" || role == "assistant" {
                take_chars(&clean, CHAT_TIER_MAX_CHARS).to_string()
            } else {
                take_chars(&clean, COMPAT_PREVIEW_CHARS).to_string()
            };
            (Some(stored), length)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_assigned_secret_and_bearer() {
        let mut emit = Emit::default();
        let src = "API_KEY=supersecretvalue123456 Bearer abcdefghijklmnopqrstuvwxyz";
        let (out, len) =
            apply_text_policy(Some(src), TextMode::CompatPreview, "user", false, &mut emit);
        let out = out.unwrap();
        assert!(out.contains("API_KEY=[REDACTED:assigned_secret]"));
        assert!(out.contains("[REDACTED:bearer]"));
        assert_eq!(len, src.chars().count() as i64);
        assert_eq!(emit.redactions.get("assigned_secret"), Some(&1));
        assert_eq!(emit.redactions.get("bearer"), Some(&1));
    }

    #[test]
    fn tiered_policy_keeps_chat_and_failed_tool_head_tail() {
        let mut emit = Emit::default();
        let long_chat = "x".repeat(5_000);
        let (chat_out, _) = apply_text_policy(
            Some(&long_chat),
            TextMode::TieredRedacted,
            "assistant",
            false,
            &mut emit,
        );
        assert_eq!(chat_out.unwrap().len(), 5_000);

        let long_err = format!("{}MIDDLE{}", "A".repeat(10_000), "Z".repeat(10_000));
        let (err_out, _) = apply_text_policy(
            Some(&long_err),
            TextMode::TieredRedacted,
            "tool",
            true,
            &mut emit,
        );
        let err_out = err_out.unwrap();
        assert!(err_out.starts_with(&"A".repeat(8_192)));
        assert!(err_out.contains("...[truncated]..."));
        assert!(err_out.ends_with(&"Z".repeat(8_192)));
    }

    #[test]
    fn secret_straddling_the_preview_cut_leaves_no_fragment() {
        let secret = format!("sk-ant-{}", "Q".repeat(40));
        // The cut at COMPAT_PREVIEW_CHARS falls 10 chars into the secret: truncating first
        // would keep "sk-ant-QQQ", too short for the rule to match.
        let src = format!("{}{secret} tail", "a".repeat(COMPAT_PREVIEW_CHARS - 10));
        for mode in [TextMode::CompatPreview, TextMode::TieredRedacted] {
            let mut emit = Emit::default();
            let (out, len) = apply_text_policy(Some(&src), mode, "tool", false, &mut emit);
            let out = out.unwrap();
            assert!(!out.contains("sk-ant"), "{mode:?} kept a fragment: {out:?}");
            assert!(!out.contains("QQQ"), "{mode:?} kept a fragment");
            assert_eq!(out.chars().count(), COMPAT_PREVIEW_CHARS);
            assert_eq!(len, src.chars().count() as i64);
            assert_eq!(emit.redactions.get("anthropic_key"), Some(&1));
        }
    }

    #[test]
    fn secret_straddling_the_failed_tool_tail_cut_leaves_no_fragment() {
        let secret = format!("ghp_{}", "R".repeat(40));
        // The tail window starts 10 chars before the secret ends.
        let src = format!(
            "{} {secret} {}",
            "a".repeat(20_000),
            "z".repeat(FAILED_TOOL_HALF_CHARS - 11)
        );
        let mut emit = Emit::default();
        let (out, _) = apply_text_policy(
            Some(&src),
            TextMode::TieredRedacted,
            "tool",
            true,
            &mut emit,
        );
        let out = out.unwrap();
        assert!(out.contains("...[truncated]..."));
        assert!(!out.contains("RRRR"), "tail kept a fragment of the token");
        assert_eq!(emit.redactions.get("github_token"), Some(&1));
    }

    #[test]
    fn redacts_stripe_npm_and_hf_tokens() {
        let src = format!(
            "stripe sk_live_{} npm npm_{} hf hf_{}",
            "a1B2".repeat(6),
            "c3D4".repeat(9),
            "e5F6".repeat(9)
        );
        let (out, hits) = redact(&src);
        assert!(out.contains("[REDACTED:stripe_key]"), "{out}");
        assert!(out.contains("[REDACTED:npm_token]"), "{out}");
        assert!(out.contains("[REDACTED:hf_token]"), "{out}");
        for kind in ["stripe_key", "npm_token", "hf_token"] {
            assert_eq!(hits.get(kind), Some(&1), "{kind}");
        }
    }

    #[test]
    fn assigned_secret_matches_passwords_with_symbols() {
        let (out, hits) = redact(r#"DB_PASSWORD="Tr0ub4dor&3!@#%horse""#);
        assert!(
            out.contains("DB_PASSWORD=[REDACTED:assigned_secret]"),
            "{out}"
        );
        assert!(!out.contains("horse"), "{out}");
        assert_eq!(hits.get("assigned_secret"), Some(&1));
    }

    #[test]
    fn assigned_value_containing_a_token_is_redacted_whole() {
        let src = format!("PASSWORD=npm_{}/privateSuffix123456", "a".repeat(36));
        let (out, hits) = redact(&src);
        assert_eq!(out, "PASSWORD=[REDACTED:assigned_secret]");
        assert_eq!(hits.get("assigned_secret"), Some(&1));
        assert_eq!(hits.get("npm_token"), None);
    }

    #[test]
    fn assigned_value_that_is_exactly_a_token_keeps_the_token_kind() {
        let src = format!("NPM_TOKEN=npm_{}", "a".repeat(36));
        let (out, hits) = redact(&src);
        assert_eq!(out, "NPM_TOKEN=[REDACTED:npm_token]");
        assert_eq!(hits.get("npm_token"), Some(&1));
        assert_eq!(hits.get("assigned_secret"), None);
    }

    #[test]
    fn unquoted_assigned_secret_stops_at_url_separators() {
        let (out, _) = redact("https://x.test/?token=abcdefghijklmnopqrstu&next=/home#top");
        assert_eq!(
            out,
            "https://x.test/?token=[REDACTED:assigned_secret]&next=/home#top"
        );
    }
}
