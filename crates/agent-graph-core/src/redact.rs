//! Secret redaction, SHA-256 argument digest, and text-retention policy enforcement.

use crate::model::{Emit, TextMode, take_chars, take_last_chars};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const COMPAT_PREVIEW_CHARS: usize = 2_000;
const CHAT_TIER_MAX_CHARS: usize = 65_536;
const FAILED_TOOL_HALF_CHARS: usize = 8_192;
const FAILED_TOOL_MAX_CHARS: usize = FAILED_TOOL_HALF_CHARS * 2;

struct SecretRule {
    kind: &'static str,
    regex: Regex,
    assigned: bool,
}

fn secret_rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: [(&str, &str, bool); 13] = [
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
                r#"(?i)\b([a-z0-9_\-]*(?:api[_\-]?key|secret|passwd|password|token|credential)s?)\s*[:=]\s*["']?([A-Za-z0-9/_+=\-]{16,})["']?"#,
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

/// Strip credentials from `text`. Returns `(clean_text, {kind: hits})`.
#[must_use]
pub fn redact(text: &str) -> (String, BTreeMap<String, usize>) {
    let mut current = text.to_string();
    let mut hits = BTreeMap::new();
    for rule in secret_rules() {
        let mut count = 0usize;
        if rule.assigned {
            let replaced = rule.regex.replace_all(&current, |caps: &regex::Captures<'_>| {
                count += 1;
                let var = caps.get(1).map_or("", |m| m.as_str());
                format!("{var}=[REDACTED:assigned_secret]")
            });
            if count > 0 {
                current = replaced.into_owned();
            }
        } else {
            let marker = format!("[REDACTED:{}]", rule.kind);
            let replaced = rule.regex.replace_all(&current, |_caps: &regex::Captures<'_>| {
                count += 1;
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
    (current, hits)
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
    let hex = format!("{:x}", hasher.finalize());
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
        TextMode::Raw => (Some(take_chars(text, COMPAT_PREVIEW_CHARS).to_string()), length),
        TextMode::CompatPreview => {
            let preview = take_chars(text, COMPAT_PREVIEW_CHARS);
            let (clean, hits) = redact(preview);
            emit.note_redactions(hits);
            (Some(clean), length)
        }
        TextMode::TieredRedacted => {
            let sliced: String = if is_failed_tool {
                if (length as usize) <= FAILED_TOOL_MAX_CHARS {
                    text.to_string()
                } else {
                    format!(
                        "{}\n...[truncated]...\n{}",
                        take_chars(text, FAILED_TOOL_HALF_CHARS),
                        take_last_chars(text, FAILED_TOOL_HALF_CHARS)
                    )
                }
            } else if role == "user" || role == "assistant" {
                take_chars(text, CHAT_TIER_MAX_CHARS).to_string()
            } else {
                take_chars(text, COMPAT_PREVIEW_CHARS).to_string()
            };
            let (clean, hits) = redact(&sliced);
            emit.note_redactions(hits);
            (Some(clean), length)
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
}
