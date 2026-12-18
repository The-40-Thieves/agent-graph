//! Card links: which sessions worked on which caravanserai board card.
//!
//! The caravanserai daemon starts every wake prompt with a header naming the
//! card and the board (`caravanserai-card: <id>` then `caravanserai-board:
//! <id>`), and the board's card tools (`claim`, `heartbeat`, `transition`,
//! `link`) take `board` and `card_id` arguments. Both are read at query time
//! from rows already stored: the text of user steps and the argument preview
//! of tool calls. Nothing is extracted at parse time and no table is added, so
//! links work for every adapter and for synced rows from other machines. A
//! store built with `--text-mode none` keeps no text, and has no links.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Collection method for a link read from a wake prompt header.
pub const METHOD_HEADER: &str = "header";
/// Collection method for a link read from a board tool's arguments.
pub const METHOD_TOOL_ARG: &str = "tool_arg";

/// The header line naming the card, as the daemon writes it.
pub const CARD_LINE: &str = "caravanserai-card: ";
/// The header line naming the board, as the daemon writes it.
pub const BOARD_LINE: &str = "caravanserai-board: ";

/// Whether `s` is a card or board ID in the board's grammar: 1 to 128
/// characters from `[A-Za-z0-9._:-]`.
#[must_use]
pub fn valid_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn id(s: &str) -> Option<String> {
    let s = s.trim();
    valid_id(s).then(|| s.to_string())
}

/// The board and card a wake prompt names, read from the header at the very
/// start of the text. `caravanserai-card: none` (a wake with no card) and
/// text that only quotes a header further down give `None`.
#[must_use]
pub fn wake_header(text: &str) -> Option<(Option<String>, String)> {
    let mut lines = text.trim_start().lines();
    let card = id(lines.next()?.strip_prefix(CARD_LINE)?)?;
    if card == "none" {
        return None;
    }
    let board = lines
        .next()
        .and_then(|l| l.strip_prefix(BOARD_LINE))
        .and_then(id);
    Some((board, card))
}

/// Whether a tool call's raw name is one of the board's tools.
#[must_use]
pub fn is_board_tool(raw_tool: &str) -> bool {
    raw_tool.to_ascii_lowercase().contains("caravanserai")
}

/// The board and card a board tool call names, read from its stored
/// argument preview (a JSON object with `card_id` and `board`).
#[must_use]
pub fn tool_card(raw_tool: &str, arg_preview: &str) -> Option<(Option<String>, String)> {
    if !is_board_tool(raw_tool) {
        return None;
    }
    let args: Value = serde_json::from_str(arg_preview).ok()?;
    let card = id(args.get("card_id")?.as_str()?)?;
    let board = args.get("board").and_then(Value::as_str).and_then(id);
    Some((board, card))
}

/// One stored row that names a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardMention {
    pub session_id: String,
    pub agent: String,
    pub board: Option<String>,
    pub card: String,
    pub method: &'static str,
    pub ts: Option<String>,
}

/// A session's link to one card, from every row of the session that names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardLink {
    pub session_id: String,
    pub agent: String,
    pub board: Option<String>,
    pub card: String,
    /// The collection methods that found it, sorted: `header`, `tool_arg`.
    pub methods: Vec<String>,
    /// The rows that name it.
    pub mentions: i64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

/// Fold mentions into one link per session, board and card, sorted by
/// session, board and card.
#[must_use]
pub fn aggregate(mentions: Vec<CardMention>) -> Vec<CardLink> {
    let mut links: BTreeMap<(String, Option<String>, String), CardLink> = BTreeMap::new();
    for m in mentions {
        let key = (m.session_id.clone(), m.board.clone(), m.card.clone());
        let link = links.entry(key).or_insert_with(|| CardLink {
            session_id: m.session_id,
            agent: m.agent,
            board: m.board,
            card: m.card,
            methods: Vec::new(),
            mentions: 0,
            first_seen: None,
            last_seen: None,
        });
        if !link.methods.iter().any(|x| x == m.method) {
            link.methods.push(m.method.to_string());
            link.methods.sort();
        }
        link.mentions += 1;
        if let Some(ts) = m.ts {
            if link.first_seen.as_ref().is_none_or(|f| &ts < f) {
                link.first_seen = Some(ts.clone());
            }
            if link.last_seen.as_ref().is_none_or(|l| &ts > l) {
                link.last_seen = Some(ts);
            }
        }
    }
    links.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOARD: &str = "01JF3Q2Z8X5V7W9Y0A1B2C3D4E";

    fn prompt(card: &str) -> String {
        format!("{CARD_LINE}{card}\n{BOARD_LINE}{BOARD}\nagent: codex@cave\n\nWork on the card.")
    }

    #[test]
    fn a_wake_prompt_names_its_board_and_card() {
        assert_eq!(
            wake_header(&prompt("THE-1919")),
            Some((Some(BOARD.to_string()), "THE-1919".to_string()))
        );
        // CRLF line endings and leading blank lines from a harness are fine.
        let crlf = prompt("THE-1919").replace('\n', "\r\n");
        assert_eq!(
            wake_header(&format!("\n  {crlf}")),
            Some((Some(BOARD.to_string()), "THE-1919".to_string()))
        );
    }

    #[test]
    fn a_wake_with_no_card_or_a_quoted_header_names_nothing() {
        assert_eq!(wake_header(&prompt("none")), None);
        assert_eq!(
            wake_header(&format!("cat prompt.txt\n{}", prompt("THE-1"))),
            None
        );
        assert_eq!(wake_header(&prompt("bad card")), None);
        assert_eq!(wake_header(""), None);
    }

    #[test]
    fn a_header_without_a_board_line_still_names_the_card() {
        assert_eq!(
            wake_header(&format!("{CARD_LINE}THE-7\nsomething else")),
            Some((None, "THE-7".to_string()))
        );
    }

    #[test]
    fn ids_follow_the_board_grammar() {
        assert!(valid_id("THE-1919"));
        assert!(valid_id("a.b_c:d-9"));
        assert!(valid_id(&"x".repeat(128)));
        assert!(!valid_id(""));
        assert!(!valid_id(&"x".repeat(129)));
        assert!(!valid_id("has space"));
        assert!(!valid_id("slash/no"));
    }

    #[test]
    fn a_board_tool_call_names_its_board_and_card() {
        let args = format!(
            r#"{{"board": "{BOARD}", "message_id": "m", "card_id": "THE-9", "generation": 3}}"#
        );
        for tool in [
            "mcp__caravanserai__claim",
            "caravanserai.transition",
            "Caravanserai/heartbeat",
        ] {
            assert_eq!(
                tool_card(tool, &args),
                Some((Some(BOARD.to_string()), "THE-9".to_string())),
                "{tool}"
            );
        }
    }

    #[test]
    fn other_tools_and_unreadable_arguments_name_nothing() {
        let args = r#"{"board": "b", "card_id": "THE-9"}"#;
        assert_eq!(tool_card("mcp__github__create_issue", args), None);
        assert_eq!(
            tool_card("mcp__caravanserai__inbox", r#"{"board": "b"}"#),
            None
        );
        assert_eq!(
            tool_card("mcp__caravanserai__claim", r#"{"card_id": "THE-"#),
            None
        );
        assert_eq!(
            tool_card("mcp__caravanserai__claim", r#"{"card_id": "no spaces"}"#),
            None
        );
        assert!(is_board_tool("mcp__caravanserai__claim"));
        assert!(!is_board_tool("Bash"));
    }

    #[test]
    fn mentions_fold_into_one_link_per_session_and_card() {
        let m = |session: &str, card: &str, method: &'static str, ts: &str| CardMention {
            session_id: session.to_string(),
            agent: "claude".to_string(),
            board: Some(BOARD.to_string()),
            card: card.to_string(),
            method,
            ts: Some(ts.to_string()),
        };
        let links = aggregate(vec![
            m("s1", "THE-1", METHOD_TOOL_ARG, "2026-12-18 10:05:00"),
            m("s1", "THE-1", METHOD_HEADER, "2026-12-18 10:00:00"),
            m("s1", "THE-1", METHOD_TOOL_ARG, "2026-12-18 10:09:00"),
            m("s1", "THE-2", METHOD_TOOL_ARG, "2026-12-18 10:07:00"),
            m("s0", "THE-1", METHOD_HEADER, "2026-12-17 09:00:00"),
        ]);
        assert_eq!(links.len(), 3);
        assert_eq!(
            (links[0].session_id.as_str(), links[0].card.as_str()),
            ("s0", "THE-1")
        );
        let l = &links[1];
        assert_eq!((l.session_id.as_str(), l.card.as_str()), ("s1", "THE-1"));
        assert_eq!(
            l.methods,
            vec!["header".to_string(), "tool_arg".to_string()]
        );
        assert_eq!(l.mentions, 3);
        assert_eq!(l.first_seen.as_deref(), Some("2026-12-18 10:00:00"));
        assert_eq!(l.last_seen.as_deref(), Some("2026-12-18 10:09:00"));
        assert_eq!(links[2].card, "THE-2");
    }

    #[test]
    fn redaction_leaves_a_wake_header_readable() {
        let text = prompt("THE-1919");
        let (clean, _) = crate::redact::redact(&text);
        assert_eq!(
            wake_header(&clean),
            Some((Some(BOARD.to_string()), "THE-1919".to_string()))
        );
    }
}
