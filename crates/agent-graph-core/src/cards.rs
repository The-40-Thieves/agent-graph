//! Card links: which sessions worked on which caravanserai board card.
//!
//! The caravanserai daemon starts every wake prompt with a header naming the
//! card and the board (`caravanserai-card: <id>` then `caravanserai-board:
//! <id>`), and the board's card tools (`claim`, `heartbeat`, `transition`,
//! `link`) take `board` and `card_id` arguments. Both are read at query time
//! from rows already stored: the text of user steps and the argument preview
//! of tool calls. Nothing is extracted at parse time and no table is added, so
//! links work for every adapter and for synced rows from other machines. A
//! store built with `--text-mode none` keeps no text, and has no links from
//! these two.
//!
//! The daemon's event log is a third source, read at query time too: a line
//! naming a session and a card links them ([`crate::board_events`]).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// Collection method for a link read from a wake prompt header.
pub const METHOD_HEADER: &str = "header";
/// Collection method for a link read from a board tool's arguments.
pub const METHOD_TOOL_ARG: &str = "tool_arg";
/// Collection method for a link read from the daemon's event log.
pub const METHOD_EVENT_LOG: &str = "event_log";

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

/// The board's tools that act on a card.
const CARD_TOOLS: [&str; 4] = ["claim", "heartbeat", "transition", "link"];

/// Whether a tool call's raw name is one of the board's card tools: a name
/// whose last segment is a card tool and whose earlier segments name the
/// caravanserai server, as in `mcp__caravanserai__claim` or
/// `caravanserai.transition`.
#[must_use]
pub fn is_board_tool(raw_tool: &str) -> bool {
    let lower = raw_tool.to_ascii_lowercase();
    let segments: Vec<&str> = lower
        .split(['_', '.', '/', ':'])
        .filter(|s| !s.is_empty())
        .collect();
    match segments.split_last() {
        Some((last, rest)) => CARD_TOOLS.contains(last) && rest.contains(&"caravanserai"),
        None => false,
    }
}

/// The board and card a board tool call names, read from its stored
/// argument preview (a JSON object with `card_id` and `board`). The text
/// policy cuts long previews, which leaves the JSON unclosed; then the two
/// fields are read straight from the text.
#[must_use]
pub fn tool_card(raw_tool: &str, arg_preview: &str) -> Option<(Option<String>, String)> {
    if !is_board_tool(raw_tool) {
        return None;
    }
    if let Ok(args) = serde_json::from_str::<Value>(arg_preview) {
        let card = id(args.get("card_id")?.as_str()?)?;
        let board = args.get("board").and_then(Value::as_str).and_then(id);
        return Some((board, card));
    }
    let card = id(&string_field(arg_preview, "card_id")?)?;
    let board = string_field(arg_preview, "board").and_then(|b| id(&b));
    Some((board, card))
}

/// The string value of `"key": "value"` in JSON text that may be cut short.
/// A key that is itself quoted inside another string (`\"key\"`) does not
/// count, and a value with an escape or no closing quote gives `None`.
fn string_field(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut from = 0;
    while let Some(at) = text[from..].find(&needle) {
        let start = from + at;
        from = start + needle.len();
        if text[..start].ends_with('\\') {
            continue;
        }
        let rest = text[from..].trim_start().strip_prefix(':')?;
        let rest = rest.trim_start().strip_prefix('"')?;
        let end = rest.find(['"', '\\'])?;
        if rest[end..].starts_with('\\') {
            return None;
        }
        return Some(rest[..end].to_string());
    }
    None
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
    /// The session's project, for filtering links by root before any
    /// further reads.
    pub project: Option<String>,
}

/// A session's link to one card, from every row of the session that names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardLink {
    pub session_id: String,
    pub agent: String,
    /// The session's project. Not serialized: callers redact and show it
    /// with the session, not with the link.
    #[serde(skip)]
    pub project: Option<String>,
    pub board: Option<String>,
    pub card: String,
    /// The collection methods that found it, sorted: `event_log`, `header`,
    /// `tool_arg`.
    pub methods: Vec<String>,
    /// The rows that name it.
    pub mentions: i64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
}

/// Fold mentions into one link per session, board and card, sorted by
/// session, board and card. A mention that names no board joins the
/// session's link to that card when exactly one board names it; with none
/// or several, it stays a link of its own.
#[must_use]
pub fn aggregate(mut mentions: Vec<CardMention>) -> Vec<CardLink> {
    let mut boards: BTreeMap<(&str, &str), Vec<&str>> = BTreeMap::new();
    for m in &mentions {
        if let Some(b) = m.board.as_deref() {
            let seen = boards.entry((&m.session_id, &m.card)).or_default();
            if !seen.contains(&b) {
                seen.push(b);
            }
        }
    }
    let sole: BTreeMap<(String, String), String> = boards
        .into_iter()
        .filter_map(|((s, c), b)| {
            (b.len() == 1).then(|| ((s.to_string(), c.to_string()), b[0].to_string()))
        })
        .collect();
    for m in &mut mentions {
        if m.board.is_none() {
            m.board = sole.get(&(m.session_id.clone(), m.card.clone())).cloned();
        }
    }

    let mut links: BTreeMap<(String, Option<String>, String), CardLink> = BTreeMap::new();
    for m in mentions {
        let key = (m.session_id.clone(), m.board.clone(), m.card.clone());
        let link = links.entry(key).or_insert_with(|| CardLink {
            session_id: m.session_id,
            agent: m.agent,
            project: m.project,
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
            project: None,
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
    fn a_preview_cut_by_the_text_policy_still_names_its_card() {
        // The text policy keeps the first 2,000 characters of a tool's
        // arguments, which leaves the JSON unclosed.
        let full = format!(
            r#"{{"board": "{BOARD}", "card_id": "THE-9", "note": "{}"}}"#,
            "x".repeat(3000)
        );
        let cut: String = full.chars().take(2000).collect();
        assert_eq!(
            tool_card("mcp__caravanserai__transition", &cut),
            Some((Some(BOARD.to_string()), "THE-9".to_string()))
        );
        // A card_id quoted inside another argument's string is not one.
        let quoted = format!(
            r#"{{"note": "set \"card_id\": \"THE-3\" then {}"#,
            "x".repeat(50)
        );
        assert_eq!(tool_card("mcp__caravanserai__link", &quoted), None);
    }

    #[test]
    fn only_the_boards_card_tools_count() {
        for tool in [
            "mcp__caravanserai__claim",
            "mcp__caravanserai__heartbeat",
            "caravanserai.transition",
            "Caravanserai/link",
        ] {
            assert!(is_board_tool(tool), "{tool}");
        }
        for tool in [
            "mcp__caravanserai__read_card",
            "mcp__caravanserai__inbox",
            "caravanserai_claim_report",
            "mcp__other__claim",
        ] {
            assert!(!is_board_tool(tool), "{tool}");
        }
    }

    #[test]
    fn a_mention_without_a_board_joins_the_one_board_link_it_matches() {
        let m = |board: Option<&str>, ts: &str| CardMention {
            session_id: "s1".to_string(),
            agent: "claude".to_string(),
            board: board.map(str::to_string),
            card: "THE-1".to_string(),
            method: METHOD_HEADER,
            ts: Some(ts.to_string()),
            project: None,
        };
        let links = aggregate(vec![
            m(None, "2026-12-18 10:00:00"),
            m(Some(BOARD), "2026-12-18 10:05:00"),
        ]);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].board.as_deref(), Some(BOARD));
        assert_eq!(links[0].mentions, 2);
        assert_eq!(links[0].first_seen.as_deref(), Some("2026-12-18 10:00:00"));

        // With two boards it is unclear which one it means, so it stays apart.
        let links = aggregate(vec![
            m(None, "2026-12-18 10:00:00"),
            m(Some(BOARD), "2026-12-18 10:05:00"),
            m(Some("other"), "2026-12-18 10:06:00"),
        ]);
        assert_eq!(links.len(), 3);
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
