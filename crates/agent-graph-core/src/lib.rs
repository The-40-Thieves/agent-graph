//! Core transcript extraction, path provenance, manifest planning, and DuckDB storage.
//!
//! This crate is internal to agent-graph and has no stable API. It is not
//! published, and any release may change or remove any item. Semantic versioning
//! covers the `agent-graph` CLI, the `agent-graph-mcp` tools and the on-disk store,
//! not this crate. Depend on the binaries, not on this library.

pub mod adapters;
pub mod analytics;
pub mod board_events;
pub mod cards;
pub mod discovery;
pub(crate) mod fsutil;
pub mod git_anchor;
pub mod git_hooks;
pub mod hooks_install;
pub mod host;
pub mod inventory;
pub mod logging;
pub mod manifest;
pub mod mcp_service;
pub mod mirror;
pub mod model;
pub mod ops;
pub mod paths;
pub mod provenance;
pub mod redact;
pub mod search;
pub mod session_ops;
pub mod store;
pub mod timestamp;
pub mod web_ui;

pub use fsutil::{ensure_private_dir, tighten_private_dir};
pub use model::{
    DERIVATION_VERSION, Emit, FileTouchRow, SCHEMA_VERSION_CURRENT, SCHEMA_VERSION_PARITY,
    SessionRow, StepRow, TextMode, TokenUsage, ToolCallRow,
};

/// Lowercase hex of a byte slice, such as a SHA-256 digest. digest 0.11 dropped
/// `LowerHex` on its output arrays, so every digest is formatted through here.
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[cfg(test)]
mod hex_lower_tests {
    use sha2::{Digest, Sha256};

    #[test]
    fn formats_a_sha256_digest_as_lowercase_hex() {
        // FIPS 180-2's test vector for "abc".
        assert_eq!(
            super::hex_lower(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(super::hex_lower(&[0x00, 0x0f, 0xa0]), "000fa0");
    }
}
