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
