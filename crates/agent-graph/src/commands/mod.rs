//! One module per command group. Each holds its commands' clap arguments and `run_*` functions.

mod extract;
mod git;
mod knowledge;
mod maintenance;
mod query;
mod sessions;
mod sync;
mod ui;

pub(crate) use extract::*;
pub(crate) use git::*;
pub(crate) use knowledge::*;
pub(crate) use maintenance::*;
pub(crate) use query::*;
pub(crate) use sessions::*;
pub(crate) use sync::*;
pub(crate) use ui::*;
