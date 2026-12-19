pub mod adapter;
pub mod adapters;
pub mod analyzer;
pub mod baseline;
pub mod briefing;
pub mod codemap;
pub mod commit_guard;
pub mod config;
pub mod git;
pub mod mcp;
pub mod model;
pub mod probes;
pub mod resolve;
pub mod run_store;
pub mod verifier;

pub use model::{NightwatchError, Result};
