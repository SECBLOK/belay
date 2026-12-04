//! Belay Router: a local reverse proxy between AI coding agents (Claude Code,
//! Codex) and their cloud model APIs. Every outbound request is inspected
//! with a [`belay_classifier::Classifier`] and then allowed, redacted (typed,
//! byte-stable placeholders from a per-session [`vault::Vault`]) or blocked
//! (HTTP 400, `x-should-retry: false`) before anything leaves the machine.
//!
//! See `docs/belay-model/ROUTER_CONTRACT.md` for the obligations this crate
//! implements and the README "Belay Router" section for setup.

pub mod audit;
pub mod config;
pub mod hook;
pub mod install;
pub mod machine;
pub mod model_store;
pub mod server;
pub mod sse;
pub mod transform;
pub mod vault;

pub use audit::{AuditSink, MemoryAudit, NdjsonAudit, NullAudit};
pub use config::{load_or_create_hmac_key, CountTokens, RouterConfig, DEFAULT_PORT};
pub use server::{app, serve, serve_on, RouterState};
pub use vault::RestorePolicy;
