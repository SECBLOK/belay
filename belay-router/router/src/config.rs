//! Router configuration.

use std::net::SocketAddr;
use std::path::Path;

use belay_classifier::Profile;

use crate::vault::RestorePolicy;

pub const DEFAULT_PORT: u16 = 8788;
pub const ANTHROPIC_UPSTREAM: &str = "https://api.anthropic.com";
pub const OPENAI_UPSTREAM: &str = "https://api.openai.com/v1";
pub const CHATGPT_CODEX_UPSTREAM: &str = "https://chatgpt.com/backend-api/codex";
/// Claude Code prepends a system block starting with this; api.anthropic.com
/// strips it only when it arrives unchanged as `system[0]`.
pub const CLAUDE_CODE_ATTRIBUTION_PREFIX: &str = "x-anthropic-billing-header";

/// What to do with `/v1/messages/count_tokens`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CountTokens {
    /// Inspect and redact exactly like `/v1/messages`.
    #[default]
    Redact,
    /// Answer 404; Claude Code falls back to a local estimate.
    Reject,
}

#[derive(Debug, Clone)]
pub struct RouterConfig {
    /// Must be a loopback address.
    pub listen: SocketAddr,
    /// `Strict` / `Balanced` enforce (fail closed). `Observe` classifies and
    /// audits but forwards the original bytes and never restores.
    pub profile: Profile,
    pub restore: RestorePolicy,
    pub count_tokens: CountTokens,
    pub anthropic_upstream: String,
    pub openai_upstream: String,
    pub chatgpt_upstream: String,
    pub attribution_prefix: String,
    /// Largest accepted request body (decoded).
    pub max_body_bytes: usize,
    /// Most sessions kept in memory; least-recently-used are evicted.
    pub max_sessions: usize,
    /// Key for the audit log's value HMACs.
    pub hmac_key: [u8; 32],
    /// Keep each session's per-block output cache (byte stability across
    /// turns). Off only for the E1 ablation, which measures what the cache
    /// buys; production always leaves it on.
    pub block_cache: bool,
}

impl Default for RouterConfig {
    fn default() -> Self {
        RouterConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], DEFAULT_PORT)),
            profile: Profile::Balanced,
            restore: RestorePolicy::Secrets,
            count_tokens: CountTokens::Redact,
            anthropic_upstream: ANTHROPIC_UPSTREAM.into(),
            openai_upstream: OPENAI_UPSTREAM.into(),
            chatgpt_upstream: CHATGPT_CODEX_UPSTREAM.into(),
            attribution_prefix: CLAUDE_CODE_ATTRIBUTION_PREFIX.into(),
            max_body_bytes: 256 * 1024 * 1024,
            max_sessions: 512,
            hmac_key: [0u8; 32],
            block_cache: true,
        }
    }
}

impl RouterConfig {
    pub fn observe(&self) -> bool {
        self.profile == Profile::Observe
    }
}

/// Load the 32-byte audit HMAC key from `path`, creating it (random, owner
/// read/write only on Unix) on first use.
pub fn load_or_create_hmac_key(path: &Path) -> std::io::Result<[u8; 32]> {
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            return Ok(k);
        }
    }
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k).map_err(|e| std::io::Error::other(e.to_string()))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, k)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_key_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        let a = load_or_create_hmac_key(&p).unwrap();
        let b = load_or_create_hmac_key(&p).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }
}
