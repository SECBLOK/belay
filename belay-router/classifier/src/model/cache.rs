//! Process-wide verdict cache for [`super::ModelClassifier`] (TECH_SPEC §5.3, plan 4.3).
//!
//! The router already reuses a block's result within one agent session (and must, for byte
//! stability), but every new session (a new conversation, each subagent) starts empty and
//! re-classifies the same system prompt, project instructions and memory. This cache sits under
//! all sessions: a verdict is keyed by `sha256` of everything that can change it (content, kind,
//! path, tool, profile) for the loaded model, and only the verdict is kept (labels, offsets,
//! scores, reasons), never the content.
//!
//! Bounded by entry count with two generations: lookups hit the current or the previous
//! generation (a hit in the previous one is moved forward); when the current one is full it
//! becomes the previous one and the oldest is dropped. So it holds between `cap / 2` and `cap`
//! recently used entries, at constant cost per operation.

use std::collections::HashMap;

use sha2::{Digest, Sha256};

use crate::{ClassifyRequest, Verdict};

/// Default entry bound (`BELAY_MODEL_CACHE` overrides; 0 switches the cache off). A verdict is a
/// few hundred bytes, so this is tens of MB at most.
pub const DEFAULT_CAPACITY: usize = 50_000;

pub type Key = [u8; 32];

pub fn key(req: &ClassifyRequest) -> Key {
    let mut h = Sha256::new();
    for part in [
        format!("{:?}", req.kind).as_bytes(),
        req.path.unwrap_or("\u{0}none").as_bytes(),
        req.tool.unwrap_or("\u{0}none").as_bytes(),
        format!("{:?}", req.profile).as_bytes(),
    ] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part);
    }
    h.update(req.content.as_bytes());
    h.finalize().into()
}

pub struct VerdictCache {
    cap: usize,
    cur: HashMap<Key, Verdict>,
    old: HashMap<Key, Verdict>,
    pub hits: u64,
    pub misses: u64,
}

impl VerdictCache {
    pub fn new(cap: usize) -> VerdictCache {
        VerdictCache { cap, cur: HashMap::new(), old: HashMap::new(), hits: 0, misses: 0 }
    }

    /// `BELAY_MODEL_CACHE` entries, or [`DEFAULT_CAPACITY`]; an unreadable value keeps the default.
    pub fn from_env() -> VerdictCache {
        let cap = std::env::var("BELAY_MODEL_CACHE").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(DEFAULT_CAPACITY);
        VerdictCache::new(cap)
    }

    pub fn get(&mut self, k: &Key) -> Option<Verdict> {
        if self.cap == 0 {
            return None;
        }
        if let Some(v) = self.cur.get(k) {
            self.hits += 1;
            return Some(v.clone());
        }
        if let Some(v) = self.old.remove(k) {
            self.hits += 1;
            self.insert(*k, v.clone());
            return Some(v);
        }
        self.misses += 1;
        None
    }

    pub fn insert(&mut self, k: Key, v: Verdict) {
        if self.cap == 0 {
            return;
        }
        if self.cur.len() >= self.cap.div_ceil(2) {
            self.old = std::mem::take(&mut self.cur);
        }
        self.cur.insert(k, v);
    }

    pub fn len(&self) -> usize {
        self.cur.len() + self.old.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Decision, Kind, Profile};

    fn verdict(n: u32) -> Verdict {
        Verdict {
            decision: Decision::Allow,
            confidence: 1.0,
            categories: crate::zero_categories(),
            spans: vec![],
            reasons: vec![],
            model: "m".into(),
            latency_ms: n,
        }
    }

    fn req<'a>(content: &'a str, tool: Option<&'a str>, profile: Profile) -> ClassifyRequest<'a> {
        ClassifyRequest { content, kind: Kind::ToolOutput, path: None, tool, agent: "claude-code", session: "s1", profile }
    }

    #[test]
    fn key_covers_every_input_that_changes_the_verdict() {
        let base = key(&req("abc", Some("Bash"), Profile::Balanced));
        assert_eq!(base, key(&req("abc", Some("Bash"), Profile::Balanced)));
        assert_ne!(base, key(&req("abd", Some("Bash"), Profile::Balanced)));
        assert_ne!(base, key(&req("abc", Some("Read"), Profile::Balanced)));
        assert_ne!(base, key(&req("abc", None, Profile::Balanced)));
        assert_ne!(base, key(&req("abc", Some("Bash"), Profile::Strict)));
        let mut r = req("abc", Some("Bash"), Profile::Balanced);
        r.kind = Kind::File;
        assert_ne!(base, key(&r));
        r = req("abc", Some("Bash"), Profile::Balanced);
        r.path = Some("a.txt");
        assert_ne!(base, key(&r));
        // the agent and session do not change a model verdict: shared across sessions
        let mut other = req("abc", Some("Bash"), Profile::Balanced);
        other.agent = "codex";
        other.session = "s2";
        assert_eq!(base, key(&other));
        // field boundaries cannot be shifted between parts
        assert_ne!(key(&req("abc", Some("ab"), Profile::Balanced)), key(&req("abc", Some("a"), Profile::Balanced)));
    }

    #[test]
    fn two_generations_keep_recent_entries_and_stay_bounded() {
        let mut c = VerdictCache::new(4);
        let k = |i: u8| [i; 32];
        for i in 0..4 {
            c.insert(k(i), verdict(i as u32));
        }
        assert!(c.len() <= 4);
        assert_eq!(c.get(&k(0)).map(|v| v.latency_ms), Some(0)); // previous generation, moved forward
        for i in 4..8 {
            c.insert(k(i), verdict(i as u32));
        }
        assert!(c.len() <= 4);
        assert!(c.get(&k(7)).is_some());
        assert!(c.get(&k(1)).is_none()); // old and not used again: dropped
        assert_eq!((c.hits, c.misses), (2, 1));
    }

    #[test]
    fn capacity_zero_switches_it_off() {
        let mut c = VerdictCache::new(0);
        c.insert([1; 32], verdict(1));
        assert!(c.get(&[1; 32]).is_none() && c.is_empty());
    }
}
