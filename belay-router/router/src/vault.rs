//! Per-session placeholder vault.
//!
//! A value is mapped to `⟦BELAY:<LABEL>:<n>⟧` the first time it is redacted in
//! a session, and to that SAME placeholder every time after, so a redacted
//! request is byte-identical on every turn (prompt caching and Claude 5.x
//! thinking-signature prefix binding both depend on that).
//!
//! The vault also runs an Aho-Corasick pass over outbound text before the
//! classifier sees it. That pass is what makes restoration safe: when the
//! router puts a real value back into a streamed response, the agent stores
//! the restored text and sends it back next turn; the vault pass turns it back
//! into exactly the placeholder the upstream originally produced.

use std::collections::HashMap;
use std::sync::Arc;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};

pub const PLACEHOLDER_OPEN: &str = "⟦BELAY:";
pub const PLACEHOLDER_CLOSE: char = '⟧';
/// Upper bound on a placeholder's length in bytes (`⟦BELAY:` + longest label +
/// `:` + counter + `⟧`). Bounds how much streamed text the restorer holds back.
pub const MAX_PLACEHOLDER_BYTES: usize = 96;

/// Values shorter than this are not re-redacted by the Aho-Corasick pass:
/// replacing every later "123" because a CVV was "123" would mangle unrelated
/// text. The classifier still catches them in context.
const MIN_AC_VALUE_BYTES: usize = 6;

/// Which placeholders the response path turns back into real values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RestorePolicy {
    /// Restore `SECRET.*` placeholders and the owner's own identity values
    /// (paths on this machine contain the owner's name): the agent needs the
    /// real values to run its tools (contract §3.4 default).
    #[default]
    Secrets,
    /// Restore every placeholder.
    All,
    /// Never restore; the agent works with placeholders.
    None,
}

impl RestorePolicy {
    fn allows(self, label: &str, own: bool) -> bool {
        match self {
            RestorePolicy::Secrets => own || label.starts_with("SECRET."),
            RestorePolicy::All => true,
            RestorePolicy::None => false,
        }
    }
}

/// Patterns plus, per pattern, the raw vault value it stands for.
struct Automaton {
    ac: AhoCorasick,
    raw_values: Vec<String>,
}

#[derive(Debug, Clone)]
struct Entry {
    value: String,
    label: String,
    /// The owner's own identity value ([`belay_classifier::SpanSource::Identity`]).
    own: bool,
}

#[derive(Default)]
pub struct Vault {
    by_value: HashMap<String, String>,
    by_placeholder: HashMap<String, Entry>,
    counters: HashMap<String, u32>,
    /// Lazily rebuilt automata over raw and JSON-escaped values.
    ac: Option<Arc<Automaton>>,
    ac_json: Option<Arc<Automaton>>,
}

impl Vault {
    pub fn new() -> Vault {
        Vault::default()
    }

    pub fn len(&self) -> usize {
        self.by_value.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_value.is_empty()
    }

    /// The placeholder for `value`, minting `⟦BELAY:<label>:<n>⟧` on first
    /// sight. The label of the first sighting wins for the session.
    pub fn placeholder_for(&mut self, value: &str, label: &str) -> String {
        if let Some(p) = self.by_value.get(value) {
            return p.clone();
        }
        let n = self.counters.entry(label.to_string()).or_insert(0);
        *n += 1;
        let placeholder = format!("{PLACEHOLDER_OPEN}{label}:{n}{PLACEHOLDER_CLOSE}");
        self.by_value.insert(value.to_string(), placeholder.clone());
        self.by_placeholder
            .insert(placeholder.clone(), Entry { value: value.to_string(), label: label.to_string(), own: false });
        self.ac = None;
        self.ac_json = None;
        placeholder
    }

    /// [`Vault::placeholder_for`] for the owner's own identity value: also restorable under
    /// [`RestorePolicy::Secrets`].
    pub fn placeholder_for_own(&mut self, value: &str, label: &str) -> String {
        let p = self.placeholder_for(value, label);
        if let Some(e) = self.by_placeholder.get_mut(&p) {
            e.own = true;
        }
        p
    }

    /// Whether `value` already has a placeholder this session.
    pub fn contains(&self, value: &str) -> bool {
        self.by_value.contains_key(value)
    }

    /// Undo the latest mints: drop each of `values` and give its number back. Every value must
    /// have been minted after any other value of its label still in the vault (the router calls
    /// this for the values one block just minted, under the session lock).
    pub fn forget_latest(&mut self, values: &[String]) {
        for value in values {
            let Some(placeholder) = self.by_value.remove(value) else { continue };
            if let Some(entry) = self.by_placeholder.remove(&placeholder) {
                if let Some(n) = self.counters.get_mut(&entry.label) {
                    *n = n.saturating_sub(1);
                }
            }
            self.ac = None;
            self.ac_json = None;
        }
    }

    pub fn label_of_placeholder(&self, placeholder: &str) -> Option<&str> {
        self.by_placeholder.get(placeholder).map(|e| e.label.as_str())
    }

    /// Whether `placeholder` stands for one of the owner's own identity values.
    pub fn is_own_placeholder(&self, placeholder: &str) -> bool {
        self.by_placeholder.get(placeholder).is_some_and(|e| e.own)
    }

    fn automaton(&mut self, json: bool) -> Option<Arc<Automaton>> {
        let slot = if json { &mut self.ac_json } else { &mut self.ac };
        if slot.is_none() {
            let mut pairs: Vec<(String, String)> = self
                .by_value
                .keys()
                .filter(|v| v.len() >= MIN_AC_VALUE_BYTES)
                .map(|v| (if json { json_escape(v) } else { v.clone() }, v.clone()))
                .collect();
            if pairs.is_empty() {
                return None;
            }
            pairs.sort();
            pairs.dedup_by(|a, b| a.0 == b.0);
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostLongest)
                .build(pairs.iter().map(|p| p.0.as_str()))
                .ok()?;
            let raw_values = pairs.into_iter().map(|p| p.1).collect();
            *slot = Some(Arc::new(Automaton { ac, raw_values }));
        }
        slot.clone()
    }

    /// Replace every known value in `text` with its placeholder. `None` when
    /// nothing matched (the caller keeps the original bytes).
    pub fn redact_known(&mut self, text: &str) -> Option<(String, Vec<KnownHit>)> {
        self.redact_known_inner(text, false)
    }

    /// Same as [`Vault::redact_known`] but for JSON TEXT (a Codex
    /// `function_call.arguments` string), where values appear JSON-escaped.
    pub fn redact_known_json(&mut self, json_text: &str) -> Option<(String, Vec<KnownHit>)> {
        self.redact_known_inner(json_text, true)
    }

    fn redact_known_inner(&mut self, text: &str, json: bool) -> Option<(String, Vec<KnownHit>)> {
        let auto = self.automaton(json)?;
        let mut out = String::with_capacity(text.len());
        let mut hits = Vec::new();
        let mut last = 0;
        for m in auto.ac.find_iter(text) {
            let raw = &auto.raw_values[m.pattern().as_usize()];
            let placeholder = &self.by_value[raw];
            out.push_str(&text[last..m.start()]);
            out.push_str(placeholder);
            hits.push(KnownHit {
                start: m.start(),
                end: m.end(),
                replaced_len: placeholder.len(),
                label: self.by_placeholder[placeholder].label.clone(),
                value: raw.clone(),
            });
            last = m.end();
        }
        if hits.is_empty() {
            return None;
        }
        out.push_str(&text[last..]);
        Some((out, hits))
    }

    /// Snapshot of the placeholders the response path may restore.
    pub fn restore_table(&self, policy: RestorePolicy) -> Arc<RestoreTable> {
        let map = self
            .by_placeholder
            .iter()
            .filter(|(_, e)| policy.allows(&e.label, e.own))
            .map(|(p, e)| (p.clone(), e.value.clone()))
            .collect();
        Arc::new(RestoreTable { map })
    }
}

/// A vault value found by the Aho-Corasick pass (offsets into the input).
#[derive(Debug, Clone)]
pub struct KnownHit {
    pub start: usize,
    pub end: usize,
    /// Byte length of the placeholder that replaced `start..end` in the output.
    pub replaced_len: usize,
    pub label: String,
    pub value: String,
}

/// Immutable placeholder → value map used while streaming a response.
#[derive(Debug, Default)]
pub struct RestoreTable {
    map: HashMap<String, String>,
}

impl RestoreTable {
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Replace every known placeholder in `text`. With `json_escape`, the value
    /// is inserted JSON-escaped (the text is a fragment of a JSON string, as in
    /// `input_json_delta.partial_json`). Unknown placeholders stay as they are.
    pub fn restore<'a>(&self, text: &'a str, json_escape_values: bool) -> std::borrow::Cow<'a, str> {
        if self.map.is_empty() || !text.contains(PLACEHOLDER_OPEN) {
            return std::borrow::Cow::Borrowed(text);
        }
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        let mut changed = false;
        while let Some(i) = rest.find(PLACEHOLDER_OPEN) {
            out.push_str(&rest[..i]);
            let tail = &rest[i..];
            let close = tail.find(PLACEHOLDER_CLOSE);
            match close {
                Some(c) if c + PLACEHOLDER_CLOSE.len_utf8() <= MAX_PLACEHOLDER_BYTES => {
                    let end = c + PLACEHOLDER_CLOSE.len_utf8();
                    let candidate = &tail[..end];
                    match self.map.get(candidate) {
                        Some(v) => {
                            if json_escape_values {
                                out.push_str(&json_escape(v));
                            } else {
                                out.push_str(v);
                            }
                            changed = true;
                        }
                        None => out.push_str(candidate),
                    }
                    rest = &tail[end..];
                }
                _ => {
                    out.push_str(PLACEHOLDER_OPEN);
                    rest = &tail[PLACEHOLDER_OPEN.len()..];
                }
            }
        }
        out.push_str(rest);
        if changed {
            std::borrow::Cow::Owned(out)
        } else {
            std::borrow::Cow::Borrowed(text)
        }
    }
}

/// JSON string escaping WITHOUT the surrounding quotes.
pub fn json_escape(s: &str) -> String {
    let quoted = serde_json::to_string(s).expect("string serializes");
    quoted[1..quoted.len() - 1].to_string()
}

/// Length of the suffix of `text` that could be the start of a placeholder
/// still being streamed (so must be held back). 0 when nothing to hold.
pub fn holdback_len(text: &str) -> usize {
    let Some(i) = text.rfind('⟦') else {
        return 0;
    };
    let tail = &text[i..];
    if tail.contains(PLACEHOLDER_CLOSE) || tail.len() >= MAX_PLACEHOLDER_BYTES {
        return 0;
    }
    if PLACEHOLDER_OPEN.starts_with(tail) {
        return tail.len();
    }
    let Some(rest) = tail.strip_prefix(PLACEHOLDER_OPEN) else {
        return 0;
    };
    // <LABEL>[:<digits>]
    let (label, counter) = match rest.split_once(':') {
        Some((l, c)) => (l, Some(c)),
        None => (rest, None),
    };
    let label_ok = label.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '.');
    let counter_ok = counter.is_none_or(|c| c.chars().all(|d| d.is_ascii_digit()));
    if label_ok && counter_ok {
        tail.len()
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_value_same_placeholder_numbered_per_label() {
        let mut v = Vault::new();
        let a = v.placeholder_for("ghp_AAAA", "SECRET.ACCESS_TOKEN");
        let b = v.placeholder_for("jane@acme.io", "PII.EMAIL");
        let c = v.placeholder_for("ghp_BBBB", "SECRET.ACCESS_TOKEN");
        assert_eq!(a, "⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
        assert_eq!(b, "⟦BELAY:PII.EMAIL:1⟧");
        assert_eq!(c, "⟦BELAY:SECRET.ACCESS_TOKEN:2⟧");
        // Stable across later calls, even with a different label.
        assert_eq!(v.placeholder_for("ghp_AAAA", "SECRET.API_KEY"), a);
    }

    #[test]
    fn redact_known_is_byte_stable_across_turns() {
        let mut v = Vault::new();
        let p = v.placeholder_for("S3cr3t-P4ss", "SECRET.PASSWORD");
        let turn1 = v.redact_known("use S3cr3t-P4ss now").unwrap().0;
        let turn2 = v.redact_known("use S3cr3t-P4ss now").unwrap().0;
        assert_eq!(turn1, format!("use {p} now"));
        assert_eq!(turn1.as_bytes(), turn2.as_bytes());
        assert!(v.redact_known("nothing here").is_none());
    }

    #[test]
    fn leftmost_longest_wins() {
        let mut v = Vault::new();
        v.placeholder_for("abcdef", "SECRET.PASSWORD");
        let long = v.placeholder_for("abcdefghij", "SECRET.API_KEY");
        let (out, _) = v.redact_known("x abcdefghij y").unwrap();
        assert_eq!(out, format!("x {long} y"));
    }

    #[test]
    fn json_escaped_values_are_found_in_json_text() {
        let mut v = Vault::new();
        let p = v.placeholder_for("pa\"ss\\word1", "SECRET.PASSWORD");
        let args = r#"{"cmd":"login --pw pa\"ss\\word1"}"#;
        let (out, hits) = v.redact_known_json(args).unwrap();
        assert_eq!(out, format!(r#"{{"cmd":"login --pw {p}"}}"#));
        assert_eq!(hits[0].value, "pa\"ss\\word1");
    }

    #[test]
    fn restore_round_trip_and_policy() {
        let mut v = Vault::new();
        let s = v.placeholder_for("ghp_secretvalue", "SECRET.ACCESS_TOKEN");
        let e = v.placeholder_for("jane@acme.io", "PII.EMAIL");
        let text = format!("token {s} mail {e} unknown ⟦BELAY:SECRET.API_KEY:99⟧");
        let secrets = v.restore_table(RestorePolicy::Secrets);
        assert_eq!(
            secrets.restore(&text, false),
            format!("token ghp_secretvalue mail {e} unknown ⟦BELAY:SECRET.API_KEY:99⟧")
        );
        let all = v.restore_table(RestorePolicy::All);
        assert!(all.restore(&text, false).contains("jane@acme.io"));
        assert!(v.restore_table(RestorePolicy::None).is_empty());
    }

    #[test]
    fn owner_identity_is_restored_by_default() {
        let mut v = Vault::new();
        let me = v.placeholder_for_own("Jane Doe", "PII.PERSON_NAME");
        let other = v.placeholder_for("John Roe", "PII.PERSON_NAME");
        let text = format!("ls C:/Users/{me}/proj # {other}");
        let t = v.restore_table(RestorePolicy::Secrets);
        assert_eq!(t.restore(&text, false), format!("ls C:/Users/Jane Doe/proj # {other}"));
        assert!(v.restore_table(RestorePolicy::None).is_empty());
    }

    #[test]
    fn holdback_detects_partial_placeholders() {
        assert_eq!(holdback_len("hello"), 0);
        assert_eq!(holdback_len("hello ⟦"), "⟦".len());
        assert_eq!(holdback_len("hello ⟦BEL"), "⟦BEL".len());
        assert_eq!(holdback_len("x ⟦BELAY:SECRET.API_K"), "⟦BELAY:SECRET.API_K".len());
        assert_eq!(holdback_len("x ⟦BELAY:SECRET.API_KEY:1"), "⟦BELAY:SECRET.API_KEY:1".len());
        assert_eq!(holdback_len("x ⟦BELAY:SECRET.API_KEY:1⟧ y"), 0);
        assert_eq!(holdback_len("x ⟦not a placeholder"), 0);
        assert_eq!(holdback_len("x ⟦BELAY:lower"), 0);
    }
}
