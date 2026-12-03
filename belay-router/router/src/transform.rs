//! Request-side inspection: walk an Anthropic Messages or OpenAI Responses
//! body, classify each text-bearing block, and rewrite sensitive spans to
//! vault placeholders.
//!
//! What is never touched (ROUTER_CONTRACT §3.1): `thinking` /
//! `redacted_thinking` blocks and signatures, `tools`, the Claude Code system
//! attribution block (`system[0]` starting with the attribution prefix),
//! `reasoning` items / `encrypted_content`, and every field that is not a text
//! leaf. Only the specific string values are replaced, so `cache_control`,
//! block order and block form (array vs string) survive.
//!
//! Byte stability: a user-side block is keyed by `sha256(kind || tool || text)`; the
//! first time it is seen its output is computed and cached, and every later
//! turn returns the cached output verbatim, so earlier turns re-serialize to
//! the same bytes. Assistant-side text is never classified (the upstream
//! wrote it); it only gets the vault pass, which turns values the router
//! restored into the stream back into the placeholders the upstream emitted.
//!
//! Blocks are withheld afterwards: the request that brings a blocked block in
//! is blocked, but the block stays in the agent's history, which the agent
//! sends again with every later request. On those requests the block is
//! withheld instead: its text is replaced by a notice naming what was found
//! (never the values) and the rest of the request goes out, so one blocked
//! read does not end the session. A blocked block's values never enter the
//! vault (otherwise a later request would replace them before classification
//! and go out). Private keys are the exception to the classifier's Block: they
//! are redacted like other secrets, and the block is decided on its text with
//! the keys replaced.
//!
//! Images: the classifier reads text, so an image is read with a local OCR
//! engine first and the text it holds is classified as kind `image_ocr`. An
//! image with nothing sensitive goes out unchanged. One with sensitive text is
//! not sent: its block is replaced by a text block holding the text Belay
//! read, with the sensitive values replaced by placeholders. An image that
//! cannot be read (no OCR engine, an unsupported file, an image given as a URL
//! or file id) cannot be inspected, so when enforcing it is not sent either:
//! its block is replaced by a notice. What an image held is kept per session,
//! so OCR runs once per image and later turns send the same bytes.

use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Instant;

use belay_classifier::labels::SECRET_PRIVATE_KEY;
use belay_classifier::{ClassifyRequest, Classifier, Decision, Kind, Ocr, Profile};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::vault::{Vault, PLACEHOLDER_CLOSE, PLACEHOLDER_OPEN};

/// Per-session verdict cache bound; the cache is cleared when exceeded
/// (cheap, and only costs re-classification of the live history once).
const MAX_CACHE_ENTRIES: usize = 100_000;
/// Findings kept per audit row.
const MAX_FINDINGS: usize = 256;
/// Audit reason for a block whose private keys were redacted instead of blocked.
const PRIVATE_KEY_REDACTED: &str = "private key material (redacted)";
/// Largest image (decoded bytes) handed to the OCR engine; a larger one cannot be inspected.
const MAX_IMAGE_BYTES: usize = 20 * 1024 * 1024;
/// What the upstream gets, followed by the redacted text, in place of an image with sensitive text.
const IMAGE_REDACTED_NOTICE: &str = "[Belay did not send this image because it contains sensitive data. \
This is the text Belay read from it, with the sensitive values replaced by placeholders:]";

/// What an image held, kept per session by a hash of its encoded bytes.
#[derive(Clone)]
enum ImageRead {
    /// The text the OCR engine read (empty: no legible text).
    Text(String),
    /// It could not be read, and why.
    Unreadable(String),
}

/// Where an image block's pixels are.
pub enum ImageSrc<'s> {
    /// In the request, base64-encoded.
    Base64 { media_type: &'s str, data: &'s str },
    /// Not in the request (a URL, a file id) or not understood: why it cannot be inspected.
    Other(&'static str),
}

/// What the upstream gets in place of an image that could not be inspected.
fn image_unreadable_notice(why: &str) -> String {
    format!("[Belay did not send this image: it could not be inspected ({why}).]")
}

#[derive(Clone)]
struct Cached {
    output: Option<String>,
    decision: Decision,
    reasons: Vec<String>,
    /// What the block held (at most `MAX_FINDINGS`), replayed into the audit row of every request
    /// that sends the block again, with `found` the uncapped count.
    findings: Vec<BlockFinding>,
    found: usize,
}

/// One finding in a block, without its location in the request (a block keeps its cache entry
/// when it moves, e.g. `messages[2]` on one turn is still `messages[2]` on the next but a
/// re-sent tool result may not be). Offsets are bytes into the block's original text. Carries
/// the value's HMAC, never the value.
#[derive(Clone)]
struct BlockFinding {
    label: String,
    start: usize,
    end: usize,
    source: &'static str,
    value_hmac: String,
}

impl BlockFinding {
    fn json(&self, at: &str) -> Value {
        json!({
            "at": at,
            "label": self.label,
            "start": self.start,
            "end": self.end,
            "source": self.source,
            "value_hmac": self.value_hmac,
        })
    }
}

/// Maps byte offsets in the vault-substituted text back to the original text. `moves` holds,
/// per vault replacement in order, (end in the substituted text, end in the original text).
/// Only valid for offsets outside the placeholders the vault inserted, which is where the
/// classifier's spans are kept.
fn to_original(p: usize, moves: &[(usize, usize)]) -> usize {
    match moves.iter().rev().find(|(pre_end, _)| *pre_end <= p) {
        Some((pre_end, orig_end)) => p - pre_end + orig_end,
        None => p,
    }
}

/// Router state for one agent session.
pub struct Session {
    pub vault: Vault,
    cache: HashMap<[u8; 32], Cached>,
    /// Blocks this session blocked, by the same key as `cache`: withheld on every later request
    /// that sends them again. Kept apart from `cache` so `clear_block_cache` does not lift it.
    withheld: HashMap<[u8; 32], Cached>,
    /// What each image seen this session held, so OCR runs once per image.
    images: HashMap<[u8; 32], ImageRead>,
    pub last_used: Instant,
}

impl Default for Session {
    fn default() -> Self {
        Session { vault: Vault::new(), cache: HashMap::new(), withheld: HashMap::new(), images: HashMap::new(), last_used: Instant::now() }
    }
}

/// The audit reason for a block withheld because it was blocked earlier in the session.
fn withheld_reason(reasons: &[String]) -> String {
    format!("withheld content blocked earlier in this session ({})", reasons.join("; "))
}

/// What the upstream gets in place of a withheld block. Names what was found, never the values.
fn withheld_notice(reasons: &[String]) -> String {
    format!(
        "[Belay withheld this content: it was blocked earlier in this session ({}). \
         It was not sent. The user can see what was found in Belay's activity log.]",
        reasons.join("; ")
    )
}

impl Session {
    pub fn new() -> Session {
        Session::default()
    }

    /// Forget every block's cached output (the vault is kept). Used only by
    /// the `block_cache = false` ablation.
    pub fn clear_block_cache(&mut self) {
        self.cache.clear();
    }
}

/// Accumulated result of inspecting one request.
#[derive(Debug, Default)]
pub struct Outcome {
    pub decision: Option<Decision>,
    pub reasons: Vec<String>,
    pub findings: Vec<Value>,
    pub findings_total: usize,
    /// What blocks answered from the session cache held: found on an earlier request (or earlier
    /// in this one), so not new, but the decision those blocks raised rests on them.
    pub cached_findings: Vec<Value>,
    pub cached_findings_total: usize,
    pub uninspected: Vec<String>,
    /// Images whose text was inspected: read with OCR on this request or, for an image seen
    /// before in the session, on an earlier one. Their text counts in the block numbers below.
    pub images_read: usize,
    /// Images not sent because they could not be inspected.
    pub images_withheld: usize,
    pub blocks_classified: usize,
    pub blocks_cached: usize,
    pub classifier_errors: Vec<String>,
    pub classifier_model: Option<String>,
    pub modified: bool,
}

impl Outcome {
    pub fn decision(&self) -> Decision {
        self.decision.unwrap_or(Decision::Allow)
    }

    fn raise(&mut self, d: Decision, reasons: &[String]) {
        self.decision = Some(self.decision().max(d));
        if d != Decision::Allow {
            for r in reasons {
                if !self.reasons.contains(r) {
                    self.reasons.push(r.clone());
                }
            }
        }
    }
}

/// Tool names by call id, collected from the assistant's tool calls while a request is walked, so
/// each tool result is classified with the name of the tool that produced it (tool-scoped rules:
/// lone names in web-reading tools' output are not sensitive). A result whose call is not in the
/// request is classified without a name.
#[derive(Default)]
pub struct ToolCalls {
    names: HashMap<String, String>,
    current: Option<String>,
}

impl ToolCalls {
    /// Name the tool whose output is classified next (the hook endpoint knows it directly).
    pub fn set_current(&mut self, name: Option<String>) {
        self.current = name;
    }

    fn record(&mut self, call: &Value, id_key: &str, name: Option<&str>) {
        let id = call.get(id_key).and_then(Value::as_str);
        let name = name.or_else(|| call.get("name").and_then(Value::as_str));
        if let (Some(id), Some(name)) = (id, name) {
            self.names.insert(id.to_string(), name.to_string());
        }
    }

    fn name_of(&self, result: &Value, id_key: &str) -> Option<String> {
        result.get(id_key).and_then(Value::as_str).and_then(|id| self.names.get(id)).cloned()
    }
}

pub struct Ctx<'a> {
    pub classifier: &'a dyn Classifier,
    pub session: &'a mut Session,
    pub agent: &'a str,
    pub session_id: &'a str,
    pub profile: Profile,
    pub hmac_key: &'a [u8; 32],
    /// The OCR engine images are read with; `None`: images cannot be inspected.
    pub ocr: Option<&'a dyn Ocr>,
    pub out: Outcome,
    pub tools: ToolCalls,
}

/// HMAC-SHA256 of a sensitive value under the install's local key, truncated
/// to 128 bits. Lets the audit log correlate repeats of the same value
/// without ever storing it.
pub fn value_hmac(key: &[u8; 32], value: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    mac.update(value.as_bytes());
    let tag = mac.finalize().into_bytes();
    tag[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn kind_tag(kind: Kind) -> &'static str {
    match kind {
        Kind::File => "file",
        Kind::ToolOutput => "tool_output",
        Kind::Prompt => "prompt",
        Kind::Diff => "diff",
        Kind::Log => "log",
        Kind::RequestBlock => "request_block",
        Kind::ImageOcr => "image_ocr",
    }
}

/// Byte ranges of placeholders already present in `text`.
pub(crate) fn placeholder_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find(PLACEHOLDER_OPEN) {
        let s = from + i;
        match text[s..].find(PLACEHOLDER_CLOSE) {
            Some(c) => {
                let e = s + c + PLACEHOLDER_CLOSE.len_utf8();
                out.push((s, e));
                from = e;
            }
            None => break,
        }
    }
    out
}

impl<'a> Ctx<'a> {
    fn block_finding(&self, label: &str, start: usize, end: usize, value: &str, source: &'static str) -> BlockFinding {
        BlockFinding { label: label.to_string(), start, end, source, value_hmac: value_hmac(self.hmac_key, value) }
    }

    fn push_finding(&mut self, at: &str, f: &BlockFinding) {
        self.out.findings_total += 1;
        if self.out.findings.len() < MAX_FINDINGS {
            self.out.findings.push(f.json(at));
        }
    }

    fn finding(&mut self, at: &str, label: &str, start: usize, end: usize, value: &str, source: &'static str) {
        let f = self.block_finding(label, start, end, value, source);
        self.push_finding(at, &f);
    }

    /// The session cache key of a user-side block.
    fn block_key(&self, text: &str, kind: Kind) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(kind_tag(kind).as_bytes());
        h.update([0u8]);
        h.update(self.tools.current.as_deref().unwrap_or("").as_bytes());
        h.update([0u8]);
        h.update(text.as_bytes());
        h.finalize().into()
    }

    /// Read an image with the OCR engine. Never fails: an image that cannot be read is
    /// [`ImageRead::Unreadable`].
    fn read_image(&self, data: &str) -> ImageRead {
        use base64::Engine;
        let Some(ocr) = self.ocr else {
            return ImageRead::Unreadable("no OCR engine is installed".to_string());
        };
        if data.len() / 4 * 3 > MAX_IMAGE_BYTES {
            return ImageRead::Unreadable(format!("it is larger than {} MB", MAX_IMAGE_BYTES / (1024 * 1024)));
        }
        let bytes = match base64::engine::general_purpose::STANDARD.decode(data.trim()) {
            Ok(b) => b,
            Err(_) => return ImageRead::Unreadable("its data is not valid base64".to_string()),
        };
        match ocr.read(&bytes) {
            Ok(text) => ImageRead::Text(text),
            Err(e) => ImageRead::Unreadable(e.to_string()),
        }
    }

    /// Inspect one user-side image. Returns the text to send in its place, or `None` when the
    /// image goes out unchanged (nothing sensitive in it, the request is blocked anyway, or the
    /// router is only observing).
    pub fn image(&mut self, src: ImageSrc, at: &str) -> Option<String> {
        let read = match src {
            ImageSrc::Other(why) => ImageRead::Unreadable(why.to_string()),
            ImageSrc::Base64 { media_type, data } => {
                let mut h = Sha256::new();
                h.update(b"image\0");
                h.update(media_type.as_bytes());
                h.update([0u8]);
                h.update(data.as_bytes());
                let key: [u8; 32] = h.finalize().into();
                match self.session.images.get(&key) {
                    Some(r) => r.clone(),
                    None => {
                        let r = self.read_image(data);
                        if self.session.images.len() >= MAX_CACHE_ENTRIES {
                            self.session.images.clear();
                        }
                        self.session.images.insert(key, r.clone());
                        r
                    }
                }
            }
        };
        match read {
            ImageRead::Text(text) => {
                self.out.images_read += 1;
                if text.trim().is_empty() {
                    return None;
                }
                let withheld = self.session.withheld.contains_key(&self.block_key(&text, Kind::ImageOcr));
                let out = self.user_text(&text, Kind::ImageOcr, at)?;
                // A withheld block's replacement is already a notice; a redacted one is the text read.
                Some(if withheld { out } else { format!("{IMAGE_REDACTED_NOTICE}\n{out}") })
            }
            ImageRead::Unreadable(why) => {
                if self.profile == Profile::Observe {
                    self.uninspected(at, "image");
                    return None;
                }
                // Fail closed, like a classifier error: what cannot be inspected is not sent.
                self.out.images_withheld += 1;
                self.out.raise(Decision::Redact, &[format!("image withheld: it could not be inspected ({why})")]);
                self.out.modified = true;
                Some(image_unreadable_notice(&why))
            }
        }
    }

    /// Classify and redact one user-side text block. Returns the replacement
    /// text, or `None` when the block goes out unchanged.
    pub fn user_text(&mut self, text: &str, kind: Kind, at: &str) -> Option<String> {
        if text.is_empty() {
            return None;
        }
        let key = self.block_key(text, kind);

        // Blocked on an earlier request: withhold it and let the rest of this request go.
        if let Some(w) = self.session.withheld.get(&key).cloned() {
            self.out.blocks_cached += 1;
            self.out.raise(Decision::Redact, &[withheld_reason(&w.reasons)]);
            self.out.modified = true;
            self.out.cached_findings_total += w.found;
            for f in &w.findings {
                if self.out.cached_findings.len() >= MAX_FINDINGS {
                    break;
                }
                self.out.cached_findings.push(f.json(at));
            }
            return Some(withheld_notice(&w.reasons));
        }

        if let Some(c) = self.session.cache.get(&key).cloned() {
            self.out.blocks_cached += 1;
            self.out.raise(c.decision, &c.reasons);
            if c.output.is_some() {
                self.out.modified = true;
            }
            self.out.cached_findings_total += c.found;
            for f in &c.findings {
                if self.out.cached_findings.len() >= MAX_FINDINGS {
                    break;
                }
                self.out.cached_findings.push(f.json(at));
            }
            return c.output;
        }
        self.out.blocks_classified += 1;
        let mut found: Vec<BlockFinding> = Vec::new();

        // 1. Vault pass: values already redacted this session map back to
        //    their existing placeholders. `moves` lets classifier offsets in
        //    the substituted text be reported against the original.
        let mut moves: Vec<(usize, usize)> = Vec::new();
        let pre: Cow<str> = match self.session.vault.redact_known(text) {
            Some((s, hits)) => {
                let mut pre_end = 0usize;
                let mut orig_end = 0usize;
                for hit in hits {
                    pre_end += hit.start - orig_end + hit.replaced_len;
                    orig_end = hit.end;
                    moves.push((pre_end, orig_end));
                    let f = self.block_finding(&hit.label, hit.start, hit.end, &hit.value, "vault");
                    self.push_finding(at, &f);
                    found.push(f);
                }
                Cow::Owned(s)
            }
            None => Cow::Borrowed(text),
        };

        // 2. Classify the residual.
        let verdict = self.classifier.classify(&ClassifyRequest {
            content: &pre,
            kind,
            path: None,
            tool: self.tools.current.as_deref(),
            agent: self.agent,
            session: self.session_id,
            profile: self.profile,
        });
        let verdict = match verdict {
            Ok(v) => v,
            Err(e) => {
                // Fail closed unless observing; never cache a failure.
                let reason = format!("classifier error: {e}");
                self.out.classifier_errors.push(reason.clone());
                if self.profile != Profile::Observe {
                    self.out.raise(Decision::Block, &[reason]);
                }
                return None;
            }
        };
        self.out.classifier_model.get_or_insert_with(|| verdict.model.clone());

        // 3. Replace each span (outside existing placeholders) with its
        //    vault placeholder, right to left so offsets stay valid.
        let protected = placeholder_ranges(&pre);
        let spans: Vec<_> = verdict
            .spans
            .iter()
            .filter(|s| s.start < s.end && s.end <= pre.len())
            .filter(|s| !protected.iter().any(|(ps, pe)| s.start < *pe && *ps < s.end))
            .collect();
        let mut output = pre.to_string();
        let mut minted: Vec<String> = Vec::new();
        for s in spans.iter().rev() {
            let value = &pre[s.start..s.end];
            if !self.session.vault.contains(value) {
                minted.push(value.to_string());
            }
            let placeholder = if s.source == belay_classifier::SpanSource::Identity {
                self.session.vault.placeholder_for_own(value, &s.label)
            } else {
                self.session.vault.placeholder_for(value, &s.label)
            };
            output.replace_range(s.start..s.end, &placeholder);
        }
        for s in &spans {
            let f = self.block_finding(&s.label, to_original(s.start, &moves), to_original(s.end, &moves), &pre[s.start..s.end], "classifier");
            self.push_finding(at, &f);
            found.push(f);
        }

        let mut decision = verdict.decision;
        let mut reasons = verdict.reasons.clone();
        let mut cacheable = true;
        if decision == Decision::Block && spans.iter().any(|s| s.label == SECRET_PRIVATE_KEY) {
            // Private keys are redacted, not blocked (README, "Belay Router"): a key stays in the
            // agent's history, so a Block would end the session. Decide on the text as it leaves
            // with its keys replaced; anything else that blocks still blocks.
            let mut keyless = pre.to_string();
            for s in spans.iter().rev().filter(|s| s.label == SECRET_PRIVATE_KEY) {
                let placeholder = self.session.vault.placeholder_for(&pre[s.start..s.end], &s.label);
                keyless.replace_range(s.start..s.end, &placeholder);
            }
            let recheck = self.classifier.classify(&ClassifyRequest {
                content: &keyless,
                kind,
                path: None,
                tool: self.tools.current.as_deref(),
                agent: self.agent,
                session: self.session_id,
                profile: self.profile,
            });
            match recheck {
                Ok(v) if v.decision != Decision::Block => {
                    decision = v.decision.max(Decision::Redact);
                    reasons = std::iter::once(PRIVATE_KEY_REDACTED.to_string()).chain(v.reasons).collect();
                }
                Ok(_) => {}
                // Keep the Block (fail closed), but as with any classifier failure do not cache
                // it: the next request decides again.
                Err(e) => {
                    self.out.classifier_errors.push(format!("classifier error: {e}"));
                    cacheable = false;
                }
            }
        }
        if decision == Decision::Redact && spans.is_empty() {
            decision = Decision::Allow;
        }
        let mut output = (output != text).then_some(output);
        if decision == Decision::Block {
            // A blocked block's text never leaves, so its values must not enter the vault: the
            // next request would replace them before classification and go out instead.
            self.session.vault.forget_latest(&minted);
            output = None;
        } else if output.is_some() {
            decision = decision.max(Decision::Redact);
            self.out.modified = true;
        }
        if decision == Decision::Redact && reasons.is_empty() {
            reasons = vec!["previously redacted values".to_string()];
        }
        self.out.raise(decision, &reasons);

        if !cacheable {
            return output;
        }
        if self.session.cache.len() >= MAX_CACHE_ENTRIES {
            self.session.cache.clear();
        }
        let n = found.len();
        found.truncate(MAX_FINDINGS);
        let cached = Cached { output: output.clone(), decision, reasons, findings: found, found: n };
        if decision == Decision::Block {
            if self.session.withheld.len() >= MAX_CACHE_ENTRIES {
                self.session.withheld.clear();
            }
            self.session.withheld.insert(key, cached.clone());
        }
        self.session.cache.insert(key, cached);
        output
    }

    /// Assistant-authored text: vault pass only (no classification).
    pub fn assistant_text(&mut self, text: &str, at: &str) -> Option<String> {
        let (out, hits) = self.session.vault.redact_known(text)?;
        for hit in &hits {
            self.finding(at, &hit.label, hit.start, hit.end, &hit.value, "vault");
        }
        self.out.raise(Decision::Redact, &["re-redacted restored values".to_string()]);
        self.out.modified = true;
        Some(out)
    }

    /// Assistant-authored JSON text (Codex `function_call.arguments`).
    pub fn assistant_json_text(&mut self, text: &str, at: &str) -> Option<String> {
        let (out, hits) = self.session.vault.redact_known_json(text)?;
        for hit in &hits {
            self.finding(at, &hit.label, hit.start, hit.end, &hit.value, "vault");
        }
        self.out.raise(Decision::Redact, &["re-redacted restored values".to_string()]);
        self.out.modified = true;
        Some(out)
    }

    fn uninspected(&mut self, at: &str, what: &str) {
        if self.out.uninspected.len() < MAX_FINDINGS {
            self.out.uninspected.push(format!("{at}:{what}"));
        }
    }
}

fn rewrite_str(obj: &mut Value, key: &str, f: impl FnOnce(&str) -> Option<String>) {
    if let Some(Value::String(s)) = obj.get_mut(key) {
        if let Some(n) = f(s) {
            *s = n;
        }
    }
}

fn block_type(v: &Value) -> &str {
    v.get("type").and_then(Value::as_str).unwrap_or("")
}

/// Keys whose string values are identifiers/encodings, never prose.
const PROTECTED_KEYS: &[&str] = &[
    "type", "id", "tool_use_id", "call_id", "name", "cache_control", "signature", "data",
    "media_type", "encrypted_content", "role", "status",
];

/// Unknown user-side block: redact every free-text string leaf in place.
fn generic_user_leaves(ctx: &mut Ctx, v: &mut Value, at: &str) {
    if block_type(v) == "image" {
        return anthropic_image(ctx, v, at);
    }
    match v {
        Value::String(s) => {
            if let Some(n) = ctx.user_text(s, Kind::RequestBlock, at) {
                *s = n;
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                generic_user_leaves(ctx, item, &format!("{at}[{i}]"));
            }
        }
        Value::Object(map) => {
            if matches!(
                map.get("type").and_then(Value::as_str),
                Some("thinking" | "redacted_thinking" | "reasoning")
            ) {
                return;
            }
            for (k, val) in map.iter_mut() {
                if !PROTECTED_KEYS.contains(&k.as_str()) {
                    generic_user_leaves(ctx, val, &format!("{at}.{k}"));
                }
            }
        }
        _ => {}
    }
}

/// Assistant-authored JSON value (Anthropic `tool_use.input`): vault pass on
/// every string leaf.
fn assistant_leaves(ctx: &mut Ctx, v: &mut Value, at: &str) {
    match v {
        Value::String(s) => {
            if let Some(n) = ctx.assistant_text(s, at) {
                *s = n;
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                assistant_leaves(ctx, item, &format!("{at}[{i}]"));
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                assistant_leaves(ctx, val, &format!("{at}.{k}"));
            }
        }
        _ => {}
    }
}

// ─── Anthropic Messages ──────────────────────────────────────────────────────

/// Inspect `/v1/messages` and `/v1/messages/count_tokens` bodies in place.
pub fn anthropic(ctx: &mut Ctx, body: &mut Value, attribution_prefix: &str) {
    if let Some(system) = body.get_mut("system") {
        match system {
            Value::String(s) => {
                if let Some(n) = ctx.user_text(s, Kind::RequestBlock, "system") {
                    *s = n;
                }
            }
            Value::Array(blocks) => {
                for (i, b) in blocks.iter_mut().enumerate() {
                    let at = format!("system[{i}]");
                    if block_type(b) != "text" {
                        ctx.uninspected(&at, block_type(b));
                        continue;
                    }
                    let is_attribution = i == 0
                        && !attribution_prefix.is_empty()
                        && b.get("text").and_then(Value::as_str).is_some_and(|t| t.starts_with(attribution_prefix));
                    if is_attribution {
                        continue;
                    }
                    rewrite_str(b, "text", |t| ctx.user_text(t, Kind::RequestBlock, &at));
                }
            }
            _ => {}
        }
    }

    let Some(Value::Array(messages)) = body.get_mut("messages") else { return };
    for (i, m) in messages.iter_mut().enumerate() {
        let role = m.get("role").and_then(Value::as_str).unwrap_or("user").to_string();
        let assistant = role == "assistant";
        let text_kind = if role == "system" { Kind::RequestBlock } else { Kind::Prompt };
        let at = format!("messages[{i}].content");
        let Some(content) = m.get_mut("content") else { continue };
        match content {
            Value::String(s) => {
                let n = if assistant { ctx.assistant_text(s, &at) } else { ctx.user_text(s, text_kind, &at) };
                if let Some(n) = n {
                    *s = n;
                }
            }
            Value::Array(blocks) => {
                for (j, b) in blocks.iter_mut().enumerate() {
                    let at = format!("{at}[{j}]");
                    if assistant {
                        anthropic_assistant_block(ctx, b, &at);
                    } else {
                        anthropic_user_block(ctx, b, &at, text_kind);
                    }
                }
            }
            _ => {}
        }
    }
}

fn anthropic_assistant_block(ctx: &mut Ctx, b: &mut Value, at: &str) {
    match block_type(b) {
        "text" => rewrite_str(b, "text", |t| ctx.assistant_text(t, at)),
        "tool_use" | "server_tool_use" | "mcp_tool_use" => {
            ctx.tools.record(b, "id", None);
            if let Some(input) = b.get_mut("input") {
                assistant_leaves(ctx, input, &format!("{at}.input"));
            }
        }
        // thinking / redacted_thinking / server tool blocks: never touched.
        _ => {}
    }
}

fn anthropic_user_block(ctx: &mut Ctx, b: &mut Value, at: &str, text_kind: Kind) {
    match block_type(b) {
        "text" => rewrite_str(b, "text", |t| ctx.user_text(t, text_kind, at)),
        "tool_result" => {
            let at = format!("{at}.content");
            let name = ctx.tools.name_of(b, "tool_use_id");
            let outer = std::mem::replace(&mut ctx.tools.current, name);
            match b.get_mut("content") {
                Some(Value::String(s)) => {
                    if let Some(n) = ctx.user_text(s, Kind::ToolOutput, &at) {
                        *s = n;
                    }
                }
                Some(Value::Array(parts)) => {
                    for (k, p) in parts.iter_mut().enumerate() {
                        let at = format!("{at}[{k}]");
                        match block_type(p) {
                            "text" => rewrite_str(p, "text", |t| ctx.user_text(t, Kind::ToolOutput, &at)),
                            "image" => anthropic_image(ctx, p, &at),
                            "document" | "search_result" => anthropic_user_block(ctx, p, &at, Kind::ToolOutput),
                            _ => generic_user_leaves(ctx, p, &at),
                        }
                    }
                }
                _ => {}
            }
            ctx.tools.current = outer;
        }
        "document" => {
            let source_type = b.pointer("/source/type").and_then(Value::as_str).unwrap_or("").to_string();
            match source_type.as_str() {
                "text" => {
                    if let Some(src) = b.get_mut("source") {
                        rewrite_str(src, "data", |t| ctx.user_text(t, Kind::File, &format!("{at}.source.data")));
                    }
                }
                "content" => {
                    if let Some(Value::Array(parts)) = b.pointer_mut("/source/content") {
                        for (k, p) in parts.iter_mut().enumerate() {
                            let at = format!("{at}.source.content[{k}]");
                            match block_type(p) {
                                "text" => rewrite_str(p, "text", |t| ctx.user_text(t, Kind::File, &at)),
                                "image" => anthropic_image(ctx, p, &at),
                                other => {
                                    let other = other.to_string();
                                    ctx.uninspected(&at, &other)
                                }
                            }
                        }
                    }
                }
                other => ctx.uninspected(at, &format!("document/{other}")),
            }
        }
        "search_result" => {
            if let Some(Value::Array(parts)) = b.get_mut("content") {
                for (k, p) in parts.iter_mut().enumerate() {
                    let at = format!("{at}.content[{k}]");
                    rewrite_str(p, "text", |t| ctx.user_text(t, Kind::ToolOutput, &at));
                }
            }
        }
        "image" => anthropic_image(ctx, b, at),
        "thinking" | "redacted_thinking" => {}
        _ => generic_user_leaves(ctx, b, at),
    }
}

/// Put a text block where `b` was, keeping its `cache_control`.
fn replace_with_text(b: &mut Value, ty: &str, text: String) {
    let cache = b.get("cache_control").cloned();
    let mut n = json!({"type": ty, "text": text});
    if let Some(c) = cache {
        n["cache_control"] = c;
    }
    *b = n;
}

/// An Anthropic `image` block (in a user message, a tool result or a document).
fn anthropic_image(ctx: &mut Ctx, b: &mut Value, at: &str) {
    let replacement = {
        let src = match b.pointer("/source/type").and_then(Value::as_str) {
            Some("base64") => match b.pointer("/source/data").and_then(Value::as_str) {
                Some(data) => ImageSrc::Base64 {
                    media_type: b.pointer("/source/media_type").and_then(Value::as_str).unwrap_or(""),
                    data,
                },
                None => ImageSrc::Other("it has no data"),
            },
            Some("url") => ImageSrc::Other("it is given as a URL, not as data"),
            Some("file") => ImageSrc::Other("it is given as a file id, not as data"),
            _ => ImageSrc::Other("its source type is not known"),
        };
        ctx.image(src, at)
    };
    if let Some(text) = replacement {
        replace_with_text(b, "text", text);
    }
}

/// An OpenAI `input_image` part: `image_url` is a `data:` URL, a web URL, or absent (`file_id`).
fn openai_image(ctx: &mut Ctx, p: &mut Value, at: &str) {
    let replacement = {
        let url = p.get("image_url").and_then(|v| v.as_str().or_else(|| v.get("url").and_then(Value::as_str)));
        let src = match url {
            Some(u) => match u.strip_prefix("data:").and_then(|r| r.split_once(";base64,")) {
                Some((media_type, data)) => ImageSrc::Base64 { media_type, data },
                None => ImageSrc::Other("it is given as a URL, not as data"),
            },
            None => ImageSrc::Other("it is given as a file id, not as data"),
        };
        ctx.image(src, at)
    };
    if let Some(text) = replacement {
        replace_with_text(p, "input_text", text);
    }
}

// ─── OpenAI Responses (Codex) ────────────────────────────────────────────────

/// Inspect a `/responses` body in place.
pub fn openai_responses(ctx: &mut Ctx, body: &mut Value) {
    rewrite_str(body, "instructions", |t| ctx.user_text(t, Kind::RequestBlock, "instructions"));

    match body.get_mut("input") {
        Some(Value::String(s)) => {
            if let Some(n) = ctx.user_text(s, Kind::Prompt, "input") {
                *s = n;
            }
        }
        Some(Value::Array(items)) => {
            for (i, item) in items.iter_mut().enumerate() {
                openai_item(ctx, item, &format!("input[{i}]"));
            }
        }
        _ => {}
    }
}

fn openai_item(ctx: &mut Ctx, item: &mut Value, at: &str) {
    let ty = match item.get("type").and_then(Value::as_str) {
        Some(t) => t.to_string(),
        None if item.get("role").is_some() => "message".to_string(),
        None => String::new(),
    };
    match ty.as_str() {
        "message" => {
            let role = item.get("role").and_then(Value::as_str).unwrap_or("user").to_string();
            let assistant = role == "assistant";
            let kind = if role == "user" { Kind::Prompt } else { Kind::RequestBlock };
            let at = format!("{at}.content");
            match item.get_mut("content") {
                Some(Value::String(s)) => {
                    let n = if assistant { ctx.assistant_text(s, &at) } else { ctx.user_text(s, kind, &at) };
                    if let Some(n) = n {
                        *s = n;
                    }
                }
                Some(Value::Array(parts)) => {
                    for (k, p) in parts.iter_mut().enumerate() {
                        let at = format!("{at}[{k}]");
                        match block_type(p) {
                            "input_text" | "text" if !assistant => {
                                rewrite_str(p, "text", |t| ctx.user_text(t, kind, &at))
                            }
                            "output_text" | "text" | "input_text" => {
                                rewrite_str(p, "text", |t| ctx.assistant_text(t, &at))
                            }
                            "input_image" if !assistant => openai_image(ctx, p, &at),
                            "refusal" => {}
                            other => ctx.uninspected(&at, other),
                        }
                    }
                }
                _ => {}
            }
        }
        "function_call" => {
            ctx.tools.record(item, "call_id", None);
            rewrite_str(item, "arguments", |t| ctx.assistant_json_text(t, &format!("{at}.arguments")))
        }
        "custom_tool_call" => {
            ctx.tools.record(item, "call_id", None);
            rewrite_str(item, "input", |t| ctx.assistant_text(t, &format!("{at}.input")))
        }
        "function_call_output" | "custom_tool_call_output" | "local_shell_call_output" => {
            let at = format!("{at}.output");
            let name = ctx.tools.name_of(item, "call_id");
            let outer = std::mem::replace(&mut ctx.tools.current, name);
            match item.get_mut("output") {
                Some(Value::String(s)) => {
                    if let Some(n) = ctx.user_text(s, Kind::ToolOutput, &at) {
                        *s = n;
                    }
                }
                Some(Value::Array(parts)) => {
                    for (k, p) in parts.iter_mut().enumerate() {
                        let at = format!("{at}[{k}]");
                        match block_type(p) {
                            "input_text" | "text" | "output_text" => {
                                rewrite_str(p, "text", |t| ctx.user_text(t, Kind::ToolOutput, &at))
                            }
                            "input_image" => openai_image(ctx, p, &at),
                            other => ctx.uninspected(&at, other),
                        }
                    }
                }
                _ => {}
            }
            ctx.tools.current = outer;
        }
        "local_shell_call" => ctx.tools.record(item, "call_id", Some("local_shell")),
        // Model-authored or opaque: never rewritten.
        "reasoning" | "web_search_call" | "compaction" | "item_reference" => {}
        other => ctx.uninspected(at, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use belay_classifier::RuleClassifier;

    // Synthetic key-shaped values below are split with `concat!` so Belay's own
    // content scan of this source does not flag them.
    const GH: &str = concat!("ghp_", "R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo");
    const ATTRIBUTION: &str = "x-anthropic-billing-header";

    fn run(session: &mut Session, body: &mut Value, openai: bool) -> Outcome {
        run_with(session, body, openai, None, Profile::Balanced)
    }

    /// A stand-in OCR engine: an "image" is the UTF-8 text it shows; one starting with `!`
    /// cannot be read. Counts its calls.
    #[derive(Default)]
    struct FakeOcr(std::sync::atomic::AtomicUsize);

    impl FakeOcr {
        fn calls(&self) -> usize {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl Ocr for FakeOcr {
        fn read(&self, image: &[u8]) -> Result<String, belay_classifier::OcrError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let text = String::from_utf8_lossy(image).into_owned();
            match text.strip_prefix('!') {
                Some(why) => Err(belay_classifier::OcrError::Unsupported(why.to_string())),
                None => Ok(text),
            }
        }

        fn engine_id(&self) -> &str {
            "fake-ocr"
        }
    }

    /// An Anthropic image block whose "pixels" are `shows` (see [`FakeOcr`]).
    fn image_of(shows: &str) -> Value {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(shows);
        json!({"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}})
    }

    fn run_with(session: &mut Session, body: &mut Value, openai: bool, ocr: Option<&dyn Ocr>, profile: Profile) -> Outcome {
        let classifier = RuleClassifier::new();
        let key = [7u8; 32];
        let mut ctx = Ctx {
            classifier: &classifier,
            session,
            agent: "claude-code",
            session_id: "s1",
            profile,
            hmac_key: &key,
            ocr,
            out: Outcome::default(),
            tools: Default::default(),
        };
        if openai {
            openai_responses(&mut ctx, body);
        } else {
            anthropic(&mut ctx, body, ATTRIBUTION);
        }
        ctx.out
    }

    fn turn1() -> Value {
        json!({
            "model": "claude-opus-5-5",
            "max_tokens": 1024,
            "system": [
                {"type": "text", "text": format!("{ATTRIBUTION}: cc_version=2.1; token={GH}")},
                {"type": "text", "text": "You are Claude Code.", "cache_control": {"type": "ephemeral"}}
            ],
            "tools": [{"name": "Bash", "description": format!("example {GH}"), "input_schema": {"type": "object"}}],
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": format!("my token is {GH}, deploy please")}]}
            ]
        })
    }

    fn turn2(prev_assistant_text: &str) -> Value {
        let mut b = turn1();
        let msgs = b["messages"].as_array_mut().unwrap();
        msgs.push(json!({"role": "assistant", "content": [
            {"type": "thinking", "thinking": format!("They gave {GH}"), "signature": "EqQBCgIYAhIMsig=="},
            {"type": "text", "text": prev_assistant_text},
            {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {"command": format!("deploy --token {GH}")}}
        ]}));
        msgs.push(json!({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": "deployed OK"}
        ]}));
        b
    }

    #[test]
    fn redacts_user_text_and_leaves_protected_parts_alone() {
        let mut s = Session::new();
        let mut body = turn1();
        let original = body.clone();
        let out = run(&mut s, &mut body, false);
        assert_eq!(out.decision(), Decision::Redact);
        let text = body["messages"][0]["content"][0]["text"].as_str().unwrap();
        assert_eq!(text, "my token is ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧, deploy please");
        // Attribution block and tools are untouched, even though they contain the token.
        assert_eq!(body["system"][0], original["system"][0]);
        assert_eq!(body["tools"], original["tools"]);
        assert_eq!(body["system"][1], original["system"][1]);
        assert_eq!(out.findings.len(), 1);
        let f = &out.findings[0];
        assert_eq!(f["label"], "SECRET.ACCESS_TOKEN");
        assert!(!f.to_string().contains(GH), "audit row must not carry the value");
    }

    #[test]
    fn vault_is_byte_stable_across_turns_and_thinking_is_identical() {
        let mut s = Session::new();
        let mut b1 = turn1();
        run(&mut s, &mut b1, false);
        let turn1_msg0 = serde_json::to_vec(&b1["messages"][0]).unwrap();

        // The router restored the token into the assistant's text and tool
        // input on the way back; the agent now sends that history.
        let mut b2 = turn2(&format!("Deploying with {GH}."));
        let thinking_before = serde_json::to_vec(&b2["messages"][1]["content"][0]).unwrap();
        let out = run(&mut s, &mut b2, false);

        // Earlier message: byte-identical to what went out on turn 1.
        assert_eq!(serde_json::to_vec(&b2["messages"][0]).unwrap(), turn1_msg0);
        // system[1] and messages[0] come from the cache; nothing old is reclassified.
        assert_eq!(out.blocks_cached, 2);
        // Restored values go back to the exact upstream placeholder.
        assert_eq!(b2["messages"][1]["content"][1]["text"], "Deploying with ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧.");
        assert_eq!(
            b2["messages"][1]["content"][2]["input"]["command"],
            "deploy --token ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"
        );
        // Thinking block (text AND signature) is byte-identical, secret and all.
        assert_eq!(serde_json::to_vec(&b2["messages"][1]["content"][0]).unwrap(), thinking_before);

        // Turn 3: the whole turn-2 body re-serializes identically.
        let mut b3 = turn2(&format!("Deploying with {GH}."));
        run(&mut s, &mut b3, false);
        assert_eq!(serde_json::to_vec(&b3).unwrap(), serde_json::to_vec(&b2).unwrap());
    }

    fn user_msg(text: &str) -> Value {
        json!({"messages": [{"role": "user", "content": [{"type": "text", "text": text}]}]})
    }

    #[test]
    fn classifier_finding_offsets_point_into_the_original_text_after_vault_substitution() {
        const GH2: &str = concat!("ghp_", "Q3wE5rT7yU9iO1pA2sD4fG6hJ8kL0zXcVbNm");
        let mut s = Session::new();
        // Turn 1 teaches the vault GH; its placeholder is shorter than GH.
        run(&mut s, &mut user_msg(&format!("first {GH}")), false);
        let text = format!("again {GH} and now {GH2} too");
        let out = run(&mut s, &mut user_msg(&text), false);
        let by_source = |src: &str| out.findings.iter().find(|f| f["source"] == src).unwrap_or_else(|| panic!("no {src} finding in {:?}", out.findings)).clone();
        let v = by_source("vault");
        assert_eq!((v["start"].as_u64().unwrap() as usize, v["end"].as_u64().unwrap() as usize), (6, 6 + GH.len()));
        let c = by_source("classifier");
        let at = text.find(GH2).unwrap();
        assert_eq!(
            (c["start"].as_u64().unwrap() as usize, c["end"].as_u64().unwrap() as usize),
            (at, at + GH2.len()),
            "classifier offsets must be in the text the agent sent, not the vault-substituted text"
        );
    }

    #[test]
    fn cached_blocks_still_report_what_they_held() {
        let mut s = Session::new();
        let first = run(&mut s, &mut user_msg(&format!("my token is {GH}")), false);
        assert_eq!(first.findings.len(), 1);
        assert_eq!(first.cached_findings_total, 0);
        let again = run(&mut s, &mut user_msg(&format!("my token is {GH}")), false);
        assert_eq!(again.blocks_cached, 1);
        assert_eq!(again.decision(), Decision::Redact);
        // Nothing new was found, but the row says what the cached block held.
        assert!(again.findings.is_empty());
        assert_eq!(again.cached_findings_total, 1);
        let f = &again.cached_findings[0];
        assert_eq!(f["label"], "SECRET.ACCESS_TOKEN");
        assert_eq!(f["at"], "messages[0].content[0]");
        assert_eq!((f["start"].as_u64().unwrap(), f["end"].as_u64().unwrap()), (12, 12 + GH.len() as u64));
        assert_eq!(f["value_hmac"], first.findings[0]["value_hmac"]);
        assert!(!f.to_string().contains(GH), "audit row must not carry the value");
    }

    const PEM: &str = concat!(
        "-----BEGIN RSA PRI",
        "VATE KEY-----\nMIIEpAIBAAKCAQEAq8Zr2LmX9vKp4TnW\n-----END RSA PRIVATE KEY-----"
    );

    /// The agent Read a key file; the tool result stays in every later request's history.
    fn read_key_history(key_file: &str) -> Value {
        json!({"messages": [
            {"role": "user", "content": "read the dev cert key"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_k", "name": "Read", "input": {"file_path": "certs/dev/dispatch-dev.key"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_k", "content": [{"type": "text", "text": key_file}]}
            ]}
        ]})
    }

    /// E1 (2026-11-29): one Read of a PEM key ended the session. The Block was cached with the
    /// tool result, so the agent's retries and every later turn were blocked too. A private key is
    /// now redacted like any other secret, the same way on every request, cache or no cache.
    #[test]
    fn a_private_key_in_the_history_does_not_end_the_session() {
        let mut s = Session::new();
        let mut outputs = Vec::new();
        for attempt in 0..3 {
            if attempt == 2 {
                s.cache.clear(); // the per-request ablation: decision must not depend on the cache
            }
            let mut body = read_key_history(&format!("{PEM}\n"));
            let out = run(&mut s, &mut body, false);
            assert_eq!(out.decision(), Decision::Redact, "attempt {attempt}: {:?}", out.reasons);
            let sent = serde_json::to_string(&body).unwrap();
            assert!(!sent.contains("MIIEpAIBAAKCAQEA"), "attempt {attempt}: key material left the machine");
            assert_eq!(body["messages"][2]["content"][0]["content"][0]["text"], "⟦BELAY:SECRET.PRIVATE_KEY:1⟧\n");
            outputs.push(sent);
        }
        assert!(outputs.windows(2).all(|w| w[0] == w[1]), "every attempt must send the same bytes");
    }

    #[test]
    fn a_failed_recheck_blocks_without_caching_the_block() {
        /// Rule verdicts, but fails on text that already holds a placeholder (the re-check).
        struct FailsOnRecheck(RuleClassifier);
        impl Classifier for FailsOnRecheck {
            fn classify(&self, req: &ClassifyRequest) -> Result<belay_classifier::Verdict, belay_classifier::ClassifyError> {
                if req.content.contains(PLACEHOLDER_OPEN) {
                    return Err(belay_classifier::ClassifyError::Internal("boom".into()));
                }
                self.0.classify(req)
            }
        }
        let mut s = Session::new();
        let key = [0u8; 32];
        let classifier = FailsOnRecheck(RuleClassifier::new());
        let mut ctx = Ctx {
            classifier: &classifier,
            session: &mut s,
            agent: "a",
            session_id: "s",
            profile: Profile::Balanced,
            hmac_key: &key,
            ocr: None,
            out: Outcome::default(),
            tools: Default::default(),
        };
        anthropic(&mut ctx, &mut read_key_history(PEM), ATTRIBUTION);
        assert_eq!(ctx.out.decision(), Decision::Block);
        assert_eq!(ctx.out.classifier_errors.len(), 1);
        assert!(s.vault.is_empty());
        // The failure is not remembered: a working classifier redacts the same history.
        let out = run(&mut s, &mut read_key_history(PEM), false);
        assert_eq!(out.decision(), Decision::Redact);
    }

    #[test]
    fn a_truncated_key_is_redacted_to_the_end_of_the_block() {
        let mut s = Session::new();
        let mut body = read_key_history(concat!(
            "-----BEGIN OPENSSH PRI",
            "VATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAE"
        ));
        let out = run(&mut s, &mut body, false);
        assert_eq!(out.decision(), Decision::Redact);
        assert_eq!(body["messages"][2]["content"][0]["content"][0]["text"], "⟦BELAY:SECRET.PRIVATE_KEY:1⟧");
    }

    #[test]
    fn a_private_key_does_not_hide_another_block_reason() {
        let mut s = Session::new();
        let mut body = read_key_history(&format!("{PEM}\npan=4539148803436467 cvv: 123"));
        let out = run(&mut s, &mut body, false);
        assert_eq!(out.decision(), Decision::Block);
        assert!(out.reasons.iter().any(|r| r.contains("security code")), "{:?}", out.reasons);
        assert!(s.vault.is_empty(), "a blocked block's values must not enter the vault");
    }

    /// 2026-11-30: one blocked tool result blocked every later request in the session, "ok"
    /// included, because the agent sends its whole history each time. The request that brings the
    /// content in is blocked; on every later request that block is withheld (its text replaced by
    /// a notice naming what was found, never the values) and the rest of the request goes out.
    #[test]
    fn a_blocked_block_is_withheld_on_later_requests_so_the_session_goes_on() {
        const CARD: &str = "pan=4539148803436467 cvv: 123";
        let with_reply = |reply: &str| {
            let mut body = read_key_history(CARD);
            body["messages"].as_array_mut().unwrap().push(json!({"role": "user", "content": reply}));
            body
        };
        let mut s = Session::new();
        let first = run(&mut s, &mut read_key_history(CARD), false);
        assert_eq!(first.decision(), Decision::Block);

        let mut sent = Vec::new();
        for attempt in 0..3 {
            if attempt == 2 {
                s.cache.clear(); // the per-request ablation: withholding must not depend on the cache
            }
            let mut body = with_reply("ok");
            let out = run(&mut s, &mut body, false);
            assert_eq!(out.decision(), Decision::Redact, "attempt {attempt}: {:?}", out.reasons);
            assert!(out.reasons.iter().any(|r| r.starts_with("withheld")), "attempt {attempt}: {:?}", out.reasons);
            let notice = body["messages"][2]["content"][0]["content"][0]["text"].as_str().unwrap().to_string();
            assert!(notice.starts_with("[Belay withheld this content"), "{notice}");
            assert!(notice.contains("card number with security code"), "the notice names what was found: {notice}");
            assert_eq!(body["messages"][3]["content"], "ok", "the rest of the request goes out unchanged");
            let bytes = serde_json::to_string(&body).unwrap();
            assert!(!bytes.contains("4539148803436467"), "attempt {attempt}: the card left the machine");
            sent.push(bytes);
        }
        assert!(sent.windows(2).all(|w| w[0] == w[1]), "every later request sends the same bytes");
        assert!(s.vault.is_empty(), "a withheld block's values never enter the vault");
    }

    /// Without this, the blocked attempt taught the vault the card and CVV, and the next request
    /// (with the block cache off) replaced them before classification and went out. The first
    /// attempt is blocked; the later ones withhold the block, with or without the cache.
    #[test]
    fn a_blocked_block_never_teaches_the_vault_with_or_without_the_cache() {
        let mut s = Session::new();
        for attempt in 0..3 {
            if attempt == 2 {
                s.cache.clear();
            }
            let mut body = user_msg("pan=4539148803436467 cvv: 123");
            let out = run(&mut s, &mut body, false);
            let expect = if attempt == 0 { Decision::Block } else { Decision::Redact };
            assert_eq!(out.decision(), expect, "attempt {attempt}");
            assert!(s.vault.is_empty(), "attempt {attempt}: a blocked block's values must not enter the vault");
            assert!(!serde_json::to_string(&body).unwrap().contains("4539148803436467") || attempt == 0);
        }
        // Values the session learned before are kept, and a later redaction numbers from where it was.
        run(&mut s, &mut user_msg(&format!("token {GH}")), false);
        run(&mut s, &mut user_msg("pan=4539148803436467 cvv: 123"), false);
        let mut body = user_msg("card 4539 1488 0343 6467");
        run(&mut s, &mut body, false);
        assert_eq!(s.vault.len(), 2);
        assert_eq!(body["messages"][0]["content"][0]["text"], "card ⟦BELAY:FIN.CARD_NUMBER:1⟧");
    }

    #[test]
    fn string_system_and_string_content_keep_their_form() {
        let mut s = Session::new();
        let mut body = json!({"system": format!("key {GH}"), "messages": [{"role": "user", "content": format!("x {GH}")}]});
        run(&mut s, &mut body, false);
        assert!(body["system"].is_string());
        assert!(body["messages"][0]["content"].is_string());
        assert_eq!(body["messages"][0]["content"], "x ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
    }

    #[test]
    fn an_image_with_nothing_sensitive_goes_out_unchanged() {
        let ocr = FakeOcr::default();
        let mut s = Session::new();
        let img = image_of("Q3 roadmap\nship the importer");
        let mut body = json!({"messages": [{"role": "user", "content": [{"type": "text", "text": "what is this?"}, img.clone()]}]});
        let out = run_with(&mut s, &mut body, false, Some(&ocr), Profile::Balanced);
        assert_eq!(body["messages"][0]["content"][1], img);
        assert_eq!(out.decision(), Decision::Allow);
        assert_eq!((out.images_read, out.images_withheld), (1, 0));
        assert!(out.uninspected.is_empty(), "the image was inspected: {:?}", out.uninspected);
    }

    #[test]
    fn an_image_with_sensitive_text_is_replaced_by_the_redacted_text_read_from_it() {
        let ocr = FakeOcr::default();
        let mut s = Session::new();
        let mut img = image_of(&format!("deploy notes\ntoken {GH}"));
        img["cache_control"] = json!({"type": "ephemeral"});
        let new_body = || json!({"messages": [{"role": "user", "content": [img.clone()]}]});

        let mut body = new_body();
        let out = run_with(&mut s, &mut body, false, Some(&ocr), Profile::Balanced);
        assert_eq!(out.decision(), Decision::Redact);
        let block = &body["messages"][0]["content"][0];
        assert_eq!(block["type"], "text", "the image itself is not sent: {block}");
        assert_eq!(block["cache_control"], json!({"type": "ephemeral"}), "cache_control is kept");
        let text = block["text"].as_str().unwrap();
        assert!(text.starts_with("[Belay did not send this image because it contains sensitive data."), "{text}");
        assert!(text.ends_with("deploy notes\ntoken ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"), "{text}");
        assert!(!serde_json::to_string(&body).unwrap().contains(GH));
        assert_eq!(out.findings[0]["at"], "messages[0].content[0]");
        assert_eq!(out.findings[0]["label"], "SECRET.ACCESS_TOKEN");

        // Later turns send the same bytes, and OCR does not run again.
        let mut again = new_body();
        run_with(&mut s, &mut again, false, Some(&ocr), Profile::Balanced);
        assert_eq!(serde_json::to_string(&again).unwrap(), serde_json::to_string(&body).unwrap());
        assert_eq!(ocr.calls(), 1);
    }

    #[test]
    fn an_image_in_a_tool_result_is_inspected_too() {
        let ocr = FakeOcr::default();
        let mut s = Session::new();
        let mut body = json!({"messages": [
            {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {"file_path": "scan.jpg"}}]},
            {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_1", "content": [image_of(&format!("key {GH}"))]}]}
        ]});
        let out = run_with(&mut s, &mut body, false, Some(&ocr), Profile::Balanced);
        assert_eq!(out.decision(), Decision::Redact);
        let part = &body["messages"][1]["content"][0]["content"][0];
        assert_eq!(part["type"], "text");
        assert!(part["text"].as_str().unwrap().ends_with("key ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"), "{part}");
        assert_eq!(out.findings[0]["at"], "messages[1].content[0].content[0]");
    }

    #[test]
    fn an_image_whose_text_blocks_is_blocked_then_withheld() {
        let ocr = FakeOcr::default();
        let mut s = Session::new();
        let new_body = |reply: Option<&str>| {
            let mut content = vec![image_of("pan=4539148803436467 cvv: 123")];
            content.extend(reply.map(|r| json!({"type": "text", "text": r})));
            json!({"messages": [{"role": "user", "content": content}]})
        };
        let first = run_with(&mut s, &mut new_body(None), false, Some(&ocr), Profile::Balanced);
        assert_eq!(first.decision(), Decision::Block);

        let mut body = new_body(Some("ok"));
        let out = run_with(&mut s, &mut body, false, Some(&ocr), Profile::Balanced);
        assert_eq!(out.decision(), Decision::Redact, "{:?}", out.reasons);
        let block = &body["messages"][0]["content"][0];
        assert_eq!(block["type"], "text");
        let notice = block["text"].as_str().unwrap();
        assert!(notice.starts_with("[Belay withheld this content"), "{notice}");
        assert!(!serde_json::to_string(&body).unwrap().contains("4539148803436467"));
        assert_eq!(body["messages"][0]["content"][1]["text"], "ok");
        assert_eq!(ocr.calls(), 1);
    }

    #[test]
    fn an_image_that_cannot_be_inspected_is_not_sent() {
        let ocr = FakeOcr::default();
        let unreadable = image_of("!truncated file");
        let by_url = json!({"type": "image", "source": {"type": "url", "url": "https://example.invalid/a.png"}});
        for (name, img, engine, why) in [
            ("OCR fails", unreadable.clone(), Some(&ocr as &dyn Ocr), "unsupported image: truncated file"),
            ("no OCR engine", image_of("anything"), None, "no OCR engine is installed"),
            ("a URL", by_url, Some(&ocr as &dyn Ocr), "it is given as a URL, not as data"),
        ] {
            let mut s = Session::new();
            let mut body = json!({"messages": [{"role": "user", "content": [img, {"type": "text", "text": "what is this?"}]}]});
            let out = run_with(&mut s, &mut body, false, engine, Profile::Balanced);
            assert_eq!(out.decision(), Decision::Redact, "{name}");
            assert_eq!((out.images_read, out.images_withheld), (0, 1), "{name}");
            assert_eq!(out.reasons, vec![format!("image withheld: it could not be inspected ({why})")], "{name}");
            assert_eq!(
                body["messages"][0]["content"][0],
                json!({"type": "text", "text": format!("[Belay did not send this image: it could not be inspected ({why}).]")}),
                "{name}"
            );
            assert_eq!(body["messages"][0]["content"][1]["text"], "what is this?", "{name}: the rest goes out");
        }
    }

    #[test]
    fn observing_leaves_an_uninspectable_image_alone_and_reports_it() {
        let mut s = Session::new();
        let img = image_of("anything");
        let mut body = json!({"messages": [{"role": "user", "content": [img.clone()]}]});
        let out = run_with(&mut s, &mut body, false, None, Profile::Observe);
        assert_eq!(body["messages"][0]["content"][0], img);
        assert_eq!(out.decision(), Decision::Allow);
        assert_eq!(out.uninspected, vec!["messages[0].content[0]:image"]);
    }

    #[test]
    fn openai_input_images_are_inspected() {
        use base64::Engine;
        let ocr = FakeOcr::default();
        let mut s = Session::new();
        let data = base64::engine::general_purpose::STANDARD.encode(format!("token {GH}"));
        let mut body = json!({"input": [{"type": "message", "role": "user", "content": [
            {"type": "input_text", "text": "read this"},
            {"type": "input_image", "image_url": format!("data:image/png;base64,{data}")},
            {"type": "input_image", "image_url": "https://example.invalid/a.png"}
        ]}]});
        let out = run_with(&mut s, &mut body, true, Some(&ocr), Profile::Balanced);
        assert_eq!(out.decision(), Decision::Redact);
        let parts = &body["input"][0]["content"];
        assert_eq!(parts[1]["type"], "input_text");
        assert!(parts[1]["text"].as_str().unwrap().ends_with("token ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"), "{parts}");
        assert_eq!(parts[2]["type"], "input_text");
        assert!(parts[2]["text"].as_str().unwrap().contains("it is given as a URL, not as data"), "{parts}");
    }

    #[test]
    fn openai_responses_body() {
        let mut s = Session::new();
        let mut body = json!({
            "model": "gpt-5.5-codex",
            "instructions": "You are Codex.",
            "tools": [{"type": "function", "name": "shell", "parameters": {}}],
            "input": [
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": format!("use {GH}")}]},
                {"type": "reasoning", "id": "rs_1", "encrypted_content": format!("gAAA{GH}"), "summary": []},
                {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": format!("{{\"cmd\":\"gh auth {GH}\"}}")},
                {"type": "function_call_output", "call_id": "c1", "output": format!("logged in as {GH}")}
            ]
        });
        let reasoning = body["input"][1].clone();
        let out = run(&mut s, &mut body, true);
        assert_eq!(out.decision(), Decision::Redact);
        assert_eq!(body["input"][0]["content"][0]["text"], "use ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
        assert_eq!(body["input"][1], reasoning);
        assert_eq!(body["input"][2]["arguments"], "{\"cmd\":\"gh auth ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧\"}");
        assert_eq!(body["input"][3]["output"], "logged in as ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
    }

    /// Records (content, tool) of every classify call; verdicts come from the rule classifier.
    struct Recording {
        inner: RuleClassifier,
        seen: std::sync::Mutex<Vec<(String, Option<String>)>>,
    }

    impl Classifier for Recording {
        fn classify(&self, req: &ClassifyRequest) -> Result<belay_classifier::Verdict, belay_classifier::ClassifyError> {
            self.seen.lock().unwrap().push((req.content.to_string(), req.tool.map(String::from)));
            self.inner.classify(req)
        }
    }

    fn tools_seen(body: &mut Value, openai: bool) -> Vec<(String, Option<String>)> {
        let rec = Recording { inner: RuleClassifier::new(), seen: Default::default() };
        let mut s = Session::new();
        let key = [7u8; 32];
        let mut ctx = Ctx {
            classifier: &rec,
            session: &mut s,
            agent: "a",
            session_id: "s",
            profile: Profile::Balanced,
            hmac_key: &key,
            ocr: None,
            out: Outcome::default(),
            tools: Default::default(),
        };
        if openai {
            openai_responses(&mut ctx, body);
        } else {
            anthropic(&mut ctx, body, ATTRIBUTION);
        }
        rec.seen.into_inner().unwrap()
    }

    #[test]
    fn tool_results_are_classified_with_their_tool_name() {
        let mut body = json!({"messages": [
            {"role": "user", "content": "find it"},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "t1", "name": "WebSearch", "input": {"query": "parsers"}},
                {"type": "tool_use", "id": "t2", "name": "Bash", "input": {"command": "ls"}}
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "same text"}]},
                {"type": "tool_result", "tool_use_id": "t2", "content": "same text"},
                {"type": "tool_result", "tool_use_id": "t9", "content": "orphan"},
                {"type": "text", "text": "thanks"}
            ]}
        ]});
        let seen = tools_seen(&mut body, false);
        let want: Vec<(String, Option<String>)> = [
            ("find it", None),
            ("same text", Some("WebSearch")),
            ("same text", Some("Bash")), // same text, other tool: not served from the cache
            ("orphan", None),
            ("thanks", None),
        ]
        .iter()
        .map(|(c, t)| (c.to_string(), t.map(String::from)))
        .collect();
        assert_eq!(seen, want);
    }

    #[test]
    fn codex_outputs_are_classified_with_their_tool_name() {
        let mut body = json!({"input": [
            {"type": "function_call", "call_id": "c1", "name": "shell", "arguments": "{}"},
            {"type": "function_call_output", "call_id": "c1", "output": "out one"},
            {"type": "local_shell_call", "call_id": "c2", "action": {}},
            {"type": "local_shell_call_output", "call_id": "c2", "output": "out two"}
        ]});
        let seen = tools_seen(&mut body, true);
        let tools: Vec<_> = seen.iter().filter(|(c, _)| c.starts_with("out")).map(|(_, t)| t.clone()).collect();
        assert_eq!(tools, [Some("shell".to_string()), Some("local_shell".to_string())]);
    }

    #[test]
    fn classifier_error_fails_closed_unless_observing() {
        struct Broken;
        impl Classifier for Broken {
            fn classify(&self, _: &ClassifyRequest) -> Result<belay_classifier::Verdict, belay_classifier::ClassifyError> {
                Err(belay_classifier::ClassifyError::Internal("boom".into()))
            }
        }
        for (profile, expect) in [(Profile::Balanced, Decision::Block), (Profile::Observe, Decision::Allow)] {
            let mut s = Session::new();
            let key = [0u8; 32];
            let mut ctx = Ctx {
                classifier: &Broken,
                session: &mut s,
                agent: "a",
                session_id: "s",
                profile,
                hmac_key: &key,
                ocr: None,
                out: Outcome::default(),
                tools: Default::default(),
            };
            let mut body = json!({"messages": [{"role": "user", "content": "hello"}]});
            anthropic(&mut ctx, &mut body, ATTRIBUTION);
            assert_eq!(ctx.out.decision(), expect);
            assert_eq!(ctx.out.classifier_errors.len(), 1);
        }
    }
}
