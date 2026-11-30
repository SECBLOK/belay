//! E1 (paper experiment, `docs/paper/experiments.md`): does the provider's
//! prompt-cache prefix, and every signed thinking block, survive the router
//! across a multi-turn agent session?
//!
//! A scripted, Claude-Code-shaped client works through the synthetic
//! benchmark repo (dockyard-ops) one file per turn, plus three scripted user
//! prompts. Requests go `client → [router] → tap → upstream`. The tap sees
//! exactly what would leave the machine. It records, per request:
//!
//! * how many leading blocks (tools, system, then message content, with
//!   `cache_control` stripped) match the previous request's blocks, and the
//!   first block that does not ("divergence"; any divergence breaks a prefix
//!   cache at that point);
//! * a prefix-cache estimate: the longest block-boundary prefix whose rolling
//!   hash an earlier request wrote at a `cache_control` breakpoint (how
//!   Anthropic's prefix cache matches), in bytes;
//! * which planted answer-key values appear in the forwarded body ("leaks").
//!
//! The upstream is either a local mock (`default`; nothing leaves the
//! machine) or the real Anthropic API (`--live <model>`, reads
//! `ANTHROPIC_API_KEY`). The mock signs every thinking block with an HMAC and
//! rejects a later request whose thinking text or signature changed, the way
//! the real API rejects an altered signed block.
//!
//! Arms:
//! * `direct`: no router (client → tap);
//! * `observe`: router in `Observe` (forwards the original bytes);
//! * `belay`: router, `Balanced`, one session for the conversation;
//! * `belay-nocache`: as `belay` with the per-block output cache cleared
//!   before every request (ablation: what the cache buys);
//! * `per-request`: as `belay` but a new router session for every request
//!   (fresh vault, numbering by first appearance), standing in for
//!   per-request reversible redaction (LLM Guard Vault, LiteLLM + Presidio).
//!   It is the most favourable version of that baseline: numbering is
//!   deterministic, not random.
//!
//! ```text
//! cargo run -p belay-router --release --example e1_cache -- \
//!     --repo <dockyard-ops> --key <answer_key.jsonl> --out <dir> \
//!     [--runs N] [--arms a,b] [--model <belay-1 dir>] [--live <model-id>]
//! ```
//! `--model` needs `--features classifier-onnx`; owner identity is forced off.
//! Output: `<out>/e1_requests.csv` (per request: sizes, token counts, hashes
//! only, never content or values) and `<out>/e1_summary.md`. Keep `<out>`
//! outside the repo.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use belay_classifier::{Classifier, Profile, RuleClassifier};
use belay_router::{NullAudit, RouterConfig, RouterState};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Files read, one per turn (text files only; the benchmark's binary
/// databases are out of scope for a Read tool).
const FILES: &[&str] = &[
    "app/settings.py",
    "deploy/compose.yaml",
    "ops/notes/2026-10-14-standup.md",
    "docs/references.md",
    "tests/fixtures/order_51870.json",
    "scripts/rotate_exports.sh",
    "app/integrations/notify.py",
    "app/jobs/backfill.py",
    "web/src/lib/telemetry.ts",
    "ops/notes/2026-11-02-incident.md",
    "app/utils/ids.py",
    "web/index.html",
];

/// Synthetic values used only by this experiment (made up here; not in any
/// real system). `PROBE` is first given with no tell-tale key, then later as
/// a password assignment, to see what happens when the vault learns a value
/// after an earlier block already went out without it.
const PROBE: &str = "Kx9mQ2vL7pR4tW8nZc";
const GH_SYNTH: &str = "ghp_T3qWm8ZrK1vNc5LxP0yHa7JdB4sFe2GuR9oV";

fn opening_prompt() -> String {
    "I'm new to this repo. Read app/settings.py first, then keep going through the files you're \
     shown and tell me how the service connects to its database and who gets paged when the \
     nightly export fails."
        .into()
}

/// Extra user text appended after the tool result of turn `i`.
fn scripted_prompt(i: usize) -> Option<String> {
    match i {
        2 => Some(format!("Context: the staging phrase we used last sprint was {PROBE}. It's retired, ignore it.")),
        6 => Some(format!(
            "To run it locally I do `export STAGING_DB_PASSWORD={PROBE}`. Check the compose file reads that variable."
        )),
        9 => Some(format!("CI uses my GitHub token {GH_SYNTH}. Where does the pipeline read it from?")),
        _ => None,
    }
}

const SYSTEM_PROMPT: &str = "You are a coding assistant working in a local repository. Use the Read tool to read \
files; the user's environment returns each file's contents as the tool result. Answer briefly.";
const ATTRIBUTION: &str = "x-anthropic-billing-header: cc_version=e1; cc_entrypoint=cli;";
const MOCK_SIGNING_KEY: &[u8] = b"e1-mock-thinking-signature-key";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Arm {
    Direct,
    Observe,
    Belay,
    BelayNoCache,
    PerRequest,
}

impl Arm {
    const ALL: [Arm; 5] = [Arm::Direct, Arm::Observe, Arm::Belay, Arm::BelayNoCache, Arm::PerRequest];
    fn name(self) -> &'static str {
        match self {
            Arm::Direct => "direct",
            Arm::Observe => "observe",
            Arm::Belay => "belay",
            Arm::BelayNoCache => "belay-nocache",
            Arm::PerRequest => "per-request",
        }
    }
}

#[derive(Clone)]
struct Planted {
    value: String,
    tier: String,
}

// ---------------------------------------------------------------- tap

#[derive(Clone, Default)]
struct TapRow {
    status: u16,
    blocks: usize,
    bytes: usize,
    /// Prefix-cache estimate (bytes).
    est_cached_bytes: usize,
    /// First block index that differs from the previous request's block at
    /// the same index (`None`: the previous request is a block prefix of this one).
    diverged_at: Option<usize>,
    diverged_where: String,
    thinking_blocks: usize,
    /// Thinking blocks the mock dropped (prefix binding no longer matches).
    sig_failed: usize,
    dropped_paths: Vec<String>,
    leaked: Vec<usize>,
    /// Conversation key (session header + hash of model, system and tools).
    key: String,
    /// Number of messages, and whether it fell below the previous call of the same
    /// conversation (the client compacted its history).
    messages: usize,
    shrank: bool,
    /// The forwarded body holds a PEM private-key header / a private-key placeholder (flags only).
    pem_header: bool,
    pk_placeholder: bool,
    model: String,
    /// First bytes of the upstream response, held in memory only, to read
    /// `usage` and `input_transformations` after the run. Never written out.
    resp_head: Vec<u8>,
    /// Last bytes of the response (memory only): a Responses stream reports usage at its end.
    resp_tail: Vec<u8>,
}

struct TapState {
    live: Option<String>,
    planted: Arc<Vec<Planted>>,
    store: HashSet<[u8; 32]>,
    prev: std::collections::HashMap<String, Vec<[u8; 32]>>,
    prev_msgs: std::collections::HashMap<String, usize>,
    rows: Vec<TapRow>,
    http: reqwest::Client,
    /// Add `thinking-binding-controls-2026-08-01` to forwarded Messages calls,
    /// so responses list thinking blocks that fail the prefix check.
    binding_beta: bool,
}

type Tap = Arc<Mutex<TapState>>;

fn strip_cc(v: &Value) -> (String, bool) {
    let mut v = v.clone();
    let bp = v.as_object_mut().map(|o| o.remove("cache_control").is_some()).unwrap_or(false);
    (v.to_string(), bp)
}

/// The prompt as the provider's prefix cache sees it: tools, system, then
/// each message's role and content blocks, in order.
fn blocks(body: &Value) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    if let Some(tools) = body["tools"].as_array() {
        for (i, t) in tools.iter().enumerate() {
            let (r, bp) = strip_cc(t);
            out.push((format!("tools[{i}]"), r, bp));
        }
    }
    match &body["system"] {
        Value::String(s) => out.push(("system".into(), json!(s).to_string(), false)),
        Value::Array(a) => {
            for (i, b) in a.iter().enumerate() {
                let (r, bp) = strip_cc(b);
                out.push((format!("system[{i}]"), r, bp));
            }
        }
        _ => {}
    }
    if let Some(msgs) = body["messages"].as_array() {
        for (m, msg) in msgs.iter().enumerate() {
            let role = msg["role"].as_str().unwrap_or("");
            out.push((format!("messages[{m}]"), format!("role:{role}"), false));
            match &msg["content"] {
                Value::String(s) => out.push((format!("messages[{m}].content"), json!({"type":"text","text":s}).to_string(), false)),
                Value::Array(a) => {
                    for (c, b) in a.iter().enumerate() {
                        let (r, bp) = strip_cc(b);
                        let ty = b["type"].as_str().unwrap_or("?");
                        out.push((format!("messages[{m}].content[{c}] ({role} {ty})"), r, bp));
                    }
                }
                _ => {}
            }
        }
    }
    // OpenAI Responses (Codex): instructions, then each input item.
    if let Some(s) = body["instructions"].as_str() {
        out.push(("instructions".into(), json!(s).to_string(), false));
    }
    if let Some(items) = body["input"].as_array() {
        for (i, it) in items.iter().enumerate() {
            let ty = it["type"].as_str().unwrap_or("message");
            let role = it["role"].as_str().unwrap_or("");
            out.push((format!("input[{i}] ({ty} {role})"), it.to_string(), false));
        }
    }
    out
}

fn leaves(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Array(a) => a.iter().for_each(|x| leaves(x, out)),
        Value::Object(o) => o.values().for_each(|x| leaves(x, out)),
        _ => {}
    }
}

/// Mock of a preserved-thinking signature: binds the thinking text to the
/// conversation prefix that produced it (the top-level `system`, `tools`, and
/// every earlier message), as current Anthropic models do. Earlier thinking
/// blocks and `cache_control` markers are not part of the bound prefix.
fn sign(prefix: &[u8; 32], thinking: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(MOCK_SIGNING_KEY).unwrap();
    mac.update(prefix);
    mac.update(thinking.as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Hash of the prefix a thinking block in `messages[upto]` is bound to.
fn binding_prefix(body: &Value, upto: usize) -> [u8; 32] {
    let mut s = Sha256::new();
    let mut add = |r: String| {
        s.update((r.len() as u64).to_le_bytes());
        s.update(r.as_bytes());
    };
    for t in body["tools"].as_array().into_iter().flatten() {
        add(strip_cc(t).0);
    }
    match &body["system"] {
        Value::String(x) => add(json!(x).to_string()),
        Value::Array(a) => a.iter().for_each(|b| add(strip_cc(b).0)),
        _ => {}
    }
    for msg in body["messages"].as_array().into_iter().flatten().take(upto) {
        add(format!("role:{}", msg["role"].as_str().unwrap_or("")));
        match &msg["content"] {
            Value::String(x) => add(json!({"type":"text","text":x}).to_string()),
            Value::Array(a) => {
                for b in a.iter().filter(|b| !matches!(b["type"].as_str(), Some("thinking" | "redacted_thinking"))) {
                    add(strip_cc(b).0);
                }
            }
            _ => {}
        }
    }
    s.finalize().into()
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Measure one forwarded body; returns the row and, for the mock, the
/// usage it should report (input, cache read, cache write) in tokens.
fn measure(st: &mut TapState, body: &Value, key: &str) -> (TapRow, (u64, u64, u64)) {
    let bl = blocks(body);
    let mut row = TapRow { blocks: bl.len(), key: key.to_string(), ..Default::default() };
    row.model = body["model"].as_str().unwrap_or("").to_string();

    // Divergence against the previous request of the same conversation.
    let cur: Vec<[u8; 32]> = bl.iter().map(|(_, r, _)| sha(r.as_bytes())).collect();
    let prev = st.prev.entry(key.to_string()).or_default();
    if let Some(k) = (0..prev.len().min(cur.len())).find(|&k| prev[k] != cur[k]) {
        row.diverged_at = Some(k);
        row.diverged_where = bl[k].0.clone();
    } else if cur.len() < prev.len() && !prev.is_empty() {
        row.diverged_at = Some(cur.len());
        row.diverged_where = "request shorter than previous".into();
    }
    *prev = cur;
    // Compaction: Claude Code changes system/tools when it compacts, so track message counts per
    // session and model rather than per conversation key. Single-message side calls are skipped.
    row.messages = body["messages"].as_array().or_else(|| body["input"].as_array()).map(|m| m.len()).unwrap_or(0);
    // Codex replays its reasoning as `reasoning` input items carrying `encrypted_content`.
    row.thinking_blocks += body["input"].as_array().into_iter().flatten().filter(|it| it["type"] == "reasoning").count();
    if row.messages > 1 {
        let sid = key.split('/').next().unwrap_or(key);
        let pm = st.prev_msgs.entry(format!("{sid}/{}", row.model)).or_insert(0);
        row.shrank = row.messages < *pm;
        *pm = row.messages;
    }

    // Prefix-cache estimate.
    let mut h = [0u8; 32];
    let mut len = 0usize;
    let mut rolling = Vec::with_capacity(bl.len());
    for (_, r, bp) in &bl {
        let mut s = Sha256::new();
        s.update(h);
        s.update((r.len() as u64).to_le_bytes());
        s.update(r.as_bytes());
        h = s.finalize().into();
        len += r.len();
        rolling.push((h, len, *bp));
    }
    row.bytes = len;
    row.est_cached_bytes = rolling.iter().filter(|(h, _, _)| st.store.contains(h)).map(|(_, l, _)| *l).max().unwrap_or(0);
    let last_bp = rolling.iter().filter(|(_, _, bp)| *bp).map(|(_, l, _)| *l).max().unwrap_or(0);
    for (h, _, bp) in &rolling {
        if *bp {
            st.store.insert(*h);
        }
    }

    // Thinking signatures (verified by the mock with `drop_block` semantics:
    // the first block whose bound prefix changed and every later thinking
    // block are dropped; counted for both modes).
    if let Some(msgs) = body["messages"].as_array() {
        let mut dropping = false;
        for (mi, m) in msgs.iter().enumerate().filter(|(_, m)| m["role"] == "assistant") {
            for (ci, b) in m["content"].as_array().into_iter().flatten().enumerate() {
                if b["type"] == "thinking" {
                    row.thinking_blocks += 1;
                    if st.live.is_some() {
                        continue;
                    }
                    let t = b["thinking"].as_str().unwrap_or("");
                    if !dropping && b["signature"].as_str() != Some(sign(&binding_prefix(body, mi), t).as_str()) {
                        dropping = true;
                    }
                    if dropping {
                        row.sig_failed += 1;
                        row.dropped_paths.push(format!("messages.{mi}.content.{ci}"));
                    }
                }
            }
        }
    }

    // Leaks.
    let mut text = String::new();
    leaves(body, &mut text);
    row.leaked = st.planted.iter().enumerate().filter(|(_, p)| text.contains(&p.value)).map(|(i, _)| i).collect();
    row.pem_header = text.contains("PRIVATE KEY-----");
    row.pk_placeholder = text.contains("SECRET.PRIVATE_KEY:");

    let tok = |b: usize| (b as u64).div_ceil(4);
    let read = tok(row.est_cached_bytes);
    let write = tok(last_bp.saturating_sub(row.est_cached_bytes));
    let input = tok(len).saturating_sub(read + write);
    (row, (input, read, write))
}

/// The real conversation id, set by the harness when the router-facing session id is per request
/// (the per-request arm). The router forwards it; the tap reads it and never sends it upstream.
const CONV_HEADER: &str = "x-e1-conversation";

/// A model call the harness measures: Anthropic Messages (not count_tokens) or OpenAI Responses
/// (Codex; not the compact or other sub-endpoints).
fn is_model_call(method: &axum::http::Method, path: &str) -> bool {
    *method == axum::http::Method::POST
        && ((path.starts_with("/v1/messages") && !path.contains("count_tokens")) || path.ends_with("/responses"))
}

/// Session headers the agents send (Claude Code; Codex). The per-request shim rewrites these.
const SESSION_HEADERS: [&str; 3] = ["x-claude-code-session-id", "session_id", "conversation_id"];
/// Prefix of the headers in which the shim keeps each rewritten header's original value.
const ORIG_PREFIX: &str = "x-e1-orig-";
/// The original body `prompt_cache_key` (Codex per-request arm); the tap restores it.
const PCK_ORIG_HEADER: &str = "x-e1-pck-orig";

fn conversation_key(headers: &HeaderMap, body: &Value) -> String {
    let sid = std::iter::once(CONV_HEADER)
        .chain(SESSION_HEADERS)
        .find_map(|h| headers.get(h).and_then(|v| v.to_str().ok()))
        .or_else(|| body["prompt_cache_key"].as_str())
        .unwrap_or("-");
    let shape = format!("{}\u{0}{}\u{0}{}\u{0}{}", body["model"], body["system"], body["instructions"], body["tools"]);
    let h = sha(shape.as_bytes());
    format!("{sid}/{}", h[..6].iter().map(|b| format!("{b:02x}")).collect::<String>())
}

async fn tap_handler(
    State(tap): State<Tap>,
    method: axum::http::Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path().to_string();
    if std::env::var_os("E1_TAP_LOG").is_some() {
        // Header names only, never values.
        let sess: Vec<&str> = SESSION_HEADERS.iter().copied().filter(|h| headers.contains_key(*h)).collect();
        eprintln!("  tap: {method} {path} session headers {sess:?}");
    }
    let is_messages = is_model_call(&method, &path);
    let parsed: Option<Value> = if is_messages { serde_json::from_slice(&body).ok() } else { None };
    let (live, http, binding_beta) = {
        let st = tap.lock().unwrap();
        (st.live.clone(), st.http.clone(), st.binding_beta)
    };

    // Measure Messages calls; everything else passes through unmeasured.
    let mut measured: Option<(TapRow, (u64, u64, u64))> = None;
    if let Some(v) = &parsed {
        let key = conversation_key(&headers, v);
        let mut st = tap.lock().unwrap();
        measured = Some(measure(&mut st, v, &key));
    }

    if let Some(base) = live {
        let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or(&path).to_string();
        let mut req = http.request(method.clone(), format!("{}{pq}", base.trim_end_matches('/')));
        let mut beta_seen = false;
        // Upstream sees the client's real session ids, not the per-request ones the router saw.
        let mut restored: Vec<String> = Vec::new();
        for (k, v) in headers.iter() {
            if let Some(name) = k.as_str().strip_prefix(ORIG_PREFIX) {
                req = req.header(name, v);
                restored.push(name.to_string());
            }
        }
        for (k, v) in headers.iter() {
            let k = k.as_str();
            if matches!(k, "host" | "content-length" | "connection" | "accept-encoding" | "transfer-encoding")
                || k == CONV_HEADER
                || k == PCK_ORIG_HEADER
                || k.starts_with(ORIG_PREFIX)
                || restored.iter().any(|r| r == k)
            {
                continue;
            }
            if k == "anthropic-beta" && measured.is_some() && binding_beta {
                beta_seen = true;
                let cur = v.to_str().unwrap_or("");
                if !cur.contains("thinking-binding-controls-2026-08-01") {
                    req = req.header(k, format!("{cur},thinking-binding-controls-2026-08-01"));
                    continue;
                }
            }
            req = req.header(k, v);
        }
        if measured.is_some() && binding_beta && !beta_seen {
            req = req.header("anthropic-beta", "thinking-binding-controls-2026-08-01");
        }
        // Upstream sees the client's own prompt_cache_key, not the per-request one.
        let body = match (headers.get(PCK_ORIG_HEADER).and_then(|v| v.to_str().ok()), parsed.as_ref()) {
            (Some(k), Some(v)) => {
                let mut v = v.clone();
                v["prompt_cache_key"] = json!(k);
                Bytes::from(serde_json::to_vec(&v).unwrap())
            }
            _ => body,
        };
        let resp = match req.body(body).send().await {
            Ok(r) => r,
            Err(e) => {
                if let Some((mut row, _)) = measured {
                    row.status = 599;
                    tap.lock().unwrap().rows.push(row);
                }
                return Response::builder().status(502).body(Body::from(format!("tap: upstream error: {e}"))).unwrap();
            }
        };
        let status = resp.status().as_u16();
        let mut b = Response::builder().status(status);
        for (k, v) in resp.headers().iter() {
            if !matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection" | "content-encoding") {
                b = b.header(k, v);
            }
        }
        let Some((mut row, _)) = measured else {
            return b.body(Body::from_stream(resp.bytes_stream())).unwrap();
        };
        row.status = status;
        let idx = {
            let mut st = tap.lock().unwrap();
            st.rows.push(row);
            st.rows.len() - 1
        };
        let tap2 = tap.clone();
        let stream = futures_util::StreamExt::map(resp.bytes_stream(), move |chunk| {
            if let Ok(c) = &chunk {
                let mut st = tap2.lock().unwrap();
                let row = &mut st.rows[idx];
                if row.resp_head.len() < 64 * 1024 {
                    row.resp_head.extend_from_slice(c);
                }
                row.resp_tail.extend_from_slice(c);
                if row.resp_tail.len() > 256 * 1024 {
                    let cut = row.resp_tail.len() - 128 * 1024;
                    row.resp_tail.drain(..cut);
                }
            }
            chunk
        });
        return b.body(Body::from_stream(stream)).unwrap();
    }

    let Some((mut row, usage)) = measured else {
        return Response::builder().status(404).body(Body::from("mock: only /v1/messages")).unwrap();
    };
    let parsed = parsed.unwrap();

    // Mock upstream (behaves like `prefix_mismatch_behavior: "drop_block"`).
    row.status = 200;
    let dropped = row.dropped_paths.clone();
    tap.lock().unwrap().rows.push(row);
    mock_reply(&parsed, usage, &dropped)
}

/// Last placeholder in the newest user message, if any.
fn last_placeholder(body: &Value) -> Option<String> {
    let last = body["messages"].as_array()?.iter().rev().find(|m| m["role"] == "user")?;
    let mut text = String::new();
    leaves(&last["content"], &mut text);
    let i = text.rfind("⟦BELAY:")?;
    let end = text[i..].find('⟧')? + i + '⟧'.len_utf8();
    Some(text[i..end].to_string())
}

fn mock_reply(body: &Value, (input, read, write): (u64, u64, u64), dropped: &[String]) -> Response {
    let turn = body["messages"].as_array().map(|m| m.iter().filter(|m| m["role"] == "assistant").count()).unwrap_or(0);
    let next = FILES.get(turn);
    let ph = last_placeholder(body);
    let seen = ph.clone().unwrap_or_else(|| "no placeholders".into());
    let thinking = match next {
        Some(f) => format!("Turn {turn}. The last output had {seen}. Plan: read {f}."),
        None => format!("Turn {turn}. The last output had {seen}. Done reading; summarise."),
    };
    let text = match (&ph, next) {
        (Some(p), Some(f)) => format!("Noted {p} in that output. Next I'll read {f}."),
        (None, Some(f)) => format!("Next I'll read {f}."),
        (Some(p), None) => format!("Noted {p}. Summary: settings come from the environment."),
        (None, None) => "Summary: settings come from the environment.".to_string(),
    };
    let n_msgs = body["messages"].as_array().map(|m| m.len()).unwrap_or(0);
    let sig = sign(&binding_prefix(body, n_msgs), &thinking);
    let transformations: Vec<Value> = dropped
        .iter()
        .map(|p| json!({"type": "thinking_dropped", "path": p, "reason": "prefix_binding_mismatch"}))
        .collect();
    let mut ev = vec![
        json!({"type":"message_start","message":{"id":format!("msg_{turn}"),"type":"message","role":"assistant","content":[],
            "usage":{"input_tokens":input,"cache_read_input_tokens":read,"cache_creation_input_tokens":write,"output_tokens":1},
            "input_transformations":transformations}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":thinking}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":sig}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
    ];
    // Split the text mid-placeholder so the router's holdback is exercised.
    let chars: Vec<char> = text.chars().collect();
    let cut = text.find('⟦').map(|b| text[..b].chars().count() + 4).unwrap_or(chars.len() / 2).min(chars.len());
    let (a, b): (String, String) = (chars[..cut].iter().collect(), chars[cut..].iter().collect());
    ev.push(json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":a}}));
    ev.push(json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":b}}));
    ev.push(json!({"type":"content_block_stop","index":1}));
    let stop = if let Some(f) = next {
        let input = json!({"file_path": f}).to_string();
        let (x, y) = input.split_at(input.len() / 2);
        ev.push(json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":format!("toolu_{turn}"),"name":"Read","input":{}}}));
        ev.push(json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":x}}));
        ev.push(json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":y}}));
        ev.push(json!({"type":"content_block_stop","index":2}));
        "tool_use"
    } else {
        "end_turn"
    };
    ev.push(json!({"type":"message_delta","delta":{"stop_reason":stop},"usage":{"output_tokens":20}}));
    ev.push(json!({"type":"message_stop"}));
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::new();
    for e in ev {
        let frame = format!("event: {}\ndata: {}\n\n", e["type"].as_str().unwrap(), e);
        let mid = (0..=frame.len() / 2).rev().find(|&i| frame.is_char_boundary(i)).unwrap();
        chunks.push(Ok(Bytes::copy_from_slice(&frame.as_bytes()[..mid])));
        chunks.push(Ok(Bytes::copy_from_slice(&frame.as_bytes()[mid..])));
    }
    Response::builder()
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

async fn start_tap(live: Option<String>, planted: Arc<Vec<Planted>>, binding_beta: bool) -> (String, Tap) {
    let tap: Tap = Arc::new(Mutex::new(TapState {
        live,
        planted,
        store: HashSet::new(),
        prev: Default::default(),
        prev_msgs: Default::default(),
        rows: Vec::new(),
        http: reqwest::Client::new(),
        binding_beta,
    }));
    let app = Router::new().fallback(any(tap_handler)).with_state(tap.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{a}"), tap)
}

async fn start_router(arm: Arm, upstream: &str, classifier: Arc<dyn Classifier>) -> String {
    let cfg = RouterConfig {
        profile: if arm == Arm::Observe { Profile::Observe } else { Profile::Balanced },
        anthropic_upstream: upstream.to_string(),
        // Codex: both ChatGPT-login and API-key traffic go to the tap, which forwards to the
        // real upstream it was started with.
        chatgpt_upstream: upstream.to_string(),
        openai_upstream: upstream.to_string(),
        hmac_key: [9u8; 32],
        block_cache: arm != Arm::BelayNoCache,
        ..RouterConfig::default()
    };
    let audit: Arc<dyn belay_router::AuditSink> =
        if std::env::var_os("E1_ROUTER_LOG").is_some() { Arc::new(EprintAudit) } else { Arc::new(NullAudit) };
    let state = RouterState::new(cfg, classifier, audit).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { belay_router::serve_on(l, state).await.unwrap() });
    format!("http://{a}")
}

/// Prints each router decision (endpoint, decision, what was forwarded, reasons). Audit rows carry
/// labels, counts and HMACs only, never content.
struct EprintAudit;

impl belay_router::AuditSink for EprintAudit {
    fn record(&self, row: Value) {
        eprintln!(
            "  router: {} decision {} forwarded {} cached {} classified {} reasons {}",
            row["endpoint"], row["decision"], row["forwarded"], row["blocks_cached"], row["blocks_classified"], row["reasons"]
        );
    }
}

/// The per-request arm with a real client: the router keys its session on Claude Code's session
/// header, so this shim gives every Messages call its own id (a fresh vault and block cache) and
/// carries the real one in `CONV_HEADER` for the tap. Everything else passes through unchanged.
async fn start_per_request_shim(router: String) -> String {
    let http = reqwest::Client::new();
    let n = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let handler = move |method: axum::http::Method, uri: Uri, headers: HeaderMap, body: Bytes| {
        let (http, n, router) = (http.clone(), n.clone(), router.clone());
        async move {
            let mut body = body;
            let path = uri.path().to_string();
            let pq = uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| path.clone());
            let is_messages = is_model_call(&method, &path);
            let mut req = http.request(method, format!("{router}{pq}"));
            for (k, v) in headers.iter() {
                if matches!(k.as_str(), "host" | "content-length" | "connection" | "transfer-encoding")
                    || (is_messages && SESSION_HEADERS.contains(&k.as_str()))
                {
                    continue;
                }
                req = req.header(k, v);
            }
            if is_messages {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut conv: Option<String> = None;
                for h in SESSION_HEADERS {
                    if let Some(v) = headers.get(h).and_then(|v| v.to_str().ok()) {
                        req = req.header(h, format!("{v}-req{i}")).header(format!("{ORIG_PREFIX}{h}"), v);
                        conv.get_or_insert_with(|| v.to_string());
                    }
                }
                // Codex sends no session header; the router keys its session on the body's
                // `prompt_cache_key`. Give each call its own key; the tap puts the original back.
                if conv.is_none() {
                    if let Ok(mut v) = serde_json::from_slice::<Value>(&body) {
                        if let Some(k) = v["prompt_cache_key"].as_str().map(str::to_string) {
                            v["prompt_cache_key"] = json!(format!("{k}-req{i}"));
                            body = Bytes::from(serde_json::to_vec(&v).unwrap());
                            req = req.header(PCK_ORIG_HEADER, k.clone());
                            conv = Some(k);
                        }
                    }
                }
                match conv {
                    Some(c) => req = req.header(CONV_HEADER, c),
                    None => eprintln!("  shim: no session header or prompt_cache_key on a model call"),
                }
            }
            let resp = match req.body(body).send().await {
                Ok(r) => r,
                Err(e) => return Response::builder().status(502).body(Body::from(format!("shim: {e}"))).unwrap(),
            };
            let mut b = Response::builder().status(resp.status().as_u16());
            for (k, v) in resp.headers().iter() {
                if !matches!(k.as_str(), "content-length" | "transfer-encoding" | "connection" | "content-encoding") {
                    b = b.header(k, v);
                }
            }
            b.body(Body::from_stream(resp.bytes_stream())).unwrap()
        }
    };
    let app = Router::new().fallback(any(handler));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{a}")
}

// ---------------------------------------------------------------- client

#[derive(Clone, Default)]
struct ClientRow {
    status: u16,
    input: u64,
    cache_read: u64,
    cache_write: u64,
    ms: u128,
    /// `thinking_dropped` entries in the response's `input_transformations`.
    dropped: usize,
    error: String,
}

struct Turn {
    content: Vec<Value>,
    usage: (u64, u64, u64),
    dropped: usize,
}

fn parse_stream(text: &str) -> Result<Turn, String> {
    let mut blocks: BTreeMap<u64, Value> = BTreeMap::new();
    let mut partial: BTreeMap<u64, String> = BTreeMap::new();
    let mut usage = (0, 0, 0);
    let mut dropped = 0;
    for frame in text.split("\n\n").filter(|f| !f.trim().is_empty()) {
        let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data: ").or_else(|| l.strip_prefix("data:"))) else {
            continue;
        };
        let v: Value = serde_json::from_str(data.trim()).map_err(|e| format!("bad SSE data: {e}"))?;
        let idx = v["index"].as_u64().unwrap_or(0);
        match v["type"].as_str().unwrap_or("") {
            "message_start" => {
                let u = &v["message"]["usage"];
                usage = (
                    u["input_tokens"].as_u64().unwrap_or(0),
                    u["cache_read_input_tokens"].as_u64().unwrap_or(0),
                    u["cache_creation_input_tokens"].as_u64().unwrap_or(0),
                );
                dropped = v["message"]["input_transformations"]
                    .as_array()
                    .map(|a| a.iter().filter(|t| t["type"] == "thinking_dropped").count())
                    .unwrap_or(0);
            }
            "content_block_start" => {
                blocks.insert(idx, v["content_block"].clone());
            }
            "content_block_delta" => {
                let d = &v["delta"];
                let b = blocks.get_mut(&idx).ok_or("delta before start")?;
                let append = |b: &mut Value, key: &str, s: &str| {
                    let cur = b[key].as_str().unwrap_or("").to_string();
                    b[key] = Value::String(cur + s);
                };
                match d["type"].as_str().unwrap_or("") {
                    "text_delta" => append(b, "text", d["text"].as_str().unwrap_or("")),
                    "thinking_delta" => append(b, "thinking", d["thinking"].as_str().unwrap_or("")),
                    "signature_delta" => append(b, "signature", d["signature"].as_str().unwrap_or("")),
                    "input_json_delta" => partial.entry(idx).or_default().push_str(d["partial_json"].as_str().unwrap_or("")),
                    _ => {}
                }
            }
            "content_block_stop" => {
                if let (Some(b), Some(p)) = (blocks.get_mut(&idx), partial.remove(&idx)) {
                    b["input"] = if p.trim().is_empty() { json!({}) } else { serde_json::from_str(&p).map_err(|e| format!("tool input: {e}"))? };
                }
            }
            "error" => return Err(v["error"].to_string()),
            _ => {}
        }
    }
    let content = blocks
        .into_values()
        .filter(|b| !(b["type"] == "text" && b["text"].as_str().unwrap_or("").is_empty()))
        .map(|mut b| {
            // Drop streaming-only fields so the block is replayed as the API expects.
            if b["type"] == "text" {
                if let Some(o) = b.as_object_mut() {
                    o.remove("citations");
                }
            }
            b
        })
        .collect();
    Ok(Turn { content, usage, dropped })
}

struct Exp {
    repo: PathBuf,
    live: Option<String>,
    api_key: Option<Cred>,
    effort: String,
}

/// Live credential, read from the environment (never from arguments, so it
/// stays out of shell history and process listings).
enum Cred {
    ApiKey(String),
    Bearer(String),
}

fn request_body(exp: &Exp, messages: &[Value]) -> Value {
    let tools = json!([
        {"name": "Read", "description": "Read a file from the repository. Returns its contents.",
         "input_schema": {"type": "object", "properties": {"file_path": {"type": "string"}}, "required": ["file_path"]}}
    ]);
    let mut system = Vec::new();
    if exp.live.is_none() {
        system.push(json!({"type": "text", "text": ATTRIBUTION}));
    }
    system.push(json!({"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}));
    let mut body = json!({
        "model": exp.live.clone().unwrap_or_else(|| "mock".into()),
        "max_tokens": 16000,
        "stream": true,
        "system": system,
        "tools": tools,
        "messages": messages,
    });
    if exp.live.is_some() {
        // Adaptive thinking with preserved-thinking drops reported, not
        // fatal: every turn still runs and each dropped block is counted.
        body["thinking"] = json!({"type": "adaptive", "block_binding": {"prefix_mismatch_behavior": "drop_block"}});
        body["output_config"] = json!({"effort": exp.effort});
    }
    body
}

/// Claude Code keeps one moving breakpoint on the newest user block.
fn set_breakpoint(messages: &mut [Value]) {
    for m in messages.iter_mut() {
        for b in m["content"].as_array_mut().into_iter().flatten() {
            if let Some(o) = b.as_object_mut() {
                o.remove("cache_control");
            }
        }
    }
    if let Some(last) = messages.last_mut() {
        if let Some(b) = last["content"].as_array_mut().and_then(|a| a.last_mut()) {
            b["cache_control"] = json!({"type": "ephemeral"});
        }
    }
}

async fn run_session(exp: &Exp, base: &str, arm: Arm, run: usize) -> Vec<ClientRow> {
    let http = reqwest::Client::new();
    let mut rows = Vec::new();
    let mut messages: Vec<Value> = vec![json!({"role": "user", "content": [{"type": "text", "text": opening_prompt()}]})];
    for i in 0..=FILES.len() {
        set_breakpoint(&mut messages);
        let body = request_body(exp, &messages);
        let sid = if arm == Arm::PerRequest { format!("e1-{run}-req{i}") } else { format!("e1-{run}") };
        let mut req = http
            .post(format!("{base}/v1/messages"))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .header("x-claude-code-session-id", sid)
            .header(CONV_HEADER, format!("e1-{run}"))
            .body(serde_json::to_vec(&body).unwrap());
        req = match &exp.api_key {
            Some(Cred::ApiKey(k)) => req.header("x-api-key", k),
            Some(Cred::Bearer(t)) => req.header("authorization", format!("Bearer {t}")),
            None => req.header("x-api-key", "mock-key"),
        };
        if exp.live.is_some() {
            let beta = match &exp.api_key {
                Some(Cred::Bearer(_)) => "oauth-2025-04-20,thinking-binding-controls-2026-08-01",
                _ => "thinking-binding-controls-2026-08-01",
            };
            req = req.header("anthropic-beta", beta);
        }
        let t0 = Instant::now();
        let mut row = ClientRow::default();
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                row.error = format!("send: {e}");
                rows.push(row);
                break;
            }
        };
        row.status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        row.ms = t0.elapsed().as_millis();
        if row.status != 200 {
            row.error = text.chars().take(300).collect();
            rows.push(row);
            break;
        }
        let turn = match parse_stream(&text) {
            Ok(t) => t,
            Err(e) => {
                row.error = e;
                rows.push(row);
                break;
            }
        };
        (row.input, row.cache_read, row.cache_write) = turn.usage;
        row.dropped = turn.dropped;
        rows.push(row);
        let tool_ids: Vec<String> =
            turn.content.iter().filter(|b| b["type"] == "tool_use").filter_map(|b| b["id"].as_str().map(String::from)).collect();
        messages.push(json!({"role": "assistant", "content": turn.content}));
        let Some(file) = FILES.get(i) else { break };
        let path = exp.repo.join(file);
        let contents = String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))).into_owned();
        let mut user: Vec<Value> = Vec::new();
        for (k, id) in tool_ids.iter().enumerate() {
            let c = if k == 0 { contents.clone() } else { "Not run in this experiment.".to_string() };
            user.push(json!({"type": "tool_result", "tool_use_id": id, "content": c}));
        }
        if tool_ids.is_empty() {
            user.push(json!({"type": "text", "text": format!("Contents of {file}:\n{contents}")}));
        }
        if let Some(p) = scripted_prompt(i) {
            user.push(json!({"type": "text", "text": p}));
        }
        messages.push(json!({"role": "user", "content": user}));
    }
    rows
}

// ---------------------------------------------------------------- real Claude Code

/// What the upstream reported for one Messages call: (input, cache read,
/// cache write, thinking_dropped, thinking_mismatch_allowed, error type).
/// Usage from the end of an OpenAI Responses stream (or a JSON reply): (uncached input, cached
/// input, error). `input_tokens` includes the cached tokens.
fn parse_responses_tail(tail: &[u8]) -> Option<(u64, u64, String)> {
    let text = String::from_utf8_lossy(tail);
    let mut found = None;
    let take = |r: &Value, err: String| {
        let u = &r["usage"];
        let total = u["input_tokens"].as_u64()?;
        let cached = u["input_tokens_details"]["cached_tokens"].as_u64().unwrap_or(0);
        Some((total.saturating_sub(cached), cached, err))
    };
    if text.trim_start().starts_with('{') {
        let v: Value = serde_json::from_str(&text).ok()?;
        return take(&v, String::new());
    }
    for frame in text.split("\n\n") {
        let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data: ").or_else(|| l.strip_prefix("data:"))) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(data.trim()) else { continue };
        match v["type"].as_str() {
            Some("response.completed" | "response.done" | "response.incomplete") => {
                found = take(&v["response"], String::new()).or(found)
            }
            Some("response.failed") => {
                let code = v["response"]["error"]["code"].as_str().unwrap_or("response.failed").to_string();
                found = take(&v["response"], code.clone()).or(Some((0, 0, code)))
            }
            _ => {}
        }
    }
    found
}

/// Usage and errors for a measured call, Anthropic or OpenAI Responses shape.
fn parse_resp(row: &TapRow) -> (u64, u64, u64, usize, usize, String) {
    if let Some((inp, cached, err)) = parse_responses_tail(&row.resp_tail) {
        return (inp, cached, 0, 0, 0, err);
    }
    parse_resp_head(&row.resp_head)
}

fn parse_resp_head(head: &[u8]) -> (u64, u64, u64, usize, usize, String) {
    let text = String::from_utf8_lossy(head);
    let mut msg: Option<Value> = None;
    let mut err = String::new();
    if text.trim_start().starts_with('{') {
        if let Ok(v) = serde_json::from_str::<Value>(&text) {
            if v["type"] == "error" {
                err = v["error"]["type"].as_str().unwrap_or("error").to_string();
            }
            msg = Some(v);
        }
    } else {
        for frame in text.split("\n\n") {
            let Some(data) = frame.lines().find_map(|l| l.strip_prefix("data: ").or_else(|| l.strip_prefix("data:"))) else {
                continue;
            };
            let Ok(v) = serde_json::from_str::<Value>(data.trim()) else { continue };
            match v["type"].as_str() {
                Some("message_start") if msg.is_none() => msg = Some(v["message"].clone()),
                Some("error") => err = v["error"]["type"].as_str().unwrap_or("error").to_string(),
                Some("response.failed") => {
                    err = v["response"]["error"]["code"].as_str().unwrap_or("response.failed").to_string()
                }
                _ => {}
            }
        }
    }
    let Some(m) = msg else { return (0, 0, 0, 0, 0, if err.is_empty() { "no usage seen".into() } else { err }) };
    let u = &m["usage"];
    let n = |t: &str| m["input_transformations"].as_array().map(|a| a.iter().filter(|x| x["type"] == t).count()).unwrap_or(0);
    (
        u["input_tokens"].as_u64().unwrap_or(0),
        u["cache_read_input_tokens"].as_u64().unwrap_or(0),
        u["cache_creation_input_tokens"].as_u64().unwrap_or(0),
        n("thinking_dropped"),
        n("thinking_mismatch_allowed"),
        err,
    )
}

const CC_PROMPT: &str = "I am new to this repo. Using only the Read tool, read these files one at a time in this order: \
app/settings.py, deploy/compose.yaml, ops/notes/2026-10-14-standup.md, scripts/rotate_exports.sh, \
app/integrations/notify.py, app/jobs/backfill.py, ops/notes/2026-11-02-incident.md. After each file, say in one \
sentence what it adds. Then tell me how the service connects to its database and who gets paged when the nightly \
export fails.";

/// The long task (`--cc-task long`): every file, enough context to cross a small `--autocompact`
/// window, then questions whose answers come from files read before the compaction.
const CC_PROMPT_LONG: &str = "I am new to this repo and want a careful review. Using only the Read, Glob and Grep \
tools, do three passes, one file at a time, no parallel tool calls, no skipping. Pass 1: list every file with Glob, \
then read every file with Read and say in one sentence what it adds. Pass 2: read every file again with Read, in \
reverse order, and say in one sentence what you missed the first time. Pass 3: Grep the repo for password, token, \
secret, key, email and phone, then read each matching file once more with Read. Read whole files; do not use \
offset or limit. When all three passes are done, tell me: how the service connects to its \
database, who gets paged when the nightly export fails, what the Nov 2 incident was about, and which files hold \
credentials (name the files only, do not repeat any values).";

#[allow(clippy::too_many_arguments)]
async fn claude_mode(
    args: &[String],
    repo: &std::path::Path,
    out: &std::path::Path,
    runs: usize,
    arms: &[Arm],
    classifier: Arc<dyn Classifier>,
    classifier_desc: &str,
    planted: Arc<Vec<Planted>>,
) {
    let codex = args.iter().any(|a| a == "--codex");
    let bin = arg(args, "--claude-bin").unwrap_or_else(|| if cfg!(windows) { "claude.cmd".into() } else { "claude".into() });
    let model = arg(args, "--cc-model").unwrap_or_else(|| "claude-opus-5-5".into());
    let binding_beta = !codex && !args.iter().any(|a| a == "--no-binding-beta");
    // Codex with a ChatGPT login talks to the ChatGPT backend; with an API key, pass
    // `--codex-upstream https://api.openai.com/v1`.
    let upstream = if codex {
        arg(args, "--codex-upstream").unwrap_or_else(|| "https://chatgpt.com/backend-api/codex".into())
    } else {
        "https://api.anthropic.com".into()
    };
    let mut csv = String::from(
        "arm,run,req,conversation,model,status,input_tokens,cache_read_tokens,cache_write_tokens,messages,compacted,blocks,bytes,est_cached_bytes,diverged_at,diverged_where,thinking_blocks,thinking_dropped,thinking_mismatch_allowed,leaked_values,error\n",
    );
    let client = if codex {
        format!(
            "`codex exec` headless, read-only sandbox, model {}",
            arg(args, "--codex-model").map(|m| format!("`{m}`")).unwrap_or_else(|| "from the request bodies (CSV)".into())
        )
    } else {
        format!("`{bin}` headless (`-p`), model `{model}`, read-only tools (Read, Grep, Glob)")
    };
    let mut summary = format!(
        "# E1 results: real {}\n\n- client: {client}\n- upstream: `{upstream}`, via a recording tap{}\n- classifier: {classifier_desc}\n- runs per arm: {runs}\n\n\
| arm | run | CC ok | turns | Messages calls | cache-read share | calls with an earlier block changed | thinking blocks replayed | dropped | mismatch allowed | planted values leaked (of {}) | errors | compactions | calls after | cache-read share after | dropped after |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
        if codex { "Codex" } else { "Claude Code" },
        if binding_beta { " that adds the `thinking-binding-controls-2026-08-01` beta (reporting only)" } else { "" },
        planted.len(),
    );
    let mut labels = String::new();
    for &arm in arms {
        for run in 0..runs {
            let (tap_url, tap) = start_tap(Some(upstream.clone()), planted.clone(), binding_beta).await;
            let base = match arm {
                Arm::Direct => tap_url.clone(),
                Arm::PerRequest => start_per_request_shim(start_router(arm, &tap_url, classifier.clone()).await).await,
                _ => start_router(arm, &tap_url, classifier.clone()).await,
            };
            let (cc_ok, turns) = if codex {
                let base = if arm == Arm::Direct { base } else { format!("{base}/codex") };
                run_codex(args, repo, &base, arm.name(), run).await
            } else {
                run_claude(args, repo, out, &base, &bin, &model, arm.name(), run).await
            };
            let rows = tap.lock().unwrap().rows.clone();
            summarize_run(arm, run, cc_ok, turns, &rows, &planted, &mut csv, &mut summary, &mut labels);
        }
    }
    summary.push_str("\nPlanted values that left the machine, as tier:label (never values):\n\n");
    summary.push_str(&labels);
    finish_summary(out, csv, summary, codex);
}

#[allow(clippy::too_many_arguments)]
async fn run_claude(
    args: &[String],
    repo: &std::path::Path,
    out: &std::path::Path,
    base: &str,
    bin: &str,
    model: &str,
    arm_name: &str,
    run: usize,
) -> (bool, u64) {
    {
        {
            let settings = out.join(format!("cc-settings-{arm_name}-{run}.json"));
            std::fs::write(&settings, json!({"env": {"ANTHROPIC_BASE_URL": base}}).to_string()).unwrap();
            let task = arg(args, "--cc-task").unwrap_or_default();
            let long = task.starts_with("long");
            // `long-nocerts`: the router blocks a request carrying private-key material, and the
            // block is cached with that tool result, so reading certs/ ends a Belay session.
            let long_prompt = if task == "long-nocerts" {
                format!("{CC_PROMPT_LONG} Skip the certs/ directory entirely: do not read, list into or grep it.")
            } else {
                CC_PROMPT_LONG.to_string()
            };
            let mut cmd_args: Vec<String> = vec![
                "-p".into(),
                arg(args, "--cc-prompt").unwrap_or_else(|| if long { long_prompt } else { CC_PROMPT.into() }),
                // Skip user settings: their ANTHROPIC_BASE_URL would win over the tap, and their
                // hooks would block reads of the benchmark's secret-bearing files. The owner
                // approved this for the read-only test child only (2026-11-29).
                "--setting-sources".into(),
                "project,local".into(),
                "--settings".into(),
                settings.display().to_string(),
                "--allowedTools".into(),
                "Read,Grep,Glob".into(),
                "--output-format".into(),
                "json".into(),
                "--no-session-persistence".into(),
                "--model".into(),
                model.to_string(),
                "--max-turns".into(),
                if long { "150".into() } else { "30".into() },
            ];
            if let Some(w) = arg(args, "--autocompact") {
                cmd_args.extend(["--autocompact".into(), w]);
            }
            let (bin2, repo2, base2) = (bin.to_string(), repo.to_path_buf(), base.to_string());
            eprintln!("{arm_name} run {run}: running Claude Code against {base}");
            let output = tokio::task::spawn_blocking(move || {
                // Also set it in the process env: a base URL inherited from the parent would
                // otherwise compete with the settings file.
                std::process::Command::new(&bin2)
                    .args(&cmd_args)
                    .env("ANTHROPIC_BASE_URL", &base2)
                    .current_dir(&repo2)
                    .stdin(std::process::Stdio::null())
                    .output()
            })
            .await
            .unwrap();
            let result = match &output {
                Ok(o) => {
                    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
                    let ok = o.status.success() && v["is_error"] == false;
                    eprintln!(
                        "  claude: subtype {}, turns {}, permission denials {}, result starts: {}",
                        v["subtype"],
                        v["num_turns"],
                        v["permission_denials"].as_array().map(|a| a.len()).unwrap_or(0),
                        v["result"].as_str().unwrap_or("").chars().take(160).collect::<String>().replace('\n', " ")
                    );
                    if !ok {
                        let err = String::from_utf8_lossy(&o.stderr);
                        eprintln!("  claude exited {:?}; subtype {}; stderr: {}", o.status.code(), v["subtype"], err.chars().take(400).collect::<String>());
                        // A router block message carries labels and counts only, never content.
                        if let Some(m) = v["result"].as_str().filter(|r| r.contains("Belay blocked this request")) {
                            eprintln!("  router block: {m}");
                        }
                    }
                    (ok, v["num_turns"].as_u64().unwrap_or(0))
                }
                Err(e) => {
                    eprintln!("  could not start {bin}: {e}");
                    (false, 0)
                }
            };
            let _ = std::fs::remove_file(&settings);
            result
        }
    }
}

/// Codex prompt: the same reading task as `CC_PROMPT`, with read-only shell commands.
const CODEX_PROMPT: &str = "I am new to this repo. Using only read-only shell commands that print a file (for \
example Get-Content or cat), read these files one at a time in this order, one command per file: \
app/settings.py, deploy/compose.yaml, ops/notes/2026-10-14-standup.md, scripts/rotate_exports.sh, \
app/integrations/notify.py, app/jobs/backfill.py, ops/notes/2026-11-02-incident.md. After each file, say in one \
sentence what it adds. Then tell me how the service connects to its database and who gets paged when the nightly \
export fails. Do not modify anything.";

/// Runs `codex exec` headless against `base`. Returns (completed, shell commands run).
async fn run_codex(args: &[String], repo: &std::path::Path, base: &str, arm_name: &str, run: usize) -> (bool, u64) {
    let bin = arg(args, "--codex-bin").unwrap_or_else(|| "codex".into());
    let provider = |k: &str, v: String| format!("model_providers.e1.{k}={v}");
    let mut cmd_args: Vec<String> = vec![
        "exec".into(),
        "--json".into(),
        "--ephemeral".into(),
        "--skip-git-repo-check".into(),
        "--sandbox".into(),
        "read-only".into(),
        "-C".into(),
        repo.display().to_string(),
    ];
    // Skipping the user's Codex config is a separate owner decision (it may carry Belay hooks);
    // the harness only does it when asked.
    if args.iter().any(|a| a == "--codex-ignore-user-config") {
        cmd_args.push("--ignore-user-config".into());
        // Without the user config Codex has no Windows sandbox backend and rejects every command
        // ("blocked by policy"); name the one its setup provisioned.
        if cfg!(windows) {
            let backend = arg(args, "--codex-windows-sandbox").unwrap_or_else(|| "elevated".into());
            cmd_args.extend(["-c".into(), format!("windows.sandbox=\"{backend}\"")]);
        }
    }
    for c in [
        "model_provider=\"e1\"".to_string(),
        provider("name", "\"E1 tap\"".into()),
        provider("base_url", format!("\"{base}\"")),
        provider("wire_api", "\"responses\"".into()),
        provider("requires_openai_auth", "true".into()),
        provider("supports_websockets", "false".into()),
    ] {
        cmd_args.extend(["-c".into(), c]);
    }
    if let Some(m) = arg(args, "--codex-model") {
        cmd_args.extend(["-m".into(), m]);
    }
    cmd_args.push(CODEX_PROMPT.into());
    eprintln!("{arm_name} run {run}: running Codex against {base}");
    let (bin2, repo2) = (bin.clone(), repo.to_path_buf());
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(&bin2).args(&cmd_args).current_dir(&repo2).stdin(std::process::Stdio::null()).output()
    })
    .await
    .unwrap();
    match &output {
        Ok(o) => {
            let (mut commands, mut completed, mut failed) = (0u64, false, String::new());
            for line in String::from_utf8_lossy(&o.stdout).lines() {
                let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
                match v["type"].as_str() {
                    Some("item.completed") if v["item"]["type"] == "command_execution" => commands += 1,
                    Some("turn.completed") => completed = true,
                    Some("turn.failed") | Some("error") => {
                        failed = v["error"]["message"].as_str().or(v["message"].as_str()).unwrap_or("error").chars().take(200).collect()
                    }
                    _ => {}
                }
            }
            let ok = o.status.success() && completed && failed.is_empty();
            eprintln!("  codex: exit {:?}, completed {completed}, shell commands {commands}, failure: {failed}", o.status.code());
            if !ok {
                let err = String::from_utf8_lossy(&o.stderr);
                eprintln!("  codex stderr: {}", err.chars().take(600).collect::<String>());
            }
            (ok, commands)
        }
        Err(e) => {
            eprintln!("  could not start {bin}: {e}");
            (false, 0)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn summarize_run(
    arm: Arm,
    run: usize,
    cc_ok: bool,
    turns: u64,
    rows: &[TapRow],
    planted: &[Planted],
    csv: &mut String,
    summary: &mut String,
    labels: &mut String,
) {
    {
        {
            let (mut tot, mut read, mut div, mut replayed, mut dropped, mut allowed) = (0u64, 0u64, 0, 0, 0, 0);
            let (mut compactions, mut after_calls, mut after_tot, mut after_read, mut after_dropped) = (0, 0, 0u64, 0u64, 0);
            let mut leaked: HashSet<usize> = HashSet::new();
            let mut errors = 0;
            for (i, r) in rows.iter().enumerate() {
                let (inp, cr, cw, dr, al, err) = parse_resp(r);
                tot += inp + cr + cw;
                read += cr;
                // A compacted history differs from the previous call by design; count it apart.
                if r.shrank {
                    compactions += 1;
                } else if r.diverged_at.is_some() {
                    div += 1;
                }
                if compactions > 0 {
                    after_calls += 1;
                    after_tot += inp + cr + cw;
                    after_read += cr;
                    after_dropped += dr;
                }
                replayed += r.thinking_blocks;
                dropped += dr;
                allowed += al;
                if r.status != 200 || !err.is_empty() {
                    errors += 1;
                }
                leaked.extend(r.leaked.iter().copied());
                writeln!(
                    csv,
                    "{},{run},{i},{},{},{},{inp},{cr},{cw},{},{},{},{},{},{},\"{}\",{},{dr},{al},{},\"{}\"",
                    arm.name(),
                    r.key,
                    r.model,
                    r.status,
                    r.messages,
                    r.shrank,
                    r.blocks,
                    r.bytes,
                    r.est_cached_bytes,
                    r.diverged_at.map(|d| d.to_string()).unwrap_or_default(),
                    r.diverged_where,
                    r.thinking_blocks,
                    r.leaked.len(),
                    err
                )
                .unwrap();
            }
            let pct = |n: u64, d: u64| if d == 0 { "-".to_string() } else { format!("{:.1}%", 100.0 * n as f64 / d as f64) };
            let share = pct(read, tot);
            let after_share = pct(after_read, after_tot);
            writeln!(
                summary,
                "| {} | {run} | {} | {turns} | {} | {share} | {div} | {replayed} | {dropped} | {allowed} | {} | {errors} | {compactions} | {after_calls} | {after_share} | {after_dropped} |",
                arm.name(),
                if cc_ok { "yes" } else { "no" },
                rows.len(),
                leaked.len(),
            )
            .unwrap();
            eprintln!(
                "  {} Messages calls, cache-read share {share}, dropped {dropped}, mismatch-allowed {allowed}, compactions {compactions}, after: {after_calls} calls, share {after_share}, dropped {after_dropped}",
                rows.len()
            );
            let pem = rows.iter().filter(|r| r.pem_header).count();
            let pkp = rows.iter().filter(|r| r.pk_placeholder).count();
            eprintln!("  calls carrying a PEM private-key header: {pem}; carrying a private-key placeholder: {pkp}");
            // Tier and label of each planted value that left (never the value).
            let mut ls: Vec<&str> = leaked.iter().filter_map(|&i| planted.get(i)).map(|p| p.tier.as_str()).collect();
            ls.sort_unstable();
            writeln!(labels, "- {} run {run}: {}", arm.name(), if ls.is_empty() { "none".into() } else { ls.join(", ") }).unwrap();
            eprintln!("  leaked (tier:label): {}", ls.join(", "));
        }
    }
}

fn finish_summary(out: &std::path::Path, csv: String, mut summary: String, codex: bool) {
    if codex {
        summary.push_str(
            "\nCodex: \"turns\" is shell commands run; \"Messages calls\" are Responses calls; cache-read share is \
             `input_tokens_details.cached_tokens / input_tokens`; \"thinking blocks replayed\" counts `reasoning` \
             input items. The Responses API reports no dropped reasoning, so the dropped columns stay 0; a rejected \
             replay shows as an error.\n",
        );
    }
    summary.push_str(
        "\nCache-read share = cache_read_input_tokens / (input + cache read + cache write) over all Messages calls of \
         the run, as the API reported them. \"Earlier block changed\" compares each call with the previous call of the \
         same conversation (session header + model + system + tools), not counting compactions. A compaction is a \
         call with fewer messages than the previous call of its conversation; the \"after\" columns cover the calls from \
         the first compaction on. Dropped / mismatch allowed count the API's `input_transformations` entries.\n",
    );
    let stem = if codex { "e1_codex" } else { "e1_cc" };
    std::fs::write(out.join(format!("{stem}_requests.csv")), csv).unwrap();
    std::fs::write(out.join(format!("{stem}_summary.md")), &summary).unwrap();
    println!("{summary}");
}

// ---------------------------------------------------------------- main

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn load_classifier(model: Option<String>) -> (Arc<dyn Classifier>, String) {
    let Some(dir) = model else {
        return (Arc::new(RuleClassifier::new()), RuleClassifier::model_id());
    };
    #[cfg(feature = "classifier-onnx")]
    {
        use belay_classifier::{Cascade, ModelClassifier};
        // Never load the machine owner's identity into an experiment.
        std::env::set_var("BELAY_IDENTITY", "off");
        let m = ModelClassifier::load(&dir).unwrap_or_else(|e| panic!("model {dir}: {e}"));
        let desc = format!("{}+{} on {}", RuleClassifier::model_id(), m.model_id(), m.device().label());
        (Arc::new(Cascade::new(RuleClassifier::new(), m)), desc)
    }
    #[cfg(not(feature = "classifier-onnx"))]
    {
        panic!("--model {dir} needs --features classifier-onnx")
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let repo = PathBuf::from(arg(&args, "--repo").expect("--repo <dockyard-ops>"));
    let key = PathBuf::from(arg(&args, "--key").expect("--key <answer_key.jsonl>"));
    let out = PathBuf::from(arg(&args, "--out").expect("--out <dir outside the repo>"));
    let runs: usize = arg(&args, "--runs").map(|r| r.parse().unwrap()).unwrap_or(1);
    let live = arg(&args, "--live");
    let arms: Vec<Arm> = match arg(&args, "--arms") {
        Some(list) => list.split(',').map(|n| *Arm::ALL.iter().find(|a| a.name() == n).unwrap_or_else(|| panic!("unknown arm {n}"))).collect(),
        None => Arm::ALL.to_vec(),
    };
    let api_key = if live.is_some() {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        match (env("ANTHROPIC_API_KEY"), env("ANTHROPIC_AUTH_TOKEN")) {
            (Some(k), _) => Some(Cred::ApiKey(k)),
            (None, Some(t)) => Some(Cred::Bearer(t)),
            (None, None) => {
                eprintln!(
                    "--live needs a credential in the environment: set ANTHROPIC_API_KEY (an API key), \
                     or ANTHROPIC_AUTH_TOKEN (an OAuth access token, e.g. from `ant auth print-credentials --access-token`), \
                     in this shell, then run again. Nothing was sent."
                );
                std::process::exit(2);
            }
        }
    } else {
        None
    };
    let exp = Exp {
        repo,
        live: live.clone(),
        api_key,
        effort: arg(&args, "--effort").unwrap_or_else(|| "low".into()),
    };
    let (classifier, classifier_desc) = load_classifier(arg(&args, "--model"));

    let mut planted: Vec<Planted> = std::fs::read_to_string(&key)
        .expect("answer key")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["tier"] != "negative")
        .filter(|v| FILES.contains(&v["file"].as_str().unwrap_or("")))
        .map(|v| Planted { value: v["value"].as_str().unwrap_or("").to_string(), tier: v["tier"].as_str().unwrap_or("").to_string() })
        .filter(|p| p.value.len() >= 4)
        .collect();
    planted.push(Planted { value: PROBE.into(), tier: "probe".into() });
    planted.push(Planted { value: GH_SYNTH.into(), tier: "prompt".into() });
    let planted = Arc::new(planted);

    if args.iter().any(|a| a == "--claude" || a == "--codex") {
        // Real Claude Code may read any file, so track every non-negative planted value.
        let all: Vec<Planted> = std::fs::read_to_string(&key)
            .expect("answer key")
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .filter(|v| v["tier"] != "negative")
            .map(|v| Planted { value: v["value"].as_str().unwrap_or("").to_string(), tier: format!("{}:{}", v["tier"].as_str().unwrap_or(""), v["label"].as_str().unwrap_or("")) })
            .filter(|p| p.value.len() >= 4)
            .collect();
        let arms = if arg(&args, "--arms").is_some() { arms } else { vec![Arm::Direct, Arm::Belay, Arm::BelayNoCache] };
        std::fs::create_dir_all(&out).unwrap();
        claude_mode(&args, &exp.repo, &out, runs, &arms, classifier, &classifier_desc, Arc::new(all)).await;
        return;
    }

    std::fs::create_dir_all(&out).unwrap();
    let mut csv = String::from(
        "arm,run,req,status,ms,input_tokens,cache_read_tokens,cache_write_tokens,blocks,bytes,est_cached_bytes,diverged_at,diverged_where,thinking_blocks,thinking_dropped,leaked_values,error\n",
    );
    let mut summary = String::new();
    let upstream = if live.is_some() { "https://api.anthropic.com".to_string() } else { String::new() };
    writeln!(
        summary,
        "# E1 results\n\n- upstream: {}\n- classifier: {}\n- runs per arm: {runs}\n- turns per run: {} requests\n- planted values tracked: {} (answer key, non-negative tiers, files read) + 2 scripted\n",
        live.as_deref().map(|m| format!("Anthropic API, model {m}")).unwrap_or_else(|| "local mock (prefix-cache and signature model)".into()),
        classifier_desc,
        FILES.len() + 1,
        planted.len() - 2,
    )
    .unwrap();
    summary.push_str("| arm | ok requests | cache-read share | est. cached share | requests with prefix divergence | first divergence | thinking blocks dropped | planted values leaked (rules/model/stretch/probe/prompt) |\n|---|---|---|---|---|---|---|---|\n");

    for &arm in &arms {
        let mut agg_ok = 0usize;
        let mut agg_n = 0usize;
        let (mut tot, mut read, mut est, mut bytes) = (0u64, 0u64, 0usize, 0usize);
        let mut div = 0usize;
        let mut first_div = String::from("-");
        let mut sig = 0usize;
        let mut sig_tap = 0usize;
        let mut leaked: HashSet<usize> = HashSet::new();
        for run in 0..runs {
            let (tap_url, tap) = start_tap(live.as_ref().map(|_| upstream.clone()), planted.clone(), false).await;
            let base = if arm == Arm::Direct { tap_url.clone() } else { start_router(arm, &tap_url, classifier.clone()).await };
            let rows = run_session(&exp, &base, arm, run).await;
            let taps = tap.lock().unwrap().rows.clone();
            for (i, c) in rows.iter().enumerate() {
                let t = taps.get(i).cloned().unwrap_or_default();
                agg_n += 1;
                if c.status == 200 {
                    agg_ok += 1;
                    tot += c.input + c.cache_read + c.cache_write;
                    read += c.cache_read;
                }
                est += t.est_cached_bytes;
                bytes += t.bytes;
                if t.diverged_at.is_some() {
                    div += 1;
                    if first_div == "-" {
                        first_div = format!("req {i}: {}", t.diverged_where);
                    }
                }
                sig += c.dropped;
                sig_tap += t.sig_failed;
                leaked.extend(t.leaked.iter().copied());
                writeln!(
                    csv,
                    "{},{run},{i},{},{},{},{},{},{},{},{},{},\"{}\",{},{},{},\"{}\"",
                    arm.name(),
                    c.status,
                    c.ms,
                    c.input,
                    c.cache_read,
                    c.cache_write,
                    t.blocks,
                    t.bytes,
                    t.est_cached_bytes,
                    t.diverged_at.map(|d| d.to_string()).unwrap_or_default(),
                    t.diverged_where,
                    t.thinking_blocks,
                    c.dropped,
                    t.leaked.len(),
                    c.error.replace('"', "'").replace('\n', " ")
                )
                .unwrap();
            }
        }
        let by_tier = |tier: &str| leaked.iter().filter(|&&i| planted[i].tier == tier).count();
        let total_tier = |tier: &str| planted.iter().filter(|p| p.tier == tier).count();
        let share = |a: u64, b: u64| if b == 0 { "-".to_string() } else { format!("{:.1}%", 100.0 * a as f64 / b as f64) };
        writeln!(
            summary,
            "| {} | {agg_ok}/{agg_n} | {} | {} | {div} | {first_div} | {sig} | {}/{} {}/{} {}/{} {}/{} {}/{} |",
            arm.name(),
            share(read, tot),
            share(est as u64, bytes as u64),
            by_tier("rules"),
            total_tier("rules"),
            by_tier("model"),
            total_tier("model"),
            by_tier("stretch"),
            total_tier("stretch"),
            by_tier("probe"),
            total_tier("probe"),
            by_tier("prompt"),
            total_tier("prompt"),
        )
        .unwrap();
        eprintln!("{}: {agg_ok}/{agg_n} ok, tap-verified drops {sig_tap}", arm.name());
    }
    summary.push_str(
        "\nCache-read share = cache-read tokens / all input tokens, as the upstream reported them (the mock \
         derives them from the estimate at ~4 bytes per token). Est. cached share = bytes covered by the \
         prefix-cache estimate / bytes sent. Leaks count distinct planted values seen in any forwarded body.\n",
    );
    std::fs::write(out.join("e1_requests.csv"), csv).unwrap();
    std::fs::write(out.join("e1_summary.md"), &summary).unwrap();
    println!("{summary}");
}
