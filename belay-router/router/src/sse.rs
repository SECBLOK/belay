//! Streaming placeholder restore for SSE responses.
//!
//! Upstream bytes pass through untouched EXCEPT text-bearing delta events
//! that contain (part of) a placeholder:
//!
//! * Anthropic: `content_block_delta` with `text_delta` (`delta.text`) or
//!   `input_json_delta` (`delta.partial_json`, a JSON fragment: values are
//!   inserted JSON-escaped).
//! * OpenAI Responses: `response.output_text.delta`,
//!   `response.function_call_arguments.delta` (JSON-escaped) and
//!   `response.custom_tool_call_input.delta`, plus the `*.done` /
//!   `response.output_item.done` / `response.completed` events that repeat the
//!   full text (Codex builds its history from `output_item.done`).
//!
//! A placeholder can be split across deltas (and across TCP chunks). The
//! restorer holds back a trailing partial placeholder per content block and
//! prepends it to that block's next delta; when the block ends it flushes any
//! remainder as a synthetic delta cloned from the block's last delta event.
//! Thinking/signature deltas, `ping`, errors and every other event are
//! forwarded as the exact upstream bytes.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;

use crate::vault::{holdback_len, RestoreTable, PLACEHOLDER_OPEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialect {
    Anthropic,
    OpenAiResponses,
}

/// What an event means to the restorer.
enum Action {
    /// A text delta: `ptr` is the JSON pointer of the text field.
    Delta { key: String, ptr: &'static str, json_escape: bool },
    /// Flush pending text for `key` (or every key when `None`), then restore
    /// any placeholders in the event's full-text fields.
    FlushThenFull { key: Option<String> },
    Pass,
}

struct Pending {
    held: String,
    /// The last delta event of this block, re-used to synthesize a flush.
    template: Value,
    event_name: Option<String>,
    ptr: &'static str,
    json_escape: bool,
}

pub struct SseRestorer {
    dialect: Dialect,
    table: Arc<RestoreTable>,
    buf: Vec<u8>,
    pending: HashMap<String, Pending>,
}

/// Raw bytes of `⟦` (U+27E6) and its JSON `\u` escape (both cases).
const OPEN_BRACKET_UTF8: &[u8] = "⟦".as_bytes();

fn may_contain_placeholder(frame: &[u8]) -> bool {
    contains(frame, OPEN_BRACKET_UTF8) || contains(frame, b"\\u27e6") || contains(frame, b"\\u27E6")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Index just past the first frame terminator (`\n\n` or `\r\n\r\n`).
fn frame_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

struct ParsedFrame {
    event: Option<String>,
    data: Value,
}

fn parse_frame(frame: &[u8]) -> Option<ParsedFrame> {
    let text = std::str::from_utf8(frame).ok()?;
    let mut event = None;
    let mut data = String::new();
    let mut has_data = false;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if let Some(v) = line.strip_prefix("event:") {
            event = Some(v.trim_start().to_string());
        } else if let Some(v) = line.strip_prefix("data:") {
            if has_data {
                data.push('\n');
            }
            data.push_str(v.strip_prefix(' ').unwrap_or(v));
            has_data = true;
        }
    }
    if !has_data {
        return None;
    }
    Some(ParsedFrame { event, data: serde_json::from_str(&data).ok()? })
}

fn render_frame(event: Option<&str>, data: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(e) = event {
        out.extend_from_slice(b"event: ");
        out.extend_from_slice(e.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(b"data: ");
    out.extend_from_slice(serde_json::to_string(data).expect("value serializes").as_bytes());
    out.extend_from_slice(b"\n\n");
    out
}

fn classify(dialect: Dialect, data: &Value) -> Action {
    let ty = data.get("type").and_then(Value::as_str).unwrap_or("");
    let s = |v: Option<&Value>| match v {
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    };
    match dialect {
        Dialect::Anthropic => match ty {
            "content_block_delta" => {
                let key = s(data.get("index"));
                match data.pointer("/delta/type").and_then(Value::as_str) {
                    Some("text_delta") => Action::Delta { key, ptr: "/delta/text", json_escape: false },
                    Some("input_json_delta") => {
                        Action::Delta { key, ptr: "/delta/partial_json", json_escape: true }
                    }
                    _ => Action::Pass, // thinking_delta, signature_delta, citations_delta
                }
            }
            "content_block_stop" => Action::FlushThenFull { key: Some(s(data.get("index"))) },
            "message_delta" | "message_stop" => Action::FlushThenFull { key: None },
            _ => Action::Pass,
        },
        Dialect::OpenAiResponses => {
            let item = s(data.get("item_id"));
            match ty {
                "response.output_text.delta" => Action::Delta {
                    key: format!("{item}:{}", s(data.get("content_index"))),
                    ptr: "/delta",
                    json_escape: false,
                },
                "response.function_call_arguments.delta" => {
                    Action::Delta { key: item, ptr: "/delta", json_escape: true }
                }
                "response.custom_tool_call_input.delta" => {
                    Action::Delta { key: item, ptr: "/delta", json_escape: false }
                }
                "response.output_text.done" => Action::FlushThenFull {
                    key: Some(format!("{item}:{}", s(data.get("content_index")))),
                },
                "response.function_call_arguments.done" | "response.custom_tool_call_input.done" => {
                    Action::FlushThenFull { key: Some(item) }
                }
                "response.content_part.done"
                | "response.output_item.done"
                | "response.completed"
                | "response.incomplete"
                | "response.done" => Action::FlushThenFull { key: None },
                _ => Action::Pass,
            }
        }
    }
}

/// Restore placeholders in every string of a full JSON value, skipping
/// thinking/reasoning content and signatures. Strings under `arguments` /
/// `partial_json` are JSON text, so values go in JSON-escaped. Returns true
/// when anything changed.
pub fn restore_value(v: &mut Value, table: &RestoreTable) -> bool {
    restore_value_inner(v, table, false)
}

fn restore_value_inner(v: &mut Value, table: &RestoreTable, json_text: bool) -> bool {
    match v {
        Value::String(s) => {
            if !s.contains(PLACEHOLDER_OPEN) {
                return false;
            }
            match table.restore(s, json_text) {
                std::borrow::Cow::Owned(new) => {
                    *s = new;
                    true
                }
                std::borrow::Cow::Borrowed(_) => false,
            }
        }
        Value::Array(items) => {
            let mut changed = false;
            for i in items {
                changed |= restore_value_inner(i, table, json_text);
            }
            changed
        }
        Value::Object(map) => {
            if matches!(
                map.get("type").and_then(Value::as_str),
                Some("thinking" | "redacted_thinking" | "reasoning")
            ) {
                return false;
            }
            let mut changed = false;
            for (k, val) in map.iter_mut() {
                if matches!(k.as_str(), "signature" | "encrypted_content") {
                    continue;
                }
                let jt = matches!(k.as_str(), "arguments" | "partial_json");
                changed |= restore_value_inner(val, table, jt);
            }
            changed
        }
        _ => false,
    }
}

impl SseRestorer {
    pub fn new(dialect: Dialect, table: Arc<RestoreTable>) -> SseRestorer {
        SseRestorer { dialect, table, buf: Vec::new(), pending: HashMap::new() }
    }

    /// Feed one upstream chunk; returns the bytes to send downstream now.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        while let Some(end) = frame_end(&self.buf) {
            let frame: Vec<u8> = self.buf.drain(..end).collect();
            self.process_frame(&frame, &mut out);
        }
        out
    }

    /// End of stream: flush held text and any trailing partial frame.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.flush(None, &mut out);
        out.append(&mut self.buf);
        out
    }

    fn flush(&mut self, key: Option<&str>, out: &mut Vec<u8>) {
        let keys: Vec<String> = match key {
            Some(k) => vec![k.to_string()],
            None => {
                let mut ks: Vec<String> = self.pending.keys().cloned().collect();
                ks.sort();
                ks
            }
        };
        for k in keys {
            let Some(mut p) = self.pending.remove(&k) else { continue };
            if p.held.is_empty() {
                continue;
            }
            let restored = self.table.restore(&p.held, p.json_escape).into_owned();
            if let Some(slot) = p.template.pointer_mut(p.ptr) {
                *slot = Value::String(restored);
                out.extend(render_frame(p.event_name.as_deref(), &p.template));
            }
        }
    }

    fn process_frame(&mut self, frame: &[u8], out: &mut Vec<u8>) {
        // Fast path: nothing held and no placeholder bytes => exact passthrough.
        if self.pending.values().all(|p| p.held.is_empty()) && !may_contain_placeholder(frame) {
            return out.extend_from_slice(frame);
        }
        let Some(mut parsed) = parse_frame(frame) else {
            return out.extend_from_slice(frame);
        };
        match classify(self.dialect, &parsed.data) {
            Action::Pass => out.extend_from_slice(frame),
            Action::FlushThenFull { key } => {
                self.flush(key.as_deref(), out);
                if may_contain_placeholder(frame) && restore_value(&mut parsed.data, &self.table) {
                    out.extend(render_frame(parsed.event.as_deref(), &parsed.data));
                } else {
                    out.extend_from_slice(frame);
                }
            }
            Action::Delta { key, ptr, json_escape } => {
                let Some(field) = parsed.data.pointer(ptr).and_then(Value::as_str) else {
                    return out.extend_from_slice(frame);
                };
                let prior = self.pending.get(&key).map(|p| p.held.as_str()).unwrap_or("");
                let had_prior = !prior.is_empty();
                let text = format!("{prior}{field}");
                let hold = holdback_len(&text);
                let (emit, held) = text.split_at(text.len() - hold);
                let restored = self.table.restore(emit, json_escape);
                let unchanged = !had_prior && hold == 0 && matches!(restored, std::borrow::Cow::Borrowed(_));
                let restored = restored.into_owned();
                let held = held.to_string();

                let mut template = parsed.data.clone();
                if let Some(slot) = template.pointer_mut(ptr) {
                    *slot = Value::String(String::new());
                }
                self.pending.insert(
                    key,
                    Pending { held, template, event_name: parsed.event.clone(), ptr, json_escape },
                );

                if unchanged {
                    out.extend_from_slice(frame);
                } else if !restored.is_empty() {
                    if let Some(slot) = parsed.data.pointer_mut(ptr) {
                        *slot = Value::String(restored);
                    }
                    out.extend(render_frame(parsed.event.as_deref(), &parsed.data));
                }
                // else: everything was held back; emit nothing for this event.
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{RestorePolicy, Vault};

    // Synthetic; split so Belay's own content scan of this source skips it.
    const SECRET: &str = concat!("ghp_", "R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo");
    const TRICKY: &str = "p\"w\\d!x9Q";

    fn table() -> (Arc<RestoreTable>, String, String) {
        let mut v = Vault::new();
        let a = v.placeholder_for(SECRET, "SECRET.ACCESS_TOKEN");
        let b = v.placeholder_for(TRICKY, "SECRET.PASSWORD");
        (v.restore_table(RestorePolicy::Secrets), a, b)
    }

    fn ev(name: &str, data: Value) -> String {
        format!("event: {name}\ndata: {}\n\n", serde_json::to_string(&data).unwrap())
    }

    /// Anthropic stream: thinking block, text block with a placeholder split
    /// over three deltas, tool_use block with a placeholder in partial_json.
    fn anthropic_stream(a: &str, b: &str) -> String {
        let a_chars: Vec<char> = a.chars().collect();
        let (a1, rest) = a_chars.split_at(3);
        let (a2, a3) = rest.split_at(10);
        let s = |c: &[char]| c.iter().collect::<String>();
        let mut out = String::new();
        out += &ev("message_start", serde_json::json!({"type":"message_start","message":{"id":"msg_1","content":[]}}));
        out += &ev("content_block_start", serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"the key is ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧ hmm"}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCgIYAhIM1gbcDa9GJwZA2b3hGgxRdm"}}));
        out += &ev("content_block_stop", serde_json::json!({"type":"content_block_stop","index":0}));
        out += "event: ping\ndata: {\"type\": \"ping\"}\n\n";
        out += &ev("content_block_start", serde_json::json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":format!("Use {}", s(a1))}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":s(a2)}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":format!("{} now.", s(a3))}}));
        out += &ev("content_block_stop", serde_json::json!({"type":"content_block_stop","index":1}));
        out += &ev("content_block_start", serde_json::json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"command\": \"login --pw "}}));
        out += &ev("content_block_delta", serde_json::json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":format!("{b}\"}}")}}));
        out += &ev("content_block_stop", serde_json::json!({"type":"content_block_stop","index":2}));
        out += &ev("message_delta", serde_json::json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}));
        out += &ev("message_stop", serde_json::json!({"type":"message_stop"}));
        out
    }

    /// Re-assemble what a client would see: concatenated text per block.
    fn collect_anthropic(bytes: &[u8]) -> (String, String, Vec<String>) {
        let text = std::str::from_utf8(bytes).unwrap();
        let (mut out_text, mut json, mut raw_thinking) = (String::new(), String::new(), Vec::new());
        for frame in text.split("\n\n").filter(|f| !f.is_empty()) {
            let p = parse_frame(format!("{frame}\n\n").as_bytes()).unwrap();
            match p.data.pointer("/delta/type").and_then(Value::as_str) {
                Some("text_delta") => out_text += p.data["delta"]["text"].as_str().unwrap(),
                Some("input_json_delta") => json += p.data["delta"]["partial_json"].as_str().unwrap(),
                Some("thinking_delta") | Some("signature_delta") => raw_thinking.push(frame.to_string()),
                _ => {}
            }
        }
        (out_text, json, raw_thinking)
    }

    #[test]
    fn restores_across_every_chunk_boundary() {
        let (t, a, b) = table();
        let stream = anthropic_stream(&a, &b);
        let bytes = stream.as_bytes();
        // Split the byte stream at every possible position (including inside
        // multi-byte chars and inside the placeholder).
        for cut in 0..=bytes.len() {
            let mut r = SseRestorer::new(Dialect::Anthropic, t.clone());
            let mut out = r.push(&bytes[..cut]);
            out.extend(r.push(&bytes[cut..]));
            out.extend(r.finish());
            let (text, json, _) = collect_anthropic(&out);
            assert_eq!(text, format!("Use {SECRET} now."), "cut at {cut}");
            let input: Value = serde_json::from_str(&json).unwrap();
            assert_eq!(input["command"], format!("login --pw {TRICKY}"), "cut at {cut}");
        }
    }

    #[test]
    fn byte_at_a_time_stream() {
        let (t, a, b) = table();
        let stream = anthropic_stream(&a, &b);
        let mut r = SseRestorer::new(Dialect::Anthropic, t);
        let mut out = Vec::new();
        for byte in stream.as_bytes() {
            out.extend(r.push(std::slice::from_ref(byte)));
        }
        out.extend(r.finish());
        let (text, _, _) = collect_anthropic(&out);
        assert_eq!(text, format!("Use {SECRET} now."));
    }

    #[test]
    fn thinking_and_signature_frames_are_byte_identical() {
        let (t, a, b) = table();
        let stream = anthropic_stream(&a, &b);
        let mut r = SseRestorer::new(Dialect::Anthropic, t);
        let mut out = r.push(stream.as_bytes());
        out.extend(r.finish());
        let out = String::from_utf8(out).unwrap();
        let (_, _, thinking) = collect_anthropic(out.as_bytes());
        let (_, _, original) = collect_anthropic(stream.as_bytes());
        assert_eq!(thinking, original);
        // The placeholder inside thinking is NOT restored.
        assert!(out.contains("the key is ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧ hmm"));
        // Ping and message_stop pass through as the exact upstream bytes.
        assert!(out.contains("event: ping\ndata: {\"type\": \"ping\"}\n\n"));
    }

    #[test]
    fn stream_without_placeholders_is_byte_identical() {
        let (t, _, _) = table();
        let stream = anthropic_stream("plain text without any vault value", "\"ls -la\"");
        let mut r = SseRestorer::new(Dialect::Anthropic, t);
        let mut out = Vec::new();
        for chunk in stream.as_bytes().chunks(7) {
            out.extend(r.push(chunk));
        }
        out.extend(r.finish());
        assert_eq!(out, stream.as_bytes());
    }

    #[test]
    fn unknown_placeholder_passes_through() {
        let (t, _, _) = table();
        let stream = ev(
            "content_block_delta",
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"x ⟦BELAY:PII.EMAIL:7⟧ y"}}),
        );
        let mut r = SseRestorer::new(Dialect::Anthropic, t);
        let mut out = r.push(stream.as_bytes());
        out.extend(r.finish());
        assert_eq!(out, stream.as_bytes());
    }

    #[test]
    fn openai_responses_deltas_and_done_events() {
        let (t, a, b) = table();
        let (a1, a2) = a.split_at("⟦BELAY:SEC".len());
        let mut s = String::new();
        s += &ev("response.output_text.delta", serde_json::json!({"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":format!("token {a1}")}));
        s += &ev("response.output_text.delta", serde_json::json!({"type":"response.output_text.delta","item_id":"msg_1","output_index":0,"content_index":0,"delta":format!("{a2}!")}));
        s += &ev("response.output_text.done", serde_json::json!({"type":"response.output_text.done","item_id":"msg_1","output_index":0,"content_index":0,"text":format!("token {a}!")}));
        let args = format!("{{\"cmd\":\"login {b}\"}}");
        s += &ev("response.function_call_arguments.delta", serde_json::json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":1,"delta":args}));
        s += &ev("response.output_item.done", serde_json::json!({"type":"response.output_item.done","output_index":1,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"shell","arguments":args}}));
        s += &ev("response.output_item.done", serde_json::json!({"type":"response.output_item.done","output_index":2,"item":{"type":"reasoning","id":"rs_1","encrypted_content":"gAAA⟦BELAY:SECRET.ACCESS_TOKEN:1⟧","summary":[]}}));

        let mut r = SseRestorer::new(Dialect::OpenAiResponses, t);
        let mut out = Vec::new();
        for chunk in s.as_bytes().chunks(5) {
            out.extend(r.push(chunk));
        }
        out.extend(r.finish());
        let out = String::from_utf8(out).unwrap();

        let mut deltas = String::new();
        let mut done_text = None;
        let mut item_args = None;
        let mut reasoning = None;
        for frame in out.split("\n\n").filter(|f| !f.is_empty()) {
            let p = parse_frame(format!("{frame}\n\n").as_bytes()).unwrap();
            match p.data["type"].as_str().unwrap() {
                "response.output_text.delta" => deltas += p.data["delta"].as_str().unwrap(),
                "response.output_text.done" => done_text = Some(p.data["text"].as_str().unwrap().to_string()),
                "response.output_item.done" if p.data["item"]["type"] == "function_call" => {
                    item_args = Some(p.data["item"]["arguments"].as_str().unwrap().to_string())
                }
                "response.output_item.done" => reasoning = Some(frame.to_string()),
                _ => {}
            }
        }
        assert_eq!(deltas, format!("token {SECRET}!"));
        assert_eq!(done_text.unwrap(), format!("token {SECRET}!"));
        let parsed: Value = serde_json::from_str(&item_args.unwrap()).unwrap();
        assert_eq!(parsed["cmd"], format!("login {TRICKY}"));
        // Reasoning items (encrypted_content) are never rewritten.
        assert!(reasoning.unwrap().contains("gAAA⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"));
    }
}
