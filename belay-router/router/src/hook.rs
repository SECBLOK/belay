//! Claude Code hooks: inspect what a session is about to show its model, for sessions whose
//! model traffic does not pass through the router (the Claude desktop app's Code tab keeps its
//! own API address, so `ANTHROPIC_BASE_URL` does not reach it).
//!
//! Claude Code posts each hook's JSON input to [`PATH`] (`"type": "http"` hooks, registered by
//! `belay router install --agent claude-code --hooks`) and applies the JSON this module answers
//! with:
//!
//! | Hook | What happens |
//! |---|---|
//! | `PostToolUse` | Every string and image in the tool's result is classified like a tool result in a routed request. Sensitive values are replaced by the session's placeholders, an image with sensitive text by the text read from it, and a result that blocks by a notice (`updatedToolOutput`). |
//! | `PreToolUse` | Placeholders in the tool's input are turned back into their values, under the router's restore policy (`updatedInput`), so the agent can still use a value it never saw. |
//! | `UserPromptSubmit` | A prompt with sensitive content is blocked. A hook cannot rewrite a prompt, so it cannot be redacted. |
//!
//! Limits, all of them the hook interface's: a prompt can only be blocked, not redacted; images
//! pasted or attached to a prompt are not given to the hook; content Claude Code adds without a
//! tool call (memory files, `CLAUDE.md`) is not seen; and when this endpoint cannot be reached, a
//! `PostToolUse` hook does not hold the tool's result back even with `"onFailure": "block"`. The
//! `PreToolUse` hook does stop the call in that case, which is why all three are registered
//! with `"onFailure": "block"`: with the router down, tools do not run and prompts are not sent.

use belay_classifier::{Decision, Kind, Profile};
use serde_json::{json, Map, Value};

use crate::transform::{placeholder_ranges, Ctx, ImageSrc};
use crate::vault::{RestorePolicy, RestoreTable, PLACEHOLDER_OPEN};

/// Where Claude Code posts hook input.
pub const PATH: &str = "/belay/hook";

/// Keys whose string values name a shape or a place, never content.
const SKIP_KEYS: &[&str] = &["type", "filePath", "file_path", "mode", "mimeType", "mime_type", "media_type"];
/// Keys holding an encoded document (a PDF `Read`): not text, and not inspected.
const ENCODED_KEYS: &[&str] = &["base64"];
/// Most labels named in a blocked prompt's message.
const MAX_LABELS: usize = 6;

/// The answer to one hook call.
pub struct Reply {
    /// The hook's JSON output (`{}`: nothing to change).
    pub body: Value,
    pub event: String,
    pub tool: String,
    /// What was done, for the audit row: `original`, `redacted`, `blocked` or `restored`.
    pub action: &'static str,
    /// Whether the call is worth an audit row (something was inspected or changed).
    pub audit: bool,
}

/// Answer one hook call. Findings, reasons and counts accumulate in `ctx.out`.
pub fn handle(ctx: &mut Ctx, restore: RestorePolicy, input: &Value) -> Reply {
    let event = input.get("hook_event_name").and_then(Value::as_str).unwrap_or("").to_string();
    let tool = input.get("tool_name").and_then(Value::as_str).unwrap_or("").to_string();
    let (body, action, audit) = match event.as_str() {
        "UserPromptSubmit" => prompt(ctx, input),
        "PreToolUse" => pre_tool(ctx, restore, input),
        "PostToolUse" => post_tool(ctx, &tool, input),
        _ => (json!({}), "original", false),
    };
    Reply { body, event, tool, action, audit }
}

fn unchanged(audit: bool) -> (Value, &'static str, bool) {
    (json!({}), "original", audit)
}

/// Labels of what was found, for a message to the user. Never values.
fn labels(ctx: &Ctx) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for f in ctx.out.findings.iter().chain(&ctx.out.cached_findings) {
        if let Some(l) = f.get("label").and_then(Value::as_str) {
            if !out.iter().any(|x| x == l) {
                out.push(l.to_string());
            }
        }
    }
    out.sort();
    out.truncate(MAX_LABELS);
    out
}

fn prompt(ctx: &mut Ctx, input: &Value) -> (Value, &'static str, bool) {
    let Some(text) = input.get("prompt").and_then(Value::as_str) else {
        return unchanged(false);
    };
    let redacted = ctx.user_text(text, Kind::Prompt, "prompt");
    let decision = ctx.out.decision();
    if ctx.profile == Profile::Observe || decision == Decision::Allow {
        return unchanged(true);
    }
    if decision == Decision::Redact {
        // The owner's own identity values (their name, paths on this machine) are in most
        // prompts. A hook cannot replace them, and blocking every such prompt would make the
        // session unusable, so a prompt whose only findings are those goes out as typed.
        if let Some(r) = &redacted {
            let minted: Vec<&str> =
                placeholder_ranges(r).into_iter().map(|(s, e)| &r[s..e]).filter(|p| !text.contains(p)).collect();
            if !minted.is_empty() && minted.iter().all(|p| ctx.session.vault.is_own_placeholder(p)) {
                ctx.out.reasons.push("own identity values in a prompt are sent as typed: a hook cannot redact a prompt".to_string());
                return unchanged(true);
            }
        }
    }
    let found = labels(ctx);
    let what = if found.is_empty() { ctx.out.reasons.join("; ") } else { found.join(", ") };
    let reason = format!(
        "Belay did not send this prompt: it holds sensitive content ({what}). Nothing left this machine. \
         Remove it and send the prompt again."
    );
    let body = json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true},
    });
    (body, "blocked", true)
}

/// Restore placeholders in every string of `v`. Returns how many strings changed.
fn restore_strings(v: &mut Value, table: &RestoreTable) -> usize {
    match v {
        Value::String(s) => {
            if !s.contains(PLACEHOLDER_OPEN) {
                return 0;
            }
            match table.restore(s, false) {
                std::borrow::Cow::Owned(new) => {
                    *s = new;
                    1
                }
                std::borrow::Cow::Borrowed(_) => 0,
            }
        }
        Value::Array(items) => items.iter_mut().map(|i| restore_strings(i, table)).sum(),
        Value::Object(map) => map.values_mut().map(|x| restore_strings(x, table)).sum(),
        _ => 0,
    }
}

fn pre_tool(ctx: &mut Ctx, restore: RestorePolicy, input: &Value) -> (Value, &'static str, bool) {
    if ctx.profile == Profile::Observe || restore == RestorePolicy::None {
        return unchanged(false);
    }
    let Some(tool_input) = input.get("tool_input") else {
        return unchanged(false);
    };
    let table = ctx.session.vault.restore_table(restore);
    if table.is_empty() {
        return unchanged(false);
    }
    let mut restored = tool_input.clone();
    let n = restore_strings(&mut restored, &table);
    if n == 0 {
        return unchanged(false);
    }
    ctx.out.reasons.push(format!("restored placeholders in {n} string(s) of the tool's input"));
    let body = json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": restored}});
    (body, "restored", true)
}

/// The shape an image was found in, which decides the shape of the text that replaces it.
#[derive(Clone, Copy)]
enum ImageShape {
    /// `Read` of an image file: `{type: "image", file: {base64, type, ..}}`.
    ReadFile,
    /// A content block: `{type: "image", data, mimeType}` or `{type: "image", source: {..}}`.
    Block,
}

/// A part of the tool result that was inspected, by JSON pointer.
enum Seen {
    Text(String),
    List(String),
    Image(String, ImageShape),
}

fn text_value(shape: ImageShape, text: &str, file_path: &str) -> Value {
    match shape {
        ImageShape::ReadFile => {
            let lines = text.lines().count().max(1);
            json!({"type": "text", "file": {"filePath": file_path, "content": text, "numLines": lines, "startLine": 1, "totalLines": lines}})
        }
        ImageShape::Block => json!({"type": "text", "text": text}),
    }
}

/// The media type and base64 data of an image object, with the shape it has.
fn image_parts(map: &Map<String, Value>) -> Option<(String, String, ImageShape)> {
    if map.get("type").and_then(Value::as_str) != Some("image") {
        return None;
    }
    let s = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
    if let Some(file) = map.get("file").and_then(Value::as_object) {
        let data = s(file.get("base64"))?;
        return Some((s(file.get("type")).unwrap_or_else(|| "image/png".into()), data, ImageShape::ReadFile));
    }
    if let Some(src) = map.get("source").and_then(Value::as_object) {
        let data = s(src.get("data"))?;
        return Some((s(src.get("media_type")).unwrap_or_else(|| "image/png".into()), data, ImageShape::Block));
    }
    let data = s(map.get("data"))?;
    let media = s(map.get("mimeType")).or_else(|| s(map.get("mime_type"))).unwrap_or_else(|| "image/png".into());
    Some((media, data, ImageShape::Block))
}

fn pointer_key(k: &str) -> String {
    k.replace('~', "~0").replace('/', "~1")
}

/// Classify every string and image under `v`, replacing what must not be shown. `at` names the
/// place for the audit log, `ptr` is its JSON pointer. Returns whether anything changed.
fn walk(ctx: &mut Ctx, v: &mut Value, at: &str, ptr: &str, file_path: &str, seen: &mut Vec<Seen>) -> bool {
    let replacement: Option<Value> = match v {
        Value::String(s) => {
            if s.is_empty() {
                return false;
            }
            seen.push(Seen::Text(ptr.to_string()));
            ctx.user_text(s, Kind::ToolOutput, at).map(Value::String)
        }
        // A list of one-line strings (file names from a search) is one block, not hundreds.
        Value::Array(items)
            if items.len() > 1 && items.iter().all(|i| matches!(i, Value::String(s) if !s.contains('\n'))) =>
        {
            seen.push(Seen::List(ptr.to_string()));
            let joined = items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join("\n");
            ctx.user_text(&joined, Kind::ToolOutput, at).map(|n| {
                let parts: Vec<&str> = n.split('\n').collect();
                if parts.len() == items.len() {
                    json!(parts)
                } else {
                    // A notice, or a value that ran across items: it no longer lines up, keep it whole.
                    json!([n])
                }
            })
        }
        Value::Array(items) => {
            let mut changed = false;
            for (i, item) in items.iter_mut().enumerate() {
                changed |= walk(ctx, item, &format!("{at}[{i}]"), &format!("{ptr}/{i}"), file_path, seen);
            }
            return changed;
        }
        Value::Object(map) => match image_parts(map) {
            Some((media_type, data, shape)) => {
                seen.push(Seen::Image(ptr.to_string(), shape));
                ctx.image(ImageSrc::Base64 { media_type: &media_type, data: &data }, at)
                    .map(|text| text_value(shape, &text, file_path))
            }
            None => {
                let mut changed = false;
                for (k, x) in map.iter_mut() {
                    if SKIP_KEYS.contains(&k.as_str()) {
                        continue;
                    }
                    if ENCODED_KEYS.contains(&k.as_str()) {
                        if x.as_str().is_some_and(|s| !s.is_empty()) && ctx.out.uninspected.len() < 64 {
                            ctx.out.uninspected.push(format!("{at}.{k}:document"));
                        }
                        continue;
                    }
                    changed |= walk(ctx, x, &format!("{at}.{k}"), &format!("{ptr}/{}", pointer_key(k)), file_path, seen);
                }
                return changed;
            }
        },
        _ => return false,
    };
    match replacement {
        Some(n) => {
            *v = n;
            true
        }
        None => false,
    }
}

/// What the model gets in place of a tool result that blocks. Names what was found, never values.
fn withheld_notice(reasons: &[String]) -> String {
    format!(
        "[Belay withheld this tool result: {}. Its content was not passed on. \
         The user can see what was found in Belay's activity log.]",
        reasons.join("; ")
    )
}

/// Replace every inspected part of `v` so nothing of a blocked result is left.
fn withhold(v: &mut Value, seen: &[Seen], notice: &str, file_path: &str) {
    let mut first = true;
    for part in seen {
        let (ptr, new) = match part {
            Seen::Text(p) => (p, Value::String(if first { notice.to_string() } else { String::new() })),
            Seen::List(p) => (p, if first { json!([notice]) } else { json!([]) }),
            Seen::Image(p, shape) => (p, text_value(*shape, notice, file_path)),
        };
        if let Some(slot) = v.pointer_mut(ptr) {
            *slot = new;
            first = false;
        }
    }
}

fn post_tool(ctx: &mut Ctx, tool: &str, input: &Value) -> (Value, &'static str, bool) {
    let Some(response) = input.get("tool_response") else {
        return unchanged(false);
    };
    let file_path = input.pointer("/tool_input/file_path").and_then(Value::as_str).unwrap_or("");
    let mut v = response.clone();
    let mut seen = Vec::new();
    ctx.tools.set_current((!tool.is_empty()).then(|| tool.to_string()));
    let changed = walk(ctx, &mut v, "tool_response", "", file_path, &mut seen);
    ctx.tools.set_current(None);
    let inspected = !seen.is_empty();
    if ctx.profile == Profile::Observe {
        return unchanged(inspected);
    }
    let updated = |v: Value| json!({"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": v}});
    if ctx.out.decision() == Decision::Block {
        let notice = withheld_notice(&ctx.out.reasons);
        withhold(&mut v, &seen, &notice, file_path);
        return (updated(v), "blocked", true);
    }
    if changed {
        (updated(v), "redacted", true)
    } else {
        unchanged(inspected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transform::{Outcome, Session};
    use belay_classifier::{Ocr, OcrError, RuleClassifier};

    // Synthetic key-shaped values are split with `concat!` so Belay's own content scan of this
    // source does not flag them.
    const GH: &str = concat!("ghp_", "R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo");
    const CARD: &str = "pan=4539148803436467 cvv: 123";
    const PLACEHOLDER: &str = "⟦BELAY:SECRET.ACCESS_TOKEN:1⟧";

    /// A stand-in OCR engine: an "image" is the UTF-8 text it shows; one starting with `!`
    /// cannot be read.
    struct FakeOcr;

    impl Ocr for FakeOcr {
        fn read(&self, image: &[u8]) -> Result<String, OcrError> {
            let text = String::from_utf8_lossy(image).into_owned();
            match text.strip_prefix('!') {
                Some(why) => Err(OcrError::Unsupported(why.to_string())),
                None => Ok(text),
            }
        }

        fn engine_id(&self) -> &str {
            "fake-ocr"
        }
    }

    fn call_with(session: &mut Session, input: Value, profile: Profile) -> (Reply, Outcome) {
        let classifier = RuleClassifier::new();
        let key = [7u8; 32];
        let ocr = FakeOcr;
        let mut ctx = Ctx {
            classifier: &classifier,
            session,
            agent: "claude-code",
            session_id: "s1",
            profile,
            hmac_key: &key,
            ocr: Some(&ocr),
            out: Outcome::default(),
            tools: Default::default(),
        };
        let reply = handle(&mut ctx, RestorePolicy::Secrets, &input);
        (reply, ctx.out)
    }

    fn call(session: &mut Session, input: Value) -> (Reply, Outcome) {
        call_with(session, input, Profile::Balanced)
    }

    fn read_text(content: &str) -> Value {
        json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Read",
            "tool_input": {"file_path": "/work/notes.txt"},
            "tool_response": {"type": "text", "file": {"filePath": "/work/notes.txt", "content": content, "numLines": 2, "startLine": 1, "totalLines": 2}},
        })
    }

    fn read_image(shows: &str) -> Value {
        use base64::Engine;
        let data = base64::engine::general_purpose::STANDARD.encode(shows);
        json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Read",
            "tool_input": {"file_path": "/work/shot.png"},
            "tool_response": {"type": "image", "file": {"base64": data, "type": "image/png", "originalSize": 10,
                "dimensions": {"originalWidth": 4, "originalHeight": 4, "displayWidth": 4, "displayHeight": 4}}},
        })
    }

    fn updated(reply: &Reply) -> &Value {
        assert_eq!(reply.body["hookSpecificOutput"]["hookEventName"], "PostToolUse");
        &reply.body["hookSpecificOutput"]["updatedToolOutput"]
    }

    #[test]
    fn a_file_with_a_token_is_shown_with_a_placeholder_and_keeps_its_shape() {
        let mut s = Session::new();
        let (reply, out) = call(&mut s, read_text(&format!("deploy notes\ntoken={GH}")));
        let new = updated(&reply);
        assert_eq!(new["file"]["content"], format!("deploy notes\ntoken={PLACEHOLDER}"));
        assert_eq!(new["type"], "text");
        assert_eq!(new["file"]["filePath"], "/work/notes.txt");
        assert_eq!(new["file"]["numLines"], 2);
        assert_eq!(out.decision(), Decision::Redact);
        assert_eq!(reply.action, "redacted");
        assert!(reply.audit);
        assert!(!reply.body.to_string().contains(GH));
    }

    #[test]
    fn a_clean_result_is_left_alone() {
        let mut s = Session::new();
        let (reply, out) = call(&mut s, read_text("deploy notes\nall good"));
        assert_eq!(reply.body, json!({}));
        assert_eq!(out.decision(), Decision::Allow);
        assert_eq!(reply.action, "original");
    }

    #[test]
    fn the_tool_input_gets_the_value_back() {
        let mut s = Session::new();
        call(&mut s, read_text(&format!("token={GH}")));
        let pre = json!({
            "session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": format!("curl -H 'Authorization: Bearer {PLACEHOLDER}' https://example.test"), "timeout": 5},
        });
        let (reply, _) = call(&mut s, pre);
        let input = &reply.body["hookSpecificOutput"]["updatedInput"];
        assert_eq!(reply.body["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        assert_eq!(input["command"], format!("curl -H 'Authorization: Bearer {GH}' https://example.test"));
        assert_eq!(input["timeout"], 5, "the whole input is returned, not only the changed field");
        assert!(reply.body["hookSpecificOutput"].get("permissionDecision").is_none(), "restoring must not approve the call");
        assert_eq!(reply.action, "restored");
    }

    #[test]
    fn a_tool_input_without_placeholders_is_not_touched() {
        let mut s = Session::new();
        call(&mut s, read_text(&format!("token={GH}")));
        let pre = json!({"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}});
        let (reply, _) = call(&mut s, pre);
        assert_eq!(reply.body, json!({}));
        assert!(!reply.audit, "an untouched tool call is not worth an audit row");
    }

    #[test]
    fn command_output_is_inspected_in_both_streams() {
        let mut s = Session::new();
        let input = json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": {"command": "env"},
            "tool_response": {"stdout": format!("GH_TOKEN={GH}"), "stderr": format!("warning: {GH} is exported"), "interrupted": false, "isImage": false},
        });
        let (reply, _) = call(&mut s, input);
        let new = updated(&reply);
        assert_eq!(new["stdout"], format!("GH_TOKEN={PLACEHOLDER}"));
        assert_eq!(new["stderr"], format!("warning: {PLACEHOLDER} is exported"));
        assert_eq!(new["interrupted"], false);
    }

    #[test]
    fn a_result_that_blocks_is_replaced_by_a_notice_everywhere() {
        let mut s = Session::new();
        let input = json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_input": {"command": "cat pay.log"},
            "tool_response": {"stdout": format!("order 1\n{CARD}"), "stderr": "customer called twice", "interrupted": false},
        });
        let (reply, out) = call(&mut s, input.clone());
        assert_eq!(out.decision(), Decision::Block);
        assert_eq!(reply.action, "blocked");
        let new = updated(&reply);
        let stdout = new["stdout"].as_str().unwrap();
        assert!(stdout.starts_with("[Belay withheld this tool result"), "{stdout}");
        assert!(stdout.contains("security code"), "{stdout}");
        assert_eq!(new["stderr"], "", "nothing of a blocked result is left, also not its clean parts");
        assert!(!reply.body.to_string().contains("4539148803436467"));
        assert!(s.vault.is_empty(), "a blocked result's values must not enter the vault");

        // The same result again (a retry) is still held back.
        let (again, _) = call(&mut s, input);
        assert!(!again.body.to_string().contains("4539148803436467"));
        assert!(updated(&again)["stdout"].as_str().unwrap().contains("Belay withheld"));
    }

    #[test]
    fn an_image_with_a_token_becomes_the_text_read_from_it() {
        let mut s = Session::new();
        let (reply, out) = call(&mut s, read_image(&format!("api token {GH}")));
        let new = updated(&reply);
        assert_eq!(new["type"], "text");
        assert_eq!(new["file"]["filePath"], "/work/shot.png");
        let content = new["file"]["content"].as_str().unwrap();
        assert!(content.starts_with("[Belay did not send this image"), "{content}");
        assert!(content.ends_with(&format!("api token {PLACEHOLDER}")), "{content}");
        assert_eq!(out.images_read, 1);
        assert!(!reply.body.to_string().contains(GH));
    }

    #[test]
    fn a_clean_image_is_left_alone_and_an_unreadable_one_is_withheld() {
        let mut s = Session::new();
        let (clean, out) = call(&mut s, read_image("a chart of rainfall"));
        assert_eq!(clean.body, json!({}));
        assert_eq!(out.images_read, 1);

        let (bad, out) = call(&mut s, read_image("!animated PNG"));
        let content = updated(&bad)["file"]["content"].as_str().unwrap().to_string();
        assert!(content.contains("could not be inspected"), "{content}");
        assert_eq!(out.images_withheld, 1);
    }

    #[test]
    fn an_image_that_blocks_is_replaced_by_a_notice() {
        let mut s = Session::new();
        let (reply, out) = call(&mut s, read_image(CARD));
        assert_eq!(out.decision(), Decision::Block);
        let new = updated(&reply);
        assert_eq!(new["type"], "text");
        assert!(new["file"]["content"].as_str().unwrap().contains("Belay withheld"));
        assert!(new["file"].get("base64").is_none());
    }

    #[test]
    fn an_image_content_block_becomes_a_text_block() {
        use base64::Engine;
        let mut s = Session::new();
        let data = base64::engine::general_purpose::STANDARD.encode(format!("key {GH}"));
        let input = json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "mcp__shots__take",
            "tool_input": {},
            "tool_response": [{"type": "text", "text": "took 1 screenshot"}, {"type": "image", "data": data, "mimeType": "image/png"}],
        });
        let (reply, _) = call(&mut s, input);
        let new = updated(&reply);
        assert_eq!(new[0]["text"], "took 1 screenshot");
        assert_eq!(new[1]["type"], "text");
        assert!(new[1]["text"].as_str().unwrap().ends_with(&format!("key {PLACEHOLDER}")));
    }

    #[test]
    fn a_list_of_names_is_one_block_and_keeps_its_length() {
        let mut s = Session::new();
        let input = json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Glob",
            "tool_input": {"pattern": "*"},
            "tool_response": {"filenames": ["a.txt", format!("backup-{GH}.txt"), "c.txt"], "numFiles": 3},
        });
        let (reply, out) = call(&mut s, input);
        let new = updated(&reply);
        assert_eq!(new["filenames"], json!(["a.txt", format!("backup-{PLACEHOLDER}.txt"), "c.txt"]));
        assert_eq!(out.blocks_classified, 1);
    }

    #[test]
    fn an_encoded_document_is_reported_as_uninspected() {
        let mut s = Session::new();
        let input = json!({
            "session_id": "s1", "hook_event_name": "PostToolUse", "tool_name": "Read",
            "tool_input": {"file_path": "/work/a.pdf"},
            "tool_response": {"type": "pdf", "file": {"filePath": "/work/a.pdf", "base64": "JVBERi0xLjQ=", "originalSize": 8}},
        });
        let (reply, out) = call(&mut s, input);
        assert_eq!(reply.body, json!({}));
        assert_eq!(out.uninspected, vec!["tool_response.file.base64:document".to_string()]);
    }

    #[test]
    fn a_prompt_with_a_token_is_blocked_without_repeating_it() {
        let mut s = Session::new();
        let input = json!({"session_id": "s1", "hook_event_name": "UserPromptSubmit", "prompt": format!("use {GH} to push the branch")});
        let (reply, _) = call(&mut s, input);
        assert_eq!(reply.body["decision"], "block");
        assert_eq!(reply.body["hookSpecificOutput"]["suppressOriginalPrompt"], true);
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("SECRET.ACCESS_TOKEN"), "{reason}");
        assert!(!reply.body.to_string().contains(GH));
        assert_eq!(reply.action, "blocked");
    }

    #[test]
    fn a_prompt_that_blocks_is_blocked_and_a_clean_one_is_sent() {
        let mut s = Session::new();
        let blocked = json!({"session_id": "s1", "hook_event_name": "UserPromptSubmit", "prompt": format!("charge this: {CARD}")});
        let (reply, out) = call(&mut s, blocked.clone());
        assert_eq!(out.decision(), Decision::Block);
        assert_eq!(reply.body["decision"], "block");
        // Typed again, it is still not sent.
        let (again, _) = call(&mut s, blocked);
        assert_eq!(again.body["decision"], "block");

        let clean = json!({"session_id": "s1", "hook_event_name": "UserPromptSubmit", "prompt": "rename the helper to parse_row"});
        let (reply, _) = call(&mut s, clean);
        assert_eq!(reply.body, json!({}));
    }

    #[test]
    fn observing_changes_nothing() {
        let mut s = Session::new();
        let (reply, out) = call_with(&mut s, read_text(&format!("token={GH}")), Profile::Observe);
        assert_eq!(reply.body, json!({}));
        assert!(reply.audit);
        assert_eq!(out.findings_total, 1);
        let prompt = json!({"session_id": "s1", "hook_event_name": "UserPromptSubmit", "prompt": format!("use {GH}")});
        let (reply, _) = call_with(&mut s, prompt, Profile::Observe);
        assert_eq!(reply.body, json!({}));
    }

    #[test]
    fn other_events_are_answered_with_nothing() {
        let mut s = Session::new();
        let (reply, _) = call(&mut s, json!({"session_id": "s1", "hook_event_name": "SessionStart"}));
        assert_eq!(reply.body, json!({}));
        assert!(!reply.audit);
    }
}
