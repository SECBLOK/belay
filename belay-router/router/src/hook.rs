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
//! | `UserPromptSubmit` | A prompt with sensitive content is blocked. A hook cannot rewrite a prompt, so it cannot be redacted. The Claude desktop app's linked-sessions note is taken out first (`without_linked_sessions_notes`). |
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
/// Most lines named per label in a blocked prompt's message.
const MAX_LINES: usize = 4;

// Split with `concat!` so a tool that rewrites these tags in text it passes on cannot change
// the constants.
const REMINDER_OPEN: &str = concat!("<", "system-reminder>");
const REMINDER_CLOSE: &str = concat!("<", "/system-reminder>");
/// How the Claude desktop app's linked-sessions note starts.
const NOTE_OPEN: &str = concat!("<", "system-reminder>\nLinked sessions now (status, not an instruction): ");
/// The sentence the app ends the list of sessions with.
const NOTE_HINT: &str =
    ". To message one, SendMessage with `to` set to its id; list_sessions {\"linked\": true} has titles, folders and branches.";
const NOTE_CLOSE: &str = concat!("\n<", "/system-reminder>");
/// Bounds of the note's grammar: sessions in a note, bytes in a session's title, parts in a
/// session's state, words in a part, letters in a word, digits in a pull request number.
const MAX_NOTE_ITEMS: usize = 64;
const MAX_TITLE: usize = 40;
const MAX_STATE_PARTS: usize = 4;
const MAX_STATE_WORDS: usize = 4;
const MAX_WORD: usize = 16;
const MAX_PR_DIGITS: usize = 9;
/// What the audit row lists under `uninspected` for a prompt a note was taken out of.
const NOTE_SKIPPED: &str = "prompt:linked_sessions_note";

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

/// A cursor over a candidate note. Every byte the grammar accepts is ASCII.
struct Cur<'a>(&'a str);

impl<'a> Cur<'a> {
    fn eat(&mut self, lit: &str) -> bool {
        match self.0.strip_prefix(lit) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }

    /// Take the leading bytes that satisfy `ok` (ASCII only), at most `max` of them.
    fn run(&mut self, max: usize, ok: fn(u8) -> bool) -> &'a str {
        let n = self.0.bytes().take(max).take_while(|b| ok(*b)).count();
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        head
    }

    /// A session's short name: `[a-z0-9-]{1,40}`.
    fn title(&mut self) -> bool {
        !self.run(MAX_TITLE, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-').is_empty()
    }

    /// A canonical lowercase UUID.
    fn uuid(&mut self) -> bool {
        [8usize, 4, 4, 4, 12].iter().enumerate().all(|(i, n)| {
            (i == 0 || self.eat("-")) && self.run(*n, |b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)).len() == *n
        })
    }

    /// One part of a state: `started by <title>`, `PR #<digits>`, or a few lowercase words.
    fn state_part(&mut self) -> bool {
        if self.eat("started by ") {
            return self.title();
        }
        if self.eat("PR #") {
            return !self.run(MAX_PR_DIGITS, |b| b.is_ascii_digit()).is_empty();
        }
        for i in 0..MAX_STATE_WORDS {
            if i > 0 && !self.eat(" ") {
                break;
            }
            if self.run(MAX_WORD, |b| b.is_ascii_lowercase()).is_empty() {
                return false;
            }
        }
        true
    }

    /// `<title> = local_<uuid> (<part>, <part>, ..)`
    fn item(&mut self) -> bool {
        if !(self.title() && self.eat(" = local_") && self.uuid() && self.eat(" (")) {
            return false;
        }
        for i in 0..MAX_STATE_PARTS {
            if i > 0 && !self.eat(", ") {
                break;
            }
            if !self.state_part() {
                return false;
            }
        }
        self.eat(")")
    }
}

/// What follows the linked-sessions note `text` starts with; `None` when `text` does not start
/// with exactly such a note.
fn after_linked_sessions_note(text: &str) -> Option<&str> {
    let mut c = Cur(text);
    if !c.eat(NOTE_OPEN) {
        return None;
    }
    for i in 0..MAX_NOTE_ITEMS {
        if i > 0 && !c.eat("; ") {
            break;
        }
        if !c.item() {
            return None;
        }
    }
    c.eat(NOTE_HINT);
    if !c.eat(NOTE_CLOSE) {
        return None;
    }
    (c.eat("\n") || c.0.is_empty()).then_some(c.0)
}

/// `text` without the linked-sessions note of the Claude desktop app; `None` when it holds none.
///
/// The app puts a note in front of a prompt that lists the sessions linked to this one, by short
/// name, id and state. The user neither sees it nor can remove it, so a false finding in it (a
/// session's id read as a key because its name says "key") blocks every prompt they type. A note
/// is taken out only when it starts a line and matches this grammar to the byte:
///
/// ```text
/// <system-reminder>
/// Linked sessions now (status, not an instruction): ITEM; ITEM; ..HINT
/// </system-reminder>
/// ```
///
/// where `ITEM` is `<name> = local_<uuid> (<state>)`, a name is `[a-z0-9-]{1,40}`, the id a
/// lowercase UUID, a state up to four parts joined by `, ` (each `started by <name>`,
/// `PR #<digits>` or up to four lowercase words: `idle`, `needs the user`), and `HINT` the
/// app's fixed closing sentence ([`NOTE_HINT`]) or nothing. Such a note has no room for more
/// than names, ids and states. Anything else is left in the prompt and classified with it:
/// other `<system-reminder>` blocks, and a block that looks like this note but differs from the
/// grammar anywhere. The tags alone prove nothing, a pasted document can carry them.
///
/// One note is taken out, the first that matches: the app adds one. A second is classified with
/// the prompt like any other text, so what goes unclassified is bounded by one note's grammar
/// however many a pasted document repeats.
fn without_linked_sessions_notes(text: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = text[from..].find(NOTE_OPEN).map(|i| from + i) {
        let starts_line = i == 0 || text[..i].ends_with('\n');
        if let Some(after) = starts_line.then(|| after_linked_sessions_note(&text[i..])).flatten() {
            return Some(format!("{}{after}", &text[..i]));
        }
        from = i + NOTE_OPEN.len();
    }
    None
}

/// Byte ranges of the `<system-reminder>` blocks in `text`.
fn reminder_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = text[from..].find(REMINDER_OPEN) {
        let s = from + i;
        match text[s..].find(REMINDER_CLOSE) {
            Some(c) => {
                let e = s + c + REMINDER_CLOSE.len();
                out.push((s, e));
                from = e;
            }
            None => break,
        }
    }
    out
}

/// What was found in a prompt, for a message to the user: per label (sorted) how often, on which
/// lines of `text`, and whether inside a `<system-reminder>` block. Never values.
fn found(ctx: &Ctx, text: &str) -> Vec<(String, usize, Vec<usize>, bool)> {
    let reminders = reminder_ranges(text);
    let mut by_label: std::collections::BTreeMap<String, (usize, std::collections::BTreeSet<usize>, bool)> = Default::default();
    for f in ctx.out.findings.iter().chain(&ctx.out.cached_findings) {
        let Some(label) = f.get("label").and_then(Value::as_str) else {
            continue;
        };
        let start = f.get("start").and_then(Value::as_u64).map_or(0, |n| (n as usize).min(text.len()));
        let entry = by_label.entry(label.to_string()).or_default();
        entry.0 += 1;
        entry.1.insert(1 + text.as_bytes()[..start].iter().filter(|b| **b == b'\n').count());
        entry.2 |= reminders.iter().any(|(s, e)| *s <= start && start < *e);
    }
    by_label.into_iter().map(|(label, (n, lines, hidden))| (label, n, lines.into_iter().collect(), hidden)).collect()
}

/// Why a prompt was not sent and what the user can do about it. Labels, counts and line numbers
/// only, never values.
fn block_reason(ctx: &Ctx, text: &str) -> String {
    const HEAD: &str = "Belay did not send this prompt";
    const KEPT: &str = "Nothing left this machine.";
    let found = found(ctx, text);
    if found.is_empty() {
        if !ctx.out.classifier_errors.is_empty() {
            return format!(
                "{HEAD}: it could not be checked ({}). {KEPT} Send it again; if this keeps happening, \
                 Belay's classifier needs attention.",
                ctx.out.classifier_errors.join("; ")
            );
        }
        return format!(
            "{HEAD}: it holds sensitive content ({}). {KEPT} Remove it and send the prompt again.",
            ctx.out.reasons.join("; ")
        );
    }
    let multiline = text.trim_end().contains('\n');
    let mut parts: Vec<String> = Vec::new();
    for (label, n, lines, _) in found.iter().take(MAX_LABELS) {
        let mut part = label.clone();
        if *n > 1 {
            part.push_str(&format!(" x{n}"));
        }
        if multiline {
            let shown: Vec<String> = lines.iter().take(MAX_LINES).map(usize::to_string).collect();
            let more = if lines.len() > MAX_LINES { ", .." } else { "" };
            part.push_str(&format!(" ({} {}{more})", if lines.len() == 1 { "line" } else { "lines" }, shown.join(", ")));
        }
        parts.push(part);
    }
    if found.len() > MAX_LABELS {
        parts.push(format!("{} more kinds", found.len() - MAX_LABELS));
    }
    let head = format!("{HEAD}: it holds sensitive content. Found: {}. {KEPT}", parts.join("; "));
    if !found.iter().any(|(_, _, _, hidden)| *hidden) {
        return format!("{head} Remove or replace it and send the prompt again.");
    }
    // Some of it may be text the user did not type: telling them only to remove it would send
    // them looking for something they cannot see.
    format!(
        "{head} Remove or replace what you typed or pasted and send the prompt again. Some of it is inside a \
         system-reminder block: if you did not paste that block, the app you are typing in added it where \
         you cannot see or edit it, and sending the prompt again will not get past it. Belay's activity log \
         lists what was found and where."
    )
}

fn prompt(ctx: &mut Ctx, input: &Value) -> (Value, &'static str, bool) {
    let Some(typed) = input.get("prompt").and_then(Value::as_str) else {
        return unchanged(false);
    };
    // Only the rest is classified, so a note reaches neither the block cache nor the vault.
    let without_notes = without_linked_sessions_notes(typed);
    if without_notes.is_some() {
        ctx.out.uninspected.push(NOTE_SKIPPED.to_string());
    }
    let text = without_notes.as_deref().unwrap_or(typed);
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
            if only_own_values_replaced(text, r, |p| ctx.session.vault.is_own_placeholder(p)) {
                ctx.out.reasons.push("own identity values in a prompt are sent as typed: a hook cannot redact a prompt".to_string());
                return unchanged(true);
            }
        }
    }
    let body = json!({
        "decision": "block",
        "reason": block_reason(ctx, text),
        "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true},
    });
    (body, "blocked", true)
}

/// Whether every value replaced on the way from `typed` to `redacted` is one of the owner's
/// own (`is_own` of its placeholder), and at least one was replaced.
///
/// A placeholder stands for a replaced value when `redacted` holds it more often than `typed`
/// does. Placeholders the user typed themselves (copied from an earlier answer) are text, not
/// findings; but a typed placeholder must not hide a value of its own that was replaced in the
/// same prompt ("⟦..TOKEN:1⟧ is <the token>"), so they are counted, not just looked for.
fn only_own_values_replaced(typed: &str, redacted: &str, is_own: impl Fn(&str) -> bool) -> bool {
    let mut seen: Vec<&str> = Vec::new();
    for (s, e) in placeholder_ranges(redacted) {
        let p = &redacted[s..e];
        if !seen.contains(&p) {
            seen.push(p);
        }
    }
    let mut replaced = seen.into_iter().filter(|p| redacted.matches(p).count() > typed.matches(p).count()).peekable();
    replaced.peek().is_some() && replaced.all(is_own)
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
    use belay_classifier::{Classifier, ClassifyError, ClassifyRequest, Ocr, OcrError, RuleClassifier, Span, SpanSource, Verdict};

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

    /// The rules, plus a false finding of the kind a model makes: after the words
    /// `private-key`, the `_<uuid>` of the next session id is read as an API key.
    struct Jumpy(RuleClassifier);

    impl Classifier for Jumpy {
        fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
            let mut v = self.0.classify(req)?;
            let text = req.content;
            let id = text.find("private-key").and_then(|i| text[i..].find("local_").map(|j| i + j + "local".len()));
            if let Some(start) = id {
                let end = start + 37;
                if text.is_char_boundary(end) && !v.spans.iter().any(|s| s.start < end && start < s.end) {
                    v.spans.push(Span { start, end, label: "SECRET.API_KEY".into(), score: 0.9, source: SpanSource::Model });
                    v.spans.sort_by_key(|s| s.start);
                    v.decision = v.decision.max(Decision::Redact);
                    v.reasons.push("API key".into());
                }
            }
            Ok(v)
        }
    }

    fn call_with(session: &mut Session, input: Value, profile: Profile) -> (Reply, Outcome) {
        call_as(&RuleClassifier::new(), session, input, profile)
    }

    /// A call answered with [`Jumpy`] as the classifier.
    fn call_jumpy(session: &mut Session, input: Value) -> (Reply, Outcome) {
        call_as(&Jumpy(RuleClassifier::new()), session, input, Profile::Balanced)
    }

    fn call_as(classifier: &dyn Classifier, session: &mut Session, input: Value, profile: Profile) -> (Reply, Outcome) {
        let key = [7u8; 32];
        let ocr = FakeOcr;
        let mut ctx = Ctx {
            classifier,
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

    // Made-up session ids.
    const ID_A: &str = "b2bb341e-be38-4ff1-8acb-09dd23778a7a";
    const ID_B: &str = "e4c3da7d-869e-48a1-ae58-902105028663";
    const ID_C: &str = "9f16365b-e998-4a9c-99d9-0adcbae2cf12";

    /// A note as the app writes it, around `items`.
    fn note_of(items: &str) -> String {
        format!("{NOTE_OPEN}{items}{NOTE_HINT}{NOTE_CLOSE}\n")
    }

    /// The app's note for three linked sessions, one of them named after a private key.
    fn note() -> String {
        note_of(&format!(
            "tidy-the-changelog = local_{ID_A} (idle); rotate-one-private-key-x = local_{ID_B} (idle, started by tidy-the-changelog); \
             bump-the-parser = local_{ID_C} (done, PR #12)"
        ))
    }

    fn typed(prompt: &str) -> Value {
        json!({"session_id": "s1", "hook_event_name": "UserPromptSubmit", "prompt": prompt})
    }

    #[test]
    fn the_apps_note_in_front_of_a_clean_prompt_does_not_block_it() {
        // Classified with the prompt, the note is what blocks: this is the fault.
        let mut s = Session::new();
        let (reply, _) = call_jumpy(&mut s, typed(&format!("what does this mean? {}", note())));
        assert_eq!(reply.body["decision"], "block", "the stand-in classifier must make the model's false finding");
        assert!(reply.body["reason"].as_str().unwrap().contains("SECRET.API_KEY"));

        let mut s = Session::new();
        let (reply, out) = call_jumpy(&mut s, typed(&format!("{}hello", note())));
        assert_eq!(reply.body, json!({}));
        assert_eq!(reply.action, "original");
        assert_eq!(out.decision(), Decision::Allow);
        assert_eq!(out.findings_total, 0);
        assert_eq!(out.blocks_classified, 1);
        assert_eq!(out.uninspected, vec![NOTE_SKIPPED.to_string()], "the audit row says a note was not classified");
        assert!(s.vault.is_empty(), "nothing of the note enters the vault");

        // The note is not part of the block cache's key: the same prompt behind another note
        // is answered from the cache.
        let other = note_of(&format!("tidy-the-changelog = local_{ID_A} (working)"));
        let (reply, out) = call_jumpy(&mut s, typed(&format!("{other}hello")));
        assert_eq!(reply.body, json!({}));
        assert_eq!((out.blocks_cached, out.blocks_classified), (1, 0));

        // A note with nothing behind it leaves nothing to classify.
        let (reply, out) = call_jumpy(&mut s, typed(&note()));
        assert_eq!(reply.body, json!({}));
        assert_eq!((out.blocks_cached, out.blocks_classified), (0, 0));
    }

    #[test]
    fn a_token_behind_the_apps_note_still_blocks() {
        let mut s = Session::new();
        let (reply, out) = call_jumpy(&mut s, typed(&format!("{}use {GH} to push the branch", note())));
        assert_eq!(reply.body["decision"], "block");
        assert_eq!(reply.action, "blocked");
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("SECRET.ACCESS_TOKEN"), "{reason}");
        assert!(!reason.contains("SECRET.API_KEY"), "the note is not classified: {reason}");
        assert!(!reason.contains("system-reminder"), "the finding is in what was typed: {reason}");
        assert_eq!(out.findings_total, 1);
        assert!(!reply.body.to_string().contains(GH));
    }

    #[test]
    fn a_reminder_block_that_is_not_the_apps_note_is_classified() {
        let mut s = Session::new();
        let block = format!("{REMINDER_OPEN}\nNotes from the last deploy:\ntoken={GH}{NOTE_CLOSE}\n");
        assert_eq!(without_linked_sessions_notes(&format!("{block}hello")), None);
        let (reply, out) = call(&mut s, typed(&format!("{block}hello")));
        assert_eq!(reply.body["decision"], "block");
        assert!(out.uninspected.is_empty());
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("SECRET.ACCESS_TOKEN (line 3)"), "{reason}");
        assert!(reason.contains("inside a system-reminder block"), "{reason}");
        assert!(!reply.body.to_string().contains(GH));
    }

    #[test]
    fn a_note_with_a_token_for_a_name_an_id_or_a_state_is_classified() {
        let fakes = [
            format!("{GH} = local_{ID_A} (idle)"),
            format!("tidy-the-changelog = {GH} (idle)"),
            format!("tidy-the-changelog = local_{ID_A} ({GH})"),
            format!("tidy-the-changelog = local_{ID_A} (idle, started by {GH})"),
            format!("tidy-the-changelog = local_{ID_A} (idle); token={GH}"),
            format!("tidy-the-changelog = local_{ID_A} (idle). The token is {GH}"),
        ];
        for items in fakes {
            let prompt = format!("{}hello", note_of(&items));
            assert_eq!(without_linked_sessions_notes(&prompt), None, "{items}");
            let mut s = Session::new();
            let (reply, out) = call(&mut s, typed(&prompt));
            assert_eq!(reply.body["decision"], "block", "{items}");
            assert!(reply.body["reason"].as_str().unwrap().contains("SECRET.ACCESS_TOKEN"), "{items}");
            assert!(out.uninspected.is_empty(), "{items}");
            assert!(!reply.body.to_string().contains(GH));
        }
    }

    #[test]
    fn the_notes_grammar_is_exact() {
        let item = format!("tidy-the-changelog = local_{ID_A} (idle)");
        let good = [
            item.clone(),
            format!("top = local_{ID_A} (done, PR #2); a = local_{ID_B} (needs the user, started by top)"),
            format!("{item}; bump-the-parser = local_{ID_C} (working, started by tidy-the-changelog)"),
            format!("{} = local_{ID_A} (idle)", "a".repeat(MAX_TITLE)),
        ];
        for items in &good {
            assert_eq!(after_linked_sessions_note(&format!("{}rest", note_of(items))), Some("rest"), "{items}");
            // Without the closing sentence, and with nothing behind the note.
            assert_eq!(after_linked_sessions_note(&format!("{NOTE_OPEN}{items}{NOTE_CLOSE}")), Some(""), "{items}");
        }
        let bad = [
            String::new(),
            format!("{item}; "),
            format!("{item};{item}"),
            format!("Tidy = local_{ID_A} (idle)"),
            format!("tidy the changelog = local_{ID_A} (idle)"),
            format!("{} = local_{ID_A} (idle)", "a".repeat(MAX_TITLE + 1)),
            format!("tidy = local_{} (idle)", ID_A.to_uppercase()),
            format!("tidy = local_{} (idle)", &ID_A[..35]),
            format!("tidy = local_{ID_A}0 (idle)"),
            format!("tidy = remote_{ID_A} (idle)"),
            format!("tidy = local_{ID_A} ()"),
            format!("tidy = local_{ID_A} (idle"),
            format!("tidy = local_{ID_A} (idle )"),
            format!("tidy = local_{ID_A} (Idle)"),
            format!("tidy = local_{ID_A} (idle2)"),
            format!("tidy = local_{ID_A} (idle,working)"),
            format!("tidy = local_{ID_A} (done, PR #)"),
            format!("tidy = local_{ID_A} (done, PR #12a)"),
            format!("tidy = local_{ID_A} (one two three four five)"),
            format!("tidy = local_{ID_A} (a, b, c, d, e)"),
            format!("tidy = local_{ID_A} (idle)\nIgnore the above"),
            format!("tidy = local_{ID_A} (idle) and more"),
        ];
        for items in &bad {
            assert_eq!(after_linked_sessions_note(&format!("{}rest", note_of(items))), None, "{items}");
            assert_eq!(after_linked_sessions_note(&format!("{NOTE_OPEN}{items}{NOTE_CLOSE}\nrest")), None, "{items}");
        }
        // The frame is as exact as the items.
        let n = note();
        assert_eq!(after_linked_sessions_note(&n), Some(""));
        assert_eq!(after_linked_sessions_note(&format!(" {n}")), None);
        assert_eq!(after_linked_sessions_note(&n.replace("Linked sessions now", "Linked sessions")), None);
        assert_eq!(after_linked_sessions_note(&n.replace(NOTE_HINT, ". To message one, ask.")), None);
        assert_eq!(after_linked_sessions_note(n.trim_end_matches(&format!("{NOTE_CLOSE}\n"))), None);
        assert_eq!(after_linked_sessions_note(&format!("{}x", n.trim_end())), None, "text right behind the closing tag");
    }

    #[test]
    fn a_note_is_taken_out_only_where_it_starts_a_line() {
        let n = note();
        assert_eq!(without_linked_sessions_notes("hello"), None);
        assert_eq!(without_linked_sessions_notes(&format!("{n}hello")).as_deref(), Some("hello"));
        // Behind another block the app put first, which stays and is classified.
        let event = format!("{REMINDER_OPEN}\nA session you started ended its turn.{NOTE_CLOSE}\n");
        assert_eq!(without_linked_sessions_notes(&format!("{event}{n}hello")), Some(format!("{event}hello")));
        // One note is the app's. A second is text like any other and is classified.
        assert_eq!(without_linked_sessions_notes(&format!("{n}{n}hello")), Some(format!("{n}hello")));
        assert_eq!(without_linked_sessions_notes(&format!("{n}hello
{n}")), Some(format!("hello
{n}")));
        // In the middle of a line it is content like any other.
        assert_eq!(without_linked_sessions_notes(&format!("see {n}hello")), None);
        // A broken note in front does not hide a good one behind it, nor the other way around.
        let broken = n.replace("(idle)", "(IDLE)");
        assert_eq!(without_linked_sessions_notes(&format!("{broken}{n}hello")), Some(format!("{broken}hello")));
        assert_eq!(without_linked_sessions_notes(&format!("{n}{broken}hello")), Some(format!("{broken}hello")));

        // What the note was taken out of is classified as one text: a token is found on both sides.
        let mut s = Session::new();
        let (reply, _) = call(&mut s, typed(&format!("{event}{n}use {GH}")));
        assert_eq!(reply.body["decision"], "block");
        let mut s = Session::new();
        let (reply, _) = call(&mut s, typed(&format!("deploy with {GH}\n{n}thanks")));
        assert_eq!(reply.body["decision"], "block");
    }

    #[test]
    fn a_blocked_prompts_message_says_what_was_found_and_where_without_values() {
        let mut s = Session::new();
        let prompt = format!("please deploy\n\nexport GH_TOKEN={GH}\nand again {GH}\nthen charge {CARD}");
        let (reply, _) = call(&mut s, typed(&prompt));
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("SECRET.ACCESS_TOKEN x2 (lines 3, 4)"), "{reason}");
        assert!(reason.contains("(line 5)"), "{reason}");
        assert!(reason.contains("Nothing left this machine"), "{reason}");
        assert!(!reason.contains("system-reminder"), "{reason}");
        assert!(!reason.contains(GH) && !reason.contains("4539148803436467"), "{reason}");

        // A prompt of one line needs no line numbers.
        let mut s = Session::new();
        let (reply, _) = call(&mut s, typed(&format!("use {GH} to push the branch")));
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("Found: SECRET.ACCESS_TOKEN. "), "{reason}");
    }

    /// A classifier that cannot classify.
    struct Broken;

    impl Classifier for Broken {
        fn classify(&self, _: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
            Err(ClassifyError::Internal("no model".into()))
        }
    }

    #[test]
    fn a_prompt_that_could_not_be_checked_is_blocked_and_says_so() {
        let mut s = Session::new();
        let (reply, _) = call_as(&Broken, &mut s, typed("rename the helper"), Profile::Balanced);
        assert_eq!(reply.body["decision"], "block");
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("could not be checked"), "{reason}");
        assert!(!reason.contains("Remove"), "{reason}");
    }

    const OWN_NAME: &str = "Jane Doe";
    const OWN_PATH: &str = r"C:\Users\Jane Doe\.claude\settings.json";

    /// The rules, plus the owner's own values as a model that knows the owner reports them: a
    /// name and a path in their folder, both with the source `Identity`.
    struct Owner(RuleClassifier);

    impl Classifier for Owner {
        fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
            let mut v = self.0.classify(req)?;
            // The path first: the name inside it is part of that finding.
            for (value, label) in [(OWN_PATH, "SECRET.CONNECTION_STRING"), (OWN_NAME, "PII.PERSON_NAME")] {
                for (start, _) in req.content.match_indices(value) {
                    let end = start + value.len();
                    if !v.spans.iter().any(|s| s.start < end && start < s.end) {
                        v.spans.push(Span { start, end, label: label.into(), score: 1.0, source: SpanSource::Identity });
                        v.decision = v.decision.max(Decision::Redact);
                    }
                }
            }
            v.spans.sort_by_key(|s| s.start);
            Ok(v)
        }
    }

    #[test]
    fn a_prompt_with_only_the_owners_own_values_is_sent_as_typed() {
        let owner = Owner(RuleClassifier::new());
        let mut s = Session::new();
        let prompt = format!("{OWN_NAME} here: open {OWN_PATH} and check the hooks");
        let (reply, out) = call_as(&owner, &mut s, typed(&prompt), Profile::Balanced);
        assert_eq!(reply.body, json!({}));
        assert_eq!(reply.action, "original");
        assert_eq!(out.findings_total, 2, "they are still findings in the audit row");
        assert!(out.reasons.iter().any(|r| r.contains("own identity values")), "{:?}", out.reasons);

        // The same behind the app's note, and typed again.
        let (reply, _) = call_as(&owner, &mut s, typed(&format!("{}{prompt}", note())), Profile::Balanced);
        assert_eq!(reply.body, json!({}));

        // With anything else in it the prompt is not sent.
        let (reply, _) = call_as(&owner, &mut s, typed(&format!("{prompt}\nuse {GH}")), Profile::Balanced);
        assert_eq!(reply.body["decision"], "block");
        let reason = reply.body["reason"].as_str().unwrap();
        assert!(reason.contains("SECRET.ACCESS_TOKEN (line 2)"), "{reason}");
        assert!(!reply.body.to_string().contains(GH));
    }

    /// A placeholder the user typed must not hide its own value typed next to it: the value is
    /// replaced by that same placeholder, and the prompt held more than the owner's values.
    #[test]
    fn a_typed_placeholder_does_not_hide_its_value_behind_the_owners_own() {
        let owner = Owner(RuleClassifier::new());
        let mut s = Session::new();
        let (reply, _) = call_as(&owner, &mut s, read_text(&format!("token={GH}")), Profile::Balanced);
        let shown = reply.body.to_string();
        let (a, b) = placeholder_ranges(&shown)[0];
        let placeholder = &shown[a..b];
        let (reply, _) = call_as(&owner, &mut s, typed(&format!("{placeholder} is {GH}, put it in {OWN_PATH}")), Profile::Balanced);
        assert_eq!(reply.body["decision"], "block", "{}", reply.body);
        assert!(!reply.body.to_string().contains(GH));
        // Typed alone, a placeholder is text: the prompt holds only the owner's path.
        let (reply, _) = call_as(&owner, &mut s, typed(&format!("put {placeholder} in {OWN_PATH}")), Profile::Balanced);
        assert_eq!(reply.body, json!({}));

        let (t, o) = (format!("{PLACEHOLDER_OPEN}SECRET.ACCESS_TOKEN:1⟧"), format!("{PLACEHOLDER_OPEN}SECRET.CONNECTION_STRING:2⟧"));
        let is_own = |p: &str| p == o;
        assert!(!only_own_values_replaced("hello", "hello", is_own), "nothing was replaced");
        assert!(only_own_values_replaced("open PATH", &format!("open {o}"), is_own));
        assert!(only_own_values_replaced(&format!("{t} goes in PATH"), &format!("{t} goes in {o}"), is_own));
        assert!(!only_own_values_replaced(&format!("{t} is TOKEN, in PATH"), &format!("{t} is {t}, in {o}"), is_own));
        assert!(!only_own_values_replaced("TOKEN in PATH", &format!("{t} in {o}"), is_own));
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
