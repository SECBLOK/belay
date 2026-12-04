//! `belay router install|uninstall --agent claude-code|codex`.
//!
//! Follows `manage/src/wire.rs` conventions: refuse to touch a config file we
//! can't parse, write a one-time backup before the first change
//! (`<file>.belay-router-backup`, never overwritten), and write atomically
//! (temp file + rename).
//!
//! * Claude Code: `env.ANTHROPIC_BASE_URL` in `~/.claude/settings.json` (the
//!   settings `env` block, not a shell export, so background agents see it),
//!   plus a `BELAY_ROUTER_URL` marker so uninstall only removes what we set.
//! * Claude Code hooks (`--hooks`): three `"type": "http"` hooks in the same file that post to
//!   the router's hook endpoint ([`crate::hook`]), for sessions `ANTHROPIC_BASE_URL` does not
//!   reach (the Claude desktop app's Code tab). Independent of the base URL setting. They say
//!   `"onFailure": "block"` only when a router is sure to be there for them ([`HookRouter`]):
//!   block hooks with no router leave Claude Code refusing every prompt.
//! * Codex: `model_provider = "belay"` and `[model_providers.belay]` in
//!   `~/.codex/config.toml` (user level: project-local config cannot override
//!   provider settings). The previous `model_provider`, if any, is kept in
//!   `~/.codex/belay-router.json` and restored on uninstall.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use toml_edit::{value, DocumentMut, Item, Table};

pub const BACKUP_SUFFIX: &str = "belay-router-backup";
pub(crate) const CLAUDE_MARKER: &str = "BELAY_ROUTER_URL";
const CODEX_PROVIDER_ID: &str = "belay";
const CODEX_STATE_FILE: &str = "belay-router.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agent {
    ClaudeCode,
    Codex,
}

impl std::str::FromStr for Agent {
    type Err = String;
    fn from_str(s: &str) -> Result<Agent, String> {
        match s {
            "claude-code" | "claude" => Ok(Agent::ClaudeCode),
            "codex" => Ok(Agent::Codex),
            other => Err(format!("unknown agent '{other}' (expected claude-code or codex)")),
        }
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub path: PathBuf,
    pub backup: Option<PathBuf>,
    pub changed: bool,
    pub notes: Vec<String>,
}

fn home() -> Result<PathBuf, String> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| format!("cannot locate the home directory (${var} unset)"))
}

pub fn claude_settings_path() -> Result<PathBuf, String> {
    Ok(home()?.join(".claude").join("settings.json"))
}

pub fn codex_config_path() -> Result<PathBuf, String> {
    let dir = match std::env::var_os("CODEX_HOME") {
        Some(d) => PathBuf::from(d),
        None => home()?.join(".codex"),
    };
    Ok(dir.join("config.toml"))
}

pub fn anthropic_base_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

pub fn codex_base_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/codex")
}

pub fn hook_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}{}", crate::hook::PATH)
}

pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("belay-tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        // Not left behind: it would keep a folder that is otherwise empty from being removed.
        let _ = fs::remove_file(&tmp);
        format!("replacing {}: {e}", path.display())
    })
}

/// Copy `path` to `<path>.belay-router-backup` once (first install only).
fn backup_once(path: &Path) -> Result<Option<PathBuf>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let backup = PathBuf::from(format!("{}.{BACKUP_SUFFIX}", path.display()));
    if !backup.exists() {
        fs::copy(path, &backup).map_err(|e| format!("backing up {}: {e}", path.display()))?;
    }
    Ok(Some(backup))
}

/// Decode a config file's bytes: UTF-8 with or without a byte-order mark, or UTF-16 with one
/// (what Windows PowerShell 5.1 writes with `>` and `Set-Content -Encoding Unicode`). The mark is
/// dropped; Belay writes UTF-8 without one. `None`: neither.
fn decode_text(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8(rest.to_vec()).ok();
    }
    for (mark, unit) in [([0xFF, 0xFE], u16::from_le_bytes as fn([u8; 2]) -> u16), ([0xFE, 0xFF], u16::from_be_bytes)] {
        if let Some(rest) = bytes.strip_prefix(&mark) {
            if rest.len() % 2 != 0 {
                return None;
            }
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| unit([c[0], c[1]])).collect();
            return String::from_utf16(&units).ok();
        }
    }
    String::from_utf8(bytes.to_vec()).ok()
}

/// The text of a config file: `None` when there is no such file, `Err` when it is there but
/// cannot be read as text (never treat what we can't read as empty: the next write would
/// replace it).
fn read_text(path: &Path) -> Result<Option<String>, String> {
    match fs::read(path) {
        Ok(bytes) => decode_text(&bytes)
            .map(Some)
            .ok_or_else(|| format!("{} is not UTF-8 or UTF-16 text; refusing to modify it", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {} ({e}); refusing to modify it", path.display())),
    }
}

fn parse_json_object(text: &str, what: &dyn std::fmt::Display) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(v @ Value::Object(_)) => Ok(v),
        _ => Err(format!("{what} is not a JSON object")),
    }
}

/// Parse a JSON settings file for editing: `{}` when absent/empty, `Err` when
/// it exists but is not a JSON object (never clobber what we can't read).
fn load_json_object(path: &Path) -> Result<Value, String> {
    match read_text(path)? {
        Some(text) => parse_json_object(&text, &path.display()).map_err(|e| format!("{e}; refusing to modify it")),
        None => Ok(json!({})),
    }
}

// ─── Claude Code ─────────────────────────────────────────────────────────────

pub fn install_claude_code(settings: &Path, base_url: &str, force: bool) -> Result<Report, String> {
    let mut data = load_json_object(settings)?;
    let env = data
        .as_object_mut()
        .expect("object")
        .entry("env")
        .or_insert_with(|| json!({}));
    let Some(env) = env.as_object_mut() else {
        return Err(format!("{}: `env` is not an object; refusing to modify it", settings.display()));
    };
    let current = env.get("ANTHROPIC_BASE_URL").and_then(Value::as_str).map(str::to_string);
    let marker = env.get(CLAUDE_MARKER).and_then(Value::as_str).map(str::to_string);
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if current.as_deref() == Some(base_url) && marker.as_deref() == Some(base_url) {
        report.notes.push("already routed through Belay".into());
        return Ok(report);
    }
    if let Some(cur) = &current {
        if marker.as_deref() != Some(cur.as_str()) && !force {
            return Err(format!(
                "ANTHROPIC_BASE_URL is already set to {cur} (another gateway?). \
                 Belay router would replace it; re-run with --force to do so."
            ));
        }
    }
    report.backup = backup_once(settings)?;
    env.insert("ANTHROPIC_BASE_URL".into(), json!(base_url));
    env.insert(CLAUDE_MARKER.into(), json!(base_url));
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    report.notes.push(format!("ANTHROPIC_BASE_URL={base_url}"));
    report.notes.push(
        "To pin it for a managed fleet, also set allowedProviders: [\"customEndpoint\"] in managed settings."
            .into(),
    );
    Ok(report)
}

pub fn uninstall_claude_code(settings: &Path) -> Result<Report, String> {
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if !settings.exists() {
        report.notes.push("no settings file; nothing to do".into());
        return Ok(report);
    }
    let mut data = load_json_object(settings)?;
    let Some(env) = data.get_mut("env").and_then(Value::as_object_mut) else {
        report.notes.push("not installed".into());
        return Ok(report);
    };
    let Some(marker) = env.get(CLAUDE_MARKER).and_then(Value::as_str).map(str::to_string) else {
        report.notes.push("not installed (no Belay marker)".into());
        return Ok(report);
    };
    if env.get("ANTHROPIC_BASE_URL").and_then(Value::as_str) == Some(marker.as_str()) {
        env.remove("ANTHROPIC_BASE_URL");
    } else {
        report.notes.push("ANTHROPIC_BASE_URL was changed by someone else; left as is".into());
    }
    env.remove(CLAUDE_MARKER);
    if env.is_empty() {
        data.as_object_mut().expect("object").remove("env");
    }
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    Ok(report)
}

/// Where Claude Code's settings send its model traffic, as far as Belay is
/// concerned (`belay router status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Routing {
    /// `ANTHROPIC_BASE_URL` is the address Belay set (it matches the marker).
    pub routed: bool,
    /// The router address when routed.
    pub base_url: Option<String>,
    /// An `ANTHROPIC_BASE_URL` that Belay did not set (another gateway, or
    /// changed after install). `install` refuses to replace it without `--force`.
    pub other_base_url: Option<String>,
}

/// Read-only: whether `settings` routes Claude Code through a Belay router.
/// A missing file is "not routed"; a file that is not a JSON object is an error.
pub fn claude_code_routing(settings: &Path) -> Result<Routing, String> {
    let data = load_json_object(settings)?;
    let env = data.get("env");
    let get = |k: &str| env.and_then(|e| e.get(k)).and_then(Value::as_str).map(str::to_string);
    let (current, marker) = (get("ANTHROPIC_BASE_URL"), get(CLAUDE_MARKER));
    Ok(match current {
        Some(cur) if marker.as_deref() == Some(cur.as_str()) => {
            Routing { routed: true, base_url: Some(cur), other_base_url: None }
        }
        Some(cur) => Routing { routed: false, base_url: None, other_base_url: Some(cur) },
        None => Routing::default(),
    })
}

// ─── Claude Code hooks ───────────────────────────────────────────────────────

/// The hook events Belay registers, with the seconds each may take. `PostToolUse` reads images
/// with OCR, so it gets longer.
const HOOK_EVENTS: &[(&str, u64)] = &[("UserPromptSubmit", 30), ("PreToolUse", 30), ("PostToolUse", 120)];

/// What Claude Code does with a prompt or a tool call when the hook cannot be reached
/// (`onFailure`). Claude Code accepts these two values only, and ignores a whole settings file
/// that holds any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnFailure {
    /// Stop it: with the router down, prompts are not sent and tools do not run. `PostToolUse`
    /// cannot hold a result back that way, `PreToolUse` can, so all three hooks say it.
    Block,
    /// Carry on uninspected. Also what Claude Code does when a hook does not say.
    Continue,
}

impl OnFailure {
    pub fn as_str(self) -> &'static str {
        match self {
            OnFailure::Block => "block",
            OnFailure::Continue => "continue",
        }
    }
}

/// What `install --hooks` was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailurePolicy {
    /// `block` when a router is sure to be there ([`HookRouter::survives`]), else `continue`.
    Auto,
    /// `--fail-closed`: `block` whatever is known about the router.
    FailClosed,
    /// `--fail-open`: `continue`.
    FailOpen,
}

/// What is known about the router a set of hooks posts to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HookRouter {
    /// Something listens on the hook port.
    pub listening: bool,
    /// It answered `GET /belay/hook` as a Belay router ([`hook_info`]).
    pub answers: bool,
    /// Its process id, when known.
    pub pid: Option<u32>,
    /// It was started from inside a Claude session (the desktop app or Claude Code), which stops
    /// it when Claude quits. `None`: not known.
    pub inside_claude: Option<bool>,
    /// A logon entry starts a router on the hook port.
    pub autostart: bool,
}

impl HookRouter {
    /// Why a router may not be there for the hooks after Claude quits or the machine restarts.
    /// Empty: one is running outside Claude now and one starts at logon.
    pub fn gaps(&self, port: u16) -> Vec<String> {
        let mut gaps = Vec::new();
        if !self.listening {
            gaps.push(format!("nothing listens on 127.0.0.1:{port}"));
        } else if !self.answers {
            gaps.push(format!("the program on 127.0.0.1:{port} does not answer as a Belay router that serves hooks"));
        } else if self.inside_claude == Some(true) {
            gaps.push(format!("the router on 127.0.0.1:{port} was started from inside Claude and stops when Claude quits"));
        }
        if !self.autostart {
            gaps.push(format!("no router starts on port {port} at logon"));
        }
        gaps
    }

    /// What has to happen before a router started outside Claude can take the hook port: the
    /// one started from inside Claude still holds it, and running the command again would find
    /// that same router. Empty when no such router is there.
    pub fn end_it_first(&self) -> String {
        if !(self.listening && self.inside_claude == Some(true)) {
            return String::new();
        }
        match self.pid {
            Some(pid) => format!("first end the router that was started from inside Claude (process {pid}; quitting Claude ends it too), then "),
            None => "first end the router that was started from inside Claude (quitting Claude ends it), then ".to_string(),
        }
    }

    /// A router answers on the hook port, it was not started from inside Claude, and one
    /// starts at logon: hooks that block on failure cannot leave Claude Code locked out.
    pub fn survives(&self) -> bool {
        self.listening && self.answers && self.inside_claude != Some(true) && self.autostart
    }
}

/// The failure mode `install --hooks` writes.
pub fn choose_on_failure(policy: FailurePolicy, router: &HookRouter) -> OnFailure {
    match policy {
        FailurePolicy::FailClosed => OnFailure::Block,
        FailurePolicy::FailOpen => OnFailure::Continue,
        FailurePolicy::Auto if router.survives() => OnFailure::Block,
        FailurePolicy::Auto => OnFailure::Continue,
    }
}

/// How to get Claude Code back when hooks that block cannot reach a router.
pub fn hook_recovery(port: u16) -> String {
    let port_arg = if port == crate::DEFAULT_PORT { String::new() } else { format!(" --port {port}") };
    format!(
        "If Claude Code refuses every prompt with \"connect ECONNREFUSED 127.0.0.1:{port}\", no router is running. \
         In a terminal outside Claude: `belay router serve --background{port_arg}` starts one, and \
         `belay router uninstall --agent claude-code --hooks` removes the hooks."
    )
}

/// What `install --hooks` says after writing the hooks: the failure mode, why, and the way back.
pub fn hook_install_notes(policy: FailurePolicy, on_failure: OnFailure, router: &HookRouter, port: u16) -> Vec<String> {
    let gaps = router.gaps(port).join("; ");
    let open = "while the router is stopped, prompts and tool results reach the model uninspected";
    match (on_failure, policy) {
        (OnFailure::Block, _) if gaps.is_empty() => vec![
            format!(
                "Fail closed (onFailure \"block\"): while the router is stopped, prompts are not sent and tools do not run. \
                 A router is running on port {port} and one starts at logon."
            ),
            hook_recovery(port),
        ],
        (OnFailure::Block, _) => vec![
            format!(
                "Fail closed as asked (--fail-closed). WARNING: {gaps}. \
                 While no router listens on port {port}, Claude Code refuses every prompt and tool call."
            ),
            hook_recovery(port),
        ],
        (OnFailure::Continue, FailurePolicy::FailOpen) => vec![format!("Fail open as asked (--fail-open): {open}.")],
        (OnFailure::Continue, _) => vec![
            format!("Fail open (onFailure \"continue\"): {open}."),
            format!(
                "Not registered fail closed, because {gaps}: Claude Code would refuse every prompt whenever the router is not there."
            ),
            format!(
                "For fail closed, {}run this command in a terminal outside Claude and without --no-autostart; \
                 or pass --fail-closed to register it regardless.",
                router.end_it_first()
            ),
        ],
    }
}

/// What a router says about itself on `GET /belay/hook` (`belay router status` and
/// `install --hooks` ask): that it is a Belay router with the hook endpoint, its process id, and
/// whether it was started from inside a Claude session.
pub fn hook_info() -> Value {
    json!({
        "service": "belay-router",
        "hook": true,
        "pid": std::process::id(),
        "inside_claude": started_inside_claude(|k| std::env::var_os(k)),
    })
}

/// Whether this process was started from inside a Claude session: Claude Code sets these
/// variables for every program it runs, and a program started from there keeps them even when
/// the shell that started it is gone.
pub fn started_inside_claude(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> bool {
    ["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"].iter().any(|k| var(k).is_some_and(|v| !v.is_empty()))
}

/// Whether a hook entry is one Belay registered: an HTTP hook posting to a router's hook
/// endpoint on this machine (any port, so a re-install on another port replaces it).
fn is_belay_hook(h: &Value) -> bool {
    h.get("type").and_then(Value::as_str) == Some("http")
        && h.get("url").and_then(Value::as_str).is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with(crate::hook::PATH))
}

fn belay_hook_group(event: &str, url: &str, timeout: u64, on_failure: OnFailure) -> Value {
    let hook = json!({"type": "http", "url": url, "timeout": timeout, "onFailure": on_failure.as_str()});
    if event == "UserPromptSubmit" {
        json!({"hooks": [hook]})
    } else {
        json!({"matcher": "*", "hooks": [hook]})
    }
}

/// The `hooks` object that holds Belay's three hooks and nothing else (the machine-wide
/// drop-in, [`crate::machine`]).
pub(crate) fn belay_hooks_object(url: &str, on_failure: OnFailure) -> Value {
    let mut hooks = serde_json::Map::new();
    for (event, timeout) in HOOK_EVENTS {
        hooks.insert((*event).to_string(), json!([belay_hook_group(event, url, *timeout, on_failure)]));
    }
    Value::Object(hooks)
}

/// Remove Belay's hooks from one event's list. Other hooks in the same group are kept.
fn remove_belay_hooks(groups: &mut Vec<Value>) -> bool {
    let mut changed = false;
    for g in groups.iter_mut() {
        if let Some(hooks) = g.get_mut("hooks").and_then(Value::as_array_mut) {
            let before = hooks.len();
            hooks.retain(|h| !is_belay_hook(h));
            changed |= hooks.len() != before;
        }
    }
    let before = groups.len();
    groups.retain(|g| g.get("hooks").and_then(Value::as_array).is_none_or(|h| !h.is_empty()));
    changed || groups.len() != before
}

/// Take Belay's hooks out of a settings object, with the lists and the `hooks` object they
/// leave empty. Every other hook stays.
fn strip_belay_hooks(data: &mut Value) -> bool {
    let mut changed = false;
    if let Some(hooks) = data.get_mut("hooks").and_then(Value::as_object_mut) {
        for (event, _) in HOOK_EVENTS {
            if let Some(groups) = hooks.get_mut(*event).and_then(Value::as_array_mut) {
                changed |= remove_belay_hooks(groups);
                if groups.is_empty() {
                    hooks.remove(*event);
                }
            }
        }
        if changed && hooks.is_empty() {
            data.as_object_mut().expect("object").remove("hooks");
        }
    }
    changed
}

/// Register the three hooks in `settings` with `on_failure`. Replaces Belay's own earlier hooks
/// (another port, another failure mode, a value Claude Code does not accept), and leaves every
/// other hook alone.
pub fn install_claude_code_hooks(settings: &Path, url: &str, on_failure: OnFailure) -> Result<Report, String> {
    let mut data = load_json_object(settings)?;
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if claude_code_hooks_in(&data).registered(url, on_failure) {
        report.notes.push("hooks already registered".into());
        return Ok(report);
    }
    let hooks = data.as_object_mut().expect("object").entry("hooks").or_insert_with(|| json!({}));
    let Some(hooks) = hooks.as_object_mut() else {
        return Err(format!("{}: `hooks` is not an object; refusing to modify it", settings.display()));
    };
    for (event, timeout) in HOOK_EVENTS {
        let groups = hooks.entry(*event).or_insert_with(|| json!([]));
        let Some(groups) = groups.as_array_mut() else {
            return Err(format!("{}: `hooks.{event}` is not a list; refusing to modify it", settings.display()));
        };
        remove_belay_hooks(groups);
        groups.push(belay_hook_group(event, url, *timeout, on_failure));
    }
    report.backup = backup_once(settings)?;
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    report.notes.push(format!("UserPromptSubmit, PreToolUse and PostToolUse hooks post to {url}"));
    report
        .notes
        .push("Every Claude Code session on this account runs them, in a terminal and in the desktop app's Code tab.".into());
    Ok(report)
}

pub fn uninstall_claude_code_hooks(settings: &Path) -> Result<Report, String> {
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if !settings.exists() {
        report.notes.push("no settings file; nothing to do".into());
        return Ok(report);
    }
    let mut data = load_json_object(settings)?;
    if !strip_belay_hooks(&mut data) {
        report.notes.push("hooks not registered".into());
        return Ok(report);
    }
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    Ok(report)
}

/// What a set of Belay hooks does when the router cannot be reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureMode {
    /// Every hook says `block`.
    Block,
    /// None does (`continue`, or not set, which Claude Code treats the same).
    Continue,
    /// Some block and some do not.
    Mixed,
    /// A hook holds this value, which Claude Code does not accept: it then ignores the whole
    /// settings file, with every other hook and permission rule in it.
    Invalid(String),
}

impl FailureMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureMode::Block => "block",
            FailureMode::Continue => "continue",
            FailureMode::Mixed => "mixed",
            FailureMode::Invalid(_) => "invalid",
        }
    }
}

/// Which of Belay's hooks a settings file registers (`belay router status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hooks {
    /// The address the hooks post to, when any is registered.
    pub url: Option<String>,
    /// Events Belay registers that have no Belay hook. Empty with `url` set: all three are there.
    pub missing: Vec<String>,
    /// `onFailure` of every Belay hook found (`None`: not set).
    pub on_failure: Vec<Option<String>>,
    /// An event holds more than one Belay hook, so a running router is asked more than once.
    pub repeated: bool,
    /// The Belay hooks do not all post to one address (`url` is the last one's): some of them
    /// reach another router, or none.
    pub split: bool,
}

impl Hooks {
    /// Exactly what `install` writes: one hook per event, posting to `url`, with `on_failure`.
    fn registered(&self, url: &str, on_failure: OnFailure) -> bool {
        self.complete()
            && !self.repeated
            && !self.split
            && self.url.as_deref() == Some(url)
            && self.on_failure.iter().all(|m| m.as_deref() == Some(on_failure.as_str()))
    }

    /// All three hooks are registered.
    pub fn complete(&self) -> bool {
        self.url.is_some() && self.missing.is_empty()
    }

    /// What the hooks do when the router cannot be reached. `None`: no hook is registered.
    pub fn failure_mode(&self) -> Option<FailureMode> {
        self.url.as_ref()?;
        let known = |m: &&Option<String>| matches!(m.as_deref(), None | Some("block") | Some("continue"));
        if let Some(Some(bad)) = self.on_failure.iter().find(|m| !known(m)) {
            return Some(FailureMode::Invalid(bad.clone()));
        }
        let blocking = self.on_failure.iter().filter(|m| m.as_deref() == Some("block")).count();
        Some(match blocking {
            0 => FailureMode::Continue,
            n if n == self.on_failure.len() => FailureMode::Block,
            _ => FailureMode::Mixed,
        })
    }

    /// A hook blocks on failure: with no router, Claude Code refuses prompts or tool calls.
    pub fn blocks(&self) -> bool {
        self.on_failure.iter().any(|m| m.as_deref() == Some("block"))
    }

    /// The port the hooks post to.
    pub fn port(&self) -> Option<u16> {
        let rest = self.url.as_deref()?.strip_prefix("http://127.0.0.1:")?;
        rest.split('/').next()?.parse().ok()
    }
}

fn claude_code_hooks_in(data: &Value) -> Hooks {
    let mut out = Hooks::default();
    for (event, _) in HOOK_EVENTS {
        let found: Vec<&Value> = data
            .pointer(&format!("/hooks/{event}"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .filter(|h| is_belay_hook(h))
            .collect();
        if found.is_empty() {
            out.missing.push(event.to_string());
        }
        out.repeated |= found.len() > 1;
        for h in found {
            let url = h.get("url").and_then(Value::as_str).map(str::to_string);
            out.split |= out.url.is_some() && out.url != url;
            out.url = url;
            // A value that is not a string is not one Claude Code accepts either: keep its JSON text.
            out.on_failure.push(h.get("onFailure").map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string)));
        }
    }
    out
}

/// Read-only: which of Belay's hooks `settings` registers. A missing file registers none; a
/// file that is not a JSON object is an error.
pub fn claude_code_hooks(settings: &Path) -> Result<Hooks, String> {
    Ok(claude_code_hooks_in(&load_json_object(settings)?))
}

/// Read-only: which of Belay's hooks a settings document registers, for settings Claude Code
/// reads from somewhere other than a file (its policy key in the Windows registry).
pub fn claude_code_hooks_in_text(text: &str, what: &str) -> Result<Hooks, String> {
    Ok(claude_code_hooks_in(&parse_json_object(text, &what)?))
}

/// Whether a settings document holds Belay's hooks and nothing else, so removing them means
/// removing the document.
pub fn only_belay_hooks(text: &str) -> bool {
    match parse_json_object(text, &"settings") {
        Ok(mut data) => strip_belay_hooks(&mut data) && data == json!({}),
        Err(_) => false,
    }
}

// ─── Codex ───────────────────────────────────────────────────────────────────

/// Read-only: whether `config` selects the Belay model provider.
pub fn codex_routed(config: &Path) -> Result<bool, String> {
    Ok(load_toml(config)?.get("model_provider").and_then(Item::as_str) == Some(CODEX_PROVIDER_ID))
}

fn load_toml(path: &Path) -> Result<DocumentMut, String> {
    match read_text(path)? {
        Some(text) => text
            .parse::<DocumentMut>()
            .map_err(|e| format!("{} is not valid TOML ({e}); refusing to modify it", path.display())),
        None => Ok(DocumentMut::new()),
    }
}

fn codex_state_path(config: &Path) -> PathBuf {
    config.with_file_name(CODEX_STATE_FILE)
}

pub fn install_codex(config: &Path, base_url: &str, force: bool) -> Result<Report, String> {
    let mut doc = load_toml(config)?;
    let mut report = Report { path: config.to_path_buf(), ..Report::default() };

    let previous = doc.get("model_provider").and_then(Item::as_str).map(str::to_string);
    if let Some(prev) = &previous {
        if prev != CODEX_PROVIDER_ID && prev != "openai" && !force {
            return Err(format!(
                "model_provider is '{prev}'. Belay router forwards only to OpenAI / ChatGPT; \
                 re-run with --force to route through Belay anyway."
            ));
        }
    }

    report.backup = backup_once(config)?;
    if previous.as_deref() != Some(CODEX_PROVIDER_ID) {
        let state = json!({ "previous_model_provider": previous });
        atomic_write(&codex_state_path(config), serde_json::to_string_pretty(&state).unwrap().as_bytes())?;
    }

    doc["model_provider"] = value(CODEX_PROVIDER_ID);
    if !doc.contains_key("model_providers") {
        let mut t = Table::new();
        t.set_implicit(true);
        doc.insert("model_providers", Item::Table(t));
    }
    let Some(providers) = doc["model_providers"].as_table_mut() else {
        return Err(format!(
            "{}: `model_providers` is not a table; refusing to modify it",
            config.display()
        ));
    };
    let mut belay = Table::new();
    belay["name"] = value("Belay Router");
    belay["base_url"] = value(base_url);
    belay["wire_api"] = value("responses");
    // Keep the user's ChatGPT login / API key: Codex sends its own auth and
    // the router forwards it unchanged.
    belay["requires_openai_auth"] = value(true);
    // The router inspects HTTP bodies; WebSocket frames would bypass it.
    belay["supports_websockets"] = value(false);
    providers.insert(CODEX_PROVIDER_ID, Item::Table(belay));

    atomic_write(config, doc.to_string().as_bytes())?;
    report.changed = true;
    report.notes.push(format!("model_provider = \"belay\" (base_url {base_url})"));
    Ok(report)
}

pub fn uninstall_codex(config: &Path) -> Result<Report, String> {
    let mut report = Report { path: config.to_path_buf(), ..Report::default() };
    if !config.exists() {
        report.notes.push("no config file; nothing to do".into());
        return Ok(report);
    }
    let mut doc = load_toml(config)?;
    let state_path = codex_state_path(config);
    let previous = fs::read_to_string(&state_path)
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.get("previous_model_provider").and_then(Value::as_str).map(str::to_string));

    if doc.get("model_provider").and_then(Item::as_str) == Some(CODEX_PROVIDER_ID) {
        match &previous {
            Some(p) => doc["model_provider"] = value(p.as_str()),
            None => {
                doc.remove("model_provider");
            }
        }
        report.changed = true;
    }
    if let Some(providers) = doc.get_mut("model_providers").and_then(Item::as_table_mut) {
        if providers.remove(CODEX_PROVIDER_ID).is_some() {
            report.changed = true;
        }
        if providers.is_empty() {
            doc.remove("model_providers");
        }
    }
    if report.changed {
        atomic_write(config, doc.to_string().as_bytes())?;
    } else {
        report.notes.push("not installed".into());
    }
    let _ = fs::remove_file(state_path);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claude_code_routing_reports_ours_others_and_none() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let url = "http://127.0.0.1:8788";

        assert_eq!(claude_code_routing(&p).unwrap(), Routing::default(), "no settings file");

        fs::write(&p, "{\"env\": {\"ANTHROPIC_BASE_URL\": \"https://gw.example\"}}").unwrap();
        let r = claude_code_routing(&p).unwrap();
        assert!(!r.routed);
        assert_eq!(r.other_base_url.as_deref(), Some("https://gw.example"), "another gateway");

        fs::write(&p, "{}").unwrap();
        install_claude_code(&p, url, false).unwrap();
        let r = claude_code_routing(&p).unwrap();
        assert!(r.routed);
        assert_eq!(r.base_url.as_deref(), Some(url));
        assert_eq!(r.other_base_url, None);

        // Someone pointed it elsewhere after Belay set it: not routed, and named.
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        v["env"]["ANTHROPIC_BASE_URL"] = json!("https://gw.example");
        fs::write(&p, v.to_string()).unwrap();
        let r = claude_code_routing(&p).unwrap();
        assert!(!r.routed);
        assert_eq!(r.other_base_url.as_deref(), Some("https://gw.example"));

        fs::write(&p, "not json").unwrap();
        assert!(claude_code_routing(&p).is_err(), "an unreadable file is an error, not 'off'");
    }

    #[test]
    fn codex_routing_follows_the_model_provider() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        assert!(!codex_routed(&p).unwrap());
        install_codex(&p, "http://127.0.0.1:8788/codex", false).unwrap();
        assert!(codex_routed(&p).unwrap());
        uninstall_codex(&p).unwrap();
        assert!(!codex_routed(&p).unwrap());
    }

    #[test]
    fn claude_code_round_trip_with_backup() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let original = "{\n  \"hooks\": {},\n  \"env\": {\"FOO\": \"1\"}\n}\n";
        fs::write(&p, original).unwrap();

        let r = install_claude_code(&p, "http://127.0.0.1:8788", false).unwrap();
        assert!(r.changed);
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8788");
        assert_eq!(v["env"]["FOO"], "1");
        assert_eq!(fs::read_to_string(r.backup.unwrap()).unwrap(), original);

        // Idempotent.
        assert!(!install_claude_code(&p, "http://127.0.0.1:8788", false).unwrap().changed);

        uninstall_claude_code(&p).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert!(v["env"].get("ANTHROPIC_BASE_URL").is_none());
        assert!(v["env"].get(CLAUDE_MARKER).is_none());
        assert_eq!(v["env"]["FOO"], "1");
    }

    #[test]
    fn claude_code_refuses_foreign_gateway_and_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        fs::write(&p, r#"{"env":{"ANTHROPIC_BASE_URL":"https://gw.corp"}}"#).unwrap();
        assert!(install_claude_code(&p, "http://127.0.0.1:8788", false).is_err());
        assert!(install_claude_code(&p, "http://127.0.0.1:8788", true).is_ok());

        fs::write(&p, "not json").unwrap();
        assert!(install_claude_code(&p, "http://127.0.0.1:8788", false).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "not json");
    }

    #[test]
    fn codex_round_trip_preserves_formatting() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        let original = "# my codex config\nmodel = \"gpt-5.5-codex\"   # keep\n\n[profiles.fast]\nmodel = \"x\"\n";
        fs::write(&p, original).unwrap();

        let r = install_codex(&p, "http://127.0.0.1:8788/codex", false).unwrap();
        assert!(r.changed);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("# my codex config"));
        assert!(text.contains("model = \"gpt-5.5-codex\"   # keep"));
        let doc: DocumentMut = text.parse().unwrap();
        assert_eq!(doc["model_provider"].as_str(), Some("belay"));
        let b = &doc["model_providers"]["belay"];
        assert_eq!(b["base_url"].as_str(), Some("http://127.0.0.1:8788/codex"));
        assert_eq!(b["wire_api"].as_str(), Some("responses"));
        assert_eq!(b["requires_openai_auth"].as_bool(), Some(true));
        assert_eq!(b["supports_websockets"].as_bool(), Some(false));
        assert_eq!(fs::read_to_string(r.backup.unwrap()).unwrap(), original);

        uninstall_codex(&p).unwrap();
        let doc: DocumentMut = fs::read_to_string(&p).unwrap().parse().unwrap();
        assert!(doc.get("model_provider").is_none());
        assert!(doc.get("model_providers").is_none());
        assert_eq!(doc["profiles"]["fast"]["model"].as_str(), Some("x"));
    }

    #[test]
    fn codex_restores_previous_provider_and_guards_custom_ones() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        fs::write(&p, "model_provider = \"openai\"\n").unwrap();
        install_codex(&p, "http://127.0.0.1:8788/codex", false).unwrap();
        uninstall_codex(&p).unwrap();
        let doc: DocumentMut = fs::read_to_string(&p).unwrap().parse().unwrap();
        assert_eq!(doc["model_provider"].as_str(), Some("openai"));

        fs::write(&p, "model_provider = \"azure\"\n").unwrap();
        assert!(install_codex(&p, "http://127.0.0.1:8788/codex", false).is_err());
    }

    #[test]
    fn hooks_round_trip_next_to_other_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let gate = json!({"matcher": "*", "hooks": [{"type": "command", "command": "belay hook pretooluse"}]});
        let original = json!({"env": {"FOO": "1"}, "hooks": {"PreToolUse": [gate], "Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}});
        fs::write(&p, serde_json::to_string_pretty(&original).unwrap()).unwrap();
        assert_eq!(claude_code_hooks(&p).unwrap().url, None);

        let url = hook_url(8788);
        assert_eq!(url, "http://127.0.0.1:8788/belay/hook");
        let r = install_claude_code_hooks(&p, &url, OnFailure::Block).unwrap();
        assert!(r.changed);
        assert!(r.backup.is_some());
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"][0], gate, "other hooks stay, and stay first");
        let ours = &v["hooks"]["PreToolUse"][1];
        assert_eq!(ours["matcher"], "*");
        assert_eq!(ours["hooks"][0], json!({"type": "http", "url": url, "timeout": 30, "onFailure": "block"}));
        assert_eq!(v["hooks"]["PostToolUse"][0]["hooks"][0]["timeout"], 120);
        assert!(v["hooks"]["UserPromptSubmit"][0].get("matcher").is_none());
        assert_eq!(v["hooks"]["Stop"], original["hooks"]["Stop"]);
        assert_eq!(v["env"], original["env"]);
        let state = claude_code_hooks(&p).unwrap();
        assert!(state.complete());
        assert_eq!(state.url.as_deref(), Some(url.as_str()));

        // Idempotent, and another port replaces instead of adding.
        assert!(!install_claude_code_hooks(&p, &url, OnFailure::Block).unwrap().changed);
        assert!(install_claude_code_hooks(&p, &hook_url(8790), OnFailure::Block).unwrap().changed);
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(v["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(claude_code_hooks(&p).unwrap().url.as_deref(), Some("http://127.0.0.1:8790/belay/hook"));

        assert!(uninstall_claude_code_hooks(&p).unwrap().changed);
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v, original, "uninstall leaves exactly what was there before");
        assert!(!uninstall_claude_code_hooks(&p).unwrap().changed);
    }

    #[test]
    fn hooks_install_into_nothing_and_report_a_partial_set() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Block).unwrap();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1);

        // Someone removed one of the three: the set no longer fails closed, and status says so.
        v["hooks"].as_object_mut().unwrap().remove("PreToolUse");
        fs::write(&p, v.to_string()).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert!(!state.complete());
        assert_eq!(state.missing, vec!["PreToolUse".to_string()]);
        // Install repairs it.
        assert!(install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Block).unwrap().changed);
        assert!(claude_code_hooks(&p).unwrap().complete());

        uninstall_claude_code_hooks(&p).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v, json!({}));

        fs::write(&p, "not json").unwrap();
        assert!(install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Block).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "not json");
        fs::write(&p, r#"{"hooks": {"PreToolUse": "oops"}}"#).unwrap();
        assert!(install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Block).is_err());
    }

    /// What happened on 3 Dec 2026: hooks that block, and no router that outlives the Claude
    /// app or comes back at logon. Left to itself, install writes `block` only when a router
    /// is sure to be there.
    #[test]
    fn hooks_block_on_failure_only_when_a_router_is_sure_to_be_there() {
        let there = HookRouter { listening: true, answers: true, pid: Some(7), inside_claude: Some(false), autostart: true };
        assert!(there.survives());
        assert!(there.gaps(8790).is_empty());
        assert_eq!(choose_on_failure(FailurePolicy::Auto, &there), OnFailure::Block);

        // Each way a router can be missing later, alone: fail open, and the reason is named.
        let cases = [
            (HookRouter { listening: false, answers: false, pid: None, inside_claude: None, ..there }, "nothing listens on 127.0.0.1:8790"),
            (HookRouter { answers: false, inside_claude: None, ..there }, "does not answer as a Belay router"),
            (HookRouter { inside_claude: Some(true), ..there }, "started from inside Claude"),
            (HookRouter { autostart: false, ..there }, "no router starts on port 8790 at logon"),
        ];
        for (router, why) in cases {
            assert!(!router.survives(), "{why}");
            assert_eq!(choose_on_failure(FailurePolicy::Auto, &router), OnFailure::Continue, "{why}");
            let gaps = router.gaps(8790);
            assert_eq!(gaps.len(), 1, "{gaps:?}");
            assert!(gaps[0].contains(why), "{gaps:?}");
            let notes = hook_install_notes(FailurePolicy::Auto, OnFailure::Continue, &router, 8790).join("\n");
            assert!(notes.contains("Fail open") && notes.contains(why) && notes.contains("--fail-closed"), "{notes}");
            // Asked for by name, it is written, with the warning and the way back.
            assert_eq!(choose_on_failure(FailurePolicy::FailClosed, &router), OnFailure::Block);
            let notes = hook_install_notes(FailurePolicy::FailClosed, OnFailure::Block, &router, 8790).join("\n");
            assert!(notes.contains("WARNING") && notes.contains(why), "{notes}");
            assert!(notes.contains("belay router serve --background --port 8790"), "{notes}");
            assert!(notes.contains("belay router uninstall --agent claude-code --hooks"), "{notes}");
        }

        // The 3 Dec state itself: the only router was started from inside Claude, no logon entry.
        let dec3 = HookRouter { listening: true, answers: true, pid: Some(7), inside_claude: Some(true), autostart: false };
        assert_eq!(choose_on_failure(FailurePolicy::Auto, &dec3), OnFailure::Continue);
        assert_eq!(dec3.gaps(8790).len(), 2);

        assert_eq!(choose_on_failure(FailurePolicy::FailOpen, &there), OnFailure::Continue);
        let notes = hook_install_notes(FailurePolicy::Auto, OnFailure::Block, &there, 8790).join("\n");
        assert!(notes.contains("Fail closed") && !notes.contains("WARNING") && notes.contains("ECONNREFUSED 127.0.0.1:8790"), "{notes}");
        // The default port needs no --port in the command that brings the router back.
        assert!(hook_recovery(crate::DEFAULT_PORT).contains("`belay router serve --background`"));
    }

    #[test]
    fn hooks_are_written_with_the_failure_mode_and_a_change_of_mode_replaces_them() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let url = hook_url(8790);
        assert_eq!(claude_code_hooks(&p).unwrap().failure_mode(), None, "no hooks, no failure mode");

        assert!(install_claude_code_hooks(&p, &url, OnFailure::Continue).unwrap().changed);
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for (event, _) in HOOK_EVENTS {
            assert_eq!(v["hooks"][event][0]["hooks"][0]["onFailure"], "continue", "{event}");
        }
        let state = claude_code_hooks(&p).unwrap();
        assert_eq!(state.failure_mode(), Some(FailureMode::Continue));
        assert!(!state.blocks());
        assert_eq!(state.port(), Some(8790));
        assert!(!install_claude_code_hooks(&p, &url, OnFailure::Continue).unwrap().changed);

        // The same address with the other mode is a change, and replaces: one hook per event.
        assert!(install_claude_code_hooks(&p, &url, OnFailure::Block).unwrap().changed);
        let state = claude_code_hooks(&p).unwrap();
        assert_eq!(state.failure_mode(), Some(FailureMode::Block));
        assert!(state.blocks() && !state.repeated);
        assert_eq!(state.on_failure.len(), 3);
    }

    /// `"onFailure": "allow"` (written by hand on 3 Dec to get out of the lockout) is not a value
    /// Claude Code accepts: it ignores the whole file. Status names it and install repairs it.
    #[test]
    fn a_failure_mode_claude_code_rejects_is_reported_and_repaired() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let url = hook_url(8790);
        install_claude_code_hooks(&p, &url, OnFailure::Block).unwrap();
        fs::write(&p, fs::read_to_string(&p).unwrap().replace("\"block\"", "\"allow\"")).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert_eq!(state.failure_mode(), Some(FailureMode::Invalid("allow".into())));
        assert!(state.complete() && !state.blocks());

        assert!(install_claude_code_hooks(&p, &url, OnFailure::Continue).unwrap().changed);
        assert_eq!(claude_code_hooks(&p).unwrap().failure_mode(), Some(FailureMode::Continue));

        // Not set at all is Claude Code's default, which carries on; one of three blocking is mixed.
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        for (event, _) in HOOK_EVENTS {
            v["hooks"][event][0]["hooks"][0].as_object_mut().unwrap().remove("onFailure");
        }
        fs::write(&p, v.to_string()).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert_eq!(state.on_failure, vec![None, None, None]);
        assert_eq!(state.failure_mode(), Some(FailureMode::Continue));
        v["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = json!("block");
        fs::write(&p, v.to_string()).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert_eq!(state.failure_mode(), Some(FailureMode::Mixed));
        assert!(state.blocks());
    }

    /// A second Belay hook in one event (an older registration on another port left in place by
    /// hand) is seen, and install puts one back.
    /// One hook edited to another port: the set is not "registered", and an install repairs it.
    #[test]
    fn hooks_that_post_to_different_addresses_are_seen_and_repaired() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Continue).unwrap();
        let moved = std::fs::read_to_string(&p).unwrap().replacen("127.0.0.1:8788", "127.0.0.1:9001", 1);
        std::fs::write(&p, moved).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert!(state.split && state.complete());
        let report = install_claude_code_hooks(&p, &hook_url(8788), OnFailure::Continue).unwrap();
        assert!(report.changed, "{:?}", report.notes);
        let state = claude_code_hooks(&p).unwrap();
        assert!(!state.split && state.port() == Some(8788));
        assert!(!std::fs::read_to_string(&p).unwrap().contains("9001"));
    }

    /// Run from inside Claude, the install starts a router that Claude ends. The way to fail
    /// closed names that router: running the command again outside Claude would find it still.
    #[test]
    fn the_way_to_fail_closed_says_to_end_a_router_started_inside_claude() {
        let inside = HookRouter { listening: true, answers: true, pid: Some(4242), inside_claude: Some(true), autostart: true };
        let notes = hook_install_notes(FailurePolicy::Auto, OnFailure::Continue, &inside, 8788).join("
");
        assert!(notes.contains("first end the router that was started from inside Claude (process 4242"), "{notes}");
        let none = HookRouter { listening: false, answers: false, pid: None, inside_claude: None, autostart: true };
        assert_eq!(none.end_it_first(), "");
        assert!(!hook_install_notes(FailurePolicy::Auto, OnFailure::Continue, &none, 8788).join("
").contains("first end"));
    }

    #[test]
    fn a_repeated_hook_in_one_file_is_seen_and_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        install_claude_code_hooks(&p, &hook_url(8790), OnFailure::Continue).unwrap();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        let again = v["hooks"]["PreToolUse"][0].clone();
        v["hooks"]["PreToolUse"].as_array_mut().unwrap().push(again);
        fs::write(&p, v.to_string()).unwrap();
        assert!(claude_code_hooks(&p).unwrap().repeated);
        assert!(install_claude_code_hooks(&p, &hook_url(8790), OnFailure::Continue).unwrap().changed);
        let state = claude_code_hooks(&p).unwrap();
        assert!(!state.repeated && state.complete());
    }

    /// PowerShell left a byte-order mark at the start of `settings.json` on 3 Dec. Install,
    /// uninstall and status read such a file, and what Belay writes has no mark.
    #[test]
    fn a_settings_file_with_a_byte_order_mark_is_read_and_written_without_one() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let url = hook_url(8790);
        let body = r#"{"model": "x", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}}"#;
        let with_mark = |text: &str| [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat();
        let utf16 = |text: &str| {
            let mut b = vec![0xFF, 0xFE];
            b.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            b
        };

        for encode in [&with_mark as &dyn Fn(&str) -> Vec<u8>, &utf16] {
            fs::write(&p, encode(body)).unwrap();
            assert_eq!(claude_code_hooks(&p).unwrap().url, None, "status reads it");
            let r = install_claude_code_hooks(&p, &url, OnFailure::Continue).unwrap();
            assert!(r.changed);
            let bytes = fs::read(&p).unwrap();
            assert_eq!(bytes[0], b'{', "written as UTF-8 without a mark");
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["model"], "x", "what was in the file is kept");
            assert_eq!(v["hooks"]["Stop"][0]["hooks"][0]["command"], "say done");
            assert!(claude_code_hooks(&p).unwrap().complete());

            // The hand edit again: hooks in a file that got a mark afterwards. Uninstall reads it.
            fs::write(&p, encode(&fs::read_to_string(&p).unwrap())).unwrap();
            assert!(claude_code_hooks(&p).unwrap().complete());
            assert!(uninstall_claude_code_hooks(&p).unwrap().changed);
            let bytes = fs::read(&p).unwrap();
            assert_eq!(bytes[0], b'{');
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v, serde_json::from_str::<Value>(body).unwrap(), "back to what was there");
        }

        // The routing setting and Codex's config go through the same reader.
        fs::write(&p, with_mark("{}")).unwrap();
        assert!(install_claude_code(&p, "http://127.0.0.1:8788", false).unwrap().changed);
        assert_eq!(fs::read(&p).unwrap()[0], b'{');
        let toml = dir.path().join("config.toml");
        fs::write(&toml, with_mark("model = \"m\"\n")).unwrap();
        assert!(install_codex(&toml, "http://127.0.0.1:8788/codex", false).unwrap().changed);
        assert!(fs::read_to_string(&toml).unwrap().starts_with("model = \"m\""));
    }

    /// A file that is there but is not text Belay can read is never taken for an empty one:
    /// the write that followed would have replaced it.
    #[test]
    fn a_file_that_cannot_be_read_as_text_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        // UTF-16 without a mark, and bytes that are no encoding at all.
        let bare_utf16: Vec<u8> = "{\"model\": \"x\"}".encode_utf16().flat_map(u16::to_le_bytes).collect();
        for bytes in [bare_utf16, vec![0xFF, 0xFE, 0x7B], vec![0xC3, 0x28, 0xA0]] {
            fs::write(&p, &bytes).unwrap();
            assert!(install_claude_code_hooks(&p, &hook_url(8790), OnFailure::Continue).is_err());
            assert!(uninstall_claude_code_hooks(&p).is_err());
            assert!(install_claude_code(&p, "http://127.0.0.1:8788", false).is_err());
            assert!(claude_code_hooks(&p).is_err());
            assert_eq!(fs::read(&p).unwrap(), bytes, "untouched");
        }
        let toml = dir.path().join("config.toml");
        fs::write(&toml, [0xC3, 0x28, 0xA0]).unwrap();
        assert!(install_codex(&toml, "http://127.0.0.1:8788/codex", false).is_err());
        assert_eq!(fs::read(&toml).unwrap(), [0xC3, 0x28, 0xA0]);
    }

    /// The same hooks registered a second time in Claude Code's policy key: read from its JSON
    /// text, and removable as a whole only when nothing else is in it.
    #[test]
    fn hooks_in_a_policy_document_are_read_from_its_text() {
        let policy = json!({"hooks": {
            "UserPromptSubmit": [{"hooks": [{"type": "http", "url": hook_url(8790), "timeout": 30}]}],
            "PreToolUse": [{"matcher": "*", "hooks": [{"type": "http", "url": hook_url(8790), "timeout": 30}]}],
            "PostToolUse": [{"matcher": "*", "hooks": [{"type": "http", "url": hook_url(8790), "timeout": 120}]}],
        }});
        let h = claude_code_hooks_in_text(&policy.to_string(), "the policy key").unwrap();
        assert!(h.complete());
        assert_eq!((h.port(), h.failure_mode()), (Some(8790), Some(FailureMode::Continue)));
        assert!(only_belay_hooks(&policy.to_string()));

        let mut more = policy.clone();
        more["permissions"] = json!({"deny": ["WebFetch"]});
        assert!(!only_belay_hooks(&more.to_string()), "other settings live in it");
        assert!(!only_belay_hooks("{}"), "no hooks of ours");
        assert!(!only_belay_hooks("not json"));
        let err = claude_code_hooks_in_text("[1]", "the policy key").unwrap_err();
        assert_eq!(err, "the policy key is not a JSON object");
    }

    #[test]
    fn a_router_says_whether_it_was_started_from_inside_claude() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| std::ffi::OsString::from(v))
        };
        assert!(!started_inside_claude(env(&[])));
        assert!(!started_inside_claude(env(&[("CLAUDECODE", "")])));
        assert!(started_inside_claude(env(&[("CLAUDECODE", "1")])));
        assert!(started_inside_claude(env(&[("CLAUDE_CODE_ENTRYPOINT", "claude-desktop")])));
        let info = hook_info();
        assert_eq!(info["service"], "belay-router");
        assert_eq!(info["pid"], std::process::id());
        assert!(info["inside_claude"].is_boolean());
    }

    #[test]
    fn agent_parse() {
        assert_eq!("claude-code".parse::<Agent>().unwrap(), Agent::ClaudeCode);
        assert_eq!("codex".parse::<Agent>().unwrap(), Agent::Codex);
        assert!("cursor".parse::<Agent>().is_err());
    }
}
