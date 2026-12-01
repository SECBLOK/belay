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
//!   reach (the Claude desktop app's Code tab). Independent of the base URL setting.
//! * Codex: `model_provider = "belay"` and `[model_providers.belay]` in
//!   `~/.codex/config.toml` (user level: project-local config cannot override
//!   provider settings). The previous `model_provider`, if any, is kept in
//!   `~/.codex/belay-router.json` and restored on uninstall.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use toml_edit::{value, DocumentMut, Item, Table};

pub const BACKUP_SUFFIX: &str = "belay-router-backup";
const CLAUDE_MARKER: &str = "BELAY_ROUTER_URL";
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

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("creating {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("belay-tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("replacing {}: {e}", path.display()))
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

/// Parse a JSON settings file for editing: `{}` when absent/empty, `Err` when
/// it exists but is not a JSON object (never clobber what we can't read).
fn load_json_object(path: &Path) -> Result<Value, String> {
    match fs::read_to_string(path) {
        Ok(text) if !text.trim().is_empty() => match serde_json::from_str::<Value>(&text) {
            Ok(v @ Value::Object(_)) => Ok(v),
            _ => Err(format!("{} is not a JSON object; refusing to modify it", path.display())),
        },
        _ => Ok(json!({})),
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

/// Whether a hook entry is one Belay registered: an HTTP hook posting to a router's hook
/// endpoint on this machine (any port, so a re-install on another port replaces it).
fn is_belay_hook(h: &Value) -> bool {
    h.get("type").and_then(Value::as_str) == Some("http")
        && h.get("url").and_then(Value::as_str).is_some_and(|u| u.starts_with("http://127.0.0.1:") && u.ends_with(crate::hook::PATH))
}

fn belay_hook_group(event: &str, url: &str, timeout: u64) -> Value {
    // `onFailure: block`: with the router stopped the prompt or the tool call is stopped, not
    // sent on uninspected. `PostToolUse` cannot hold a result back that way, `PreToolUse` can.
    let hook = json!({"type": "http", "url": url, "timeout": timeout, "onFailure": "block"});
    if event == "UserPromptSubmit" {
        json!({"hooks": [hook]})
    } else {
        json!({"matcher": "*", "hooks": [hook]})
    }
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

/// Register the three hooks in `settings`. Replaces Belay's own earlier hooks (another port),
/// and leaves every other hook alone.
pub fn install_claude_code_hooks(settings: &Path, url: &str) -> Result<Report, String> {
    let mut data = load_json_object(settings)?;
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if claude_code_hooks_in(&data).registered(url) {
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
        groups.push(belay_hook_group(event, url, *timeout));
    }
    report.backup = backup_once(settings)?;
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    report.notes.push(format!("UserPromptSubmit, PreToolUse and PostToolUse hooks post to {url}"));
    report.notes.push(
        "Every Claude Code session on this account runs them, in a terminal and in the desktop app's Code tab. \
         While the router is stopped, prompts are not sent and tools do not run."
            .into(),
    );
    Ok(report)
}

pub fn uninstall_claude_code_hooks(settings: &Path) -> Result<Report, String> {
    let mut report = Report { path: settings.to_path_buf(), ..Report::default() };
    if !settings.exists() {
        report.notes.push("no settings file; nothing to do".into());
        return Ok(report);
    }
    let mut data = load_json_object(settings)?;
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
    if !changed {
        report.notes.push("hooks not registered".into());
        return Ok(report);
    }
    let text = serde_json::to_string_pretty(&data).expect("serializes") + "\n";
    atomic_write(settings, text.as_bytes())?;
    report.changed = true;
    Ok(report)
}

/// Which of Belay's hooks a settings file registers (`belay router status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hooks {
    /// The address the hooks post to, when any is registered.
    pub url: Option<String>,
    /// Events Belay registers that have no Belay hook. Empty with `url` set: all three are there.
    pub missing: Vec<String>,
}

impl Hooks {
    /// All three hooks are registered (and post to `url`, when given one to compare with).
    fn registered(&self, url: &str) -> bool {
        self.missing.is_empty() && self.url.as_deref() == Some(url)
    }

    /// All three hooks are registered.
    pub fn complete(&self) -> bool {
        self.url.is_some() && self.missing.is_empty()
    }
}

fn claude_code_hooks_in(data: &Value) -> Hooks {
    let mut out = Hooks::default();
    for (event, _) in HOOK_EVENTS {
        let found = data
            .pointer(&format!("/hooks/{event}"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .find(|h| is_belay_hook(h))
            .and_then(|h| h.get("url").and_then(Value::as_str));
        match found {
            Some(u) => out.url = Some(u.to_string()),
            None => out.missing.push(event.to_string()),
        }
    }
    out
}

/// Read-only: which of Belay's hooks `settings` registers. A missing file registers none; a
/// file that is not a JSON object is an error.
pub fn claude_code_hooks(settings: &Path) -> Result<Hooks, String> {
    Ok(claude_code_hooks_in(&load_json_object(settings)?))
}

// ─── Codex ───────────────────────────────────────────────────────────────────

/// Read-only: whether `config` selects the Belay model provider.
pub fn codex_routed(config: &Path) -> Result<bool, String> {
    Ok(load_toml(config)?.get("model_provider").and_then(Item::as_str) == Some(CODEX_PROVIDER_ID))
}

fn load_toml(path: &Path) -> Result<DocumentMut, String> {
    match fs::read_to_string(path) {
        Ok(text) => text
            .parse::<DocumentMut>()
            .map_err(|e| format!("{} is not valid TOML ({e}); refusing to modify it", path.display())),
        Err(_) => Ok(DocumentMut::new()),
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
        let r = install_claude_code_hooks(&p, &url).unwrap();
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
        assert!(!install_claude_code_hooks(&p, &url).unwrap().changed);
        assert!(install_claude_code_hooks(&p, &hook_url(8790)).unwrap().changed);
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
        install_claude_code_hooks(&p, &hook_url(8788)).unwrap();
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v.as_object().unwrap().len(), 1);

        // Someone removed one of the three: the set no longer fails closed, and status says so.
        v["hooks"].as_object_mut().unwrap().remove("PreToolUse");
        fs::write(&p, v.to_string()).unwrap();
        let state = claude_code_hooks(&p).unwrap();
        assert!(!state.complete());
        assert_eq!(state.missing, vec!["PreToolUse".to_string()]);
        // Install repairs it.
        assert!(install_claude_code_hooks(&p, &hook_url(8788)).unwrap().changed);
        assert!(claude_code_hooks(&p).unwrap().complete());

        uninstall_claude_code_hooks(&p).unwrap();
        let v: Value = serde_json::from_str(&fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(v, json!({}));

        fs::write(&p, "not json").unwrap();
        assert!(install_claude_code_hooks(&p, &hook_url(8788)).is_err());
        assert_eq!(fs::read_to_string(&p).unwrap(), "not json");
        fs::write(&p, r#"{"hooks": {"PreToolUse": "oops"}}"#).unwrap();
        assert!(install_claude_code_hooks(&p, &hook_url(8788)).is_err());
    }

    #[test]
    fn agent_parse() {
        assert_eq!("claude-code".parse::<Agent>().unwrap(), Agent::ClaudeCode);
        assert_eq!("codex".parse::<Agent>().unwrap(), Agent::Codex);
        assert!("cursor".parse::<Agent>().is_err());
    }
}
