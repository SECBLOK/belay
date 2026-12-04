//! Machine-wide routing: "Route Claude Code through Belay" set for every account on the
//! machine, on from install, and turned off only by an administrator.
//!
//! `router install` writes the signed-in account's own `~/.claude/settings.json`, which that
//! account can edit back. This module writes where only an administrator can:
//!
//! * a **drop-in** in Claude Code's managed settings folder
//!   (`<managed>/managed-settings.d/50-belay-router.json`). Claude Code merges every `*.json`
//!   there into its managed settings; nothing in a user's or a project's settings overrides a
//!   managed key, and a user's `disableAllHooks` does not switch managed hooks off. Belay owns
//!   this one file and never edits another, so removing it removes everything Belay set.
//! * a **start entry** for every account (Windows: `HKLM\...\Run`), which starts the
//!   supervised router at sign-in. The router runs as the signed-in account, never elevated.
//! * the **switch** itself (`HKLM\SOFTWARE\Belay\Router`), so an upgrade knows an
//!   administrator turned routing off and leaves it off.
//!
//! Routing that needs an administrator to turn off must never be the reason Claude Code
//! cannot run. So the drop-in has two forms:
//!
//! * **pending**: the three hooks, fail open (`"onFailure": "continue"`), and no API address.
//!   Nothing in it can stop a prompt. This is what is written while no router is known to be
//!   there.
//! * **armed**: `ANTHROPIC_BASE_URL` for the terminal, and the hooks fail closed
//!   (`"onFailure": "block"`) for sessions the address does not reach (the Claude desktop
//!   app's Code tab). Written only when a Belay router answers on the port, it was not
//!   started from inside Claude, and the start entry is in place ([`HookRouter::survives`]).
//!
//! Pending becomes armed in [`apply`], run by an elevated `protect enable` and, on Windows,
//! every few seconds by the Belay service (`protect reconcile`), which is what arms a fresh
//! install without a second elevation prompt. Armed goes back to pending only through an
//! administrator: an install or upgrade ([`Arming::Reverify`]), [`recover`], or [`disable`].
//! A stopped router never disarms it, or stopping the router would be the way to switch
//! routing off without the rights to.
//!
//! Everything that touches the machine goes through [`Machine`], and the managed folder is a
//! parameter, so the tests run against a fake and a temporary folder.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::install::{self, FailureMode, HookRouter, OnFailure};

/// Belay's file in Claude Code's `managed-settings.d` folder.
pub const DROP_IN_NAME: &str = "50-belay-router.json";
const DROP_IN_DIR: &str = "managed-settings.d";

/// The folder Claude Code reads managed settings from on this platform.
pub fn managed_dir() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        base.join("ClaudeCode")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode")
    } else {
        PathBuf::from("/etc/claude-code")
    }
}

/// Belay's drop-in below `managed` ([`managed_dir`]).
pub fn drop_in_path(managed: &Path) -> PathBuf {
    managed.join(DROP_IN_DIR).join(DROP_IN_NAME)
}

/// What the switch is set to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Switch {
    /// Routing is on for every account.
    On,
    /// An administrator ran `router recover`: the drop-in stays pending, and nothing arms it
    /// until `protect enable` is run again.
    Paused,
    /// An administrator turned routing off. An upgrade leaves it off.
    Off,
}

impl Switch {
    pub fn as_str(self) -> &'static str {
        match self {
            Switch::On => "on",
            Switch::Paused => "paused",
            Switch::Off => "off",
        }
    }

    pub fn parse(s: &str) -> Option<Switch> {
        match s.trim() {
            "on" => Some(Switch::On),
            "paused" => Some(Switch::Paused),
            "off" => Some(Switch::Off),
            _ => None,
        }
    }
}

/// The switch and the port it routes to, as stored for the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Desired {
    pub switch: Switch,
    pub port: u16,
}

/// The machine-level state outside the managed folder. Windows: the registry under
/// `HKEY_LOCAL_MACHINE`, which an account without administrator rights can read and not
/// write. Every `Err` is a message for the user; a write refused for want of rights says so
/// ([`NEEDS_ADMIN`]).
pub trait Machine {
    /// The switch. `None`: never set (an install older than machine-wide routing, or none).
    fn desired(&self) -> Result<Option<Desired>, String>;
    fn set_desired(&mut self, desired: Desired) -> Result<(), String>;
    /// Forget the switch (uninstall).
    fn clear_desired(&mut self) -> Result<(), String>;
    /// The command the start entry runs at sign-in, if there is one.
    fn start_entry(&self) -> Result<Option<String>, String>;
    fn set_start_entry(&mut self, command: &str) -> Result<(), String>;
    /// Returns whether there was one.
    fn remove_start_entry(&mut self) -> Result<bool, String>;
    /// Where a managed source that outranks the managed folder is set (Windows: Claude Code's
    /// policy value under `HKLM`), if one is. Claude Code then takes its hooks from that
    /// source and ignores the folder's.
    fn outranking_policy(&self) -> Result<Option<String>, String>;
}

/// What an `Err` from a [`Machine`] write starts with when the rights are missing.
pub const NEEDS_ADMIN: &str = "this needs administrator rights";

/// What the drop-in holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DropIn {
    /// No file.
    Absent,
    /// The hooks, fail open, and no API address.
    Pending { port: u16 },
    /// The API address and the hooks, fail closed.
    Armed { port: u16 },
    /// A file that is neither (edited by hand, half written, another version's). `why` says
    /// what is off. [`apply`] rewrites it.
    Damaged { why: String },
}

impl DropIn {
    pub fn as_str(&self) -> &'static str {
        match self {
            DropIn::Absent => "absent",
            DropIn::Pending { .. } => "pending",
            DropIn::Armed { .. } => "armed",
            DropIn::Damaged { .. } => "damaged",
        }
    }

    pub fn port(&self) -> Option<u16> {
        match self {
            DropIn::Pending { port } | DropIn::Armed { port } => Some(*port),
            _ => None,
        }
    }
}

/// The pending drop-in for `port`.
pub fn pending_document(port: u16) -> Value {
    json!({ "hooks": install::belay_hooks_object(&install::hook_url(port), OnFailure::Continue) })
}

/// The armed drop-in for `port`.
pub fn armed_document(port: u16) -> Value {
    let base = install::anthropic_base_url(port);
    json!({
        "env": { "ANTHROPIC_BASE_URL": base, install::CLAUDE_MARKER: base },
        "hooks": install::belay_hooks_object(&install::hook_url(port), OnFailure::Block),
    })
}

/// Read the drop-in below `managed`. Only a file that is known not to be there is
/// [`DropIn::Absent`]; one that cannot be looked at or read (another program holds it open),
/// or that reads but is not what Belay writes, is [`DropIn::Damaged`]. The difference matters:
/// [`apply`] writes the pending form where there is no file, and an account without rights
/// can make a file unreadable but cannot remove it.
pub fn read_drop_in(managed: &Path) -> Result<DropIn, String> {
    let path = drop_in_path(managed);
    match fs::symlink_metadata(&path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(DropIn::Absent),
        Err(e) => return Ok(DropIn::Damaged { why: format!("it cannot be looked at: {e}") }),
    }
    let damaged = |why: &str| Ok(DropIn::Damaged { why: why.to_string() });
    let (hooks, routing) = match (install::claude_code_hooks(&path), install::claude_code_routing(&path)) {
        (Ok(h), Ok(r)) => (h, r),
        (Err(e), _) | (_, Err(e)) => return Ok(DropIn::Damaged { why: e }),
    };
    let Some(port) = hooks.port() else {
        return damaged("it holds none of Belay's hooks");
    };
    if !hooks.complete() || hooks.repeated {
        return damaged("it does not hold exactly one Belay hook for each of the three events");
    }
    if routing.other_base_url.is_some() {
        return damaged("its ANTHROPIC_BASE_URL is not one Belay set");
    }
    match (hooks.failure_mode(), routing.base_url) {
        (Some(FailureMode::Continue), None) => Ok(DropIn::Pending { port }),
        (Some(FailureMode::Block), Some(base)) if base == install::anthropic_base_url(port) => Ok(DropIn::Armed { port }),
        (Some(FailureMode::Block), Some(_)) => damaged("its API address and its hooks name different ports"),
        (Some(FailureMode::Block), None) => damaged("its hooks fail closed and it sets no API address"),
        (Some(FailureMode::Continue), Some(_)) => damaged("it sets an API address and its hooks fail open"),
        _ => damaged("its hooks do not agree on what to do when the router is down"),
    }
}

fn write_drop_in(managed: &Path, doc: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(doc).expect("serializes") + "\n";
    install::atomic_write(&drop_in_path(managed), text.as_bytes()).map_err(|e| denied(&e))
}

/// Remove the drop-in, and the folders it leaves empty. Returns whether there was one.
fn remove_drop_in(managed: &Path) -> Result<bool, String> {
    let path = drop_in_path(managed);
    let was = match fs::remove_file(&path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(denied(&format!("removing {}: {e}", path.display()))),
    };
    // `remove_dir` refuses a folder that holds anything, so another product's drop-in, or a
    // managed-settings.json, keeps its folder.
    if let Some(dir) = path.parent() {
        if fs::remove_dir(dir).is_ok() {
            let _ = fs::remove_dir(managed);
        }
    }
    Ok(was)
}

/// A file error as a message, naming the missing rights when that is what it is.
fn denied(e: &str) -> String {
    let lower = e.to_ascii_lowercase();
    if lower.contains("access is denied") || lower.contains("permission denied") || lower.contains("os error 5)") {
        format!("{NEEDS_ADMIN} ({e})")
    } else {
        e.to_string()
    }
}

/// The command the start entry runs: the supervised router, with no window.
pub fn start_command(exe: &Path, port: u16) -> String {
    let mut cmd = format!("\"{}\" router supervise --background", exe.display());
    if port != crate::DEFAULT_PORT {
        cmd.push_str(&format!(" --port {port}"));
    }
    cmd
}

/// How [`apply`] treats a drop-in that is already armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arming {
    /// Leave it armed. The service's periodic run: a stopped router must not disarm.
    Keep,
    /// Start from pending and arm only if the router is there now. An install or upgrade
    /// (which has just replaced the router) and an administrator's `protect enable`.
    Reverify,
}

/// What a change left behind, for the caller to print.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub switch: Option<Switch>,
    pub drop_in: DropIn,
    /// Whether anything on the machine was written.
    pub changed: bool,
    /// Lines for the user.
    pub notes: Vec<String>,
}

/// Bring the drop-in in line with the switch. With the switch on: write it armed when the
/// router is sure to be there (`router.survives()`), and otherwise write it pending. Under
/// [`Arming::Keep`] the pending form is written only where there is no file or a pending one:
/// a file that is armed, or that cannot be read, is left as it is, because an account without
/// rights can stop the router and can hold the file open, and neither may take routing back.
/// With the switch paused: pending. With it off or never set: nothing is written.
/// `router.autostart` must say whether the start entry is in place; the start entry itself is
/// the caller's to set ([`enable`]).
pub fn apply(machine: &dyn Machine, managed: &Path, router: &HookRouter, arming: Arming) -> Result<Outcome, String> {
    let desired = machine.desired()?;
    let current = read_drop_in(managed)?;
    let mut out = Outcome { switch: desired.map(|d| d.switch), drop_in: current.clone(), changed: false, notes: Vec::new() };
    let Some(Desired { switch, port }) = desired else {
        return Ok(out);
    };
    let want = match switch {
        Switch::Off => return Ok(out),
        Switch::Paused => DropIn::Pending { port },
        Switch::On if router.survives() => DropIn::Armed { port },
        Switch::On if arming == Arming::Keep && !matches!(current, DropIn::Absent | DropIn::Pending { .. }) => {
            if let DropIn::Damaged { why } = &current {
                out.notes.push(format!("left as it is ({why}): `belay router protect enable`, run as administrator, writes it again"));
            }
            return Ok(out);
        }
        Switch::On => DropIn::Pending { port },
    };
    if want != current {
        let doc = match want {
            DropIn::Armed { port } => armed_document(port),
            _ => pending_document(port),
        };
        write_drop_in(managed, &doc)?;
        out.changed = true;
        out.drop_in = want.clone();
    }
    if switch == Switch::On && matches!(want, DropIn::Pending { .. }) {
        out.notes.push(format!("not armed yet: {}", router.gaps(port).join("; ")));
    }
    Ok(out)
}

/// What [`enable`] was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enable {
    /// An administrator's `protect enable`: on, whatever the switch held.
    Explicit,
    /// The installer's `protect enable --default`: on, unless an administrator turned routing
    /// off before. A paused switch stays paused.
    Default,
}

/// Turn machine-wide routing on: set the start entry for `exe` on `port`, set the switch, and
/// write the drop-in (armed only if `router` is sure to be there, see [`apply`]). `router`
/// is what is known about the router on `port`; its `autostart` is ignored, because this call
/// sets the start entry.
pub fn enable(machine: &mut dyn Machine, managed: &Path, exe: &Path, port: u16, router: &HookRouter, how: Enable) -> Result<Outcome, String> {
    let before = machine.desired()?;
    let switch = match (how, before.map(|d| d.switch)) {
        (Enable::Default, Some(Switch::Off)) => {
            return Ok(Outcome {
                switch: Some(Switch::Off),
                drop_in: read_drop_in(managed)?,
                changed: false,
                notes: vec!["an administrator turned machine-wide routing off: left off (`belay router protect enable` turns it on)".into()],
            });
        }
        (Enable::Default, Some(Switch::Paused)) => Switch::Paused,
        _ => Switch::On,
    };
    // An earlier port is kept by the installer's default run, so an upgrade does not move a
    // machine an administrator set up on another port.
    let port = match (how, before) {
        (Enable::Default, Some(d)) => d.port,
        _ => port,
    };
    let command = start_command(exe, port);
    let mut changed = false;
    if machine.start_entry()?.as_deref() != Some(command.as_str()) {
        machine.set_start_entry(&command)?;
        changed = true;
    }
    let desired = Desired { switch, port };
    if before != Some(desired) {
        machine.set_desired(desired)?;
        changed = true;
    }
    let router = HookRouter { autostart: true, ..*router };
    let mut out = apply(machine, managed, &router, Arming::Reverify)?;
    out.changed |= changed;
    if switch == Switch::Paused {
        out.notes.push("routing is paused (`belay router recover` was run): `belay router protect enable` as administrator arms it again".into());
    }
    Ok(out)
}

/// `router recover`: Claude Code cannot connect and the router cannot be brought back. Puts
/// the drop-in in its pending form (no API address, hooks fail open) and pauses the switch,
/// so nothing arms it again until an administrator runs `protect enable`.
///
/// This is the way out, so it does not depend on the switch being readable: a switch that
/// holds something else (set by hand), or no switch next to a file that is there, is treated
/// as "on" and written again as paused.
pub fn recover(machine: &mut dyn Machine, managed: &Path) -> Result<Outcome, String> {
    let read = machine.desired();
    let current = read_drop_in(managed)?;
    let mut notes = Vec::new();
    let before = match &read {
        Ok(Some(d)) => Some(*d),
        Ok(None) if current == DropIn::Absent => {
            return Ok(Outcome { switch: None, drop_in: current, changed: false, notes: vec!["machine-wide routing was never turned on here: nothing to recover".into()] });
        }
        Ok(None) => None,
        Err(e) => {
            notes.push(format!("the switch could not be read ({e}); it is set again"));
            None
        }
    };
    if before.map(|d| d.switch) == Some(Switch::Off) {
        // Off already means no drop-in; make sure of it, since this command is the way out.
        let removed = remove_drop_in(managed)?;
        return Ok(Outcome { switch: Some(Switch::Off), drop_in: DropIn::Absent, changed: removed, notes: vec!["machine-wide routing is off".into()] });
    }
    let port = before.map(|d| d.port).or(current.port()).unwrap_or(crate::DEFAULT_PORT);
    let desired = Desired { switch: Switch::Paused, port };
    let mut changed = false;
    // The drop-in first: if the switch cannot be written, Claude Code is still let through.
    if current != (DropIn::Pending { port }) {
        write_drop_in(managed, &pending_document(port))?;
        changed = true;
    }
    if before != Some(desired) {
        machine.set_desired(desired)?;
        changed = true;
    }
    Ok(Outcome { switch: Some(Switch::Paused), drop_in: DropIn::Pending { port }, changed, notes })
}

/// Turn machine-wide routing off: remove the drop-in and the start entry, and set the switch
/// off so an upgrade leaves it off. With `purge` (uninstall) the switch is forgotten instead.
/// The drop-in goes first: whatever fails after that, Claude Code is no longer pointed at a
/// router. Then the switch, so that nothing writes the drop-in again if the start entry cannot
/// be removed. A switch that cannot be read (set by hand to something else) does not stop any
/// of it: it is written, or forgotten, like any other.
pub fn disable(machine: &mut dyn Machine, managed: &Path, purge: bool) -> Result<Outcome, String> {
    let before = machine.desired();
    let mut changed = remove_drop_in(managed)?;
    let switch = if purge {
        if before != Ok(None) {
            machine.clear_desired()?;
            changed = true;
        }
        None
    } else {
        let port = before.as_ref().ok().copied().flatten().map_or(crate::DEFAULT_PORT, |d| d.port);
        let desired = Desired { switch: Switch::Off, port };
        if before != Ok(Some(desired)) {
            machine.set_desired(desired)?;
            changed = true;
        }
        Some(Switch::Off)
    };
    changed |= machine.remove_start_entry()?;
    Ok(Outcome { switch, drop_in: DropIn::Absent, changed, notes: Vec::new() })
}

/// Everything `belay router status` says about machine-wide routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub desired: Option<Desired>,
    pub drop_in: DropIn,
    pub drop_in_path: PathBuf,
    pub start_entry: Option<String>,
    /// A managed source that outranks the folder Belay writes to.
    pub outranked_by: Option<String>,
    /// The port routing is, or would be, set for.
    pub port: u16,
    /// What is wrong, most serious first, each with what to do about it.
    pub problems: Vec<String>,
    /// Claude Code cannot reach its model API, or refuses prompts, right now.
    pub locked_out: bool,
}

/// How to bring the router back, and what to do when that fails.
pub fn recovery_hint(port: u16) -> String {
    let port_arg = if port == crate::DEFAULT_PORT { String::new() } else { format!(" --port {port}") };
    format!(
        "`belay router start{port_arg}` starts the router (no administrator rights needed). If it does not start, \
         `belay router recover`, run as administrator, lets Claude Code through uninspected until \
         `belay router protect enable` is run again."
    )
}

/// The state of machine-wide routing. `router_of` answers what is known about the router on a
/// port; only `listening`, `answers` and `inside_claude` are used from it.
pub fn report(machine: &dyn Machine, managed: &Path, router_of: &dyn Fn(u16) -> HookRouter) -> Report {
    fn take<T>(r: Result<Option<T>, String>, problems: &mut Vec<String>) -> Option<T> {
        r.unwrap_or_else(|e| {
            problems.push(e);
            None
        })
    }
    let mut problems = Vec::new();
    let desired = take(machine.desired(), &mut problems);
    let start_entry = take(machine.start_entry(), &mut problems);
    let outranked_by = take(machine.outranking_policy(), &mut problems);
    let drop_in = read_drop_in(managed).unwrap_or_else(|e| DropIn::Damaged { why: e });
    let path = drop_in_path(managed);
    let port = drop_in.port().or(desired.map(|d| d.port)).unwrap_or(crate::DEFAULT_PORT);
    let switch = desired.map(|d| d.switch);
    let mut locked_out = false;

    if let DropIn::Armed { port } = drop_in {
        let router = router_of(port);
        if !router.listening {
            locked_out = true;
            problems.push(format!(
                "Claude Code cannot connect now: routing is armed and nothing listens on 127.0.0.1:{port}. {}",
                recovery_hint(port)
            ));
        } else if !router.answers {
            locked_out = true;
            problems.push(format!(
                "Claude Code cannot connect now: routing is armed and the program on 127.0.0.1:{port} is not a Belay router \
                 (another program has the port, or a router too old to say what it is). Stop that program, then: {}",
                recovery_hint(port)
            ));
        } else if router.inside_claude == Some(true) {
            problems.push(format!(
                "the router on 127.0.0.1:{port} was started from inside Claude and stops when Claude quits; \
                 Claude Code cannot connect after that until `belay router start` is run in a terminal outside Claude"
            ));
        }
    }
    if let DropIn::Damaged { why } = &drop_in {
        problems.push(format!(
            "{} is not what Belay writes ({why}). `belay router protect enable`, run as administrator, writes it again; \
             `belay router protect disable` removes it.",
            path.display()
        ));
    }
    match (switch, &drop_in) {
        (Some(Switch::On), DropIn::Pending { port }) => {
            let gaps = HookRouter { autostart: start_entry.is_some(), ..router_of(*port) }.gaps(*port);
            let why = if gaps.is_empty() {
                "the router is there now; the Belay service arms it within a minute, and `belay router protect enable` as administrator arms it at once".to_string()
            } else {
                format!("{}. `belay router start` starts the router; the Belay service then arms routing within a minute", gaps.join("; "))
            };
            problems.push(format!("routing is on but not armed yet, so Claude Code is not routed and the hooks fail open: {why}"));
        }
        (Some(Switch::On), DropIn::Absent) => problems.push(
            "routing is on but its managed settings file is missing: `belay router protect enable`, run as administrator, writes it".to_string(),
        ),
        (Some(Switch::Paused), _) => problems.push(
            "routing is paused by an administrator (`belay router recover`): Claude Code is not routed and the hooks fail open. \
             `belay router protect enable`, run as administrator, turns it back on"
                .to_string(),
        ),
        (Some(Switch::Off) | None, DropIn::Pending { .. } | DropIn::Armed { .. }) => problems.push(format!(
            "the switch is {} but {} is still there, so Claude Code still reads it: `belay router protect disable`, run as administrator, removes it",
            switch.map_or("not set", Switch::as_str),
            path.display()
        )),
        _ => {}
    }
    if matches!(switch, Some(Switch::On | Switch::Paused)) && start_entry.is_none() {
        problems.push(
            "nothing starts the router at sign-in for every account: `belay router protect enable`, run as administrator, sets the start entry again".to_string(),
        );
    }
    if let (Some(policy), true) = (&outranked_by, matches!(drop_in, DropIn::Pending { .. } | DropIn::Armed { .. })) {
        problems.push(format!(
            "Claude Code takes its managed settings from {policy}, which outranks the managed settings folder: \
             it reads the API address from Belay's file and ignores the hooks in it, so the Claude desktop app's Code tab is not covered. \
             Whoever manages that policy can add Belay's hooks to it."
        ));
    }
    Report { desired, drop_in, drop_in_path: path, start_entry, outranked_by, port, problems, locked_out }
}

impl Report {
    /// The `machine` part of `router status --json`.
    pub fn json(&self, supported: bool) -> Value {
        json!({
            "supported": supported,
            "switch": self.desired.map(|d| d.switch.as_str()),
            "state": self.drop_in.as_str(),
            "port": self.port,
            "file": self.drop_in_path.display().to_string(),
            "start_entry": self.start_entry,
            "outranked_by": self.outranked_by,
            "locked_out": self.locked_out,
            "problems": self.problems,
        })
    }

    /// The lines of `router status`.
    pub fn lines(&self) -> Vec<String> {
        let file = self.drop_in_path.display();
        let head = match (self.desired.map(|d| d.switch), &self.drop_in) {
            (Some(Switch::On), DropIn::Armed { port }) => format!(
                "machine-wide routing: on and armed for every account (127.0.0.1:{port}, {file}); turning it off needs an administrator"
            ),
            (Some(Switch::On), _) => format!("machine-wide routing: on, not armed ({})", self.drop_in.as_str()),
            (Some(Switch::Paused), _) => "machine-wide routing: paused by an administrator".to_string(),
            (Some(Switch::Off), _) => "machine-wide routing: off (turned off by an administrator)".to_string(),
            (None, _) => "machine-wide routing: not set up".to_string(),
        };
        let mut lines = vec![head];
        if let Some(cmd) = &self.start_entry {
            lines.push(format!("router start entry for every account: {cmd}"));
        }
        lines.extend(self.problems.iter().map(|p| format!("  WARNING: {p}")));
        lines
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The machine, in memory. `deny` makes every write fail the way a missing right does.
    #[derive(Debug, Default, Clone)]
    pub struct FakeMachine {
        pub desired: Option<Desired>,
        pub start: Option<String>,
        pub policy: Option<String>,
        pub deny: bool,
        /// The switch holds something that is not a switch: reading it fails.
        pub unreadable: bool,
        /// The start entry cannot be removed.
        pub keep_start: bool,
        pub writes: usize,
    }

    impl FakeMachine {
        fn write(&mut self) -> Result<(), String> {
            if self.deny {
                return Err(format!("{NEEDS_ADMIN} (cannot write HKLM)"));
            }
            self.writes += 1;
            Ok(())
        }
    }

    impl Machine for FakeMachine {
        fn desired(&self) -> Result<Option<Desired>, String> {
            if self.unreadable {
                return Err("the switch holds \"On\", which is not on, paused or off".into());
            }
            Ok(self.desired)
        }
        fn set_desired(&mut self, desired: Desired) -> Result<(), String> {
            self.write()?;
            self.desired = Some(desired);
            self.unreadable = false;
            Ok(())
        }
        fn clear_desired(&mut self) -> Result<(), String> {
            self.write()?;
            self.desired = None;
            self.unreadable = false;
            Ok(())
        }
        fn start_entry(&self) -> Result<Option<String>, String> {
            Ok(self.start.clone())
        }
        fn set_start_entry(&mut self, command: &str) -> Result<(), String> {
            self.write()?;
            self.start = Some(command.to_string());
            Ok(())
        }
        fn remove_start_entry(&mut self) -> Result<bool, String> {
            if self.start.is_none() {
                return Ok(false);
            }
            if self.keep_start {
                return Err("the start entry could not be removed".into());
            }
            self.write()?;
            self.start = None;
            Ok(true)
        }
        fn outranking_policy(&self) -> Result<Option<String>, String> {
            Ok(self.policy.clone())
        }
    }

    const PORT: u16 = 8788;
    const THERE: HookRouter = HookRouter { listening: true, answers: true, pid: Some(7), inside_claude: Some(false), autostart: true };
    const GONE: HookRouter = HookRouter { listening: false, answers: false, pid: None, inside_claude: None, autostart: true };

    fn exe() -> PathBuf {
        PathBuf::from(r"C:\Program Files\Belay\belay-router.exe")
    }

    fn on(port: u16) -> Option<Desired> {
        Some(Desired { switch: Switch::On, port })
    }

    fn doc(managed: &Path) -> Value {
        serde_json::from_slice(&fs::read(drop_in_path(managed)).unwrap()).unwrap()
    }

    #[test]
    fn the_two_forms_of_the_drop_in_are_read_back_as_what_they_are() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Absent);

        write_drop_in(dir.path(), &pending_document(PORT)).unwrap();
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Pending { port: PORT });
        let v = doc(dir.path());
        assert!(v.get("env").is_none(), "pending sets no API address: {v}");
        for event in ["UserPromptSubmit", "PreToolUse", "PostToolUse"] {
            assert_eq!(v["hooks"][event][0]["hooks"][0]["onFailure"], "continue", "{event}");
            assert_eq!(v["hooks"][event][0]["hooks"][0]["url"], "http://127.0.0.1:8788/belay/hook", "{event}");
        }

        write_drop_in(dir.path(), &armed_document(9001)).unwrap();
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: 9001 });
        let v = doc(dir.path());
        assert_eq!(v["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:9001");
        assert_eq!(v["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"], "block");
        assert_eq!(v.as_object().unwrap().len(), 2, "nothing but env and hooks: {v}");
        assert!(drop_in_path(dir.path()).ends_with("managed-settings.d/50-belay-router.json"));
    }

    #[test]
    fn a_drop_in_that_is_not_what_belay_writes_is_damaged_and_an_administrator_rewrites_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = drop_in_path(dir.path());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut blocking_without_address = armed_document(PORT);
        blocking_without_address.as_object_mut().unwrap().remove("env");
        let mut address_with_open_hooks = pending_document(PORT);
        address_with_open_hooks["env"] = armed_document(PORT)["env"].clone();
        let mut two_ports = armed_document(PORT);
        two_ports["env"] = armed_document(9001)["env"].clone();
        let mut foreign_address = pending_document(PORT);
        foreign_address["env"] = json!({"ANTHROPIC_BASE_URL": "https://gw.example"});
        let mut one_missing = armed_document(PORT);
        one_missing["hooks"].as_object_mut().unwrap().remove("PreToolUse");
        for text in [
            "not json".to_string(),
            "{}".to_string(),
            blocking_without_address.to_string(),
            address_with_open_hooks.to_string(),
            two_ports.to_string(),
            foreign_address.to_string(),
            one_missing.to_string(),
        ] {
            fs::write(&path, &text).unwrap();
            assert!(matches!(read_drop_in(dir.path()).unwrap(), DropIn::Damaged { .. }), "{text}");
            let mut m = FakeMachine { desired: on(PORT), ..FakeMachine::default() };
            // The service's run with no router: it cannot tell a file that was armed from one
            // that never was, so it writes nothing and says why.
            let out = apply(&m, dir.path(), &GONE, Arming::Keep).unwrap();
            assert!(!out.changed && out.notes[0].contains("left as it is"), "{text}: {:?}", out.notes);
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
            // An administrator's `protect enable`, or an install: written again, pending first.
            let out = enable(&mut m, dir.path(), &exe(), PORT, &GONE, Enable::Explicit).unwrap();
            assert_eq!(out.drop_in, DropIn::Pending { port: PORT }, "{text}");
            assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Pending { port: PORT });
            // With the router there the service's run does write it: armed.
            fs::write(&path, &text).unwrap();
            assert_eq!(apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().drop_in, DropIn::Armed { port: PORT }, "{text}");
        }
    }

    /// An account without rights cannot write the file, but it can hold it open so that it
    /// cannot be read, and it can stop the router. Together those must not get the service to
    /// write the pending form over an armed file.
    #[test]
    fn a_file_that_cannot_be_read_is_never_taken_for_one_that_is_not_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = drop_in_path(dir.path());
        // A folder where the file belongs: it is there, and reading it fails.
        fs::create_dir_all(&path).unwrap();
        let DropIn::Damaged { why } = read_drop_in(dir.path()).unwrap() else { panic!("unreadable is not absent") };
        assert!(!why.is_empty());
        let m = FakeMachine { desired: on(PORT), ..FakeMachine::default() };
        for router in [GONE, HookRouter { inside_claude: Some(true), ..THERE }] {
            let out = apply(&m, dir.path(), &router, Arming::Keep).unwrap();
            assert!(!out.changed, "{:?}", out.notes);
            assert!(path.is_dir(), "nothing was written over it");
        }
        // Armed for another port (an administrator moved the switch by hand): kept as well.
        fs::remove_dir(&path).unwrap();
        write_drop_in(dir.path(), &armed_document(9001)).unwrap();
        assert!(!apply(&m, dir.path(), &GONE, Arming::Keep).unwrap().changed);
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: 9001 });
    }

    /// A fresh install: the installer runs elevated before any router runs. Nothing that can
    /// stop a prompt is written until a router answers.
    #[test]
    fn a_fresh_install_writes_nothing_that_blocks_until_the_router_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        let out = enable(&mut m, dir.path(), &exe(), PORT, &GONE, Enable::Default).unwrap();
        assert!(out.changed);
        assert_eq!(out.switch, Some(Switch::On));
        assert_eq!(out.drop_in, DropIn::Pending { port: PORT });
        assert!(out.notes.iter().any(|n| n.contains("nothing listens on 127.0.0.1:8788")), "{:?}", out.notes);
        assert_eq!(m.desired, on(PORT));
        assert_eq!(m.start.as_deref(), Some(r#""C:\Program Files\Belay\belay-router.exe" router supervise --background"#));
        let text = fs::read_to_string(drop_in_path(dir.path())).unwrap();
        assert!(!text.contains("block") && !text.contains("ANTHROPIC_BASE_URL"), "{text}");

        // The service's run while the router is still loading: still pending.
        let out = apply(&m, dir.path(), &GONE, Arming::Keep).unwrap();
        assert!(!out.changed);
        // A router started from inside Claude does not count: it stops when Claude quits.
        let inside = HookRouter { inside_claude: Some(true), ..THERE };
        assert_eq!(apply(&m, dir.path(), &inside, Arming::Keep).unwrap().drop_in, DropIn::Pending { port: PORT });
        // Another program on the port does not count either.
        let other = HookRouter { answers: false, inside_claude: None, ..THERE };
        assert_eq!(apply(&m, dir.path(), &other, Arming::Keep).unwrap().drop_in, DropIn::Pending { port: PORT });
        // No start entry (removed by hand): the router would be gone after the next sign-in.
        let no_entry = HookRouter { autostart: false, ..THERE };
        assert_eq!(apply(&m, dir.path(), &no_entry, Arming::Keep).unwrap().drop_in, DropIn::Pending { port: PORT });

        // The router answers: armed.
        let out = apply(&m, dir.path(), &THERE, Arming::Keep).unwrap();
        assert!(out.changed && out.notes.is_empty());
        assert_eq!(out.drop_in, DropIn::Armed { port: PORT });
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: PORT });
        assert!(!apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().changed, "nothing to do the second time");
    }

    /// Stopping the router must not be a way to switch routing off without the rights to.
    #[test]
    fn a_stopped_router_does_not_disarm() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: PORT });
        for router in [GONE, HookRouter { answers: false, ..THERE }, HookRouter { inside_claude: Some(true), ..THERE }] {
            let out = apply(&m, dir.path(), &router, Arming::Keep).unwrap();
            assert!(!out.changed);
            assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: PORT });
        }
    }

    /// An install or upgrade has just replaced the router: what was armed is verified again
    /// before it blocks anything.
    #[test]
    fn an_upgrade_starts_from_pending_and_arms_again_when_the_new_router_answers() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), 9001, &THERE, Enable::Explicit).unwrap();
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Armed { port: 9001 });

        // The installer stopped every Belay program before it ran this.
        let out = enable(&mut m, dir.path(), &exe(), PORT, &GONE, Enable::Default).unwrap();
        assert_eq!(out.drop_in, DropIn::Pending { port: 9001 }, "the port an administrator chose is kept");
        assert_eq!(m.desired, on(9001));
        assert!(m.start.as_deref().unwrap().ends_with("--port 9001"));
        assert_eq!(apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().drop_in, DropIn::Armed { port: 9001 });
    }

    #[test]
    fn an_administrators_off_survives_an_upgrade_and_an_explicit_enable_turns_it_on() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Default).unwrap();
        let out = disable(&mut m, dir.path(), false).unwrap();
        assert!(out.changed);
        assert_eq!((out.switch, &out.drop_in), (Some(Switch::Off), &DropIn::Absent));
        assert_eq!(m.desired, Some(Desired { switch: Switch::Off, port: PORT }));
        assert_eq!(m.start, None);
        assert!(!drop_in_path(dir.path()).exists());
        assert!(!dir.path().join(DROP_IN_DIR).exists(), "the folder Belay made is gone with its only file");

        let writes = m.writes;
        let out = enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Default).unwrap();
        assert!(!out.changed && out.notes[0].contains("left off"), "{:?}", out.notes);
        assert_eq!((m.writes, m.start.as_ref(), read_drop_in(dir.path()).unwrap()), (writes, None, DropIn::Absent));
        // The service's run changes nothing while it is off, router or no router.
        assert!(!apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().changed);
        assert!(!drop_in_path(dir.path()).exists());

        let out = enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        assert_eq!((out.switch, out.drop_in), (Some(Switch::On), DropIn::Armed { port: PORT }));
    }

    /// The way out when the router cannot be brought back: one command, and nothing arms it
    /// again behind the administrator's back.
    #[test]
    fn recover_lets_claude_code_through_and_stays_that_way_until_enabled_again() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();

        let out = recover(&mut m, dir.path()).unwrap();
        assert!(out.changed);
        assert_eq!((out.switch, &out.drop_in), (Some(Switch::Paused), &DropIn::Pending { port: PORT }));
        let text = fs::read_to_string(drop_in_path(dir.path())).unwrap();
        assert!(!text.contains("block") && !text.contains("ANTHROPIC_BASE_URL"), "{text}");
        // The router is back and the service runs: still paused.
        assert!(!apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().changed);
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Pending { port: PORT });
        // So does an upgrade.
        let out = enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Default).unwrap();
        assert_eq!((out.switch, &out.drop_in), (Some(Switch::Paused), &DropIn::Pending { port: PORT }));
        assert!(out.notes.iter().any(|n| n.contains("paused")), "{:?}", out.notes);
        assert!(!recover(&mut m, dir.path()).unwrap().changed, "running it twice changes nothing");

        let out = enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        assert_eq!((out.switch, out.drop_in), (Some(Switch::On), DropIn::Armed { port: PORT }));

        // Never set up: nothing to do, and nothing is written.
        let other = tempfile::tempdir().unwrap();
        let mut none = FakeMachine::default();
        let out = recover(&mut none, other.path()).unwrap();
        assert!(!out.changed && none.writes == 0 && !drop_in_path(other.path()).exists());
    }

    /// Recover writes the drop-in before the switch: if the switch cannot be written the
    /// lockout is over all the same.
    #[test]
    fn recover_ends_the_lockout_even_when_the_switch_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        m.deny = true;
        let err = recover(&mut m, dir.path()).unwrap_err();
        assert!(err.starts_with(NEEDS_ADMIN), "{err}");
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Pending { port: PORT });
    }

    /// The ways out do not depend on the switch: one that holds something else (set by hand),
    /// or that is missing next to an armed file, stops neither `recover` nor `disable`.
    #[test]
    fn recover_and_disable_work_when_the_switch_cannot_be_read_or_is_missing() {
        // Unreadable switch, armed file on a port that is not the default.
        let armed = |m: &mut FakeMachine, dir: &Path| {
            enable(m, dir, &exe(), 9001, &THERE, Enable::Explicit).unwrap();
            assert_eq!(read_drop_in(dir).unwrap(), DropIn::Armed { port: 9001 });
        };
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        armed(&mut m, dir.path());
        m.unreadable = true;
        let out = recover(&mut m, dir.path()).unwrap();
        assert_eq!((out.switch, &out.drop_in), (Some(Switch::Paused), &DropIn::Pending { port: 9001 }), "the port comes from the file");
        assert!(out.notes[0].contains("could not be read"), "{:?}", out.notes);
        assert_eq!(m.desired().unwrap(), Some(Desired { switch: Switch::Paused, port: 9001 }));

        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        armed(&mut m, dir.path());
        m.unreadable = true;
        let out = disable(&mut m, dir.path(), false).unwrap();
        assert!(out.changed && !drop_in_path(dir.path()).exists());
        assert_eq!((m.desired().unwrap().map(|d| d.switch), m.start.clone()), (Some(Switch::Off), None));

        // The uninstaller.
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        armed(&mut m, dir.path());
        m.unreadable = true;
        disable(&mut m, dir.path(), true).unwrap();
        assert!(!drop_in_path(dir.path()).exists());
        assert_eq!((m.desired().unwrap(), m.start.clone()), (None, None));

        // No switch at all (a registry put back from before) and an armed file.
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        armed(&mut m, dir.path());
        m.desired = None;
        let out = recover(&mut m, dir.path()).unwrap();
        assert!(out.changed);
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Pending { port: 9001 });
        assert_eq!(m.desired, Some(Desired { switch: Switch::Paused, port: 9001 }));
    }

    /// The switch is set off before the start entry is removed: if that removal fails, the
    /// service finds the switch off and does not write the file again.
    #[test]
    fn a_disable_that_fails_half_way_is_not_undone_by_the_service() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        m.keep_start = true;
        disable(&mut m, dir.path(), false).unwrap_err();
        assert_eq!(m.desired, Some(Desired { switch: Switch::Off, port: PORT }));
        assert!(m.start.is_some());
        assert!(!apply(&m, dir.path(), &THERE, Arming::Keep).unwrap().changed);
        assert_eq!(read_drop_in(dir.path()).unwrap(), DropIn::Absent);
    }

    #[test]
    fn without_the_rights_nothing_is_changed_and_the_error_says_what_is_needed() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine { deny: true, ..FakeMachine::default() };
        let err = enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap_err();
        assert!(err.starts_with(NEEDS_ADMIN), "{err}");
        assert!(!drop_in_path(dir.path()).exists(), "no drop-in without the start entry and the switch");
        assert_eq!((m.desired, m.start.clone()), (None, None));

        // Turning it off without the rights: the machine's entries stay.
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        m.deny = true;
        // (In a real run the drop-in's folder refuses the removal first; the fake folder does
        // not, so this shows the order: the drop-in goes before anything that can fail.)
        let err = disable(&mut m, dir.path(), false).unwrap_err();
        assert!(err.starts_with(NEEDS_ADMIN), "{err}");
        assert!(!drop_in_path(dir.path()).exists(), "Claude Code is no longer pointed at the router");
        assert_eq!(m.desired, on(PORT));
    }

    #[test]
    fn uninstall_removes_the_file_the_start_entry_and_the_switch_and_keeps_what_is_not_belays() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Default).unwrap();
        // Another product's drop-in and the organisation's own managed settings.
        let other = dir.path().join(DROP_IN_DIR).join("10-other.json");
        fs::write(&other, "{}").unwrap();
        fs::write(dir.path().join("managed-settings.json"), "{}").unwrap();

        let out = disable(&mut m, dir.path(), true).unwrap();
        assert!(out.changed);
        assert_eq!((out.switch, m.desired, m.start.clone()), (None, None, None));
        assert!(!drop_in_path(dir.path()).exists());
        assert!(other.exists() && dir.path().join("managed-settings.json").exists());
        assert!(!disable(&mut m, dir.path(), true).unwrap().changed, "nothing left to remove");

        // With nothing else in it, the managed folder Belay created goes too.
        let dir = tempfile::tempdir().unwrap();
        let managed = dir.path().join("ClaudeCode");
        enable(&mut m, &managed, &exe(), PORT, &THERE, Enable::Default).unwrap();
        disable(&mut m, &managed, true).unwrap();
        assert!(!managed.exists());
    }

    #[test]
    fn status_says_exactly_what_is_wrong_and_what_to_run() {
        let dir = tempfile::tempdir().unwrap();
        let mut m = FakeMachine::default();
        let r = report(&m, dir.path(), &|_| GONE);
        assert_eq!(r.lines(), vec!["machine-wide routing: not set up".to_string()]);
        assert_eq!(r.json(true)["switch"], Value::Null);

        // Armed and healthy.
        enable(&mut m, dir.path(), &exe(), PORT, &THERE, Enable::Explicit).unwrap();
        let r = report(&m, dir.path(), &|_| THERE);
        assert!(r.problems.is_empty() && !r.locked_out, "{:?}", r.problems);
        let text = r.lines().join("\n");
        assert!(text.contains("on and armed for every account (127.0.0.1:8788") && text.contains("needs an administrator"), "{text}");
        assert!(text.contains("router supervise --background"), "{text}");
        let v = r.json(true);
        assert_eq!((&v["switch"], &v["state"], &v["port"], &v["locked_out"]), (&json!("on"), &json!("armed"), &json!(8788), &json!(false)));

        // Armed, router gone: the lockout, with the command that needs no rights first.
        let r = report(&m, dir.path(), &|_| GONE);
        assert!(r.locked_out);
        assert!(r.problems[0].contains("Claude Code cannot connect now") && r.problems[0].contains("nothing listens on 127.0.0.1:8788"), "{:?}", r.problems);
        assert!(r.problems[0].contains("`belay router start`") && r.problems[0].contains("`belay router recover`"), "{:?}", r.problems);
        // Armed, another program on the port.
        let r = report(&m, dir.path(), &|_| HookRouter { answers: false, ..THERE });
        assert!(r.locked_out && r.problems[0].contains("is not a Belay router"), "{:?}", r.problems);
        // Armed, the router was started from inside Claude: not locked out yet.
        let r = report(&m, dir.path(), &|_| HookRouter { inside_claude: Some(true), ..THERE });
        assert!(!r.locked_out && r.problems[0].contains("started from inside Claude"), "{:?}", r.problems);

        // The start entry removed by hand.
        m.start = None;
        let r = report(&m, dir.path(), &|_| THERE);
        assert!(r.problems.iter().any(|p| p.contains("nothing starts the router at sign-in")), "{:?}", r.problems);

        // Pending after an upgrade, router not started yet.
        let out = enable(&mut m, dir.path(), &exe(), PORT, &GONE, Enable::Default).unwrap();
        assert_eq!(out.drop_in, DropIn::Pending { port: PORT });
        let r = report(&m, dir.path(), &|_| GONE);
        assert!(!r.locked_out);
        assert!(r.problems[0].contains("not armed yet") && r.problems[0].contains("nothing listens"), "{:?}", r.problems);
        assert!(r.lines()[0].contains("on, not armed (pending)"));

        // Paused, off with a leftover file, and a policy that outranks the folder.
        recover(&mut m, dir.path()).unwrap();
        let r = report(&m, dir.path(), &|_| THERE);
        assert!(r.problems[0].contains("paused by an administrator"), "{:?}", r.problems);
        m.desired = Some(Desired { switch: Switch::Off, port: PORT });
        let r = report(&m, dir.path(), &|_| THERE);
        assert!(r.problems[0].contains("is still there"), "{:?}", r.problems);
        m.desired = on(PORT);
        m.policy = Some(r"HKLM\SOFTWARE\Policies\ClaudeCode".into());
        let r = report(&m, dir.path(), &|_| THERE);
        assert!(r.problems.iter().any(|p| p.contains("outranks the managed settings folder") && p.contains("Code tab is not covered")), "{:?}", r.problems);
        assert_eq!(r.json(true)["outranked_by"], r"HKLM\SOFTWARE\Policies\ClaudeCode");
    }

    #[test]
    fn the_start_command_and_the_switch_round_trip() {
        assert!(start_command(&exe(), 9001).ends_with("router supervise --background --port 9001"));
        for s in [Switch::On, Switch::Paused, Switch::Off] {
            assert_eq!(Switch::parse(s.as_str()), Some(s));
        }
        assert_eq!(Switch::parse("ON"), None);
        assert_eq!(Switch::parse(""), None);
        assert!(recovery_hint(crate::DEFAULT_PORT).contains("`belay router start`"));
        assert!(recovery_hint(9001).contains("`belay router start --port 9001`"));
    }
}
