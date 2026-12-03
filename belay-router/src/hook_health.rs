//! What `belay router status` and `install --hooks` find out about Claude Code's hooks before
//! they call them safe.
//!
//! Hooks registered with `"onFailure": "block"` stop every prompt and tool call while the
//! router cannot be reached. That is the point of them, and it is also how Claude Code gets
//! locked out: a router started from inside a Claude session stops when Claude quits, and a
//! router nothing starts at logon is gone after a restart. So this module answers, for the port
//! a set of hooks posts to:
//!
//! * does a Belay router with the hook endpoint answer there ([`ask`]),
//! * was it started from inside Claude (the router says so itself; on Windows its parent
//!   processes are looked at as well),
//! * does a logon entry start one on that port,
//!
//! and where the hooks are registered: the settings file, and the places Claude Code reads
//! managed settings from (its policy key in the Windows registry, the managed settings file).
//! The same hooks in two places make a running router inspect everything twice.
//!
//! Read-only. Nothing here changes a setting.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use belay_router::install::{self, FailureMode, HookRouter, Hooks};
use serde_json::{json, Value};

/// Claude Code's policy key: its `Settings` value holds a settings document.
pub const POLICY_KEY: &str = r"SOFTWARE\Policies\ClaudeCode";
pub const POLICY_VALUE: &str = "Settings";

/// Where Claude Code reads a set of Belay's hooks from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))] // the policy key is in the Windows registry
pub enum Source {
    /// The settings file `install --hooks` writes.
    Settings,
    /// The policy key under HKEY_CURRENT_USER.
    PolicyUser,
    /// The policy key under HKEY_LOCAL_MACHINE.
    PolicyMachine,
    /// The managed settings file.
    ManagedFile,
    /// Belay's own file in the managed settings folder (`router protect enable`).
    ManagedDropIn,
}

impl Source {
    fn id(self) -> &'static str {
        match self {
            Source::Settings => "settings",
            Source::PolicyUser => "policy_user",
            Source::PolicyMachine => "policy_machine",
            Source::ManagedFile => "managed_file",
            Source::ManagedDropIn => "managed_drop_in",
        }
    }
}

/// One place Belay's hooks are registered in.
#[derive(Debug, Clone)]
pub struct Registration {
    pub source: Source,
    /// The file or registry key, as shown to the user.
    pub place: String,
    pub hooks: Hooks,
    /// The place holds Belay's hooks and nothing else, so removing them means removing it.
    pub only_ours: bool,
}

/// The managed settings file Claude Code reads on this platform.
fn managed_settings_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var_os("ProgramFiles").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        base.join("ClaudeCode").join("managed-settings.json")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/Library/Application Support/ClaudeCode/managed-settings.json")
    } else {
        PathBuf::from("/etc/claude-code/managed-settings.json")
    }
}

/// The policy documents in the registry: where each is, and its text.
#[cfg(windows)]
fn policy_documents() -> Vec<(Source, String, Result<Option<String>, String>)> {
    use crate::router_autostart::reg;
    vec![
        (Source::PolicyUser, format!(r"HKCU\{POLICY_KEY}"), reg::get(POLICY_KEY, POLICY_VALUE)),
        (Source::PolicyMachine, format!(r"HKLM\{POLICY_KEY}"), reg::get_machine(POLICY_KEY, POLICY_VALUE)),
    ]
}

#[cfg(not(windows))]
fn policy_documents() -> Vec<(Source, String, Result<Option<String>, String>)> {
    Vec::new()
}

/// Every place that registers Belay's hooks, the settings file first, and what could not be
/// read. Project settings files are not looked for: there is no list of projects.
pub fn registrations(settings: &Path) -> (Vec<Registration>, Vec<String>) {
    let (mut found, mut errors) = (Vec::new(), Vec::new());
    let mut add = |source, place: String, hooks: Result<Hooks, String>, only_ours| match hooks {
        Ok(hooks) if hooks.url.is_some() => found.push(Registration { source, place, hooks, only_ours }),
        Ok(_) => {}
        Err(e) => errors.push(e),
    };
    add(Source::Settings, settings.display().to_string(), install::claude_code_hooks(settings), false);
    for (source, place, text) in policy_documents() {
        match text {
            Ok(Some(text)) => {
                let hooks = install::claude_code_hooks_in_text(&text, &format!("the {POLICY_VALUE} value of {place}"));
                add(source, place, hooks, install::only_belay_hooks(&text));
            }
            Ok(None) => {}
            Err(e) => add(source, place, Err(e), false),
        }
    }
    let managed = managed_settings_path();
    add(Source::ManagedFile, managed.display().to_string(), install::claude_code_hooks(&managed), false);
    let drop_in = belay_router::machine::drop_in_path(&belay_router::machine::managed_dir());
    add(Source::ManagedDropIn, drop_in.display().to_string(), install::claude_code_hooks(&drop_in), true);
    (found, errors)
}

/// Ask the program on 127.0.0.1:`port` what it is: whether anything listens there, and the
/// answer of a Belay router with the hook endpoint (`GET /belay/hook`), if that is what it is.
pub fn ask(port: u16) -> (bool, Option<Value>) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(300)) else {
        return (false, None);
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        belay_router::hook::PATH
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return (true, None);
    }
    // One deadline for the whole answer: a program that sends a byte now and then must not
    // hold `router status` or an install for as long as it likes.
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut reply = Vec::new();
    let mut buf = [0u8; 4096];
    while reply.len() < 64 * 1024 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => reply.extend_from_slice(&buf[..n]),
        }
    }
    (true, router_answer(&String::from_utf8_lossy(&reply)))
}

/// The JSON a Belay router answers `GET /belay/hook` with, from the raw HTTP reply. `None` for
/// anything else: another program, or a router built before it had this answer.
fn router_answer(reply: &str) -> Option<Value> {
    let (head, body) = reply.split_once("\r\n\r\n")?;
    let status = head.lines().next()?;
    if !(status.starts_with("HTTP/1.") && status.split_whitespace().nth(1) == Some("200")) {
        return None;
    }
    let info: Value = serde_json::from_str(body.trim()).ok()?;
    (info["service"] == "belay-router" && info["hook"] == true).then_some(info)
}

/// What is known about the router on the port a set of hooks posts to.
pub fn router(port: u16) -> HookRouter {
    let (listening, info) = ask(port);
    let pid = info
        .as_ref()
        .and_then(|i| i["pid"].as_u64())
        .and_then(|p| u32::try_from(p).ok())
        .or_else(|| if listening { os::listener_pid(port) } else { None });
    let by_answer = info.as_ref().and_then(|i| i["inside_claude"].as_bool());
    let by_parents = pid.and_then(os::under_claude);
    HookRouter {
        listening,
        answers: info.is_some(),
        pid,
        inside_claude: inside_claude(by_answer, by_parents),
        autostart: crate::router_autostart::serves(port),
    }
}

/// Whether a router was started from inside Claude, from what it says itself and from its
/// parent processes. Either one saying so settles it. Parents that show no Claude prove
/// nothing: a program outlives the shell that started it, and the trail ends there.
fn inside_claude(by_answer: Option<bool>, by_parents: Option<bool>) -> Option<bool> {
    if by_answer == Some(true) || by_parents == Some(true) {
        Some(true)
    } else {
        by_answer
    }
}

/// Whether a program name is Claude's: the desktop app (`Claude.exe`) or Claude Code
/// (`claude.exe`). Both stop what they started when they quit.
#[cfg_attr(not(windows), allow(dead_code))] // parent processes are read on Windows only
fn is_claude_program(name: &str) -> bool {
    let file = name.rsplit(['\\', '/']).next().unwrap_or(name);
    file.eq_ignore_ascii_case("claude.exe") || file.eq_ignore_ascii_case("claude")
}

/// Walk up from `pid` through `parent_of` (a process's parent id and that parent's program
/// name): whether any process above it is Claude. `parent_of` answers `None` where the trail
/// ends.
#[cfg_attr(not(windows), allow(dead_code))]
fn any_parent_is_claude(pid: u32, parent_of: impl Fn(u32) -> Option<(u32, String)>) -> bool {
    let mut at = pid;
    for _ in 0..32 {
        match parent_of(at) {
            Some((_, name)) if is_claude_program(&name) => return true,
            Some((parent, _)) if parent != at && parent != 0 => at = parent,
            _ => return false,
        }
    }
    false
}

#[cfg(windows)]
mod os {
    use std::collections::HashMap;

    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    const AF_INET: u32 = 2;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    /// A row of `MIB_TCPTABLE_OWNER_PID`, in 32-bit words: state, local address, local port,
    /// remote address, remote port, owning process. The table is a count followed by rows.
    const ROW_WORDS: usize = 6;

    /// The process listening on TCP `port` (IPv4), 127.0.0.1 before any other address.
    pub fn listener_pid(port: u16) -> Option<u32> {
        let mut size: u32 = 0;
        let mut table: Vec<u32> = Vec::new();
        for _ in 0..4 {
            // SAFETY: `table` holds at least `size` bytes (it is sized from the previous call's
            // answer, in whole words), and is word-aligned as the table's layout needs. The
            // first call passes a null pointer with size 0 to learn the size.
            let rc = unsafe {
                let ptr = if table.is_empty() { std::ptr::null_mut() } else { table.as_mut_ptr().cast() };
                GetExtendedTcpTable(ptr, &mut size, 0, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0)
            };
            match rc {
                0 if !table.is_empty() => break,
                0 | ERROR_INSUFFICIENT_BUFFER => table = vec![0u32; (size as usize).div_ceil(4) + ROW_WORDS * 8],
                _ => return None,
            }
            size = (table.len() * 4) as u32;
        }
        let rows = (*table.first()? as usize).min(table.len().saturating_sub(1) / ROW_WORDS);
        let loopback = u32::from_ne_bytes([127, 0, 0, 1]);
        let mut found = None;
        for row in table[1..].chunks_exact(ROW_WORDS).take(rows) {
            // The port is in network byte order in the low 16 bits.
            if u16::from_be(row[2] as u16) == port {
                if row[1] == loopback {
                    return Some(row[5]);
                }
                found.get_or_insert(row[5]);
            }
        }
        found
    }

    /// When a process started, as the 64-bit file time. `None`: it cannot be opened.
    fn started(pid: u32) -> Option<u64> {
        // SAFETY: the handle is checked before use and closed after; the out pointers are to
        // live locals of the right type.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
            let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
            CloseHandle(handle);
            (ok != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
        }
    }

    /// Every running process: its parent's id and its own program name.
    fn processes() -> Option<HashMap<u32, (u32, String)>> {
        // SAFETY: the snapshot handle is checked, used only while open, and closed; `entry` is
        // a live local whose size field is set as the API requires.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut all = HashMap::new();
            let mut more = Process32FirstW(snapshot, &mut entry);
            while more != 0 {
                let end = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                all.insert(entry.th32ProcessID, (entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..end])));
                more = Process32NextW(snapshot, &mut entry);
            }
            CloseHandle(snapshot);
            Some(all)
        }
    }

    /// Whether a process above `pid` is Claude. `None`: the process list cannot be read.
    pub fn under_claude(pid: u32) -> Option<bool> {
        let all = processes()?;
        Some(super::any_parent_is_claude(pid, |child| {
            let (parent, _) = all.get(&child)?;
            let (_, name) = all.get(parent)?;
            // Process ids are reused: a "parent" that started after its child is another
            // program that got the real parent's id. The trail ends there.
            if let (Some(p), Some(c)) = (started(*parent), started(child)) {
                if p > c {
                    return None;
                }
            }
            Some((*parent, name.clone()))
        }))
    }
}

#[cfg(not(windows))]
mod os {
    pub fn listener_pid(_port: u16) -> Option<u32> {
        None
    }

    pub fn under_claude(_pid: u32) -> Option<bool> {
        None
    }
}

fn router_json(r: &HookRouter) -> Value {
    json!({
        "listening": r.listening,
        "answers": r.answers,
        "pid": r.pid,
        "inside_claude": r.inside_claude,
        "autostart": r.autostart,
    })
}

/// How to remove one registration, for the warning about hooks registered more than once.
fn removal_hint(reg: &Registration) -> String {
    let policy = |root: &str, admin: &str| {
        if reg.only_ours {
            format!(
                "The policy key {} holds nothing else: in PowerShell{admin}, `Remove-ItemProperty -Path '{root}:\\{POLICY_KEY}' -Name {POLICY_VALUE}` removes that copy.",
                reg.place
            )
        } else {
            format!("To remove the copy in {}, edit its {POLICY_VALUE} value{admin} and take Belay's hooks out.", reg.place)
        }
    };
    match reg.source {
        Source::Settings => format!("`belay router uninstall --agent claude-code --hooks` removes the copy in {}.", reg.place),
        // Policy keys are usually writable by administrators only, the per-user one included.
        Source::PolicyUser => policy("HKCU", " (as administrator, if access is denied)"),
        Source::PolicyMachine => policy("HKLM", " as administrator"),
        Source::ManagedFile => format!("The copy in {} is managed settings: whoever manages this machine removes it.", reg.place),
        Source::ManagedDropIn => format!(
            "The copy in {} is machine-wide routing, set for every account: keep that one (`belay router start` removes this account's own copy on the same port).",
            reg.place
        ),
    }
}

/// The `claude_code.hooks` part of `router status --json`. `registered`, `url` and `missing`
/// describe the settings file, as before; the rest is what decides whether the hooks are safe:
/// the failure mode, the router on the hook port, every place the hooks are registered in, and
/// the warnings that follow from those.
pub fn status_json(settings: &Result<Hooks, String>, regs: &[Registration], errors: &[String], router_of: &dyn Fn(u16) -> HookRouter) -> Value {
    let empty = Hooks::default();
    let own = settings.as_ref().unwrap_or(&empty);
    let mut warnings: Vec<String> = errors.to_vec();
    let mut entries = Vec::new();
    let (mut lockout_risk, mut locked_out) = (false, false);
    for reg in regs {
        let port = reg.hooks.port();
        let router = port.map(router_of);
        let mode = reg.hooks.failure_mode();
        if let Some(FailureMode::Invalid(value)) = &mode {
            let fix = match reg.source {
                Source::Settings => "`belay router install --agent claude-code --hooks` writes Belay's hooks again.",
                _ => "Correct it there.",
            };
            warnings.push(format!(
                "{}: onFailure \"{value}\" is not a value Claude Code accepts (\"block\" or \"continue\"). \
                 Claude Code ignores a settings file that holds one, with every hook and permission rule in it. {fix}",
                reg.place
            ));
        }
        if reg.hooks.split {
            warnings.push(format!(
                "the Belay hooks in {} do not all post to one address: some reach another router, or none.{}",
                reg.place,
                if reg.source == Source::Settings { " `belay router install --agent claude-code --hooks` writes them again." } else { " Correct it there." }
            ));
        }
        if reg.hooks.repeated {
            warnings.push(format!(
                "{} holds more than one Belay hook for an event: a running router is asked once for each.",
                reg.place
            ));
        }
        // The machine's own file is judged with machine-wide routing (`machine` in the status),
        // which also knows how to get out of it; the advice below is for an account's own hooks.
        if let (true, Some(port), Some(router), false) = (reg.hooks.blocks(), port, &router, reg.source == Source::ManagedDropIn) {
            if !router.survives() {
                lockout_risk = true;
                let first = router.end_it_first();
                let fix = format!(
                    "`belay router install --agent claude-code --hooks --port {port}`, run in a terminal outside Claude, sets this right{}. {}",
                    if first.is_empty() { String::new() } else { format!(" ({})", first.trim_end_matches(", then ")) },
                    install::hook_recovery(port)
                );
                if router.listening && router.answers {
                    warnings.push(format!(
                        "the hooks in {} block on failure, and {}: Claude Code will refuse every prompt once that router is gone. {fix}",
                        reg.place,
                        router.gaps(port).join("; ")
                    ));
                } else {
                    locked_out = true;
                    warnings.push(format!(
                        "Claude Code refuses every prompt now: the hooks in {} block on failure, and {}. {fix}",
                        reg.place,
                        router.gaps(port).join("; ")
                    ));
                }
            }
        }
        entries.push(json!({
            "source": reg.source.id(),
            "place": reg.place,
            "url": reg.hooks.url,
            "port": port,
            "complete": reg.hooks.complete(),
            "missing": reg.hooks.missing,
            "on_failure": mode.as_ref().map(FailureMode::as_str),
            "on_failure_values": reg.hooks.on_failure,
            "router": router.as_ref().map(router_json),
        }));
    }
    let duplicate = regs.len() > 1;
    if duplicate {
        let places: Vec<&str> = regs.iter().map(|r| r.place.as_str()).collect();
        let hints: Vec<String> = regs.iter().map(removal_hint).collect();
        warnings.push(format!(
            "Belay's hooks are registered in {} places ({}): a running router inspects every prompt and tool result once for each. Keep one. {}",
            regs.len(),
            places.join(", "),
            hints.join(" ")
        ));
    }
    let primary = entries.first().cloned().unwrap_or(Value::Null);
    let mut v = json!({
        "registered": own.complete(),
        "url": own.url,
        "missing": own.missing,
        "on_failure": own.failure_mode().as_ref().map(FailureMode::as_str),
        "port": primary["port"],
        "router": primary["router"],
        "registrations": entries,
        "duplicate": duplicate,
        "lockout_risk": lockout_risk,
        "locked_out": locked_out,
        "warnings": warnings,
    });
    if let Err(e) = settings {
        v["error"] = json!(e);
    }
    v
}

/// The hook lines of `router status`, from [`status_json`].
pub fn status_lines(hooks: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let regs = hooks["registrations"].as_array().cloned().unwrap_or_default();
    if regs.is_empty() {
        lines.push("claude code hooks: not registered".to_string());
    }
    let mut ports: Vec<(u64, Value)> = Vec::new();
    for reg in &regs {
        let (place, url) = (reg["place"].as_str().unwrap_or("?"), reg["url"].as_str().unwrap_or("?"));
        if reg["complete"] != true {
            let missing: Vec<&str> = reg["missing"].as_array().map(|m| m.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
            lines.push(format!(
                "claude code hooks: incomplete in {place}, missing {} (run `belay router install --agent claude-code --hooks`)",
                missing.join(", ")
            ));
        } else {
            let mode = match reg["on_failure"].as_str() {
                Some("block") => "fail closed (onFailure \"block\": no router, no prompts and no tools)",
                Some("continue") => "fail open (while the router is stopped, nothing is inspected)",
                Some("mixed") => "some hooks block on failure and some do not",
                _ => "onFailure is not valid",
            };
            lines.push(format!("claude code hooks: registered in {place} ({url}), {mode}"));
        }
        if let Some(port) = reg["port"].as_u64() {
            if !ports.iter().any(|(p, _)| *p == port) {
                ports.push((port, reg["router"].clone()));
            }
        }
    }
    for (port, router) in ports {
        let pid = router["pid"].as_u64().map(|p| format!(" (pid {p})")).unwrap_or_default();
        let state = if router["listening"] != true {
            "not running".to_string()
        } else if router["answers"] != true {
            format!("another program{pid}, or a router too old to say what it is, has the port")
        } else {
            let from = match router["inside_claude"].as_bool() {
                Some(true) => ", started from inside Claude: it stops when Claude quits",
                Some(false) => ", started outside Claude",
                None => "",
            };
            format!("running{pid}{from}")
        };
        let logon = if router["autostart"] == true { "starts at logon" } else { "does not start at logon" };
        lines.push(format!("hook router on 127.0.0.1:{port}: {state}; {logon}"));
    }
    if let Some(e) = hooks["error"].as_str() {
        lines.push(format!("claude code hooks: {e}"));
    }
    for w in hooks["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        lines.push(format!("  WARNING: {w}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use belay_router::install::{hook_url, install_claude_code_hooks, OnFailure};

    fn hooks(port: u16, on_failure: OnFailure) -> Hooks {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        install_claude_code_hooks(&p, &hook_url(port), on_failure).unwrap();
        install::claude_code_hooks(&p).unwrap()
    }

    fn reg(source: Source, place: &str, hooks: Hooks, only_ours: bool) -> Registration {
        Registration { source, place: place.to_string(), hooks, only_ours }
    }

    const THERE: HookRouter = HookRouter { listening: true, answers: true, pid: Some(4242), inside_claude: Some(false), autostart: true };
    const GONE: HookRouter = HookRouter { listening: false, answers: false, pid: None, inside_claude: None, autostart: false };

    #[test]
    fn status_reports_the_failure_mode_the_router_and_where_it_was_started() {
        let own = hooks(8790, OnFailure::Block);
        let regs = [reg(Source::Settings, "settings.json", own.clone(), false)];
        let v = status_json(&Ok(own.clone()), &regs, &[], &|_| THERE);
        assert_eq!(v["registered"], true);
        assert_eq!(v["on_failure"], "block");
        assert_eq!(v["port"], 8790);
        assert_eq!(v["router"], json!({"listening": true, "answers": true, "pid": 4242, "inside_claude": false, "autostart": true}));
        assert_eq!((&v["duplicate"], &v["lockout_risk"], &v["locked_out"]), (&json!(false), &json!(false), &json!(false)));
        assert_eq!(v["warnings"], json!([]));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("registered in settings.json (http://127.0.0.1:8790/belay/hook), fail closed"), "{text}");
        assert!(text.contains("hook router on 127.0.0.1:8790: running (pid 4242), started outside Claude; starts at logon"), "{text}");
        assert!(!text.contains("WARNING"), "{text}");

        // The router is a child of the Claude app: it is there now and will not be.
        let inside = HookRouter { inside_claude: Some(true), ..THERE };
        let v = status_json(&Ok(own.clone()), &regs, &[], &|_| inside);
        assert_eq!((&v["lockout_risk"], &v["locked_out"]), (&json!(true), &json!(false)));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("started from inside Claude: it stops when Claude quits"), "{text}");
        assert!(text.contains("WARNING: the hooks in settings.json block on failure"), "{text}");
        assert!(text.contains("belay router serve --background --port 8790"), "{text}");

        // 3 Dec 2026 after the app was quit: block, nothing listening, nothing at logon.
        let v = status_json(&Ok(own.clone()), &regs, &[], &|_| GONE);
        assert_eq!((&v["lockout_risk"], &v["locked_out"]), (&json!(true), &json!(true)));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("hook router on 127.0.0.1:8790: not running; does not start at logon"), "{text}");
        assert!(text.contains("WARNING: Claude Code refuses every prompt now"), "{text}");
        assert!(text.contains("nothing listens on 127.0.0.1:8790; no router starts on port 8790 at logon"), "{text}");
        assert!(text.contains("belay router uninstall --agent claude-code --hooks"), "{text}");

        // Fail open with no router is not a lockout: uninspected, and said so.
        let open = hooks(8790, OnFailure::Continue);
        let v = status_json(&Ok(open.clone()), &[reg(Source::Settings, "settings.json", open, false)], &[], &|_| GONE);
        assert_eq!((&v["on_failure"], &v["lockout_risk"]), (&json!("continue"), &json!(false)));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("fail open") && !text.contains("WARNING"), "{text}");
    }

    #[test]
    fn status_reports_hooks_registered_in_the_settings_file_and_the_policy_key() {
        let own = hooks(8790, OnFailure::Continue);
        let policy = install::claude_code_hooks_in_text(
            &json!({"hooks": {
                "UserPromptSubmit": [{"hooks": [{"type": "http", "url": hook_url(8790), "timeout": 30}]}],
                "PreToolUse": [{"matcher": "*", "hooks": [{"type": "http", "url": hook_url(8790), "timeout": 30}]}],
                "PostToolUse": [{"matcher": "*", "hooks": [{"type": "http", "url": hook_url(8790), "timeout": 120}]}],
            }})
            .to_string(),
            "the policy key",
        )
        .unwrap();
        let key = format!(r"HKCU\{POLICY_KEY}");
        let regs = [reg(Source::Settings, "settings.json", own.clone(), false), reg(Source::PolicyUser, &key, policy.clone(), true)];
        let v = status_json(&Ok(own.clone()), &regs, &[], &|_| THERE);
        assert_eq!(v["duplicate"], true);
        assert_eq!(v["registrations"].as_array().unwrap().len(), 2);
        assert_eq!(v["registrations"][1]["source"], "policy_user");
        assert_eq!(v["registrations"][1]["on_failure"], "continue", "not set is Claude Code's default");
        assert_eq!(v["registrations"][1]["on_failure_values"], json!([null, null, null]));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("registered in 2 places (settings.json, HKCU\\SOFTWARE\\Policies\\ClaudeCode)"), "{text}");
        assert!(text.contains("inspects every prompt and tool result once for each"), "{text}");
        assert!(text.contains("`belay router uninstall --agent claude-code --hooks` removes the copy in settings.json"), "{text}");
        assert!(text.contains("`Remove-ItemProperty -Path 'HKCU:\\SOFTWARE\\Policies\\ClaudeCode' -Name Settings`"), "{text}");
        assert_eq!(text.matches("hook router on").count(), 1, "one line for the one port: {text}");

        // A policy key that holds other settings too is not removed whole.
        let regs = [reg(Source::Settings, "settings.json", own.clone(), false), reg(Source::PolicyMachine, r"HKLM\SOFTWARE\Policies\ClaudeCode", policy.clone(), false)];
        let text = status_lines(&status_json(&Ok(own.clone()), &regs, &[], &|_| THERE)).join("\n");
        assert!(text.contains("edit its Settings value as administrator") && !text.contains("Remove-ItemProperty"), "{text}");

        // Only in the policy key (how the hooks were first registered): the settings file has
        // none, and the registration is still shown.
        let v = status_json(&Ok(Hooks::default()), &[reg(Source::PolicyUser, &key, policy, true)], &[], &|_| GONE);
        assert_eq!((&v["registered"], &v["duplicate"], &v["port"]), (&json!(false), &json!(false), &json!(8790)));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("registered in HKCU\\SOFTWARE\\Policies\\ClaudeCode") && !text.contains("not registered"), "{text}");
    }

    #[test]
    fn status_names_a_failure_mode_claude_code_rejects() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        install_claude_code_hooks(&p, &hook_url(8790), OnFailure::Block).unwrap();
        std::fs::write(&p, std::fs::read_to_string(&p).unwrap().replace("\"block\"", "\"allow\"")).unwrap();
        let own = install::claude_code_hooks(&p).unwrap();
        let v = status_json(&Ok(own.clone()), &[reg(Source::Settings, "settings.json", own, false)], &[], &|_| GONE);
        assert_eq!((&v["on_failure"], &v["lockout_risk"]), (&json!("invalid"), &json!(false)));
        let text = status_lines(&v).join("\n");
        assert!(text.contains("onFailure is not valid"), "{text}");
        assert!(text.contains("onFailure \"allow\" is not a value Claude Code accepts"), "{text}");
        assert!(text.contains("ignores a settings file that holds one"), "{text}");

        // Nothing registered anywhere, and a settings file that cannot be read.
        let v = status_json(&Ok(Hooks::default()), &[], &[], &|_| GONE);
        assert_eq!(status_lines(&v), vec!["claude code hooks: not registered".to_string()]);
        assert_eq!((&v["port"], &v["router"]), (&Value::Null, &Value::Null));
        let v = status_json(&Err("settings.json is not a JSON object".into()), &[], &["settings.json is not a JSON object".into()], &|_| GONE);
        assert_eq!(v["error"], "settings.json is not a JSON object");
        assert_eq!(v["registered"], false);
    }

    #[test]
    fn a_router_is_told_from_another_program_by_its_answer() {
        let ok = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 70\r\n\r\n{\"service\":\"belay-router\",\"hook\":true,\"pid\":7,\"inside_claude\":true}";
        let info = router_answer(ok).unwrap();
        assert_eq!((&info["pid"], &info["inside_claude"]), (&json!(7), &json!(true)));
        // A router built before this answer existed says 405 to GET; another program says anything.
        assert_eq!(router_answer("HTTP/1.1 405 Method Not Allowed\r\nallow: POST\r\n\r\n"), None);
        assert_eq!(router_answer("HTTP/1.1 200 OK\r\n\r\n{\"service\":\"something-else\"}"), None);
        assert_eq!(router_answer("HTTP/1.1 200 OK\r\n\r\n<html>"), None);
        assert_eq!(router_answer("HTTP/1.1 404 Not Found\r\n\r\n{\"service\":\"belay-router\",\"hook\":true}"), None);
        assert_eq!(router_answer(""), None);
    }

    /// `ask` against a real socket: nothing there, a program that is not a router, and one
    /// that answers as a router does.
    #[test]
    fn asking_a_port_what_listens_there() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve_once = |listener: std::net::TcpListener, reply: &'static str| {
            std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap();
                assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET /belay/hook HTTP/1.1\r\n"));
                s.write_all(reply.as_bytes()).unwrap();
            })
        };
        let t = serve_once(listener, "HTTP/1.1 200 OK\r\n\r\n{\"service\":\"belay-router\",\"hook\":true,\"pid\":7,\"inside_claude\":false}");
        let (listening, info) = ask(port);
        t.join().unwrap();
        assert!(listening);
        assert_eq!(info.unwrap()["inside_claude"], false);
        assert_eq!(ask(port), (false, None), "the listener is gone");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let t = serve_once(listener, "HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        assert_eq!(ask(port), (true, None));
        t.join().unwrap();
    }

    #[test]
    fn a_router_under_claude_is_found_through_its_parents() {
        for name in ["Claude.exe", "claude.exe", r"C:\Program Files\WindowsApps\Claude_1.0_x64__abc\app\Claude.exe", "claude"] {
            assert!(is_claude_program(name), "{name}");
        }
        for name in ["belay-router.exe", "claude-helper.exe", "explorer.exe", "notclaude.exe", ""] {
            assert!(!is_claude_program(name), "{name}");
        }
        // 10 router <- 9 shell <- 8 Claude Code <- 7 the desktop app <- 6 explorer
        let table = |pid: u32| -> Option<(u32, String)> {
            match pid {
                10 => Some((9, "powershell.exe".into())),
                9 => Some((8, "claude.exe".into())),
                8 => Some((7, "Claude.exe".into())),
                7 => Some((6, "explorer.exe".into())),
                // 20 router <- 19 terminal <- 6 explorer; 30's parent is gone.
                20 => Some((19, "WindowsTerminal.exe".into())),
                19 => Some((6, "explorer.exe".into())),
                _ => None,
            }
        };
        assert!(any_parent_is_claude(10, table));
        assert!(!any_parent_is_claude(20, table));
        assert!(!any_parent_is_claude(30, table), "the trail ends where the parent is gone");
        assert!(!any_parent_is_claude(1, |_| Some((1, "System".into()))), "a process that is its own parent ends the walk");

        // What the router says and what its parents show: either one saying "inside" settles it,
        // and parents alone never prove "outside".
        assert_eq!(inside_claude(Some(false), Some(true)), Some(true));
        assert_eq!(inside_claude(Some(true), Some(false)), Some(true));
        assert_eq!(inside_claude(Some(false), Some(false)), Some(false));
        assert_eq!(inside_claude(Some(false), None), Some(false));
        assert_eq!(inside_claude(None, Some(false)), None);
        assert_eq!(inside_claude(None, Some(true)), Some(true));
    }

    /// The process that owns a listening port, and this test's own place in the process tree.
    #[cfg(windows)]
    #[test]
    fn the_listener_on_a_port_is_found_by_process() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(os::listener_pid(port), Some(std::process::id()));
        drop(listener);
        assert_eq!(os::listener_pid(port), None);
        // Whatever started this test, the question has an answer.
        assert!(os::under_claude(std::process::id()).is_some());
    }

    #[test]
    fn the_policy_key_and_managed_file_are_named_for_this_platform() {
        assert_eq!(POLICY_KEY, r"SOFTWARE\Policies\ClaudeCode");
        assert!(managed_settings_path().ends_with("managed-settings.json"));
        // No settings file, and (in a test run) whatever this machine's policy holds: reading
        // never fails the whole report.
        let dir = tempfile::tempdir().unwrap();
        let (found, _errors) = registrations(&dir.path().join("settings.json"));
        assert!(found.iter().all(|r| r.source != Source::Settings));
    }
}
