//! Keeping the router running: `belay router serve --background` (start it
//! without a window, logging to `~/.belay/router.log`) and `belay router
//! autostart` (start it that way at logon).
//!
//! The router is fail-closed: an agent pointed at it cannot reach its model
//! API while it is down. So `router install` also turns autostart on, and the
//! logon entry runs `serve --background`, which does nothing when a router is
//! already listening.
//!
//! Windows only for now: autostart is a per-user `Run` registry value (no
//! admin rights, removed by `autostart disable`). Elsewhere, start the router
//! from the session's own startup (e.g. a systemd user unit).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// The per-user registry key Windows runs at logon, and Belay's value in it.
pub const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE: &str = "BelayRouter";
/// A second value, for the router Claude Code's hooks post to when [`RUN_VALUE`] starts one on
/// another port. Hooks that block on failure need a router on their port after every logon;
/// the routed agents need theirs, and one value holds one command.
pub const RUN_VALUE_HOOKS: &str = "BelayRouterHooks";

/// How long `serve --background` waits for the router to listen (loading
/// belay-1 onto a GPU takes a few seconds).
const START_WAIT: Duration = Duration::from_secs(60);

/// The command the logon entry runs.
pub fn logon_command(exe: &Path, port: u16) -> String {
    let mut cmd = format!("\"{}\" router serve --background --no-wait", exe.display());
    if port != belay_router::DEFAULT_PORT {
        cmd.push_str(&format!(" --port {port}"));
    }
    cmd
}

/// The port a logon command starts the router on. `None`: not a command that starts one.
pub fn command_port(cmd: &str) -> Option<u16> {
    let (_, args) = split_command(cmd)?;
    let words: Vec<&str> = args.split_whitespace().collect();
    if !words.windows(2).any(|w| w == ["router", "serve"] || w == ["router", "supervise"]) {
        return None;
    }
    let mut port = belay_router::DEFAULT_PORT;
    for (i, w) in words.iter().enumerate() {
        if *w == "--port" {
            port = words.get(i + 1)?.parse().ok()?;
        } else if let Some(v) = w.strip_prefix("--port=") {
            port = v.parse().ok()?;
        }
    }
    Some(port)
}

/// Whether a logon command starts a router on `port` with a program that is still there.
fn command_serves(cmd: &str, port: u16) -> bool {
    command_port(cmd) == Some(port) && split_command(cmd).is_some_and(|(exe, _)| exe.is_file())
}

/// Whether something listens on 127.0.0.1:`port`.
pub fn listening(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

/// The arguments for the background router: this process's arguments without
/// the flags that asked for the background start.
pub fn foreground_args(args: impl IntoIterator<Item = OsString>) -> Vec<OsString> {
    args.into_iter().filter(|a| a != "--background" && a != "--no-wait").collect()
}

/// Where a background router writes its messages. Moved to `router.log.old`
/// once it passes 1 MB, so it never grows without bound.
pub fn log_path(user_belay_dir: &Path) -> PathBuf {
    user_belay_dir.join("router.log")
}

pub(crate) fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if std::fs::metadata(path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
        let _ = std::fs::rename(path, path.with_extension("log.old"));
    }
    std::fs::OpenOptions::new().create(true).append(true).open(path)
}

fn last_lines(path: &Path, n: usize) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// `router serve --background`: start the router (`child_args`, e.g. this
/// process's [`foreground_args`]) as a separate process with no window and
/// return. With `wait`, wait until it listens (or fails) and say
/// which; the logon entry passes `--no-wait` so nothing lingers on screen.
pub fn serve_in_background(port: u16, child_args: Vec<OsString>, wait: bool, user_belay_dir: &Path) -> ExitCode {
    start_in_background(port, child_args, wait, true, user_belay_dir)
}

/// Start this program again with `child_args` as a separate process with no window, logging
/// to the router's log. `skip_if_listening`: do nothing when a router already listens (the
/// supervisor is started all the same: it is what brings a router back later). With `wait`,
/// wait until something listens on `port`, or say why nothing does.
pub fn start_in_background(port: u16, child_args: Vec<OsString>, wait: bool, skip_if_listening: bool, user_belay_dir: &Path) -> ExitCode {
    if skip_if_listening && listening(port) {
        println!("belay router: already running on 127.0.0.1:{port}");
        return ExitCode::SUCCESS;
    }
    let log = log_path(user_belay_dir);
    let (out, err) = match open_log(&log).and_then(|f| Ok((f.try_clone()?, f))) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("belay router: cannot open {}: {e}", log.display());
            return ExitCode::FAILURE;
        }
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("belay router: cannot find this program's path: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut cmd = std::process::Command::new(&exe);
    cmd.args(child_args)
        .stdin(std::process::Stdio::null())
        .stdout(out)
        .stderr(err);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("belay router: cannot start {}: {e}", exe.display());
            return ExitCode::FAILURE;
        }
    };
    if !wait {
        return ExitCode::SUCCESS;
    }
    let start = Instant::now();
    while start.elapsed() < START_WAIT {
        if listening(port) {
            println!("belay router: running in the background on 127.0.0.1:{port} (log: {})", log.display());
            let started = last_lines(&log, 4);
            if !started.is_empty() {
                println!("{started}");
            }
            return ExitCode::SUCCESS;
        }
        if let Ok(Some(status)) = child.try_wait() {
            eprintln!("belay router: did not start ({status}); last lines of {}:", log.display());
            eprintln!("{}", last_lines(&log, 10));
            return ExitCode::FAILURE;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    eprintln!(
        "belay router: started (pid {}) but not listening after {}s; see {}",
        child.id(),
        START_WAIT.as_secs(),
        log.display()
    );
    ExitCode::FAILURE
}

/// Split a logon command into the program and its argument string: the
/// program is the leading quoted path, or the text up to the first space.
pub fn split_command(cmd: &str) -> Option<(PathBuf, &str)> {
    let cmd = cmd.trim();
    let (exe, rest) = match cmd.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"')?,
        None => cmd.split_once(' ').unwrap_or((cmd, "")),
    };
    (!exe.is_empty()).then(|| (PathBuf::from(exe), rest.trim()))
}

/// `router autostart resume`: run the logon entry now, as logon would, when
/// autostart is on. An upgrade stops every Belay program, the router
/// included, and only the service comes back; the desktop app, which the
/// installer opens at the end, runs this so the router does too. The entry
/// runs `serve --background`, which does nothing when a router already
/// listens. Runs the command exactly as Windows would at logon.
pub fn resume() -> Result<String, String> {
    // The start entry set for every account (`router protect enable`) first: it starts the
    // supervised router, and the per-user entries then find one listening.
    let entries: Vec<String> = [machine_start_entry()?, current()?, current_hooks()?].into_iter().flatten().collect();
    if entries.is_empty() {
        return Ok("autostart off: not starting the router".into());
    }
    for cmd in &entries {
        run_entry(cmd)?;
    }
    Ok(format!("ran the logon entry: {}", entries.join("; ")))
}

fn run_entry(cmd: &str) -> Result<(), String> {
    let (exe, args) = split_command(cmd).ok_or_else(|| format!("cannot read the logon entry: {cmd}"))?;
    let mut command = std::process::Command::new(&exe);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.raw_arg(args).creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    command.args(args.split_whitespace());
    command.spawn().map_err(|e| format!("cannot run the logon entry ({cmd}): {e}"))?;
    Ok(())
}

/// Turn autostart on for `exe` on `port`. Returns a line to show the user.
pub fn enable(exe: &Path, port: u16) -> Result<String, String> {
    enable_at(RUN_KEY, exe, port)
}

/// Turn autostart off, the hooks' entry included. Returns whether it was on.
pub fn disable() -> Result<bool, String> {
    disable_at(RUN_KEY)
}

/// The command autostart runs, if it is on.
pub fn current() -> Result<Option<String>, String> {
    current_at(RUN_KEY)
}

/// The command the hooks' own logon entry runs, if there is one.
pub fn current_hooks() -> Result<Option<String>, String> {
    value_at(RUN_KEY, RUN_VALUE_HOOKS)
}

/// Whether a logon entry starts a router on `port`: one of this account's own, or the start
/// entry set for every account.
pub fn serves(port: u16) -> bool {
    serves_at(RUN_KEY, port) || machine_serves(port)
}

fn serves_at(key: &str, port: u16) -> bool {
    [RUN_VALUE, RUN_VALUE_HOOKS]
        .iter()
        .any(|name| value_at(key, name).ok().flatten().is_some_and(|cmd| command_serves(&cmd, port)))
}

/// The command the start entry for every account runs (`HKLM\...\Run`, set by
/// `router protect enable`), if there is one.
#[cfg(windows)]
pub fn machine_start_entry() -> Result<Option<String>, String> {
    reg::get_machine(RUN_KEY, RUN_VALUE)
}

#[cfg(not(windows))]
pub fn machine_start_entry() -> Result<Option<String>, String> {
    Ok(None)
}

/// Whether the start entry for every account starts a router on `port` with a program that
/// is still there.
pub fn machine_serves(port: u16) -> bool {
    machine_start_entry().ok().flatten().is_some_and(|cmd| command_serves(&cmd, port))
}

/// Remove this account's own logon entries that start a router on `port` (the machine's start
/// entry does that now). Entries for another port stay. Returns what was removed.
pub fn remove_user_entries_for(port: u16) -> Vec<&'static str> {
    let entries = [RUN_VALUE, RUN_VALUE_HOOKS].map(|name| (name, value_at(RUN_KEY, name).ok().flatten()));
    entries_for(port, &entries).into_iter().filter(|name| remove_at(RUN_KEY, name).unwrap_or(false)).collect()
}

/// Which of an account's logon entries (name, command) start a router on `port`.
fn entries_for(port: u16, entries: &[(&'static str, Option<String>)]) -> Vec<&'static str> {
    entries.iter().filter(|(_, cmd)| cmd.as_deref().and_then(command_port) == Some(port)).map(|(name, _)| *name).collect()
}

/// Make sure a router starts at logon on the port Claude Code's hooks post to. The main entry
/// is used when it is free or already on that port. When it starts a router on another port
/// (routed agents depend on that one) it is left as it is and the hooks get an entry of their
/// own. Returns a line to show the user.
pub fn enable_for_hooks(exe: &Path, port: u16) -> Result<String, String> {
    enable_for_hooks_at(RUN_KEY, exe, port)
}

/// Remove the hooks' own logon entry (`uninstall --hooks`). Returns whether there was one.
pub fn disable_hooks() -> Result<bool, String> {
    remove_at(RUN_KEY, RUN_VALUE_HOOKS)
}

fn enable_for_hooks_at(key: &str, exe: &Path, port: u16) -> Result<String, String> {
    match current_at(key)?.as_deref().and_then(command_port) {
        Some(other) if other != port => {
            let cmd = logon_command(exe, port);
            set_at(key, RUN_VALUE_HOOKS, &cmd)?;
            Ok(format!(
                "autostart on for the hooks: a router starts on port {port} at logon ({cmd}); the entry for port {other} is unchanged"
            ))
        }
        _ => {
            let msg = enable_at(key, exe, port)?;
            remove_at(key, RUN_VALUE_HOOKS)?;
            Ok(msg)
        }
    }
}

#[cfg(windows)]
fn enable_at(key: &str, exe: &Path, port: u16) -> Result<String, String> {
    let cmd = logon_command(exe, port);
    reg::set(key, RUN_VALUE, &cmd)?;
    Ok(format!("autostart on: the router starts at logon ({cmd})"))
}

fn disable_at(key: &str) -> Result<bool, String> {
    let main = remove_at(key, RUN_VALUE)?;
    let hooks = remove_at(key, RUN_VALUE_HOOKS)?;
    Ok(main || hooks)
}

fn current_at(key: &str) -> Result<Option<String>, String> {
    value_at(key, RUN_VALUE)
}

#[cfg(windows)]
fn value_at(key: &str, name: &str) -> Result<Option<String>, String> {
    reg::get(key, name)
}

#[cfg(windows)]
fn set_at(key: &str, name: &str, data: &str) -> Result<(), String> {
    reg::set(key, name, data)
}

#[cfg(windows)]
fn remove_at(key: &str, name: &str) -> Result<bool, String> {
    reg::delete(key, name)
}

#[cfg(not(windows))]
fn enable_at(_key: &str, _exe: &Path, _port: u16) -> Result<String, String> {
    Err("autostart is Windows-only for now; start `belay router serve --background` from your login session".into())
}

#[cfg(not(windows))]
fn value_at(_key: &str, _name: &str) -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(not(windows))]
fn set_at(_key: &str, _name: &str, _data: &str) -> Result<(), String> {
    Err("autostart is Windows-only for now; start `belay router serve --background` from your login session".into())
}

#[cfg(not(windows))]
fn remove_at(_key: &str, _name: &str) -> Result<bool, String> {
    Ok(false)
}

/// Minimal string values under HKEY_CURRENT_USER and HKEY_LOCAL_MACHINE.
#[cfg(windows)]
pub(crate) mod reg {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, REG_SZ, RRF_NOEXPAND,
        RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn set(key: &str, name: &str, data: &str) -> Result<(), String> {
        set_in(HKEY_CURRENT_USER, "HKCU", key, name, data)
    }

    /// Set a string value under HKEY_LOCAL_MACHINE. Needs administrator rights.
    pub fn set_machine(key: &str, name: &str, data: &str) -> Result<(), String> {
        set_in(HKEY_LOCAL_MACHINE, "HKLM", key, name, data)
    }

    /// What a refused write says, so the caller can tell the user to run elevated.
    fn refused(what: &str, rc: u32) -> String {
        if rc == ERROR_ACCESS_DENIED {
            format!("{} ({what}: access is denied)", belay_router::machine::NEEDS_ADMIN)
        } else {
            format!("{what} (error {rc})")
        }
    }

    fn set_in(root: HKEY, root_name: &str, key: &str, name: &str, data: &str) -> Result<(), String> {
        let (k, n, d) = (wide(key), wide(name), wide(data));
        // SAFETY: all pointers are to NUL-terminated buffers that outlive the
        // call; the size is the data's length in bytes including the NUL.
        let rc = unsafe { RegSetKeyValueW(root, k.as_ptr(), n.as_ptr(), REG_SZ, d.as_ptr().cast(), (d.len() * 2) as u32) };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(refused(&format!("cannot write {root_name}\\{key}\\{name}"), rc))
        }
    }

    pub fn get(key: &str, name: &str) -> Result<Option<String>, String> {
        get_in(HKEY_CURRENT_USER, "HKCU", key, name)
    }

    /// A string value under HKEY_LOCAL_MACHINE.
    pub fn get_machine(key: &str, name: &str) -> Result<Option<String>, String> {
        get_in(HKEY_LOCAL_MACHINE, "HKLM", key, name)
    }

    /// A string value of either string type (REG_SZ, or REG_EXPAND_SZ as it is stored, not
    /// expanded): Claude Code reads its policy value from both.
    const STRING_TYPES: u32 = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;

    fn get_in(root: HKEY, root_name: &str, key: &str, name: &str) -> Result<Option<String>, String> {
        let (k, n) = (wide(key), wide(name));
        let mut len: u32 = 0;
        // SAFETY: a size query (null data pointer) with valid NUL-terminated names.
        let rc = unsafe { RegGetValueW(root, k.as_ptr(), n.as_ptr(), STRING_TYPES, std::ptr::null_mut(), std::ptr::null_mut(), &mut len) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read {root_name}\\{key}\\{name} (error {rc})"));
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `len` bytes, as the call is told.
        let rc = unsafe { RegGetValueW(root, k.as_ptr(), n.as_ptr(), STRING_TYPES, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read {root_name}\\{key}\\{name} (error {rc})"));
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(Some(String::from_utf16_lossy(&buf[..end])))
    }

    /// Returns whether the value existed.
    pub fn delete(key: &str, name: &str) -> Result<bool, String> {
        delete_in(HKEY_CURRENT_USER, "HKCU", key, name)
    }

    /// Remove a value under HKEY_LOCAL_MACHINE. Needs administrator rights.
    pub fn delete_machine(key: &str, name: &str) -> Result<bool, String> {
        delete_in(HKEY_LOCAL_MACHINE, "HKLM", key, name)
    }

    fn delete_in(root: HKEY, root_name: &str, key: &str, name: &str) -> Result<bool, String> {
        let (k, n) = (wide(key), wide(name));
        // SAFETY: valid NUL-terminated names.
        let rc = unsafe { RegDeleteKeyValueW(root, k.as_ptr(), n.as_ptr()) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            e => Err(refused(&format!("cannot remove {root_name}\\{key}\\{name}"), e)),
        }
    }

    /// Remove a key under HKEY_LOCAL_MACHINE once it holds no value and no subkey. A key
    /// that holds something, or is not there, is left as it is.
    pub fn delete_machine_key_if_empty(key: &str) {
        use windows_sys::Win32::System::Registry::RegDeleteKeyW;
        let k = wide(key);
        // SAFETY: a valid NUL-terminated key name. RegDeleteKeyW refuses a key with subkeys;
        // values are checked first so a key that still holds one stays.
        unsafe {
            let mut values: u32 = 0;
            let mut subkeys: u32 = 0;
            let mut handle: HKEY = std::ptr::null_mut();
            if windows_sys::Win32::System::Registry::RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, windows_sys::Win32::System::Registry::KEY_QUERY_VALUE, &mut handle) != ERROR_SUCCESS {
                return;
            }
            let rc = windows_sys::Win32::System::Registry::RegQueryInfoKeyW(
                handle,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut subkeys,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut values,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            windows_sys::Win32::System::Registry::RegCloseKey(handle);
            if rc == ERROR_SUCCESS && values == 0 && subkeys == 0 {
                RegDeleteKeyW(HKEY_LOCAL_MACHINE, k.as_ptr());
            }
        }
    }

    /// Remove a (test) key and everything under it.
    #[cfg(test)]
    pub fn delete_key(key: &str) {
        use windows_sys::Win32::System::Registry::{RegDeleteKeyW, RegDeleteTreeW};
        let k = wide(key);
        // SAFETY: a valid NUL-terminated key name. RegDeleteTreeW empties the
        // key; RegDeleteKeyW then removes the key itself.
        unsafe {
            RegDeleteTreeW(HKEY_CURRENT_USER, k.as_ptr());
            RegDeleteKeyW(HKEY_CURRENT_USER, k.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logon_command_quotes_the_program_and_names_a_non_default_port() {
        let exe = Path::new(r"E:\Program Files\Belay\belay.exe");
        assert_eq!(
            logon_command(exe, belay_router::DEFAULT_PORT),
            r#""E:\Program Files\Belay\belay.exe" router serve --background --no-wait"#
        );
        assert!(logon_command(exe, 9000).ends_with(" --port 9000"));
    }

    #[test]
    fn the_background_router_gets_the_same_arguments_minus_the_background_flags() {
        let args = ["router", "serve", "--background", "--port", "9000", "--no-wait", "--observe"].map(OsString::from);
        assert_eq!(foreground_args(args), ["router", "serve", "--port", "9000", "--observe"].map(OsString::from).to_vec());
    }

    #[test]
    fn a_logon_command_splits_into_the_program_and_its_arguments() {
        let exe = Path::new(r"E:\Program Files\Belay\belay.exe");
        let cmd = logon_command(exe, 9000);
        let (prog, args) = split_command(&cmd).unwrap();
        assert_eq!(prog, exe);
        assert_eq!(args, "router serve --background --no-wait --port 9000");
        assert_eq!(split_command(r"C:\b\belay.exe router serve").unwrap(), (PathBuf::from(r"C:\b\belay.exe"), "router serve"));
        assert_eq!(split_command(r"C:\b\belay.exe").unwrap(), (PathBuf::from(r"C:\b\belay.exe"), ""));
        for bad in ["", "   ", "\"unterminated", "\"\" router"] {
            assert_eq!(split_command(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_free_port_is_not_listening() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(listening(port));
        drop(l);
        assert!(!listening(port));
    }

    #[test]
    fn a_logon_command_names_the_port_it_serves() {
        let exe = Path::new(r"E:\Program Files\Belay\belay-router.exe");
        assert_eq!(command_port(&logon_command(exe, belay_router::DEFAULT_PORT)), Some(belay_router::DEFAULT_PORT));
        assert_eq!(command_port(&logon_command(exe, 8790)), Some(8790));
        assert_eq!(command_port(r"C:\b\belay.exe router serve --port=9001 --observe"), Some(9001));
        assert_eq!(command_port(r"C:\b\belay.exe router serve --port"), None, "a port flag with no port");
        assert_eq!(command_port(r"C:\b\belay.exe router serve --port x"), None);
        assert_eq!(command_port(r"C:\b\other.exe --port 8790"), None, "not a command that starts a router");
        assert_eq!(command_port(""), None);
        // A logon entry counts only while its program is still there.
        let here = std::env::current_exe().unwrap();
        assert!(command_serves(&logon_command(&here, 8790), 8790));
        assert!(!command_serves(&logon_command(&here, 8790), 8788));
        assert!(!command_serves(&logon_command(Path::new(r"C:\gone\belay-router.exe"), 8790), 8790));
    }

    /// What was missing on 3 Dec 2026: the logon entry started a router for the routed agents
    /// on one port, and nothing started one on the port the hooks post to. The hooks get an
    /// entry of their own, and the first one is not touched. A throwaway key, never `Run`.
    #[cfg(windows)]
    #[test]
    fn the_hooks_get_their_own_logon_entry_when_the_main_one_serves_another_port() {
        let key = format!(r"Software\Belay\autostart-hooks-test-{}", std::process::id());
        let exe = std::env::current_exe().unwrap();
        assert!(!serves_at(&key, 8790));

        // No entry yet: the main one is used.
        let msg = enable_for_hooks_at(&key, &exe, 8790).unwrap();
        assert!(msg.contains("--port 8790"), "{msg}");
        assert_eq!(current_at(&key).unwrap(), Some(logon_command(&exe, 8790)));
        assert_eq!(value_at(&key, RUN_VALUE_HOOKS).unwrap(), None);
        assert!(serves_at(&key, 8790));

        // The main entry serves the routed agents on another port: it stays, and a second is added.
        let gateway = logon_command(&exe, 8788);
        set_at(&key, RUN_VALUE, &gateway).unwrap();
        assert!(!serves_at(&key, 8790));
        let msg = enable_for_hooks_at(&key, &exe, 8790).unwrap();
        assert!(msg.contains("port 8790") && msg.contains("8788 is unchanged"), "{msg}");
        assert_eq!(current_at(&key).unwrap(), Some(gateway.clone()));
        assert_eq!(value_at(&key, RUN_VALUE_HOOKS).unwrap(), Some(logon_command(&exe, 8790)));
        assert!(serves_at(&key, 8790) && serves_at(&key, 8788));

        // Hooks moved to the main entry's port: the second entry is not needed any more.
        enable_for_hooks_at(&key, &exe, 8788).unwrap();
        assert_eq!(value_at(&key, RUN_VALUE_HOOKS).unwrap(), None);
        assert!(!serves_at(&key, 8790));

        // `uninstall --hooks` removes only the hooks' entry; `autostart disable` removes both.
        set_at(&key, RUN_VALUE_HOOKS, &logon_command(&exe, 8790)).unwrap();
        assert!(remove_at(&key, RUN_VALUE_HOOKS).unwrap());
        assert_eq!(current_at(&key).unwrap(), Some(logon_command(&exe, 8788)));
        set_at(&key, RUN_VALUE_HOOKS, &logon_command(&exe, 8790)).unwrap();
        assert!(disable_at(&key).unwrap());
        assert!(!serves_at(&key, 8788) && !serves_at(&key, 8790));
        reg::delete_key(&key);
    }

    /// Once the machine starts the router for every account, an account's own entries for
    /// the same port are not needed; one for another port is someone's own set-up and stays,
    /// and so does an entry that starts something else.
    #[test]
    fn an_accounts_own_entries_for_the_machines_port_are_picked_and_others_stay() {
        let exe = Path::new(r"C:\x\belay-router.exe");
        let entries = [(RUN_VALUE, Some(logon_command(exe, 8788))), (RUN_VALUE_HOOKS, Some(logon_command(exe, 9001)))];
        assert_eq!(entries_for(8788, &entries), vec![RUN_VALUE]);
        assert_eq!(entries_for(9001, &entries), vec![RUN_VALUE_HOOKS]);
        assert!(entries_for(8790, &entries).is_empty());
        let other = [(RUN_VALUE, Some(r#""C:\x\other.exe" --port 8788"#.to_string())), (RUN_VALUE_HOOKS, None)];
        assert!(entries_for(8788, &other).is_empty());
    }

    #[test]
    fn the_supervised_start_command_names_its_port_too() {
        let exe = Path::new(r"C:\Program Files\Belay\belay-router.exe");
        assert_eq!(command_port(&belay_router::machine::start_command(exe, belay_router::DEFAULT_PORT)), Some(belay_router::DEFAULT_PORT));
        assert_eq!(command_port(&belay_router::machine::start_command(exe, 9001)), Some(9001));
    }

    /// Round trip through a throwaway key: never the real `Run` key.
    #[cfg(windows)]
    #[test]
    fn autostart_round_trips_through_the_registry() {
        let key = format!(r"Software\Belay\autostart-test-{}", std::process::id());
        let exe = Path::new(r"C:\x\belay.exe");
        assert_eq!(current_at(&key).unwrap(), None);
        assert!(!disable_at(&key).unwrap(), "disabling when off is not an error");
        let msg = enable_at(&key, exe, 8788).unwrap();
        assert!(msg.contains("router serve --background"), "{msg}");
        assert_eq!(current_at(&key).unwrap(), Some(logon_command(exe, 8788)));
        enable_at(&key, exe, 9000).unwrap();
        assert_eq!(current_at(&key).unwrap(), Some(logon_command(exe, 9000)), "enabling again replaces the entry");
        assert!(disable_at(&key).unwrap());
        assert_eq!(current_at(&key).unwrap(), None);
        reg::delete_key(&key);
    }
}
