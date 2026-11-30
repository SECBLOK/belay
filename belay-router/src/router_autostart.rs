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

fn open_log(path: &Path) -> std::io::Result<std::fs::File> {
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
    if listening(port) {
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
    let Some(cmd) = current()? else {
        return Ok("autostart off: not starting the router".into());
    };
    let (exe, args) = split_command(&cmd).ok_or_else(|| format!("cannot read the logon entry: {cmd}"))?;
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
    Ok(format!("ran the logon entry: {cmd}"))
}

/// Turn autostart on for `exe` on `port`. Returns a line to show the user.
pub fn enable(exe: &Path, port: u16) -> Result<String, String> {
    enable_at(RUN_KEY, exe, port)
}

/// Turn autostart off. Returns whether it was on.
pub fn disable() -> Result<bool, String> {
    disable_at(RUN_KEY)
}

/// The command autostart runs, if it is on.
pub fn current() -> Result<Option<String>, String> {
    current_at(RUN_KEY)
}

#[cfg(windows)]
fn enable_at(key: &str, exe: &Path, port: u16) -> Result<String, String> {
    let cmd = logon_command(exe, port);
    reg::set(key, RUN_VALUE, &cmd)?;
    Ok(format!("autostart on: the router starts at logon ({cmd})"))
}

#[cfg(windows)]
fn disable_at(key: &str) -> Result<bool, String> {
    reg::delete(key, RUN_VALUE)
}

#[cfg(windows)]
fn current_at(key: &str) -> Result<Option<String>, String> {
    reg::get(key, RUN_VALUE)
}

#[cfg(not(windows))]
fn enable_at(_key: &str, _exe: &Path, _port: u16) -> Result<String, String> {
    Err("autostart is Windows-only for now; start `belay router serve --background` from your login session".into())
}

#[cfg(not(windows))]
fn disable_at(_key: &str) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(windows))]
fn current_at(_key: &str) -> Result<Option<String>, String> {
    Ok(None)
}

/// Minimal per-user (HKEY_CURRENT_USER) string values.
#[cfg(windows)]
mod reg {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY_CURRENT_USER, REG_SZ, RRF_RT_REG_SZ,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    pub fn set(key: &str, name: &str, data: &str) -> Result<(), String> {
        let (k, n, d) = (wide(key), wide(name), wide(data));
        // SAFETY: all pointers are to NUL-terminated buffers that outlive the
        // call; the size is the data's length in bytes including the NUL.
        let rc = unsafe {
            RegSetKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr(), REG_SZ, d.as_ptr().cast(), (d.len() * 2) as u32)
        };
        if rc == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(format!("cannot write HKCU\\{key}\\{name} (error {rc})"))
        }
    }

    pub fn get(key: &str, name: &str) -> Result<Option<String>, String> {
        let (k, n) = (wide(key), wide(name));
        let mut len: u32 = 0;
        // SAFETY: a size query (null data pointer) with valid NUL-terminated names.
        let rc = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), std::ptr::null_mut(), &mut len)
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read HKCU\\{key}\\{name} (error {rc})"));
        }
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `len` bytes, as the call is told.
        let rc = unsafe {
            RegGetValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len)
        };
        if rc != ERROR_SUCCESS {
            return Err(format!("cannot read HKCU\\{key}\\{name} (error {rc})"));
        }
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Ok(Some(String::from_utf16_lossy(&buf[..end])))
    }

    /// Returns whether the value existed.
    pub fn delete(key: &str, name: &str) -> Result<bool, String> {
        let (k, n) = (wide(key), wide(name));
        // SAFETY: valid NUL-terminated names.
        let rc = unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, k.as_ptr(), n.as_ptr()) };
        match rc {
            ERROR_SUCCESS => Ok(true),
            ERROR_FILE_NOT_FOUND => Ok(false),
            e => Err(format!("cannot remove HKCU\\{key}\\{name} (error {e})")),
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
