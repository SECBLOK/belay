//! Windows Service Control Manager (SCM) integration for the unified
//! `belay` binary — the structural analogue of the Linux `systemd_unit` /
//! macOS `launchd_plist` boot-start path.
//!
//! Two halves, both Windows-only:
//!   * Task 3 (this commit): the runtime `service_dispatcher` entered from the
//!     `daemon --scm` arm. `service_dispatcher::start` takes over the main
//!     thread and calls `service_main` on a worker; `service_main` reports
//!     `Running` FAST, runs the daemon until an SCM Stop, then reports
//!     `Stopped`.
//!   * Task 4: `register_service` / `deregister_service` (install/uninstall).
//!
//! Whole-file `#![cfg(windows)]` so it compiles only on Windows targets; the
//! Unix builds never see `windows-service`.
#![cfg(windows)]

use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use windows_service::define_windows_service;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// SCM service name. Matches the Phase 0 `windows_service_spec()` name and the
/// future machine-wide pipe identity (`\\.\pipe\Belay`, Phase 4).
pub const SERVICE_NAME: &str = "Belay";
/// User-facing name shown in `services.msc` / `sc query`.
const DISPLAY_NAME: &str = "Belay resident core";

/// Convert a `windows_service::Error` into `std::io::Error`, **preserving** the
/// underlying Win32 code (`raw_os_error()`) when the error came from a winapi
/// call. Callers branch on that code (1063 console-fallback, 5 ACCESS_DENIED),
/// so we must not flatten it through `io::Error::other` (which drops the code).
pub fn to_io(e: windows_service::Error) -> std::io::Error {
    match e {
        windows_service::Error::Winapi(io) => io,
        other => std::io::Error::other(other),
    }
}

/// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` (1063): `service_dispatcher::start`
/// returns this when the process was launched from a console rather than by the
/// SCM. The `daemon --scm` arm treats it as "not under SCM → run console mode".
pub fn is_scm_not_connected_1063(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(1063)
}

/// `ERROR_ACCESS_DENIED` (5): `create_service` / failure-action updates require
/// Administrator. The installer maps this to a "re-run as Administrator" hint
/// (the Windows analogue of Unix "re-run with sudo"). We do NOT self-elevate.
pub fn is_access_denied(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(5)
}

/// `ERROR_SERVICE_DOES_NOT_EXIST` (1060): used to make `deregister_service`
/// idempotent — uninstalling an already-absent service succeeds silently
/// rather than erroring (a repeated `--uninstall`, or one run from a
/// provisioning script that doesn't track prior install state).
fn is_not_found(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(1060)
}

/// `ERROR_SERVICE_EXISTS` (1073): `create_service` on an upgrade or a repeated
/// install. `register_service` then updates the existing service instead.
fn is_already_registered(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(1073)
}

/// `ERROR_SERVICE_ALREADY_RUNNING` (1056): starting a service that runs is
/// not a failure for an install that wants it running.
fn is_already_running(e: &std::io::Error) -> bool {
    e.raw_os_error() == Some(1056)
}

define_windows_service!(ffi_service_main, service_main);

/// SCM entrypoint (runs on a dispatcher worker thread). The launch arguments
/// (`daemon --scm`) arrive via `std::env::args` and were already consumed by
/// clap before we got here — `_args` (the SCM's own argv) is intentionally
/// unused.
fn service_main(_args: Vec<OsString>) {
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = Arc::clone(&shutdown);

    let event_handler = move |control| match control {
        // Mandatory: the SCM health probe. Must return NoError.
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        // Stop / machine shutdown: signal the daemon and unblock its accept().
        ServiceControl::Stop | ServiceControl::Shutdown => {
            sd.store(true, Ordering::SeqCst);
            // The flag alone does not wake the blocked accept(); poke the pipe
            // with a throwaway self-connection so `serve_mode_with_shutdown`
            // rechecks the flag and returns. Connect to the exact address the
            // daemon bound — `paths::socket_path()` (Phase 4), the single source
            // of truth for the control-pipe address.
            let _ = belay_transport::connect(&belayd::paths::socket_path());
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    };

    let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
        Ok(h) => h,
        // No handle ⇒ nothing to report Stopped to; the process will exit.
        Err(_) => return,
    };

    let running = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    // Report Running FAST — BEFORE the slow daemon startup (integrity check,
    // eBPF, pipe bind) — or the SCM's ~30 s start timeout force-kills us.
    let _ = status_handle.set_service_status(running.clone());

    // Under the SCM there is no console, so the daemon's eprintln!/println!
    // diagnostics would write to an invalid STD_ERROR handle and PANIC ("failed
    // printing to stderr"). Redirect both std streams to a log file BEFORE the
    // daemon starts.
    redirect_std_to_log();

    // Machine-wide routing (`belay router protect enable`, run by the installer) is armed by
    // this service: see [`keep_routing_armed`].
    let arming = keep_routing_armed(Arc::clone(&shutdown));

    // Blocks until the Stop handler sets `shutdown` and wakes the accept loop.
    belayd::app::run_daemon_with_shutdown(shutdown);
    if let Some(arming) = arming {
        let _ = arming.join();
    }

    let stopped = ServiceStatus {
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        ..running
    };
    let _ = status_handle.set_service_status(stopped);
}

/// The router program installed next to the service's own, if it is there.
fn router_program(service_exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let program = service_exe.parent()?.join("belay-router.exe");
    program.is_file().then_some(program)
}

/// How long to wait before starting the arming process again after it exited.
const ARMING_RESTART: Duration = Duration::from_secs(30);

/// Keep `belay-router.exe router protect reconcile --watch` running while the service runs.
///
/// The installer turns machine-wide routing on while no router runs yet (the router runs as
/// the signed-in account, the installer does not), so it writes Claude Code's managed
/// settings in a form that cannot stop a prompt. Making them binding takes a write only an
/// administrator or this service can do, and it must happen only once the router answers.
/// That process looks every few seconds and arms then; it never disarms and it starts
/// nothing. It is ended with the service, and started again if it exits.
///
/// `None` when no router program is installed next to this one.
fn keep_routing_armed(shutdown: Arc<AtomicBool>) -> Option<std::thread::JoinHandle<()>> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let program = router_program(&std::env::current_exe().ok()?)?;
    Some(std::thread::spawn(move || {
        let mut child: Option<std::process::Child> = None;
        let mut not_before = std::time::Instant::now();
        while !shutdown.load(Ordering::SeqCst) {
            let running = child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)));
            if !running && std::time::Instant::now() >= not_before {
                child = Command::new(&program)
                    .args(["router", "protect", "reconcile", "--watch"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .ok();
                not_before = std::time::Instant::now() + ARMING_RESTART;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if let Some(mut c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }))
}

/// Point the process's STD_ERROR and STD_OUTPUT handles at
/// `%PROGRAMDATA%\Belay\logs\daemon.log` so the daemon's `eprintln!` /
/// `println!` diagnostics land in a file instead of panicking on the invalid
/// console handle a Windows service has. Best-effort: any failure leaves the
/// (broken-but-inert) default handles in place; we never fail the service.
fn redirect_std_to_log() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::Console::{
        SetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    let dir = belayd::paths::logs_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("daemon.log"))
    {
        Ok(f) => f,
        Err(_) => return,
    };
    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is a valid, open file handle. We `forget` `file` below so
    // the OS handle stays open for the whole process lifetime (the std streams
    // now reference it); SetStdHandle just swaps the process std handles.
    unsafe {
        SetStdHandle(STD_ERROR_HANDLE, handle);
        SetStdHandle(STD_OUTPUT_HANDLE, handle);
    }
    std::mem::forget(file);
}

/// Enter the SCM `service_dispatcher`. Blocks for the service lifetime and
/// returns `Ok(())` after a clean stop. When launched interactively (not by the
/// SCM) it returns `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT` (1063); the caller
/// uses [`is_scm_not_connected_1063`] to fall back to console mode.
pub fn run_dispatch() -> std::io::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(to_io)
}

/// Register `<exe> daemon --scm` as an auto-start LocalSystem SCM service — the
/// structural analogue of writing + `systemctl enable`ing the systemd unit.
///
/// * **LocalSystem** (`account_name: None`): machine-wide, survives logoff, no
///   stored user credential (better EDR posture; a stored password breaks on
///   password change). `NT AUTHORITY\SYSTEM` is the fail-closed identity.
/// * **AutoStart**: boot-start (the `WantedBy=multi-user.target` / launchd
///   `RunAtLoad` analogue).
/// * **Failure actions** (`Restart`, 2 s delay, 60 s reset window) + restart on
///   non-crash exits: the systemd `Restart=on-failure` / launchd `KeepAlive`
///   analogue.
///
/// An existing service (an upgrade, or a repeated install) is updated in
/// place to this configuration rather than failing with
/// `ERROR_SERVICE_EXISTS`. The installer stops the service before it replaces
/// the files, so an upgrade must start it again here: before this, the
/// create failed and the service stayed stopped after every upgrade.
///
/// Needs Administrator; on `ERROR_ACCESS_DENIED` the caller prints a
/// "re-run as Administrator" hint. `start_now` mirrors `--enable`; starting a
/// service that already runs is not an error.
pub fn register_service(exe: &std::path::Path, start_now: bool) -> std::io::Result<()> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(to_io)?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.to_path_buf(),
        // The SCM launches the service with this argv; `--scm` selects the
        // dispatcher path (see the `Cmd::Daemon` arm).
        launch_arguments: vec![OsString::from("daemon"), OsString::from("--scm")],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::START;
    let service = match manager.create_service(&info, access).map_err(to_io) {
        Ok(service) => service,
        Err(e) if is_already_registered(&e) => {
            let service = manager.open_service(SERVICE_NAME, access).map_err(to_io)?;
            service.change_config(&info).map_err(to_io)?;
            service
        }
        Err(e) => return Err(e),
    };

    // Best-effort keep-alive: restart 2 s after a failure, reset the failure
    // count after 60 s of health. Also restart on clean-but-unexpected exits.
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![ServiceAction {
            action_type: ServiceActionType::Restart,
            delay: Duration::from_secs(2),
        }]),
    });
    let _ = service.set_failure_actions_on_non_crash_failures(true);

    if start_now {
        match service.start::<&std::ffi::OsStr>(&[]).map_err(to_io) {
            Ok(()) => {}
            Err(e) if is_already_running(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Uninstall: open the service with `DELETE` and remove it. Used by
/// `install-service --uninstall`. Needs Administrator. Idempotent: uninstalling
/// an already-absent service is a silent success (see [`is_not_found`]).
pub fn deregister_service() -> std::io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(to_io)?;
    let service = match manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::DELETE | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(to_io)
    {
        Ok(s) => s,
        Err(e) if is_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };

    // `delete()` (Win32 `DeleteService`) only MARKS a still-running service for
    // deletion — the SCM keeps the entry (and the process keeps running, so its
    // binary stays locked) until the service actually stops. Stop it first so
    // `--uninstall` leaves nothing behind for the operator to clean up by hand.
    //
    // Always attempt stop() rather than gating it on a prior query_status()
    // check: that would be a TOCTOU (the service could stop on its own, or
    // already be mid-stop, between the check and the call). Instead just
    // swallow the two expected non-error outcomes: 1061
    // (ERROR_SERVICE_CANNOT_ACCEPT_CTRL — a stop is already in flight, e.g. a
    // scripted `sc stop` immediately followed by `--uninstall`, or the
    // register-time failure-action restart loop overlapping an uninstall) and
    // 1062 (ERROR_SERVICE_NOT_ACTIVE — already stopped). Either way, the poll
    // below still runs and returns immediately once the state is Stopped.
    match service.stop().map_err(to_io) {
        Ok(_) => {}
        Err(e) if matches!(e.raw_os_error(), Some(1061) | Some(1062)) => {}
        Err(e) => return Err(e),
    }
    // Poll for the STOPPED transition; bounded so a hung stop can't wedge the
    // CLI. 5 s at 250 ms matches the polling style already used by
    // `run_install_service`'s socket wait.
    for _ in 0..20 {
        if service.query_status().map_err(to_io)?.current_state == ServiceState::Stopped {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }

    service.delete().map_err(to_io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(code: i32) -> std::io::Error {
        std::io::Error::from_raw_os_error(code)
    }

    #[test]
    fn an_existing_service_is_updated_and_a_running_one_is_not_an_error() {
        assert!(is_already_registered(&os(1073)));
        assert!(is_already_running(&os(1056)));
        for other in [5, 1060, 1062] {
            assert!(!is_already_registered(&os(other)), "{other}");
            assert!(!is_already_running(&os(other)), "{other}");
        }
        // A winapi error keeps its code through to_io, which these checks rely on.
        let wrapped = to_io(windows_service::Error::Winapi(os(1073)));
        assert!(is_already_registered(&wrapped));
    }

    /// The arming process is the router program next to the service's own, and nothing is
    /// started when that program is not installed.
    #[test]
    fn the_router_program_is_looked_for_next_to_the_service() {
        let dir = std::env::temp_dir().join(format!("belay-service-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let service = dir.join("belay.exe");
        assert_eq!(router_program(&service), None);
        std::fs::write(dir.join("belay-router.exe"), b"").unwrap();
        assert_eq!(router_program(&service), Some(dir.join("belay-router.exe")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
