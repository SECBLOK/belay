//! `belay router supervise`: keep a router running on a port, and start it again when it dies.
//!
//! The start entry for every account (`router protect enable`) runs this at sign-in instead
//! of a bare `serve --background`: routing that only an administrator can turn off must not
//! stay down because the router crashed once. The supervisor and the router it starts run as
//! the signed-in account, never elevated.
//!
//! It is a loop around one question, "does anything listen on the port?":
//!
//! * no: start `router serve --port <port>` as a child, wait for it to exit, wait a little
//!   (longer after each quick exit, up to a minute; a run of a minute or more resets that),
//!   and ask again;
//! * yes, and it is not our child: a router someone started by hand, another account's, or
//!   another program. Leave it alone and ask again in a few seconds, so the port is taken
//!   over when it is free.
//!
//! One supervisor per account: a second one finds the lock held and exits.

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

/// How long to wait before the first restart, and the most to wait.
const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_DELAY: Duration = Duration::from_secs(60);
/// A router that ran this long was healthy: the next restart is quick again.
const HEALTHY: Duration = Duration::from_secs(60);
/// How often to look again while something else has the port.
const POLL: Duration = Duration::from_secs(5);

/// How long to wait before the next start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backoff {
    next: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff { next: FIRST_DELAY }
    }
}

impl Backoff {
    /// The wait after a router that ran for `ran` exited.
    pub fn after_exit(&mut self, ran: Duration) -> Duration {
        if ran >= HEALTHY {
            self.next = FIRST_DELAY;
        }
        let wait = self.next;
        self.next = (self.next * 2).min(MAX_DELAY);
        wait
    }
}

/// What the loop needs from the machine, so a test can stand in for it.
pub trait Host {
    /// Whether anything listens on the port.
    fn listening(&mut self) -> bool;
    /// Start the router and wait for it to exit. Returns how long it ran; `Err` when it could
    /// not be started.
    fn run_router(&mut self) -> Result<Duration, String>;
    /// Wait. Returns `false` when the supervisor should stop instead.
    fn wait(&mut self, time: Duration) -> bool;
    fn log(&mut self, line: &str);
}

/// The loop. Returns when [`Host::wait`] says to stop.
pub fn supervise(host: &mut dyn Host) {
    let mut backoff = Backoff::default();
    loop {
        if host.listening() {
            if !host.wait(POLL) {
                return;
            }
            continue;
        }
        let ran = match host.run_router() {
            Ok(ran) => {
                host.log(&format!("the router exited after {}s", ran.as_secs()));
                ran
            }
            Err(e) => {
                host.log(&format!("the router could not be started: {e}"));
                Duration::ZERO
            }
        };
        let wait = backoff.after_exit(ran);
        host.log(&format!("starting it again in {}s", wait.as_secs()));
        if !host.wait(wait) {
            return;
        }
    }
}

/// The real machine: `router serve` as a child of this program, logging to the router's log.
struct Process {
    port: u16,
    log: std::path::PathBuf,
}

impl Process {
    fn log_file(&self) -> std::io::Result<std::fs::File> {
        crate::router_autostart::open_log(&self.log)
    }
}

impl Host for Process {
    fn listening(&mut self) -> bool {
        crate::router_autostart::listening(self.port)
    }

    fn run_router(&mut self) -> Result<Duration, String> {
        let exe = std::env::current_exe().map_err(|e| format!("cannot find this program's path: {e}"))?;
        let (out, err) = self.log_file().and_then(|f| Ok((f.try_clone()?, f))).map_err(|e| format!("cannot open {}: {e}", self.log.display()))?;
        let mut cmd = std::process::Command::new(&exe);
        cmd.args(["router", "serve", "--port", &self.port.to_string()]).stdin(std::process::Stdio::null()).stdout(out).stderr(err);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let started = Instant::now();
        let mut child = cmd.spawn().map_err(|e| format!("cannot start {}: {e}", exe.display()))?;
        let _ = child.wait();
        Ok(started.elapsed())
    }

    fn wait(&mut self, time: Duration) -> bool {
        std::thread::sleep(time);
        true
    }

    fn log(&mut self, line: &str) {
        use std::io::Write;
        if let Ok(mut f) = self.log_file() {
            let _ = writeln!(f, "belay router supervisor: {line}");
        }
    }
}

/// Why the supervisor's lock was not taken.
#[derive(Debug)]
enum NoLock {
    /// Another supervisor for this account and port holds it.
    Held,
    /// The lock file could not be opened for another reason (the folder cannot be written).
    Failed(String),
}

/// Hold the supervisor's lock for this account and port. Windows only (the file is opened
/// without sharing); elsewhere there is no start entry that could start a second one.
fn lock(user_belay_dir: &Path, port: u16) -> Result<std::fs::File, NoLock> {
    let _ = std::fs::create_dir_all(user_belay_dir);
    let path = user_belay_dir.join(format!("router-supervisor-{port}.lock"));
    let mut open = std::fs::OpenOptions::new();
    open.create(true).truncate(false).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        open.share_mode(0);
    }
    // 32: ERROR_SHARING_VIOLATION, the file is open in another process.
    open.open(&path).map_err(|e| if cfg!(windows) && e.raw_os_error() == Some(32) { NoLock::Held } else { NoLock::Failed(format!("cannot open {}: {e}", path.display())) })
}

/// `router supervise --port <port>`: run the loop in this process until it is ended.
pub fn run(port: u16, user_belay_dir: &Path) -> ExitCode {
    let _lock = match lock(user_belay_dir, port) {
        Ok(file) => file,
        Err(NoLock::Held) => {
            println!("belay router: a supervisor for port {port} is already running for this account");
            return ExitCode::SUCCESS;
        }
        Err(NoLock::Failed(e)) => {
            eprintln!("belay router: the supervisor was not started: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut host = Process { port, log: crate::router_autostart::log_path(user_belay_dir) };
    host.log(&format!("keeping a router running on 127.0.0.1:{port}"));
    supervise(&mut host);
    ExitCode::SUCCESS
}

/// `router supervise --background`: start the supervisor as a separate process with no
/// window and return. With `wait`, wait until a router listens (or say why it does not).
pub fn run_in_background(port: u16, wait: bool, user_belay_dir: &Path) -> ExitCode {
    let args = ["router", "supervise", "--port", &port.to_string()].map(std::ffi::OsString::from).to_vec();
    crate::router_autostart::start_in_background(port, args, wait, false, user_belay_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A script of what the machine does: for each look at the port, whether something
    /// listens; for each start, how long the router runs (`None`: it cannot be started).
    #[derive(Default)]
    struct Script {
        listening: Vec<bool>,
        runs: Vec<Option<u64>>,
        waits: Vec<u64>,
        starts: usize,
        log: Vec<String>,
        /// Stop after this many waits.
        stop_after: usize,
    }

    impl Host for Script {
        fn listening(&mut self) -> bool {
            if self.listening.is_empty() {
                false
            } else {
                self.listening.remove(0)
            }
        }
        fn run_router(&mut self) -> Result<Duration, String> {
            self.starts += 1;
            match self.runs.remove(0) {
                Some(secs) => Ok(Duration::from_secs(secs)),
                None => Err("no such program".into()),
            }
        }
        fn wait(&mut self, time: Duration) -> bool {
            self.waits.push(time.as_secs());
            self.waits.len() < self.stop_after
        }
        fn log(&mut self, line: &str) {
            self.log.push(line.to_string());
        }
    }

    #[test]
    fn a_router_that_dies_is_started_again_with_a_growing_wait() {
        let mut s = Script { runs: vec![Some(2), Some(0), None, Some(3), Some(1), Some(1), Some(1), Some(1)], stop_after: 8, ..Script::default() };
        supervise(&mut s);
        assert_eq!(s.starts, 8);
        assert_eq!(s.waits, vec![1, 2, 4, 8, 16, 32, 60, 60], "doubling, and never more than a minute");
        assert!(s.log.iter().any(|l| l.contains("could not be started: no such program")), "{:?}", s.log);
    }

    #[test]
    fn a_router_that_ran_well_is_restarted_quickly() {
        let mut s = Script { runs: vec![Some(1), Some(1), Some(3600), Some(1)], stop_after: 4, ..Script::default() };
        supervise(&mut s);
        assert_eq!(s.waits, vec![1, 2, 1, 2], "an hour of running resets the wait");
        let mut b = Backoff::default();
        assert_eq!(b.after_exit(HEALTHY), FIRST_DELAY);
    }

    /// A router someone else started holds the port: it is left alone, and the port is taken
    /// over when it is free.
    #[test]
    fn a_port_something_else_serves_is_left_alone_until_it_is_free() {
        let mut s = Script { listening: vec![true, true, false], runs: vec![Some(5)], stop_after: 3, ..Script::default() };
        supervise(&mut s);
        assert_eq!(s.waits, vec![5, 5, 1], "two looks while it was taken, then our router ran and exited");
        assert_eq!(s.starts, 1);
    }

    #[test]
    fn only_one_supervisor_per_account_and_port() {
        let dir = tempfile::tempdir().unwrap();
        let first = lock(dir.path(), 8788);
        assert!(first.is_ok());
        if cfg!(windows) {
            assert!(matches!(lock(dir.path(), 8788), Err(NoLock::Held)), "the second finds the lock held");
        }
        assert!(lock(dir.path(), 9001).is_ok(), "another port is another supervisor");
        drop(first);
        assert!(lock(dir.path(), 8788).is_ok());
    }

    /// A lock file that cannot be opened is an error, not "already running".
    #[test]
    fn a_lock_that_cannot_be_opened_is_not_taken_for_a_running_supervisor() {
        let dir = tempfile::tempdir().unwrap();
        // A folder where the lock file belongs.
        std::fs::create_dir_all(dir.path().join("router-supervisor-8788.lock")).unwrap();
        assert!(matches!(lock(dir.path(), 8788), Err(NoLock::Failed(e)) if e.contains("router-supervisor-8788.lock")));
    }
}
