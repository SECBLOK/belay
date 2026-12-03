//! `belay router protect …`, `router recover` and `router start`: machine-wide routing from
//! the command line. The rules are in `belay_router::machine`; this module is the machine
//! they run against (Windows: three places under `HKEY_LOCAL_MACHINE`), the commands, and
//! the tidy-up of an account's own copy of what the machine now sets.
//!
//! The commands that change the machine need administrator rights and never ask for them:
//! run without, they change nothing and say which command to run in an elevated terminal. The
//! desktop app runs the same commands behind the Windows elevation prompt.

use std::path::Path;
use std::process::ExitCode;

use belay_router::install::{self, HookRouter};
use belay_router::machine::{self, Arming, Desired, DropIn, Enable, Machine, Outcome, Switch, NEEDS_ADMIN};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum ProtectAction {
    /// Turn routing on for every account on this machine: Claude Code's API address and
    /// Belay's hooks are set in Claude Code's managed settings, and the router starts at
    /// sign-in. Needs administrator rights. The settings are armed (fail closed) only while a
    /// router is known to be there; until then nothing in them can stop a prompt.
    Enable {
        /// The port the router listens on (default: the port already set, else 8788).
        #[arg(long)]
        port: Option<u16>,
        /// What the installer runs: turn routing on unless an administrator turned it off
        /// before, and keep an earlier port.
        #[arg(long)]
        default: bool,
    },
    /// Turn machine-wide routing off: remove Belay's managed settings file and the start
    /// entry. Needs administrator rights. An upgrade leaves it off.
    Disable {
        /// Also forget that it was turned off (what the uninstaller runs).
        #[arg(long)]
        purge: bool,
    },
    /// Show the switch, the managed settings file, the start entry and what is wrong, if
    /// anything. Read-only; works without Claude running.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Arm routing when the router is there (what the Belay service runs). Never disarms.
    Reconcile {
        /// Keep running and look again every few seconds.
        #[arg(long)]
        watch: bool,
    },
}

/// Where the switch is stored, below the machine's registry root.
#[cfg_attr(not(windows), allow(dead_code))] // the machine's registry is Windows'
const STATE_KEY: &str = r"SOFTWARE\Belay\Router";
#[cfg_attr(not(windows), allow(dead_code))] // the machine's registry is Windows'
const SWITCH_VALUE: &str = "Switch";
#[cfg_attr(not(windows), allow(dead_code))] // the machine's registry is Windows'
const PORT_VALUE: &str = "Port";
/// How often `protect reconcile --watch` looks.
const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(15);

/// String values under one registry root, so the tests run against a map.
#[cfg_attr(not(windows), allow(dead_code))] // the machine's registry is Windows'
pub trait Store {
    fn get(&self, key: &str, name: &str) -> Result<Option<String>, String>;
    fn set(&mut self, key: &str, name: &str, data: &str) -> Result<(), String>;
    /// Returns whether the value was there.
    fn delete(&mut self, key: &str, name: &str) -> Result<bool, String>;
    /// Remove `key` if it holds nothing any more.
    fn delete_key_if_empty(&mut self, key: &str);
}

/// [`Machine`] over a [`Store`]: the switch under [`STATE_KEY`], the start entry in the `Run`
/// key, and Claude Code's own policy value as the source that outranks the managed folder.
#[cfg_attr(not(windows), allow(dead_code))] // the machine's registry is Windows'
pub struct RegMachine<S: Store>(pub S);

impl<S: Store> Machine for RegMachine<S> {
    fn desired(&self) -> Result<Option<Desired>, String> {
        let Some(text) = self.0.get(STATE_KEY, SWITCH_VALUE)? else {
            return Ok(None);
        };
        let switch = Switch::parse(&text).ok_or_else(|| format!("the switch for machine-wide routing ({STATE_KEY}\\{SWITCH_VALUE}) holds \"{text}\", which is not on, paused or off"))?;
        let port = match self.0.get(STATE_KEY, PORT_VALUE)? {
            None => belay_router::DEFAULT_PORT,
            Some(p) => p.trim().parse().map_err(|_| format!("the port for machine-wide routing ({STATE_KEY}\\{PORT_VALUE}) holds \"{p}\", which is not a port"))?,
        };
        Ok(Some(Desired { switch, port }))
    }

    fn set_desired(&mut self, desired: Desired) -> Result<(), String> {
        // The port first: a switch that is on always has its port next to it.
        self.0.set(STATE_KEY, PORT_VALUE, &desired.port.to_string())?;
        self.0.set(STATE_KEY, SWITCH_VALUE, desired.switch.as_str())
    }

    fn clear_desired(&mut self) -> Result<(), String> {
        self.0.delete(STATE_KEY, SWITCH_VALUE)?;
        self.0.delete(STATE_KEY, PORT_VALUE)?;
        self.0.delete_key_if_empty(STATE_KEY);
        Ok(())
    }

    fn start_entry(&self) -> Result<Option<String>, String> {
        self.0.get(crate::router_autostart::RUN_KEY, crate::router_autostart::RUN_VALUE)
    }

    fn set_start_entry(&mut self, command: &str) -> Result<(), String> {
        self.0.set(crate::router_autostart::RUN_KEY, crate::router_autostart::RUN_VALUE, command)
    }

    fn remove_start_entry(&mut self) -> Result<bool, String> {
        self.0.delete(crate::router_autostart::RUN_KEY, crate::router_autostart::RUN_VALUE)
    }

    fn outranking_policy(&self) -> Result<Option<String>, String> {
        let set = self.0.get(crate::hook_health::POLICY_KEY, crate::hook_health::POLICY_VALUE)?.is_some_and(|v| !v.trim().is_empty());
        Ok(set.then(|| format!(r"the policy key HKLM\{}", crate::hook_health::POLICY_KEY)))
    }
}

/// `HKEY_LOCAL_MACHINE`.
#[cfg(windows)]
pub struct Hklm;

#[cfg(windows)]
impl Store for Hklm {
    fn get(&self, key: &str, name: &str) -> Result<Option<String>, String> {
        crate::router_autostart::reg::get_machine(key, name)
    }
    fn set(&mut self, key: &str, name: &str, data: &str) -> Result<(), String> {
        crate::router_autostart::reg::set_machine(key, name, data)
    }
    fn delete(&mut self, key: &str, name: &str) -> Result<bool, String> {
        crate::router_autostart::reg::delete_machine(key, name)
    }
    fn delete_key_if_empty(&mut self, key: &str) {
        crate::router_autostart::reg::delete_machine_key_if_empty(key);
    }
}

/// This machine, where machine-wide routing is supported.
#[cfg(windows)]
pub fn this_machine() -> Option<Box<dyn Machine>> {
    Some(Box::new(RegMachine(Hklm)))
}

#[cfg(not(windows))]
pub fn this_machine() -> Option<Box<dyn Machine>> {
    None
}

const WINDOWS_ONLY: &str = "machine-wide routing is set up on Windows only in this release. On this platform, \
     `belay router install --agent claude-code` (and `--hooks`) route this account, and nothing stops the account from undoing it.";

/// What `router status` says about machine-wide routing. `None`: not supported here.
pub fn report() -> Option<machine::Report> {
    let m = this_machine()?;
    Some(machine::report(m.as_ref(), &machine::managed_dir(), &crate::hook_health::router))
}

/// The port machine-wide routing is set for, when it is on or paused.
pub fn machine_port() -> Option<u16> {
    let d = this_machine()?.desired().ok()??;
    (d.switch != Switch::Off).then_some(d.port)
}

/// An API address for Claude Code that Belay did not set, as far as this account shows one:
/// in its own settings, or exported in its environment. Machine-wide routing sets the address
/// in managed settings, which wins over both, and the router sends requests on to Anthropic,
/// not to that gateway.
pub fn other_gateway(settings: Option<&Path>, exported: Option<String>, port: u16) -> Option<String> {
    let in_settings = settings.and_then(|p| install::claude_code_routing(p).ok()).and_then(|r| r.other_base_url);
    let ours = install::anthropic_base_url(port);
    let exported = exported.map(|v| v.trim().to_string()).filter(|v| !v.is_empty() && v.trim_end_matches('/') != ours.trim_end_matches('/'));
    in_settings.or(exported)
}

fn this_accounts_other_gateway(port: u16) -> Option<String> {
    let settings = install::claude_settings_path().ok();
    other_gateway(settings.as_deref(), std::env::var("ANTHROPIC_BASE_URL").ok(), port)
}

/// Print an error; for missing rights, with the command to run elevated.
fn fail(e: &str, command: &str) -> ExitCode {
    eprintln!("belay router: {e}");
    if e.starts_with(NEEDS_ADMIN) {
        eprintln!("  nothing was changed. Open a terminal with \"Run as administrator\" and run: {command}");
        eprintln!("  (in the Belay app the same switch asks for administrator rights itself)");
    }
    ExitCode::FAILURE
}

fn print_outcome(head: &str, out: &Outcome, managed: &Path) {
    println!("{head}");
    let file = machine::drop_in_path(managed);
    match &out.drop_in {
        DropIn::Armed { port } => println!(
            "  {}: armed. Claude Code is routed to 127.0.0.1:{port} for every account, and the hooks stop prompts and tools while the router is down.",
            file.display()
        ),
        DropIn::Pending { port } => println!(
            "  {}: written, not armed (port {port}). Until a router is there, Claude Code is not routed and the hooks let everything through.",
            file.display()
        ),
        DropIn::Absent => println!("  {}: not there", file.display()),
        DropIn::Damaged { why } => println!("  {}: not what Belay writes ({why})", file.display()),
    }
    for n in &out.notes {
        println!("  {n}");
    }
}

pub fn run(action: ProtectAction) -> ExitCode {
    let managed = machine::managed_dir();
    match action {
        ProtectAction::Status { json } => {
            let Some(r) = report() else {
                if json {
                    println!("{}", serde_json::json!({ "supported": false }));
                } else {
                    println!("{WINDOWS_ONLY}");
                }
                return ExitCode::SUCCESS;
            };
            if json {
                println!("{}", r.json(true));
            } else {
                for line in r.lines() {
                    println!("{line}");
                }
            }
            ExitCode::SUCCESS
        }
        ProtectAction::Enable { port, default } => {
            let Some(mut m) = this_machine() else {
                eprintln!("belay router: {WINDOWS_ONLY}");
                return ExitCode::FAILURE;
            };
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("belay router: cannot find this program's path: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let earlier = m.desired().ok().flatten().map(|d| d.port);
            let port = port.or(earlier).unwrap_or(belay_router::DEFAULT_PORT);
            // Claude Code here already goes through another gateway. The installer's default
            // must not take that over on a machine where routing was never turned on: the
            // router would send those requests to Anthropic instead. An administrator who
            // asks for it by name gets it, with the warning.
            if let Some(other) = this_accounts_other_gateway(port) {
                if default && earlier.is_none() {
                    println!("machine-wide routing: not turned on. Claude Code on this account sends its requests to {other}, which Belay did not set.");
                    println!("  `belay router protect enable`, run as administrator, turns it on anyway: Claude Code then goes through Belay to Anthropic instead.");
                    return ExitCode::SUCCESS;
                }
                println!("WARNING: Claude Code on this account sends its requests to {other}. Machine-wide routing replaces that address for every account.");
            }
            let how = if default { Enable::Default } else { Enable::Explicit };
            // What the call arms for is the port it ends up with: an earlier port wins under --default.
            let probe = if default { earlier.unwrap_or(port) } else { port };
            let router = crate::hook_health::router(probe);
            match machine::enable(m.as_mut(), &managed, &exe, port, &router, how) {
                Ok(out) => {
                    let head = match out.switch {
                        Some(Switch::On) => "machine-wide routing: on. Turning it off needs an administrator.",
                        Some(Switch::Paused) => "machine-wide routing: paused",
                        _ => "machine-wide routing: off",
                    };
                    print_outcome(head, &out, &managed);
                    if out.switch == Some(Switch::On) && matches!(out.drop_in, DropIn::Pending { .. }) {
                        println!(
                            "  `belay router start` (no administrator rights; not from this elevated terminal) starts the router now, \
                             and it starts at every sign-in. The Belay service arms routing within a minute of the router answering."
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e, "belay router protect enable"),
            }
        }
        ProtectAction::Disable { purge } => {
            let Some(mut m) = this_machine() else {
                eprintln!("belay router: {WINDOWS_ONLY}");
                return ExitCode::FAILURE;
            };
            match machine::disable(m.as_mut(), &managed, purge) {
                Ok(out) => {
                    print_outcome(if out.changed { "machine-wide routing: off" } else { "machine-wide routing: was already off" }, &out, &managed);
                    println!("  a router that is running keeps running; an account's own settings (`belay router install`) are not touched");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e, "belay router protect disable"),
            }
        }
        ProtectAction::Reconcile { watch } => {
            let Some(m) = this_machine() else {
                return ExitCode::SUCCESS;
            };
            loop {
                match reconcile(m.as_ref(), &managed, &crate::hook_health::router) {
                    Ok(Some(line)) => println!("belay router: {line}"),
                    Ok(None) => {}
                    Err(e) => eprintln!("belay router: {e}"),
                }
                if !watch {
                    return ExitCode::SUCCESS;
                }
                std::thread::sleep(WATCH_EVERY);
            }
        }
    }
}

/// One run of `protect reconcile`: arm when the switch is on, the drop-in is not armed for its
/// port, and the router is there. Asks about the router only then, so a machine at rest is
/// read from the registry and one file and nothing is connected to. Returns a line when
/// something was written.
pub fn reconcile(m: &dyn Machine, managed: &Path, router_of: &dyn Fn(u16) -> HookRouter) -> Result<Option<String>, String> {
    let Some(Desired { switch: Switch::On, port }) = m.desired()? else {
        return Ok(None);
    };
    if machine::read_drop_in(managed)? == (DropIn::Armed { port }) {
        return Ok(None);
    }
    let start_entry = m.start_entry()?.is_some_and(|cmd| crate::router_autostart::command_port(&cmd) == Some(port));
    let router = HookRouter { autostart: start_entry, ..router_of(port) };
    let out = machine::apply(m, managed, &router, Arming::Keep)?;
    Ok(out.changed.then(|| format!("machine-wide routing: {} ({})", out.drop_in.as_str(), machine::drop_in_path(managed).display())))
}

/// `router recover`: the one command for "the router is broken and Claude Code cannot connect".
pub fn recover() -> ExitCode {
    let Some(mut m) = this_machine() else {
        eprintln!("belay router: {WINDOWS_ONLY}");
        eprintln!("  to let Claude Code through here: `belay router uninstall --agent claude-code` and `belay router uninstall --agent claude-code --hooks`");
        return ExitCode::FAILURE;
    };
    let managed = machine::managed_dir();
    match machine::recover(m.as_mut(), &managed) {
        Ok(out) => {
            let head = match out.switch {
                Some(Switch::Paused) => "machine-wide routing: paused. Claude Code connects directly and nothing is inspected until it is turned back on.",
                Some(Switch::Off) => "machine-wide routing: off",
                _ => "machine-wide routing: not set up",
            };
            print_outcome(head, &out, &managed);
            if out.switch == Some(Switch::Paused) {
                println!("  Claude Code reads the change by itself; restart it if it still cannot connect.");
                println!("  `belay router protect enable`, run as administrator, turns routing back on once the router works (`belay router status`).");
            }
            // This account's own settings can hold the same routing, and those are not the machine's.
            if let Ok(settings) = install::claude_settings_path() {
                let routed = install::claude_code_routing(&settings).is_ok_and(|r| r.routed);
                let blocks = install::claude_code_hooks(&settings).is_ok_and(|h| h.blocks());
                if routed || blocks {
                    println!(
                        "  this account's own settings ({}) also point Claude Code at the router: \
                         `belay router uninstall --agent claude-code` and `belay router uninstall --agent claude-code --hooks` remove that (no administrator rights).",
                        settings.display()
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e, "belay router recover"),
    }
}

/// `router start`: start the supervised router for this account now. No rights needed.
pub fn start(port: Option<u16>, user_belay_dir: &Path) -> ExitCode {
    let port = port.or_else(machine_port).unwrap_or(belay_router::DEFAULT_PORT);
    let code = if crate::router_autostart::listening(port) {
        println!("belay router: already running on 127.0.0.1:{port}");
        // Make sure something brings it back when it dies; a second supervisor exits at once.
        crate::supervise::run_in_background(port, false, user_belay_dir)
    } else {
        crate::supervise::run_in_background(port, true, user_belay_dir)
    };
    for line in tidy_this_account(port) {
        println!("  {line}");
    }
    code
}

/// What an account's own files hold that the machine now sets, for [`tidy_account`].
pub struct Account<'a> {
    /// The account's `~/.claude/settings.json`.
    pub settings: &'a Path,
    /// Remove the account's own logon entries for a port; returns their names.
    pub remove_logon_entries: &'a dyn Fn(u16) -> Vec<&'static str>,
}

/// Remove an account's own copy of what the machine sets, once the machine's is armed: the
/// API address and the hooks `router install` wrote into the account's settings for the same
/// port, and its own logon entries for that port. Left in place they do no harm to routing,
/// but every prompt is then inspected once per copy of the hooks, and they outlive an
/// uninstall run from another account. Nothing is touched while the machine's settings are
/// not armed (they would be the only routing left), when a policy outranks them (Claude Code
/// then ignores the machine's hooks), or for another port. Returns a line per removal.
pub fn tidy_account(m: &dyn Machine, managed: &Path, account: &Account) -> Vec<String> {
    let Ok(DropIn::Armed { port }) = machine::read_drop_in(managed) else {
        return Vec::new();
    };
    if !matches!(m.desired(), Ok(Some(Desired { switch: Switch::On, .. }))) || !matches!(m.outranking_policy(), Ok(None)) {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let settings = account.settings;
    let same_address = install::claude_code_routing(settings).is_ok_and(|r| r.routed && r.base_url.as_deref() == Some(install::anthropic_base_url(port).as_str()));
    if same_address {
        match install::uninstall_claude_code(settings) {
            Ok(r) if r.changed => lines.push(format!("{}: this account's own API address for Belay is removed (the machine sets it now)", settings.display())),
            Ok(_) => {}
            Err(e) => lines.push(format!("{}: left as it is ({e})", settings.display())),
        }
    }
    let same_hooks = install::claude_code_hooks(settings).is_ok_and(|h| h.url.is_some() && !h.split && h.port() == Some(port));
    if same_hooks {
        match install::uninstall_claude_code_hooks(settings) {
            Ok(r) if r.changed => lines.push(format!("{}: this account's own copy of Belay's hooks is removed (the machine sets them now)", settings.display())),
            Ok(_) => {}
            Err(e) => lines.push(format!("{}: left as it is ({e})", settings.display())),
        }
    }
    for name in (account.remove_logon_entries)(port) {
        lines.push(format!("this account's own logon entry {name} is removed (the machine's start entry starts the router now)"));
    }
    lines
}

/// [`tidy_account`] for the account this program runs as.
pub fn tidy_this_account(port: u16) -> Vec<String> {
    let (Some(m), Ok(settings)) = (this_machine(), install::claude_settings_path()) else {
        return Vec::new();
    };
    let managed = machine::managed_dir();
    if machine::read_drop_in(&managed).ok().and_then(|d| d.port()) != Some(port) {
        return Vec::new();
    }
    tidy_account(m.as_ref(), &managed, &Account { settings: &settings, remove_logon_entries: &crate::router_autostart::remove_user_entries_for })
}

/// A line for commands that change an account's own routing while the machine's is on: the
/// account's change does not turn routing off.
pub fn still_routed_note() -> Option<String> {
    match report()?.drop_in {
        DropIn::Armed { .. } => Some(
            "machine-wide routing is on, so Claude Code is still routed through Belay: `belay router protect disable`, run as administrator, turns it off".to_string(),
        ),
        DropIn::Pending { .. } => Some(
            "machine-wide routing is on and takes effect once the router answers: `belay router protect disable`, run as administrator, turns it off".to_string(),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    /// A registry root in memory. `read_only` refuses every write the way the real one does
    /// for an account without administrator rights.
    #[derive(Default)]
    struct Mem {
        values: BTreeMap<(String, String), String>,
        read_only: bool,
        removed_keys: Vec<String>,
    }

    impl Mem {
        fn refuse(&self, what: &str) -> Result<(), String> {
            if self.read_only {
                Err(format!("{NEEDS_ADMIN} ({what}: access is denied)"))
            } else {
                Ok(())
            }
        }
    }

    impl Store for Mem {
        fn get(&self, key: &str, name: &str) -> Result<Option<String>, String> {
            Ok(self.values.get(&(key.to_string(), name.to_string())).cloned())
        }
        fn set(&mut self, key: &str, name: &str, data: &str) -> Result<(), String> {
            self.refuse("cannot write")?;
            self.values.insert((key.to_string(), name.to_string()), data.to_string());
            Ok(())
        }
        fn delete(&mut self, key: &str, name: &str) -> Result<bool, String> {
            if !self.values.contains_key(&(key.to_string(), name.to_string())) {
                return Ok(false);
            }
            self.refuse("cannot remove")?;
            Ok(self.values.remove(&(key.to_string(), name.to_string())).is_some())
        }
        fn delete_key_if_empty(&mut self, key: &str) {
            if !self.values.keys().any(|(k, _)| k == key) {
                self.removed_keys.push(key.to_string());
            }
        }
    }

    const RUN: &str = crate::router_autostart::RUN_KEY;
    const THERE: HookRouter = HookRouter { listening: true, answers: true, pid: Some(7), inside_claude: Some(false), autostart: false };
    const GONE: HookRouter = HookRouter { listening: false, answers: false, pid: None, inside_claude: None, autostart: false };

    fn exe() -> PathBuf {
        PathBuf::from(r"E:\Program Files\Belay\belay-router.exe")
    }

    fn value(m: &RegMachine<Mem>, key: &str, name: &str) -> Option<String> {
        m.0.get(key, name).unwrap()
    }

    /// Every write of the machine's state lands in the three places it is read from, and
    /// nowhere else; uninstall leaves none of it behind.
    #[test]
    fn the_switch_the_port_and_the_start_entry_are_stored_and_removed() {
        let managed = tempfile::tempdir().unwrap();
        let mut m = RegMachine(Mem::default());
        assert_eq!(m.desired().unwrap(), None);
        machine::enable(&mut m, managed.path(), &exe(), 9001, &GONE, Enable::Explicit).unwrap();
        assert_eq!(value(&m, STATE_KEY, SWITCH_VALUE).as_deref(), Some("on"));
        assert_eq!(value(&m, STATE_KEY, PORT_VALUE).as_deref(), Some("9001"));
        assert_eq!(
            value(&m, RUN, "BelayRouter").as_deref(),
            Some(r#""E:\Program Files\Belay\belay-router.exe" router supervise --background --port 9001"#)
        );
        assert_eq!(m.0.values.len(), 3, "{:?}", m.0.values);
        assert_eq!(m.desired().unwrap(), Some(Desired { switch: Switch::On, port: 9001 }));
        assert_eq!(crate::router_autostart::command_port(&m.start_entry().unwrap().unwrap()), Some(9001));

        machine::disable(&mut m, managed.path(), false).unwrap();
        assert_eq!(value(&m, STATE_KEY, SWITCH_VALUE).as_deref(), Some("off"), "an upgrade must find it off");
        assert_eq!(value(&m, RUN, "BelayRouter"), None);

        machine::disable(&mut m, managed.path(), true).unwrap();
        assert!(m.0.values.is_empty(), "{:?}", m.0.values);
        assert_eq!(m.0.removed_keys, [STATE_KEY]);
        assert!(!managed.path().join("managed-settings.d").exists());
    }

    #[test]
    fn a_switch_or_port_that_is_not_one_is_an_error_not_a_guess() {
        let mut m = RegMachine(Mem::default());
        m.0.set(STATE_KEY, SWITCH_VALUE, "maybe").unwrap();
        assert!(m.desired().unwrap_err().contains("\"maybe\""));
        m.0.set(STATE_KEY, SWITCH_VALUE, "on").unwrap();
        assert_eq!(m.desired().unwrap(), Some(Desired { switch: Switch::On, port: belay_router::DEFAULT_PORT }));
        m.0.set(STATE_KEY, PORT_VALUE, "eighty").unwrap();
        assert!(m.desired().unwrap_err().contains("\"eighty\""));
    }

    /// An account without administrator rights: nothing changes, in the registry or on disk,
    /// and the error is the one the commands turn into "run this elevated".
    #[test]
    fn without_administrator_rights_nothing_is_written() {
        let managed = tempfile::tempdir().unwrap();
        let mut m = RegMachine(Mem { read_only: true, ..Mem::default() });
        let e = machine::enable(&mut m, managed.path(), &exe(), 8788, &THERE, Enable::Explicit).unwrap_err();
        assert!(e.starts_with(NEEDS_ADMIN), "{e}");
        assert!(m.0.values.is_empty());
        assert!(std::fs::read_dir(managed.path()).unwrap().next().is_none(), "no file either");

        // Turned on by an administrator, then an account without the rights tries to turn it off.
        let mut m = RegMachine(Mem::default());
        machine::enable(&mut m, managed.path(), &exe(), 8788, &THERE, Enable::Explicit).unwrap();
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Armed { port: 8788 });
        m.0.read_only = true;
        let before = m.0.values.clone();
        for e in [machine::recover(&mut m, managed.path()).map(|_| ()), machine::disable(&mut m, managed.path(), false).map(|_| ())] {
            // The file is in a temporary folder this test may write; the registry refuses.
            assert!(e.unwrap_err().starts_with(NEEDS_ADMIN));
        }
        assert_eq!(m.0.values, before, "the switch and the start entry are as they were");
    }

    #[test]
    fn a_policy_value_under_the_machine_root_outranks_the_managed_folder() {
        let mut m = RegMachine(Mem::default());
        assert_eq!(m.outranking_policy().unwrap(), None);
        m.0.set(crate::hook_health::POLICY_KEY, crate::hook_health::POLICY_VALUE, "  ").unwrap();
        assert_eq!(m.outranking_policy().unwrap(), None, "an empty value delivers nothing");
        m.0.set(crate::hook_health::POLICY_KEY, crate::hook_health::POLICY_VALUE, "{\"permissions\":{}}").unwrap();
        assert!(m.outranking_policy().unwrap().unwrap().contains(r"HKLM\SOFTWARE\Policies\ClaudeCode"));
    }

    /// What the service runs. It arms a fresh install once the router answers, asks about the
    /// router only while there is something to arm, and never takes armed settings back.
    #[test]
    fn reconcile_arms_when_the_router_is_there_and_never_disarms() {
        let managed = tempfile::tempdir().unwrap();
        let asked = RefCell::new(0);
        let router = |state: HookRouter| {
            let asked = &asked;
            move |_port: u16| {
                *asked.borrow_mut() += 1;
                state
            }
        };
        let mut m = RegMachine(Mem::default());
        assert_eq!(reconcile(&m, managed.path(), &router(THERE)).unwrap(), None, "never turned on: nothing to do");
        assert_eq!(*asked.borrow(), 0);

        // The installer: no router yet.
        machine::enable(&mut m, managed.path(), &exe(), 8788, &GONE, Enable::Default).unwrap();
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Pending { port: 8788 });
        assert_eq!(reconcile(&m, managed.path(), &router(GONE)).unwrap(), None, "still no router: stays pending");
        let inside = HookRouter { inside_claude: Some(true), ..THERE };
        assert_eq!(reconcile(&m, managed.path(), &router(inside)).unwrap(), None, "a router Claude will stop does not count");
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Pending { port: 8788 });

        // The account signs in, the start entry starts the router.
        assert!(reconcile(&m, managed.path(), &router(THERE)).unwrap().unwrap().contains("armed"));
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Armed { port: 8788 });

        // The router dies. Nothing is asked and nothing is written.
        let before = *asked.borrow();
        assert_eq!(reconcile(&m, managed.path(), &router(GONE)).unwrap(), None);
        assert_eq!(*asked.borrow(), before);
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Armed { port: 8788 });

        // Paused by `router recover`, or off: the service arms nothing.
        machine::recover(&mut m, managed.path()).unwrap();
        assert_eq!(reconcile(&m, managed.path(), &router(THERE)).unwrap(), None);
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Pending { port: 8788 });
        machine::disable(&mut m, managed.path(), false).unwrap();
        assert_eq!(reconcile(&m, managed.path(), &router(THERE)).unwrap(), None);
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Absent);
    }

    /// Without the start entry (removed by hand), or with one for another port, a running
    /// router is not enough: after the next sign-in none would be there.
    #[test]
    fn reconcile_does_not_arm_without_the_start_entry_for_the_port() {
        let managed = tempfile::tempdir().unwrap();
        let mut m = RegMachine(Mem::default());
        machine::enable(&mut m, managed.path(), &exe(), 8788, &GONE, Enable::Default).unwrap();
        m.remove_start_entry().unwrap();
        assert_eq!(reconcile(&m, managed.path(), &|_| THERE).unwrap(), None);
        m.set_start_entry(&machine::start_command(&exe(), 9001)).unwrap();
        assert_eq!(reconcile(&m, managed.path(), &|_| THERE).unwrap(), None);
        assert_eq!(machine::read_drop_in(managed.path()).unwrap(), DropIn::Pending { port: 8788 });
        m.set_start_entry(&machine::start_command(&exe(), 8788)).unwrap();
        assert!(reconcile(&m, managed.path(), &|_| THERE).unwrap().is_some());
    }

    /// What the desktop app's switch reads. Armed, Claude Code is routed whatever the
    /// account's own settings say, and the port and "running" are the machine's.
    #[test]
    fn status_reports_claude_code_as_routed_by_the_machine_only_when_armed() {
        let managed = tempfile::tempdir().unwrap();
        let mut m = RegMachine(Mem::default());
        let status = |m: &RegMachine<Mem>, router: HookRouter| {
            let not_routed = install::Routing { routed: false, base_url: None, other_base_url: None };
            let mut v = crate::router_cmd::status_json(Ok(not_routed), Ok(false), false, false);
            let report = machine::report(m, managed.path(), &|_| router);
            crate::router_cmd::add_machine_status(&mut v, Some(&report), &|port| port == 9001 && router.listening);
            v
        };
        let v = status(&m, GONE);
        assert_eq!((&v["claude_code"]["routed"], &v["claude_code"]["routed_by"]), (&serde_json::json!(false), &serde_json::Value::Null));
        assert_eq!((&v["machine"]["supported"], &v["machine"]["switch"], &v["machine"]["state"]), (&true.into(), &serde_json::Value::Null, &"absent".into()));

        machine::enable(&mut m, managed.path(), &exe(), 9001, &GONE, Enable::Default).unwrap();
        let v = status(&m, GONE);
        assert_eq!(v["claude_code"]["routed"], false, "pending routes nothing");
        assert_eq!((&v["machine"]["switch"], &v["machine"]["state"], &v["machine"]["locked_out"]), (&"on".into(), &"pending".into(), &false.into()));

        machine::enable(&mut m, managed.path(), &exe(), 9001, &THERE, Enable::Explicit).unwrap();
        let v = status(&m, THERE);
        assert_eq!((&v["claude_code"]["routed"], &v["claude_code"]["routed_by"]), (&true.into(), &"machine".into()));
        assert_eq!((&v["port"], &v["running"], &v["machine"]["state"]), (&9001.into(), &true.into(), &"armed".into()));
        assert_eq!(v["machine"]["problems"].as_array().unwrap().len(), 0, "{}", v["machine"]);

        // The router is gone: status says Claude Code cannot connect, and what to run.
        let v = status(&m, GONE);
        assert_eq!((&v["running"], &v["machine"]["locked_out"]), (&false.into(), &true.into()));
        let problem = v["machine"]["problems"][0].as_str().unwrap();
        assert!(problem.contains("belay router start --port 9001") && problem.contains("belay router recover"), "{problem}");

        // Without machine support the object says so and nothing else changes.
        let mut v = crate::router_cmd::status_json(Ok(install::Routing { routed: true, base_url: None, other_base_url: None }), Ok(false), false, false);
        crate::router_cmd::add_machine_status(&mut v, None, &|_| false);
        assert_eq!((&v["machine"]["supported"], &v["claude_code"]["routed_by"]), (&false.into(), &"settings".into()));
    }

    /// The installer's default leaves a machine alone whose Claude Code goes through
    /// another gateway; Belay's own address, in either place, is not another gateway.
    #[test]
    fn another_gateways_address_is_seen_in_the_settings_and_in_the_environment() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.json");
        assert_eq!(other_gateway(Some(&settings), None, 8788), None, "no settings file");
        assert_eq!(other_gateway(None, Some("  ".into()), 8788), None);
        assert_eq!(other_gateway(None, Some("https://gw.example/v1".into()), 8788).as_deref(), Some("https://gw.example/v1"));
        assert_eq!(other_gateway(None, Some(install::anthropic_base_url(8788)), 8788), None);
        assert_eq!(other_gateway(None, Some(format!("{}/", install::anthropic_base_url(8788))), 8788), None);
        assert!(other_gateway(None, Some(install::anthropic_base_url(9001)), 8788).is_some(), "a router on another port is not this one");

        std::fs::write(&settings, "{\"env\":{\"ANTHROPIC_BASE_URL\":\"https://gw.example\"}}").unwrap();
        assert_eq!(other_gateway(Some(&settings), None, 8788).as_deref(), Some("https://gw.example"));
        install::install_claude_code(&settings, &install::anthropic_base_url(8788), true).unwrap();
        assert_eq!(other_gateway(Some(&settings), None, 8788), None, "Belay's own address");
    }

    fn account_with(dir: &Path, port: u16) -> PathBuf {
        let settings = dir.join("settings.json");
        std::fs::write(&settings, "{\"permissions\":{\"allow\":[\"Read\"]},\"hooks\":{\"Stop\":[{\"hooks\":[{\"type\":\"command\",\"command\":\"echo done\"}]}]}}").unwrap();
        install::install_claude_code(&settings, &install::anthropic_base_url(port), false).unwrap();
        install::install_claude_code_hooks(&settings, &install::hook_url(port), install::OnFailure::Block).unwrap();
        settings
    }

    /// The account's own copy goes only once the machine's is armed, and only Belay's part of
    /// the file: the account's other settings and hooks stay.
    #[test]
    fn an_accounts_own_copy_is_removed_once_the_machines_is_armed() {
        let (managed, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let settings = account_with(home.path(), 8788);
        let removed = RefCell::new(Vec::new());
        let entries = |port: u16| {
            removed.borrow_mut().push(port);
            vec!["BelayRouter"]
        };
        let account = Account { settings: &settings, remove_logon_entries: &entries };
        let mut m = RegMachine(Mem::default());

        // Not set up, then pending: the account's own routing is all there is. It stays.
        assert!(tidy_account(&m, managed.path(), &account).is_empty());
        machine::enable(&mut m, managed.path(), &exe(), 8788, &GONE, Enable::Default).unwrap();
        assert!(tidy_account(&m, managed.path(), &account).is_empty());
        assert!(install::claude_code_routing(&settings).unwrap().routed);
        assert!(install::claude_code_hooks(&settings).unwrap().complete());
        assert!(removed.borrow().is_empty());

        machine::enable(&mut m, managed.path(), &exe(), 8788, &THERE, Enable::Explicit).unwrap();
        let lines = tidy_account(&m, managed.path(), &account);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(!install::claude_code_routing(&settings).unwrap().routed);
        assert_eq!(install::claude_code_hooks(&settings).unwrap().url, None);
        assert_eq!(*removed.borrow(), [8788]);
        let left: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
        assert_eq!(left["permissions"]["allow"][0], "Read");
        assert_eq!(left["hooks"]["Stop"][0]["hooks"][0]["command"], "echo done");
        assert!(left.get("env").is_none(), "{left}");
        // Again: nothing left to do in the file.
        assert_eq!(tidy_account(&m, managed.path(), &account).len(), 1, "only the logon entry the fake always reports");
    }

    #[test]
    fn an_accounts_own_copy_stays_for_another_port_or_under_an_outranking_policy() {
        let (managed, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let none = |_: u16| Vec::new();
        let mut m = RegMachine(Mem::default());
        machine::enable(&mut m, managed.path(), &exe(), 8788, &THERE, Enable::Explicit).unwrap();

        // The account routes to a router of its own on another port.
        let other = account_with(home.path(), 9001);
        assert!(tidy_account(&m, managed.path(), &Account { settings: &other, remove_logon_entries: &none }).is_empty());
        assert!(install::claude_code_routing(&other).unwrap().routed);
        assert_eq!(install::claude_code_hooks(&other).unwrap().port(), Some(9001));

        // A policy outranks the managed folder: Claude Code ignores the machine's hooks, so
        // the account's own are the ones that run.
        let same = account_with(home.path(), 8788);
        m.0.set(crate::hook_health::POLICY_KEY, crate::hook_health::POLICY_VALUE, "{\"permissions\":{}}").unwrap();
        assert!(tidy_account(&m, managed.path(), &Account { settings: &same, remove_logon_entries: &none }).is_empty());
        assert!(install::claude_code_hooks(&same).unwrap().complete());
    }
}
