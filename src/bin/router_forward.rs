//! `belay router ...` and `belay model ...`: run the `belay-router` program.
//!
//! The Belay Router and the belay-1 model commands are a separate program,
//! `belay-router`, which the Windows installer puts next to `belay`. These
//! subcommands pass their arguments to it unchanged (`belay router serve
//! --port 9000` runs `belay-router router serve --port 9000`), share this
//! process's console, and exit with its exit code. Where `belay-router` is
//! not installed they say so and exit with [`NOT_INSTALLED`], which the
//! desktop app takes as "no router here" and hides its routing switch for.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Exit code when `belay-router` is not next to this program.
pub const NOT_INSTALLED: u8 = 3;

/// The `belay-router` program next to the program at `exe`.
pub fn router_program(exe: &Path) -> PathBuf {
    let name = if cfg!(windows) { "belay-router.exe" } else { "belay-router" };
    exe.with_file_name(name)
}

/// Run `belay-router <sub> <args...>` and exit with its exit code. `sub` is
/// `router` or `model`.
pub fn forward(sub: &str, args: Vec<OsString>) -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("belay {sub}: cannot find this program's path: {e}");
            return ExitCode::FAILURE;
        }
    };
    ExitCode::from(forward_from(&exe, sub, args))
}

/// [`forward`] for the program at `exe`; returns the exit code.
fn forward_from(exe: &Path, sub: &str, args: Vec<OsString>) -> u8 {
    let program = router_program(exe);
    if !program.is_file() {
        eprintln!(
            "belay {sub}: the Belay Router is not installed ({} not found)",
            program.display()
        );
        return NOT_INSTALLED;
    }
    match std::process::Command::new(&program).arg(sub).args(args).status() {
        // A code outside 0..=255 (a Windows status) still reads as failure.
        Ok(status) => match status.code() {
            Some(0) => 0,
            Some(code) => u8::try_from(code).unwrap_or(1).max(1),
            None => 1,
        },
        Err(e) => {
            eprintln!("belay {sub}: cannot run {}: {e}", program.display());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_router_program_is_next_to_belay() {
        let dir = Path::new("install");
        let program = router_program(&dir.join(if cfg!(windows) { "belay.exe" } else { "belay" }));
        assert_eq!(program.parent(), Some(dir));
        let name = program.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(name, if cfg!(windows) { "belay-router.exe" } else { "belay-router" });
    }

    #[test]
    fn a_missing_router_program_exits_with_not_installed() {
        let dir = tempfile::tempdir().unwrap();
        let code = forward_from(&dir.path().join("belay"), "router", vec!["status".into()]);
        assert_eq!(code, NOT_INSTALLED);
    }
}
