//! `belay-router`: the Belay Router and the belay-1 model commands.
//!
//! Installed next to `belay.exe`, which forwards `belay router ...` and
//! `belay model ...` here unchanged. The commands keep that shape
//! (`belay-router router serve`, `belay-router model pull`), so the
//! background router and the logon entry restart this program with the
//! same arguments.

mod hook_health;
mod protect;
mod router_autostart;
mod router_cmd;
mod router_view;
mod supervise;

use clap::{Parser, Subcommand};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "belay-router", version, about = "Belay Router and the belay-1 model")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Belay Router: local inspecting proxy between Claude Code / Codex and
    /// their model APIs (allow / redact / block every outbound request).
    Router {
        #[command(subcommand)]
        cmd: router_cmd::RouterCmd,
    },
    /// The belay-1 model: fetch a verified bundle into Belay's model folder.
    Model {
        #[command(subcommand)]
        cmd: router_cmd::ModelCmd,
    },
}

#[cfg(windows)]
fn set_console_utf8() {
    // CP_UTF8 = 65001. Ignore the result: failure just leaves the prior codepage.
    unsafe {
        windows_sys::Win32::System::Console::SetConsoleOutputCP(65001);
    }
}
#[cfg(not(windows))]
fn set_console_utf8() {}

#[tokio::main]
async fn main() -> ExitCode {
    set_console_utf8();
    match Cli::parse().cmd {
        Cmd::Router { cmd } => router_cmd::run(cmd).await,
        Cmd::Model { cmd } => router_cmd::run_model(cmd).await,
    }
}
