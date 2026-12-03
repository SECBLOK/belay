//! `belay-router router install|uninstall --agent claude-code --hooks`, run as the program, on
//! a settings file in a temporary folder and a port nothing listens on.
//!
//! Every install here passes `--no-autostart` and every uninstall `--config`, so nothing
//! outside the temporary folder is written: not this account's settings, not its logon entries.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn run(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_belay-router")).args(args).output().expect("belay-router runs");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// A port nothing listens on.
fn free_port() -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port().to_string()
}

fn on_failure(settings: &Path) -> Vec<String> {
    let v: Value = serde_json::from_slice(&std::fs::read(settings).unwrap()).unwrap();
    ["UserPromptSubmit", "PreToolUse", "PostToolUse"]
        .iter()
        .map(|e| v["hooks"][e][0]["hooks"][0]["onFailure"].as_str().unwrap_or("(not set)").to_string())
        .collect()
}

/// The command that locked Claude Code out on 3 Dec 2026, on a port with no router: the hooks
/// are now registered fail open, and the command says why and how to get fail closed.
#[test]
fn install_with_no_router_on_the_port_does_not_write_hooks_that_block() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("settings.json");
    let (cfg, port) = (settings.to_str().unwrap(), free_port());
    let (ok, out) = run(&["router", "install", "--agent", "claude-code", "--hooks", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok, "{out}");
    assert_eq!(on_failure(&settings), ["continue", "continue", "continue"], "{out}");
    assert!(out.contains("Fail open (onFailure \"continue\")"), "{out}");
    assert!(out.contains(&format!("nothing listens on 127.0.0.1:{port}")), "{out}");
    assert!(out.contains("--fail-closed"), "{out}");
    assert!(!out.contains("prompts are not sent"), "{out}");

    // Run again: nothing to change, and the same explanation.
    let (ok, out) = run(&["router", "install", "--agent", "claude-code", "--hooks", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok && out.contains("unchanged") && out.contains("Fail open"), "{out}");
}

/// Asked for by name, hooks that block are written whatever the router's state, with a warning
/// and the two commands that get Claude Code back.
#[test]
fn fail_closed_is_written_only_when_asked_for_and_says_how_to_recover() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("settings.json");
    let (cfg, port) = (settings.to_str().unwrap(), free_port());
    let (ok, out) =
        run(&["router", "install", "--agent", "claude-code", "--hooks", "--fail-closed", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok, "{out}");
    assert_eq!(on_failure(&settings), ["block", "block", "block"]);
    assert!(out.contains("Fail closed as asked (--fail-closed). WARNING:"), "{out}");
    assert!(out.contains(&format!("nothing listens on 127.0.0.1:{port}")), "{out}");
    assert!(out.contains(&format!("connect ECONNREFUSED 127.0.0.1:{port}")), "{out}");
    assert!(out.contains(&format!("belay router serve --background --port {port}")), "{out}");
    assert!(out.contains("belay router uninstall --agent claude-code --hooks"), "{out}");

    // Without the flag the next install takes the block away again: the router is still not there.
    let (ok, out) = run(&["router", "install", "--agent", "claude-code", "--hooks", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok && out.contains("updated"), "{out}");
    assert_eq!(on_failure(&settings), ["continue", "continue", "continue"]);

    // --fail-open says so; the two flags exclude each other and belong to --hooks.
    let (ok, out) =
        run(&["router", "install", "--agent", "claude-code", "--hooks", "--fail-open", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok && out.contains("Fail open as asked (--fail-open)"), "{out}");
    let (ok, _) = run(&["router", "install", "--agent", "claude-code", "--hooks", "--fail-open", "--fail-closed", "--no-autostart", "--config", cfg]);
    assert!(!ok);
    let (ok, _) = run(&["router", "install", "--agent", "claude-code", "--fail-closed", "--no-autostart", "--config", cfg]);
    assert!(!ok, "--fail-closed without --hooks");
}

/// The settings file as it was left on 3 Dec 2026: a byte-order mark in front, and
/// `"onFailure": "allow"`, which Claude Code does not accept. Install repairs both; uninstall
/// reads the marked file too.
#[test]
fn a_settings_file_with_a_byte_order_mark_and_an_invalid_failure_mode_is_repaired() {
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join("settings.json");
    let (cfg, port) = (settings.to_str().unwrap(), free_port());
    let (ok, out) =
        run(&["router", "install", "--agent", "claude-code", "--hooks", "--fail-closed", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok, "{out}");
    let by_hand = std::fs::read_to_string(&settings).unwrap().replace("\"block\"", "\"allow\"");
    let marked = |text: &str| [&[0xEF, 0xBB, 0xBF][..], text.as_bytes()].concat();
    std::fs::write(&settings, marked(&by_hand)).unwrap();

    let (ok, out) = run(&["router", "install", "--agent", "claude-code", "--hooks", "--port", &port, "--no-autostart", "--config", cfg]);
    assert!(ok && out.contains("updated"), "{out}");
    assert_eq!(std::fs::read(&settings).unwrap()[0], b'{', "no byte-order mark");
    assert_eq!(on_failure(&settings), ["continue", "continue", "continue"]);

    std::fs::write(&settings, marked(&by_hand)).unwrap();
    let (ok, out) = run(&["router", "uninstall", "--agent", "claude-code", "--hooks", "--config", cfg]);
    assert!(ok && out.contains("updated"), "{out}");
    assert_eq!(std::fs::read_to_string(&settings).unwrap().trim(), "{}");
}
