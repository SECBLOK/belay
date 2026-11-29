# Belay v0.3.0

Adds the Belay Router and the belay-1 classifier, keeps the router running
across logons and upgrades, and fixes a round of gate false positives and
Windows bugs. The code is that of
[v0.3.0-rc.5](RELEASE_NOTES_v0.3.0-rc.5.md) with only the version changed;
the release-candidate notes
([rc.1](RELEASE_NOTES_v0.3.0-rc.1.md), [rc.2](RELEASE_NOTES_v0.3.0-rc.2.md),
[rc.3](RELEASE_NOTES_v0.3.0-rc.3.md), [rc.4](RELEASE_NOTES_v0.3.0-rc.4.md),
[rc.5](RELEASE_NOTES_v0.3.0-rc.5.md)) have the detail behind each item.

## New

- **Belay Router** (`router` feature): a local proxy between an agent
  (Claude Code, Codex) and its model API. Every request is classified;
  sensitive values are swapped for placeholders before they leave the machine
  (`balanced` profile), or only logged (`observe`), and restored in the
  response. `belay router watch` shows each decision live, and
  `belay router status-line` gives Claude Code a one-line status.
- **belay-1** (`router-model` feature): an on-device ONNX classifier for
  secrets, PII, PHI, financial data and prompt injection, on CPU, CUDA or
  DirectML. `belay model pull` fetches it against a pinned manifest; without
  a model the router uses the rules classifier. The machine owner's own
  identity is treated as sensitive.
- **The router keeps running** (Windows). `belay router install --agent
  claude-code` turns on a per-user logon entry and starts the router in the
  background (`belay router serve --background`, logging to
  `~/.belay/router.log`); `belay router autostart enable | disable | status
  | resume` manage it.
- **Windows installer with the router and belay-1**: the installed `belay`
  is built with `router-model`, and belay-1 with its ONNX Runtime and
  DirectML libraries goes to `<install dir>\models\belay-1`. A model folder
  that cannot load is skipped for the next one (pulled, then bundled), and
  each skip is reported.

## Upgrading on Windows

Upgrading over an earlier Belay now brings everything back without a reboot
or a new sign-in:

- The Belay service is updated and started again (it used to stay stopped),
  and the desktop app no longer starts a daemon of its own that keeps the
  service from starting.
- The router comes back when the desktop app opens after the install.
- The service's event-tracing detection replaces the trace session the old
  service left behind instead of staying off until a reboot.
- The service no longer raises a false canary alert each time it starts.

## Gate

Bypasses closed, among them: text piped into a shell (`echo '<cmd>' | sh`,
`| iex`) meets the same rules as the command; PowerShell and cmd deletes of
a home folder or drive root and disk wipes are denied; shell and script
writes to agent settings, and setting the API-key helper or the base-URL
variable however it is spelled, are denied. False positives removed, each
seen live, among them: reading agent settings, reading one named environment
variable, a checkout folder named `belay`, and `secrets.grep_hunt` matching
across a whole command or heredoc. A replay of 32,602 real gate decisions
moved 103 false denials to allow and one recursive token search to ask.

## Known limitations

- belay-1 is private. An installer built with it contains the model weights
  and is for this machine only; it must not be published. A public build
  needs `-AllowNoModel` (rules-only router) or a licensed model.
- Claude Code sessions started inside the Claude desktop app are not routed:
  the app sets its own API address for them. Claude Code started from a
  terminal is routed; the desktop app's chat is not.
- Router autostart is Windows-only. After an install the router comes back
  only when the desktop app opens; otherwise at the next sign-in or with
  `belay router autostart resume`.
- Routing adds classification time, most on the first requests of a fresh
  session (2.7 s and 5.2 s on DirectML in rc.2's measurement).
- When `BELAY_MODELS_DIR` points at a belay-1 with no ONNX Runtime beside it,
  the router logs that it did not load and uses the bundled copy.
- belay-1 rc1 does not yet recognise card security codes or UK National
  Insurance numbers, does not label prompt injection, and flags some clean
  values (order totals as bank accounts, hashes and UUIDs as API keys, public
  figures' names).
- The desktop app's unit tests build only in release on Windows (in debug the
  scanner's YARA build step overflows its stack). The malware-scanner tests
  were skipped on the test machine because its antivirus removes the EICAR
  samples.

## Verification

On Windows 11, 2026-11-29:

- `cargo test --workspace --features router-model --no-fail-fast -j 6`:
  1738 passed, 0 failed, 4 ignored (87 test binaries). `-j 6` because at the
  default parallelism the antivirus can hold newly compiled libraries.
- Desktop app (`desktop/src-tauri`, `cargo test --release --lib`): 30 passed.
- `cargo clippy` on the workspace and the desktop app with `-D warnings`:
  clean.
- `belay --version` prints `belay 0.3.0`.
- Each release candidate's installer was installed over the one before it on
  the test machine. rc.5, installed over rc.4, came up with nothing to fix:
  the service restarted itself with event tracing armed and no canary alert,
  the router came back two seconds after the desktop app opened and listened
  with belay-1 on DirectML, and the app started no daemon of its own.
- The gate is unchanged since rc.1: its replay of 32,602 real decisions and
  33 hand-written gate cases stand.
