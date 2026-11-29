# Belay v0.3.0-rc.1

Release candidate. Adds the Belay Router and the belay-1 classifier, and fixes a
round of gate false positives and Windows-only bugs found while running them.

## New

- **Belay Router** (`router` feature): a local proxy between an agent (Claude
  Code, Codex) and its model API. Every request is classified; sensitive values
  are swapped for placeholders before they leave the machine (`balanced`
  profile), or only logged (`observe`), and restored in the response.
  - `belay router serve` with `--profile`, `--observe`, `--restore`.
  - `belay router watch`: a live view of each request's decision, findings and
    where in the request they were.
  - `belay router status-line`: a one-line Claude Code status line showing
    whether this window is routed and the last decision.
- **belay-1** (`router-model` feature): an on-device ONNX classifier for
  secrets, PII, PHI, financial data and prompt injection, running on CPU, CUDA
  or DirectML.
  - `belay model pull` fetches it from a configured registry against a pinned
    manifest; without a model the router falls back to the rules classifier.
  - `BELAY_MODELS_DIR` puts the models folder on any drive (protected like the
    rest of Belay's data).
  - The machine owner's own identity is treated as sensitive.
- **Windows installer with the router and belay-1**: the installed `belay` is
  built with `router-model`, and belay-1 plus its ONNX Runtime and DirectML
  libraries are installed to `<install dir>\models\belay-1`. `belay router
  serve` uses that copy when no models folder holds one (a pulled model wins);
  `belay model path` lists it.

## Gate fixes

Bypasses closed:

- Text printed and piped into a shell is a program: `echo '<cmd>' | sh`,
  `Write-Output '<cmd>' | iex` and `| cmd` now meet the same rules as `<cmd>`.
- PowerShell and cmd deletes of a home folder or drive root, and disk wipes
  (`Format-Volume`, `Clear-Disk`, `format C:`), are denied.
- The self-tamper guard sees PowerShell and cmd write verbs.
- Shell writes to agent settings that the old rule missed are denied: a script
  write API (`open(..., 'w')`, `writeFileSync`, `WriteAllText`), `| sponge`,
  and a project's own `.claude/settings.json`.
- Setting the API-key helper or the base-URL variable is denied however it is
  spelled (`export`, `VAR=value cmd`, `$env:`, `setx`,
  `SetEnvironmentVariable`, `Set-Item env:`, `claude config set`,
  `claude --settings`).
- `Get-ChildItem -Path env:` (a full environment dump) is flagged; a recursive
  secret search with the flag after the term (`grep -i token -r .`) is flagged.
- A redirect into a skill folder (`cat > ~/.claude/skills/x/SKILL.md`) counts
  as a skill install on its own; before, it was caught only when the written
  text contained an install word.

False positives removed (each seen live):

- A folder named `belay` (a checkout of this project) is not a Belay binary.
- `mcp.indirection` applies to MCP tool arguments only, not to any shell
  command containing a `"tool_name":` key.
- Reading agent settings from a shell (`cat`, `grep`, `Get-Content`) is not a
  write; mentioning the key-helper setting or the base-URL variable is not
  setting it (comparisons with `==` included).
- Reading one named environment variable (`printenv HOME`,
  `Get-ChildItem env:PATH`) is not a dump, and a command that merely contains
  the word printenv is not one either.
- `secrets.grep_hunt` no longer matches across a whole command, a heredoc or a
  commit message.
- Skill-install detection, now running on Windows, no longer reads the body of
  a heredoc written to a file (notes that mention a skill folder), and running
  a skill's own script (`bash ~/.claude/skills/x/scripts/check.sh`) is not an
  install.

## Other fixes

- Router audit rows: classifier finding offsets are reported against the text
  the agent sent (they were shifted after a vault substitution), and blocks
  answered from the session cache report what they held (`cached_findings`).
- Windows: a skill downloaded straight into `~/.claude/skills` is recognised as
  a skill install; `belay protect`'s self-test no longer fails every working
  hook (quoting through `cmd /C`).
- `belay quarantine restore` works (it was a placeholder); `delete` removes
  quarantined skill folders and their index entry; `list` shows where each item
  came from. Restore also records the skill as approved, so the watcher leaves
  it alone.

## Tests and tooling

- On Windows the test suite redirected only `HOME`, so it wrote into the
  machine's real Belay data (audit log, quarantine, locale, host config). Tests
  now sandbox `HOME`, `USERPROFILE` and `ProgramData`.
- The suite runs green on Windows; malware tests whose EICAR sample is removed
  by real-time antivirus report a skip instead of a false failure.
- Clippy clean across the workspace (all targets, `-D warnings`).
- `scripts/build-windows-installer.ps1` builds the desktop installer locally,
  with the router and belay-1 (`-AllowNoModel` for a rules-only router,
  `-NoRouter` for the previous sidecar).
- The desktop app is its own cargo workspace, so it builds from a git worktree
  inside another checkout.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- Installing does not start the router or point Claude Code at it. Run
  `belay router serve` and `belay router install --agent claude-code`; while
  the router is not running, routed requests fail. The Claude desktop app's
  chat is not routed.
- The malware-scanner tests were skipped on the test machine because its
  real-time antivirus removes the EICAR samples.
- belay-1 rc1 does not yet recognise card security codes or UK National
  Insurance numbers, does not label prompt injection, and flags some clean
  values (order totals as bank accounts, hashes and UUIDs as API keys, public
  figures' names).

## Verification

On Windows 11, 2026-11-28:

- `cargo test --workspace --features router-model --no-fail-fast`: 1728
  passed, 0 failed, 4 ignored (87 test binaries).
- `cargo clippy --workspace --all-targets --features router-model -- -D
  warnings`: clean.
- Replay of 32,602 distinct real gate decisions through 0.2.x and this RC:
  32,337 allow/allow, 161 deny/deny, 103 deny to allow (all false positives
  fixed here: `secrets.grep_hunt` 94, `tamper.direct_write` 5,
  `tamper.agent_config_write` 3, `mcp.indirection` 2, `secrets.env_dump` 1),
  1 allow to deny (a recursive grep for a token-named field, an intended
  `secrets.grep_hunt` ask).
- 33 hand-written gate cases (false positives that must stay allowed,
  bypasses that must be caught) pass against the installer's `belay.exe`.
- Installer `Belay_0.3.0-rc.1_x64-setup.exe`, 581 MB, built with
  `scripts/build-windows-installer.ps1`: installs `models\belay-1` (model,
  tokenizer, calibration, ONNX Runtime and DirectML) and a `belay.exe` built
  with `router-model`.
