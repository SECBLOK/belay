# Belay v0.3.0-rc.5

Fifth release candidate. Stops the Windows service raising a false canary
alert each time it starts. Everything in
[v0.3.0-rc.4](RELEASE_NOTES_v0.3.0-rc.4.md) and the earlier release
candidates still applies.

## Fixes

- **No false "canary tripped" when the service starts.** Found while
  installing rc.4 over rc.3. Every start of the service with event-tracing
  detection on logged "canary tripped (detection-only)" in
  `%ProgramData%\Belay\logs\daemon.log` for the two decoys under
  `%ProgramData%\Belay\honeypot`, and wrote a matching critical row to the
  audit log and the Live Feed. Nothing read them: the service wrote the
  decoys a second time while starting event tracing, after the canary had
  taken its baseline, and the canary reports a moved last-access time as a
  read. The decoys are now written once. rc.3 and earlier showed it only
  when event tracing started, which after an upgrade it did not (fixed in
  rc.4), so rc.4 showed it at every start.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- The router comes back after an install only when the desktop app opens
  (see rc.4).
- When `BELAY_MODELS_DIR` points at a copy of belay-1 with no ONNX Runtime
  beside it, the router logs that the copy did not load and uses the model
  bundled with Belay instead.
- The desktop app's unit tests build only in release on Windows: in debug
  the scanner's YARA build step overflows its stack.
- Claude Code sessions started inside the Claude desktop app are not routed
  (see rc.2). Router autostart is Windows-only.
- The malware-scanner tests were skipped on the test machine because its
  real-time antivirus removes the EICAR samples.
- belay-1 rc1's model gaps are unchanged (see rc.1).

## Verification

On Windows 11, 2026-11-29, with the rc.4 Belay service installed and running:

- `cargo test --workspace --features router-model --no-fail-fast -j 6`:
  1738 passed, 0 failed, 4 ignored (87 test binaries). New test: planting
  the decoys again after the canary's baseline trips every baseline decoy
  (on the real filesystem; this reproduces the false alert and is why the
  service plants them once).
- Desktop app (`desktop/src-tauri`, `cargo test --release --lib`): 30 passed.
- `cargo clippy` on the workspace and the desktop app with `-D warnings`:
  clean.
- One run of the daemon's tests alone, under full parallel load, failed the
  timing check in `directory_target_allows_fast_no_hang` (a rule-engine
  test that must finish in 2 s; this release does not touch that code). It
  passed alone three times and in every full run.
- rc.4's fixes checked live by installing rc.4 over rc.3: the service
  restarted itself, event tracing started ("ETW real-time detect armed"),
  the router came back two seconds after the desktop app opened, and the
  app started no daemon of its own.
- Not yet checked live: the service starting without a canary alert. It
  runs only in the service; installing this RC checks it.
- The gate is unchanged since rc.1 (its replay and gate cases stand).
