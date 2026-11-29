# Belay v0.3.2-rc.1

Release candidate. The Belay Router is now its own program, `belay-router`,
built from a separate private repository and installed next to `belay.exe`.
The installer still contains everything: Belay, the router and belay-1,
and the commands work as before. It also fixes a private key ending the
agent's session. Everything in [v0.3.1](RELEASE_NOTES_v0.3.1.md)
still applies.

## Changes

- **The router is a separate program.** The Belay Router, the belay-1
  classifier and the `belay router` / `belay model` commands moved out of
  this repository into their own, and build as `belay-router.exe`. This
  repository no longer contains them; its `router` and `router-model`
  features are gone.
- **`belay router ...` and `belay model ...` still work.** They run
  `belay-router` from the same folder with the same arguments, share the
  console and exit with its exit code. Existing logon entries
  (`belay.exe router serve --background --no-wait`), the desktop app's
  routing switch and scripts need no change. New logon entries name
  `belay-router.exe` directly.
- Where `belay-router` is not installed, `belay router` and `belay model`
  say so and exit with code 3, and the desktop app hides the routing switch,
  as it did for a `belay` built without the router.
- **Installer build:** `scripts/build-windows-installer.ps1` takes
  `-RouterDir` (default: a `belay-router` checkout next to this one), builds
  `belay-router` and bundles it next to `belay.exe`, with belay-1 and ONNX
  Runtime as before. `-NoRouter` builds an installer without the router or
  model. The `belay` sidecar is now always built with
  `channels,ai,netenrich`.
- **Installer:** before copying files it also stops a running
  `belay-router.exe`, which would otherwise lock that file on an update.
- CI no longer runs the router feature-isolation check, since the features
  it checked are gone.

## Fixes

- **A private key no longer ends the agent's session.** When an agent read
  a PEM key file, the router blocked that request, and because the tool
  result stays in the agent's history (and the block was cached), every
  later request was blocked too. Private keys are now redacted like other
  secrets. A request that would have been blocked only because of a private
  key is checked again with the keys replaced, so another reason (a card
  number with its CVV) still blocks it. Values from a blocked request no
  longer enter the placeholder vault, so a block is decided the same way
  with or without the cache.

## Known limitations of this RC

- belay-1 is private, and so is the `belay-router` repository. An installer
  built with them is for this machine only; it must not be published.
- `belay-router` builds against Belay's daemon crate from a Belay checkout
  next to it (`../belay`), which has to be the matching version. The
  installer build checks that the router checkout exists, not that the
  versions match.
- `belay router --help` shows its usage as `belay-router.exe router
  <COMMAND>`, the program that answers it.
- Uninstalling does not stop a running router first (as before).
- The limitations listed for v0.3.1 are unchanged.

## Verification

On Windows 11, 2026-11-29:

- Belay, `cargo test --workspace --no-fail-fast -j 6`: 1582 passed, 0
  failed, 4 ignored (79 test binaries; fewer than v0.3.1's 1741 in 87
  because the router and classifier tests moved). New tests: the router
  program is looked up next to `belay`, a missing one exits with 3, and
  `belay router` / `belay model` pass their arguments through unchanged.
- `belay-router`, `cargo test --workspace --no-fail-fast`: 167 passed, 0
  failed (9 test binaries), with the `model` feature on.
- `cargo clippy --workspace --all-targets -- -D warnings`: clean on both.
- With debug builds of both programs side by side: `belay --version` and
  `belay-router --version` print 0.3.2-rc.1; `belay router status` reported
  this machine's setup (Claude Code routed, Codex not, autostart on, the
  router running on 8788) and exited 0; `belay model path` listed the model
  folders and exited 0; `belay router bogus` printed the router's own usage
  error and exited 2.
- Moving the code turned up one fix: the moved command modules still
  checked the old `router-model` feature, which would have built the router
  without belay-1. They check `model` now.
- The desktop app and web code changed only in comments; their tests are
  as recorded for v0.3.1.
- The installer built from this RC, installed over v0.3.1:
  `belay-router.exe` sits next to `belay.exe`, with belay-1 and ONNX
  Runtime under `models\belay-1`, and `belay --version` prints
  `belay 0.3.2-rc.1`. The service restarted and re-armed its canary files.
  At its first launch the desktop app ran the old `belay.exe router
  autostart resume`, which reached `belay-router`: it started the router as
  `belay-router.exe` on 8788 with the bundled ONNX Runtime and DirectML
  loaded (not System32's DirectML), and rewrote the logon entry to name
  `belay-router.exe`. `belay router status` reported Claude Code routed,
  Codex not, autostart on and the router running. Event tracing was not
  checked separately.
- The switch, in that installed app: off removed `ANTHROPIC_BASE_URL` from
  Claude Code's settings and the router's logon entry, left the user's
  other 16 logon entries alone and left the running router up. On put both
  back and reused the running router instead of starting a second one.
