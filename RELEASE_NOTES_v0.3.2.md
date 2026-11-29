# Belay v0.3.2

The Belay Router is now its own program, `belay-router`, built from a
separate repository and installed next to `belay.exe`, and `belay router` /
`belay model` run it as before. The router and belay-1 are not public yet:
the downloads attached to this release are Belay without them. It also
fixes a private key ending the agent's session. The code is that of
[v0.3.2-rc.1](RELEASE_NOTES_v0.3.2-rc.1.md) plus one display fix.
Everything in [v0.3.1](RELEASE_NOTES_v0.3.1.md) still applies.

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
- **Long tool names no longer run over the Live Activity text.** On the
  Overview, an MCP tool such as `mcp__ccd_turn__update_plan` was drawn
  across its row's description. MCP tools now show their own name
  (`update_plan`, with the full name on hover), and a longer name is cut
  with an ellipsis.

## Known limitations

- belay-1 and the `belay-router` source are not public yet, so this
  release's downloads do not include them. There, `belay router` and
  `belay model` say the router is not installed and exit with code 3, and
  the desktop app shows no routing switch.
- `belay-router` builds against Belay's daemon crate from a Belay checkout
  next to it (`../belay`), which has to be the matching version. The
  installer build checks that the router checkout exists, not that the
  versions match.
- `belay router --help` shows its usage as `belay-router.exe router
  <COMMAND>`, the program that answers it.
- Uninstalling does not stop a running router first (as before).
- The limitations listed for v0.3.1 are unchanged.

## Verification

On Windows 11, 2026-11-29, with an installer built with the router and
belay-1:

- Belay, `cargo test --workspace --no-fail-fast -j 6`: 1582 passed, 0
  failed, 4 ignored (79 test binaries).
- `belay-router`, `cargo test --workspace --no-fail-fast`: 167 passed, 0
  failed (9 test binaries), with the `model` feature on.
- `belay --version` prints `belay 0.3.2`; `belay-router --version` prints
  `belay-router 0.3.2`.
- rc.1, installed over v0.3.1, came up with nothing to fix: the service
  restarted and re-armed its canary files; at its first launch the desktop
  app ran the old `belay.exe router autostart resume`, which reached
  `belay-router`, started the router as `belay-router.exe` on 8788 with the
  bundled belay-1 on DirectML, and rewrote the logon entry to name
  `belay-router.exe`. `belay router status` reported Claude Code routed,
  Codex not, autostart on and the router running. Event tracing was not
  checked separately.
- The switch, in that installed app: off removed `ANTHROPIC_BASE_URL` from
  Claude Code's settings and the router's logon entry, left the user's
  other logon entries alone and left the running router up. On put both
  back and reused the running router.
- Clippy (`-D warnings`) on both repositories and the desktop app are as
  recorded for rc.1; only the version changed since. The web code changed
  only by the Live Activity fix (see the last item).
- The v0.3.2 installer, built from clean `v0.3.2` checkouts of both
  repositories: the `belay-router.exe` it bundles is byte-for-byte the
  router's own release build. Installed over rc.1, `belay.exe` and
  `belay-router.exe` match the build and print `belay 0.3.2` and
  `belay-router 0.3.2`, with belay-1 and ONNX Runtime under
  `models\belay-1`. The service restarted; at its first launch the desktop
  app started the router as `belay-router.exe` on 8788, loading ONNX Runtime
  and DirectML from `models\belay-1`. The logon entry names
  `belay-router.exe`, and `belay router status` reported Claude Code routed,
  Codex not, autostart on and the router running. Event tracing was not
  checked separately.
- The switch, in the installed v0.3.2 app: off removed `ANTHROPIC_BASE_URL`
  and the router's logon entry, left the user's other 16 logon entries alone
  and left the running router up; `belay router status` reported nothing
  routed and autostart off. On put both back and reused the running router.
- The Live Activity fix came after the install checks above: the web
  tests pass (400 in 55 files, two of them new for this fix) and the type
  check is clean. It has not been seen in an installed build.
