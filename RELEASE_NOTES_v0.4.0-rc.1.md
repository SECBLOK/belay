# Belay v0.4.0-rc.1

Release candidate. The Belay Router and the belay-1 model are public. The
router's source is in this repository (`belay-router/`), belay-1 0.2.0-rc1
is published under Apache-2.0 in
[SECBLOK/belay_model](https://github.com/SECBLOK/belay_model), and the
desktop installers now include the router and, on most platforms, belay-1 and
the ONNX Runtime it runs on. Everything in [v0.3.2](RELEASE_NOTES_v0.3.2.md)
still applies.

## Changes

- **The router's source is public.** The Belay Router (the local proxy that
  redacts secrets and personal data from Claude Code and Codex requests) and
  the `belay-classifier` crate are in `belay-router/`, their own Cargo
  workspace built against `daemon/`. The root workspace and the `belay`
  binary are unchanged. CI builds and tests the router on Linux, Windows and
  macOS and checks its dependencies' licences.
- **The desktop installers include the router:**

  | Installer | Router | belay-1 and ONNX Runtime 1.24.4 |
  |---|---|---|
  | Windows (`belay-setup-x64.exe`) | yes | yes, DirectML build (any DirectX 12 GPU, else the CPU) |
  | Linux (`.deb`, `.AppImage`, x64) | yes | yes, CPU build |
  | macOS, Apple Silicon (`belay-aarch64.dmg`) | yes | yes, CPU build (macOS 14 or later) |
  | macOS, Intel (`belay-x64.dmg`) | yes | no: ONNX Runtime 1.24.4 has no Intel macOS build, so the router runs its rules only |

  `belay router ...` and `belay model ...` run the bundled `belay-router`.
  The plain `belay-<target>` downloads are still the `belay` program alone.
- **belay-1 0.2.0-rc1.** The model these installers carry. Its
  [model card](https://github.com/SECBLOK/belay_model) has the evaluation
  results and limitations; in short, prompt-injection detection is off, and
  names, ID numbers and addresses in shell output and web results are its
  weakest area. It was trained on synthetic data, NVIDIA Nemotron-PII and
  Gretel's synthetic finance PII set; no real user data was used for
  training.
- **`belay model pull` needs no arguments.** The router pins belay-1
  0.2.0-rc1 and where it is published, so `belay model pull` downloads it
  from the SECBLOK/belay_model release, checks `manifest.json` against the
  pinned SHA-256 and every file against the manifest, and installs it.
  `--from` and `--sha256` still pick another bundle.
- **The router finds bundled files on every platform.** It looks for a
  bundled model, and for ONNX Runtime, next to its program (Windows), in
  `/usr/lib/Belay` (Linux) and in `Contents/Resources` (macOS). A model
  pulled later uses the bundled runtime when it has none of its own.
- **Installer sizes.** The model is about 600 MB and compresses poorly, so
  every installer except the Intel macOS one is several hundred MB larger.
- **Licences.** The installers carry belay-1's `LICENSE` and `NOTICE` and
  ONNX Runtime's licence and third-party notices in their `LICENSES`
  folder; [THIRD_PARTY.md](THIRD_PARTY.md) lists both.
- **Release builds** fetch belay-1 and ONNX Runtime from pinned, hashed
  sources, load the model with the runtime and classify a test text before
  packaging, and on Linux and macOS check that the package has the router,
  model and runtime where the router looks.

## Fixes

- **One blocked request no longer stops the session.** The agent sends its
  whole conversation history with every request, and the router remembered a
  blocked file read or tool result for the session, so every later request,
  even "ok", was blocked with the same reasons until you used `/rewind` or
  started a new conversation. The request that brings the content in is
  still blocked. On later requests that content is withheld instead: its
  text is replaced by a notice naming what was found, never the values, and
  the rest of the request goes out. The audit log records these requests as
  redacted, with the reason "withheld content blocked earlier in this
  session".

## Known issues

- **Not install-tested yet.** This release candidate is for installing and
  trying each installer on a real Windows, Linux and macOS machine before
  v0.4.0. The CI checks above passed on all of them.
- The installers are unsigned, as before: Windows SmartScreen and macOS
  Gatekeeper warn on first run.
- On Linux and macOS the model runs on the CPU only.
