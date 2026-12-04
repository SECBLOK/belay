# Belay v0.4.0-rc.1

Release candidate. The Belay Router and the belay-1 model are public. The
router's source is in this repository (`belay-router/`), belay-1 0.2.0-rc1
is published under Apache-2.0 in
[SECBLOK/belay_model](https://github.com/SECBLOK/belay_model), and the
desktop installers now include the router and, on most platforms, belay-1 and
the ONNX Runtime it runs on. Everything in [v0.3.2](RELEASE_NOTES_v0.3.2.md)
still applies.

**On Windows this release changes what an install does.** The installer turns
**Route Claude Code through Belay** on for every account on the computer, and
**Start on boot** stays on as before. Turning either off now needs
administrator rights. An upgrade from 0.3.x turns routing on too, whatever the
app's switch showed before. Read "New defaults on Windows" below before you
install.

## What the router covers

| Where Claude Code runs | Covered | How |
|---|---|---|
| Claude Code in a terminal | yes | Its API address (`ANTHROPIC_BASE_URL`) points at the router. Prompts, tool results and images are inspected; sensitive values are redacted and put back locally. |
| The Claude desktop app's Code tab | yes, with the limits below | Three Claude Code hooks post to the router. That tab keeps its own API address, so the address alone does not reach it. |
| Codex | yes | As in 0.3.x, with `belay router install --agent codex`. Not on by default. |
| The Claude desktop app's Chat tab | **no** | It does not run Claude Code hooks and does not go through the router. |
| Cowork | **not tested** | Treat it as not covered. |

Not inspected, on any of them:

- **An image pasted or attached to a prompt in the Code tab.** Claude Code does
  not give those to hooks. An image the agent opens with a tool is inspected,
  and so is a pasted image in a terminal session.
- **PDFs and other non-text documents.** They are passed through and audited
  as *uninspected*.
- **A prompt in the Code tab cannot be redacted, only blocked.** Claude Code
  does not let a hook rewrite a prompt.
- Content Claude Code adds without a tool call in the Code tab, such as
  `CLAUDE.md` and memory files.

## New defaults on Windows

- **Routing is on after the install, for every account.** Nothing has to be
  switched on. The installer writes one file Belay owns in Claude Code's
  managed settings folder
  (`C:\Program Files\ClaudeCode\managed-settings.d\50-belay-router.json`), a
  start entry that runs the router at sign-in for every account, and a switch
  under `HKLM\SOFTWARE\Belay\Router`. A user's own settings cannot override
  the managed file.
- **Turning it off needs an administrator.** In the app, the switch shows the
  Windows elevation prompt. On the command line, in an elevated terminal:

  ```powershell
  belay router protect disable
  ```

  Without the rights the command changes nothing and prints what to run.
  `belay router protect enable` turns it back on.
- **Start on boot** is the Belay service, as before; removing it needs an
  administrator (`belay install-service --uninstall`, or the app's switch).
  The router is not part of the service: it starts at sign-in, as the account
  that uses Claude Code, and is started again when it stops.
- **Installing cannot lock Claude Code out.** The managed file starts in a
  *pending* form that cannot stop a prompt. It is *armed* (API address set,
  hooks fail closed) only once a Belay router answers and is set to start at
  sign-in. While routing is armed and the router is down, Claude Code cannot
  connect until the router is back:

  | Command | Rights | Effect |
  |---|---|---|
  | `belay router status` | none | Says which state the machine is in, what is wrong and which command fixes it. Works without Claude running. |
  | `belay router start` | none | Starts the router for this account now. |
  | `belay router recover` | administrator | The way out when the router itself is broken: Claude Code connects directly and nothing is inspected, until an administrator runs `belay router protect enable`. |

  With Belay's programs gone or broken, an administrator can delete
  `50-belay-router.json` by hand; it is the only file Belay owns in that
  folder.

- **Upgrades.** An install from 0.3.x or earlier has no switch stored, so the
  first upgrade turns routing on. After that an upgrade keeps what an
  administrator set: off stays off. During an upgrade the installer stops
  the router and removes the managed file, then writes it again. A Claude
  Code session that is open during the upgrade may be unable to connect until
  the new router answers; one started during it connects directly and is not
  inspected until routing is armed again, within a minute of the new router
  answering.
- **Another gateway.** If the installing account's Claude Code already uses an
  `ANTHROPIC_BASE_URL` Belay did not set, the installer leaves routing off.
- **Uninstalling** removes the managed file, the start entry, the switch, the
  uninstalling account's own router settings and the service, and Claude Code
  then connects directly. Another account that ran `belay router install`
  itself keeps its own entries, and Claude Code on that account cannot connect
  until they are removed: run `belay router uninstall --agent claude-code` on
  that account before uninstalling.
- **An account's own routing is not touched.** If you ran `belay router
  install` (or `--hooks`) before, your own copy stays next to the machine's.
  With both, Belay's hooks run twice for your account; `belay router status`
  says so and names the command that removes your copy.
- **What "needs an administrator" means.** On your own computer, where your
  account is an administrator, it is an elevation prompt: a deliberate step,
  not a barrier. On a computer where the user has a standard account, they
  cannot switch routing off. It is not tamper-proof against that user: they
  can end the router (Claude Code then cannot connect), and a program of
  theirs that takes the router's port first would receive what Claude Code
  sends. Installed outside `Program Files`, in a folder they can write, they
  could also replace the router program; on a shared computer, install to
  the default folder.
- **macOS and Linux: nothing is on by default and nothing is enforced.** The
  installers there do not register a service, start the router or write
  managed settings. Routing is per account, with `belay router install`, and
  the account can undo it.

The README section
[On by default on Windows](README.md#on-by-default-on-windows-machine-wide-routing)
has the details.

## Changes

- **The Claude desktop app's Code tab is covered.** `belay router install
  --agent claude-code --hooks` registers three Claude Code hooks that post to
  the router on this machine: tool results are classified and redacted, real
  values are put back where the agent used a placeholder, and a prompt with
  sensitive content is blocked. `belay router status` reports the hooks, warns
  when they are registered twice or could stop every prompt, and names the
  command that fixes each case. Needs Claude Code 2.1.295 or later.
- **Images are read before they are sent.** The router reads an image with a
  local OCR engine (a port of RapidOCR running PaddleOCR's PP-OCRv3 models)
  and classifies the text it holds. An image with sensitive text is replaced
  by its redacted text; one the router cannot read is not sent. The installers
  that carry belay-1 carry the OCR models. An image is checked for the text in
  it, not for what it shows.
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
  v0.4.0. The CI checks above passed on all of them. The new Windows defaults
  have unit tests for every write, and no test run has yet written the real
  managed settings folder, registry or service: that is what this candidate is
  for.
- **Check that your Claude Code reads the managed folder.** `/status` in
  Claude Code lists the managed settings it loaded. Belay does not know which
  Claude Code version first read `managed-settings.d`; on a version that does
  not, routing stays off without an error. Whether the managed API address
  reaches the desktop app's Code tab is untested; the hooks are what cover
  that tab.
- **A managed policy that outranks the folder** (Claude Code's policy value
  under `HKLM\SOFTWARE\Policies\ClaudeCode`, or server-managed settings) makes
  Claude Code ignore Belay's hooks. `belay router status` warns about the
  policy key.
- **One router serves the port for the whole computer.** With two accounts
  signed in at once, the second account's Claude Code goes through the router
  the first account started.
- The installers are unsigned, as before: Windows SmartScreen and macOS
  Gatekeeper warn on first run.
- On Linux and macOS the model runs on the CPU only.
