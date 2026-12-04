<div align="center">

<img src=".github/readme-assets/lockup.gif" width="380" alt="Belay">

**Detect · Block · Notify — a defense and monitoring layer for AI coding agents.**

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](./LICENSE)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![OWASP Top 10 for Agentic Applications / LLM Top 10 · MITRE ATLAS](https://img.shields.io/badge/mapped%20to-OWASP%20Top%2010%20for%20Agentic%20Apps%20%2F%20LLM%20Top%2010%20%C2%B7%20MITRE%20ATLAS-critical.svg)](#what-it-stops)
[![Discord](https://img.shields.io/badge/Discord-join%20the%20community-5865F2.svg?logo=discord&logoColor=white)](https://discord.gg/pySdeDFy6y)

</div>

Your coding agent has full shell access. One prompt injection in a GitHub issue,
one hallucinated `rm -rf`, one MCP tool response that isn't what it claims to
be — and it's not a bug report anymore, it's your `.env` in a stranger's
webhook or your home directory gone.

**Belay is an open-source, local-first security layer that gates every tool
call an AI coding agent makes** — blocking destructive commands, secret
leaks, and dangerous MCP tool calls in under 100ms, with no LLM in the
decision path, no cloud round-trip, and no phone-home by default.

It auto-detects the agents you already run, **blocks dangerous actions
outright**, escalates ambiguous-but-risky ones to you for a one-tap
**Allow / Deny** (in the terminal, the desktop app, or your phone), and
notifies you when something happens.

<div align="center">
<img src=".github/readme-assets/activity-demo.gif" alt="Belay's live Activity feed showing real attack attempts being blocked in real time — destructive rm -rf, credential exfiltration, fetch-and-exec droppers, all denied" width="720">
</div>

---

## What it stops

- **Secret exfiltration** — `.env` files, API keys, SSH keys, and credentials belonging to *other* AI tools on the same machine
- **Destructive commands** — `rm -rf /`, `curl … | sh`, fetch→chmod→exec droppers — including common evasion shapes (wrapper prefixes, compound chaining, heredocs, split/long flags)
- **Reverse shells** and command-and-control egress
- **MCP tool-response injection markers** — flags embedded "ignore previous instructions"-style content in a tool's response, correlated with any secret-holding session that follows
- **Supply-chain, persistence, privilege-escalation, and recon** patterns
- **Malicious agent skills** — install-time gating plus ongoing drift detection, so a skill that's benign at approval time and swapped later gets re-caught

<div align="center">
<img src=".github/readme-assets/alerts.jpg" alt="Belay's live Alerts feed showing a secret redacted from an MCP response and an injection marker detected in an MCP tool response" width="720">
</div>

Every rule is tagged with the **OWASP Top 10 for Agentic Applications** (from
OWASP's Agentic Security Initiative), **OWASP LLM Top 10**, and **MITRE ATLAS**,
and the static scanner emits **SARIF 2.1.0** straight into your CI's code-scanning tab.

**Known limitation, stated plainly:** command-gate detection is pattern-based, not a
full sandbox — an interpreter-wrapped call that never surfaces a recognizable shell
substring (e.g. a destructive action expressed purely through a scripting language's
own API) can still slip through, and a bare network call to a cloud metadata endpoint
outside a skill's context isn't yet a dedicated command-gate rule. Belay is
defense-in-depth, not a guarantee.

## Supported agents

Most agent-safety tools protect one agent. Belay auto-detects and correctly
instruments 11 — using the *right* native mechanism per agent, not a generic
shim:

| Agent | Interception |
|---|---|
| Claude Code | native hook |
| Codex | native hook |
| Cursor | native hook |
| Hermes | native hook |
| OpenClaw | exec policy |
| Gemini CLI | config policy |
| Goose | config policy |
| Cline | MCP proxy |
| Roo | MCP proxy |
| Antigravity | MCP proxy |
| Opencode | plugin |

More agents land regularly — run `belay detect` to check yours, and see
[MCP proxy](#features) below for wrapping any MCP server Belay doesn't
natively recognize yet.

<div align="center">
<img src=".github/readme-assets/agents.jpg" alt="Belay's Agents view showing claude-code and openclaw detected, with their config paths, MCP servers, and installed skill counts" width="720">
</div>

## Approve from your phone

Step away from your laptop — when a call is an *Ask*, Belay can send the
prompt to a chat app and take your Allow/Deny reply back. Two-way on
**Telegram, Discord, WhatsApp, Matrix, Mattermost, and Slack**; notify-only
on **ntfy, Teams, WeCom, and webhooks**. Enrolment is a one-time pairing
code, and it's **default-deny** — only enrolled approvers can approve, and a
prompt that goes stale is auto-denied, never auto-allowed.

<div align="center">
<img src=".github/readme-assets/telegram-approval.gif" alt="A phone showing a Belay approval request in Telegram — a CRITICAL fetch-and-exec dropper is denied with one tap, then a MEDIUM RISK cross-agent config read arrives with a plain-English explanation of why it matters" width="320">
</div>

## How it works

```
detect  →  protect  →  serve / desktop app
  │           │              │
  │           │              └─ live status, triage, and Allow/Deny in the desktop UI
  │           └─ gate every tool call: Deny > Ask > Allow (fail-closed)
  └─ find the AI agents installed on this machine
```

Belay gates each tool call deterministically. A **Deny** can never be downgraded
by the dev-toolchain allowlist; an **Ask** waits for a human decision and denies on
timeout. Run with `--observe` first to tune in log-only mode before enforcing.

## How Belay is different

- **Broader than a command blocklist.** Tools that only block destructive shell
  commands don't cover secret exfiltration, MCP tool-call abuse, malicious
  agent skills, or host-level egress. Belay gates all of them from one rule
  catalog.
- **Gates the tool call, not just the shell.** Belay sits at the agent's
  tool-call boundary across native hooks (Claude Code, Codex, Cursor,
  Hermes), config policy (Gemini, Goose), and an MCP proxy (any MCP server) —
  not one integration surface.
- **Local-first, not a SaaS.** No cloud dependency, no LLM in the decision
  path, no phone-home by default, self-hostable, and the AGPL-3.0 source is
  yours to read end to end — inspect exactly what it does before you trust it
  with shell access.

## Features

- **Runtime gating at the tool-call boundary** — native hooks for Claude Code,
  Codex, Cursor, and Hermes; config-policy for Gemini and Goose; exec-policy
  for OpenClaw. PostToolUse redacts secret-shaped strings from tool output.
- **MCP proxy** (`mcp-proxy`) — wrap any MCP server so every `tools/call` is
  gated; fail-closed. Also scans tool *responses* for embedded injection
  markers and alerts, correlated against any secret-holding session.
- **Belay Router** (preview, not in the release downloads yet) — a local proxy between Claude Code or Codex
  and its model API that redacts secrets and card, bank and ID numbers from every request,
  prompts and `CLAUDE.md` included, before it leaves the machine. See [Belay Router](#belay-router-preview).
- **Deterministic rule catalog** — secrets, egress, destructive, RCE, supply-chain,
  persistence, priv-esc, recon, config-tamper, plus **arm→sink** and **"lethal-trifecta"**
  session correlation.
- **Skill security scanning** — a dedicated scanner for AI-agent skills: prompt-injection,
  SSRF/cloud-metadata theft, credential snooping, tool-description poisoning, and
  anti-refusal manipulation, checked at install time *and* on an ongoing directory watch
  with content-hash-keyed trust so a skill can't be swapped for something malicious after
  approval without re-triggering review.
- **Human-in-the-loop approvals** — Allow / Deny in the terminal, the desktop app, or a
  chat app (see [Approve from your phone](#approve-from-your-phone)); timeout denies.
- **Explain & Advise** — every verdict carries a plain-English "why is this risky / what to do"
  explanation. An **optional** AI explainer (OFF by default, bring-your-own-key: local Ollama or
  a cloud provider) can add a second opinion. It is advisory only — it never makes or changes a
  decision, and secrets/paths are redacted before anything is sent.
- **Static pre-install scanner** (`scan`) — patterns, AST, taint, YARA, and OSV analyzers
  with provenance-weighted scoring and **SARIF** output for CI. An optional `--llm` cascade
  can filter false positives; with no API keys it runs fully local and heuristic-only.
- **Tamper-evident audit** — a hash-chained audit log plus `evidence build` / `evidence verify`
  (SHA-256 manifest over findings + SARIF).
- **Honeypot canaries** — decoy credential files that trip a Critical verdict on read or egress.
- **Host control** — a native Rust firewall and a bundled per-ecosystem vulnerability DB,
  with **no external tools** and **no NVD key required**. The vuln DB surfaces **CISA KEV**
  (known-exploited) badges and **EPSS** exploit-probability scores, and outbound destinations
  can be annotated with reverse-DNS + ASN / owner / country (display-only — never gates).
- **Desktop app** (Tauri 2, Windows/macOS/Linux) — system-tray status, a live dashboard,
  real-time Alerts feed, per-agent protection detail, and privacy-safe notifications
  (category only — never your paths or commands).

## Install

**Linux & macOS (CLI):**

```bash
curl -fsSL https://dl.belay.secblok.io/install.sh | bash
```

**Windows (desktop app, PowerShell 5.1+):**

```powershell
irm https://dl.belay.secblok.io/install.ps1 | iex
```

Prefer not to pipe a script for a *security tool*, understandably — read it first,
or grab a direct binary and verify its checksum yourself:

```bash
# Read before running
curl -fsSL https://dl.belay.secblok.io/install.sh -o install.sh
less install.sh && bash install.sh

# ...or download a checksummed desktop installer directly
# Windows:      belay-setup-x64.exe
# macOS (arm):  belay-aarch64.dmg     macOS (Intel): belay-x64.dmg
# Linux (.deb): belay-amd64.deb       Linux (AppImage): belay-amd64.AppImage
# https://github.com/SECBLOK/belay/releases/latest
```

Every download is checked against a published `SHA256SUMS`/`.sha256` before
installing, refusing on a mismatch. The Windows and macOS installers are
currently **unsigned** while a code-signing/notarization certificate is
pending — Windows SmartScreen and macOS Gatekeeper may warn on first run
("More info → Run anyway" / right-click → Open).

Uninstall anytime with `belay uninstall` (add `--purge` to also remove `~/.belay`).

## Quick start

Once installed, drive Belay with the `belay` binary already on your `PATH`
(or launch the desktop app, which walks you through the same flow):

```bash
# 1. See which agents are installed
belay detect

# 2. Protect one in log-only mode first (tune, no enforcement)
belay protect <agent> --observe

# 3. Enforce
belay protect <agent>

# 4. Run the local backend (the desktop app renders the UI)
belay serve
```

Review activity with `belay status` (the last audit rows) and `belay logs` (a longer
tail).

> `belay serve` exposes a **local API + SSE backend on `127.0.0.1`** — it is not a
> web dashboard. The **desktop app** is the user interface. Enable boot-start with
> `belay install-service --enable` (systemd / launchd).

### Build from source

Contributors can build the single static binary from a checkout:

```bash
cargo build --release --bin belay
```

The primary Linux target is a fully-static **musl** build (`--target
x86_64-unknown-linux-musl`), which needs the musl toolchain — install `musl-tools`
(Debian/Ubuntu: `sudo apt install musl-tools`) so `musl-gcc` is available.

Contributions are welcome — see [`CONTRIBUTING.md`](./CONTRIBUTING.md). Contributions
require a CLA + DCO sign-off.

## Belay Router (preview)

Hooks gate tool calls, but they never see what goes into the model: the system
prompt, `CLAUDE.md`, the text you paste into a prompt, or `count_tokens`
traffic. **Belay Router** is a local reverse proxy on `127.0.0.1:8788` that
sits between the agent (Claude Code or Codex) and its model API and inspects
*every* outbound request. For each request it does one of three things:

- **allow** it unchanged;
- **redact** sensitive values to typed placeholders such as
  `⟦BELAY:SECRET.API_KEY:1⟧`. A per-session vault keeps those placeholders
  byte-stable across turns, so prompt caching and thinking signatures keep
  working;
- **block** it with an HTTP 400 and `x-should-retry: false`, before anything
  leaves the machine.

<div align="center">
<img src=".github/readme-assets/router-redaction.jpg" alt="Claude Code in a PowerShell terminal, routed through Belay Router. The prompt asks it to deploy with a Postgres connection string and an AWS access key. Claude answers that the credentials never reached it because Belay replaced them with placeholders, declines to deploy with them, and asks for the secrets as environment variables instead. Belay's status line at the bottom reads: enforce, last: REDACT PII.PERSON_NAME ×13, SECRET.CONNECTION_STRING ×5, +2 more, 23 blocks (3 cached), 9.3 s" width="720">
</div>

The connection string and key in this prompt are demo values. The model only
received placeholders, which is why it refuses to use them. Its reply still
shows the real values because the router puts `SECRET.*` values back into the
streamed response on your machine (`--restore`, default `secrets`), so the
agent's own tools can use them; the real values were never sent upstream.

The last line of the screenshot is Belay's status line for Claude Code
(`belay router status-line`). It shows the mode (`enforce` or `observe`),
the last decision and its most frequent labels, how many blocks of the
request were checked and how many of those came from the session cache, the
classification time, and how long ago it was. A window that does not go through the router says so, and a
routed window whose router is down warns that its requests will fail.

Values are restored in `text_delta` and tool-call arguments. Thinking blocks,
signatures, `tools` and the system attribution block are never touched.

The rule-based classifier covers provider key formats,
PEM private keys, Luhn-checked cards, IBAN mod-97, ABA routing numbers, SSNs
and keyword+entropy secrets. The **belay-1** model, an on-device ONNX
classifier, runs alongside the rules when it is present: it adds names,
low-entropy passwords and other context-dependent values (PII, PHI and
financial data), and a rule hit is never downgraded. With belay-1 loaded, the
machine owner's own name and email are treated as sensitive too. They are
redacted like anyone else's, and restored in responses by default because
paths on your machine often contain them. They are taken from the OS account name and your
global git `user.name` / `user.email`, or from `BELAY_IDENTITY_NAMES`,
`BELAY_IDENTITY_FIRST_NAMES` and `BELAY_IDENTITY_EMAILS` (`;`-separated);
`BELAY_IDENTITY=off` turns this off.

**belay-1 (preview)** is published on its own, under Apache-2.0, in
[SECBLOK/belay_model](https://github.com/SECBLOK/belay_model). The Windows,
Linux and Apple Silicon macOS installers include it. Elsewhere, with the
router installed, this downloads it from there, checks it against the hash
pinned in the router and installs it:

```bash
belay model pull
```

The model needs ONNX Runtime, which those installers include too. Otherwise
the router looks for it next to the model, at `ORT_DYLIB_PATH`, or with the
installed program.

Without it the router runs the rule-based classifier only; its startup line
names the classifier in use.

### Availability

The router is a separate program, `belay-router`. Its source is in the
[`belay-router/`](belay-router/) folder of this repository, as its own Cargo
workspace (`cargo build --release --manifest-path belay-router/Cargo.toml`).
From the next release, the desktop installers include the router:

| Installer | Router | belay-1 and ONNX Runtime |
|---|---|---|
| Windows (`belay-setup-x64.exe`) | yes | yes, ONNX Runtime with DirectML (any DirectX 12 GPU, else the CPU) |
| Linux (`.deb`, `.AppImage`, x64) | yes | yes, CPU |
| macOS, Apple Silicon (`belay-aarch64.dmg`) | yes | yes, CPU (macOS 14 or later) |
| macOS, Intel (`belay-x64.dmg`) | yes | no: ONNX Runtime 1.24.4 has no Intel macOS build, so the router runs its rules only |

Where the last column says yes, the installer also carries the OCR models the
router reads images with (they run on the same ONNX Runtime).

The plain `belay-<target>` downloads are the `belay` program alone.
Where it is installed next to `belay`, `belay router ...` and
`belay model ...` run it with the same arguments. Where it is not, those
commands say so and exit with code 3, and the desktop app hides its routing
switch. The commands in the rest of this section need the router.

On Windows, `scripts/build-windows-installer.ps1 -NoRouter` builds the
desktop installer without the router. Without `-NoRouter` it also builds
the router from `belay-router/` (or `-RouterDir`) and bundles it, and belay-1 if it finds the model and ONNX Runtime files (in
`$env:BELAY_MODELS_DIR\belay-1` or `%ProgramData%\Belay\models\belay-1` by
default); `-AllowNoModel` lets the build go ahead without them, giving a
rules-only router. With belay-1 it also bundles the OCR models when a
`belay-ocr` folder sits next to the model folder (or `-OcrDir` names one). When you upgrade an install built this way, the Belay
service restarts on its own, and if autostart is on the router comes back
when the desktop app opens.

### On by default on Windows: machine-wide routing

The Windows desktop installer turns **Route Claude Code through Belay** on for
every account on the computer. Nothing has to be switched on after the install,
and from then on turning it off needs administrator rights: from the app's
switch, and from the command line. It covers both ways Claude Code runs:

- **Claude Code in a terminal**, through its API address (`ANTHROPIC_BASE_URL`);
- **the Claude desktop app's Code tab**, through Belay's three hooks (that tab
  keeps its own API address, so the address alone does not reach it).

The installer runs elevated and writes three things only an administrator can
change:

| What | Where | What it does |
|---|---|---|
| Claude Code's API address and Belay's hooks | `C:\Program Files\ClaudeCode\managed-settings.d\50-belay-router.json` | Claude Code merges every file in this folder into its managed settings. Nothing in a user's or a project's settings overrides a managed key, and a user's `disableAllHooks` does not switch managed hooks off. Belay owns this one file and edits no other. |
| The router's start entry | `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`, value `BelayRouter` | Starts `belay router supervise` at sign-in for every account. The router runs as the signed-in account, never elevated, and is started again when it stops. |
| The switch | `HKLM\SOFTWARE\Belay\Router` | `on`, `paused` or `off`, and the port. An upgrade reads it, so an administrator's "off" stays off. |

**Start on boot** is the other switch: the Belay service, which the installer
registers and starts, and which only an administrator can remove. The router is
not part of that service. It starts at sign-in, not at boot, because it runs as
the account that uses Claude Code.

#### It cannot lock Claude Code out by being installed

A router address with no router behind it stops Claude Code. So the managed
settings file has two forms:

- **pending**: the hooks only, fail open, and no API address. Nothing in it can
  stop a prompt. This is what the installer writes.
- **armed**: the API address, and the hooks fail closed. Written only when a
  Belay router answers on the port, it was not started from inside Claude, and
  the start entry is in place.

The Belay service looks every 15 seconds and arms the file once the router
answers. It never takes an armed file back, and it never writes over a file it
cannot read: if stopping the router, or holding the file open, disarmed
routing, that would be the way to turn routing off without the rights to. So
while routing is armed and the router is down, Claude Code cannot
connect, in a terminal and in the Code tab, until the router is back. Three
things keep that short:

- the router is supervised: when it exits it is started again after 1 second,
  then 2, 4, up to a minute between tries;
- `belay router start` starts it by hand, with no administrator rights;
- `belay router recover`, **run as administrator**, is the way out when the
  router itself is broken: it puts the file back in its pending form, so Claude
  Code connects directly and nothing is inspected, and it stays that way until
  an administrator runs `belay router protect enable` again. It works when the
  switch in the registry is missing or holds something else.
- If Belay's programs themselves are gone or broken, an administrator can
  delete the file by hand; it is the only file Belay owns in that folder:

  ```powershell
  Remove-Item "$env:ProgramFiles\ClaudeCode\managed-settings.d\50-belay-router.json"
  ```

`belay router status` works without Claude running and says which of these
states the machine is in, what is wrong, and which command fixes it.

| Command | Rights | Effect |
|---|---|---|
| `belay router status` | none | The switch, the file's form, the start entry, whether the router answers, and what to run if something is wrong. `belay router protect status --json` gives the machine-wide part alone. |
| `belay router start` | none | Start the supervised router for this account now. Run it in a terminal outside Claude. |
| `belay router recover` | administrator | Let Claude Code through uninspected (pending form, switch `paused`). |
| `belay router protect enable` | administrator | Turn routing on for every account. Armed at once when the router answers, otherwise within a minute of it answering. `--port` picks another port. |
| `belay router protect disable` | administrator | Turn it off: removes the file and the start entry and sets the switch `off`. |

Run without the rights, the three administrator commands change nothing and
print the command to run in an elevated terminal. They never ask for elevation
themselves; the app's switch shows the Windows prompt.

#### What "needs an administrator" means, and what it does not

- On your own computer, where your account is an administrator, it means a
  Windows elevation prompt. That is a deliberate step, not a barrier.
- On a computer where the user has a standard account, they cannot switch
  routing off: not in the app, not on the command line, not by editing their
  own settings files.
- It is not tamper-proof against that user. They can end the router process
  (Claude Code then cannot connect; it is not let through), and a program of
  theirs that takes the router's port before the router does would receive
  what Claude Code sends. Belay does not defend against either here.
- The start entry runs the router program from the folder Belay is installed
  in. Installed outside `Program Files`, in a folder an account without rights
  can write, that account could replace the program the others run at
  sign-in. `belay router protect enable` warns when the program is outside
  `Program Files`. On a shared computer, install to the default folder.
- One router serves the port for the whole computer. With two accounts signed
  in at the same time, the second account's Claude Code goes through the
  router the first account started, which runs as the first account.
- A managed policy that outranks the folder (Claude Code's policy value under
  `HKLM\SOFTWARE\Policies\ClaudeCode`, or server-managed settings) makes Claude
  Code ignore the hooks in Belay's file, while it still reads the API address.
  `belay router status` warns about the policy key. Whoever manages that
  policy has to add Belay's hooks to it.
- Check that your Claude Code reads the folder: `/status` in Claude Code lists
  the managed settings it loaded. Belay does not know which Claude Code
  version first read `managed-settings.d`.
- If Claude Code on this computer already goes through another gateway (an
  `ANTHROPIC_BASE_URL` Belay did not set, in the installing account's settings
  or environment), the installer leaves routing off. Other accounts are not
  looked at: with routing on, the managed address replaces theirs.

#### Upgrades

An install that predates this (0.3.x and earlier) has no
switch stored, so **the first upgrade turns routing on**, whatever the app's
switch showed before. After that an upgrade keeps what an administrator set:
`off` stays off, `paused` stays paused, the port stays. During an upgrade the
installer stops the router, removes the managed settings file, and writes it
again in its pending form once the new files are in place. A Claude Code
session that is open during the upgrade may be unable to connect until the new
router answers. A session started during the upgrade connects directly and is
not inspected, until routing is armed again within a minute of the new router
answering. An upgrade that is cancelled or fails half way leaves the file
removed, not armed.

An account's own routing (from `belay router install`) is not touched by any
of this. On the same port it does no harm to routing, but Belay's hooks are
then registered twice for that account and every prompt and tool result is
inspected twice; `belay router status` says so and names the commands that
remove the account's own copy (`belay router uninstall --agent claude-code`,
and the same with `--hooks`).

#### macOS and Linux

Nothing is on by default and nothing is enforced on macOS or Linux in this
release. The installers there do not register a service, do not start the
router and do not write managed settings. Routing is per account, with the
commands below, and the account can undo it. The `protect` and `recover`
commands say so and change nothing.

#### Uninstalling

The Windows uninstaller removes the managed settings file first, then the
start entry and the switch, the uninstalling account's own router settings and
logon entries, and the Belay service. Claude Code then connects directly. It
cannot reach other accounts' own settings: one that ran `belay router install`
itself keeps `ANTHROPIC_BASE_URL` (and the hooks) in its
`~/.claude/settings.json`, and Claude Code on that account cannot connect
until `belay router uninstall --agent claude-code` is run on that account
before the uninstall, or those entries are deleted by hand after it. To remove everything by hand instead, as administrator:

```powershell
belay router protect disable --purge
```

### Claude Code

On Windows with the desktop installer this is already set for every account
(see above). The commands here are the per-account way: for macOS and Linux,
and for a router installed without the desktop installer.

```bash
belay router install --agent claude-code
belay router serve --background          # macOS/Linux: install does not start it
```

This sets `env.ANTHROPIC_BASE_URL` to `http://127.0.0.1:8788` in
`~/.claude/settings.json`, so Claude Code started from a terminal goes through
the router. On Windows it also turns on a per-user logon entry that runs
`belay router serve --background` (no admin rights), and starts the router in
the background now if nothing is listening on the port. `--no-autostart`
skips both. On macOS and Linux, keep the router running yourself, for example
with `belay router serve --background` from your login session.

To try it in one terminal without changing any settings (PowerShell, as in
the screenshot above):

```powershell
belay router serve --background
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8788"; claude
```

`install` backs up `settings.json` once, to `settings.json.belay-router-backup`.
It refuses to replace an existing `ANTHROPIC_BASE_URL` unless you pass `--force`.
It works with both API keys and a claude.ai login, because the router forwards
`Authorization`, `x-api-key` and `anthropic-beta` verbatim. To stop users bypassing
the router, put `ANTHROPIC_BASE_URL` in managed settings together with
`allowedProviders: ["customEndpoint"]`.

To get the status line shown above, add this to `~/.claude/settings.json`:

```json
"statusLine": { "type": "command", "command": "belay router status-line" }
```

### Claude Code in the Claude desktop app

The desktop app's Code tab keeps its own API address, so the setting above
does not reach it. For those sessions Belay registers three Claude Code hooks
instead. Each one posts to the router on this machine before the model sees
anything:

```bash
belay router install --agent claude-code --hooks
```

| Hook | What the router does |
|---|---|
| `PostToolUse` | Classifies every string and image in a tool's result (a file read, command output, a search, an MCP tool). Sensitive values are replaced by the session's placeholders, an image with sensitive text by the text read from it, and a result that blocks by a notice. |
| `PreToolUse` | Puts the real values back where the agent used a placeholder in a tool's input, under the same restore policy as routed traffic. It does not approve the call: your permission rules still decide. |
| `UserPromptSubmit` | Blocks a prompt with sensitive content. Claude Code does not let a hook rewrite a prompt, so a prompt cannot be redacted. |

This writes the hooks to `~/.claude/settings.json` (backed up once, your other
hooks untouched). On Windows it also starts the router and makes it start at
logon on the port the hooks post to; if the logon entry already starts a
router on another port, that entry stays and the hooks get one of their own.
Every Claude Code session on the account then runs the hooks, in the desktop
app's Code tab and in a terminal. `belay router watch` shows their decisions
(endpoint `/belay/hook`), and `belay router uninstall --agent claude-code
--hooks` removes them. A terminal session that has both the router address and
the hooks is inspected at both points, with the same placeholders. This needs
Claude Code 2.1.295 or later (tested with 2.1.333).

#### What happens while the router is stopped

Each hook says what Claude Code does when it cannot reach the router
(`onFailure`):

- **Fail closed** (`"block"`): prompts are not sent and tools do not run. All
  three hooks are needed for that: a `PostToolUse` hook on its own does not
  hold a tool's result back, and it is the `PreToolUse` hook that stops the
  call before it runs.
- **Fail open** (`"continue"`): prompts and tool results reach the model
  uninspected until the router is back.

Fail closed with no router means Claude Code refuses every prompt, in every
session, and you cannot ask it for help with that. So `install --hooks`
registers the hooks fail closed only when all of this holds:

- a Belay router answers on the hook port,
- it was not started from inside a Claude session (the desktop app and Claude
  Code stop what they started when they quit), and
- a logon entry starts a router on that port.

Otherwise the hooks are registered fail open, and the command says which
condition failed. The usual way to get fail closed is to run the install
command in a terminal of your own, outside Claude, without `--no-autostart`.

| Flag | Effect |
|---|---|
| `--fail-closed` | Register the hooks fail closed whatever is known about the router. The command warns when no router is sure to be there. |
| `--fail-open` | Register them fail open. |
| `--no-autostart` | Do not start the router or change what starts at logon. On its own this now gives fail open unless a router already runs outside Claude and starts at logon. |

On macOS and Linux Belay has no logon autostart yet, so the hooks are fail open
unless you pass `--fail-closed` and start `belay router serve --background`
with your login session yourself.

#### If Claude Code refuses every prompt

The message is `connect ECONNREFUSED 127.0.0.1:<port> ... blocking because
onFailure is "block"`: the hooks are fail closed and no router is running.
Claude Code cannot help while it is in this state. In a terminal outside
Claude, either start the router:

```bash
belay router serve --background              # add --port <port> if the hooks use another port
```

or remove the hooks, then put them back when the router is running:

```bash
belay router uninstall --agent claude-code --hooks
```

Both work with Claude Code open; the next prompt goes through. Do not edit
`onFailure` by hand: Claude Code accepts only `"block"` and `"continue"`, and
it ignores a whole settings file that holds any other value, with every hook
and permission rule in it. Running the install command again rewrites Belay's
hooks, whatever they held. Install and uninstall read a `settings.json` saved
with a byte-order mark (Windows PowerShell adds one) and write it without.

`belay router status` shows where things stand:

```text
claude code hooks: registered in ~/.claude/settings.json (http://127.0.0.1:8788/belay/hook), fail closed (onFailure "block": no router, no prompts and no tools)
hook router on 127.0.0.1:8788: running (pid 4242), started outside Claude; starts at logon
```

It prints a warning when the hooks block on failure and the router is not
running, was started from inside Claude, or does not start at logon; when a
hook holds an `onFailure` value Claude Code rejects; and when the same hooks
are registered in more than one place. Besides the settings file it looks at
Claude Code's policy key (`HKCU` and `HKLM\SOFTWARE\Policies\ClaudeCode`,
value `Settings`) and the managed settings file. Hooks registered in two of
those all run, so a running router inspects every prompt and tool result
twice; the warning names the command that removes each copy. Project settings
files are not looked at. `belay router status --json` has the same facts under
`claude_code.hooks` (`on_failure`, `router`, `registrations`, `duplicate`,
`lockout_risk`, `locked_out`, `warnings`).

What hooks do not cover, compared with routed traffic:

- A prompt is blocked, not redacted. A prompt whose only findings are your own
  identity values (your name, paths on this machine) is sent as typed.
  A path in your own folder counts as yours only when nothing below the
  folder holds a space: a path with a spaced folder name below it is still
  held back, because the words behind a path can look like one.
- Images pasted or attached to a prompt are not given to hooks, so they are
  not inspected. An image the agent opens with a tool is.
- Content Claude Code adds without a tool call, such as `CLAUDE.md` and memory
  files, is not seen.
- A value put back into a tool's input is written to the session's local
  transcript.
- The desktop app's Chat tab does not run Claude Code hooks and is not
  covered. Cowork has not been tested.

### Codex

```bash
belay router install --agent codex       # edits ~/.codex/config.toml (or $CODEX_HOME)
belay router serve --background          # macOS/Linux: install does not start it
```

As with Claude Code, on Windows this also turns on autostart and starts the
router (`--no-autostart` skips both). It adds `model_provider = "belay"` and
the following provider block:

```toml
[model_providers.belay]
name = "Belay Router"
base_url = "http://127.0.0.1:8788/codex"
wire_api = "responses"
requires_openai_auth = true   # keep your ChatGPT login / API key
supports_websockets = false   # WebSocket frames would bypass inspection
```

Requests that carry a ChatGPT login go to `chatgpt.com/backend-api/codex`, and
API-key requests go to `api.openai.com/v1`. Codex ignores provider settings in
project-local config, so a repository cannot opt itself out.

### Keeping it running

The router is fail-closed: while it is down, a routed agent cannot reach its
model API.
With `autostart enable` and `install`, the logon entry starts the router once;
with machine-wide routing on Windows it is supervised and comes back by itself.

| Command | Effect |
|---|---|
| `belay router serve` | Run the router in the foreground. |
| `belay router start` | Start the router supervised: it is started again when it exits (after 1 second, doubling to a minute). What the start entry for every account runs at sign-in (`belay router supervise --background`). |
| `belay router serve --background` | Start it with no window and return once it listens, or say why it did not start (`--no-wait` returns at once). Logs to `~/.belay/router.log`, moved to `router.log.old` past 1 MB. Does nothing when a router already listens on the port. |
| `belay router autostart enable` | Windows: start the router at logon with a per-user entry that runs `serve --background`. |
| `belay router autostart disable` | Stop starting it at logon, the hooks' own entry included. A running router keeps running. Warns when hooks that fail closed are left without a router at the next logon. |
| `belay router autostart status` | Whether autostart is on (and the hooks' own entry, if there is one), whether a router listens on the default port, and where its log is. |
| `belay router autostart resume` | Run the logon entries now, if autostart is on. The desktop app runs this when it opens. |
| `belay router status` | Whether Claude Code and Codex are routed, where Claude Code's hooks are registered and how they fail, the router on the hook port (running, started inside or outside Claude, starts at logon), autostart, and warnings. `--json` for one JSON object. Read-only. |
| `belay router watch` | Each decision as it happens: decision, mode, labels, where in the request, cached blocks and time (`--last N`, default 10; `--no-follow`; `--brief`). Read from the audit log; no content is shown. |
| `belay router uninstall --agent claude-code\|codex` | Undo `install` (only what Belay set). Autostart stays on, since another agent may still use the router; `autostart disable` turns it off. |
| `belay router protect enable\|disable\|status`, `belay router recover` | Windows: machine-wide routing, see [above](#on-by-default-on-windows-machine-wide-routing). |
| `belay router install --agent claude-code --hooks` | Register the three hooks for sessions the router address does not reach (the Claude desktop app's Code tab). Fail closed only when a router is running outside Claude and starts at logon, otherwise fail open; `--fail-closed` and `--fail-open` choose. `uninstall --agent claude-code --hooks` removes them, with the logon entry that existed only for them, and nothing else. |

### Modes and options

Options for `belay router serve`:

| Flag | Effect |
|---|---|
| `--port <n>` | Listen port on `127.0.0.1` (default `8788`). Pass the same `--port` to `install`. |
| `--profile balanced` (default) | Redact isolated values, private keys included. Block 3+ card numbers, a card number with its CVV, and 5+ national IDs. Fail closed: a request that can't be parsed or classified is blocked. |
| `--profile strict` | Also block any financial or national-ID value. |
| `--observe` | Classify and audit only. The original bytes are forwarded and nothing is blocked or restored. Same as `--profile observe`. |
| `--restore secrets\|all\|none` | Which placeholders are put back in responses (default `secrets`: `SECRET.*` values and the owner's own identity). |
| `--reject-count-tokens` | Answer `count_tokens` with 404 instead of redacting it. Claude Code then estimates locally. |
| `--model <dir>` | Run belay-1 from this directory with the rules (needs a `belay-router` built with its `model` feature, as the installer's is). The directory holds the ONNX export and its `manifest.json`, and every file is SHA-256 checked. A directory given here or in `$BELAY_MODEL_DIR` must load, or the router refuses to start. Without either, the router tries belay-1 in the models folders (`belay model path` lists them; `$BELAY_MODELS_DIR` replaces them), then the copy an installer bundled (in a `models` folder next to the router program on Windows, in `/usr/lib/Belay` on Linux, in `Contents/Resources` on macOS); a copy that cannot load (a failed file check, no ONNX Runtime) is skipped with a warning, and if none loads the router runs rules only. ONNX Runtime (`onnxruntime.dll`, `libonnxruntime.so` or `libonnxruntime.dylib`) is looked for next to the model, then at `$ORT_DYLIB_PATH`, then where the installer bundled it. `$BELAY_MODEL_DEVICE` picks `auto` (default: CUDA, then DirectML on Windows, then CPU), `cpu`, `cuda[:N]` or `directml[:N]`. |

**A block is withheld afterwards, so the session goes on.** The request that
brings blocked content in (a file read, a tool result, a prompt) is blocked and
the agent shows the error. That content stays in the agent's conversation
history, which it sends again with every later request. On those requests the
router withholds it: its text is replaced by a notice naming what was found
(for example "card number with security code"), never the values, and the rest
of the request goes out. So after a block you can carry on (even with "ok"), and
the model only learns that Belay withheld something. A blocked block's values
are never added to the session vault, and withholding does not depend on the
router's cache. Private keys are redacted rather than blocked: the key leaves as
`⟦BELAY:SECRET.PRIVATE_KEY:n⟧` and the audit row records it. The block is
decided on the text with its keys replaced, so a key next to a card number and
its CVV is still blocked.

**Images are read before they are sent.** belay-1 reads text, so the router
first reads an image with a local OCR engine and then classifies the text it
holds, like any other content (kind `image_ocr`). This covers images you paste
or attach and images a tool returns (for example when the agent opens a
screenshot or a scan).

- An image with no text, or with nothing sensitive in its text, is sent
  unchanged.
- An image with sensitive text is not sent. Its place in the request is taken
  by the text Belay read from it, with the sensitive values replaced by
  placeholders, so the model can still work with the rest.
- An image whose text blocks (bulk personal records, health facts about a named
  person, a card number with its security code) blocks the request, and is
  withheld afterwards like any other blocked content.
- An image the router cannot read is not sent either, and its place is taken
  by a notice saying so. That is the case when no OCR models are installed
  (the Intel macOS installer, a router installed without them), for an image
  given as a URL or a file id instead of data, for an animated PNG or WebP, a
  GIF with more than 8 frames, and for files over 20 MB or 40 megapixels.
  With `--observe` such an image is sent and logged as *uninspected*.

The OCR engine is a port of RapidOCR 1.2.3 running PaddleOCR's PP-OCRv3
models, the engine belay-1's image training data was read with, so belay-1
sees the same kind of text, misreadings included. It runs on the CPU and takes
about one to three seconds for a screen-sized image, once per image per
session. The router looks for the models in a `belay-ocr` folder next to
`belay-1` (in the models folders, then where an installer bundled them), or in
`$BELAY_OCR_DIR`; `belay model path` says whether it found them. Each file is
checked against a SHA-256 pinned in the router. `scripts/fetch-ocr-models.py`
downloads them.

Each decision is appended to Belay's audit log (`event: "router/request"`), or
to `~/.belay/router-audit.ndjson` when that log is not writable by your user.
An entry records labels, offsets and an HMAC of each value under a local key,
and never the raw content or credentials.

> **Known limits (preview).** Anthropic's gateway guidance asks proxies to
> "inspect without modifying". Redaction here is deterministic per session, but
> it is still a body rewrite, so validate it with your own workload first.
> PDFs and other non-text documents are audited as *uninspected* and passed
> through. An image is checked for the text OCR can read in it, not for what
> it shows: a photo of a face or a diagram carries no text to classify, and
> small, low-contrast or handwritten text can be misread or missed (the OCR
> models read Latin script and Chinese).
> Proxying a subscription (Claude Pro/Max or ChatGPT) login through a
> content-modifying proxy has not been cleared against either provider's
> terms. A few Claude Code calls go straight to `api.anthropic.com`
> regardless of `ANTHROPIC_BASE_URL`: the fast-mode check and the WebFetch
> preflight (disable it with `skipWebFetchPreflight`).
>
> Claude Code sessions inside the Claude desktop app are not routed: the app
> sets its own `ANTHROPIC_BASE_URL` for them, which wins over
> `~/.claude/settings.json`. Claude Code started from a terminal is routed.
> `belay router install --agent claude-code --hooks` covers the desktop app's
> Code tab with hooks instead, within the limits listed in that section, and
> Belay's hook gate covers those sessions either way. The desktop app's chat
> is neither routed nor covered by hooks.
>
> Autostart is Windows-only. Classification adds time to each request, most
> on the first requests of a fresh session; repeated blocks are then answered
> from the session cache.

## Platform support

| Platform | CLI | Desktop app |
|----------|-----|-------------|
| **Linux x86_64** | Released — fully-static musl build, runs on any libc | Released — `.deb` / `.AppImage` |
| **macOS** (Intel + Apple Silicon) | Released | Released — `.dmg`, both architectures |
| **Windows** | Released | Released — NSIS installer (unsigned, cert pending) |
| **Linux aarch64** | Coming soon | Coming soon |

## FAQ

**How do I stop my AI coding agent from running `rm -rf` or other destructive commands?**
Install Belay and run `belay protect <agent>`. Destructive commands — including common
evasion shapes like wrapper prefixes, compound chaining, and heredocs — are denied
outright at the tool-call boundary before they execute.

**Can an AI agent leak my API keys or `.env` secrets?**
Not once protected — Belay's rule catalog denies reads/egress of secret-shaped strings
and redacts them from tool output; honeypot canary files trigger a Critical verdict on
any access. A secret you paste into a prompt never passes through a tool call, so the
hooks don't see it; the [Belay Router](#belay-router-preview) (preview) replaces it with
a placeholder before the request leaves your machine.

**Does Belay work with Claude Code, Cursor, Codex, Cline, and Gemini CLI?**
Yes — see [Supported agents](#supported-agents) for the full list and how each is
intercepted.

**What's the difference between an AI agent security tool and a network firewall?**
A firewall controls network traffic; Belay controls what an *agent* is allowed to do at
the tool-call level — reading files, running commands, calling MCP tools — before any
of it reaches the OS or network. (Belay also includes a native host firewall as one
layer among several — see [Features](#features).)

**Is there an open-source alternative to a hosted AI-agent-safety SaaS?**
Yes — Belay's Community edition is AGPL-3.0-or-later, local-first, and self-hostable;
no telemetry, no phone-home. See [Editions & licensing](#editions--licensing).

## Documentation

Full docs live at **https://belay.secblok.io/doc** (landing page:
https://belay.secblok.io) — guides, the complete CLI reference, and configuration.

## Editions & licensing

Belay is **open-core**.

- **Community** — everything above, free and open source under **AGPL-3.0-or-later**.
- **Enterprise** — a commercial license adds centralized capabilities: fleet management,
  organizations / multi-tenancy, device management & enrollment, cross-device correlation,
  SSO (OIDC) + SCIM, a hosted/curated advisory feed (EPSS + CISA-KEV enrichment), audit
  push, and compliance reporting.

For AGPL-incompatible use or the Enterprise edition, see [`COMMERCIAL-LICENSE.md`](./COMMERCIAL-LICENSE.md)
or contact **hello@secblok.io**.

Published by **SECBLOK** (Secblok Pty Ltd) · https://www.secblok.io

---

<div align="center">
<sub>Belay is defense-in-depth for AI agents, not a guarantee. Review the docs for its
documented limits (e.g. syscall-level prevention requires elevated privileges and is out of
scope by design).</sub>
</div>
