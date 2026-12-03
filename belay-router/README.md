# belay-router

The Belay Router and the belay-1 classifier it runs, as the `belay-router`
program.

The Belay Router is a local proxy between an AI coding agent (Claude Code,
Codex) and its model API. It classifies every request, swaps secrets and
personal data for placeholders before they leave the machine, and restores
them in the response. belay-1 is an on-device ONNX model that it runs
alongside its rules.

It lives in the `belay-router/` folder of the Belay repository, as its own
Cargo workspace. The program ships inside the Belay Windows installer, next
to `belay.exe`, which forwards `belay router ...` and `belay model ...` here
with the same arguments. The belay-1 weights are published separately, in
[SECBLOK/belay_model](https://github.com/SECBLOK/belay_model).

## Layout

| Path | What it is |
|---|---|
| `router/` | `belay-router` library: the proxy server, request transforms, the placeholder vault, agent setup (`install.rs`), machine-wide routing (`machine.rs`: the rules for Claude Code's managed settings, behind a trait so tests run against a fake), model download (`model_store.rs`) |
| `classifier/` | `belay-classifier` library: the rules classifier and the belay-1 model classifier (`classifier-onnx` feature) |
| `src/` | the `belay-router` program: `router ...` and `model ...` commands, autostart, the router's supervisor (`supervise.rs`), `router protect` / `recover` / `start` (`protect.rs`), `watch` and `status-line` views |

## Build

It builds against Belay's daemon crate (`belayd`, in `../daemon`) for
Belay's shared paths and audit log. From this folder:

```bash
cargo build --release --bin belay-router
cargo test --workspace
```

The `model` feature (on by default) adds belay-1. ONNX Runtime is loaded at
run time from the model folder, `ORT_DYLIB_PATH` or next to the program, so
nothing is downloaded at build time. `--no-default-features` builds a
rules-only router.

The Belay installer build (`scripts/build-windows-installer.ps1`) builds
this program from this folder and bundles it.

## Commands

The program takes the same commands as `belay router` and `belay model`,
with `router` or `model` first:

```bash
belay-router router serve [--background]
belay-router router install --agent claude-code
belay-router router status [--json]
belay-router model pull --from <url or folder>
```

The background router and the logon entry restart this program with these
same arguments.
