//! `belay router …` (feature `router`): Belay Router, the local inspecting
//! proxy for Claude Code / Codex model traffic. The logic lives in the
//! `belay-router` crate; this module only parses arguments and wires the
//! daemon's audit log and data directory in.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use belay_classifier::{Classifier, Profile, RuleClassifier};
use belay_router::install::{self, Agent};
use belay_router::{AuditSink, CountTokens, RestorePolicy, RouterConfig, RouterState};
use clap::{Subcommand, ValueEnum};
use serde_json::Value;

#[derive(Subcommand)]
pub enum ModelCmd {
    /// Download a belay-1 bundle and install it into Belay's model folder.
    /// The bundle's manifest.json must match the pinned SHA-256 and every file
    /// its manifest entry; nothing is installed otherwise.
    Pull {
        /// Model name (installed as <models folder>/<name>).
        #[arg(default_value = "belay-1")]
        name: String,
        /// Where the bundle is: an https:// base URL (<url>/manifest.json,
        /// <url>/<file>) or a local folder. Default: $BELAY_MODEL_URL, else
        /// where the release pinned in this build is published (only when
        /// --sha256 is not given).
        /// $BELAY_MODEL_TOKEN authenticates to a private registry (GitLab: a
        /// token with read_package_registry, sent as PRIVATE-TOKEN).
        #[arg(long, value_name = "URL|DIR")]
        from: Option<String>,
        /// SHA-256 of the bundle's manifest.json (required unless the name is
        /// a release pinned in this build).
        #[arg(long, value_name = "HEX")]
        sha256: Option<String>,
        /// Models folder (default: $BELAY_MODELS_DIR, else <Belay data dir>/models
        /// if writable, else ~/.belay/models).
        #[arg(long, value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Print the models folders and whether belay-1 is installed in each.
    Path,
}

#[derive(Subcommand)]
pub enum RouterCmd {
    /// Run the router on 127.0.0.1 (foreground).
    Serve {
        #[arg(long, default_value_t = belay_router::DEFAULT_PORT)]
        port: u16,
        /// strict | balanced (default) | observe. Observe classifies and
        /// audits but forwards original bytes and never blocks.
        #[arg(long, value_enum, default_value_t = ProfileArg::Balanced)]
        profile: ProfileArg,
        /// Shorthand for `--profile observe`.
        #[arg(long)]
        observe: bool,
        /// Which placeholders are restored in responses.
        #[arg(long, value_enum, default_value_t = RestoreArg::Secrets)]
        restore: RestoreArg,
        /// Answer `count_tokens` with 404 instead of redacting it.
        #[arg(long)]
        reject_count_tokens: bool,
        #[arg(long, default_value = belay_router::config::ANTHROPIC_UPSTREAM)]
        anthropic_upstream: String,
        #[arg(long, default_value = belay_router::config::OPENAI_UPSTREAM)]
        openai_upstream: String,
        #[arg(long, default_value = belay_router::config::CHATGPT_CODEX_UPSTREAM)]
        chatgpt_upstream: String,
        /// belay-1 model directory (default: $BELAY_MODEL_DIR, else the folder
        /// `belay model pull` installs into, when present). Runs the model
        /// alongside the rules; a rule hit is never downgraded. A directory
        /// given here or in $BELAY_MODEL_DIR must load or the router refuses
        /// to start; the pulled default falls back to rules only with a
        /// warning (e.g. a file that fails its manifest check). Device:
        /// $BELAY_MODEL_DEVICE (auto | cpu | cuda[:N] | directml[:N]). Needs a
        /// build with the `model` feature (the default).
        #[arg(long, value_name = "DIR")]
        model: Option<PathBuf>,
        /// Start the router as a background process with no window (log:
        /// ~/.belay/router.log) and return once it listens. Does nothing when
        /// a router already listens on the port.
        #[arg(long)]
        background: bool,
        /// With --background: return at once instead of waiting for it to listen.
        #[arg(long, requires = "background")]
        no_wait: bool,
    },
    /// Point an agent at the router (backs up its config first). On Windows it
    /// also turns autostart on and starts the router if it is not running,
    /// since an agent pointed at a stopped router cannot reach its model API.
    Install {
        #[arg(long, value_enum)]
        agent: AgentArg,
        #[arg(long, default_value_t = belay_router::DEFAULT_PORT)]
        port: u16,
        /// Config file to edit (default: ~/.claude/settings.json or
        /// ~/.codex/config.toml).
        #[arg(long)]
        config: Option<PathBuf>,
        /// Replace an existing gateway / custom provider setting.
        #[arg(long)]
        force: bool,
        /// Leave autostart alone and do not start the router.
        #[arg(long)]
        no_autostart: bool,
        /// Claude Code only: instead of pointing its model traffic at the router, register hooks
        /// that send every prompt and tool result to the router before the model sees it. For
        /// sessions the router address does not reach (the Claude desktop app's Code tab).
        /// A tool result is redacted like routed traffic; a prompt can only be blocked.
        /// The hooks stop prompts and tools while the router is down (fail closed) only when
        /// a router is running outside Claude and one starts at logon; otherwise they are
        /// registered fail open, and the command says why.
        #[arg(long)]
        hooks: bool,
        /// With --hooks: register the hooks fail closed whatever is known about the router.
        /// While no router listens on the port, Claude Code then refuses every prompt.
        #[arg(long, requires = "hooks", conflicts_with = "fail_open")]
        fail_closed: bool,
        /// With --hooks: register the hooks fail open. While the router is stopped, prompts
        /// and tool results reach the model uninspected.
        #[arg(long, requires = "hooks")]
        fail_open: bool,
    },
    /// Start the router at logon (Windows: a per-user entry that runs
    /// `belay router serve --background`), or stop doing so.
    Autostart {
        #[command(subcommand)]
        action: AutostartAction,
    },
    /// Undo `install` (only removes what Belay set).
    Uninstall {
        #[arg(long, value_enum)]
        agent: AgentArg,
        #[arg(long)]
        config: Option<PathBuf>,
        /// Claude Code only: remove the hooks `install --hooks` registered, and nothing else.
        #[arg(long)]
        hooks: bool,
    },
    /// Show the router's decisions as they happen: decision, labels, where in the request,
    /// cache hits and time. Read from the audit log; no content is shown or stored.
    Watch {
        /// How many past decisions to show first.
        #[arg(long, default_value_t = 10)]
        last: usize,
        /// Show the past decisions and exit instead of following new ones.
        #[arg(long)]
        no_follow: bool,
        /// One line per request, without the places findings were in.
        #[arg(long)]
        brief: bool,
    },
    /// One status line for Claude Code (`statusLine` command): whether this window goes through
    /// the router, whether it is running, and its last decision.
    StatusLine,
    /// Whether Claude Code and Codex are pointed at the router, whether it
    /// starts at logon, and whether it is running. Read-only.
    Status {
        /// Print one JSON object (what the desktop app reads).
        #[arg(long)]
        json: bool,
    },
    /// Machine-wide routing (Windows): Claude Code is routed through Belay for every account
    /// on this machine, and only an administrator can turn that off.
    Protect {
        #[command(subcommand)]
        action: crate::protect::ProtectAction,
    },
    /// The router is broken and Claude Code cannot connect: let Claude Code through,
    /// uninspected, until `protect enable` is run again. Needs administrator rights.
    Recover,
    /// Start the router for this account now, and start it again whenever it stops. Needs no
    /// administrator rights; run it in a terminal outside Claude.
    Start {
        /// Default: the port machine-wide routing is set for, else 8788.
        #[arg(long)]
        port: Option<u16>,
    },
    /// Keep a router running on a port: start it, and start it again when it exits. What the
    /// start entry for every account runs at sign-in.
    Supervise {
        /// Default: the port machine-wide routing is set for, else 8788.
        #[arg(long)]
        port: Option<u16>,
        /// Start the supervisor as a background process with no window and return.
        #[arg(long)]
        background: bool,
    },
}

#[derive(Subcommand)]
pub enum AutostartAction {
    /// Start the router at logon with this program.
    Enable {
        #[arg(long, default_value_t = belay_router::DEFAULT_PORT)]
        port: u16,
    },
    /// Stop starting the router at logon (a running router keeps running).
    Disable,
    /// Show whether the router starts at logon and whether it is running.
    Status,
    /// Run the logon entry now when autostart is on (the desktop app does
    /// this when it opens, so the router comes back after an upgrade).
    Resume,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ProfileArg {
    Strict,
    Balanced,
    Observe,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum RestoreArg {
    Secrets,
    All,
    None,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum AgentArg {
    ClaudeCode,
    Codex,
}

impl From<AgentArg> for Agent {
    fn from(a: AgentArg) -> Agent {
        match a {
            AgentArg::ClaudeCode => Agent::ClaudeCode,
            AgentArg::Codex => Agent::Codex,
        }
    }
}

/// Appends router rows to Belay's hash-chained audit log. If that log is not
/// writable by this user (e.g. `%PROGRAMDATA%\Belay` owned by the service),
/// falls back to `~/.belay/router-audit.ndjson` and says so once.
struct BelayAudit {
    primary: String,
    fallback: belay_router::NdjsonAudit,
    fallback_path: PathBuf,
    warned: std::sync::atomic::AtomicBool,
}

impl AuditSink for BelayAudit {
    fn record(&self, row: Value) {
        if let Some(parent) = std::path::Path::new(&self.primary).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let ok = belayd::audit::AuditWriter::open(&self.primary)
            .and_then(|mut w| w.append(row.clone()))
            .is_ok();
        if !ok {
            if !self.warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!(
                    "belay router: cannot write {}; auditing to {} instead",
                    self.primary,
                    self.fallback_path.display()
                );
            }
            self.fallback.record(row);
        }
    }
}

/// Folders `belay model pull` installs into and the router looks in: only
/// $BELAY_MODELS_DIR when it is set (e.g. a drive other than the system
/// drive; the self-tamper guard covers it), else in order the Belay data
/// directory and the user's ~/.belay (for a user without write access to the
/// data directory). An invalid BELAY_MODELS_DIR is an error, never a silent
/// fall-back to the system drive.
fn model_roots() -> Result<Vec<PathBuf>, String> {
    model_roots_from(belayd::paths::models_dir_setting()?)
}

fn model_roots_from(setting: Option<PathBuf>) -> Result<Vec<PathBuf>, String> {
    Ok(match setting {
        Some(d) => vec![d],
        None => vec![belayd::paths::data_dir().join("models"), user_belay_dir().join("models")],
    })
}

fn writable(dir: &std::path::Path) -> bool {
    if std::fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".write-probe-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// The installed default model, if any: the first models folder holding `belay-1`.
fn installed_model(roots: &[PathBuf]) -> Option<PathBuf> {
    roots.iter().map(|r| r.join("belay-1")).find(|d| d.join("manifest.json").is_file())
}

/// The `models` folders where a desktop installer puts belay-1 (with its ONNX
/// Runtime library), one per [`belay_classifier::install_dirs`]: next to this
/// executable on Windows, /usr/lib/Belay on Linux, Contents/Resources on
/// macOS. Read-only as far as Belay is concerned: they are searched by
/// `router serve`, never written by `model pull`.
fn bundled_models_dirs() -> Vec<PathBuf> {
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("belay-router"));
    belay_classifier::install_dirs(&exe).into_iter().map(|d| d.join("models")).collect()
}

/// The models `router serve` tries by default, in order: one in the models
/// folders (a pulled model), then one the installer bundled. The first that
/// loads is used.
fn model_candidates(roots: &[PathBuf], bundled: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = installed_model(roots).into_iter().collect();
    if let Some(b) = installed_model(bundled) {
        if !out.contains(&b) {
            out.push(b);
        }
    }
    out
}

/// The folder name of the OCR models inside a models folder (next to `belay-1`).
const OCR_DIR_NAME: &str = "belay-ocr";

/// Whether `dir` holds the OCR models.
#[cfg(feature = "model")]
fn ocr_installed(dir: &std::path::Path) -> bool {
    belay_classifier::PpOcr::installed(dir)
}

#[cfg(not(feature = "model"))]
fn ocr_installed(_dir: &std::path::Path) -> bool {
    false
}

/// The OCR folders `router serve` tries, in order: one in the models folders,
/// then one the installer bundled (the same order as for belay-1).
fn ocr_candidates(roots: &[PathBuf], bundled: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for d in roots.iter().chain(bundled).map(|r| r.join(OCR_DIR_NAME)) {
        if ocr_installed(&d) && !out.contains(&d) {
            out.push(d);
        }
    }
    out
}

#[cfg(feature = "model")]
fn load_ocr(dir: &std::path::Path) -> Result<Arc<dyn belay_classifier::Ocr>, String> {
    use belay_classifier::Ocr;
    let ocr = belay_classifier::PpOcr::load(dir).map_err(|e| format!("OCR models {}: {e}", dir.display()))?;
    // Read a blank image once, so a runtime that loads but cannot run the models is found now.
    ocr.read(BLANK_PNG).map_err(|e| format!("OCR models {}: {e}", dir.display()))?;
    Ok(Arc::new(ocr))
}

#[cfg(not(feature = "model"))]
fn load_ocr(dir: &std::path::Path) -> Result<Arc<dyn belay_classifier::Ocr>, String> {
    Err(format!("OCR models {}: this belay-router build has no model support (build it with the `model` feature)", dir.display()))
}

/// A 64 x 64 white PNG, for the OCR engine's start-up check.
#[cfg(feature = "model")]
const BLANK_PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, 0x8f, 0x02, 0x2e, 0x02, 0x00, 0x00, 0x00, 0x29, 0x49, 0x44, 0x41,
    0x54, 0x78, 0xda, 0xed, 0xcc, 0x41, 0x11, 0x00, 0x00, 0x0c, 0x02, 0x20, 0xfb, 0x97, 0xd6, 0x10, 0xfb, 0xed, 0x20, 0x00,
    0xe9, 0x51, 0x04, 0x02, 0x81, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x81, 0x40, 0x20, 0x10, 0x7c, 0x0f, 0x06, 0xa7, 0x0b,
    0xf0, 0xe2, 0xaa, 0xf0, 0x0c, 0x32, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

/// The OCR engine for `serve` and a few words for the startup message. An
/// explicit folder ($BELAY_OCR_DIR) must load. Otherwise the candidates are
/// tried in order; when none loads the router runs without OCR, which means it
/// cannot inspect images and, when enforcing, does not send them.
fn ocr_for_serve(explicit: Option<PathBuf>, candidates: Vec<PathBuf>) -> Result<(Option<Arc<dyn belay_classifier::Ocr>>, String), String> {
    if let Some(dir) = explicit {
        let ocr = load_ocr(&dir)?;
        let desc = format!("OCR {}", ocr.engine_id());
        return Ok((Some(ocr), desc));
    }
    for dir in &candidates {
        match load_ocr(dir) {
            Ok(ocr) => {
                let desc = format!("OCR {}", ocr.engine_id());
                return Ok((Some(ocr), desc));
            }
            Err(e) => eprintln!("belay router: WARNING: {e}"),
        }
    }
    Ok((None, "no OCR: images are not inspected, so they are not sent".to_string()))
}

/// What `belay model path` adds after a folder that holds belay-1 but could not
/// load it for want of an ONNX Runtime library.
#[cfg(feature = "model")]
fn runtime_note(model_dir: &std::path::Path) -> &'static str {
    if belay_classifier::onnx_runtime_available(model_dir) {
        ""
    } else {
        " (no ONNX Runtime next to it, next to belay, or in ORT_DYLIB_PATH: the router skips it)"
    }
}

#[cfg(not(feature = "model"))]
fn runtime_note(_model_dir: &std::path::Path) -> &'static str {
    ""
}

pub async fn run_model(cmd: ModelCmd) -> ExitCode {
    let roots = match model_roots() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("belay model: {e}");
            return ExitCode::FAILURE;
        }
    };
    match cmd {
        ModelCmd::Path => {
            match belayd::paths::models_dir_override() {
                Some(_) => println!("models folder set by BELAY_MODELS_DIR:"),
                None => println!("default models folders (set BELAY_MODELS_DIR to use another drive):"),
            }
            for r in &roots {
                let m = r.join("belay-1");
                if m.join("manifest.json").is_file() {
                    println!("{}  belay-1 installed{}", r.display(), runtime_note(&m));
                } else {
                    println!("{}  belay-1 not installed", r.display());
                }
            }
            if let Some(b) = installed_model(&bundled_models_dirs()) {
                println!(
                    "{}  belay-1 bundled with this install (used when none of the above loads){}",
                    b.parent().unwrap_or(&b).display(),
                    runtime_note(&b)
                );
            }
            // The OCR models images are read with (folder `belay-ocr`, next to `belay-1`).
            match ocr_candidates(&roots, &bundled_models_dirs()).first() {
                Some(d) => println!("{}  OCR models (images are read and inspected)", d.display()),
                None => println!(
                    "no OCR models (a `{OCR_DIR_NAME}` folder in a models folder above, or set BELAY_OCR_DIR): the router cannot inspect images and does not send them"
                ),
            }
            ExitCode::SUCCESS
        }
        ModelCmd::Pull { name, from, sha256, dir } => {
            use belay_router::model_store::{expected_manifest, pinned_url, pull, Source};
            let from = from
                .or_else(|| std::env::var("BELAY_MODEL_URL").ok().filter(|v| !v.is_empty()))
                .or_else(|| sha256.is_none().then(|| pinned_url(&name)).flatten().map(String::from));
            let Some(from) = from else {
                eprintln!("belay model pull: no source: pass --from <https URL or folder> (or set BELAY_MODEL_URL)");
                return ExitCode::FAILURE;
            };
            let src = match Source::parse(&from) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("belay model pull: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let pin = match expected_manifest(&name, sha256.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("belay model pull: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let root = match dir {
                Some(d) => d,
                None => match roots.iter().find(|r| writable(r)) {
                    Some(r) => r.clone(),
                    None => {
                        eprintln!("belay model pull: no writable models folder; set BELAY_MODELS_DIR or pass --dir");
                        return ExitCode::FAILURE;
                    }
                },
            };
            eprintln!("belay model pull: {name} into {} ...", root.join(&name).display());
            match pull(&src, &name, &root, &pin).await {
                Ok(p) => {
                    println!(
                        "installed {name}: {} files, {:.0} MB, manifest {} -> {}",
                        p.files,
                        p.bytes as f64 / 1e6,
                        &p.manifest_sha256[..16],
                        p.dir.display()
                    );
                    if name != "belay-1" || installed_model(&roots).as_deref() != Some(p.dir.as_path()) {
                        println!("note: the router uses {} only with --model or BELAY_MODEL_DIR", p.dir.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("belay model pull: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// The router's classifier: an explicit model directory (flag or
/// $BELAY_MODEL_DIR) must load. Otherwise the default models are tried in
/// order (see [`model_candidates`]) and the first that loads is used; each one
/// skipped is reported, and if none loads the router runs rules only and says why.
fn classifier_for_serve(explicit: Option<PathBuf>, candidates: Vec<PathBuf>) -> Result<(Arc<dyn Classifier>, String), String> {
    if explicit.is_some() {
        return build_classifier(explicit);
    }
    if candidates.is_empty() {
        return build_classifier(None);
    }
    for dir in &candidates {
        match build_classifier(Some(dir.clone())) {
            Ok(c) => return Ok(c),
            Err(e) => eprintln!("belay router: WARNING: the model at {} did not load ({e})", dir.display()),
        }
    }
    eprintln!("belay router: WARNING: no model loaded; running with rules only. Re-run `belay model pull` or reinstall Belay.");
    let (c, desc) = build_classifier(None)?;
    Ok((c, format!("{desc} (installed model did not load)")))
}

/// Where the router writes its decisions: the daemon's audit log, and the per-user fallback it
/// uses when that is not writable (same paths as `serve`).
fn audit_paths() -> Vec<PathBuf> {
    vec![belayd::paths::audit_path(), user_belay_dir().join("router-audit.ndjson")]
}

pub(crate) fn user_belay_dir() -> PathBuf {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join(".belay")
}

/// The classifier for `serve`: rules only, or `Cascade(rules, belay-1)` when a
/// model directory is given. Returns it with a one-line description for the
/// startup message (model id, device, whether owner-identity spans are on;
/// never the identity itself).
pub(crate) fn build_classifier(model_dir: Option<PathBuf>) -> Result<(Arc<dyn Classifier>, String), String> {
    let Some(dir) = model_dir else {
        return Ok((Arc::new(RuleClassifier::new()), RuleClassifier::model_id()));
    };
    load_model(dir)
}

#[cfg(feature = "model")]
fn load_model(dir: PathBuf) -> Result<(Arc<dyn Classifier>, String), String> {
    use belay_classifier::{Cascade, ModelClassifier};
    let model = ModelClassifier::load(&dir).map_err(|e| format!("model {}: {e}", dir.display()))?;
    let desc = format!(
        "{}+{} on {}, owner identity {}",
        RuleClassifier::model_id(),
        model.model_id(),
        model.device().label(),
        if model.identity_on() { "on" } else { "off" }
    );
    Ok((Arc::new(Cascade::new(RuleClassifier::new(), model)), desc))
}

#[cfg(not(feature = "model"))]
fn load_model(dir: PathBuf) -> Result<(Arc<dyn Classifier>, String), String> {
    Err(format!(
        "model {}: this belay-router build has no model support (build it with the `model` feature)",
        dir.display()
    ))
}

fn hmac_key() -> std::io::Result<[u8; 32]> {
    let shared = belayd::paths::data_dir().join("router.key");
    belay_router::load_or_create_hmac_key(&shared)
        .or_else(|_| belay_router::load_or_create_hmac_key(&user_belay_dir().join("router.key")))
}

pub async fn run(cmd: RouterCmd) -> ExitCode {
    match cmd {
        RouterCmd::Serve {
            port,
            profile,
            observe,
            restore,
            reject_count_tokens,
            anthropic_upstream,
            openai_upstream,
            chatgpt_upstream,
            model,
            background,
            no_wait,
        } => {
            if background {
                let args = crate::router_autostart::foreground_args(std::env::args_os().skip(1));
                return crate::router_autostart::serve_in_background(port, args, !no_wait, &user_belay_dir());
            }
            let profile = if observe {
                Profile::Observe
            } else {
                match profile {
                    ProfileArg::Strict => Profile::Strict,
                    ProfileArg::Balanced => Profile::Balanced,
                    ProfileArg::Observe => Profile::Observe,
                }
            };
            let hmac_key = match hmac_key() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("belay router: cannot create the audit HMAC key: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let cfg = RouterConfig {
                listen: SocketAddr::from(([127, 0, 0, 1], port)),
                profile,
                restore: match restore {
                    RestoreArg::Secrets => RestorePolicy::Secrets,
                    RestoreArg::All => RestorePolicy::All,
                    RestoreArg::None => RestorePolicy::None,
                },
                count_tokens: if reject_count_tokens { CountTokens::Reject } else { CountTokens::Redact },
                anthropic_upstream,
                openai_upstream,
                chatgpt_upstream,
                hmac_key,
                ..RouterConfig::default()
            };
            let fallback_path = user_belay_dir().join("router-audit.ndjson");
            let audit = Arc::new(BelayAudit {
                primary: belayd::paths::audit_path().to_string_lossy().into_owned(),
                fallback: belay_router::NdjsonAudit::new(&fallback_path),
                fallback_path,
                warned: Default::default(),
            });
            let model = model.or_else(|| std::env::var_os("BELAY_MODEL_DIR").filter(|v| !v.is_empty()).map(PathBuf::from));
            let (installed, ocr_installed) = match model_roots() {
                Ok(roots) => (model_candidates(&roots, &bundled_models_dirs()), ocr_candidates(&roots, &bundled_models_dirs())),
                Err(e) => {
                    eprintln!("belay router: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (classifier, classifier_desc) = match classifier_for_serve(model, installed) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("belay router: {e}");
                    return ExitCode::FAILURE;
                }
            };
            // After the classifier, so the OCR engine uses the ONNX Runtime the model loaded.
            let ocr_dir = std::env::var_os("BELAY_OCR_DIR").filter(|v| !v.is_empty()).map(PathBuf::from);
            let (ocr, ocr_desc) = match ocr_for_serve(ocr_dir, ocr_installed) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("belay router: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let classifier_desc = format!("{classifier_desc}, {ocr_desc}");
            let state = match RouterState::with_ocr(cfg, classifier, audit, ocr) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("belay router: {e}");
                    return ExitCode::FAILURE;
                }
            };
            eprintln!(
                "belay router: listening on http://127.0.0.1:{port} ({}, classifier {})",
                if state.cfg.observe() { "observe mode" } else { "enforcing, fail-closed" },
                classifier_desc
            );
            match belay_router::serve(state).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("belay router: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        RouterCmd::Install { agent, port, config, force, no_autostart, hooks, fail_closed, fail_open } => {
            let result = match Agent::from(agent) {
                Agent::ClaudeCode if hooks => {
                    let policy = match (fail_closed, fail_open) {
                        (true, _) => install::FailurePolicy::FailClosed,
                        (_, true) => install::FailurePolicy::FailOpen,
                        _ => install::FailurePolicy::Auto,
                    };
                    return install_hooks(config, port, no_autostart, policy);
                }
                Agent::Codex if hooks => Err("--hooks is for --agent claude-code".to_string()),
                Agent::ClaudeCode => config
                    .map(Ok)
                    .unwrap_or_else(install::claude_settings_path)
                    .and_then(|p| install::install_claude_code(&p, &install::anthropic_base_url(port), force)),
                Agent::Codex => config
                    .map(Ok)
                    .unwrap_or_else(install::codex_config_path)
                    .and_then(|p| install::install_codex(&p, &install::codex_base_url(port), force)),
            };
            let installed = result.is_ok();
            let code = report(result);
            if installed && !no_autostart {
                keep_router_running(port);
            }
            code
        }
        RouterCmd::Autostart { action } => run_autostart(action),
        RouterCmd::Watch { last, no_follow, brief } => {
            crate::router_view::run_watch(&audit_paths(), last, !no_follow, !brief);
            ExitCode::SUCCESS
        }
        RouterCmd::Protect { action } => crate::protect::run(action),
        RouterCmd::Recover => crate::protect::recover(),
        RouterCmd::Start { port } => crate::protect::start(port, &user_belay_dir()),
        RouterCmd::Supervise { port, background } => {
            let port = port.or_else(crate::protect::machine_port).unwrap_or(belay_router::DEFAULT_PORT);
            let dir = user_belay_dir();
            if background {
                // Sign-in: this account's own copy of what the machine sets goes first.
                log_tidy(&dir, crate::protect::tidy_this_account(port));
                return crate::supervise::run_in_background(port, false, &dir);
            }
            // After a fresh install the Belay service arms routing a little after the router
            // answers, which is after the tidy at sign-in ran: look again once it has.
            let later = dir.clone();
            std::thread::spawn(move || {
                for wait in [60, 240] {
                    std::thread::sleep(std::time::Duration::from_secs(wait));
                    log_tidy(&later, crate::protect::tidy_this_account(port));
                }
            });
            crate::supervise::run(port, &dir)
        }
        RouterCmd::Status { json } => {
            let claude = install::claude_settings_path().and_then(|p| install::claude_code_routing(&p));
            let codex = install::codex_config_path().and_then(|p| install::codex_routed(&p));
            let machine = crate::protect::report();
            let autostart = matches!(crate::router_autostart::current(), Ok(Some(_))) || machine.as_ref().is_some_and(|m| m.start_entry.is_some());
            let port = routed_port(claude.as_ref().ok());
            let mut v = status_json(claude, codex, autostart, crate::router_autostart::listening(port));
            add_machine_status(&mut v, machine.as_ref(), &crate::router_autostart::listening);
            v["claude_code"]["hooks"] = match install::claude_settings_path() {
                Ok(p) => hooks_status(&p),
                Err(e) => crate::hook_health::status_json(&Err(e.clone()), &[], &[e], &crate::hook_health::router),
            };
            if json {
                println!("{v}");
            } else {
                print_status(&v, &machine.map(|m| m.lines()).unwrap_or_default());
            }
            ExitCode::SUCCESS
        }
        RouterCmd::StatusLine => {
            crate::router_view::run_status_line(&audit_paths());
            ExitCode::SUCCESS
        }
        RouterCmd::Uninstall { agent, config, hooks } => {
            let own_settings = config.is_none();
            let result = match Agent::from(agent) {
                Agent::ClaudeCode if hooks => config
                    .map(Ok)
                    .unwrap_or_else(install::claude_settings_path)
                    .and_then(|p| install::uninstall_claude_code_hooks(&p)),
                Agent::Codex if hooks => Err("--hooks is for --agent claude-code".to_string()),
                Agent::ClaudeCode => config
                    .map(Ok)
                    .unwrap_or_else(install::claude_settings_path)
                    .and_then(|p| install::uninstall_claude_code(&p)),
                Agent::Codex => config
                    .map(Ok)
                    .unwrap_or_else(install::codex_config_path)
                    .and_then(|p| install::uninstall_codex(&p)),
            };
            let removed_hooks = hooks && result.as_ref().is_ok_and(|r| r.changed);
            let settings = result.as_ref().ok().map(|r| r.path.clone());
            let code = report(result);
            if let (true, Some(settings)) = (hooks, settings) {
                // The same hooks registered somewhere else still run.
                let (regs, _) = crate::hook_health::registrations(&settings);
                for reg in regs.iter().filter(|r| r.source != crate::hook_health::Source::Settings) {
                    println!(
                        "  Belay's hooks are {} registered in {}: `belay router status` says how to remove that copy",
                        if removed_hooks { "still" } else { "also" },
                        reg.place
                    );
                }
                // The logon entry that existed only for the hooks goes with them, unless hooks
                // registered elsewhere still post to its port. A settings file named with
                // --config is not this account's, so the account's logon entry stays.
                if own_settings {
                    remove_hooks_logon_entry(&regs);
                }
            }
            if let Ok(Some(_)) = crate::router_autostart::current() {
                println!("  the router still starts at logon (other agents may use it); `belay router autostart disable` stops that");
            }
            if let (Agent::ClaudeCode, true, Some(note)) = (Agent::from(agent), own_settings, crate::protect::still_routed_note()) {
                println!("  {note}");
            }
            code
        }
    }
}

/// The port Claude Code is routed to (from the address Belay set), else the default.
fn routed_port(claude: Option<&install::Routing>) -> u16 {
    claude
        .and_then(|r| r.base_url.as_deref())
        .and_then(|u| u.rsplit(':').next())
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or(belay_router::DEFAULT_PORT)
}

/// The `claude_code.hooks` part of `router status --json`: what `settings` and the places
/// Claude Code reads managed settings from register, and the router on the port they post to.
fn hooks_status(settings: &std::path::Path) -> Value {
    let own = install::claude_code_hooks(settings);
    let (regs, errors) = crate::hook_health::registrations(settings);
    crate::hook_health::status_json(&own, &regs, &errors, &crate::hook_health::router)
}

/// `router install --agent claude-code --hooks`: register the hooks, fail closed only when a
/// router is sure to be there for them. Hooks that block on failure with no router leave
/// Claude Code refusing every prompt, and then there is no agent to ask for the way out.
fn install_hooks(config: Option<PathBuf>, port: u16, no_autostart: bool, policy: install::FailurePolicy) -> ExitCode {
    // A settings file named with --config is not this account's (uninstall leaves the account's
    // logon entry alone for one too): the account's logon entry and its router are not touched.
    let own_settings = config.is_none();
    let settings = match config.map(Ok).unwrap_or_else(install::claude_settings_path) {
        Ok(p) => p,
        Err(e) => return report(Err(e)),
    };
    // Read the file before anything is changed for it: one Belay cannot read is left alone,
    // and so are autostart and the router.
    if let Err(e) = install::claude_code_hooks(&settings) {
        return report(Err(e));
    }
    if !no_autostart && own_settings {
        keep_hook_router_running(port);
    } else if !no_autostart {
        println!("  --config names a settings file that is not this account's: the logon entry and the router are left as they are");
    }
    let router = crate::hook_health::router(port);
    let on_failure = install::choose_on_failure(policy, &router);
    let result = install::install_claude_code_hooks(&settings, &install::hook_url(port), on_failure);
    let installed = result.is_ok();
    let code = report(result);
    if installed {
        for note in install::hook_install_notes(policy, on_failure, &router, port) {
            println!("  {note}");
        }
        let (regs, _) = crate::hook_health::registrations(&settings);
        for reg in regs.iter().filter(|r| r.source != crate::hook_health::Source::Settings) {
            println!(
                "  Belay's hooks are also registered in {}, and every registration runs. `belay router status` says how to remove one copy.",
                reg.place
            );
        }
    }
    code
}

/// After `uninstall --hooks`: remove the hooks' own logon entry, unless one of the remaining
/// registrations still posts to the port it serves (hooks that block would be left without a
/// router at the next logon).
fn remove_hooks_logon_entry(remaining: &[crate::hook_health::Registration]) {
    use crate::router_autostart as auto;
    let Ok(Some(cmd)) = auto::current_hooks() else { return };
    let port = auto::command_port(&cmd);
    if let Some(reg) = remaining.iter().find(|r| port.is_some() && r.hooks.port() == port) {
        println!("  the hooks' own logon entry stays: the hooks in {} post to its port", reg.place);
        return;
    }
    match auto::disable_hooks() {
        Ok(true) => println!("  the hooks' own logon entry is removed (a router that is running keeps running)"),
        Ok(false) => {}
        Err(e) => eprintln!("belay router: {e}"),
    }
}

/// Before `install --hooks` decides the failure mode: make sure a router starts on the hook
/// port at logon and is running now. Failures are reported, not fatal: the hooks are then
/// registered fail open.
fn keep_hook_router_running(port: u16) {
    if !cfg!(windows) {
        println!("  no logon autostart on this platform: start `belay router serve --background --port {port}` with your login session");
        return;
    }
    match std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| crate::router_autostart::enable_for_hooks(&exe, port)) {
        Ok(msg) => println!("  {msg}"),
        Err(e) => eprintln!("belay router: autostart not set: {e}"),
    }
    if crate::router_autostart::listening(port) {
        println!("  already listening on 127.0.0.1:{port}");
    } else {
        let args = ["router", "serve", "--port", &port.to_string()].map(std::ffi::OsString::from).to_vec();
        let _ = crate::router_autostart::serve_in_background(port, args, true, &user_belay_dir());
    }
}

/// `router status --json`: one object the desktop app's routing switch reads.
/// An agent config that cannot be read is reported as not routed, with the error.
pub(crate) fn status_json(
    claude: Result<install::Routing, String>,
    codex: Result<bool, String>,
    autostart: bool,
    running: bool,
) -> Value {
    let port = routed_port(claude.as_ref().ok());
    let claude = match claude {
        Ok(r) => serde_json::json!({ "routed": r.routed, "other_base_url": r.other_base_url }),
        Err(e) => serde_json::json!({ "routed": false, "other_base_url": null, "error": e }),
    };
    let codex = match codex {
        Ok(routed) => serde_json::json!({ "routed": routed }),
        Err(e) => serde_json::json!({ "routed": false, "error": e }),
    };
    serde_json::json!({
        "claude_code": claude,
        "codex": codex,
        "autostart": autostart,
        "autostart_supported": cfg!(windows),
        "port": port,
        "running": running,
    })
}

/// Write what a tidy-up removed to the router's log (nothing is on screen at sign-in).
fn log_tidy(user_belay_dir: &std::path::Path, lines: Vec<String>) {
    use std::io::Write;
    if lines.is_empty() {
        return;
    }
    if let Ok(mut f) = crate::router_autostart::open_log(&crate::router_autostart::log_path(user_belay_dir)) {
        for line in &lines {
            let _ = writeln!(f, "belay router: {line}");
        }
    }
}

/// Add machine-wide routing to `router status --json`: the `machine` object, and what it
/// means for Claude Code. Armed, Claude Code is routed whatever the account's own settings
/// hold (`routed_by` says which of the two routes it), and the port is the machine's.
pub(crate) fn add_machine_status(v: &mut Value, machine: Option<&belay_router::machine::Report>, listening: &dyn Fn(u16) -> bool) {
    use belay_router::machine::DropIn;
    let by_settings = v["claude_code"]["routed"] == true;
    v["claude_code"]["routed_by"] = if by_settings { "settings".into() } else { Value::Null };
    let Some(m) = machine else {
        v["machine"] = serde_json::json!({ "supported": false });
        return;
    };
    v["machine"] = m.json(true);
    if let DropIn::Armed { port } = m.drop_in {
        v["claude_code"]["routed"] = true.into();
        v["claude_code"]["routed_by"] = "machine".into();
        v["port"] = port.into();
        v["running"] = listening(port).into();
    }
}

fn print_status(v: &Value, machine: &[String]) {
    let agent = |name: &str, a: &Value| {
        let state = if a["routed_by"] == "machine" {
            "routed through Belay for every account on this machine".to_string()
        } else if a["routed"] == true {
            "routed through Belay".to_string()
        } else if let Some(other) = a["other_base_url"].as_str() {
            format!("not routed (ANTHROPIC_BASE_URL is {other}, not set by Belay)")
        } else {
            "not routed".to_string()
        };
        match a["error"].as_str() {
            Some(e) => println!("{name}: {state} ({e})"),
            None => println!("{name}: {state}"),
        }
    };
    agent("claude code", &v["claude_code"]);
    for line in crate::hook_health::status_lines(&v["claude_code"]["hooks"]) {
        println!("{line}");
    }
    for line in machine {
        println!("{line}");
    }
    agent("codex", &v["codex"]);
    let autostart = match (v["autostart_supported"] == true, v["autostart"] == true) {
        (false, _) => "not supported on this platform",
        (true, true) => "on",
        (true, false) => "off",
    };
    println!("autostart: {autostart}");
    println!(
        "router: {} on 127.0.0.1:{}",
        if v["running"] == true { "running" } else { "not running" },
        v["port"]
    );
}

/// After `router install`: make sure the router starts at logon and is running
/// now. Failures are reported, not fatal: the agent's config is already set.
fn keep_router_running(port: u16) {
    if !cfg!(windows) {
        println!("  the router is fail-closed: keep `belay router serve` running (e.g. start it with your login session)");
        return;
    }
    match std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| crate::router_autostart::enable(&exe, port)) {
        Ok(msg) => println!("  {msg}"),
        Err(e) => eprintln!("belay router: autostart not set: {e}"),
    }
    if crate::router_autostart::listening(port) {
        println!("  router already running on 127.0.0.1:{port}");
    } else {
        let args = ["router", "serve", "--port", &port.to_string()].map(std::ffi::OsString::from).to_vec();
        let _ = crate::router_autostart::serve_in_background(port, args, true, &user_belay_dir());
    }
}

fn run_autostart(action: AutostartAction) -> ExitCode {
    use crate::router_autostart as auto;
    match action {
        AutostartAction::Enable { port } => {
            match std::env::current_exe().map_err(|e| e.to_string()).and_then(|exe| auto::enable(&exe, port)) {
                Ok(msg) => {
                    println!("{msg}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("belay router: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        AutostartAction::Disable => match auto::disable() {
            Ok(was_on) => {
                println!("{}", if was_on { "autostart off" } else { "autostart was already off" });
                if let Ok(Some(cmd)) = auto::machine_start_entry() {
                    println!("  the start entry for every account still starts the router at sign-in ({cmd}): `belay router protect disable`, run as administrator, removes it");
                }
                // Hooks that block on failure depended on it: say so now, not after the next logon.
                if let Ok(settings) = install::claude_settings_path() {
                    let status = hooks_status(&settings);
                    for w in status["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                        if status["lockout_risk"] == true {
                            println!("  WARNING: {w}");
                        }
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("belay router: {e}");
                ExitCode::FAILURE
            }
        },
        AutostartAction::Status => {
            match auto::current() {
                Ok(Some(cmd)) => println!("autostart on: {cmd}"),
                Ok(None) => println!("autostart off"),
                Err(e) => {
                    eprintln!("belay router: {e}");
                    return ExitCode::FAILURE;
                }
            }
            if let Ok(Some(cmd)) = auto::current_hooks() {
                println!("autostart on for Claude Code's hooks: {cmd}");
            }
            let port = belay_router::DEFAULT_PORT;
            println!(
                "router {} on 127.0.0.1:{port} (log: {})",
                if auto::listening(port) { "running" } else { "not running" },
                auto::log_path(&user_belay_dir()).display()
            );
            ExitCode::SUCCESS
        }
        AutostartAction::Resume => match auto::resume() {
            Ok(msg) => {
                println!("belay router: {msg}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("belay router: {e}");
                ExitCode::FAILURE
            }
        },
    }
}

fn report(result: Result<install::Report, String>) -> ExitCode {
    match result {
        Ok(r) => {
            println!("{}: {}", r.path.display(), if r.changed { "updated" } else { "unchanged" });
            if let Some(b) = r.backup {
                println!("  backup: {}", b.display());
            }
            for n in r.notes {
                println!("  {n}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("belay router: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::build_classifier;
    use belay_classifier::{ClassifyRequest, Decision, Kind, Profile};

    fn req(content: &str) -> ClassifyRequest<'_> {
        ClassifyRequest { content, kind: Kind::Prompt, path: None, tool: None, agent: "test", session: "s", profile: Profile::Balanced }
    }

    #[test]
    fn no_model_dir_runs_rules_only() {
        let (c, desc) = build_classifier(None).expect("rules-only always builds");
        assert!(desc.starts_with("rules@") && !desc.contains("belay-1"), "{desc}");
        // Synthetic; split so Belay's own content scan of this source skips it.
        let v = c.classify(&req(concat!("key AKIA", "ABCDEFGHIJKLMNOP"))).unwrap();
        assert_eq!(v.decision, Decision::Redact);
    }

    /// Asking for the model and not getting it must stop the router, not
    /// silently downgrade it to rules-only.
    #[test]
    fn a_model_dir_that_does_not_load_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = match build_classifier(Some(dir.path().join("missing"))) {
            Ok((_, desc)) => panic!("loaded a model from a missing directory: {desc}"),
            Err(e) => e,
        };
        assert!(err.contains("missing"), "error should name the directory: {err}");
    }

    /// `router status --json` is what the desktop app's routing switch reads.
    #[test]
    fn status_json_reports_routing_autostart_and_the_routed_port() {
        use belay_router::install::Routing;
        let routed = Routing { routed: true, base_url: Some("http://127.0.0.1:9001".into()), other_base_url: None };
        let v = super::status_json(Ok(routed), Ok(true), true, false);
        assert_eq!(v["claude_code"]["routed"], true);
        assert_eq!(v["claude_code"]["other_base_url"], serde_json::Value::Null);
        assert_eq!(v["codex"]["routed"], true);
        assert_eq!(v["autostart"], true);
        assert_eq!(v["autostart_supported"], cfg!(windows));
        assert_eq!(v["port"], 9001, "the port Claude Code is routed to, not the default");
        assert_eq!(v["running"], false);

        let other = Routing { routed: false, base_url: None, other_base_url: Some("https://gw.example".into()) };
        let v = super::status_json(Ok(other), Err("bad toml".into()), false, true);
        assert_eq!(v["claude_code"]["routed"], false);
        assert_eq!(v["claude_code"]["other_base_url"], "https://gw.example");
        assert_eq!(v["codex"]["error"], "bad toml");
        assert_eq!(v["port"], belay_router::DEFAULT_PORT);

        let v = super::status_json(Err("settings.json is not a JSON object".into()), Ok(false), false, false);
        assert_eq!(v["claude_code"]["routed"], false);
        assert_eq!(v["claude_code"]["error"], "settings.json is not a JSON object");
    }

    /// With BELAY_MODELS_DIR set, that folder is the only models folder: the
    /// system-drive defaults are neither installed into nor searched.
    #[test]
    fn the_models_dir_setting_replaces_the_default_folders() {
        let t = tempfile::tempdir().unwrap();
        let set = t.path().join("models");
        assert_eq!(super::model_roots_from(Some(set.clone())).unwrap(), vec![set.clone()]);
        assert_eq!(super::model_roots_from(None).unwrap().len(), 2);
        // installed only when the folder holds belay-1/manifest.json
        assert_eq!(super::installed_model(std::slice::from_ref(&set)), None);
        std::fs::create_dir_all(set.join("belay-1")).unwrap();
        std::fs::write(set.join("belay-1/manifest.json"), "{}").unwrap();
        assert_eq!(super::installed_model(std::slice::from_ref(&set)), Some(set.join("belay-1")));
    }

    /// The installer ships belay-1 in a `models` folder next to belay.exe. The
    /// router uses it only when no models folder holds one (a pulled model
    /// wins), and it is never among the folders `belay model pull` writes to.
    #[test]
    fn the_bundled_model_is_the_last_resort_and_never_a_pull_target() {
        let t = tempfile::tempdir().unwrap();
        let roots = vec![t.path().join("data/models"), t.path().join("user/models")];
        // A Linux layout: the program in usr/bin, the bundled files in usr/lib/Belay.
        let bundled: Vec<_> = belay_classifier::install_dirs(&t.path().join("usr/bin/belay-router"))
            .into_iter()
            .map(|d| d.join("models"))
            .collect();
        let seed = |d: &std::path::Path| {
            std::fs::create_dir_all(d.join("belay-1")).unwrap();
            std::fs::write(d.join("belay-1/manifest.json"), "{}").unwrap();
        };
        assert!(super::model_candidates(&roots, &bundled).is_empty());
        seed(&bundled[1]);
        assert_eq!(super::model_candidates(&roots, &bundled), vec![bundled[1].join("belay-1")]);
        seed(&roots[1]);
        assert_eq!(
            super::model_candidates(&roots, &bundled),
            vec![roots[1].join("belay-1"), bundled[1].join("belay-1")],
            "a pulled model is tried first, the bundled one next"
        );
        let this_install = super::bundled_models_dirs();
        assert!(!super::model_roots_from(None).unwrap().iter().any(|r| this_install.contains(r)),
            "the install folders are never a pull target");
    }

    /// The installed default with a file that fails its manifest check: the
    /// router starts with rules only (and warns) instead of refusing.
    #[test]
    fn a_corrupted_installed_model_falls_back_to_rules() {
        let dir = tempfile::tempdir().unwrap();
        let m = dir.path().join("belay-1");
        std::fs::create_dir_all(&m).unwrap();
        std::fs::write(m.join("manifest.json"), r#"{"files":{"model.onnx":"00"}}"#).unwrap();
        std::fs::write(m.join("model.onnx"), "corrupted").unwrap();
        let (c, desc) = super::classifier_for_serve(None, vec![m.clone()]).expect("falls back");
        assert!(desc.starts_with("rules@") && desc.contains("did not load"), "{desc}");
        assert_eq!(c.classify(&req(concat!("key AKIA", "ABCDEFGHIJKLMNOP"))).unwrap().decision, Decision::Redact);
        // the same folder named explicitly is still an error
        assert!(super::classifier_for_serve(Some(m), vec![]).is_err());
    }

    /// A pulled model that cannot load (here: a corrupted file; on Windows also
    /// one without ONNX Runtime) does not stop the next candidate being tried,
    /// and every one is tried before the router settles for rules only.
    #[test]
    fn every_default_model_is_tried_before_rules_only() {
        let dir = tempfile::tempdir().unwrap();
        let broken = |name: &str| {
            let m = dir.path().join(name).join("belay-1");
            std::fs::create_dir_all(&m).unwrap();
            std::fs::write(m.join("manifest.json"), r#"{"files":{"model.onnx":"00"}}"#).unwrap();
            std::fs::write(m.join("model.onnx"), "corrupted").unwrap();
            m
        };
        let (pulled, bundled) = (broken("pulled"), broken("bundled"));
        let (_, desc) = super::classifier_for_serve(None, vec![pulled, bundled]).expect("falls back");
        assert!(desc.starts_with("rules@") && desc.contains("did not load"), "{desc}");
    }

    /// With a real export (`BELAY_ROUTER_TEST_MODEL=<model dir>`, feature
    /// `model`): rules and belay-1 run as one cascade. Synthetic text only.
    #[cfg(feature = "model")]
    #[test]
    fn a_model_dir_runs_rules_and_belay_1_together() {
        let Some(dir) = std::env::var_os("BELAY_ROUTER_TEST_MODEL") else {
            eprintln!("BELAY_ROUTER_TEST_MODEL not set: skipped");
            return;
        };
        use belay_classifier::SpanSource;
        let (c, desc) = build_classifier(Some(dir.into())).expect("model must load");
        assert!(desc.contains("rules@") && desc.contains("belay-1@sha256:"), "{desc}");
        let text = concat!(
            "Please call Jane Doe back about the invoice; she left key AKIA",
            "ABCDEFGHIJKLMNOP in the ticket."
        );
        let v = c.classify(&req(text)).unwrap();
        assert!(v.model.contains("+belay-1@"), "{}", v.model);
        assert!(v.decision >= Decision::Redact);
        assert!(v.spans.iter().any(|s| s.source == SpanSource::Rule), "rule span kept");
        assert!(v.spans.iter().any(|s| s.source == SpanSource::Model), "model adds a span: {:?}", v.spans);
    }

    /// With the real OCR models (`BELAY_ROUTER_TEST_OCR=<belay-ocr dir>`, feature
    /// `model`): the engine loads, reads a rendered image, and the router sends
    /// the redacted text it read in place of the image. The image is synthetic
    /// (`tests/fixtures/make_ocr_sample.py`).
    #[cfg(feature = "model")]
    #[test]
    fn an_image_is_read_with_ocr_and_its_secret_is_redacted() {
        use base64::Engine;
        use belay_router::transform::{self, Ctx, Outcome, Session};
        let Some(dir) = std::env::var_os("BELAY_ROUTER_TEST_OCR") else {
            eprintln!("BELAY_ROUTER_TEST_OCR not set: skipped");
            return;
        };
        let (ocr, desc) = super::ocr_for_serve(Some(dir.into()), Vec::new()).expect("the OCR models must load");
        let ocr = ocr.expect("an explicit OCR folder loads or fails");
        assert_eq!(desc, "OCR pp-ocrv3");
        let png: &[u8] = include_bytes!("../tests/fixtures/ocr-sample.png");
        let text = ocr.read(png).expect("the sample image is read");
        assert!(text.starts_with("Deploy notes for staging
Owner: platform team
GitHub token: ghp_"), "{text}");

        let image = serde_json::json!({"type": "image", "source": {
            "type": "base64", "media_type": "image/png", "data": base64::engine::general_purpose::STANDARD.encode(png)}});
        let mut body = serde_json::json!({"messages": [{"role": "user", "content": [image]}]});
        let classifier = belay_classifier::RuleClassifier::new();
        let (mut session, key) = (Session::new(), [7u8; 32]);
        let mut ctx = Ctx {
            classifier: &classifier,
            session: &mut session,
            agent: "claude-code",
            session_id: "s1",
            profile: Profile::Balanced,
            hmac_key: &key,
            ocr: Some(&*ocr),
            out: Outcome::default(),
            tools: Default::default(),
        };
        transform::anthropic(&mut ctx, &mut body, "");
        let out = ctx.out;
        assert_eq!(out.decision(), Decision::Redact, "{:?}", out.reasons);
        assert_eq!((out.images_read, out.images_withheld), (1, 0));
        let block = &body["messages"][0]["content"][0];
        assert_eq!(block["type"], "text", "the image is not sent");
        let sent = block["text"].as_str().unwrap();
        assert!(sent.contains("GitHub token: ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"), "{sent}");
        assert!(!sent.contains("ghp_"), "{sent}");
    }
}
