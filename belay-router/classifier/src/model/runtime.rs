//! belay-1 ONNX inference (TECH_SPEC §5.3): model directory loading with a SHA-256 manifest
//! check, the chunker (golden reference: `belay_train/align.py::encode_record`), ONNX Runtime,
//! and the verdict path in [`super::decode`] (thresholds with the baked-in SECRET cap,
//! `drop_labels`, policy, evidence rules) plus the Stage-0 view.
//!
//! Model directory: `model.onnx` (or `model.w8.onnx`), `tokenizer.json`, `calibration.json`,
//! `labels.json`, `manifest.json` (`{"files": {name: sha256}}`). ONNX Runtime is loaded at run
//! time from `onnxruntime.{dll,so,dylib}` in the model directory, else `ORT_DYLIB_PATH`, else
//! the executable's directory.
//!
//! Device ([`Device`], env `BELAY_MODEL_DEVICE`): `auto` (default) tries CUDA, then DirectML
//! (Windows), then CPU; `cpu`, `cuda[:N]` and `directml[:N]` pick one and fail if it does not
//! load. CUDA needs a GPU build of ONNX Runtime plus CUDA 13 / cuDNN 9 on the DLL search path,
//! or in the directories listed in `BELAY_CUDA_DIRS`; DirectML needs a DirectML build.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use ort::session::builder::GraphOptimizationLevel;
use ort::session::Session;
use ort::value::Tensor;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;

use super::cache::{self, VerdictCache};
use super::decode::{doc_verdict, to_chunks, Calibration, ChunkOutput};
use super::normalize::{neutralize, normalize};
use super::policy::{bio_tags, category_of};
use super::stage0;
use super::types::{CharText, DocVerdict, CATEGORIES};
use crate::{Category, ClassifyError, ClassifyRequest, Classifier, Decision, Profile, Span, SpanSource, Verdict};

/// Chunk length in tokens (training / evaluation default) and window overlap.
pub const MAX_LEN: usize = 2048;
pub const STRIDE: usize = 256;
const MAX_PATH_CHARS: usize = 120;
/// Same bound as the rule classifier.
pub const MAX_CONTENT_BYTES: usize = 64 * 1024 * 1024;
/// DirectML compiles the whole graph only when the input shape is fixed; with a free length every
/// operator runs on its own, about 100 ms per call on a 3060 Ti at any length up to 512 tokens
/// (fixed: 4 ms at 32 tokens, 15 ms at 256, 144 ms at 2,048 vs 260 ms; 2026-11-26). So on DirectML
/// each chunk is padded (attention mask 0, as in batched evaluation) to the smallest of these
/// lengths, with one session per length, each built on first use. Every session holds its own
/// copy of the weights (about 650 MB GPU + 600 MB shared + 600 MB RAM in fp32, half in fp16), so
/// the default is two lengths; `BELAY_DML_BUCKETS` (e.g. `128,512,1024,2048`) trades memory for speed.
pub const DML_BUCKETS: [usize; 2] = [512, MAX_LEN];

/// The DirectML lengths: `BELAY_DML_BUCKETS` (comma-separated, each 16..=MAX_LEN) or [`DML_BUCKETS`],
/// sorted, with MAX_LEN always last so every chunk fits.
pub fn dml_buckets() -> Result<Vec<usize>, ClassifyError> {
    parse_dml_buckets(std::env::var("BELAY_DML_BUCKETS").ok().as_deref())
}

fn parse_dml_buckets(var: Option<&str>) -> Result<Vec<usize>, ClassifyError> {
    let mut v: Vec<usize> = match var {
        Some(s) => s
            .split(',')
            .map(|x| x.trim().parse::<usize>().ok().filter(|n| (16..=MAX_LEN).contains(n)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| unavailable(format!("BELAY_DML_BUCKETS={s}: expected lengths 16..={MAX_LEN}, comma-separated")))?,
        None => DML_BUCKETS.to_vec(),
    };
    v.push(MAX_LEN);
    v.sort_unstable();
    v.dedup();
    Ok(v)
}

#[derive(Deserialize)]
struct Manifest {
    files: std::collections::BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct Labels {
    tags: Vec<String>,
    #[serde(default)]
    categories: Vec<String>,
}

/// Raw model outputs plus the verdicts, for parity checks against the Python reference.
pub struct Analysis {
    /// normalized text (the coordinates of `outputs` and `verdict`)
    pub text: String,
    pub outputs: Vec<ChunkOutput>,
    /// verdict on the text alone
    pub base: DocVerdict,
    /// Stage-0 view verdict merged in (equal to `base` when the view is unchanged)
    pub verdict: DocVerdict,
    pub view_changed: bool,
}

/// Where the model runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Device {
    /// CUDA, then DirectML (Windows), then CPU: the first that loads.
    Auto,
    Cpu,
    Cuda(i32),
    DirectMl(i32),
}

impl Device {
    /// `auto`, `cpu`, `cuda`, `cuda:1`, `directml`, `dml:0` (case-insensitive).
    pub fn parse(s: &str) -> Option<Device> {
        let s = s.trim().to_ascii_lowercase();
        let (name, id) = match s.split_once(':') {
            Some((n, i)) => (n.to_string(), Some(i.parse::<i32>().ok().filter(|i| *i >= 0)?)),
            None => (s, None),
        };
        match (name.as_str(), id) {
            ("auto" | "", None) => Some(Device::Auto),
            ("cpu", None) => Some(Device::Cpu),
            ("cuda" | "gpu", id) => Some(Device::Cuda(id.unwrap_or(0))),
            ("directml" | "dml", id) => Some(Device::DirectMl(id.unwrap_or(0))),
            _ => None,
        }
    }

    /// `BELAY_MODEL_DEVICE`, default `auto`.
    pub fn from_env() -> Result<Device, ClassifyError> {
        match std::env::var("BELAY_MODEL_DEVICE") {
            Ok(v) => Device::parse(&v).ok_or_else(|| {
                unavailable(format!("BELAY_MODEL_DEVICE={v}: expected auto, cpu, cuda[:N] or directml[:N]"))
            }),
            Err(_) => Ok(Device::Auto),
        }
    }

    pub fn label(self) -> String {
        match self {
            Device::Auto => "auto".into(),
            Device::Cpu => "cpu".into(),
            Device::Cuda(i) => format!("cuda:{i}"),
            Device::DirectMl(i) => format!("directml:{i}"),
        }
    }
}

const CUDA_DYLIBS: &[&str] = if cfg!(windows) {
    &[
        "cudart64_13.dll",
        "cublasLt64_13.dll",
        "cublas64_13.dll",
        "cufft64_12.dll",
        "cudnn64_9.dll",
        "cudnn_graph64_9.dll",
        "cudnn_ops64_9.dll",
        "cudnn_heuristic64_9.dll",
        "cudnn_adv64_9.dll",
        "cudnn_cnn64_9.dll",
        "cudnn_engines_precompiled64_9.dll",
        "cudnn_engines_runtime_compiled64_9.dll",
    ]
} else {
    &[
        "libcudart.so.13",
        "libcublasLt.so.13",
        "libcublas.so.13",
        "libnvrtc.so.13",
        "libcurand.so.10",
        "libcufft.so.12",
        "libcudnn.so.9",
        "libcudnn_graph.so.9",
        "libcudnn_ops.so.9",
        "libcudnn_heuristic.so.9",
        "libcudnn_adv.so.9",
        "libcudnn_cnn.so.9",
        "libcudnn_engines_precompiled.so.9",
        "libcudnn_engines_runtime_compiled.so.9",
    ]
};

/// Load CUDA / cuDNN libraries from `BELAY_CUDA_DIRS` (a PATH-style list), in dependency order,
/// so the CUDA execution provider finds them without changing `PATH`. Missing files are skipped
/// (the normal library search still applies to them).
fn preload_cuda() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        let Some(dirs) = std::env::var_os("BELAY_CUDA_DIRS") else { return };
        let dirs: Vec<PathBuf> = std::env::split_paths(&dirs).collect();
        for lib in CUDA_DYLIBS {
            if let Some(p) = dirs.iter().map(|d| d.join(lib)).find(|p| p.exists()) {
                let _ = ort::util::preload_dylib(&p);
            }
        }
    });
}

/// Build a session on `device`; `Ok((session, device actually used))`.
/// On DirectML the session's input length is fixed to `dml_len` (see [`dml_buckets`]).
fn build_session(
    env: &'static ort::environment::Environment,
    model: &Path,
    device: Device,
    dml_len: usize,
) -> Result<(Session, Device), ClassifyError> {
    let try_on = |d: Device| -> Result<Session, String> {
        let b = Session::builder(env).map_err(|e| e.to_string())?;
        let b = match d {
            Device::DirectMl(_) => b
                .with_dimension_override("b", 1)
                .map_err(|e| e.to_string())?
                .with_dimension_override("t", dml_len as i64)
                .map_err(|e| e.to_string())?,
            _ => b,
        };
        let b = match d {
            Device::Cuda(id) => {
                preload_cuda();
                b.with_execution_providers([ort::ep::CUDA::default().with_device_id(id).build().error_on_failure()])
                    .map_err(|e| e.to_string())?
            }
            Device::DirectMl(id) => {
                // DirectML needs sequential execution and no memory pattern optimization
                b.with_parallel_execution(false)
                    .map_err(|e| e.to_string())?
                    .with_memory_pattern(false)
                    .map_err(|e| e.to_string())?
                    .with_execution_providers([ort::ep::DirectML::default().with_device_id(id).build().error_on_failure()])
                    .map_err(|e| e.to_string())?
            }
            Device::Cpu | Device::Auto => b,
        };
        b.with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| e.to_string())?
            .commit_from_file(model)
            .map_err(|e| e.to_string())
    };
    let order: Vec<Device> = match device {
        Device::Auto if cfg!(windows) => vec![Device::Cuda(0), Device::DirectMl(0), Device::Cpu],
        Device::Auto => vec![Device::Cuda(0), Device::Cpu],
        d => vec![d],
    };
    let mut errors = Vec::new();
    for d in order {
        match try_on(d) {
            Ok(s) => return Ok((s, d)),
            Err(e) => errors.push(format!("{}: {e}", d.label())),
        }
    }
    Err(unavailable(format!("no execution provider loaded ({})", errors.join("; "))))
}

/// The model sessions: one with a free input length (CPU, CUDA), or on DirectML one per
/// [`dml_buckets`] length, built on first use.
struct Sessions {
    env: &'static ort::environment::Environment,
    model: PathBuf,
    device: Device,
    dynamic: Option<Session>,
    fixed: Vec<(usize, Option<Session>)>,
}

impl Sessions {
    /// The session for an input of `t` tokens and the length to pad the input to.
    fn for_len(&mut self, t: usize) -> Result<(&mut Session, usize), ClassifyError> {
        if self.fixed.is_empty() {
            return Ok((self.dynamic.as_mut().ok_or_else(|| internal("no model session"))?, t));
        }
        let k = self.fixed.iter().position(|(n, _)| *n >= t).ok_or_else(|| internal(format!("chunk of {t} tokens")))?;
        let n = self.fixed[k].0;
        if self.fixed[k].1.is_none() {
            let (s, _) = build_session(self.env, &self.model, self.device, n)?;
            self.fixed[k].1 = Some(s);
        }
        Ok((self.fixed[k].1.as_mut().expect("built above"), n))
    }
}

pub struct ModelClassifier {
    model_dir: PathBuf,
    sessions: Mutex<Sessions>,
    cache: Mutex<VerdictCache>,
    device: Device,
    tokenizer: Tokenizer,
    cal: Calibration,
    cls_id: u32,
    sep_id: u32,
    pad_id: u32,
    id: String,
    stage0: bool,
    /// The owner's own folders, for [`super::identity::mark_own`].
    own_paths: super::identity::OwnPaths,
}

fn unavailable(e: impl std::fmt::Display) -> ClassifyError {
    ClassifyError::ModelUnavailable(e.to_string())
}

fn internal(e: impl std::fmt::Display) -> ClassifyError {
    ClassifyError::Internal(e.to_string())
}

pub(super) fn sha256_file(p: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

const ORT_LIBS: [&str; 3] = ["onnxruntime.dll", "libonnxruntime.so", "libonnxruntime.dylib"];

/// The ONNX Runtime library to load for a model in `model_dir`: one next to
/// the model, else `ORT_DYLIB_PATH`, else one the install bundled: in each of
/// [`crate::install_dirs`], the folder itself (a Windows install's program
/// folder) and then its `models/belay-1` (where the installers put the runtime
/// with the bundled model, so a pulled model can use it too).
fn find_ort_lib(model_dir: &Path, env_path: Option<PathBuf>, install_dirs: &[PathBuf]) -> Option<PathBuf> {
    let in_dir = |d: &Path| ORT_LIBS.iter().map(|n| d.join(n)).find(|p| p.exists());
    in_dir(model_dir).or(env_path.filter(|p| !p.as_os_str().is_empty())).or_else(|| {
        install_dirs.iter().find_map(|d| in_dir(d).or_else(|| in_dir(&d.join("models").join("belay-1"))))
    })
}

/// [`crate::install_dirs`] for the running program.
fn this_install_dirs() -> Vec<PathBuf> {
    std::env::current_exe().map(|exe| crate::install_dirs(&exe)).unwrap_or_default()
}

/// Whether a model in `model_dir` would find an ONNX Runtime library (see
/// [`ModelClassifier::load`]); for diagnostics such as `belay model path`.
pub fn onnx_runtime_available(model_dir: &Path) -> bool {
    find_ort_lib(model_dir, std::env::var_os("ORT_DYLIB_PATH").map(PathBuf::from), &this_install_dirs()).is_some()
}

/// The process-wide ONNX Runtime environment. Only a successful load is kept:
/// a model folder without a runtime must not stop a later one from loading.
pub(super) fn ort_env(model_dir: &Path) -> Result<&'static ort::environment::Environment, ClassifyError> {
    static ENV: OnceLock<ort::environment::Environment> = OnceLock::new();
    if let Some(env) = ENV.get() {
        return Ok(env);
    }
    let lib = find_ort_lib(model_dir, std::env::var_os("ORT_DYLIB_PATH").map(PathBuf::from), &this_install_dirs())
        .ok_or_else(|| unavailable("no ONNX Runtime library: put onnxruntime next to the model or belay, or set ORT_DYLIB_PATH"))?;
    let env = ort::init_from(&lib)
        .map_err(|e| unavailable(format!("loading {}: {e}", lib.display())))?
        .with_name("belay-1")
        .build()
        .map_err(unavailable)?;
    Ok(ENV.get_or_init(|| env))
}

impl ModelClassifier {
    /// Load from `model_dir`, preferring the fp32 `model.onnx`, else `model.w8.onnx`.
    pub fn load(model_dir: impl Into<PathBuf>) -> Result<ModelClassifier, ClassifyError> {
        let dir: PathBuf = model_dir.into();
        let file = if dir.join("model.onnx").exists() { "model.onnx" } else { "model.w8.onnx" };
        Self::load_file(dir, file)
    }

    /// Load a specific model file of the directory (e.g. `model.w8.onnx`), on the device named
    /// by `BELAY_MODEL_DEVICE` (default `auto`).
    pub fn load_file(model_dir: impl Into<PathBuf>, model_file: &str) -> Result<ModelClassifier, ClassifyError> {
        Self::load_on(model_dir, model_file, Device::from_env()?)
    }

    /// Load a specific model file on `device`. An explicit device fails if it does not load;
    /// [`Device::Auto`] falls back to the next one, ending with the CPU.
    pub fn load_on(model_dir: impl Into<PathBuf>, model_file: &str, device: Device) -> Result<ModelClassifier, ClassifyError> {
        let dir: PathBuf = model_dir.into();
        let manifest_raw = std::fs::read(dir.join("manifest.json")).map_err(|e| unavailable(format!("manifest.json: {e}")))?;
        let manifest: Manifest = serde_json::from_slice(&manifest_raw).map_err(unavailable)?;
        for name in ["calibration.json", "labels.json", "tokenizer.json", model_file] {
            let want = manifest.files.get(name).ok_or_else(|| unavailable(format!("{name} is not in the manifest")))?;
            let got = sha256_file(&dir.join(name)).map_err(|e| unavailable(format!("{name}: {e}")))?;
            if &got != want {
                return Err(unavailable(format!("{name}: SHA-256 mismatch with the manifest")));
            }
        }
        let labels: Labels =
            serde_json::from_slice(&std::fs::read(dir.join("labels.json")).map_err(unavailable)?).map_err(unavailable)?;
        if labels.tags != bio_tags() {
            return Err(unavailable("labels.json tags differ from this runtime's label schema"));
        }
        if !labels.categories.is_empty() && labels.categories != CATEGORIES {
            return Err(unavailable("labels.json categories differ from this runtime's schema"));
        }
        let cal_raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join("calibration.json")).map_err(unavailable)?).map_err(unavailable)?;
        let mut cal: Calibration = serde_json::from_value(cal_raw.clone()).map_err(unavailable)?;
        cal.identity = super::identity::Identity::resolve().matcher();
        // Stage-0 view: on unless the calibration switches it off (evaluation ran with it on)
        let stage0 = cal_raw.get("stage0").and_then(|v| v.as_bool()).unwrap_or(true);
        let tokenizer = Tokenizer::from_file(dir.join("tokenizer.json")).map_err(unavailable)?;
        let tid = |t: &str| tokenizer.token_to_id(t).ok_or_else(|| unavailable(format!("tokenizer has no {t}")));
        let (cls_id, sep_id, pad_id) = (tid("[CLS]")?, tid("[SEP]")?, tid("[PAD]")?);
        for t in super::normalize::HEADER_TOKENS {
            tid(t)?;
        }
        let env = ort_env(&dir)?;
        let model = dir.join(model_file);
        let buckets = dml_buckets()?;
        let (session, device) = build_session(env, &model, device, buckets[0])?;
        let sessions = if matches!(device, Device::DirectMl(_)) {
            let mut fixed: Vec<(usize, Option<Session>)> = buckets.iter().map(|&n| (n, None)).collect();
            fixed[0].1 = Some(session);
            Sessions { env, model, device, dynamic: None, fixed }
        } else {
            Sessions { env, model, device, dynamic: Some(session), fixed: Vec::new() }
        };
        let id = format!("belay-1@sha256:{}", &hex(&Sha256::digest(&manifest_raw))[..16]);
        Ok(ModelClassifier {
            model_dir: dir,
            sessions: Mutex::new(sessions),
            cache: Mutex::new(VerdictCache::from_env()),
            device,
            tokenizer,
            cal,
            cls_id,
            sep_id,
            pad_id,
            id,
            stage0,
            own_paths: super::identity::OwnPaths::resolve(),
        })
    }

    /// Verdict cache counters: (hits, misses, entries held).
    pub fn cache_stats(&self) -> (u64, u64, usize) {
        let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        (c.hits, c.misses, c.len())
    }

    /// The device the model runs on (never [`Device::Auto`]).
    pub fn device(&self) -> Device {
        self.device
    }

    pub fn model_dir(&self) -> &PathBuf {
        &self.model_dir
    }

    pub fn calibration(&self) -> &Calibration {
        &self.cal
    }

    /// Replace the owner identity resolved at load ([`super::identity::Identity::resolve`]);
    /// an empty identity switches the identity spans off, and with them the owner's own
    /// folders ([`super::identity::OwnPaths`]): nothing is then taken for the owner's.
    pub fn set_identity(&mut self, identity: &super::identity::Identity) {
        self.cal.identity = identity.matcher();
        if identity.is_empty() {
            self.own_paths = Default::default();
        }
    }

    /// Replace the owner's own folders resolved at load ([`super::identity::OwnPaths::resolve`]).
    pub fn set_own_paths(&mut self, paths: super::identity::OwnPaths) {
        self.own_paths = paths;
    }

    /// Whether owner-identity spans are on.
    pub fn identity_on(&self) -> bool {
        self.cal.identity.is_some()
    }

    /// `"belay-1@sha256:<manifest hash prefix>"`
    pub fn model_id(&self) -> &str {
        &self.id
    }

    fn header_ids(&self, kind: &str, path: Option<&str>) -> Result<Vec<u32>, ClassifyError> {
        let p = match path {
            Some(p) if !p.is_empty() => neutralize(&normalize(p).text).chars().take(MAX_PATH_CHARS).collect(),
            _ => "-".to_string(),
        };
        let enc = self.tokenizer.encode(format!("[KIND] {kind} [PATH] {p} [BODY]"), false).map_err(internal)?;
        Ok(enc.get_ids().to_vec())
    }

    /// Model outputs for a normalized text, chunked exactly like `encode_record`.
    pub fn infer(&self, norm: &str, kind: &str, path: Option<&str>) -> Result<Vec<ChunkOutput>, ClassifyError> {
        let head = self.header_ids(kind, path)?;
        // char offsets, like the Python fast tokenizer's offset_mapping
        let body = self.tokenizer.encode_char_offsets(norm, false).map_err(internal)?;
        let ids = body.get_ids();
        let offs: Vec<(usize, usize)> = body.get_offsets().to_vec();
        let window = MAX_LEN - 2 - head.len();
        if window <= STRIDE {
            return Err(internal("header too long for the chunk length"));
        }
        let step = window - STRIDE;
        let tags_o = 0usize; // "O" is tag id 0
        let mut outs = Vec::new();
        let mut sessions = self.sessions.lock().map_err(|_| internal("model session poisoned"))?;
        let mut i = 0usize;
        loop {
            let hi = (i + window).min(ids.len());
            let w_ids = &ids[i.min(hi)..hi];
            let mut input: Vec<i64> = Vec::with_capacity(w_ids.len() + head.len() + 2);
            input.push(self.cls_id as i64);
            input.extend(head.iter().map(|&x| x as i64));
            input.extend(w_ids.iter().map(|&x| x as i64));
            input.push(self.sep_id as i64);
            let t = input.len();
            let (session, padded) = sessions.for_len(t)?;
            let mut mask = vec![1i64; t];
            input.resize(padded, self.pad_id as i64);
            mask.resize(padded, 0);
            let res = session
                .run(ort::inputs![
                    "input_ids" => Tensor::from_array((vec![1i64, padded as i64], input)).map_err(internal)?,
                    "attention_mask" => Tensor::from_array((vec![1i64, padded as i64], mask)).map_err(internal)?,
                ])
                .map_err(internal)?;
            let (_, tok) = res["token_logits"].try_extract_tensor::<f32>().map_err(internal)?;
            let (_, cat) = res["cat_logits"].try_extract_tensor::<f32>().map_err(internal)?;
            let dec = match res.get("dec_logits") {
                Some(v) => Some(v.try_extract_tensor::<f32>().map_err(internal)?.1[0] as f64),
                None => None,
            };
            let n_tags = tok.len() / padded; // rows past `t` are padding
            let a = 1 + head.len();
            let (mut tag_ids, mut scores) = (Vec::with_capacity(w_ids.len()), Vec::with_capacity(w_ids.len()));
            for j in a..t - 1 {
                let row = &tok[j * n_tags..(j + 1) * n_tags];
                // softmax in f64 (Python: float32 softmax; argmax is identical, scores agree to ~1e-7)
                let m = row.iter().cloned().fold(f32::NEG_INFINITY, f32::max) as f64;
                let exps: Vec<f64> = row.iter().map(|&z| (z as f64 - m).exp()).collect();
                let sum: f64 = exps.iter().sum();
                let arg = (0..n_tags).fold(0, |b, k| if row[k] > row[b] { k } else { b });
                tag_ids.push(arg);
                scores.push(1.0 - exps[tags_o] / sum);
            }
            outs.push(ChunkOutput {
                tag_ids,
                scores,
                offsets: offs[i.min(hi)..hi].to_vec(),
                cat_logits: cat.iter().map(|&z| z as f64).collect(),
                dec_logit: dec,
            });
            if i + window >= ids.len() {
                break;
            }
            i += step;
        }
        Ok(outs)
    }

    /// Full verdict path on `content`, in normalized coordinates. `tool`: the agent tool that
    /// produced `content`, for tool-scoped rules (`None` when unknown).
    pub fn analyze(&self, content: &str, kind: &str, path: Option<&str>, tool: Option<&str>) -> Result<Analysis, ClassifyError> {
        let norm = normalize(content);
        let outputs = self.infer(&norm.text, kind, path)?;
        let base = doc_verdict(&norm.text, &to_chunks(&outputs, &self.cal), &self.cal, tool);
        let mut verdict = base.clone();
        let mut view_changed = false;
        if self.stage0 {
            let view = stage0::model_view(content, 2);
            if view.changed {
                view_changed = true;
                // Python reference (infer.verdict_rows): the view is encoded after normalization,
                // and its verdict is computed over the view text as model_view returned it.
                let vnorm = normalize(&view.text);
                let vout = self.infer(&vnorm.text, kind, path)?;
                let vv = doc_verdict(&view.text, &to_chunks(&vout, &self.cal), &self.cal, tool);
                verdict = stage0::union_verdicts(&norm.text, &base, Some(&vv), Some(&view.offsets));
            }
        }
        Ok(Analysis { text: norm.text, outputs, base, verdict, view_changed })
    }
}

fn to_decision(d: &str) -> Decision {
    match d {
        "block" => Decision::Block,
        "redact" => Decision::Redact,
        _ => Decision::Allow,
    }
}

impl Classifier for ModelClassifier {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
        let t0 = Instant::now();
        if req.content.len() > MAX_CONTENT_BYTES {
            return Err(ClassifyError::TooLarge { len: req.content.len(), max: MAX_CONTENT_BYTES });
        }
        let key = cache::key(req);
        if let Some(mut v) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
            v.latency_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
            return Ok(v);
        }
        let v = self.classify_uncached(req, t0)?;
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).insert(key, v.clone());
        Ok(v)
    }
}

impl ModelClassifier {
    fn classify_uncached(&self, req: &ClassifyRequest, t0: Instant) -> Result<Verdict, ClassifyError> {
        let kind = serde_json::to_value(req.kind).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default();
        let a = self.analyze(req.content, &kind, req.path, req.tool)?;
        let v = &a.verdict;
        // normalized char -> original char -> byte
        let back = normalize(req.content).back;
        let orig = CharText::new(req.content);
        let mut spans: Vec<Span> = v
            .spans
            .iter()
            .filter(|s| s.end > s.start && s.end <= back.len())
            .map(|s| Span {
                start: orig.byte(back[s.start]),
                end: orig.byte(back[s.end - 1] + 1),
                label: s.label.clone(),
                score: s.score as f32,
                source: match s.source.as_deref() {
                    None => SpanSource::Model,
                    Some("identity") => SpanSource::Identity,
                    Some(_) => SpanSource::Rule,
                },
            })
            .collect();
        spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
        let mut clean: Vec<Span> = Vec::with_capacity(spans.len());
        for s in spans {
            if clean.last().is_none_or(|p| s.start >= p.end) {
                clean.push(s);
            }
        }
        // The owner's own name and folders are theirs whether the tagger or the identity pass
        // found them.
        super::identity::mark_own(req.content, &mut clean, self.cal.identity.as_ref(), &self.own_paths);
        let mut decision = to_decision(&v.decision);
        let mut reasons = v.reasons.clone();
        if req.profile == Profile::Strict && decision != Decision::Block {
            let strict = clean.iter().any(|s| s.label == "PII.NATIONAL_ID" || category_of(&s.label) == "financial");
            if strict {
                decision = Decision::Block;
                reasons.push("financial or national-ID data under the strict profile".into());
            }
        }
        let present: BTreeSet<&str> = v.categories.iter().map(String::as_str).collect();
        let mut categories = crate::zero_categories();
        for (i, c) in Category::ALL.iter().enumerate() {
            // category head probability, raised to the strongest span of that category
            let mut p = v.cat_probs.get(i).copied().unwrap_or(0.0) as f32;
            if present.contains(c.as_str()) {
                p = clean.iter().filter(|s| category_of(&s.label) == c.as_str()).map(|s| s.score).fold(p, f32::max);
            }
            categories[i] = (*c, p);
        }
        let confidence = if clean.is_empty() {
            1.0 - categories.iter().map(|c| c.1).fold(0.0, f32::max)
        } else {
            clean.iter().map(|s| s.score).fold(0.0, f32::max)
        };
        Ok(Verdict {
            decision,
            confidence: confidence.clamp(0.0, 1.0),
            categories,
            spans: clean,
            reasons,
            model: self.id.clone(),
            latency_ms: t0.elapsed().as_millis().min(u32::MAX as u128) as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{find_ort_lib, parse_dml_buckets, MAX_LEN};

    #[test]
    fn onnx_runtime_is_found_next_to_the_model_then_the_env_var_then_the_executable() {
        let root = std::env::temp_dir().join(format!("belay-ort-lookup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (model, exe) = (root.join("model"), root.join("bin"));
        std::fs::create_dir_all(&model).unwrap();
        std::fs::create_dir_all(&exe).unwrap();
        let env = Some(root.join("elsewhere/onnxruntime.dll"));
        let dirs = vec![exe.clone()];
        assert_eq!(find_ort_lib(&model, None, &dirs), None);
        std::fs::write(exe.join("onnxruntime.dll"), b"").unwrap();
        assert_eq!(find_ort_lib(&model, None, &dirs), Some(exe.join("onnxruntime.dll")));
        assert_eq!(find_ort_lib(&model, env.clone(), &dirs), env, "ORT_DYLIB_PATH beats the executable's folder");
        assert_eq!(find_ort_lib(&model, Some(Default::default()), &dirs), Some(exe.join("onnxruntime.dll")), "an empty ORT_DYLIB_PATH is unset");
        std::fs::write(model.join("onnxruntime.dll"), b"").unwrap();
        assert_eq!(find_ort_lib(&model, env, &dirs), Some(model.join("onnxruntime.dll")), "the model's own runtime wins");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A pulled model (no runtime of its own) uses the runtime the installer
    /// bundled with its model: on Linux in /usr/lib/Belay/models/belay-1, on
    /// macOS in Contents/Resources/models/belay-1.
    #[test]
    fn a_pulled_model_uses_the_runtime_bundled_with_the_install() {
        let root = std::env::temp_dir().join(format!("belay-ort-bundled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pulled = root.join("data/models/belay-1");
        let bundled = root.join("usr/lib/Belay/models/belay-1");
        std::fs::create_dir_all(&pulled).unwrap();
        std::fs::create_dir_all(&bundled).unwrap();
        let dirs = crate::install_dirs(&root.join("usr/bin/belay-router"));
        assert_eq!(find_ort_lib(&pulled, None, &dirs), None);
        std::fs::write(bundled.join("libonnxruntime.so"), b"").unwrap();
        assert_eq!(find_ort_lib(&pulled, None, &dirs), Some(bundled.join("libonnxruntime.so")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn dml_buckets_parse_sort_and_always_end_at_max_len() {
        assert_eq!(parse_dml_buckets(None).unwrap(), vec![512, MAX_LEN]);
        assert_eq!(parse_dml_buckets(Some("1024, 128")).unwrap(), vec![128, 1024, MAX_LEN]);
        assert_eq!(parse_dml_buckets(Some("2048,256,256")).unwrap(), vec![256, MAX_LEN]);
        assert!(parse_dml_buckets(Some("8")).is_err());
        assert!(parse_dml_buckets(Some("4096")).is_err());
        assert!(parse_dml_buckets(Some("abc")).is_err());
    }

    use super::Device;

    #[test]
    fn device_names_parse() {
        assert_eq!(Device::parse("auto"), Some(Device::Auto));
        assert_eq!(Device::parse(" CPU "), Some(Device::Cpu));
        assert_eq!(Device::parse("cuda"), Some(Device::Cuda(0)));
        assert_eq!(Device::parse("cuda:1"), Some(Device::Cuda(1)));
        assert_eq!(Device::parse("dml:2"), Some(Device::DirectMl(2)));
        assert_eq!(Device::parse("directml"), Some(Device::DirectMl(0)));
        assert_eq!(Device::parse("cuda:-1"), None);
        assert_eq!(Device::parse("cuda:x"), None);
        assert_eq!(Device::parse("cpu:0"), None);
        assert_eq!(Device::parse("tpu"), None);
    }
}
