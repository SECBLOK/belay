//! Belay content classifier (contract: `docs/belay-model/ROUTER_CONTRACT.md` §1).
//!
//! * [`Classifier`] is the trait the router (and later the PostToolUse hook)
//!   calls for every piece of outbound content.
//! * [`RuleClassifier`] is the deterministic Stage 0 implementation: provider
//!   key formats, PEM blocks, Luhn-valid cards, IBAN mod-97, ABA routing
//!   numbers, SSN shape, connection strings and keyword+entropy secrets, run
//!   over NFKC-normalized, zero-width-stripped text with bounded base64
//!   decoding. It is available now, before the belay-1 model ships.
//! * [`Cascade`] combines a rule classifier with a model classifier: union of
//!   spans, max of decisions. A rule hit is never downgraded.
//! * `ModelClassifier` (feature `classifier-onnx`) runs the belay-1 ONNX model
//!   with the same verdict path as the model repo's Python reference: chunking,
//!   per-label thresholds (with the real-data SECRET cap baked in), `drop_labels`,
//!   the policy table, the explicit-evidence rules and the Stage-0 view. The pure
//!   post-model half is feature `model-core` (no ONNX dependency).

pub mod labels;
mod normalize;
pub mod ocr;
mod rules;
pub mod validators;

#[cfg(feature = "model-core")]
pub mod model;

use std::fmt;

use serde::{Deserialize, Serialize};

pub use labels::{Category, SCHEMA_VERSION};
pub use ocr::{Ocr, OcrError};
pub use rules::RuleClassifier;

#[cfg(feature = "classifier-onnx")]
pub use model::{onnx_runtime_available, ModelClassifier};
#[cfg(feature = "classifier-onnx")]
pub use model::ocr::PpOcr;

/// The folders a Belay install may keep its bundled files in (belay-1 under
/// `models/belay-1`, and the ONNX Runtime library), for the program at `exe`,
/// in the order they are searched:
/// - the program's own folder (the Windows installer);
/// - `../lib/Belay` (the Linux .deb and AppImage put bundled files in
///   `/usr/lib/Belay`, next to `/usr/bin`);
/// - `../Resources` (a macOS app bundle, next to `Contents/MacOS`).
///
/// Folders that do not exist are listed too; callers check for the files.
pub fn install_dirs(exe: &std::path::Path) -> Vec<std::path::PathBuf> {
    let Some(dir) = exe.parent() else { return Vec::new() };
    let mut out = vec![dir.to_path_buf()];
    if let Some(up) = dir.parent() {
        out.push(up.join("lib").join("Belay"));
        out.push(up.join("Resources"));
    }
    out
}

#[cfg(test)]
mod install_dir_tests {
    use std::path::{Path, PathBuf};

    #[test]
    fn install_dirs_cover_windows_linux_and_macos_layouts() {
        let dirs = super::install_dirs(Path::new("/usr/bin/belay-router"));
        let usr = Path::new("/usr");
        assert_eq!(dirs, vec![PathBuf::from("/usr/bin"), usr.join("lib").join("Belay"), usr.join("Resources")]);
        let app = super::install_dirs(Path::new("/Applications/Belay.app/Contents/MacOS/belay-router"));
        assert!(app.contains(&Path::new("/Applications/Belay.app/Contents").join("Resources")));
    }
}

/// Where the content came from. Feeds the model's `[KIND]` context prefix and
/// lets evaluation slice metrics by source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    File,
    ToolOutput,
    Prompt,
    Diff,
    Log,
    RequestBlock,
    /// Text an OCR engine read from an image (see [`ocr`]).
    ImageOcr,
}

/// Ordered `Allow < Redact < Block`, so `max()` combines verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Redact,
    Block,
}

impl Decision {
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Redact => "redact",
            Decision::Block => "block",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpanSource {
    Rule,
    Model,
    /// The machine owner's own name / email, or a path in their own folder, whether the
    /// identity pass or the tagger found it (belay-1 identity spans). Redacted like any
    /// person's, but a response path may restore it into local tool calls: it is the owner's
    /// own value, and paths on this machine contain it.
    Identity,
}

/// Policy profile (TECH_SPEC §4.2).
///
/// * `Strict`: financial and national-ID spans escalate to Block.
/// * `Balanced`: the default policy table.
/// * `Observe`: verdicts are computed as for `Balanced`; the *caller* logs
///   them and forwards content unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Strict,
    #[default]
    Balanced,
    Observe,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifyRequest<'a> {
    pub content: &'a str,
    pub kind: Kind,
    #[serde(borrow)]
    pub path: Option<&'a str>,
    /// The agent tool whose output `content` is (Claude Code `WebSearch`, `Bash`, an MCP tool
    /// name, a Codex function name), when known. Tool-scoped rules use it: lone person names in
    /// web-reading tools' output are not sensitive (names in public content).
    #[serde(borrow, default)]
    pub tool: Option<&'a str>,
    /// `"claude-code"`, `"codex"`, ...
    pub agent: &'a str,
    /// Stable per agent session; keys the router's vault and verdict cache.
    pub session: &'a str,
    pub profile: Profile,
}

/// A sensitive range. `start`/`end` are BYTE offsets into
/// [`ClassifyRequest::content`], always on UTF-8 char boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub label: String,
    pub score: f32,
    pub source: SpanSource,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub confidence: f32,
    /// One entry per [`Category::ALL`], in order. Serialized as a JSON object
    /// (`{"secret":0.99,...}`) per TECH_SPEC §6.
    #[serde(with = "categories_serde")]
    pub categories: [(Category, f32); 6],
    /// Sorted by `start`, non-overlapping.
    pub spans: Vec<Span>,
    pub reasons: Vec<String>,
    /// `"rules@<ver>"` or `"belay-1@sha256:<..>"`.
    pub model: String,
    pub latency_ms: u32,
}

impl Verdict {
    /// An empty Allow verdict attributed to `model`.
    pub fn allow(model: impl Into<String>) -> Verdict {
        Verdict {
            decision: Decision::Allow,
            confidence: 1.0,
            categories: zero_categories(),
            spans: Vec::new(),
            reasons: Vec::new(),
            model: model.into(),
            latency_ms: 0,
        }
    }

    pub fn category(&self, c: Category) -> f32 {
        self.categories[c.index()].1
    }
}

pub fn zero_categories() -> [(Category, f32); 6] {
    Category::ALL.map(|c| (c, 0.0))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassifyError {
    /// The model files are missing, unsigned, or failed their manifest check.
    ModelUnavailable(String),
    /// Inference or rule evaluation failed.
    Internal(String),
    /// Content exceeds the classifier's size bound.
    TooLarge { len: usize, max: usize },
}

impl fmt::Display for ClassifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClassifyError::ModelUnavailable(m) => write!(f, "classifier model unavailable: {m}"),
            ClassifyError::Internal(m) => write!(f, "classifier error: {m}"),
            ClassifyError::TooLarge { len, max } => {
                write!(f, "content too large to classify ({len} bytes > {max})")
            }
        }
    }
}

impl std::error::Error for ClassifyError {}

pub trait Classifier: Send + Sync {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError>;
}

impl<T: Classifier + ?Sized> Classifier for std::sync::Arc<T> {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
        (**self).classify(req)
    }
}

impl<T: Classifier + ?Sized> Classifier for Box<T> {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
        (**self).classify(req)
    }
}

/// `Cascade(rule, model)`: union of spans, max of decisions and category
/// scores. The rule stage is authoritative: an error from it is an error of the
/// cascade, and where a rule span and a model span overlap, the rule span wins.
/// A model error is NOT swallowed either: the router's fail-closed policy
/// decides what to do with it.
pub struct Cascade<R, M> {
    pub rule: R,
    pub model: M,
}

impl<R: Classifier, M: Classifier> Cascade<R, M> {
    pub fn new(rule: R, model: M) -> Self {
        Cascade { rule, model }
    }
}

impl<R: Classifier, M: Classifier> Classifier for Cascade<R, M> {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
        let r = self.rule.classify(req)?;
        let m = self.model.classify(req)?;
        Ok(merge_verdicts(r, m))
    }
}

/// Merge a rule verdict with a model verdict (see [`Cascade`]).
pub fn merge_verdicts(rule: Verdict, model: Verdict) -> Verdict {
    let mut categories = rule.categories;
    for (i, (_, score)) in categories.iter_mut().enumerate() {
        *score = score.max(model.categories[i].1);
    }
    // Rule spans first; a model span survives only where it overlaps no rule span.
    let mut spans = rule.spans.clone();
    for ms in model.spans {
        if !rule.spans.iter().any(|rs| rs.start < ms.end && ms.start < rs.end) {
            spans.push(ms);
        }
    }
    spans.sort_by_key(|s| (s.start, s.end));
    // Model spans may overlap each other; keep the first of any overlapping run.
    let mut merged: Vec<Span> = Vec::with_capacity(spans.len());
    for s in spans {
        match merged.last() {
            Some(last) if s.start < last.end => {}
            _ => merged.push(s),
        }
    }
    let decision = rule.decision.max(model.decision);
    let mut reasons = rule.reasons;
    for r in model.reasons {
        if !reasons.contains(&r) {
            reasons.push(r);
        }
    }
    Verdict {
        decision,
        confidence: if decision == rule.decision && decision != model.decision {
            rule.confidence
        } else if decision == model.decision && decision != rule.decision {
            model.confidence
        } else {
            rule.confidence.max(model.confidence)
        },
        categories,
        spans: merged,
        reasons,
        model: format!("{}+{}", rule.model, model.model),
        latency_ms: rule.latency_ms.saturating_add(model.latency_ms),
    }
}

mod categories_serde {
    use super::Category;
    use serde::de::{Deserializer, MapAccess, Visitor};
    use serde::ser::{SerializeMap, Serializer};
    use std::fmt;

    pub fn serialize<S: Serializer>(cats: &[(Category, f32); 6], s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(6))?;
        for (c, v) in cats {
            m.serialize_entry(c.as_str(), v)?;
        }
        m.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[(Category, f32); 6], D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = [(Category, f32); 6];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a map of category name to score")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = super::zero_categories();
                while let Some((k, v)) = map.next_entry::<String, f32>()? {
                    if let Some(c) = Category::ALL.iter().find(|c| c.as_str() == k) {
                        out[c.index()].1 = v;
                    }
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed(Verdict);
    impl Classifier for Fixed {
        fn classify(&self, _: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
            Ok(self.0.clone())
        }
    }

    fn span(start: usize, end: usize, label: &str, source: SpanSource) -> Span {
        Span { start, end, label: label.into(), score: 1.0, source }
    }

    fn req(content: &str) -> ClassifyRequest<'_> {
        ClassifyRequest {
            content,
            kind: Kind::Prompt,
            path: None,
            tool: None,
            agent: "test",
            session: "s",
            profile: Profile::Balanced,
        }
    }

    #[test]
    fn decision_ordering() {
        assert!(Decision::Block > Decision::Redact && Decision::Redact > Decision::Allow);
    }

    #[test]
    fn cascade_rule_hit_is_never_downgraded() {
        let mut rule = Verdict::allow("rules@1");
        rule.decision = Decision::Redact;
        rule.spans = vec![span(0, 10, labels::SECRET_API_KEY, SpanSource::Rule)];
        let mut model = Verdict::allow("belay-1@sha256:x");
        model.spans = vec![
            span(5, 12, labels::PII_EMAIL, SpanSource::Model),
            span(20, 30, labels::PII_EMAIL, SpanSource::Model),
        ];
        let c = Cascade::new(Fixed(rule), Fixed(model));
        let v = c.classify(&req("x")).unwrap();
        assert_eq!(v.decision, Decision::Redact);
        assert_eq!(v.spans.len(), 2);
        assert_eq!(v.spans[0].source, SpanSource::Rule);
        assert_eq!((v.spans[1].start, v.spans[1].end), (20, 30));
    }

    #[test]
    fn cascade_takes_max_decision() {
        let rule = Verdict::allow("rules@1");
        let mut model = Verdict::allow("m");
        model.decision = Decision::Block;
        model.categories[Category::Confidential.index()].1 = 0.9;
        let v = merge_verdicts(rule, model);
        assert_eq!(v.decision, Decision::Block);
        assert_eq!(v.category(Category::Confidential), 0.9);
    }

    #[test]
    fn verdict_json_shape_matches_spec() {
        let mut v = Verdict::allow("rules@1");
        v.categories[0].1 = 0.99;
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["decision"], "allow");
        assert_eq!(j["categories"]["secret"], serde_json::json!(0.99f32));
        assert!(j["categories"].get("customer_data").is_some());
        let back: Verdict = serde_json::from_value(j).unwrap();
        assert_eq!(back, v);
    }
}
