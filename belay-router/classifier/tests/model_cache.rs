//! The verdict cache with the real model: a second agent session sending the same blocks gets
//! the same verdicts without running the model. Needs `BELAY_MODEL_DIR` and `BELAY_PARITY_DIR`
//! (as `model_parity`); without them the test passes without checking anything.
#![cfg(feature = "classifier-onnx")]

use std::path::PathBuf;
use std::time::Instant;

use belay_classifier::{ClassifyRequest, Classifier, Kind, ModelClassifier, Profile};
use serde::Deserialize;

#[derive(Deserialize)]
struct Fixture {
    text: String,
    kind: String,
    path: Option<String>,
    #[serde(default)]
    tool: Option<String>,
}

#[test]
fn second_session_reuses_verdicts() {
    let (Some(model), Some(parity)) = (std::env::var_os("BELAY_MODEL_DIR"), std::env::var_os("BELAY_PARITY_DIR")) else {
        eprintln!("BELAY_MODEL_DIR / BELAY_PARITY_DIR not set: skipped");
        return;
    };
    let m = ModelClassifier::load(PathBuf::from(model)).expect("model loads");
    let raw = std::fs::read_to_string(PathBuf::from(parity).join("runtime.jsonl")).expect("runtime.jsonl");
    let docs: Vec<Fixture> = raw.lines().filter(|l| !l.trim().is_empty()).map(|l| serde_json::from_str(l).unwrap()).collect();
    let kinds: Vec<Kind> = docs.iter().map(|d| serde_json::from_value(serde_json::json!(d.kind)).unwrap()).collect();
    let pass = |session: &str| {
        let t = Instant::now();
        let v: Vec<_> = docs
            .iter()
            .zip(&kinds)
            .map(|(d, &kind)| {
                m.classify(&ClassifyRequest {
                    content: &d.text,
                    kind,
                    path: d.path.as_deref(),
                    tool: d.tool.as_deref(),
                    agent: "claude-code",
                    session,
                    profile: Profile::Balanced,
                })
                .unwrap()
            })
            .collect();
        (v, t.elapsed().as_secs_f64())
    };
    let (first, t1) = pass("session-1");
    let (second, t2) = pass("session-2");
    let (hits, misses, held) = m.cache_stats();
    eprintln!("{} docs on {}: first session {t1:.1} s, second session {t2:.3} s; hits {hits}, misses {misses}, held {held}",
              docs.len(), m.device().label());
    let strip = |v: &belay_classifier::Verdict| belay_classifier::Verdict { latency_ms: 0, ..v.clone() };
    assert!(first.iter().zip(&second).all(|(a, b)| strip(a) == strip(b)), "a cached verdict differs");
    assert_eq!(hits as usize, docs.len());
    assert!(t2 < t1 / 20.0, "second session not served from the cache");
}
