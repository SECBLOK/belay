//! belay-1 Rust runtime vs the Python reference (model repo), on synthetic documents.
//!
//! Needs a model directory and reference verdicts, so it only runs when both are given:
//! `BELAY_MODEL_DIR` (the exported bundle; ONNX Runtime from the directory or
//! `ORT_DYLIB_PATH`; device from `BELAY_MODEL_DEVICE`) and `BELAY_PARITY_DIR` (`runtime.jsonl`, written by the model repo's
//! parity generator). Without them the test passes without checking anything.
//!
//! Two checks per document:
//! 1. decode parity: the Rust verdict path on the PYTHON model outputs must equal the Python
//!    verdict exactly (thresholds, cap, drop_labels, policy, evidence rules);
//! 2. end to end: Rust tokenization + ONNX Runtime + verdict vs Python (tags and decisions;
//!    float noise from batching may flip a borderline token, so this is a rate).
#![cfg(feature = "classifier-onnx")]

use std::path::PathBuf;

use belay_classifier::model::decode::{doc_verdict, to_chunks, ChunkOutput};
use belay_classifier::model::types::DocVerdict;
use belay_classifier::ModelClassifier;
use serde::Deserialize;

#[derive(Deserialize)]
struct PyOut {
    offsets: Vec<(usize, usize)>,
    tag_ids: Vec<usize>,
    scores: Vec<f64>,
    cat_logits: Vec<f64>,
    dec_logit: Option<f64>,
}

#[derive(Deserialize)]
struct Fixture {
    id: String,
    text: String,
    kind: String,
    path: Option<String>,
    /// Agent tool the document is attributed to (tool-scoped rules); absent in older fixtures.
    #[serde(default)]
    tool: Option<String>,
    norm: String,
    view_changed: bool,
    outputs: Vec<PyOut>,
    base: serde_json::Value,
    verdict: serde_json::Value,
}

fn key(v: &DocVerdict) -> serde_json::Value {
    let spans: Vec<_> = v.spans.iter().map(|s| (s.start, s.end, s.label.clone())).collect();
    serde_json::json!({"decision": v.decision, "reasons": v.reasons, "spans": spans, "categories": v.categories})
}

fn py_key(v: &serde_json::Value) -> serde_json::Value {
    let spans: Vec<_> = v["spans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["start"].as_u64().unwrap() as usize, s["end"].as_u64().unwrap() as usize, s["label"].as_str().unwrap().to_string()))
        .collect();
    serde_json::json!({"decision": v["decision"], "reasons": v["reasons"], "spans": spans, "categories": v["categories"]})
}

#[test]
fn rust_runtime_matches_python_reference() {
    let (Some(model), Some(parity)) = (std::env::var_os("BELAY_MODEL_DIR"), std::env::var_os("BELAY_PARITY_DIR")) else {
        eprintln!("BELAY_MODEL_DIR / BELAY_PARITY_DIR not set: skipped");
        return;
    };
    let file = std::env::var("BELAY_MODEL_FILE").unwrap_or_else(|_| "model.onnx".into());
    let mut m = ModelClassifier::load_file(PathBuf::from(model), &file).expect("load model");
    // the Python reference fixture has no owner identity: compare without it
    m.set_identity(&Default::default());
    eprintln!("device {:?} (BELAY_MODEL_DEVICE={:?})", m.device(), std::env::var("BELAY_MODEL_DEVICE").ok());
    let t0 = std::time::Instant::now();
    let raw = std::fs::read_to_string(PathBuf::from(parity).join("runtime.jsonl")).expect("runtime.jsonl");
    let (mut n, mut norm_ok, mut tok_ok, mut decode_ok) = (0, 0, 0, 0);
    let (mut tags_same, mut tags_all, mut dec_same, mut final_same, mut view_same) = (0usize, 0usize, 0, 0, 0);
    let mut shown = 0;
    for line in raw.lines().filter(|l| !l.trim().is_empty()) {
        let f: Fixture = serde_json::from_str(line).expect("fixture");
        n += 1;
        let a = m.analyze(&f.text, &f.kind, f.path.as_deref(), f.tool.as_deref()).expect("analyze");
        norm_ok += (a.text == f.norm) as usize;
        let same_tokens =
            a.outputs.len() == f.outputs.len() && a.outputs.iter().zip(&f.outputs).all(|(r, p)| r.offsets == p.offsets);
        if same_tokens {
            tok_ok += 1;
            // 1. decode parity on the Python outputs
            let py: Vec<ChunkOutput> = f
                .outputs
                .iter()
                .map(|p| ChunkOutput {
                    tag_ids: p.tag_ids.clone(),
                    scores: p.scores.clone(),
                    offsets: p.offsets.clone(),
                    cat_logits: p.cat_logits.clone(),
                    dec_logit: p.dec_logit,
                })
                .collect();
            let v = doc_verdict(&f.norm, &to_chunks(&py, m.calibration()), m.calibration(), f.tool.as_deref());
            if key(&v) == py_key(&f.base) {
                decode_ok += 1;
            } else if shown < 5 {
                shown += 1;
                eprintln!("decode mismatch {}: rust {} python {}", f.id, key(&v), py_key(&f.base));
            }
            for (r, p) in a.outputs.iter().zip(&f.outputs) {
                tags_all += r.tag_ids.len();
                tags_same += r.tag_ids.iter().zip(&p.tag_ids).filter(|(x, y)| x == y).count();
            }
        } else if shown < 5 {
            shown += 1;
            let first = a.outputs.iter().zip(&f.outputs).find_map(|(r, p)| {
                r.offsets.iter().zip(&p.offsets).position(|(x, y)| x != y).map(|k| (k, r.offsets.get(k), p.offsets.get(k)))
            });
            eprintln!("tokenization differs {}: {} vs {} chunks, first diff {:?}", f.id, a.outputs.len(), f.outputs.len(), first);
        }
        // 2. end to end
        dec_same += (a.base.decision == f.base["decision"].as_str().unwrap()) as usize;
        final_same += (a.verdict.decision == f.verdict["decision"].as_str().unwrap()) as usize;
        view_same += (a.view_changed == f.view_changed) as usize;
    }
    let tag_rate = tags_same as f64 / tags_all.max(1) as f64;
    eprintln!(
        "docs {n}: normalized text {norm_ok}, same tokens {tok_ok}, decode parity {decode_ok}/{tok_ok}, \
         tag agreement {tag_rate:.5}, base decision {dec_same}, final decision {final_same}, stage-0 view {view_same},          {:.1} s",
        t0.elapsed().as_secs_f64()
    );
    assert!(n > 0);
    assert_eq!(norm_ok, n, "normalization differs");
    assert_eq!(view_same, n, "Stage-0 view detection differs");
    assert_eq!(tok_ok, n, "tokenization differs");
    assert_eq!(decode_ok, tok_ok, "verdict path differs on identical model outputs");
    assert!(tag_rate >= 0.999, "tag agreement {tag_rate}");
    assert!(final_same as f64 >= 0.98 * n as f64, "final decisions {final_same}/{n}");
}
