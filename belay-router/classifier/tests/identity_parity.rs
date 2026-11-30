//! Owner-identity spans: Rust vs the Python reference (`belay_data/identity.py`).
//!
//! `BELAY_IDENTITY_PARITY=<fixture.jsonl>`: first line `{"identity": {names, first_names, emails}}`,
//! then one `{"text", "spans": [[start, end, label]]}` per document (char offsets, no existing
//! spans). Skipped when unset. Prints counts only, never text.
#![cfg(feature = "model-core")]

use belay_classifier::model::identity::{identity_spans, Identity};
use belay_classifier::model::types::CharText;

#[test]
fn identity_spans_match_python_reference() {
    let Some(path) = std::env::var_os("BELAY_IDENTITY_PARITY") else {
        eprintln!("BELAY_IDENTITY_PARITY not set: skipped");
        return;
    };
    let raw = std::fs::read_to_string(path).expect("fixture");
    let mut lines = raw.split('\n').filter(|l| !l.trim().is_empty());
    let head: serde_json::Value = serde_json::from_str(lines.next().expect("header")).unwrap();
    let id: Identity = serde_json::from_value(head["identity"].clone()).unwrap();
    let m = id.matcher().expect("non-empty identity");
    let (mut docs, mut spans, mut bad) = (0, 0, 0);
    for l in lines {
        let r: serde_json::Value = serde_json::from_str(l).unwrap();
        let text = r["text"].as_str().unwrap();
        let want: Vec<(usize, usize, String)> = r["spans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| (s[0].as_u64().unwrap() as usize, s[1].as_u64().unwrap() as usize, s[2].as_str().unwrap().to_string()))
            .collect();
        let got: Vec<(usize, usize, String)> =
            identity_spans(&CharText::new(text), &m, &[]).into_iter().map(|s| (s.start, s.end, s.label)).collect();
        docs += 1;
        spans += want.len();
        if got != want {
            bad += 1;
            eprintln!("doc {docs}: python {} spans, rust {}", want.len(), got.len());
        }
    }
    eprintln!("{docs} docs, {spans} python spans, {bad} docs differ");
    assert_eq!(bad, 0);
}
