//! Shared types of the belay-1 verdict path (a port of `belay_train` in the model repo).
//!
//! Index convention: every offset inside the model pipeline is a CHAR index
//! (Unicode scalar values), exactly like the Python reference. [`CharText`]
//! converts to byte offsets at the edges (regex matches in, [`crate::Span`] out).

use serde::{Deserialize, Serialize};

/// Span categories in model output order (`belay_data.schema.CATEGORIES`).
pub const CATEGORIES: [&str; 7] = ["secret", "pii", "phi", "financial", "customer_data", "confidential", "injection"];

/// A span in char coordinates. `score` is 1.0 for rule/evidence spans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MSpan {
    pub start: usize,
    pub end: usize,
    pub label: String,
    pub score: f64,
    /// `None` for model spans; evidence spans carry the parser name, e.g. `"nacha"`, `"hl7"`, `"table"` (Python `source`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// Document verdict (Python `doc_verdict` / `union_verdicts` return value).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocVerdict {
    pub decision: String,
    pub reasons: Vec<String>,
    pub spans: Vec<MSpan>,
    pub categories: Vec<String>,
    /// One per [`CATEGORIES`] entry, max over chunks.
    pub cat_probs: Vec<f64>,
    pub dec_prob: Option<f64>,
    pub review: bool,
    /// Evidence-layer features (`rules` on), as the Python dict.
    pub evidence: Option<serde_json::Value>,
}

/// A string with O(1) char<->byte conversion.
pub struct CharText<'a> {
    pub text: &'a str,
    /// byte offset of char i; `len() == n_chars + 1`.
    byte_of: Vec<usize>,
}

impl<'a> CharText<'a> {
    pub fn new(text: &'a str) -> Self {
        let mut byte_of: Vec<usize> = text.char_indices().map(|(b, _)| b).collect();
        byte_of.push(text.len());
        CharText { text, byte_of }
    }
    pub fn n_chars(&self) -> usize {
        self.byte_of.len() - 1
    }
    pub fn byte(&self, char_idx: usize) -> usize {
        self.byte_of[char_idx.min(self.n_chars())]
    }
    /// Char index of a byte offset (must be a char boundary; rounds down otherwise).
    pub fn char_at(&self, byte: usize) -> usize {
        match self.byte_of.binary_search(&byte) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        }
    }
    /// Substring by char range (Python `text[s:e]`, clamped).
    pub fn slice(&self, s: usize, e: usize) -> &'a str {
        let (s, e) = (s.min(self.n_chars()), e.min(self.n_chars()));
        if s >= e {
            return "";
        }
        &self.text[self.byte(s)..self.byte(e)]
    }
}
