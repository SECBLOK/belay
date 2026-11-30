//! Model input normalization with exact offset maps (port of `belay_data/normalize.py`).
//!
//! * NFKC per character (only for non-ASCII chars), so `ＡＫＩＡ` becomes `AKIA`;
//! * zero-width / BOM / soft-hyphen characters are dropped;
//! * header tokens in content are neutralized (`[KIND]` -> `(KIND)`, length-preserving),
//!   so content can never spoof the model's kind/path header.
//!
//! Offsets are CHAR indices. `back[j]` is the original char index of normalized char `j`.

use unicode_normalization::UnicodeNormalization;

pub const HEADER_TOKENS: [&str; 3] = ["[KIND]", "[PATH]", "[BODY]"];
const ZERO_WIDTH: [char; 6] = ['\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{FEFF}', '\u{00AD}'];

/// `[KIND]` -> `(KIND)` etc. Length-preserving.
pub fn neutralize(text: &str) -> String {
    let mut s = text.to_string();
    for t in HEADER_TOKENS {
        if s.contains(t) {
            s = s.replace(t, &format!("({})", &t[1..t.len() - 1]));
        }
    }
    s
}

pub struct Normalized {
    pub text: String,
    /// original char index of each normalized char
    pub back: Vec<usize>,
}

pub fn normalize(text: &str) -> Normalized {
    let mut out = String::with_capacity(text.len());
    let mut back = Vec::with_capacity(text.len());
    for (i, ch) in text.chars().enumerate() {
        if ZERO_WIDTH.contains(&ch) {
            continue;
        }
        if (ch as u32) > 127 {
            for c in std::iter::once(ch).nfkc() {
                out.push(c);
                back.push(i);
            }
        } else {
            out.push(ch);
            back.push(i);
        }
    }
    Normalized { text: neutralize(&out), back }
}

/// Python `str.isspace()` (Unicode whitespace plus the ASCII separators 0x1c-0x1f).
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `str.strip()` with no arguments.
pub fn py_strip(s: &str) -> &str {
    s.trim_matches(py_isspace)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_drops_and_neutralizes_with_offsets() {
        let n = normalize("ＡＫ\u{200B}IA [BODY]x");
        assert_eq!(n.text, "AKIA (BODY)x");
        assert_eq!(n.back[..4], [0, 1, 3, 4]);
        assert_eq!(n.back.len(), n.text.chars().count());
    }

    #[test]
    fn expanding_nfkc_maps_every_char_back() {
        let n = normalize("a\u{FB01}b"); // ﬁ ligature -> "fi"
        assert_eq!(n.text, "afib");
        assert_eq!(n.back, vec![0, 1, 1, 2]);
    }
}
