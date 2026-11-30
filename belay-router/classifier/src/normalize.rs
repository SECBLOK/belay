//! Stage 0 normalization with an offset map back to the original text.
//!
//! Detectors run over NFKC-normalized text with zero-width / bidi-control
//! characters removed (defeats TokenBreak-style character insertion and
//! full-width look-alikes), but the spans they report must index the ORIGINAL
//! content, because that is what the router rewrites. [`Normalized`] keeps,
//! for every byte of the normalized string, the original char range it came
//! from.

use unicode_normalization::UnicodeNormalization;

/// Characters stripped before detection: zero-width space/joiners, word
/// joiner, BOM, soft hyphen, and bidi embedding/override/isolate controls.
fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{00AD}'
    )
}

pub(crate) struct Normalized<'a> {
    original: &'a str,
    /// Normalized text. Borrowed view when `map` is `None` (identity).
    text: std::borrow::Cow<'a, str>,
    /// `map[i]` = (orig_start, orig_end) of the original char that produced
    /// normalized byte `i`. `None` means identity mapping.
    map: Option<Vec<(u32, u32)>>,
}

impl<'a> Normalized<'a> {
    pub(crate) fn new(original: &'a str) -> Normalized<'a> {
        // Fast path: pure ASCII is already NFKC and has no invisible chars.
        if original.is_ascii() {
            return Normalized { original, text: original.into(), map: None };
        }
        let mut text = String::with_capacity(original.len());
        let mut map: Vec<(u32, u32)> = Vec::with_capacity(original.len());
        let mut buf = [0u8; 4];
        for (start, c) in original.char_indices() {
            let end = start + c.len_utf8();
            if is_invisible(c) {
                continue;
            }
            // Per-char NFKC: close to whole-string NFKC for detection purposes
            // (composition across chars only matters for combining marks,
            // which no detector pattern contains).
            for n in std::iter::once(c).nfkc() {
                text.push_str(n.encode_utf8(&mut buf));
                for _ in 0..n.len_utf8() {
                    map.push((start as u32, end as u32));
                }
            }
        }
        if text == original {
            return Normalized { original, text: original.into(), map: None };
        }
        Normalized { original, text: text.into(), map: Some(map) }
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Map a normalized byte range back to an original byte range covering
    /// every original char that contributed to it.
    pub(crate) fn to_original(&self, start: usize, end: usize) -> (usize, usize) {
        match &self.map {
            None => (start, end),
            Some(map) => {
                if start >= end || start >= map.len() {
                    let pos = map.get(start).map(|m| m.0 as usize).unwrap_or(self.original.len());
                    return (pos, pos);
                }
                let s = map[start].0 as usize;
                let e = map[end.min(map.len()) - 1].1 as usize;
                (s, e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_is_identity() {
        let n = Normalized::new("hello AKIA");
        assert_eq!(n.text(), "hello AKIA");
        assert_eq!(n.to_original(6, 10), (6, 10));
    }

    #[test]
    fn zero_width_chars_are_stripped_and_offsets_map_back() {
        let s = "key: AK\u{200B}IA1234";
        let n = Normalized::new(s);
        assert_eq!(n.text(), "key: AKIA1234");
        let (a, b) = n.to_original(5, 13);
        assert_eq!(&s[a..b], "AK\u{200B}IA1234");
    }

    #[test]
    fn fullwidth_letters_fold_to_ascii() {
        let s = "x \u{FF21}\u{FF2B}IA";
        let n = Normalized::new(s);
        assert_eq!(n.text(), "x AKIA");
        let (a, b) = n.to_original(2, 6);
        assert_eq!(&s[a..b], "\u{FF21}\u{FF2B}IA");
    }
}
