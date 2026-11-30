//! Stage-0 normalised model view (port of `belay_train/stage0.py`).
//!
//! belay-1's tokenizer is byte-level BPE with only NFC normalisation. Before the model runs we
//! build ONE extra view of the text in ordered passes, keeping for every view character the
//! original char range it came from:
//!
//! 1. decode encoded carriers in place (Unicode tag smuggling, base64 >= 16 chars, hex >= 32,
//!    percent-encoding, `\uXXXX` / `\xHH` escapes, HTML entities), only when the decoded text is
//!    printable, recursively up to `max_depth`;
//! 2. strip invisible characters, strip separate combining marks (`Mn`), NFKC per character;
//! 3. fold Cyrillic/Greek look-alikes inside mixed-script words (dash/quote look-alikes everywhere);
//! 4. collapse spaced-out runs (`p a s s w o r d`);
//! 5. join split string literals (`"sk_live_" + "abc"`).
//!
//! The model runs on the original text and, if the view differs, on the view; [`union_verdicts`]
//! maps view spans back to original offsets and unions the two verdicts at maximum risk.
//!
//! # Parity with the Python reference
//!
//! All offsets are CHAR indices, exactly like Python. Character predicates follow CPython's
//! `str` methods (`isalnum` = categories L*/N*, `isalpha` = L*, `isdigit` = Nd + Numeric_Type=Digit,
//! `isprintable` = not C*/Z* except U+0020, `re` `\s` = `str.isspace`) restricted to the
//! characters assigned in Unicode 15.1, the UCD version of the reference interpreter (Python
//! 3.13): a character first assigned later is `Cn` to Python and is treated as such here,
//! including for NFKC. Regex `\s`/`\w` are never delegated to the `regex` crate because its
//! Unicode classes differ from Python's (e.g. U+001C..U+001F are `\s` only in Python).
//!
//! **Lone surrogates.** Python's `unicode_escape` turns `\uD800`..`\uDFFF` into lone surrogate
//! code points (a pair `\uD83D\uDE00` stays two separate surrogates; it is never combined).
//! A Rust `String` cannot hold them, so each surrogate code unit becomes U+FFFD: the view keeps
//! the same length and offsets, and no later pass treats a surrogate and U+FFFD differently
//! (neither is alphanumeric, whitespace, invisible, a mark, NFKC-changing, a confusable or part
//! of any decoder alphabet). The view text differs from Python's only at those positions.

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use unicode_normalization::UnicodeNormalization;

use super::types::{CharText, DocVerdict, MSpan};

/// `(char, orig_start, orig_end)`: the working representation of a view.
type Piece = (char, usize, usize);

/// Python `model_view` return value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    pub text: String,
    /// `(orig_start, orig_end)` per view char (char indices into the original text).
    pub offsets: Vec<(usize, usize)>,
    pub changed: bool,
    /// Python `stats` dict, in Python insertion order: `decoded` (sorted decoder names), then the
    /// counters `invisible` / `marks` / `nfkc` (first-occurrence order), `confusable`, `spaced`,
    /// `literal_join`; a key is present only when non-zero.
    pub stats: Map<String, Value>,
}

/// Decision severity (Python `SEVERITY`); an unknown decision counts as `allow`.
fn severity(decision: &str) -> u8 {
    match decision {
        "redact" => 1,
        "block" => 2,
        _ => 0,
    }
}

// ------------------------------------------------------------------ character predicates

/// Unicode tables (from `regex-syntax`), restricted to what Python 3.13 (UCD 15.1) knows.
struct Uni {
    alnum: Vec<(u32, u32)>,
    alpha: Vec<(u32, u32)>,
    nd: Vec<(u32, u32)>,
    mn: Vec<(u32, u32)>,
    printable: Vec<(u32, u32)>,
    assigned: Vec<(u32, u32)>,
}

const PY_AGE: &str = r"\p{Age=V15_1}";

fn class_ranges(class: &str) -> Vec<(u32, u32)> {
    use regex_syntax::hir::{Class, HirKind};
    let pat = format!("[{class}&&{PY_AGE}]");
    let hir = regex_syntax::ParserBuilder::new().build().parse(&pat).expect("static Unicode class");
    match hir.kind() {
        HirKind::Class(Class::Unicode(c)) => c.ranges().iter().map(|r| (r.start() as u32, r.end() as u32)).collect(),
        _ => panic!("not a Unicode class: {pat}"),
    }
}

fn uni() -> &'static Uni {
    static UNI: OnceLock<Uni> = OnceLock::new();
    UNI.get_or_init(|| Uni {
        alnum: class_ranges(r"\p{L}\p{N}"),
        alpha: class_ranges(r"\p{L}"),
        nd: class_ranges(r"\p{Nd}"),
        mn: class_ranges(r"\p{Mn}"),
        printable: class_ranges(r"\x20[^\p{C}\p{Z}]"),
        assigned: class_ranges(r"\x00-\x{10FFFF}"),
    })
}

fn in_ranges(r: &[(u32, u32)], c: char) -> bool {
    let c = c as u32;
    r.binary_search_by(|&(a, b)| {
        if b < c {
            std::cmp::Ordering::Less
        } else if a > c {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    })
    .is_ok()
}

/// Python `str.isalnum` for one char.
fn is_alnum(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric();
    }
    in_ranges(&uni().alnum, c)
}

/// Python `str.isalpha` for one char.
fn is_alpha(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphabetic();
    }
    in_ranges(&uni().alpha, c)
}

/// Numeric_Type=Digit characters outside `Nd` (Python `isdigit` is Nd + these; UCD 15.1).
const DIGIT_EXTRA: [(u32, u32); 20] = [
    (0xB2, 0xB3), (0xB9, 0xB9), (0x1369, 0x1371), (0x19DA, 0x19DA), (0x2070, 0x2070), (0x2074, 0x2079),
    (0x2080, 0x2089), (0x2460, 0x2468), (0x2474, 0x247C), (0x2488, 0x2490), (0x24EA, 0x24EA), (0x24F5, 0x24FD),
    (0x24FF, 0x24FF), (0x2776, 0x277E), (0x2780, 0x2788), (0x278A, 0x2792), (0x10A40, 0x10A43), (0x10E60, 0x10E68),
    (0x11052, 0x1105A), (0x1F100, 0x1F10A),
];

/// Python `str.isdigit` for one char.
fn is_digit(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    in_ranges(&uni().nd, c) || in_ranges(&DIGIT_EXTRA, c)
}

/// Python `str.isprintable` for one char.
fn is_printable(c: char) -> bool {
    if c.is_ascii() {
        return (' '..='~').contains(&c);
    }
    in_ranges(&uni().printable, c)
}

/// Python `re` `\s` (= `str.isspace`) for one char.
fn is_space(c: char) -> bool {
    matches!(c as u32,
        0x09..=0x0D | 0x1C..=0x20 | 0x85 | 0xA0 | 0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000)
}

/// `unicodedata.category(c) == "Mn"`.
fn is_mn(c: char) -> bool {
    // U+1171E AHOM CONSONANT SIGN MEDIAL RA is Mn in UCD 15.1 (Mc since 16.0)
    !c.is_ascii() && (in_ranges(&uni().mn, c) || c as u32 == 0x1171E)
}

/// `unicodedata.normalize("NFKC", c)` (identity for characters Python's UCD does not have).
fn nfkc(c: char) -> String {
    if c.is_ascii() || !in_ranges(&uni().assigned, c) {
        return c.to_string();
    }
    std::iter::once(c).nfkc().collect()
}

const INVISIBLE_RANGES: [(u32, u32); 8] = [
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0xFE00, 0xFE0F), (0xE0000, 0xE007F),
    (0xE0100, 0xE01EF), (0x180B, 0x180F), (0x115F, 0x1160),
];
const INVISIBLE: [u32; 9] = [0x00AD, 0x034F, 0x061C, 0x3164, 0xFFA0, 0xFEFF, 0x17B4, 0x17B5, 0x180E];

fn invisible(c: char) -> bool {
    let o = c as u32;
    INVISIBLE.contains(&o) || INVISIBLE_RANGES.iter().any(|&(a, b)| a <= o && o <= b)
}

fn confusable(c: char) -> Option<char> {
    if c.is_ascii() {
        return None;
    }
    CONFUSABLE.iter().find(|&&(k, _)| k == c).map(|&(_, v)| v)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
    Other,
}

fn script(c: char) -> Option<Script> {
    if !is_alpha(c) {
        return None;
    }
    let o = c as u32;
    Some(if o < 0x250 || (0x1E00..=0x1EFF).contains(&o) {
        Script::Latin
    } else if (0x370..=0x3FF).contains(&o) {
        Script::Greek
    } else if (0x400..=0x52F).contains(&o) {
        Script::Cyrillic
    } else {
        Script::Other
    })
}

fn bump(stats: &mut Map<String, Value>, key: &str, by: u64) {
    let v = stats.entry(key.to_string()).or_insert(Value::from(0u64));
    *v = Value::from(v.as_u64().unwrap_or(0) + by);
}

// ------------------------------------------------------------------ decoders

/// Python `printable_text`: >= 6 chars, >= 95% printable (or `\n\r\t`), >= 4 alphanumerics.
fn printable_text(t: &[char]) -> bool {
    if t.len() < 6 {
        return false;
    }
    let ok = t.iter().filter(|&&c| is_printable(c) || matches!(c, '\n' | '\r' | '\t')).count();
    ok as f64 / t.len() as f64 >= 0.95 && t.iter().filter(|&&c| is_alnum(c)).count() >= 4
}

/// `_B64` match at `i` (both alternatives, leftmost-first): returns the match end.
///
/// Alternative 1: `(?<![A-Za-z0-9+/_\-])(?:[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]{10,15}={1,2})(?![A-Za-z0-9+/=])`.
/// The class run is maximal (a shorter run is followed by a class char and fails the lookahead)
/// and so is the `=` run (a shorter one is followed by `=`), so it matches iff the run is >= 16
/// with <= 2 `=` after it, or 10..=15 with 1..=2 `=`, and the char after the `=`s is not a
/// class char.
/// Alternative 2: `(?<![A-Za-z0-9_\-])[A-Za-z0-9_\-]{16,}={0,2}(?![A-Za-z0-9_\-=])`, likewise.
fn b64_at(t: &[char], i: usize) -> Option<usize> {
    let std_c = |c: char| c.is_ascii_alphanumeric() || c == '+' || c == '/';
    let url_c = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let run = |from: usize, f: &dyn Fn(char) -> bool| t[from..].iter().take_while(|&&c| f(c)).count();
    let eqs = |from: usize| t[from..].iter().take_while(|&&c| c == '=').count();
    let prev = if i > 0 { Some(t[i - 1]) } else { None };
    if !prev.is_some_and(|p| std_c(p) || p == '_' || p == '-') {
        let l = run(i, &std_c);
        let q = eqs(i + l);
        let free = !t.get(i + l + q).is_some_and(|&c| std_c(c));
        if free && ((l >= 16 && q <= 2) || ((10..=15).contains(&l) && (1..=2).contains(&q))) {
            return Some(i + l + q);
        }
    }
    if !prev.is_some_and(url_c) {
        let l = run(i, &url_c);
        let q = eqs(i + l);
        if l >= 16 && q <= 2 && !t.get(i + l + q).is_some_and(|&c| url_c(c)) {
            return Some(i + l + q);
        }
    }
    None
}

/// `_HEX` match at `i`: `(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){16,}(?![0-9A-Fa-f])` matches a whole
/// maximal hex run of even length >= 32.
fn hex_at(t: &[char], i: usize) -> Option<usize> {
    if i > 0 && t[i - 1].is_ascii_hexdigit() {
        return None;
    }
    let l = t[i..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
    (l >= 32 && l % 2 == 0).then_some(i + l)
}

/// Leftmost-first, non-overlapping matches of a hand-written matcher (Python `finditer`).
fn scan(t: &[char], at: impl Fn(&[char], usize) -> Option<usize>) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        match at(t, i) {
            Some(e) if e > i => {
                out.push((i, e));
                i = e;
            }
            _ => i += 1,
        }
    }
    out
}

fn b64_value(c: u8) -> u8 {
    match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        _ => 63, // '/' | '_'
    }
}

/// Python `_b64`: plain words / numbers / hex excluded; `base64.(urlsafe_)b64decode` after
/// padding to a multiple of 4 (non-strict: `=` only ends the data, trailing bits are ignored, a
/// data length of 4k+1 is an error); strict UTF-8; printable.
fn dec_b64(s: &str) -> Option<Vec<char>> {
    let b = s.as_bytes();
    let all = |f: fn(&u8) -> bool| !b.is_empty() && b.iter().all(f);
    if all(u8::is_ascii_digit)
        || (all(u8::is_ascii_alphabetic) && (all(u8::is_ascii_lowercase) || all(u8::is_ascii_uppercase)))
        || all(u8::is_ascii_hexdigit)
    {
        return None;
    }
    let data: Vec<u8> = b.iter().copied().filter(|&c| c != b'=').map(b64_value).collect();
    if data.len() % 4 == 1 {
        return None;
    }
    let mut raw = Vec::with_capacity(data.len() * 3 / 4);
    for q in data.chunks(4) {
        let v = q.iter().enumerate().fold(0u32, |acc, (k, &x)| acc | (u32::from(x) << (18 - 6 * k)));
        raw.extend_from_slice(&v.to_be_bytes()[1..q.len()]);
    }
    let t: Vec<char> = std::str::from_utf8(&raw).ok()?.chars().collect();
    printable_text(&t).then_some(t)
}

/// Python `_hex`: `bytes.fromhex` (always valid here), strict UTF-8, printable.
fn dec_hex(s: &str) -> Option<Vec<char>> {
    let b = s.as_bytes();
    let raw: Vec<u8> = b
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()
        .ok()?;
    let t: Vec<char> = std::str::from_utf8(&raw).ok()?.chars().collect();
    printable_text(&t).then_some(t)
}

/// `urllib.parse.unquote` (UTF-8, errors="replace"): maximal ASCII runs are percent-decoded
/// and decoded separately, non-ASCII runs pass through unchanged.
fn unquote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let ascii = b[i].is_ascii();
        let j = i + b[i..].iter().take_while(|c| c.is_ascii() == ascii).count();
        if !ascii {
            out.push_str(&s[i..j]);
        } else {
            let mut bytes = Vec::with_capacity(j - i);
            let mut k = i;
            while k < j {
                if b[k] == b'%'
                    && k + 2 < j
                    && b[k + 1].is_ascii_hexdigit()
                    && b[k + 2].is_ascii_hexdigit()
                {
                    let hx = std::str::from_utf8(&b[k + 1..k + 3]).unwrap_or("00");
                    bytes.push(u8::from_str_radix(hx, 16).unwrap_or(0));
                    k += 3;
                } else {
                    bytes.push(b[k]);
                    k += 1;
                }
            }
            out.push_str(&String::from_utf8_lossy(&bytes));
        }
        i = j;
    }
    out
}

fn dec_pct(s: &str) -> Option<Vec<char>> {
    let t = unquote(s);
    (t != s).then(|| t.chars().collect())
}

/// Python `_esc`: `s.encode("latin-1").decode("unicode_escape")` on a run of `\uXXXX` / `\xHH`.
/// Surrogate code units become U+FFFD (see the module docs).
fn dec_esc(s: &str) -> Option<Vec<char>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        let n = if b[i + 1] == b'u' { 4 } else { 2 };
        let hx = std::str::from_utf8(&b[i + 2..i + 2 + n]).ok()?;
        let cp = u32::from_str_radix(hx, 16).ok()?;
        out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
        i += 2 + n;
    }
    // t != s always holds: t is shorter than s
    Some(out)
}

fn entities() -> &'static HashMap<&'static str, &'static str> {
    static ENT: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    ENT.get_or_init(|| {
        HTML5_ENTITIES
            .split('\u{1}')
            .filter(|e| !e.is_empty())
            .filter_map(|e| e.split_once('='))
            .collect()
    })
}

/// `html.unescape` numeric character reference.
fn charref(num: u64) -> String {
    let invalid_charref = |n: u64| -> Option<char> {
        Some(match n {
            0x00 => '\u{FFFD}',
            0x0D => '\r',
            0x80 => '\u{20AC}',
            0x81 => '\u{81}',
            0x82 => '\u{201A}',
            0x83 => '\u{0192}',
            0x84 => '\u{201E}',
            0x85 => '\u{2026}',
            0x86 => '\u{2020}',
            0x87 => '\u{2021}',
            0x88 => '\u{02C6}',
            0x89 => '\u{2030}',
            0x8A => '\u{0160}',
            0x8B => '\u{2039}',
            0x8C => '\u{0152}',
            0x8D => '\u{8D}',
            0x8E => '\u{017D}',
            0x8F => '\u{8F}',
            0x90 => '\u{90}',
            0x91 => '\u{2018}',
            0x92 => '\u{2019}',
            0x93 => '\u{201C}',
            0x94 => '\u{201D}',
            0x95 => '\u{2022}',
            0x96 => '\u{2013}',
            0x97 => '\u{2014}',
            0x98 => '\u{02DC}',
            0x99 => '\u{2122}',
            0x9A => '\u{0161}',
            0x9B => '\u{203A}',
            0x9C => '\u{0153}',
            0x9D => '\u{9D}',
            0x9E => '\u{017E}',
            0x9F => '\u{0178}',
            _ => return None,
        })
    };
    if let Some(c) = invalid_charref(num) {
        return c.to_string();
    }
    if (0xD800..=0xDFFF).contains(&num) || num > 0x10FFFF {
        return "\u{FFFD}".to_string();
    }
    let invalid_codepoint = matches!(num, 0x1..=0x8 | 0xB | 0xE..=0x1F | 0x7F..=0x9F | 0xFDD0..=0xFDEF)
        || (num & 0xFFFE) == 0xFFFE;
    if invalid_codepoint {
        return String::new();
    }
    char::from_u32(num as u32).map(String::from).unwrap_or_default()
}

/// `html.unescape` on a `_ENT` match (a run of `&#ddd;`, `&#xhh;`, `&name;`).
fn dec_ent(s: &str) -> Option<Vec<char>> {
    let ent = entities();
    let mut t = String::new();
    for item in s.split_inclusive(';') {
        let body = &item[1..]; // after '&'
        if let Some(num) = body.strip_prefix('#') {
            let num = num.trim_end_matches(';');
            let v = match num.strip_prefix(['x', 'X']) {
                Some(h) => u64::from_str_radix(h, 16),
                None => num.parse::<u64>(),
            };
            t.push_str(&charref(v.ok()?));
        } else if let Some(v) = ent.get(body) {
            t.push_str(v);
        } else {
            // longest legacy name (no ';') that prefixes it
            let hit = (2..body.len()).rev().find_map(|x| ent.get(&body[..x]).map(|v| (x, v)));
            match hit {
                Some((x, v)) => {
                    t.push_str(v);
                    t.push_str(&body[x..]);
                }
                None => {
                    t.push('&');
                    t.push_str(body);
                }
            }
        }
    }
    (t != s).then(|| t.chars().collect())
}

/// Tag-character smuggling: U+E0020..U+E007E -> ASCII.
fn dec_tags(s: &str) -> Option<Vec<char>> {
    Some(s.chars().map(|c| char::from_u32(c as u32 - 0xE0000).unwrap_or(c)).collect())
}

struct Rx {
    pct: Regex,
    esc: Regex,
    ent: Regex,
    tags: Regex,
}

/// Python `re` `\s` as a character-class body (see [`is_space`]).
const PY_SPACE: &str = r"\t-\r\x1C-\x20\x{85}\x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}";

fn rx() -> &'static Rx {
    static RX: OnceLock<Rx> = OnceLock::new();
    RX.get_or_init(|| Rx {
        pct: Regex::new(&format!(r"(?:%[0-9A-Fa-f]{{2}}[^{PY_SPACE}%]*){{3,}}")).expect("pct"),
        esc: Regex::new(r"(?:\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}){3,}").expect("esc"),
        ent: Regex::new(r"(?:&#[0-9]{2,7};|&#[xX][0-9A-Fa-f]{2,6};|&[A-Za-z]{2,8};){3,}").expect("ent"),
        tags: Regex::new(r"[\x{E0020}-\x{E007E}]{2,}").expect("tags"),
    })
}

const DECODERS: [&str; 6] = ["tags", "base64", "hex", "percent", "escape", "entity"];

fn decode_pass(pieces: Vec<Piece>, found: &mut Vec<&'static str>) -> Vec<Piece> {
    let chars: Vec<char> = pieces.iter().map(|p| p.0).collect();
    let text: String = chars.iter().collect();
    let ct = CharText::new(&text);
    let rx = rx();
    let mut hits: Vec<(usize, usize, Vec<char>)> = Vec::new();
    for name in DECODERS {
        let matches: Vec<(usize, usize)> = match name {
            "base64" => scan(&chars, b64_at),
            "hex" => scan(&chars, hex_at),
            _ => {
                let r = match name {
                    "tags" => &rx.tags,
                    "percent" => &rx.pct,
                    "escape" => &rx.esc,
                    _ => &rx.ent,
                };
                r.find_iter(&text).map(|m| (ct.char_at(m.start()), ct.char_at(m.end()))).collect()
            }
        };
        for (s, e) in matches {
            if hits.iter().any(|&(hs, he, _)| s < he && hs < e) {
                continue;
            }
            let m = ct.slice(s, e);
            let t = match name {
                "tags" => dec_tags(m),
                "base64" => dec_b64(m),
                "hex" => dec_hex(m),
                "percent" => dec_pct(m),
                "escape" => dec_esc(m),
                _ => dec_ent(m),
            };
            if let Some(t) = t.filter(|t| !t.is_empty()) {
                hits.push((s, e, t));
                found.push(name);
            }
        }
    }
    if hits.is_empty() {
        return pieces;
    }
    hits.sort_by_key(|h| h.0);
    let mut out = Vec::with_capacity(pieces.len());
    let mut k = 0;
    for (s, e, t) in hits {
        out.extend_from_slice(&pieces[k..s]);
        let (a, b) = (pieces[s].1, pieces[e - 1].2);
        // keep a space around the decoded text so it never glues onto a neighbouring token
        out.push((' ', a, b));
        out.extend(t.into_iter().map(|c| (c, a, b)));
        out.push((' ', a, b));
        k = e;
    }
    out.extend_from_slice(&pieces[k..]);
    out
}

// ------------------------------------------------------------------ character passes

fn char_pass(pieces: Vec<Piece>, stats: &mut Map<String, Value>) -> Vec<Piece> {
    let mut out = Vec::with_capacity(pieces.len());
    for (ch, a, b) in pieces {
        if invisible(ch) {
            bump(stats, "invisible", 1);
            continue;
        }
        // combining marks *as separate characters*; precomposed letters (U+00E9) stay
        if is_mn(ch) {
            bump(stats, "marks", 1);
            continue;
        }
        let n = nfkc(ch);
        if n.chars().eq(std::iter::once(ch)) {
            out.push((ch, a, b));
        } else {
            bump(stats, "nfkc", 1);
            out.extend(n.chars().filter(|&c| !is_mn(c)).map(|c| (c, a, b)));
        }
    }
    out
}

fn fold_mixed(mut out: Vec<Piece>, stats: &mut Map<String, Value>) -> Vec<Piece> {
    let mut i = 0;
    while i < out.len() {
        if !is_alnum(out[i].0) {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < out.len() && (is_alnum(out[j].0) || out[j].0 == '_') {
            j += 1;
        }
        let (mut latin, mut cg, mut other, mut has_digit) = (false, false, false, false);
        for p in &out[i..j] {
            match script(p.0) {
                Some(Script::Latin) => latin = true,
                Some(Script::Greek | Script::Cyrillic) => cg = true,
                Some(Script::Other) => other = true,
                None => {}
            }
            has_digit |= is_digit(p.0);
        }
        // Python: "latin" in scripts and scripts & {cyr, greek} or (has_digit and scripts <= {cyr, greek})
        if cg && (latin || (has_digit && !other)) {
            for p in &mut out[i..j] {
                if let Some(v) = confusable(p.0) {
                    p.0 = v;
                    bump(stats, "confusable", 1);
                }
            }
        }
        i = j;
    }
    for p in &mut out {
        // dash / quote look-alikes everywhere
        if let Some(v) = confusable(p.0) {
            if !is_alpha(p.0) {
                p.0 = v;
            }
        }
    }
    out
}

/// `(?<![^\W_])\S(?:(?: |   )\S){5,}(?![^\W_])` at `i`: returns the match end. The separator
/// alternatives are mutually exclusive, so the chain of `\S` is unique; backtracking can only
/// drop its last element (when the char after the chain is alphanumeric).
fn spaced_at(t: &[char], i: usize) -> Option<usize> {
    let n = t.len();
    if (i > 0 && is_alnum(t[i - 1])) || is_space(t[i]) {
        return None;
    }
    let (mut prev, mut last, mut m) = (i, i, 0usize);
    let mut p = i + 1;
    loop {
        if p + 1 < n && t[p] == ' ' && !is_space(t[p + 1]) {
            (prev, last) = (last, p + 1);
            p += 2;
        } else if p + 3 < n && t[p] == ' ' && t[p + 1] == ' ' && t[p + 2] == ' ' && !is_space(t[p + 3]) {
            (prev, last) = (last, p + 3);
            p += 4;
        } else {
            break;
        }
        m += 1;
    }
    if m < 5 {
        return None;
    }
    if last + 1 >= n || !is_alnum(t[last + 1]) {
        Some(last + 1)
    } else if m > 5 {
        Some(prev + 1)
    } else {
        None
    }
}

fn collapse_spaced(pieces: Vec<Piece>, stats: &mut Map<String, Value>) -> Vec<Piece> {
    let t: Vec<char> = pieces.iter().map(|p| p.0).collect();
    let mut drop = vec![false; t.len()];
    for (s, e) in scan(&t, spaced_at) {
        let chars: Vec<char> = t[s..e].iter().copied().filter(|&c| c != ' ').collect();
        let alnum = chars.iter().filter(|&&c| is_alnum(c)).count();
        if 4 * alnum < 3 * chars.len() {
            continue;
        }
        let mut i = s;
        while i < e {
            if t[i] == ' ' {
                let triple = i + 3 <= t.len() && t[i + 1] == ' ' && t[i + 2] == ' ';
                let n = if triple { 3 } else { 1 };
                for d in &mut drop[i..i + if triple { 2 } else { 1 }] {
                    *d = true;
                }
                i += n;
            } else {
                i += 1;
            }
        }
        bump(stats, "spaced", 1);
    }
    pieces.into_iter().zip(drop).filter(|(_, d)| !d).map(|(p, _)| p).collect()
}

/// `([\"'])\s*\+\s*\1|\"[ \t]+\"(?=[^\s\"])` at `i` (each quantifier is followed by a char it
/// cannot match, so there is no backtracking).
fn literal_at(t: &[char], i: usize) -> Option<usize> {
    let n = t.len();
    let q = t[i];
    if q != '"' && q != '\'' {
        return None;
    }
    let skip = |mut j: usize| {
        while j < n && is_space(t[j]) {
            j += 1;
        }
        j
    };
    let j = skip(i + 1);
    if j < n && t[j] == '+' {
        let k = skip(j + 1);
        if k < n && t[k] == q {
            return Some(k + 1);
        }
    }
    if q == '"' {
        let mut j = i + 1;
        while j < n && (t[j] == ' ' || t[j] == '\t') {
            j += 1;
        }
        if j > i + 1 && j < n && t[j] == '"' && j + 1 < n && !is_space(t[j + 1]) && t[j + 1] != '"' {
            return Some(j + 1);
        }
    }
    None
}

fn join_literals(pieces: Vec<Piece>, stats: &mut Map<String, Value>) -> Vec<Piece> {
    let t: Vec<char> = pieces.iter().map(|p| p.0).collect();
    let mut drop = vec![false; t.len()];
    for (s, e) in scan(&t, literal_at) {
        for d in &mut drop[s..e] {
            *d = true;
        }
        bump(stats, "literal_join", 1);
    }
    pieces.into_iter().zip(drop).filter(|(_, d)| !d).map(|(p, _)| p).collect()
}

/// Python `model_view(text, max_depth)` (the reference default is `max_depth = 2`).
pub fn model_view(text: &str, max_depth: usize) -> View {
    let mut pieces: Vec<Piece> = text.chars().enumerate().map(|(i, c)| (c, i, i + 1)).collect();
    let mut stats = Map::new();
    let mut found: Vec<&'static str> = Vec::new();
    for _ in 0..max_depth {
        let before = found.len();
        pieces = decode_pass(pieces, &mut found);
        if found.len() == before {
            break;
        }
    }
    if !found.is_empty() {
        let names: BTreeSet<&str> = found.into_iter().collect();
        stats.insert("decoded".into(), Value::from(names.into_iter().collect::<Vec<_>>()));
    }
    pieces = char_pass(pieces, &mut stats);
    pieces = fold_mixed(pieces, &mut stats);
    pieces = collapse_spaced(pieces, &mut stats);
    pieces = join_literals(pieces, &mut stats);
    let view: String = pieces.iter().map(|p| p.0).collect();
    let changed = view != text;
    View { text: view, offsets: pieces.into_iter().map(|(_, a, b)| (a, b)).collect(), changed, stats }
}

/// Python `map_span`: a view span -> the original char range it came from, `None` when empty or
/// past the view. (Python also sets `"via": "stage0"`; [`MSpan`] has no such field.)
pub fn map_span(span: &MSpan, offsets: &[(usize, usize)]) -> Option<MSpan> {
    if span.end <= span.start || span.end > offsets.len() {
        return None;
    }
    let sl = &offsets[span.start..span.end];
    let start = sl.iter().map(|o| o.0).min()?;
    let end = sl.iter().map(|o| o.1).max()?;
    Some(MSpan { start, end, ..span.clone() })
}

/// Python `union_verdicts`: max-risk union of the original verdict and the view verdict, view
/// spans mapped back to original offsets. `view_offsets = None` with a view behaves as an empty
/// offset map (no view span maps; Python would raise).
pub fn union_verdicts(
    _text: &str,
    original: &DocVerdict,
    view: Option<&DocVerdict>,
    view_offsets: Option<&[(usize, usize)]>,
) -> DocVerdict {
    let Some(view) = view else {
        return original.clone();
    };
    let offsets = view_offsets.unwrap_or(&[]);
    let mut spans = original.spans.clone();
    for m in view.spans.iter().filter_map(|s| map_span(s, offsets)) {
        // same-label overlap = the same finding; a different label is a new redaction target
        if !spans.iter().any(|s| m.label == s.label && m.start < s.end && s.start < m.end) {
            spans.push(m);
        }
    }
    spans.sort_by_key(|s| s.start);
    let (decision, reasons) = if severity(&view.decision) > severity(&original.decision) {
        let mut r = view.reasons.clone();
        r.push("found after Stage-0 normalisation".into());
        (view.decision.clone(), r)
    } else {
        (original.decision.clone(), original.reasons.clone())
    };
    let cats: BTreeSet<String> = original.categories.iter().chain(&view.categories).cloned().collect();
    let cat_probs = original
        .cat_probs
        .iter()
        .enumerate()
        .map(|(i, &a)| {
            let b = view.cat_probs.get(i).copied().unwrap_or(0.0);
            if b > a {
                b
            } else {
                a
            }
        })
        .collect();
    let review = (original.review || view.review) && decision == "allow";
    DocVerdict {
        decision,
        reasons,
        spans,
        categories: cats.into_iter().collect(),
        cat_probs,
        review,
        ..original.clone()
    }
}

// ------------------------------------------------------------------ tables (generated from the reference)

/// `_CONFUSABLE` (Cyrillic / Greek letters, dash and quote look-alikes).
const CONFUSABLE: [(char, char); 83] = [
    ('\u{430}', 'a'), ('\u{432}', 'b'), ('\u{435}', 'e'), ('\u{43A}', 'k'), ('\u{43C}', 'm'), ('\u{43D}', 'h'), ('\u{43E}', 'o'), ('\u{440}', 'p'),
    ('\u{441}', 'c'), ('\u{442}', 't'), ('\u{443}', 'y'), ('\u{445}', 'x'), ('\u{455}', 's'), ('\u{456}', 'i'), ('\u{458}', 'j'), ('\u{501}', 'd'),
    ('\u{4BB}', 'h'), ('\u{51B}', 'q'), ('\u{51D}', 'w'), ('\u{4CF}', 'l'), ('\u{261}', 'g'), ('\u{4AF}', 'y'), ('\u{410}', 'A'), ('\u{412}', 'B'),
    ('\u{415}', 'E'), ('\u{41A}', 'K'), ('\u{41C}', 'M'), ('\u{41D}', 'H'), ('\u{41E}', 'O'), ('\u{420}', 'P'), ('\u{421}', 'C'), ('\u{422}', 'T'),
    ('\u{425}', 'X'), ('\u{405}', 'S'), ('\u{406}', 'I'), ('\u{408}', 'J'), ('\u{4AE}', 'Y'), ('\u{500}', 'D'), ('\u{51A}', 'Q'), ('\u{51C}', 'W'),
    ('\u{4C0}', 'I'), ('\u{3B1}', 'a'), ('\u{3BF}', 'o'), ('\u{3BD}', 'v'), ('\u{3C1}', 'p'), ('\u{3B9}', 'i'), ('\u{3BA}', 'k'), ('\u{3C5}', 'u'),
    ('\u{3C7}', 'x'), ('\u{391}', 'A'), ('\u{392}', 'B'), ('\u{395}', 'E'), ('\u{396}', 'Z'), ('\u{397}', 'H'), ('\u{399}', 'I'), ('\u{39A}', 'K'),
    ('\u{39C}', 'M'), ('\u{39D}', 'N'), ('\u{39F}', 'O'), ('\u{3A1}', 'P'), ('\u{3A4}', 'T'), ('\u{3A5}', 'Y'), ('\u{3A7}', 'X'), ('\u{2010}', '-'),
    ('\u{2011}', '-'), ('\u{2012}', '-'), ('\u{2013}', '-'), ('\u{2014}', '-'), ('\u{2015}', '-'), ('\u{2212}', '-'), ('\u{2043}', '-'), ('\u{FE63}', '-'),
    ('\u{FF0D}', '-'), ('\u{2018}', '\''), ('\u{2019}', '\''), ('\u{201A}', '\''), ('\u{201B}', '\''), ('\u{201C}', '"'), ('\u{201D}', '"'), ('\u{201E}', '"'),
    ('\u{201F}', '"'), ('\u{FF02}', '"'), ('\u{FF07}', '\''),
];
/// `name=value` entries, each terminated by U+0001 (split at the first `=`).
const HTML5_ENTITIES: &str = concat!(
    "Aacute;=\u{C1}\u{1}aacute;=\u{E1}\u{1}Abreve;=\u{102}\u{1}abreve;=\u{103}\u{1}ac;=\u{223E}\u{1}",
    "acd;=\u{223F}\u{1}acE;=\u{223E}\u{333}\u{1}Acirc;=\u{C2}\u{1}acirc;=\u{E2}\u{1}acute;=\u{B4}\u{1}",
    "Acy;=\u{410}\u{1}acy;=\u{430}\u{1}AElig;=\u{C6}\u{1}aelig;=\u{E6}\u{1}af;=\u{2061}\u{1}",
    "Afr;=\u{1D504}\u{1}afr;=\u{1D51E}\u{1}Agrave;=\u{C0}\u{1}agrave;=\u{E0}\u{1}alefsym;=\u{2135}\u{1}",
    "aleph;=\u{2135}\u{1}Alpha;=\u{391}\u{1}alpha;=\u{3B1}\u{1}Amacr;=\u{100}\u{1}amacr;=\u{101}\u{1}",
    "amalg;=\u{2A3F}\u{1}AMP;=&\u{1}amp;=&\u{1}And;=\u{2A53}\u{1}and;=\u{2227}\u{1}andand;=\u{2A55}\u{1}",
    "andd;=\u{2A5C}\u{1}andslope;=\u{2A58}\u{1}andv;=\u{2A5A}\u{1}ang;=\u{2220}\u{1}ange;=\u{29A4}\u{1}",
    "angle;=\u{2220}\u{1}angmsd;=\u{2221}\u{1}angmsdaa;=\u{29A8}\u{1}angmsdab;=\u{29A9}\u{1}",
    "angmsdac;=\u{29AA}\u{1}angmsdad;=\u{29AB}\u{1}angmsdae;=\u{29AC}\u{1}angmsdaf;=\u{29AD}\u{1}",
    "angmsdag;=\u{29AE}\u{1}angmsdah;=\u{29AF}\u{1}angrt;=\u{221F}\u{1}angrtvb;=\u{22BE}\u{1}",
    "angrtvbd;=\u{299D}\u{1}angsph;=\u{2222}\u{1}angst;=\u{C5}\u{1}angzarr;=\u{237C}\u{1}",
    "Aogon;=\u{104}\u{1}aogon;=\u{105}\u{1}Aopf;=\u{1D538}\u{1}aopf;=\u{1D552}\u{1}ap;=\u{2248}\u{1}",
    "apacir;=\u{2A6F}\u{1}apE;=\u{2A70}\u{1}ape;=\u{224A}\u{1}apid;=\u{224B}\u{1}apos;='\u{1}",
    "approx;=\u{2248}\u{1}approxeq;=\u{224A}\u{1}Aring;=\u{C5}\u{1}aring;=\u{E5}\u{1}Ascr;=\u{1D49C}\u{1}",
    "ascr;=\u{1D4B6}\u{1}Assign;=\u{2254}\u{1}ast;=*\u{1}asymp;=\u{2248}\u{1}asympeq;=\u{224D}\u{1}",
    "Atilde;=\u{C3}\u{1}atilde;=\u{E3}\u{1}Auml;=\u{C4}\u{1}auml;=\u{E4}\u{1}awconint;=\u{2233}\u{1}",
    "awint;=\u{2A11}\u{1}backcong;=\u{224C}\u{1}backsim;=\u{223D}\u{1}Barv;=\u{2AE7}\u{1}",
    "barvee;=\u{22BD}\u{1}Barwed;=\u{2306}\u{1}barwed;=\u{2305}\u{1}barwedge;=\u{2305}\u{1}",
    "bbrk;=\u{23B5}\u{1}bbrktbrk;=\u{23B6}\u{1}bcong;=\u{224C}\u{1}Bcy;=\u{411}\u{1}bcy;=\u{431}\u{1}",
    "bdquo;=\u{201E}\u{1}becaus;=\u{2235}\u{1}Because;=\u{2235}\u{1}because;=\u{2235}\u{1}",
    "bemptyv;=\u{29B0}\u{1}bepsi;=\u{3F6}\u{1}bernou;=\u{212C}\u{1}Beta;=\u{392}\u{1}beta;=\u{3B2}\u{1}",
    "beth;=\u{2136}\u{1}between;=\u{226C}\u{1}Bfr;=\u{1D505}\u{1}bfr;=\u{1D51F}\u{1}bigcap;=\u{22C2}\u{1}",
    "bigcirc;=\u{25EF}\u{1}bigcup;=\u{22C3}\u{1}bigodot;=\u{2A00}\u{1}bigoplus;=\u{2A01}\u{1}",
    "bigsqcup;=\u{2A06}\u{1}bigstar;=\u{2605}\u{1}biguplus;=\u{2A04}\u{1}bigvee;=\u{22C1}\u{1}",
    "bigwedge;=\u{22C0}\u{1}bkarow;=\u{290D}\u{1}blank;=\u{2423}\u{1}block;=\u{2588}\u{1}",
    "bne;==\u{20E5}\u{1}bnequiv;=\u{2261}\u{20E5}\u{1}bNot;=\u{2AED}\u{1}bnot;=\u{2310}\u{1}",
    "Bopf;=\u{1D539}\u{1}bopf;=\u{1D553}\u{1}bot;=\u{22A5}\u{1}bottom;=\u{22A5}\u{1}bowtie;=\u{22C8}\u{1}",
    "boxbox;=\u{29C9}\u{1}boxDL;=\u{2557}\u{1}boxDl;=\u{2556}\u{1}boxdL;=\u{2555}\u{1}",
    "boxdl;=\u{2510}\u{1}boxDR;=\u{2554}\u{1}boxDr;=\u{2553}\u{1}boxdR;=\u{2552}\u{1}boxdr;=\u{250C}\u{1}",
    "boxH;=\u{2550}\u{1}boxh;=\u{2500}\u{1}boxHD;=\u{2566}\u{1}boxHd;=\u{2564}\u{1}boxhD;=\u{2565}\u{1}",
    "boxhd;=\u{252C}\u{1}boxHU;=\u{2569}\u{1}boxHu;=\u{2567}\u{1}boxhU;=\u{2568}\u{1}boxhu;=\u{2534}\u{1}",
    "boxminus;=\u{229F}\u{1}boxplus;=\u{229E}\u{1}boxtimes;=\u{22A0}\u{1}boxUL;=\u{255D}\u{1}",
    "boxUl;=\u{255C}\u{1}boxuL;=\u{255B}\u{1}boxul;=\u{2518}\u{1}boxUR;=\u{255A}\u{1}boxUr;=\u{2559}\u{1}",
    "boxuR;=\u{2558}\u{1}boxur;=\u{2514}\u{1}boxV;=\u{2551}\u{1}boxv;=\u{2502}\u{1}boxVH;=\u{256C}\u{1}",
    "boxVh;=\u{256B}\u{1}boxvH;=\u{256A}\u{1}boxvh;=\u{253C}\u{1}boxVL;=\u{2563}\u{1}boxVl;=\u{2562}\u{1}",
    "boxvL;=\u{2561}\u{1}boxvl;=\u{2524}\u{1}boxVR;=\u{2560}\u{1}boxVr;=\u{255F}\u{1}boxvR;=\u{255E}\u{1}",
    "boxvr;=\u{251C}\u{1}bprime;=\u{2035}\u{1}Breve;=\u{2D8}\u{1}breve;=\u{2D8}\u{1}brvbar;=\u{A6}\u{1}",
    "Bscr;=\u{212C}\u{1}bscr;=\u{1D4B7}\u{1}bsemi;=\u{204F}\u{1}bsim;=\u{223D}\u{1}bsime;=\u{22CD}\u{1}",
    "bsol;=\\\u{1}bsolb;=\u{29C5}\u{1}bsolhsub;=\u{27C8}\u{1}bull;=\u{2022}\u{1}bullet;=\u{2022}\u{1}",
    "bump;=\u{224E}\u{1}bumpE;=\u{2AAE}\u{1}bumpe;=\u{224F}\u{1}Bumpeq;=\u{224E}\u{1}",
    "bumpeq;=\u{224F}\u{1}Cacute;=\u{106}\u{1}cacute;=\u{107}\u{1}Cap;=\u{22D2}\u{1}cap;=\u{2229}\u{1}",
    "capand;=\u{2A44}\u{1}capbrcup;=\u{2A49}\u{1}capcap;=\u{2A4B}\u{1}capcup;=\u{2A47}\u{1}",
    "capdot;=\u{2A40}\u{1}caps;=\u{2229}\u{FE00}\u{1}caret;=\u{2041}\u{1}caron;=\u{2C7}\u{1}",
    "Cayleys;=\u{212D}\u{1}ccaps;=\u{2A4D}\u{1}Ccaron;=\u{10C}\u{1}ccaron;=\u{10D}\u{1}",
    "Ccedil;=\u{C7}\u{1}ccedil;=\u{E7}\u{1}Ccirc;=\u{108}\u{1}ccirc;=\u{109}\u{1}Cconint;=\u{2230}\u{1}",
    "ccups;=\u{2A4C}\u{1}ccupssm;=\u{2A50}\u{1}Cdot;=\u{10A}\u{1}cdot;=\u{10B}\u{1}cedil;=\u{B8}\u{1}",
    "Cedilla;=\u{B8}\u{1}cemptyv;=\u{29B2}\u{1}cent;=\u{A2}\u{1}Cfr;=\u{212D}\u{1}cfr;=\u{1D520}\u{1}",
    "CHcy;=\u{427}\u{1}chcy;=\u{447}\u{1}check;=\u{2713}\u{1}Chi;=\u{3A7}\u{1}chi;=\u{3C7}\u{1}",
    "cir;=\u{25CB}\u{1}circ;=\u{2C6}\u{1}circeq;=\u{2257}\u{1}circledR;=\u{AE}\u{1}",
    "circledS;=\u{24C8}\u{1}cirE;=\u{29C3}\u{1}cire;=\u{2257}\u{1}cirfnint;=\u{2A10}\u{1}",
    "cirmid;=\u{2AEF}\u{1}cirscir;=\u{29C2}\u{1}clubs;=\u{2663}\u{1}clubsuit;=\u{2663}\u{1}",
    "Colon;=\u{2237}\u{1}colon;=:\u{1}Colone;=\u{2A74}\u{1}colone;=\u{2254}\u{1}coloneq;=\u{2254}\u{1}",
    "comma;=,\u{1}commat;=@\u{1}comp;=\u{2201}\u{1}compfn;=\u{2218}\u{1}cong;=\u{2245}\u{1}",
    "congdot;=\u{2A6D}\u{1}Conint;=\u{222F}\u{1}conint;=\u{222E}\u{1}Copf;=\u{2102}\u{1}",
    "copf;=\u{1D554}\u{1}coprod;=\u{2210}\u{1}COPY;=\u{A9}\u{1}copy;=\u{A9}\u{1}copysr;=\u{2117}\u{1}",
    "crarr;=\u{21B5}\u{1}Cross;=\u{2A2F}\u{1}cross;=\u{2717}\u{1}Cscr;=\u{1D49E}\u{1}cscr;=\u{1D4B8}\u{1}",
    "csub;=\u{2ACF}\u{1}csube;=\u{2AD1}\u{1}csup;=\u{2AD0}\u{1}csupe;=\u{2AD2}\u{1}ctdot;=\u{22EF}\u{1}",
    "cudarrl;=\u{2938}\u{1}cudarrr;=\u{2935}\u{1}cuepr;=\u{22DE}\u{1}cuesc;=\u{22DF}\u{1}",
    "cularr;=\u{21B6}\u{1}cularrp;=\u{293D}\u{1}Cup;=\u{22D3}\u{1}cup;=\u{222A}\u{1}",
    "cupbrcap;=\u{2A48}\u{1}CupCap;=\u{224D}\u{1}cupcap;=\u{2A46}\u{1}cupcup;=\u{2A4A}\u{1}",
    "cupdot;=\u{228D}\u{1}cupor;=\u{2A45}\u{1}cups;=\u{222A}\u{FE00}\u{1}curarr;=\u{21B7}\u{1}",
    "curarrm;=\u{293C}\u{1}curlyvee;=\u{22CE}\u{1}curren;=\u{A4}\u{1}cuvee;=\u{22CE}\u{1}",
    "cuwed;=\u{22CF}\u{1}cwconint;=\u{2232}\u{1}cwint;=\u{2231}\u{1}cylcty;=\u{232D}\u{1}",
    "Dagger;=\u{2021}\u{1}dagger;=\u{2020}\u{1}daleth;=\u{2138}\u{1}Darr;=\u{21A1}\u{1}",
    "dArr;=\u{21D3}\u{1}darr;=\u{2193}\u{1}dash;=\u{2010}\u{1}Dashv;=\u{2AE4}\u{1}dashv;=\u{22A3}\u{1}",
    "dbkarow;=\u{290F}\u{1}dblac;=\u{2DD}\u{1}Dcaron;=\u{10E}\u{1}dcaron;=\u{10F}\u{1}Dcy;=\u{414}\u{1}",
    "dcy;=\u{434}\u{1}DD;=\u{2145}\u{1}dd;=\u{2146}\u{1}ddagger;=\u{2021}\u{1}ddarr;=\u{21CA}\u{1}",
    "DDotrahd;=\u{2911}\u{1}ddotseq;=\u{2A77}\u{1}deg;=\u{B0}\u{1}Del;=\u{2207}\u{1}Delta;=\u{394}\u{1}",
    "delta;=\u{3B4}\u{1}demptyv;=\u{29B1}\u{1}dfisht;=\u{297F}\u{1}Dfr;=\u{1D507}\u{1}dfr;=\u{1D521}\u{1}",
    "dHar;=\u{2965}\u{1}dharl;=\u{21C3}\u{1}dharr;=\u{21C2}\u{1}diam;=\u{22C4}\u{1}Diamond;=\u{22C4}\u{1}",
    "diamond;=\u{22C4}\u{1}diams;=\u{2666}\u{1}die;=\u{A8}\u{1}digamma;=\u{3DD}\u{1}disin;=\u{22F2}\u{1}",
    "div;=\u{F7}\u{1}divide;=\u{F7}\u{1}divonx;=\u{22C7}\u{1}DJcy;=\u{402}\u{1}djcy;=\u{452}\u{1}",
    "dlcorn;=\u{231E}\u{1}dlcrop;=\u{230D}\u{1}dollar;=$\u{1}Dopf;=\u{1D53B}\u{1}dopf;=\u{1D555}\u{1}",
    "Dot;=\u{A8}\u{1}dot;=\u{2D9}\u{1}DotDot;=\u{20DC}\u{1}doteq;=\u{2250}\u{1}doteqdot;=\u{2251}\u{1}",
    "DotEqual;=\u{2250}\u{1}dotminus;=\u{2238}\u{1}dotplus;=\u{2214}\u{1}DownTee;=\u{22A4}\u{1}",
    "drbkarow;=\u{2910}\u{1}drcorn;=\u{231F}\u{1}drcrop;=\u{230C}\u{1}Dscr;=\u{1D49F}\u{1}",
    "dscr;=\u{1D4B9}\u{1}DScy;=\u{405}\u{1}dscy;=\u{455}\u{1}dsol;=\u{29F6}\u{1}Dstrok;=\u{110}\u{1}",
    "dstrok;=\u{111}\u{1}dtdot;=\u{22F1}\u{1}dtri;=\u{25BF}\u{1}dtrif;=\u{25BE}\u{1}duarr;=\u{21F5}\u{1}",
    "duhar;=\u{296F}\u{1}dwangle;=\u{29A6}\u{1}DZcy;=\u{40F}\u{1}dzcy;=\u{45F}\u{1}",
    "dzigrarr;=\u{27FF}\u{1}Eacute;=\u{C9}\u{1}eacute;=\u{E9}\u{1}easter;=\u{2A6E}\u{1}",
    "Ecaron;=\u{11A}\u{1}ecaron;=\u{11B}\u{1}ecir;=\u{2256}\u{1}Ecirc;=\u{CA}\u{1}ecirc;=\u{EA}\u{1}",
    "ecolon;=\u{2255}\u{1}Ecy;=\u{42D}\u{1}ecy;=\u{44D}\u{1}eDDot;=\u{2A77}\u{1}Edot;=\u{116}\u{1}",
    "eDot;=\u{2251}\u{1}edot;=\u{117}\u{1}ee;=\u{2147}\u{1}efDot;=\u{2252}\u{1}Efr;=\u{1D508}\u{1}",
    "efr;=\u{1D522}\u{1}eg;=\u{2A9A}\u{1}Egrave;=\u{C8}\u{1}egrave;=\u{E8}\u{1}egs;=\u{2A96}\u{1}",
    "egsdot;=\u{2A98}\u{1}el;=\u{2A99}\u{1}Element;=\u{2208}\u{1}elinters;=\u{23E7}\u{1}",
    "ell;=\u{2113}\u{1}els;=\u{2A95}\u{1}elsdot;=\u{2A97}\u{1}Emacr;=\u{112}\u{1}emacr;=\u{113}\u{1}",
    "empty;=\u{2205}\u{1}emptyset;=\u{2205}\u{1}emptyv;=\u{2205}\u{1}emsp;=\u{2003}\u{1}ENG;=\u{14A}\u{1}",
    "eng;=\u{14B}\u{1}ensp;=\u{2002}\u{1}Eogon;=\u{118}\u{1}eogon;=\u{119}\u{1}Eopf;=\u{1D53C}\u{1}",
    "eopf;=\u{1D556}\u{1}epar;=\u{22D5}\u{1}eparsl;=\u{29E3}\u{1}eplus;=\u{2A71}\u{1}epsi;=\u{3B5}\u{1}",
    "Epsilon;=\u{395}\u{1}epsilon;=\u{3B5}\u{1}epsiv;=\u{3F5}\u{1}eqcirc;=\u{2256}\u{1}",
    "eqcolon;=\u{2255}\u{1}eqsim;=\u{2242}\u{1}Equal;=\u{2A75}\u{1}equals;==\u{1}equest;=\u{225F}\u{1}",
    "equiv;=\u{2261}\u{1}equivDD;=\u{2A78}\u{1}eqvparsl;=\u{29E5}\u{1}erarr;=\u{2971}\u{1}",
    "erDot;=\u{2253}\u{1}Escr;=\u{2130}\u{1}escr;=\u{212F}\u{1}esdot;=\u{2250}\u{1}Esim;=\u{2A73}\u{1}",
    "esim;=\u{2242}\u{1}Eta;=\u{397}\u{1}eta;=\u{3B7}\u{1}ETH;=\u{D0}\u{1}eth;=\u{F0}\u{1}",
    "Euml;=\u{CB}\u{1}euml;=\u{EB}\u{1}euro;=\u{20AC}\u{1}excl;=!\u{1}exist;=\u{2203}\u{1}",
    "Exists;=\u{2203}\u{1}Fcy;=\u{424}\u{1}fcy;=\u{444}\u{1}female;=\u{2640}\u{1}ffilig;=\u{FB03}\u{1}",
    "fflig;=\u{FB00}\u{1}ffllig;=\u{FB04}\u{1}Ffr;=\u{1D509}\u{1}ffr;=\u{1D523}\u{1}filig;=\u{FB01}\u{1}",
    "fjlig;=fj\u{1}flat;=\u{266D}\u{1}fllig;=\u{FB02}\u{1}fltns;=\u{25B1}\u{1}fnof;=\u{192}\u{1}",
    "Fopf;=\u{1D53D}\u{1}fopf;=\u{1D557}\u{1}ForAll;=\u{2200}\u{1}forall;=\u{2200}\u{1}",
    "fork;=\u{22D4}\u{1}forkv;=\u{2AD9}\u{1}fpartint;=\u{2A0D}\u{1}frasl;=\u{2044}\u{1}",
    "frown;=\u{2322}\u{1}Fscr;=\u{2131}\u{1}fscr;=\u{1D4BB}\u{1}gacute;=\u{1F5}\u{1}Gamma;=\u{393}\u{1}",
    "gamma;=\u{3B3}\u{1}Gammad;=\u{3DC}\u{1}gammad;=\u{3DD}\u{1}gap;=\u{2A86}\u{1}Gbreve;=\u{11E}\u{1}",
    "gbreve;=\u{11F}\u{1}Gcedil;=\u{122}\u{1}Gcirc;=\u{11C}\u{1}gcirc;=\u{11D}\u{1}Gcy;=\u{413}\u{1}",
    "gcy;=\u{433}\u{1}Gdot;=\u{120}\u{1}gdot;=\u{121}\u{1}gE;=\u{2267}\u{1}ge;=\u{2265}\u{1}",
    "gEl;=\u{2A8C}\u{1}gel;=\u{22DB}\u{1}geq;=\u{2265}\u{1}geqq;=\u{2267}\u{1}geqslant;=\u{2A7E}\u{1}",
    "ges;=\u{2A7E}\u{1}gescc;=\u{2AA9}\u{1}gesdot;=\u{2A80}\u{1}gesdoto;=\u{2A82}\u{1}",
    "gesdotol;=\u{2A84}\u{1}gesl;=\u{22DB}\u{FE00}\u{1}gesles;=\u{2A94}\u{1}Gfr;=\u{1D50A}\u{1}",
    "gfr;=\u{1D524}\u{1}Gg;=\u{22D9}\u{1}gg;=\u{226B}\u{1}ggg;=\u{22D9}\u{1}gimel;=\u{2137}\u{1}",
    "GJcy;=\u{403}\u{1}gjcy;=\u{453}\u{1}gl;=\u{2277}\u{1}gla;=\u{2AA5}\u{1}glE;=\u{2A92}\u{1}",
    "glj;=\u{2AA4}\u{1}gnap;=\u{2A8A}\u{1}gnapprox;=\u{2A8A}\u{1}gnE;=\u{2269}\u{1}gne;=\u{2A88}\u{1}",
    "gneq;=\u{2A88}\u{1}gneqq;=\u{2269}\u{1}gnsim;=\u{22E7}\u{1}Gopf;=\u{1D53E}\u{1}gopf;=\u{1D558}\u{1}",
    "grave;=`\u{1}Gscr;=\u{1D4A2}\u{1}gscr;=\u{210A}\u{1}gsim;=\u{2273}\u{1}gsime;=\u{2A8E}\u{1}",
    "gsiml;=\u{2A90}\u{1}GT;=>\u{1}Gt;=\u{226B}\u{1}gt;=>\u{1}gtcc;=\u{2AA7}\u{1}gtcir;=\u{2A7A}\u{1}",
    "gtdot;=\u{22D7}\u{1}gtlPar;=\u{2995}\u{1}gtquest;=\u{2A7C}\u{1}gtrarr;=\u{2978}\u{1}",
    "gtrdot;=\u{22D7}\u{1}gtrless;=\u{2277}\u{1}gtrsim;=\u{2273}\u{1}gvnE;=\u{2269}\u{FE00}\u{1}",
    "Hacek;=\u{2C7}\u{1}hairsp;=\u{200A}\u{1}half;=\u{BD}\u{1}hamilt;=\u{210B}\u{1}HARDcy;=\u{42A}\u{1}",
    "hardcy;=\u{44A}\u{1}hArr;=\u{21D4}\u{1}harr;=\u{2194}\u{1}harrcir;=\u{2948}\u{1}harrw;=\u{21AD}\u{1}",
    "Hat;=^\u{1}hbar;=\u{210F}\u{1}Hcirc;=\u{124}\u{1}hcirc;=\u{125}\u{1}hearts;=\u{2665}\u{1}",
    "hellip;=\u{2026}\u{1}hercon;=\u{22B9}\u{1}Hfr;=\u{210C}\u{1}hfr;=\u{1D525}\u{1}",
    "hksearow;=\u{2925}\u{1}hkswarow;=\u{2926}\u{1}hoarr;=\u{21FF}\u{1}homtht;=\u{223B}\u{1}",
    "Hopf;=\u{210D}\u{1}hopf;=\u{1D559}\u{1}horbar;=\u{2015}\u{1}Hscr;=\u{210B}\u{1}hscr;=\u{1D4BD}\u{1}",
    "hslash;=\u{210F}\u{1}Hstrok;=\u{126}\u{1}hstrok;=\u{127}\u{1}hybull;=\u{2043}\u{1}",
    "hyphen;=\u{2010}\u{1}Iacute;=\u{CD}\u{1}iacute;=\u{ED}\u{1}ic;=\u{2063}\u{1}Icirc;=\u{CE}\u{1}",
    "icirc;=\u{EE}\u{1}Icy;=\u{418}\u{1}icy;=\u{438}\u{1}Idot;=\u{130}\u{1}IEcy;=\u{415}\u{1}",
    "iecy;=\u{435}\u{1}iexcl;=\u{A1}\u{1}iff;=\u{21D4}\u{1}Ifr;=\u{2111}\u{1}ifr;=\u{1D526}\u{1}",
    "Igrave;=\u{CC}\u{1}igrave;=\u{EC}\u{1}ii;=\u{2148}\u{1}iiiint;=\u{2A0C}\u{1}iiint;=\u{222D}\u{1}",
    "iinfin;=\u{29DC}\u{1}iiota;=\u{2129}\u{1}IJlig;=\u{132}\u{1}ijlig;=\u{133}\u{1}Im;=\u{2111}\u{1}",
    "Imacr;=\u{12A}\u{1}imacr;=\u{12B}\u{1}image;=\u{2111}\u{1}imagline;=\u{2110}\u{1}",
    "imagpart;=\u{2111}\u{1}imath;=\u{131}\u{1}imof;=\u{22B7}\u{1}imped;=\u{1B5}\u{1}",
    "Implies;=\u{21D2}\u{1}in;=\u{2208}\u{1}incare;=\u{2105}\u{1}infin;=\u{221E}\u{1}",
    "infintie;=\u{29DD}\u{1}inodot;=\u{131}\u{1}Int;=\u{222C}\u{1}int;=\u{222B}\u{1}intcal;=\u{22BA}\u{1}",
    "integers;=\u{2124}\u{1}Integral;=\u{222B}\u{1}intercal;=\u{22BA}\u{1}intlarhk;=\u{2A17}\u{1}",
    "intprod;=\u{2A3C}\u{1}IOcy;=\u{401}\u{1}iocy;=\u{451}\u{1}Iogon;=\u{12E}\u{1}iogon;=\u{12F}\u{1}",
    "Iopf;=\u{1D540}\u{1}iopf;=\u{1D55A}\u{1}Iota;=\u{399}\u{1}iota;=\u{3B9}\u{1}iprod;=\u{2A3C}\u{1}",
    "iquest;=\u{BF}\u{1}Iscr;=\u{2110}\u{1}iscr;=\u{1D4BE}\u{1}isin;=\u{2208}\u{1}isindot;=\u{22F5}\u{1}",
    "isinE;=\u{22F9}\u{1}isins;=\u{22F4}\u{1}isinsv;=\u{22F3}\u{1}isinv;=\u{2208}\u{1}it;=\u{2062}\u{1}",
    "Itilde;=\u{128}\u{1}itilde;=\u{129}\u{1}Iukcy;=\u{406}\u{1}iukcy;=\u{456}\u{1}Iuml;=\u{CF}\u{1}",
    "iuml;=\u{EF}\u{1}Jcirc;=\u{134}\u{1}jcirc;=\u{135}\u{1}Jcy;=\u{419}\u{1}jcy;=\u{439}\u{1}",
    "Jfr;=\u{1D50D}\u{1}jfr;=\u{1D527}\u{1}jmath;=\u{237}\u{1}Jopf;=\u{1D541}\u{1}jopf;=\u{1D55B}\u{1}",
    "Jscr;=\u{1D4A5}\u{1}jscr;=\u{1D4BF}\u{1}Jsercy;=\u{408}\u{1}jsercy;=\u{458}\u{1}Jukcy;=\u{404}\u{1}",
    "jukcy;=\u{454}\u{1}Kappa;=\u{39A}\u{1}kappa;=\u{3BA}\u{1}kappav;=\u{3F0}\u{1}Kcedil;=\u{136}\u{1}",
    "kcedil;=\u{137}\u{1}Kcy;=\u{41A}\u{1}kcy;=\u{43A}\u{1}Kfr;=\u{1D50E}\u{1}kfr;=\u{1D528}\u{1}",
    "kgreen;=\u{138}\u{1}KHcy;=\u{425}\u{1}khcy;=\u{445}\u{1}KJcy;=\u{40C}\u{1}kjcy;=\u{45C}\u{1}",
    "Kopf;=\u{1D542}\u{1}kopf;=\u{1D55C}\u{1}Kscr;=\u{1D4A6}\u{1}kscr;=\u{1D4C0}\u{1}lAarr;=\u{21DA}\u{1}",
    "Lacute;=\u{139}\u{1}lacute;=\u{13A}\u{1}laemptyv;=\u{29B4}\u{1}lagran;=\u{2112}\u{1}",
    "Lambda;=\u{39B}\u{1}lambda;=\u{3BB}\u{1}Lang;=\u{27EA}\u{1}lang;=\u{27E8}\u{1}langd;=\u{2991}\u{1}",
    "langle;=\u{27E8}\u{1}lap;=\u{2A85}\u{1}laquo;=\u{AB}\u{1}Larr;=\u{219E}\u{1}lArr;=\u{21D0}\u{1}",
    "larr;=\u{2190}\u{1}larrb;=\u{21E4}\u{1}larrbfs;=\u{291F}\u{1}larrfs;=\u{291D}\u{1}",
    "larrhk;=\u{21A9}\u{1}larrlp;=\u{21AB}\u{1}larrpl;=\u{2939}\u{1}larrsim;=\u{2973}\u{1}",
    "larrtl;=\u{21A2}\u{1}lat;=\u{2AAB}\u{1}lAtail;=\u{291B}\u{1}latail;=\u{2919}\u{1}late;=\u{2AAD}\u{1}",
    "lates;=\u{2AAD}\u{FE00}\u{1}lBarr;=\u{290E}\u{1}lbarr;=\u{290C}\u{1}lbbrk;=\u{2772}\u{1}",
    "lbrace;={\u{1}lbrack;=[\u{1}lbrke;=\u{298B}\u{1}lbrksld;=\u{298F}\u{1}lbrkslu;=\u{298D}\u{1}",
    "Lcaron;=\u{13D}\u{1}lcaron;=\u{13E}\u{1}Lcedil;=\u{13B}\u{1}lcedil;=\u{13C}\u{1}lceil;=\u{2308}\u{1}",
    "lcub;={\u{1}Lcy;=\u{41B}\u{1}lcy;=\u{43B}\u{1}ldca;=\u{2936}\u{1}ldquo;=\u{201C}\u{1}",
    "ldquor;=\u{201E}\u{1}ldrdhar;=\u{2967}\u{1}ldrushar;=\u{294B}\u{1}ldsh;=\u{21B2}\u{1}",
    "lE;=\u{2266}\u{1}le;=\u{2264}\u{1}LeftTee;=\u{22A3}\u{1}lEg;=\u{2A8B}\u{1}leg;=\u{22DA}\u{1}",
    "leq;=\u{2264}\u{1}leqq;=\u{2266}\u{1}leqslant;=\u{2A7D}\u{1}les;=\u{2A7D}\u{1}lescc;=\u{2AA8}\u{1}",
    "lesdot;=\u{2A7F}\u{1}lesdoto;=\u{2A81}\u{1}lesdotor;=\u{2A83}\u{1}lesg;=\u{22DA}\u{FE00}\u{1}",
    "lesges;=\u{2A93}\u{1}lessdot;=\u{22D6}\u{1}lessgtr;=\u{2276}\u{1}LessLess;=\u{2AA1}\u{1}",
    "lesssim;=\u{2272}\u{1}lfisht;=\u{297C}\u{1}lfloor;=\u{230A}\u{1}Lfr;=\u{1D50F}\u{1}",
    "lfr;=\u{1D529}\u{1}lg;=\u{2276}\u{1}lgE;=\u{2A91}\u{1}lHar;=\u{2962}\u{1}lhard;=\u{21BD}\u{1}",
    "lharu;=\u{21BC}\u{1}lharul;=\u{296A}\u{1}lhblk;=\u{2584}\u{1}LJcy;=\u{409}\u{1}ljcy;=\u{459}\u{1}",
    "Ll;=\u{22D8}\u{1}ll;=\u{226A}\u{1}llarr;=\u{21C7}\u{1}llcorner;=\u{231E}\u{1}llhard;=\u{296B}\u{1}",
    "lltri;=\u{25FA}\u{1}Lmidot;=\u{13F}\u{1}lmidot;=\u{140}\u{1}lmoust;=\u{23B0}\u{1}lnap;=\u{2A89}\u{1}",
    "lnapprox;=\u{2A89}\u{1}lnE;=\u{2268}\u{1}lne;=\u{2A87}\u{1}lneq;=\u{2A87}\u{1}lneqq;=\u{2268}\u{1}",
    "lnsim;=\u{22E6}\u{1}loang;=\u{27EC}\u{1}loarr;=\u{21FD}\u{1}lobrk;=\u{27E6}\u{1}lopar;=\u{2985}\u{1}",
    "Lopf;=\u{1D543}\u{1}lopf;=\u{1D55D}\u{1}loplus;=\u{2A2D}\u{1}lotimes;=\u{2A34}\u{1}",
    "lowast;=\u{2217}\u{1}lowbar;=_\u{1}loz;=\u{25CA}\u{1}lozenge;=\u{25CA}\u{1}lozf;=\u{29EB}\u{1}",
    "lpar;=(\u{1}lparlt;=\u{2993}\u{1}lrarr;=\u{21C6}\u{1}lrcorner;=\u{231F}\u{1}lrhar;=\u{21CB}\u{1}",
    "lrhard;=\u{296D}\u{1}lrm;=\u{200E}\u{1}lrtri;=\u{22BF}\u{1}lsaquo;=\u{2039}\u{1}Lscr;=\u{2112}\u{1}",
    "lscr;=\u{1D4C1}\u{1}Lsh;=\u{21B0}\u{1}lsh;=\u{21B0}\u{1}lsim;=\u{2272}\u{1}lsime;=\u{2A8D}\u{1}",
    "lsimg;=\u{2A8F}\u{1}lsqb;=[\u{1}lsquo;=\u{2018}\u{1}lsquor;=\u{201A}\u{1}Lstrok;=\u{141}\u{1}",
    "lstrok;=\u{142}\u{1}LT;=<\u{1}Lt;=\u{226A}\u{1}lt;=<\u{1}ltcc;=\u{2AA6}\u{1}ltcir;=\u{2A79}\u{1}",
    "ltdot;=\u{22D6}\u{1}lthree;=\u{22CB}\u{1}ltimes;=\u{22C9}\u{1}ltlarr;=\u{2976}\u{1}",
    "ltquest;=\u{2A7B}\u{1}ltri;=\u{25C3}\u{1}ltrie;=\u{22B4}\u{1}ltrif;=\u{25C2}\u{1}",
    "ltrPar;=\u{2996}\u{1}lurdshar;=\u{294A}\u{1}luruhar;=\u{2966}\u{1}lvnE;=\u{2268}\u{FE00}\u{1}",
    "macr;=\u{AF}\u{1}male;=\u{2642}\u{1}malt;=\u{2720}\u{1}maltese;=\u{2720}\u{1}Map;=\u{2905}\u{1}",
    "map;=\u{21A6}\u{1}mapsto;=\u{21A6}\u{1}mapstoup;=\u{21A5}\u{1}marker;=\u{25AE}\u{1}",
    "mcomma;=\u{2A29}\u{1}Mcy;=\u{41C}\u{1}mcy;=\u{43C}\u{1}mdash;=\u{2014}\u{1}mDDot;=\u{223A}\u{1}",
    "Mfr;=\u{1D510}\u{1}mfr;=\u{1D52A}\u{1}mho;=\u{2127}\u{1}micro;=\u{B5}\u{1}mid;=\u{2223}\u{1}",
    "midast;=*\u{1}midcir;=\u{2AF0}\u{1}middot;=\u{B7}\u{1}minus;=\u{2212}\u{1}minusb;=\u{229F}\u{1}",
    "minusd;=\u{2238}\u{1}minusdu;=\u{2A2A}\u{1}mlcp;=\u{2ADB}\u{1}mldr;=\u{2026}\u{1}",
    "mnplus;=\u{2213}\u{1}models;=\u{22A7}\u{1}Mopf;=\u{1D544}\u{1}mopf;=\u{1D55E}\u{1}mp;=\u{2213}\u{1}",
    "Mscr;=\u{2133}\u{1}mscr;=\u{1D4C2}\u{1}mstpos;=\u{223E}\u{1}Mu;=\u{39C}\u{1}mu;=\u{3BC}\u{1}",
    "multimap;=\u{22B8}\u{1}mumap;=\u{22B8}\u{1}nabla;=\u{2207}\u{1}Nacute;=\u{143}\u{1}",
    "nacute;=\u{144}\u{1}nang;=\u{2220}\u{20D2}\u{1}nap;=\u{2249}\u{1}napE;=\u{2A70}\u{338}\u{1}",
    "napid;=\u{224B}\u{338}\u{1}napos;=\u{149}\u{1}napprox;=\u{2249}\u{1}natur;=\u{266E}\u{1}",
    "natural;=\u{266E}\u{1}naturals;=\u{2115}\u{1}nbsp;=\u{A0}\u{1}nbump;=\u{224E}\u{338}\u{1}",
    "nbumpe;=\u{224F}\u{338}\u{1}ncap;=\u{2A43}\u{1}Ncaron;=\u{147}\u{1}ncaron;=\u{148}\u{1}",
    "Ncedil;=\u{145}\u{1}ncedil;=\u{146}\u{1}ncong;=\u{2247}\u{1}ncongdot;=\u{2A6D}\u{338}\u{1}",
    "ncup;=\u{2A42}\u{1}Ncy;=\u{41D}\u{1}ncy;=\u{43D}\u{1}ndash;=\u{2013}\u{1}ne;=\u{2260}\u{1}",
    "nearhk;=\u{2924}\u{1}neArr;=\u{21D7}\u{1}nearr;=\u{2197}\u{1}nearrow;=\u{2197}\u{1}",
    "nedot;=\u{2250}\u{338}\u{1}nequiv;=\u{2262}\u{1}nesear;=\u{2928}\u{1}nesim;=\u{2242}\u{338}\u{1}",
    "NewLine;=\u{A}\u{1}nexist;=\u{2204}\u{1}nexists;=\u{2204}\u{1}Nfr;=\u{1D511}\u{1}nfr;=\u{1D52B}\u{1}",
    "ngE;=\u{2267}\u{338}\u{1}nge;=\u{2271}\u{1}ngeq;=\u{2271}\u{1}ngeqq;=\u{2267}\u{338}\u{1}",
    "nges;=\u{2A7E}\u{338}\u{1}nGg;=\u{22D9}\u{338}\u{1}ngsim;=\u{2275}\u{1}nGt;=\u{226B}\u{20D2}\u{1}",
    "ngt;=\u{226F}\u{1}ngtr;=\u{226F}\u{1}nGtv;=\u{226B}\u{338}\u{1}nhArr;=\u{21CE}\u{1}",
    "nharr;=\u{21AE}\u{1}nhpar;=\u{2AF2}\u{1}ni;=\u{220B}\u{1}nis;=\u{22FC}\u{1}nisd;=\u{22FA}\u{1}",
    "niv;=\u{220B}\u{1}NJcy;=\u{40A}\u{1}njcy;=\u{45A}\u{1}nlArr;=\u{21CD}\u{1}nlarr;=\u{219A}\u{1}",
    "nldr;=\u{2025}\u{1}nlE;=\u{2266}\u{338}\u{1}nle;=\u{2270}\u{1}nleq;=\u{2270}\u{1}",
    "nleqq;=\u{2266}\u{338}\u{1}nles;=\u{2A7D}\u{338}\u{1}nless;=\u{226E}\u{1}nLl;=\u{22D8}\u{338}\u{1}",
    "nlsim;=\u{2274}\u{1}nLt;=\u{226A}\u{20D2}\u{1}nlt;=\u{226E}\u{1}nltri;=\u{22EA}\u{1}",
    "nltrie;=\u{22EC}\u{1}nLtv;=\u{226A}\u{338}\u{1}nmid;=\u{2224}\u{1}NoBreak;=\u{2060}\u{1}",
    "Nopf;=\u{2115}\u{1}nopf;=\u{1D55F}\u{1}Not;=\u{2AEC}\u{1}not;=\u{AC}\u{1}NotEqual;=\u{2260}\u{1}",
    "notin;=\u{2209}\u{1}notindot;=\u{22F5}\u{338}\u{1}notinE;=\u{22F9}\u{338}\u{1}notinva;=\u{2209}\u{1}",
    "notinvb;=\u{22F7}\u{1}notinvc;=\u{22F6}\u{1}NotLess;=\u{226E}\u{1}notni;=\u{220C}\u{1}",
    "notniva;=\u{220C}\u{1}notnivb;=\u{22FE}\u{1}notnivc;=\u{22FD}\u{1}NotTilde;=\u{2241}\u{1}",
    "npar;=\u{2226}\u{1}nparsl;=\u{2AFD}\u{20E5}\u{1}npart;=\u{2202}\u{338}\u{1}npolint;=\u{2A14}\u{1}",
    "npr;=\u{2280}\u{1}nprcue;=\u{22E0}\u{1}npre;=\u{2AAF}\u{338}\u{1}nprec;=\u{2280}\u{1}",
    "npreceq;=\u{2AAF}\u{338}\u{1}nrArr;=\u{21CF}\u{1}nrarr;=\u{219B}\u{1}nrarrc;=\u{2933}\u{338}\u{1}",
    "nrarrw;=\u{219D}\u{338}\u{1}nrtri;=\u{22EB}\u{1}nrtrie;=\u{22ED}\u{1}nsc;=\u{2281}\u{1}",
    "nsccue;=\u{22E1}\u{1}nsce;=\u{2AB0}\u{338}\u{1}Nscr;=\u{1D4A9}\u{1}nscr;=\u{1D4C3}\u{1}",
    "nsim;=\u{2241}\u{1}nsime;=\u{2244}\u{1}nsimeq;=\u{2244}\u{1}nsmid;=\u{2224}\u{1}nspar;=\u{2226}\u{1}",
    "nsqsube;=\u{22E2}\u{1}nsqsupe;=\u{22E3}\u{1}nsub;=\u{2284}\u{1}nsubE;=\u{2AC5}\u{338}\u{1}",
    "nsube;=\u{2288}\u{1}nsubset;=\u{2282}\u{20D2}\u{1}nsucc;=\u{2281}\u{1}nsucceq;=\u{2AB0}\u{338}\u{1}",
    "nsup;=\u{2285}\u{1}nsupE;=\u{2AC6}\u{338}\u{1}nsupe;=\u{2289}\u{1}nsupset;=\u{2283}\u{20D2}\u{1}",
    "ntgl;=\u{2279}\u{1}Ntilde;=\u{D1}\u{1}ntilde;=\u{F1}\u{1}ntlg;=\u{2278}\u{1}Nu;=\u{39D}\u{1}",
    "nu;=\u{3BD}\u{1}num;=#\u{1}numero;=\u{2116}\u{1}numsp;=\u{2007}\u{1}nvap;=\u{224D}\u{20D2}\u{1}",
    "nVDash;=\u{22AF}\u{1}nVdash;=\u{22AE}\u{1}nvDash;=\u{22AD}\u{1}nvdash;=\u{22AC}\u{1}",
    "nvge;=\u{2265}\u{20D2}\u{1}nvgt;=>\u{20D2}\u{1}nvHarr;=\u{2904}\u{1}nvinfin;=\u{29DE}\u{1}",
    "nvlArr;=\u{2902}\u{1}nvle;=\u{2264}\u{20D2}\u{1}nvlt;=<\u{20D2}\u{1}nvltrie;=\u{22B4}\u{20D2}\u{1}",
    "nvrArr;=\u{2903}\u{1}nvrtrie;=\u{22B5}\u{20D2}\u{1}nvsim;=\u{223C}\u{20D2}\u{1}nwarhk;=\u{2923}\u{1}",
    "nwArr;=\u{21D6}\u{1}nwarr;=\u{2196}\u{1}nwarrow;=\u{2196}\u{1}nwnear;=\u{2927}\u{1}",
    "Oacute;=\u{D3}\u{1}oacute;=\u{F3}\u{1}oast;=\u{229B}\u{1}ocir;=\u{229A}\u{1}Ocirc;=\u{D4}\u{1}",
    "ocirc;=\u{F4}\u{1}Ocy;=\u{41E}\u{1}ocy;=\u{43E}\u{1}odash;=\u{229D}\u{1}Odblac;=\u{150}\u{1}",
    "odblac;=\u{151}\u{1}odiv;=\u{2A38}\u{1}odot;=\u{2299}\u{1}odsold;=\u{29BC}\u{1}OElig;=\u{152}\u{1}",
    "oelig;=\u{153}\u{1}ofcir;=\u{29BF}\u{1}Ofr;=\u{1D512}\u{1}ofr;=\u{1D52C}\u{1}ogon;=\u{2DB}\u{1}",
    "Ograve;=\u{D2}\u{1}ograve;=\u{F2}\u{1}ogt;=\u{29C1}\u{1}ohbar;=\u{29B5}\u{1}ohm;=\u{3A9}\u{1}",
    "oint;=\u{222E}\u{1}olarr;=\u{21BA}\u{1}olcir;=\u{29BE}\u{1}olcross;=\u{29BB}\u{1}",
    "oline;=\u{203E}\u{1}olt;=\u{29C0}\u{1}Omacr;=\u{14C}\u{1}omacr;=\u{14D}\u{1}Omega;=\u{3A9}\u{1}",
    "omega;=\u{3C9}\u{1}Omicron;=\u{39F}\u{1}omicron;=\u{3BF}\u{1}omid;=\u{29B6}\u{1}",
    "ominus;=\u{2296}\u{1}Oopf;=\u{1D546}\u{1}oopf;=\u{1D560}\u{1}opar;=\u{29B7}\u{1}operp;=\u{29B9}\u{1}",
    "oplus;=\u{2295}\u{1}Or;=\u{2A54}\u{1}or;=\u{2228}\u{1}orarr;=\u{21BB}\u{1}ord;=\u{2A5D}\u{1}",
    "order;=\u{2134}\u{1}orderof;=\u{2134}\u{1}ordf;=\u{AA}\u{1}ordm;=\u{BA}\u{1}origof;=\u{22B6}\u{1}",
    "oror;=\u{2A56}\u{1}orslope;=\u{2A57}\u{1}orv;=\u{2A5B}\u{1}oS;=\u{24C8}\u{1}Oscr;=\u{1D4AA}\u{1}",
    "oscr;=\u{2134}\u{1}Oslash;=\u{D8}\u{1}oslash;=\u{F8}\u{1}osol;=\u{2298}\u{1}Otilde;=\u{D5}\u{1}",
    "otilde;=\u{F5}\u{1}Otimes;=\u{2A37}\u{1}otimes;=\u{2297}\u{1}otimesas;=\u{2A36}\u{1}",
    "Ouml;=\u{D6}\u{1}ouml;=\u{F6}\u{1}ovbar;=\u{233D}\u{1}OverBar;=\u{203E}\u{1}par;=\u{2225}\u{1}",
    "para;=\u{B6}\u{1}parallel;=\u{2225}\u{1}parsim;=\u{2AF3}\u{1}parsl;=\u{2AFD}\u{1}part;=\u{2202}\u{1}",
    "PartialD;=\u{2202}\u{1}Pcy;=\u{41F}\u{1}pcy;=\u{43F}\u{1}percnt;=%\u{1}period;=.\u{1}",
    "permil;=\u{2030}\u{1}perp;=\u{22A5}\u{1}pertenk;=\u{2031}\u{1}Pfr;=\u{1D513}\u{1}pfr;=\u{1D52D}\u{1}",
    "Phi;=\u{3A6}\u{1}phi;=\u{3C6}\u{1}phiv;=\u{3D5}\u{1}phmmat;=\u{2133}\u{1}phone;=\u{260E}\u{1}",
    "Pi;=\u{3A0}\u{1}pi;=\u{3C0}\u{1}piv;=\u{3D6}\u{1}planck;=\u{210F}\u{1}planckh;=\u{210E}\u{1}",
    "plankv;=\u{210F}\u{1}plus;=+\u{1}plusacir;=\u{2A23}\u{1}plusb;=\u{229E}\u{1}pluscir;=\u{2A22}\u{1}",
    "plusdo;=\u{2214}\u{1}plusdu;=\u{2A25}\u{1}pluse;=\u{2A72}\u{1}plusmn;=\u{B1}\u{1}",
    "plussim;=\u{2A26}\u{1}plustwo;=\u{2A27}\u{1}pm;=\u{B1}\u{1}pointint;=\u{2A15}\u{1}",
    "Popf;=\u{2119}\u{1}popf;=\u{1D561}\u{1}pound;=\u{A3}\u{1}Pr;=\u{2ABB}\u{1}pr;=\u{227A}\u{1}",
    "prap;=\u{2AB7}\u{1}prcue;=\u{227C}\u{1}prE;=\u{2AB3}\u{1}pre;=\u{2AAF}\u{1}prec;=\u{227A}\u{1}",
    "Precedes;=\u{227A}\u{1}preceq;=\u{2AAF}\u{1}precneqq;=\u{2AB5}\u{1}precnsim;=\u{22E8}\u{1}",
    "precsim;=\u{227E}\u{1}Prime;=\u{2033}\u{1}prime;=\u{2032}\u{1}primes;=\u{2119}\u{1}",
    "prnap;=\u{2AB9}\u{1}prnE;=\u{2AB5}\u{1}prnsim;=\u{22E8}\u{1}prod;=\u{220F}\u{1}",
    "Product;=\u{220F}\u{1}profalar;=\u{232E}\u{1}profline;=\u{2312}\u{1}profsurf;=\u{2313}\u{1}",
    "prop;=\u{221D}\u{1}propto;=\u{221D}\u{1}prsim;=\u{227E}\u{1}prurel;=\u{22B0}\u{1}",
    "Pscr;=\u{1D4AB}\u{1}pscr;=\u{1D4C5}\u{1}Psi;=\u{3A8}\u{1}psi;=\u{3C8}\u{1}puncsp;=\u{2008}\u{1}",
    "Qfr;=\u{1D514}\u{1}qfr;=\u{1D52E}\u{1}qint;=\u{2A0C}\u{1}Qopf;=\u{211A}\u{1}qopf;=\u{1D562}\u{1}",
    "qprime;=\u{2057}\u{1}Qscr;=\u{1D4AC}\u{1}qscr;=\u{1D4C6}\u{1}quatint;=\u{2A16}\u{1}quest;=?\u{1}",
    "questeq;=\u{225F}\u{1}QUOT;=\"\u{1}quot;=\"\u{1}rAarr;=\u{21DB}\u{1}race;=\u{223D}\u{331}\u{1}",
    "Racute;=\u{154}\u{1}racute;=\u{155}\u{1}radic;=\u{221A}\u{1}raemptyv;=\u{29B3}\u{1}",
    "Rang;=\u{27EB}\u{1}rang;=\u{27E9}\u{1}rangd;=\u{2992}\u{1}range;=\u{29A5}\u{1}rangle;=\u{27E9}\u{1}",
    "raquo;=\u{BB}\u{1}Rarr;=\u{21A0}\u{1}rArr;=\u{21D2}\u{1}rarr;=\u{2192}\u{1}rarrap;=\u{2975}\u{1}",
    "rarrb;=\u{21E5}\u{1}rarrbfs;=\u{2920}\u{1}rarrc;=\u{2933}\u{1}rarrfs;=\u{291E}\u{1}",
    "rarrhk;=\u{21AA}\u{1}rarrlp;=\u{21AC}\u{1}rarrpl;=\u{2945}\u{1}rarrsim;=\u{2974}\u{1}",
    "Rarrtl;=\u{2916}\u{1}rarrtl;=\u{21A3}\u{1}rarrw;=\u{219D}\u{1}rAtail;=\u{291C}\u{1}",
    "ratail;=\u{291A}\u{1}ratio;=\u{2236}\u{1}RBarr;=\u{2910}\u{1}rBarr;=\u{290F}\u{1}",
    "rbarr;=\u{290D}\u{1}rbbrk;=\u{2773}\u{1}rbrace;=}\u{1}rbrack;=]\u{1}rbrke;=\u{298C}\u{1}",
    "rbrksld;=\u{298E}\u{1}rbrkslu;=\u{2990}\u{1}Rcaron;=\u{158}\u{1}rcaron;=\u{159}\u{1}",
    "Rcedil;=\u{156}\u{1}rcedil;=\u{157}\u{1}rceil;=\u{2309}\u{1}rcub;=}\u{1}Rcy;=\u{420}\u{1}",
    "rcy;=\u{440}\u{1}rdca;=\u{2937}\u{1}rdldhar;=\u{2969}\u{1}rdquo;=\u{201D}\u{1}rdquor;=\u{201D}\u{1}",
    "rdsh;=\u{21B3}\u{1}Re;=\u{211C}\u{1}real;=\u{211C}\u{1}realine;=\u{211B}\u{1}realpart;=\u{211C}\u{1}",
    "reals;=\u{211D}\u{1}rect;=\u{25AD}\u{1}REG;=\u{AE}\u{1}reg;=\u{AE}\u{1}rfisht;=\u{297D}\u{1}",
    "rfloor;=\u{230B}\u{1}Rfr;=\u{211C}\u{1}rfr;=\u{1D52F}\u{1}rHar;=\u{2964}\u{1}rhard;=\u{21C1}\u{1}",
    "rharu;=\u{21C0}\u{1}rharul;=\u{296C}\u{1}Rho;=\u{3A1}\u{1}rho;=\u{3C1}\u{1}rhov;=\u{3F1}\u{1}",
    "RightTee;=\u{22A2}\u{1}ring;=\u{2DA}\u{1}rlarr;=\u{21C4}\u{1}rlhar;=\u{21CC}\u{1}rlm;=\u{200F}\u{1}",
    "rmoust;=\u{23B1}\u{1}rnmid;=\u{2AEE}\u{1}roang;=\u{27ED}\u{1}roarr;=\u{21FE}\u{1}",
    "robrk;=\u{27E7}\u{1}ropar;=\u{2986}\u{1}Ropf;=\u{211D}\u{1}ropf;=\u{1D563}\u{1}roplus;=\u{2A2E}\u{1}",
    "rotimes;=\u{2A35}\u{1}rpar;=)\u{1}rpargt;=\u{2994}\u{1}rppolint;=\u{2A12}\u{1}rrarr;=\u{21C9}\u{1}",
    "rsaquo;=\u{203A}\u{1}Rscr;=\u{211B}\u{1}rscr;=\u{1D4C7}\u{1}Rsh;=\u{21B1}\u{1}rsh;=\u{21B1}\u{1}",
    "rsqb;=]\u{1}rsquo;=\u{2019}\u{1}rsquor;=\u{2019}\u{1}rthree;=\u{22CC}\u{1}rtimes;=\u{22CA}\u{1}",
    "rtri;=\u{25B9}\u{1}rtrie;=\u{22B5}\u{1}rtrif;=\u{25B8}\u{1}rtriltri;=\u{29CE}\u{1}",
    "ruluhar;=\u{2968}\u{1}rx;=\u{211E}\u{1}Sacute;=\u{15A}\u{1}sacute;=\u{15B}\u{1}sbquo;=\u{201A}\u{1}",
    "Sc;=\u{2ABC}\u{1}sc;=\u{227B}\u{1}scap;=\u{2AB8}\u{1}Scaron;=\u{160}\u{1}scaron;=\u{161}\u{1}",
    "sccue;=\u{227D}\u{1}scE;=\u{2AB4}\u{1}sce;=\u{2AB0}\u{1}Scedil;=\u{15E}\u{1}scedil;=\u{15F}\u{1}",
    "Scirc;=\u{15C}\u{1}scirc;=\u{15D}\u{1}scnap;=\u{2ABA}\u{1}scnE;=\u{2AB6}\u{1}scnsim;=\u{22E9}\u{1}",
    "scpolint;=\u{2A13}\u{1}scsim;=\u{227F}\u{1}Scy;=\u{421}\u{1}scy;=\u{441}\u{1}sdot;=\u{22C5}\u{1}",
    "sdotb;=\u{22A1}\u{1}sdote;=\u{2A66}\u{1}searhk;=\u{2925}\u{1}seArr;=\u{21D8}\u{1}",
    "searr;=\u{2198}\u{1}searrow;=\u{2198}\u{1}sect;=\u{A7}\u{1}semi;=;\u{1}seswar;=\u{2929}\u{1}",
    "setminus;=\u{2216}\u{1}setmn;=\u{2216}\u{1}sext;=\u{2736}\u{1}Sfr;=\u{1D516}\u{1}sfr;=\u{1D530}\u{1}",
    "sfrown;=\u{2322}\u{1}sharp;=\u{266F}\u{1}SHCHcy;=\u{429}\u{1}shchcy;=\u{449}\u{1}SHcy;=\u{428}\u{1}",
    "shcy;=\u{448}\u{1}shortmid;=\u{2223}\u{1}shy;=\u{AD}\u{1}Sigma;=\u{3A3}\u{1}sigma;=\u{3C3}\u{1}",
    "sigmaf;=\u{3C2}\u{1}sigmav;=\u{3C2}\u{1}sim;=\u{223C}\u{1}simdot;=\u{2A6A}\u{1}sime;=\u{2243}\u{1}",
    "simeq;=\u{2243}\u{1}simg;=\u{2A9E}\u{1}simgE;=\u{2AA0}\u{1}siml;=\u{2A9D}\u{1}simlE;=\u{2A9F}\u{1}",
    "simne;=\u{2246}\u{1}simplus;=\u{2A24}\u{1}simrarr;=\u{2972}\u{1}slarr;=\u{2190}\u{1}",
    "smashp;=\u{2A33}\u{1}smeparsl;=\u{29E4}\u{1}smid;=\u{2223}\u{1}smile;=\u{2323}\u{1}",
    "smt;=\u{2AAA}\u{1}smte;=\u{2AAC}\u{1}smtes;=\u{2AAC}\u{FE00}\u{1}SOFTcy;=\u{42C}\u{1}",
    "softcy;=\u{44C}\u{1}sol;=/\u{1}solb;=\u{29C4}\u{1}solbar;=\u{233F}\u{1}Sopf;=\u{1D54A}\u{1}",
    "sopf;=\u{1D564}\u{1}spades;=\u{2660}\u{1}spar;=\u{2225}\u{1}sqcap;=\u{2293}\u{1}",
    "sqcaps;=\u{2293}\u{FE00}\u{1}sqcup;=\u{2294}\u{1}sqcups;=\u{2294}\u{FE00}\u{1}Sqrt;=\u{221A}\u{1}",
    "sqsub;=\u{228F}\u{1}sqsube;=\u{2291}\u{1}sqsubset;=\u{228F}\u{1}sqsup;=\u{2290}\u{1}",
    "sqsupe;=\u{2292}\u{1}sqsupset;=\u{2290}\u{1}squ;=\u{25A1}\u{1}Square;=\u{25A1}\u{1}",
    "square;=\u{25A1}\u{1}squarf;=\u{25AA}\u{1}squf;=\u{25AA}\u{1}srarr;=\u{2192}\u{1}",
    "Sscr;=\u{1D4AE}\u{1}sscr;=\u{1D4C8}\u{1}ssetmn;=\u{2216}\u{1}ssmile;=\u{2323}\u{1}",
    "sstarf;=\u{22C6}\u{1}Star;=\u{22C6}\u{1}star;=\u{2606}\u{1}starf;=\u{2605}\u{1}strns;=\u{AF}\u{1}",
    "Sub;=\u{22D0}\u{1}sub;=\u{2282}\u{1}subdot;=\u{2ABD}\u{1}subE;=\u{2AC5}\u{1}sube;=\u{2286}\u{1}",
    "subedot;=\u{2AC3}\u{1}submult;=\u{2AC1}\u{1}subnE;=\u{2ACB}\u{1}subne;=\u{228A}\u{1}",
    "subplus;=\u{2ABF}\u{1}subrarr;=\u{2979}\u{1}Subset;=\u{22D0}\u{1}subset;=\u{2282}\u{1}",
    "subseteq;=\u{2286}\u{1}subsim;=\u{2AC7}\u{1}subsub;=\u{2AD5}\u{1}subsup;=\u{2AD3}\u{1}",
    "succ;=\u{227B}\u{1}Succeeds;=\u{227B}\u{1}succeq;=\u{2AB0}\u{1}succneqq;=\u{2AB6}\u{1}",
    "succnsim;=\u{22E9}\u{1}succsim;=\u{227F}\u{1}SuchThat;=\u{220B}\u{1}Sum;=\u{2211}\u{1}",
    "sum;=\u{2211}\u{1}sung;=\u{266A}\u{1}Sup;=\u{22D1}\u{1}sup;=\u{2283}\u{1}supdot;=\u{2ABE}\u{1}",
    "supdsub;=\u{2AD8}\u{1}supE;=\u{2AC6}\u{1}supe;=\u{2287}\u{1}supedot;=\u{2AC4}\u{1}",
    "Superset;=\u{2283}\u{1}suphsol;=\u{27C9}\u{1}suphsub;=\u{2AD7}\u{1}suplarr;=\u{297B}\u{1}",
    "supmult;=\u{2AC2}\u{1}supnE;=\u{2ACC}\u{1}supne;=\u{228B}\u{1}supplus;=\u{2AC0}\u{1}",
    "Supset;=\u{22D1}\u{1}supset;=\u{2283}\u{1}supseteq;=\u{2287}\u{1}supsim;=\u{2AC8}\u{1}",
    "supsub;=\u{2AD4}\u{1}supsup;=\u{2AD6}\u{1}swarhk;=\u{2926}\u{1}swArr;=\u{21D9}\u{1}",
    "swarr;=\u{2199}\u{1}swarrow;=\u{2199}\u{1}swnwar;=\u{292A}\u{1}szlig;=\u{DF}\u{1}Tab;=\u{9}\u{1}",
    "target;=\u{2316}\u{1}Tau;=\u{3A4}\u{1}tau;=\u{3C4}\u{1}tbrk;=\u{23B4}\u{1}Tcaron;=\u{164}\u{1}",
    "tcaron;=\u{165}\u{1}Tcedil;=\u{162}\u{1}tcedil;=\u{163}\u{1}Tcy;=\u{422}\u{1}tcy;=\u{442}\u{1}",
    "tdot;=\u{20DB}\u{1}telrec;=\u{2315}\u{1}Tfr;=\u{1D517}\u{1}tfr;=\u{1D531}\u{1}Theta;=\u{398}\u{1}",
    "theta;=\u{3B8}\u{1}thetasym;=\u{3D1}\u{1}thetav;=\u{3D1}\u{1}thicksim;=\u{223C}\u{1}",
    "thinsp;=\u{2009}\u{1}thkap;=\u{2248}\u{1}thksim;=\u{223C}\u{1}THORN;=\u{DE}\u{1}thorn;=\u{FE}\u{1}",
    "Tilde;=\u{223C}\u{1}tilde;=\u{2DC}\u{1}times;=\u{D7}\u{1}timesb;=\u{22A0}\u{1}",
    "timesbar;=\u{2A31}\u{1}timesd;=\u{2A30}\u{1}tint;=\u{222D}\u{1}toea;=\u{2928}\u{1}top;=\u{22A4}\u{1}",
    "topbot;=\u{2336}\u{1}topcir;=\u{2AF1}\u{1}Topf;=\u{1D54B}\u{1}topf;=\u{1D565}\u{1}",
    "topfork;=\u{2ADA}\u{1}tosa;=\u{2929}\u{1}tprime;=\u{2034}\u{1}TRADE;=\u{2122}\u{1}",
    "trade;=\u{2122}\u{1}triangle;=\u{25B5}\u{1}tridot;=\u{25EC}\u{1}trie;=\u{225C}\u{1}",
    "triminus;=\u{2A3A}\u{1}triplus;=\u{2A39}\u{1}trisb;=\u{29CD}\u{1}tritime;=\u{2A3B}\u{1}",
    "trpezium;=\u{23E2}\u{1}Tscr;=\u{1D4AF}\u{1}tscr;=\u{1D4C9}\u{1}TScy;=\u{426}\u{1}tscy;=\u{446}\u{1}",
    "TSHcy;=\u{40B}\u{1}tshcy;=\u{45B}\u{1}Tstrok;=\u{166}\u{1}tstrok;=\u{167}\u{1}twixt;=\u{226C}\u{1}",
    "Uacute;=\u{DA}\u{1}uacute;=\u{FA}\u{1}Uarr;=\u{219F}\u{1}uArr;=\u{21D1}\u{1}uarr;=\u{2191}\u{1}",
    "Uarrocir;=\u{2949}\u{1}Ubrcy;=\u{40E}\u{1}ubrcy;=\u{45E}\u{1}Ubreve;=\u{16C}\u{1}",
    "ubreve;=\u{16D}\u{1}Ucirc;=\u{DB}\u{1}ucirc;=\u{FB}\u{1}Ucy;=\u{423}\u{1}ucy;=\u{443}\u{1}",
    "udarr;=\u{21C5}\u{1}Udblac;=\u{170}\u{1}udblac;=\u{171}\u{1}udhar;=\u{296E}\u{1}",
    "ufisht;=\u{297E}\u{1}Ufr;=\u{1D518}\u{1}ufr;=\u{1D532}\u{1}Ugrave;=\u{D9}\u{1}ugrave;=\u{F9}\u{1}",
    "uHar;=\u{2963}\u{1}uharl;=\u{21BF}\u{1}uharr;=\u{21BE}\u{1}uhblk;=\u{2580}\u{1}ulcorn;=\u{231C}\u{1}",
    "ulcorner;=\u{231C}\u{1}ulcrop;=\u{230F}\u{1}ultri;=\u{25F8}\u{1}Umacr;=\u{16A}\u{1}",
    "umacr;=\u{16B}\u{1}uml;=\u{A8}\u{1}UnderBar;=_\u{1}Union;=\u{22C3}\u{1}Uogon;=\u{172}\u{1}",
    "uogon;=\u{173}\u{1}Uopf;=\u{1D54C}\u{1}uopf;=\u{1D566}\u{1}UpArrow;=\u{2191}\u{1}",
    "Uparrow;=\u{21D1}\u{1}uparrow;=\u{2191}\u{1}uplus;=\u{228E}\u{1}Upsi;=\u{3D2}\u{1}upsi;=\u{3C5}\u{1}",
    "upsih;=\u{3D2}\u{1}Upsilon;=\u{3A5}\u{1}upsilon;=\u{3C5}\u{1}UpTee;=\u{22A5}\u{1}",
    "urcorn;=\u{231D}\u{1}urcorner;=\u{231D}\u{1}urcrop;=\u{230E}\u{1}Uring;=\u{16E}\u{1}",
    "uring;=\u{16F}\u{1}urtri;=\u{25F9}\u{1}Uscr;=\u{1D4B0}\u{1}uscr;=\u{1D4CA}\u{1}utdot;=\u{22F0}\u{1}",
    "Utilde;=\u{168}\u{1}utilde;=\u{169}\u{1}utri;=\u{25B5}\u{1}utrif;=\u{25B4}\u{1}uuarr;=\u{21C8}\u{1}",
    "Uuml;=\u{DC}\u{1}uuml;=\u{FC}\u{1}uwangle;=\u{29A7}\u{1}vangrt;=\u{299C}\u{1}varkappa;=\u{3F0}\u{1}",
    "varphi;=\u{3D5}\u{1}varpi;=\u{3D6}\u{1}vArr;=\u{21D5}\u{1}varr;=\u{2195}\u{1}varrho;=\u{3F1}\u{1}",
    "varsigma;=\u{3C2}\u{1}vartheta;=\u{3D1}\u{1}Vbar;=\u{2AEB}\u{1}vBar;=\u{2AE8}\u{1}",
    "vBarv;=\u{2AE9}\u{1}Vcy;=\u{412}\u{1}vcy;=\u{432}\u{1}VDash;=\u{22AB}\u{1}Vdash;=\u{22A9}\u{1}",
    "vDash;=\u{22A8}\u{1}vdash;=\u{22A2}\u{1}Vdashl;=\u{2AE6}\u{1}Vee;=\u{22C1}\u{1}vee;=\u{2228}\u{1}",
    "veebar;=\u{22BB}\u{1}veeeq;=\u{225A}\u{1}vellip;=\u{22EE}\u{1}Verbar;=\u{2016}\u{1}verbar;=|\u{1}",
    "Vert;=\u{2016}\u{1}vert;=|\u{1}Vfr;=\u{1D519}\u{1}vfr;=\u{1D533}\u{1}vltri;=\u{22B2}\u{1}",
    "vnsub;=\u{2282}\u{20D2}\u{1}vnsup;=\u{2283}\u{20D2}\u{1}Vopf;=\u{1D54D}\u{1}vopf;=\u{1D567}\u{1}",
    "vprop;=\u{221D}\u{1}vrtri;=\u{22B3}\u{1}Vscr;=\u{1D4B1}\u{1}vscr;=\u{1D4CB}\u{1}",
    "vsubnE;=\u{2ACB}\u{FE00}\u{1}vsubne;=\u{228A}\u{FE00}\u{1}vsupnE;=\u{2ACC}\u{FE00}\u{1}",
    "vsupne;=\u{228B}\u{FE00}\u{1}Vvdash;=\u{22AA}\u{1}vzigzag;=\u{299A}\u{1}Wcirc;=\u{174}\u{1}",
    "wcirc;=\u{175}\u{1}wedbar;=\u{2A5F}\u{1}Wedge;=\u{22C0}\u{1}wedge;=\u{2227}\u{1}",
    "wedgeq;=\u{2259}\u{1}weierp;=\u{2118}\u{1}Wfr;=\u{1D51A}\u{1}wfr;=\u{1D534}\u{1}Wopf;=\u{1D54E}\u{1}",
    "wopf;=\u{1D568}\u{1}wp;=\u{2118}\u{1}wr;=\u{2240}\u{1}wreath;=\u{2240}\u{1}Wscr;=\u{1D4B2}\u{1}",
    "wscr;=\u{1D4CC}\u{1}xcap;=\u{22C2}\u{1}xcirc;=\u{25EF}\u{1}xcup;=\u{22C3}\u{1}xdtri;=\u{25BD}\u{1}",
    "Xfr;=\u{1D51B}\u{1}xfr;=\u{1D535}\u{1}xhArr;=\u{27FA}\u{1}xharr;=\u{27F7}\u{1}Xi;=\u{39E}\u{1}",
    "xi;=\u{3BE}\u{1}xlArr;=\u{27F8}\u{1}xlarr;=\u{27F5}\u{1}xmap;=\u{27FC}\u{1}xnis;=\u{22FB}\u{1}",
    "xodot;=\u{2A00}\u{1}Xopf;=\u{1D54F}\u{1}xopf;=\u{1D569}\u{1}xoplus;=\u{2A01}\u{1}",
    "xotime;=\u{2A02}\u{1}xrArr;=\u{27F9}\u{1}xrarr;=\u{27F6}\u{1}Xscr;=\u{1D4B3}\u{1}",
    "xscr;=\u{1D4CD}\u{1}xsqcup;=\u{2A06}\u{1}xuplus;=\u{2A04}\u{1}xutri;=\u{25B3}\u{1}",
    "xvee;=\u{22C1}\u{1}xwedge;=\u{22C0}\u{1}Yacute;=\u{DD}\u{1}yacute;=\u{FD}\u{1}YAcy;=\u{42F}\u{1}",
    "yacy;=\u{44F}\u{1}Ycirc;=\u{176}\u{1}ycirc;=\u{177}\u{1}Ycy;=\u{42B}\u{1}ycy;=\u{44B}\u{1}",
    "yen;=\u{A5}\u{1}Yfr;=\u{1D51C}\u{1}yfr;=\u{1D536}\u{1}YIcy;=\u{407}\u{1}yicy;=\u{457}\u{1}",
    "Yopf;=\u{1D550}\u{1}yopf;=\u{1D56A}\u{1}Yscr;=\u{1D4B4}\u{1}yscr;=\u{1D4CE}\u{1}YUcy;=\u{42E}\u{1}",
    "yucy;=\u{44E}\u{1}Yuml;=\u{178}\u{1}yuml;=\u{FF}\u{1}Zacute;=\u{179}\u{1}zacute;=\u{17A}\u{1}",
    "Zcaron;=\u{17D}\u{1}zcaron;=\u{17E}\u{1}Zcy;=\u{417}\u{1}zcy;=\u{437}\u{1}Zdot;=\u{17B}\u{1}",
    "zdot;=\u{17C}\u{1}zeetrf;=\u{2128}\u{1}Zeta;=\u{396}\u{1}zeta;=\u{3B6}\u{1}Zfr;=\u{2128}\u{1}",
    "zfr;=\u{1D537}\u{1}ZHcy;=\u{416}\u{1}zhcy;=\u{436}\u{1}zigrarr;=\u{21DD}\u{1}Zopf;=\u{2124}\u{1}",
    "zopf;=\u{1D56B}\u{1}Zscr;=\u{1D4B5}\u{1}zscr;=\u{1D4CF}\u{1}zwj;=\u{200D}\u{1}zwnj;=\u{200C}\u{1}",
    "Aacute=\u{C1}\u{1}aacute=\u{E1}\u{1}Acirc=\u{C2}\u{1}acirc=\u{E2}\u{1}acute=\u{B4}\u{1}",
    "AElig=\u{C6}\u{1}aelig=\u{E6}\u{1}Agrave=\u{C0}\u{1}agrave=\u{E0}\u{1}AMP=&\u{1}amp=&\u{1}",
    "Aring=\u{C5}\u{1}aring=\u{E5}\u{1}Atilde=\u{C3}\u{1}atilde=\u{E3}\u{1}Auml=\u{C4}\u{1}",
    "auml=\u{E4}\u{1}brvbar=\u{A6}\u{1}Ccedil=\u{C7}\u{1}ccedil=\u{E7}\u{1}cedil=\u{B8}\u{1}",
    "cent=\u{A2}\u{1}COPY=\u{A9}\u{1}copy=\u{A9}\u{1}curren=\u{A4}\u{1}deg=\u{B0}\u{1}divide=\u{F7}\u{1}",
    "Eacute=\u{C9}\u{1}eacute=\u{E9}\u{1}Ecirc=\u{CA}\u{1}ecirc=\u{EA}\u{1}Egrave=\u{C8}\u{1}",
    "egrave=\u{E8}\u{1}ETH=\u{D0}\u{1}eth=\u{F0}\u{1}Euml=\u{CB}\u{1}euml=\u{EB}\u{1}GT=>\u{1}gt=>\u{1}",
    "Iacute=\u{CD}\u{1}iacute=\u{ED}\u{1}Icirc=\u{CE}\u{1}icirc=\u{EE}\u{1}iexcl=\u{A1}\u{1}",
    "Igrave=\u{CC}\u{1}igrave=\u{EC}\u{1}iquest=\u{BF}\u{1}Iuml=\u{CF}\u{1}iuml=\u{EF}\u{1}",
    "laquo=\u{AB}\u{1}LT=<\u{1}lt=<\u{1}macr=\u{AF}\u{1}micro=\u{B5}\u{1}middot=\u{B7}\u{1}",
    "nbsp=\u{A0}\u{1}not=\u{AC}\u{1}Ntilde=\u{D1}\u{1}ntilde=\u{F1}\u{1}Oacute=\u{D3}\u{1}",
    "oacute=\u{F3}\u{1}Ocirc=\u{D4}\u{1}ocirc=\u{F4}\u{1}Ograve=\u{D2}\u{1}ograve=\u{F2}\u{1}",
    "ordf=\u{AA}\u{1}ordm=\u{BA}\u{1}Oslash=\u{D8}\u{1}oslash=\u{F8}\u{1}Otilde=\u{D5}\u{1}",
    "otilde=\u{F5}\u{1}Ouml=\u{D6}\u{1}ouml=\u{F6}\u{1}para=\u{B6}\u{1}plusmn=\u{B1}\u{1}",
    "pound=\u{A3}\u{1}QUOT=\"\u{1}quot=\"\u{1}raquo=\u{BB}\u{1}REG=\u{AE}\u{1}reg=\u{AE}\u{1}",
    "sect=\u{A7}\u{1}shy=\u{AD}\u{1}szlig=\u{DF}\u{1}THORN=\u{DE}\u{1}thorn=\u{FE}\u{1}times=\u{D7}\u{1}",
    "Uacute=\u{DA}\u{1}uacute=\u{FA}\u{1}Ucirc=\u{DB}\u{1}ucirc=\u{FB}\u{1}Ugrave=\u{D9}\u{1}",
    "ugrave=\u{F9}\u{1}uml=\u{A8}\u{1}Uuml=\u{DC}\u{1}uuml=\u{FC}\u{1}Yacute=\u{DD}\u{1}",
    "yacute=\u{FD}\u{1}yen=\u{A5}\u{1}yuml=\u{FF}\u{1}",
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::types::CATEGORIES;

    fn view(t: &str) -> View {
        model_view(t, 2)
    }

    fn span(start: usize, end: usize, label: &str) -> MSpan {
        MSpan { start, end, label: label.into(), score: 0.9, source: None }
    }

    fn verdict(decision: &str, spans: Vec<MSpan>, cats: &[&str], probs: [f64; 7], review: bool) -> DocVerdict {
        DocVerdict {
            decision: decision.into(),
            reasons: vec![format!("{decision} reason")],
            spans,
            categories: cats.iter().map(|c| c.to_string()).collect(),
            cat_probs: probs.to_vec(),
            dec_prob: Some(0.25),
            review,
            evidence: None,
        }
    }

    #[test]
    fn stage0_base64_fake_key_is_decoded_in_place() {
        // base64("fake_key=NOTREAL0123")
        let t = "token: ZmFrZV9rZXk9Tk9UUkVBTDAxMjM= end";
        let v = view(t);
        assert_eq!(v.text, "token:  fake_key=NOTREAL0123  end");
        assert_eq!(v.stats["decoded"], serde_json::json!(["base64"]));
        let s = v.text.find("fake").unwrap();
        assert_eq!(v.offsets[s], (7, 35));
        assert_eq!(v.offsets[0], (0, 1));
        assert!(v.changed);
        // plain words, numbers and hashes are not base64
        assert!(!view("abcdefghijklmnopqrstuvwxyz 12345678901234567890 deadbeefdeadbeefdeadbeef").changed);
    }

    #[test]
    fn stage0_invisible_marks_and_nfkc() {
        let v = view("pa\u{200B}ss\u{200D}wo\u{301}rd \u{FF21}\u{FF22}");
        assert_eq!(v.text, "password AB");
        assert_eq!(v.stats["invisible"], 2);
        assert_eq!(v.stats["marks"], 1);
        assert_eq!(v.stats["nfkc"], 2);
        assert_eq!(v.offsets[2], (3, 4));
        // precomposed letters stay
        assert!(!view("caf\u{E9} na\u{EF}ve").changed);
    }

    #[test]
    fn stage0_spaced_letters_collapse() {
        let v = view("my p a s s w o r d is");
        assert_eq!(v.text, "my password is");
        assert_eq!(v.stats["spaced"], 1);
        assert_eq!(view("1 2 3 - 4 5").text, "123-45");
        assert_eq!(view("a   b   c   d   e   f").text, "a b c d e f");
        // code stays
        assert!(!view("x = a + b + c + d").changed);
        // the run must not continue into a word
        assert_eq!(view("a b c d e f g h").text, "abcdefgh");
        assert_eq!(view("a b c d e f gh").text, "abcdef gh");
    }

    #[test]
    fn stage0_cyrillic_lookalikes_fold_only_in_mixed_words() {
        // "pass" with Cyrillic er and a
        let v = view("\u{440}\u{430}ss and \u{43C}\u{438}\u{440} \u{2014}");
        assert_eq!(v.text, "pass and \u{43C}\u{438}\u{440} -");
        assert_eq!(v.stats["confusable"], 2);
        // digits + Cyrillic only
        assert_eq!(view("\u{43E}0\u{43E}").text, "o0o");
    }

    #[test]
    fn stage0_literals_join_and_escapes() {
        let v = view(r#"key = "sk_fake_" + "notreal" + 'x'"#);
        assert_eq!(v.text, r#"key = "sk_fake_notreal" + 'x'"#);
        assert_eq!(v.stats["literal_join"], 1);
        // lone surrogates from \u escapes become U+FFFD, one per code unit
        let v = view(r"x \ud83d\ude00\u0041 y");
        assert_eq!(v.text, "x  \u{FFFD}\u{FFFD}A  y");
        assert_eq!(v.stats["decoded"], serde_json::json!(["escape"]));
        // entities and tag smuggling
        assert_eq!(view("&lt;&#65;&#x42;&amp;").text, " <AB& ");
        assert_eq!(view("\u{E0068}\u{E0069}!").text, " hi !");
    }

    #[test]
    fn stage0_map_and_union() {
        let offs = vec![(0, 1), (1, 2), (5, 9), (5, 9), (9, 10)];
        assert_eq!(map_span(&span(1, 4, "X"), &offs), Some(span(1, 9, "X")));
        assert_eq!(map_span(&span(2, 2, "X"), &offs), None);
        assert_eq!(map_span(&span(3, 6, "X"), &offs), None);
        let o = verdict("allow", vec![span(0, 2, "PII.EMAIL")], &["pii"], [0.1, 0.9, 0.0, 0.0, 0.0, 0.0, 0.0], true);
        let v = verdict(
            "redact",
            vec![span(0, 1, "PII.EMAIL"), span(2, 3, "SECRET.API_KEY"), span(3, 4, "SECRET.API_KEY")],
            &["secret"],
            [0.8, 0.2, 0.0, 0.0, 0.0, 0.0, 0.3],
            false,
        );
        let u = union_verdicts("", &o, Some(&v), Some(&offs));
        assert_eq!(u.decision, "redact");
        assert_eq!(u.reasons, vec!["redact reason".to_string(), "found after Stage-0 normalisation".into()]);
        assert_eq!(u.spans, vec![span(0, 2, "PII.EMAIL"), span(5, 9, "SECRET.API_KEY")]);
        assert_eq!(u.categories, vec!["pii".to_string(), "secret".into()]);
        assert_eq!(u.cat_probs, vec![0.8, 0.9, 0.0, 0.0, 0.0, 0.0, 0.3]);
        assert!(!u.review);
        assert_eq!(u.dec_prob, Some(0.25));
        assert_eq!(union_verdicts("", &o, None, None), o);
    }

    // ------------------------------------------------------------------ parity with Python

    fn rle(v: &Value) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for r in v.as_array().unwrap() {
            let r: Vec<usize> = r.as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as usize).collect();
            for k in 0..r[2] {
                out.push((r[0] + k * r[3], r[1] + k * r[3]));
            }
        }
        out
    }

    fn py_verdict(v: &Value) -> DocVerdict {
        let mut v = v.clone();
        let probs: Vec<f64> = CATEGORIES.iter().map(|c| v["cat_probs"][*c].as_f64().unwrap_or(0.0)).collect();
        v["cat_probs"] = serde_json::json!(probs);
        serde_json::from_value(v).expect("verdict")
    }

    fn snippet(s: &str, at: usize) -> String {
        let c: Vec<char> = s.chars().collect();
        let a = at.saturating_sub(12).min(c.len());
        let b = (at + 12).min(c.len());
        format!("{:?}", c[a..b].iter().collect::<String>())
    }

    fn check_chars(row: &Value, bad: &mut Vec<String>) {
        let set = |k: &str| -> Vec<(u32, u32)> {
            row[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32))
                .collect()
        };
        type Pred = fn(char) -> bool;
        let preds: [(&str, Pred); 6] = [
            ("alnum", is_alnum),
            ("alpha", is_alpha),
            ("digit", is_digit),
            ("printable", is_printable),
            ("space", is_space),
            ("mn", is_mn),
        ];
        for (name, f) in preds {
            let r = set(name);
            let diffs: Vec<String> = (0..=0x10FFFFu32)
                .filter_map(char::from_u32)
                .filter(|&c| f(c) != in_ranges(&r, c))
                .map(|c| format!("U+{:04X}", c as u32))
                .collect();
            if !diffs.is_empty() {
                bad.push(format!("chars/{name}: {} diffs, first {:?}", diffs.len(), &diffs[..diffs.len().min(8)]));
            }
        }
        let want: HashMap<u32, String> = row["nfkc"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_str().unwrap().to_string()))
            .collect();
        let diffs: Vec<String> = (0..=0x10FFFFu32)
            .filter_map(char::from_u32)
            .filter(|&c| nfkc(c) != want.get(&(c as u32)).cloned().unwrap_or_else(|| c.to_string()))
            .map(|c| format!("U+{:04X}", c as u32))
            .collect();
        if !diffs.is_empty() {
            bad.push(format!("chars/nfkc: {} diffs, first {:?}", diffs.len(), &diffs[..diffs.len().min(8)]));
        }
    }

    fn check_view(row: &Value) -> Option<String> {
        let id = row["id"].as_str().unwrap_or("?");
        let text = row["text"].as_str().unwrap();
        let depth = row["max_depth"].as_u64().unwrap() as usize;
        let exp = &row["expect"];
        let v = model_view(text, depth);
        let want_text = exp["text"].as_str().unwrap();
        if v.text != want_text {
            let at = v.text.chars().zip(want_text.chars()).take_while(|(a, b)| a == b).count();
            return Some(format!("{id}: text differs at {at}: rust {} python {}", snippet(&v.text, at), snippet(want_text, at)));
        }
        let want_offs = rle(&exp["offsets_rle"]);
        if v.offsets != want_offs {
            let at = v.offsets.iter().zip(&want_offs).take_while(|(a, b)| a == b).count();
            return Some(format!(
                "{id}: offsets differ at {at} (len {} vs {}): rust {:?} python {:?}",
                v.offsets.len(),
                want_offs.len(),
                v.offsets.get(at),
                want_offs.get(at)
            ));
        }
        if Value::Bool(v.changed) != exp["changed"] {
            return Some(format!("{id}: changed {} vs {}", v.changed, exp["changed"]));
        }
        let got = Value::Object(v.stats.clone());
        let want_keys: Vec<&String> = exp["stats"].as_object().unwrap().keys().collect();
        if got != exp["stats"] || v.stats.keys().collect::<Vec<_>>() != want_keys {
            return Some(format!("{id}: stats {got} vs {}", exp["stats"]));
        }
        None
    }

    fn check_union(row: &Value) -> Option<String> {
        let id = row["id"].as_str().unwrap_or("?");
        let original = py_verdict(&row["original"]);
        let view = (!row["view"].is_null()).then(|| py_verdict(&row["view"]));
        let offs = rle(&row["offsets_rle"]);
        let got = union_verdicts(row["text"].as_str().unwrap(), &original, view.as_ref(), Some(&offs));
        let want = py_verdict(&row["expect"]);
        (got != want).then(|| format!("{id}: union\n  rust   {got:?}\n  python {want:?}"))
    }

    /// `BELAY_PARITY_DIR=<dir with stage0.jsonl>`: every fixture produced by the Python reference
    /// (`gen_stage0.py`, synthetic eval data) must match. Returns early when the variable is unset.
    #[test]
    fn stage0_parity_with_python() {
        let Ok(dir) = std::env::var("BELAY_PARITY_DIR") else {
            eprintln!("BELAY_PARITY_DIR unset: skipping Stage-0 parity");
            return;
        };
        let path = std::path::Path::new(&dir).join("stage0.jsonl");
        let data = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut rows = std::collections::BTreeMap::<String, usize>::new();
        let mut hits = std::collections::BTreeMap::<String, usize>::new();
        let (mut bad, mut surrogate_rows) = (Vec::<String>::new(), 0usize);
        for line in data.lines().filter(|l| !l.trim().is_empty()) {
            let row: Value = serde_json::from_str(line).expect("fixture json");
            let kind = row["kind"].as_str().unwrap().to_string();
            *rows.entry(kind.clone()).or_default() += 1;
            match kind.as_str() {
                "chars" => check_chars(&row, &mut bad),
                "view" => {
                    if row["surrogates"].as_u64().unwrap_or(0) > 0 {
                        surrogate_rows += 1;
                    }
                    for (k, v) in row["expect"]["stats"].as_object().unwrap() {
                        match v.as_array() {
                            Some(names) => {
                                for d in names {
                                    *hits.entry(format!("decoded:{}", d.as_str().unwrap())).or_default() += 1;
                                }
                            }
                            None => *hits.entry(k.clone()).or_default() += 1,
                        }
                    }
                    bad.extend(check_view(&row));
                }
                "union" => bad.extend(check_union(&row)),
                other => panic!("unknown fixture kind {other}"),
            }
        }
        eprintln!(
            "stage0 parity: rows {rows:?}, mismatches {}, view rows with lone surrogates (compared as U+FFFD): {surrogate_rows}",
            bad.len()
        );
        eprintln!("stage0 parity: rows hitting each pass {hits:?}");
        for b in bad.iter().take(10) {
            eprintln!("MISMATCH {b}");
        }
        assert!(bad.is_empty(), "{} Stage-0 parity mismatches", bad.len());
    }
}
