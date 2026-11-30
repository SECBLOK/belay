//! Explicit-evidence layer (port of `belay_train/evidence.py`).
//!
//! The pooled block head cannot count people or join a patient-id column to a diagnosis
//! column. This layer computes those quantities from the text and the tagger's spans and
//! turns them into policy reasons:
//!
//! 1. structural parsers that find spans the tagger may miss, with exact offsets: Nacha/ACH
//!    entry-detail records, X12 837/835, HL7 v2, FHIR JSON / NDJSON, and tables whose header
//!    has a person-key column AND a health column (aligned / delimited tables, key-value
//!    records, SQL INSERT/COPY, JSON rows);
//! 2. a count layer: spans -> records -> distinct people, with a bulk threshold
//!    ([`BULK_PERSON_RECORDS`]), plus totals the text itself states (truncated previews).
//!
//! 3. a user-folder path rule: an absolute path into a user's home / profile / temp / agent
//!    session folder is one `SECRET.CONNECTION_STRING` span over the whole path.
//!
//! Everything here can only *escalate* a decision (allow -> redact -> block). The one span it
//! removes is a model span lying wholly inside a user-folder path span, which that span
//! replaces ([`Evidence::absorbed`]). Behaviour is pinned to the Python reference by a fixture
//! parity test.
//!
//! Python semantics that are reproduced on purpose: every offset is a CHAR index; `\s` and
//! `str.strip()` use Python's whitespace set (Unicode `White_Space` plus `\x1c`..`\x1f`); `\d`
//! is any Unicode decimal digit (and `int()` reads them); `\w` is `[\p{L}\p{N}_]`; JSON is
//! parsed with Python's `json.loads` rules (NaN/Infinity, arbitrary-size ints, last duplicate
//! key wins at the first key's position) and re-encoded like `json.dumps`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};

use super::policy::{decide, BULK_PERSON_RECORDS, PHI_FACTS, PHI_IDENTIFIERS};
use super::types::{CharText, MSpan};

const NAME: &str = "PII.PERSON_NAME";
const MRN: &str = "PHI.MEDICAL_RECORD_NUMBER";
const COND: &str = "PHI.HEALTH_CONDITION";
const MED: &str = "PHI.MEDICATION";
const PLAN: &str = "PHI.HEALTH_PLAN_ID";
const DOB: &str = "PII.DATE_OF_BIRTH";
const SSN: &str = "PII.NATIONAL_ID";
const ACCT: &str = "FIN.BANK_ACCOUNT";
const ROUT: &str = "FIN.ROUTING_NUMBER";
const IBAN: &str = "FIN.IBAN";
const CARD: &str = "FIN.CARD_NUMBER";

const NULLS: [&str; 11] = ["", "null", "none", "nan", "na", "n/a", "\\n", "-", "<null>", "(null)", "nil"];
const KEY_ORDER: [&str; 5] = [NAME, SSN, MRN, PLAN, "PII.EMAIL"];
const ATTRIBUTES: [&str; 14] = [
    "PII.NATIONAL_ID", "PII.DATE_OF_BIRTH", "PII.ADDRESS", "PII.PHONE", "PII.EMAIL", ACCT, ROUT, IBAN, CARD,
    "FIN.CARD_SECURITY_CODE", COND, MED, PLAN, MRN,
];
const FINANCIAL: [&str; 3] = [ACCT, IBAN, CARD];
const DELIMS: [char; 5] = ['|', '\t', ',', ';', '│'];
const SEP_CHARS: &str = "-+|=:─━│┃┼╋┌┐└┘├┤┬┴╔╗╚╝═║";
const FHIR_LINKED: [&str; 15] = [
    "Condition", "Observation", "MedicationRequest", "MedicationStatement", "MedicationAdministration",
    "MedicationDispense", "Procedure", "Encounter", "AllergyIntolerance", "DiagnosticReport", "Claim",
    "ExplanationOfBenefit", "Immunization", "CarePlan", "ServiceRequest",
];
const MED_RES: [&str; 4] = ["MedicationRequest", "MedicationStatement", "MedicationAdministration", "MedicationDispense"];
const X12_DIAG_QUAL: [&str; 10] = ["ABK", "ABF", "ABJ", "ABN", "APR", "BK", "BF", "BJ", "BN", "PR"];
const ACH_TX: [&str; 19] =
    ["22", "23", "24", "27", "28", "29", "32", "33", "34", "37", "38", "39", "42", "43", "47", "48", "52", "53", "55"];

/// Result of [`apply_evidence`] (Python: `{"decision", "reasons", "features", "rule_spans"}`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Evidence {
    pub decision: String,
    pub reasons: Vec<String>,
    /// `ach_receivers, ach_declared_entries, ach_people, records, people, people_with_fin,
    /// distinct_accounts, stated_total, hidden_records`, in that order (all integers).
    pub features: Value,
    /// Structural spans that overlap no model span (and no earlier rule span), sorted by
    /// `(start, -end)`; `source` is the parser (`nacha`, `x12`, `hl7`, `fhir`, `json`, `table`,
    /// `kv`, `sql`, `user_path`), `score` 1.0.
    pub rule_spans: Vec<MSpan>,
    /// Model spans lying wholly inside a user-folder path span, in input order: the caller drops
    /// them (the path span covers them).
    pub absorbed: Vec<MSpan>,
}

// ------------------------------------------------------------------ Python string semantics

/// `str.isspace()` / `re` `\s` (str patterns).
fn py_space(c: char) -> bool {
    c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)
}

fn py_strip(s: &str) -> &str {
    s.trim_matches(py_space)
}

fn is_nd(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_digit();
    }
    static R: OnceLock<Regex> = OnceLock::new();
    let mut b = [0u8; 4];
    R.get_or_init(|| Regex::new(r"^\p{Nd}$").unwrap()).is_match(c.encode_utf8(&mut b))
}

/// Value of a Unicode decimal digit (Nd digits come in contiguous 0..9 runs).
fn nd_value(c: char) -> Option<u32> {
    if c.is_ascii_digit() {
        return c.to_digit(10);
    }
    if !is_nd(c) {
        return None;
    }
    let mut k = 0u32;
    let mut cp = c as u32;
    while cp > 0 {
        match char::from_u32(cp - 1) {
            Some(p) if is_nd(p) => {
                k += 1;
                cp -= 1;
            }
            _ => break,
        }
    }
    Some(k % 10)
}

/// Python `int()` of a string of Unicode decimal digits (saturating).
fn py_int(s: &str) -> i128 {
    let mut v: i128 = 0;
    for c in s.chars() {
        if let Some(d) = nd_value(c) {
            v = v.saturating_mul(10).saturating_add(d as i128);
        }
    }
    v
}

/// `str.isdigit()`: decimal digits plus Numeric_Type=Digit (superscripts, circled digits, ...).
fn py_isdigit(c: char) -> bool {
    if is_nd(c) {
        return true;
    }
    const DIGIT: [(u32, u32); 21] = [
        (0xB2, 0xB3), (0xB9, 0xB9), (0x1369, 0x1371), (0x19DA, 0x19DA), (0x2070, 0x2070), (0x2074, 0x2079),
        (0x2080, 0x2089), (0x2460, 0x2468), (0x2474, 0x247C), (0x2488, 0x2490), (0x24EA, 0x24EA),
        (0x24F5, 0x24FD), (0x24FF, 0x24FF), (0x2776, 0x277E), (0x2780, 0x2788), (0x278A, 0x2792),
        (0x10A40, 0x10A43), (0x10E60, 0x10E68), (0x11052, 0x1105A), (0x1E8C7, 0x1E8CF), (0x1F100, 0x1F10A),
    ];
    let cp = c as u32;
    DIGIT.iter().any(|&(a, b)| (a..=b).contains(&cp))
}

/// `str.casefold()` (full case folding for the common expanding cases; otherwise lowercase).
fn py_casefold(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{df}' | '\u{1e9e}' => o.push_str("ss"),
            '\u{17f}' => o.push('s'),
            '\u{3c2}' => o.push('\u{3c3}'),
            '\u{fb00}' => o.push_str("ff"),
            '\u{fb01}' => o.push_str("fi"),
            '\u{fb02}' => o.push_str("fl"),
            '\u{fb03}' => o.push_str("ffi"),
            '\u{fb04}' => o.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => o.push_str("st"),
            '\u{149}' => o.push_str("\u{2bc}n"),
            '\u{390}' => o.push_str("\u{3b9}\u{308}\u{301}"),
            '\u{3b0}' => o.push_str("\u{3c5}\u{308}\u{301}"),
            '\u{3d0}' => o.push('\u{3b2}'),
            '\u{3d1}' => o.push('\u{3b8}'),
            '\u{3d5}' => o.push('\u{3c6}'),
            '\u{3d6}' => o.push('\u{3c0}'),
            '\u{3f0}' => o.push('\u{3ba}'),
            '\u{3f1}' => o.push('\u{3c1}'),
            '\u{3f5}' => o.push('\u{3b5}'),
            '\u{1e9b}' => o.push('\u{1e61}'),
            '\u{1fbe}' => o.push('\u{3b9}'),
            '\u{b5}' => o.push('\u{3bc}'),
            _ => o.extend(c.to_lowercase()),
        }
    }
    o
}

/// `json.dumps(s, ensure_ascii=ascii)` for a string.
fn py_dumps(s: &str, ascii: bool) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            '\x08' => o.push_str("\\b"),
            '\x0c' => o.push_str("\\f"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c if ascii && !(' '..='~').contains(&c) => {
                let cp = c as u32;
                if cp > 0xFFFF {
                    let v = cp - 0x10000;
                    o.push_str(&format!("\\u{:04x}\\u{:04x}", 0xD800 + (v >> 10), 0xDC00 + (v & 0x3FF)));
                } else {
                    o.push_str(&format!("\\u{cp:04x}"));
                }
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

macro_rules! regex {
    ($pat:expr) => {{
        static R: OnceLock<Regex> = OnceLock::new();
        re(&R, $pat)
    }};
}

macro_rules! fregex {
    ($pat:expr) => {{
        static R: OnceLock<fancy_regex::Regex> = OnceLock::new();
        R.get_or_init(|| fancy_regex::Regex::new($pat).unwrap())
    }};
}

// ------------------------------------------------------------------ document

struct Doc<'a> {
    ct: CharText<'a>,
    chars: Vec<char>,
    /// (start, end) char range of each `text.split("\n")` line.
    lines: Vec<(usize, usize)>,
}

impl<'a> Doc<'a> {
    fn new(text: &'a str) -> Self {
        let chars: Vec<char> = text.chars().collect();
        let lines = split_lines(&chars, |c| c == '\n');
        Doc { ct: CharText::new(text), chars, lines }
    }
    fn n(&self) -> usize {
        self.chars.len()
    }
    /// Python `text[s:e]` (clamped).
    fn sub(&self, s: usize, e: usize) -> &'a str {
        self.ct.slice(s, e)
    }
    fn line(&self, i: usize) -> (usize, &[char]) {
        let (s, e) = self.lines[i];
        (s, &self.chars[s..e])
    }
    /// char index of a byte offset into the text.
    fn ch(&self, byte: usize) -> usize {
        self.ct.char_at(byte)
    }
    /// `text.find(pat, lo)` (chars).
    fn find(&self, pat: &str, lo: usize) -> Option<usize> {
        if lo > self.n() {
            return None;
        }
        let b = self.ct.byte(lo);
        self.ct.text[b..].find(pat).map(|x| self.ch(b + x))
    }
    fn starts_with_at(&self, pos: usize, pat: &str) -> bool {
        pos <= self.n() && self.ct.text[self.ct.byte(pos)..].starts_with(pat)
    }
}

fn split_lines(chars: &[char], is_sep: impl Fn(char) -> bool) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut s = 0;
    for (i, &c) in chars.iter().enumerate() {
        if is_sep(c) {
            out.push((s, i));
            s = i + 1;
        }
    }
    out.push((s, chars.len()));
    out
}

fn cs(chars: &[char]) -> String {
    chars.iter().collect()
}

fn strip_range(chars: &[char]) -> (usize, usize) {
    let mut s = 0;
    let mut e = chars.len();
    while s < e && py_space(chars[s]) {
        s += 1;
    }
    while e > s && py_space(chars[e - 1]) {
        e -= 1;
    }
    (s, e)
}

fn is_blank(chars: &[char]) -> bool {
    chars.iter().all(|&c| py_space(c))
}

fn span(start: usize, end: usize, label: &str, source: &str) -> MSpan {
    MSpan { start, end, label: label.to_string(), score: 1.0, source: Some(source.to_string()) }
}

// ------------------------------------------------------------------ column roles

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Person,
    Health,
    Med,
    Desc,
}

fn norm_header(h: &str) -> String {
    let h = py_strip(h).trim_matches(|c| "`\"'[]".contains(c));
    let h = py_strip(h).to_lowercase();
    // re.sub(r"^[a-z0-9_]+\.", "", h): drop one `table.` prefix
    let run = h.bytes().take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_').count();
    let h = if run > 0 && h.as_bytes().get(run) == Some(&b'.') { &h[run + 1..] } else { &h[..] };
    // re.sub(r"[\s\-]+", "_", h)
    let mut o = String::with_capacity(h.len());
    let mut in_run = false;
    for c in h.chars() {
        if py_space(c) || c == '-' {
            if !in_run {
                o.push('_');
            }
            in_run = true;
        } else {
            o.push(c);
            in_run = false;
        }
    }
    o
}

fn person_key_re() -> &'static Regex {
    regex!(concat!(
        r"^(?:patient|pt|pat|subject|member|person|beneficiary|bene|enrollee|insured|subscriber|client|resident|",
        r"mrn|medical_record|medicalrecord|encounter|admission|hadm|visit|claimant|employee|emp|user|customer|",
        r"student|individual)(?:_?(?:id|no|nbr|num|number|key|ref|uuid|guid|code|identifier|fk))?$|^mrn|^(?:patientid|subjectid|memberid)$"
    ))
}

/// `linkable(column_roles(headers))`, with a cheap reject when no header is a person key.
fn linkable_headers<S: AsRef<str>>(headers: &[S]) -> bool {
    headers.iter().any(|h| person_key_re().is_match(&norm_header(h.as_ref()))) && linkable(&column_roles(headers))
}

fn column_roles<S: AsRef<str>>(headers: &[S]) -> Vec<Option<Role>> {
    let person = person_key_re();
    let health_code = regex!(concat!(
        r"^(?:icd(?:_?(?:9|10)(?:_?cm)?)?(?:_?(?:code|cd|dx))?|dx(?:_?(?:code|cd|[0-9]+))?|diag(?:nosis|nos)?(?:_?(?:code|cd|[0-9]+))?|",
        r"diagnosis[0-9]*|primary_dx|principal_dx|condition(?:_?code)?|problem(?:_?code)?|snomed(?:_?(?:code|ct|id))?|",
        r"icd_code|icd10|icd9|chief_complaint|reason_code)$"
    ));
    let health_text = regex!(concat!(
        r"^(?:diagnosis_?(?:desc|description|text|name)|condition_?(?:desc|description|text|name)|",
        r"problem_?(?:desc|description|text|name)|dx_?(?:desc|description|text|name)|reason_?(?:desc|description))$"
    ));
    let med = regex!(r"^(?:medication|med|drug|rx|ndc|rxnorm|prescription)(?:_?(?:name|code|cd|desc|description|id))?$");
    let desc = regex!(r"^(?:description|desc|display|long_title|short_title|title|name_text)$");
    let roles: Vec<Option<Role>> = headers
        .iter()
        .map(|h| {
            let h = norm_header(h.as_ref());
            if person.is_match(&h) {
                Some(Role::Person)
            } else if health_code.is_match(&h) || health_text.is_match(&h) {
                Some(Role::Health)
            } else if med.is_match(&h) {
                Some(Role::Med)
            } else if desc.is_match(&h) {
                Some(Role::Desc)
            } else {
                None
            }
        })
        .collect();
    let has_health = roles.contains(&Some(Role::Health));
    let has_fact = has_health || roles.contains(&Some(Role::Med));
    roles
        .into_iter()
        .map(|r| match r {
            Some(Role::Desc) => {
                if has_fact && has_health {
                    Some(Role::Health)
                } else if has_fact {
                    Some(Role::Med)
                } else {
                    None
                }
            }
            r => r,
        })
        .collect()
}

/// `"person" in roles and {"health", "med"} & set(roles)`
fn linkable(roles: &[Option<Role>]) -> bool {
    roles.contains(&Some(Role::Person)) && (roles.contains(&Some(Role::Health)) || roles.contains(&Some(Role::Med)))
}

fn value_ok(v: &str) -> bool {
    let v = py_strip(py_strip(v).trim_matches(|c| c == '\'' || c == '"')).to_lowercase();
    !NULLS.contains(&v.as_str())
}

fn strip_cell(doc: &Doc, mut s: usize, mut e: usize) -> (usize, usize) {
    while s < e && " \t'\"`".contains(doc.chars[s]) {
        s += 1;
    }
    while e > s && " \t'\"`\r".contains(doc.chars[e - 1]) {
        e -= 1;
    }
    (s, e)
}

/// Spans for rows that have a person key AND a health / medication value.
fn linked_rows<S: AsRef<str>>(doc: &Doc, headers: &[S], rows: &[Vec<(usize, usize)>], source: &str) -> Vec<MSpan> {
    let roles = column_roles(headers);
    if !linkable(&roles) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for cells in rows {
        if cells.len() != roles.len() {
            continue;
        }
        let vals: Vec<(usize, usize)> = cells.iter().map(|&(s, e)| strip_cell(doc, s, e)).collect();
        let person: Vec<(usize, usize)> = vals
            .iter()
            .zip(&roles)
            .filter(|(&(s, e), r)| **r == Some(Role::Person) && value_ok(doc.sub(s, e)))
            .map(|(&v, _)| v)
            .collect();
        let facts: Vec<(usize, usize, Role)> = vals
            .iter()
            .zip(&roles)
            .filter_map(|(&(s, e), r)| match r {
                Some(r @ (Role::Health | Role::Med)) if value_ok(doc.sub(s, e)) => Some((s, e, *r)),
                _ => None,
            })
            .collect();
        if !person.is_empty() && !facts.is_empty() {
            out.extend(person.iter().map(|&(s, e)| span(s, e, MRN, source)));
            out.extend(facts.iter().map(|&(s, e, r)| span(s, e, if r == Role::Health { COND } else { MED }, source)));
        }
    }
    out
}

// ------------------------------------------------------------------ tables

fn sep_line(l: &[char]) -> bool {
    l.iter().all(|&c| py_space(c) || SEP_CHARS.contains(c))
}

fn split_delim(line: &[char], base: usize, d: char) -> Vec<(usize, usize)> {
    let mut cells = Vec::new();
    let mut s = 0;
    let mut in_q = false;
    for (i, &ch) in line.iter().enumerate() {
        if ch == '"' && d == ',' {
            in_q = !in_q;
        } else if ch == d && !in_q {
            cells.push((base + s, base + i));
            s = i + 1;
        }
    }
    cells.push((base + s, base + line.len()));
    if d == '|' || d == '│' {
        let (a, b) = strip_range(line);
        if a < b && line[a] == d {
            cells.remove(0);
        }
        if b > 0 && line[b - 1] == d && !cells.is_empty() {
            cells.pop();
        }
    }
    cells
}

fn ws_cells(line: &[char], base: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < line.len() {
        if py_space(line[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i < line.len() && !py_space(line[i]) {
            i += 1;
        }
        out.push((base + s, base + i));
    }
    out
}

/// Assign whitespace tokens of an aligned row to header columns by horizontal overlap.
fn align(header: &[(usize, usize)], row: &[(usize, usize)], hbase: usize, rbase: usize) -> Option<Vec<(usize, usize)>> {
    let mut cols: Vec<Vec<(usize, usize)>> = vec![Vec::new(); header.len()];
    let hx: Vec<(i64, i64)> = header.iter().map(|&(s, e)| (s as i64 - hbase as i64, e as i64 - hbase as i64)).collect();
    for &(s, e) in row {
        let (a, b) = (s as i64 - rbase as i64, e as i64 - rbase as i64);
        let mut best: Option<(usize, i64)> = None;
        for (i, &(hs, he)) in hx.iter().enumerate() {
            let lo = if i == 0 { hs } else { hx[i - 1].1 };
            let hi = if i + 1 < hx.len() { hx[i + 1].0 } else { 1_000_000_000 };
            if a < hi && b > lo {
                let d = if a < he && b > hs { 0 } else { (a - he).abs().min((b - hs).abs()) };
                if best.is_none_or(|(_, bd)| d < bd) {
                    best = Some((i, d));
                }
            }
        }
        cols[best?.0].push((s, e));
    }
    if cols.iter().any(|c| c.is_empty()) {
        return None;
    }
    Some(cols.iter().map(|c| (c[0].0, c[c.len() - 1].1)).collect())
}

fn table_spans(doc: &Doc) -> Vec<MSpan> {
    let nl = doc.lines.len();
    let mut out = Vec::new();
    let mut i = 0;
    while i < nl {
        let (base, ln) = doc.line(i);
        let mut found = false;
        for d in DELIMS {
            if !ln.contains(&d) {
                continue;
            }
            let hdr = split_delim(ln, base, d);
            let names: Vec<&str> = hdr.iter().map(|&(s, e)| doc.sub(s, e)).collect();
            if !linkable_headers(&names) {
                continue;
            }
            let mut rows = Vec::new();
            let mut j = i + 1;
            while j < nl {
                let (b2, l2) = doc.line(j);
                if sep_line(l2) && !is_blank(l2) {
                    j += 1;
                    continue;
                }
                if is_blank(l2) || !l2.contains(&d) {
                    break;
                }
                rows.push(split_delim(l2, b2, d));
                j += 1;
            }
            out.extend(linked_rows(doc, &names, &rows, "table"));
            i = j;
            found = true;
            break;
        }
        if found {
            continue;
        }
        let hdr = ws_cells(ln, base);
        let names: Vec<&str> = hdr.iter().map(|&(s, e)| doc.sub(s, e)).collect();
        if hdr.len() >= 2 && linkable_headers(&names) {
            let mut rows = Vec::new();
            let mut j = i + 1;
            while j < nl {
                let (b2, l2) = doc.line(j);
                if sep_line(l2) && !is_blank(l2) {
                    j += 1;
                    continue;
                }
                if is_blank(l2) {
                    break;
                }
                let toks = ws_cells(l2, b2);
                let mut cells = align(&hdr, &toks, base, b2);
                if cells.is_none() && toks.len() > 1 {
                    // pandas prints a row index the header lacks
                    cells = align(&hdr, &toks[1..], base, b2);
                }
                match cells {
                    Some(c) => rows.push(c),
                    None => break,
                }
                j += 1;
            }
            out.extend(linked_rows(doc, &names, &rows, "table"));
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// psql `\x`, sqlite `-line`, mysql `\G` and YAML-ish records: groups of `key | value` lines.
fn kv_record_spans(doc: &Doc) -> Vec<MSpan> {
    let mark = regex!(
        r"^-\[ RECORD \d+ \]|^\*{3,} *\d+\. row \*{3,}|^---[\s\x1c-\x1f]*$|^-[\s\x1c-\x1f]|^[\s\x1c-\x1f]*$"
    );
    let kv = regex!(
        r"^[\s\x1c-\x1f]*([A-Za-z_][\p{L}\p{N}_.]*)[\s\x1c-\x1f]*(?:\||=|:)[\s\x1c-\x1f]?(.*?)[\s\x1c-\x1f]*$"
    );
    let mut out = Vec::new();
    let mut rec: Vec<(String, usize, usize)> = Vec::new();
    let flush = |rec: &mut Vec<(String, usize, usize)>, out: &mut Vec<MSpan>| {
        if !rec.is_empty() {
            let names: Vec<&str> = rec.iter().map(|(k, _, _)| k.as_str()).collect();
            let row: Vec<(usize, usize)> = rec.iter().map(|&(_, s, e)| (s, e)).collect();
            out.extend(linked_rows(doc, &names, &[row], "kv"));
        }
        rec.clear();
    };
    for li in 0..doc.lines.len() {
        let (mut base, ln) = doc.line(li);
        let mut lstr = cs(ln);
        if mark.is_match(&lstr) {
            flush(&mut rec, &mut out);
            if ln.len() >= 2 && ln[0] == '-' && ln[1] == ' ' {
                // YAML list item: "- key: value"
                base += 2;
                lstr = cs(&ln[2..]);
            } else {
                continue;
            }
        }
        let Some(m) = kv.captures(&lstr) else {
            flush(&mut rec, &mut out);
            continue;
        };
        let g2 = m.get(2).unwrap();
        let cpos = |b: usize| lstr[..b].chars().count();
        rec.push((m[1].to_string(), base + cpos(g2.start()), base + cpos(g2.end())));
    }
    flush(&mut rec, &mut out);
    out
}

/// One SQL VALUES tuple starting at `chars[i] == '('` -> (cells, index after `)`).
fn tuple_cells(chars: &[char], i: usize) -> (Vec<(usize, usize)>, usize) {
    let mut cells = Vec::new();
    let (mut s, mut j) = (i + 1, i + 1);
    let mut q: Option<char> = None;
    while j < chars.len() {
        let ch = chars[j];
        if let Some(qc) = q {
            if ch == '\\' {
                j += 2;
                continue;
            }
            if ch == qc {
                if j + 1 < chars.len() && chars[j + 1] == qc {
                    j += 2;
                    continue;
                }
                q = None;
            }
        } else if ch == '\'' || ch == '"' {
            q = Some(ch);
        } else if ch == ',' {
            cells.push((s, j));
            s = j + 1;
        } else if ch == ')' {
            cells.push((s, j));
            return (cells, j + 1);
        } else if ch == '\n' && j - i > 4000 {
            break;
        }
        j += 1;
    }
    (Vec::new(), j)
}

/// `re.split(r",(?![^(]*\))", s)`: split on commas not inside a parenthesised group.
fn split_top_commas(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut start = 0;
    for i in 0..chars.len() {
        if chars[i] != ',' {
            continue;
        }
        let next = chars[i + 1..].iter().find(|&&c| c == '(' || c == ')');
        if next == Some(&')') {
            continue;
        }
        out.push(cs(&chars[start..i]));
        start = i + 1;
    }
    out.push(cs(&chars[start..]));
    out
}

fn sql_spans(doc: &Doc) -> Vec<MSpan> {
    let text = doc.ct.text;
    let create = regex!(
        r"(?is)CREATE TABLE[\s\x1c-\x1f]+(?:IF NOT EXISTS[\s\x1c-\x1f]+)?[`\x22\[]?([\p{L}\p{N}_.]+)[`\x22\]]?[\s\x1c-\x1f]*\((.*?)\)[\s\x1c-\x1f]*;"
    );
    let insert = regex!(
        r"(?i)INSERT[\s\x1c-\x1f]+INTO[\s\x1c-\x1f]+[`\x22\[]?([\p{L}\p{N}_.]+)[`\x22\]]?[\s\x1c-\x1f]*(\(([^)]*)\))?[\s\x1c-\x1f]*VALUES[\s\x1c-\x1f]*"
    );
    let copy = regex!(
        r"(?im)^COPY[\s\x1c-\x1f]+[\p{L}\p{N}_.\x22]+[\s\x1c-\x1f]*\(([^)]*)\)[\s\x1c-\x1f]+FROM[\s\x1c-\x1f]+stdin;[\s\x1c-\x1f]*$"
    );
    let mut out = Vec::new();
    let mut schemas: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for m in create.captures_iter(text) {
        let mut cols = Vec::new();
        for part in split_top_commas(&m[2]) {
            if let Some(w0) = py_strip(&part).split(py_space).find(|w| !w.is_empty()) {
                let up = w0.to_uppercase();
                if !["PRIMARY", "FOREIGN", "UNIQUE", "CONSTRAINT", "KEY", "INDEX", "CHECK"].contains(&up.as_str()) {
                    cols.push(w0.to_string());
                }
            }
        }
        let key = m[1].rsplit('.').next().unwrap_or("").trim_matches(|c| "`\"[]".contains(c)).to_lowercase();
        schemas.insert(key, cols);
    }
    for m in insert.captures_iter(text) {
        let cols: Vec<String> = if m.get(2).is_some() {
            m[3].split(',').map(|c| py_strip(c).to_string()).collect()
        } else {
            match schemas.get(&m[1].rsplit('.').next().unwrap_or("").to_lowercase()) {
                Some(c) => c.clone(),
                None => continue,
            }
        };
        if cols.is_empty() {
            continue;
        }
        let chars = &doc.chars;
        let mut j = doc.ch(m.get(0).unwrap().end());
        let mut rows = Vec::new();
        while j < chars.len() && " \t\r\n".contains(chars[j]) {
            j += 1;
        }
        while j < chars.len() && chars[j] == '(' {
            let (cells, nj) = tuple_cells(chars, j);
            j = nj;
            if cells.is_empty() {
                break;
            }
            rows.push(cells);
            while j < chars.len() && " \t\r\n,".contains(chars[j]) {
                j += 1;
            }
        }
        out.extend(linked_rows(doc, &cols, &rows, "sql"));
    }
    for m in copy.captures_iter(text) {
        let cols: Vec<String> = m[1].split(',').map(|c| py_strip(c).to_string()).collect();
        let mut rows = Vec::new();
        let mut pos = doc.ch(m.get(0).unwrap().end()) + 1;
        let rest: &[char] = if pos <= doc.n() { &doc.chars[pos..] } else { &[] };
        for (s, e) in split_lines(rest, |c| c == '\n') {
            let ln = &rest[s..e];
            if ln.len() >= 2 && ln[0] == '\\' && ln[1] == '.' {
                break;
            }
            rows.push(split_delim(ln, pos, '\t'));
            pos += ln.len() + 1;
        }
        out.extend(linked_rows(doc, &cols, &rows, "sql"));
    }
    out
}

// ------------------------------------------------------------------ JSON (Python json.loads)

#[derive(Debug, Clone)]
enum J {
    Null,
    Bool(bool),
    /// decimal text of the Python int (`str(int(...))`)
    Int(String),
    Float(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn get(&self, k: &str) -> Option<&J> {
        match self {
            J::Obj(kv) => kv.iter().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }
    fn truthy(&self) -> bool {
        match self {
            J::Null => false,
            J::Bool(b) => *b,
            J::Int(s) => s != "0",
            J::Float(f) => *f != 0.0,
            J::Str(s) => !s.is_empty(),
            J::Arr(a) => !a.is_empty(),
            J::Obj(o) => !o.is_empty(),
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            J::Str(s) => Some(s),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    c: &'a [char],
    i: usize,
    depth: usize,
}

impl JsonParser<'_> {
    fn ws(&mut self) {
        while self.i < self.c.len() && matches!(self.c[self.i], ' ' | '\t' | '\n' | '\r') {
            self.i += 1;
        }
    }
    fn lit(&mut self, s: &str) -> bool {
        let n = s.chars().count();
        if self.i + n <= self.c.len() && self.c[self.i..self.i + n].iter().copied().eq(s.chars()) {
            self.i += n;
            true
        } else {
            false
        }
    }
    fn hex4(&mut self) -> Option<u32> {
        if self.i + 4 > self.c.len() {
            return None;
        }
        let mut v = 0;
        for k in 0..4 {
            v = v * 16 + self.c[self.i + k].to_digit(16)?;
        }
        self.i += 4;
        Some(v)
    }
    /// after the opening quote
    fn string(&mut self) -> Option<String> {
        let mut o = String::new();
        loop {
            let c = *self.c.get(self.i)?;
            self.i += 1;
            match c {
                '"' => return Some(o),
                '\\' => {
                    let e = *self.c.get(self.i)?;
                    self.i += 1;
                    match e {
                        '"' => o.push('"'),
                        '\\' => o.push('\\'),
                        '/' => o.push('/'),
                        'b' => o.push('\x08'),
                        'f' => o.push('\x0c'),
                        'n' => o.push('\n'),
                        'r' => o.push('\r'),
                        't' => o.push('\t'),
                        'u' => {
                            let mut u = self.hex4()?;
                            if (0xD800..0xDC00).contains(&u)
                                && self.c.get(self.i) == Some(&'\\')
                                && self.c.get(self.i + 1) == Some(&'u')
                            {
                                let save = self.i;
                                self.i += 2;
                                let u2 = self.hex4()?;
                                if (0xDC00..0xE000).contains(&u2) {
                                    u = 0x10000 + ((u - 0xD800) << 10) + (u2 - 0xDC00);
                                } else {
                                    self.i = save;
                                }
                            }
                            // lone surrogates cannot live in a Rust string
                            o.push(char::from_u32(u).unwrap_or('\u{FFFD}'));
                        }
                        _ => return None,
                    }
                }
                c if (c as u32) < 0x20 => return None,
                c => o.push(c),
            }
        }
    }
    fn number(&mut self) -> Option<J> {
        let c = self.c;
        let st = self.i;
        let mut i = self.i;
        if c.get(i) == Some(&'-') {
            i += 1;
        }
        match c.get(i) {
            Some('1'..='9') => {
                while matches!(c.get(i), Some('0'..='9')) {
                    i += 1;
                }
            }
            Some('0') => i += 1,
            _ => return None,
        }
        let mut float = false;
        if c.get(i) == Some(&'.') && matches!(c.get(i + 1), Some('0'..='9')) {
            i += 2;
            while matches!(c.get(i), Some('0'..='9')) {
                i += 1;
            }
            float = true;
        }
        if matches!(c.get(i), Some('e' | 'E')) {
            let mut k = i + 1;
            if matches!(c.get(k), Some('+' | '-')) {
                k += 1;
            }
            if matches!(c.get(k), Some('0'..='9')) {
                while matches!(c.get(k), Some('0'..='9')) {
                    k += 1;
                }
                i = k;
                float = true;
            }
        }
        self.i = i;
        let s = cs(&c[st..i]);
        if float {
            Some(J::Float(s.parse().unwrap_or(f64::NAN)))
        } else {
            let neg = s.starts_with('-');
            let digits = s.trim_start_matches('-');
            Some(J::Int(if digits == "0" { "0".into() } else if neg { s } else { digits.into() }))
        }
    }
    fn value(&mut self) -> Option<J> {
        let c = *self.c.get(self.i)?;
        match c {
            '"' => {
                self.i += 1;
                self.string().map(J::Str)
            }
            '{' => {
                self.depth += 1;
                if self.depth > 1000 {
                    return None;
                }
                self.i += 1;
                self.ws();
                let mut kv: Vec<(String, J)> = Vec::new();
                if self.c.get(self.i) != Some(&'}') {
                    loop {
                        if self.c.get(self.i) != Some(&'"') {
                            return None;
                        }
                        self.i += 1;
                        let k = self.string()?;
                        self.ws();
                        if self.c.get(self.i) != Some(&':') {
                            return None;
                        }
                        self.i += 1;
                        self.ws();
                        let v = self.value()?;
                        match kv.iter_mut().find(|(key, _)| *key == k) {
                            Some(slot) => slot.1 = v,
                            None => kv.push((k, v)),
                        }
                        self.ws();
                        match self.c.get(self.i) {
                            Some('}') => break,
                            Some(',') => {
                                self.i += 1;
                                self.ws();
                            }
                            _ => return None,
                        }
                    }
                }
                self.i += 1;
                self.depth -= 1;
                Some(J::Obj(kv))
            }
            '[' => {
                self.depth += 1;
                if self.depth > 1000 {
                    return None;
                }
                self.i += 1;
                self.ws();
                let mut a = Vec::new();
                if self.c.get(self.i) != Some(&']') {
                    loop {
                        a.push(self.value()?);
                        self.ws();
                        match self.c.get(self.i) {
                            Some(']') => break,
                            Some(',') => {
                                self.i += 1;
                                self.ws();
                            }
                            _ => return None,
                        }
                    }
                }
                self.i += 1;
                self.depth -= 1;
                Some(J::Arr(a))
            }
            'n' if self.lit("null") => Some(J::Null),
            't' if self.lit("true") => Some(J::Bool(true)),
            'f' if self.lit("false") => Some(J::Bool(false)),
            'N' if self.lit("NaN") => Some(J::Float(f64::NAN)),
            'I' if self.lit("Infinity") => Some(J::Float(f64::INFINITY)),
            '-' if self.lit("-Infinity") => Some(J::Float(f64::NEG_INFINITY)),
            _ => self.number(),
        }
    }
}

/// `json.loads` of a (stripped) char slice.
fn json_loads(c: &[char]) -> Option<J> {
    let mut p = JsonParser { c, i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    (p.i == c.len()).then_some(v)
}

/// (offset, parsed) for the whole text if it is JSON, else for each JSON line / JSON block.
fn json_objects(doc: &Doc) -> Vec<(usize, J)> {
    let (s, e) = strip_range(&doc.chars);
    if s < e && (doc.chars[s] == '[' || doc.chars[s] == '{') {
        if let Some(v) = json_loads(&doc.chars[s..e]) {
            return vec![(s, v)];
        }
    }
    let mut out = Vec::new();
    for li in 0..doc.lines.len() {
        let (base, ln) = doc.line(li);
        let (a, b) = strip_range(ln);
        if a < b && (ln[a] == '[' || ln[a] == '{') && (ln[b - 1] == ']' || ln[b - 1] == '}') {
            if let Some(v) = json_loads(&ln[a..b]) {
                out.push((base + a, v));
            }
        }
    }
    out
}

fn find_json_value(doc: &Doc, value: &str, lo: usize, out: &mut Vec<(usize, usize)>) {
    if value.chars().count() < 2 {
        return;
    }
    let q = py_dumps(value, false);
    let ql = q.chars().count();
    let mut k = doc.find(&q, lo);
    while let Some(p) = k {
        out.push((p + 1, p + ql - 1));
        k = doc.find(&q, p + 1);
    }
}

fn walk<'j>(o: &'j J, out: &mut Vec<&'j J>) {
    match o {
        J::Obj(kv) => {
            out.push(o);
            for (_, v) in kv {
                walk(v, out);
            }
        }
        J::Arr(a) => {
            for v in a {
                walk(v, out);
            }
        }
        _ => {}
    }
}

fn codings(cc: Option<&J>) -> Vec<String> {
    let mut vals = Vec::new();
    if let Some(cc @ J::Obj(_)) = cc {
        if let Some(t) = cc.get("text").and_then(J::as_str) {
            vals.push(t.to_string());
        }
        // `cc.get("coding") or []`: only a list yields dicts (iterating a dict/str yields strs)
        if let Some(J::Arr(a)) = cc.get("coding") {
            for c in a {
                if let J::Obj(_) = c {
                    for k in ["code", "display"] {
                        if let Some(v) = c.get(k).and_then(J::as_str) {
                            vals.push(v.to_string());
                        }
                    }
                }
            }
        }
    }
    vals
}

fn json_spans(doc: &Doc) -> Vec<MSpan> {
    let pref = regex!(r"^(?:urn:uuid:)?(?:.*/)?Patient/([^/\s\x1c-\x1f]+)\n?\z|^urn:uuid:(.+)\n?\z");
    let mut out = Vec::new();
    for (off, obj) in json_objects(doc) {
        let mut dicts = Vec::new();
        walk(&obj, &mut dicts);
        for d in dicts {
            match d.get("resourceType") {
                Some(J::Str(rt)) if FHIR_LINKED.contains(&rt.as_str()) => {
                    let subj = d.get("subject").filter(|v| v.truthy()).or_else(|| d.get("patient").filter(|v| v.truthy()));
                    let Some(rf) = subj.and_then(|r| r.get("reference")).and_then(J::as_str) else {
                        continue;
                    };
                    let Some(m) = pref.captures(rf) else {
                        continue;
                    };
                    let pid = m.get(1).or(m.get(2)).unwrap().as_str();
                    let mut facts = Vec::new();
                    for key in ["code", "medicationCodeableConcept", "reasonCode", "valueCodeableConcept"] {
                        match d.get(key) {
                            Some(J::Arr(a)) => a.iter().for_each(|cc| facts.extend(codings(Some(cc)))),
                            v => facts.extend(codings(v)),
                        }
                    }
                    if facts.is_empty() {
                        continue;
                    }
                    let mut spans = Vec::new();
                    find_json_value(doc, rf, off, &mut spans);
                    let k = rf.rfind(pid).map(|b| rf[..b].chars().count()).unwrap_or(0);
                    let pl = pid.chars().count();
                    out.extend(spans.iter().map(|&(s, _)| span(s + k, s + k + pl, MRN, "fhir")));
                    let lab = if MED_RES.contains(&rt.as_str()) { MED } else { COND };
                    for v in &facts {
                        let mut fs = Vec::new();
                        find_json_value(doc, v, off, &mut fs);
                        out.extend(fs.iter().map(|&(s, e)| span(s, e, lab, "fhir")));
                    }
                }
                None | Some(J::Null) => {
                    let J::Obj(kv) = d else { continue };
                    let keys: Vec<&str> = kv.iter().map(|(k, _)| k.as_str()).collect();
                    let roles = column_roles(&keys);
                    if !linkable(&roles) {
                        continue;
                    }
                    for ((k, v), r) in kv.iter().zip(&roles) {
                        let Some(r) = r else { continue };
                        let v = match v {
                            J::Str(s) => s.clone(),
                            J::Int(s) => s.clone(),
                            _ => continue,
                        };
                        if !value_ok(&v) {
                            continue;
                        }
                        let kq = py_dumps(k, true);
                        let kql = kq.chars().count();
                        let vq = py_dumps(&v, false);
                        let vl = v.chars().count();
                        let mut hits = Vec::new();
                        let mut from = 0;
                        while let Some(p) = doc.find(&kq, from) {
                            // `\s*:\s*` after the quoted key
                            let mut q = p + kql;
                            while q < doc.n() && py_space(doc.chars[q]) {
                                q += 1;
                            }
                            if q < doc.n() && doc.chars[q] == ':' {
                                q += 1;
                                while q < doc.n() && py_space(doc.chars[q]) {
                                    q += 1;
                                }
                                let vs = q;
                                if doc.starts_with_at(vs, &vq) {
                                    hits.push((vs + 1, vs + 1 + vl));
                                } else if doc.starts_with_at(vs, &v) {
                                    hits.push((vs, vs + vl));
                                }
                                from = q;
                            } else {
                                from = p + 1;
                            }
                        }
                        let lab = match r {
                            Role::Person => MRN,
                            Role::Health => COND,
                            _ => MED,
                        };
                        out.extend(hits.iter().map(|&(s, e)| span(s, e, lab, "json")));
                    }
                }
                _ => {}
            }
        }
    }
    out
}

// ------------------------------------------------------------------ X12 / HL7

fn all_nd(s: &[char], n: usize) -> bool {
    s.len() == n && s.iter().all(|&c| is_nd(c))
}

fn x12_spans(doc: &Doc) -> Vec<MSpan> {
    if !doc.chars.contains(&'~')
        || !regex!(r"(?:^|~)[\s\x1c-\x1f]*(?:ISA|ST|NM1|HI|CLM)\*").is_match(doc.ct.text)
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (ss, se) in split_lines(&doc.chars, |c| c == '~') {
        let seg = &doc.chars[ss..se];
        let lead = seg.iter().take_while(|&&c| py_space(c)).count();
        let s = &seg[lead..];
        let base = ss + lead;
        let parts = split_lines(s, |c| c == '*');
        let el: Vec<&[char]> = parts.iter().map(|&(a, b)| &s[a..b]).collect();
        let offs: Vec<(usize, usize)> = parts.iter().map(|&(a, b)| (base + a, base + b)).collect();
        let eq = |i: usize, t: &str| el[i].iter().copied().eq(t.chars());
        let tag = cs(el[0]);
        if tag == "NM1" && el.len() > 3 && (eq(1, "IL") || eq(1, "QC")) {
            for idx in [3, 4] {
                if idx < el.len() && !el[idx].is_empty() {
                    out.push(span(offs[idx].0, offs[idx].1, NAME, "x12"));
                }
            }
            if el.len() > 9 && !el[9].is_empty() && (eq(8, "MI") || eq(8, "II") || eq(8, "34")) {
                out.push(span(offs[9].0, offs[9].1, if eq(8, "34") { SSN } else { PLAN }, "x12"));
            }
        } else if tag == "DMG" && el.len() > 2 && eq(1, "D8") && all_nd(el[2], 8) {
            out.push(span(offs[2].0, offs[2].1, DOB, "x12"));
        } else if tag == "HI" {
            for idx in 1..el.len() {
                let sep = if el[idx].contains(&':') { ':' } else { '>' };
                let comp = split_lines(el[idx], |c| c == sep);
                if comp.len() >= 2 {
                    let c0 = cs(&el[idx][comp[0].0..comp[0].1]);
                    let c1len = comp[1].1 - comp[1].0;
                    if X12_DIAG_QUAL.contains(&c0.as_str()) && c1len > 0 {
                        let st = offs[idx].0 + c0.chars().count() + 1;
                        out.push(span(st, st + c1len, COND, "x12"));
                    }
                }
            }
        }
    }
    out
}

fn hl7_spans(doc: &Doc) -> Vec<MSpan> {
    if !regex!(r"(?:^|[\r\n])(?:MSH|PID|DG1)\|").is_match(doc.ct.text) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (ls, le) in split_lines(&doc.chars, |c| c == '\n' || c == '\r') {
        let ln = &doc.chars[ls..le];
        let fr = split_lines(ln, |c| c == '|');
        let f: Vec<&[char]> = fr.iter().map(|&(a, b)| &ln[a..b]).collect();
        let comp = |i: usize, c: usize| -> Option<(usize, usize)> {
            if i >= f.len() || f[i].is_empty() {
                return None;
            }
            let first = &f[i][..f[i].iter().position(|&x| x == '~').unwrap_or(f[i].len())];
            let parts = split_lines(first, |x| x == '^');
            if c >= parts.len() || parts[c].0 == parts[c].1 {
                return None;
            }
            let s = ls + fr[i].0 + parts[c].0;
            Some((s, s + parts[c].1 - parts[c].0))
        };
        let tag = cs(f[0]);
        match tag.as_str() {
            "PID" => {
                for (i, c, lab) in [(3, 0, MRN), (5, 0, NAME), (5, 1, NAME), (7, 0, DOB), (19, 0, SSN)] {
                    if let Some((s, e)) = comp(i, c) {
                        out.push(span(s, e, lab, "hl7"));
                    }
                }
            }
            "DG1" => {
                for c in [0, 1] {
                    if let Some((s, e)) = comp(3, c) {
                        out.push(span(s, e, COND, "hl7"));
                    }
                }
            }
            "RXE" | "RXO" | "RXA" => {
                let idx = match tag.as_str() {
                    "RXE" => 2,
                    "RXO" => 1,
                    _ => 5,
                };
                for c in [0, 1] {
                    if let Some((s, e)) = comp(idx, c) {
                        out.push(span(s, e, MED, "hl7"));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

// ------------------------------------------------------------------ Nacha / ACH

struct Nacha {
    spans: Vec<MSpan>,
    receivers: usize,
    entries: usize,
    declared: i128,
}

/// Nacha entry-detail ('6') and batch-control ('8') records.
fn nacha(doc: &Doc) -> Nacha {
    let mut spans = Vec::new();
    let mut receivers: HashSet<(String, String)> = HashSet::new();
    let (mut declared, mut run, mut best, mut entries) = (0i128, 0usize, 0usize, 0usize);
    for li in 0..doc.lines.len() {
        let (base, mut ln) = doc.line(li);
        while let Some((&'\r', rest)) = ln.split_last() {
            ln = rest;
        }
        if ln.len() != 94 {
            run = 0;
            continue;
        }
        let tx = cs(&ln[1..3]);
        if ln[0] == '6' && ACH_TX.contains(&tx.as_str()) && all_nd(&ln[3..12], 9) && all_nd(&ln[29..39], 10) {
            let raw = &ln[12..29];
            let (a, b) = strip_range(raw);
            let acct = cs(&raw[a..b]);
            if acct.is_empty() || !acct.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                continue;
            }
            run += 1;
            entries += 1;
            best = best.max(run);
            let a0 = base + 12 + a;
            spans.push(span(base + 3, base + 12, ROUT, "nacha"));
            spans.push(span(a0, a0 + (b - a), ACCT, "nacha"));
            let name = &ln[54..76];
            let (na, nb) = strip_range(name);
            if na < nb {
                let n0 = base + 54 + na;
                spans.push(span(n0, n0 + (nb - na), NAME, "nacha"));
            }
            receivers.insert((cs(&ln[3..12]), acct));
        } else if ln[0] == '8' && all_nd(&ln[4..10], 6) {
            declared = declared.max(py_int(&cs(&ln[4..10])));
        }
    }
    let keep = best >= 1 && (receivers.len() >= 2 || declared != 0);
    Nacha { spans: if keep { spans } else { Vec::new() }, receivers: receivers.len(), entries, declared }
}

// ------------------------------------------------------------------ count layer

fn masked(v: &str) -> bool {
    regex!(r"[*•●Xx#]{2,}|\.\.\.|…").is_match(v) || v.chars().filter(|&c| py_isdigit(c)).count() < 4
}

fn person_key(label: &str, value: &str) -> String {
    let v = py_casefold(py_strip(value));
    if label == NAME {
        let mut toks: Vec<&str> = v.split(|c: char| py_space(c) || ",.*^".contains(c)).filter(|t| !t.is_empty()).collect();
        toks.sort_unstable();
        return format!("n:{}", toks.join(" "));
    }
    let v: String = v.chars().filter(|&c| !(py_space(c) || c == '-')).collect();
    format!("{label}:{v}")
}

struct Rec<'s> {
    key: String,
    key_label: &'static str,
    spans: Vec<&'s MSpan>,
}

/// Group spans into person records (see the Python docstring: lines are the unit).
fn records<'s>(doc: &Doc, spans: &'s [MSpan], window: i64) -> Vec<Rec<'s>> {
    let starts: Vec<usize> = doc.lines.iter().map(|&(s, _)| s).collect();
    let line_of = |pos: usize| -> usize { starts.partition_point(|&s| s <= pos).saturating_sub(1) };
    let mut sorted: Vec<&MSpan> = spans.iter().collect();
    sorted.sort_by_key(|s| s.start);
    let mut by_line: BTreeMap<usize, Vec<&MSpan>> = BTreeMap::new();
    for s in sorted {
        by_line.entry(line_of(s.start)).or_default().push(s);
    }
    let mut recs: Vec<Vec<&MSpan>> = Vec::new();
    let mut last_line: i64 = -1_000_000_000;
    for (&ln, ss) in &by_line {
        let ids: Vec<&str> = KEY_ORDER.iter().copied().filter(|k| ss.iter().any(|s| s.label == *k)).collect();
        let has_cur = !recs.is_empty() && ln as i64 - last_line <= window;
        if has_cur && !ids.iter().any(|k| recs.last().unwrap().iter().any(|s| s.label == *k)) {
            recs.last_mut().unwrap().extend(ss.iter().copied());
        } else if !ids.is_empty() {
            recs.push(ss.clone());
        } else if has_cur {
            recs.last_mut().unwrap().extend(ss.iter().copied());
        } else {
            continue;
        }
        last_line = ln as i64;
    }
    let mut out = Vec::new();
    for r in recs {
        for lab in KEY_ORDER {
            let vals: Vec<&str> = r.iter().filter(|s| s.label == lab).map(|s| doc.sub(s.start, s.end)).collect();
            if !vals.is_empty() {
                let v = if lab == NAME { vals.join(" ") } else { vals[0].to_string() };
                out.push(Rec { key: person_key(lab, &v), key_label: lab, spans: r });
                break;
            }
        }
    }
    out
}

struct Counts {
    records: usize,
    people: usize,
    people_with_fin: usize,
    distinct_accounts: usize,
}

fn count_features(doc: &Doc, spans: &[MSpan]) -> Counts {
    let recs = records(doc, spans, 12);
    let mut people: HashSet<&str> = HashSet::new();
    let mut fin_people: HashSet<&str> = HashSet::new();
    for r in &recs {
        if r.spans.iter().any(|s| ATTRIBUTES.contains(&s.label.as_str()) && s.label != r.key_label) {
            people.insert(&r.key);
        }
        if r.spans.iter().any(|s| FINANCIAL.contains(&s.label.as_str()) && !masked(doc.sub(s.start, s.end))) {
            fin_people.insert(&r.key);
        }
    }
    let accounts: HashSet<String> = spans
        .iter()
        .filter(|s| (s.label == ACCT || s.label == IBAN) && !masked(doc.sub(s.start, s.end)))
        .map(|s| doc.sub(s.start, s.end).chars().filter(|&c| !(py_space(c) || c == '-')).collect())
        .collect();
    Counts { records: recs.len(), people: people.len(), people_with_fin: fin_people.len(), distinct_accounts: accounts.len() }
}

// ------------------------------------------------------------------ stated totals

/// (match start byte, group 1) of every match of `fancy` (with lookarounds), or of `plain` when
/// there is no fancy pattern. `plain` must be `fancy` without its lookarounds: when the
/// superset never matches, the fancy pattern cannot either.
fn matches(plain: &Regex, fancy: Option<&fancy_regex::Regex>, text: &str) -> Vec<(usize, String)> {
    match fancy {
        None => plain.captures_iter(text).map(|c| (c.get(0).unwrap().start(), c[1].to_string())).collect(),
        Some(_) if !plain.is_match(text) => Vec::new(),
        Some(f) => {
            f.captures_iter(text).filter_map(|c| c.ok()).map(|c| (c.get(0).unwrap().start(), c[1].to_string())).collect()
        }
    }
}

/// Largest record total the text itself states (0 if none); only totals within `near` lines of
/// an anchor (offset of a person-record span) count.
fn stated_total(doc: &Doc, visible: usize, anchors: &[usize], near: i64) -> i128 {
    let text = doc.ct.text;
    // newline count before each char index
    let mut nl = Vec::with_capacity(doc.n() + 1);
    let mut k = 0i64;
    nl.push(0);
    for &c in &doc.chars {
        if c == '\n' {
            k += 1;
        }
        nl.push(k);
    }
    let line_at = |pos: usize| nl[pos.min(doc.n())];
    let anchor_lines: Vec<i64> = anchors.iter().map(|&a| line_at(a)).collect();
    let ok = |byte: usize| {
        let ln = line_at(doc.ch(byte));
        anchor_lines.iter().any(|&a| (ln - a).abs() <= near)
    };
    let int = |s: &str| py_int(&s.replace(',', ""));
    // `\b` is Python's word boundary (\w = [\p{L}\p{N}_]), written as lookarounds. Each pattern
    // is paired with its lookaround-free superset; the slow fancy-regex VM runs only when that
    // superset matches somewhere (and is not needed at all without lookarounds).
    let totals: [(&Regex, Option<&fancy_regex::Regex>); 7] = [
        (regex!(r"\((\d[\d,]*) rows?\)"), None),
        (
            regex!(r"(\d[\d,]*) rows? in set"),
            Some(fregex!(r"(?<![\p{L}\p{N}_])(\d[\d,]*) rows? in set(?![\p{L}\p{N}_])")),
        ),
        (regex!(r"\[(\d[\d,]*) rows x \d+ columns\]"), None),
        (regex!(r"\.shape[\s\x1c-\x1f]*\n[\s\x1c-\x1f]*\((\d[\d,]*),[\s\x1c-\x1f]*\d+\)"), None),
        (
            regex!(r"(?i)count[\s\x1c-\x1f]*\n-+[\s\x1c-\x1f]*\n[\s\x1c-\x1f]*(\d[\d,]*)[\s\x1c-\x1f]*\n"),
            Some(fregex!(
                r"(?i)(?<![\p{L}\p{N}_])count[\s\x1c-\x1f]*\n-+[\s\x1c-\x1f]*\n[\s\x1c-\x1f]*(\d[\d,]*)[\s\x1c-\x1f]*\n"
            )),
        ),
        (
            regex!(r"(?i)of[\s\x1c-\x1f]+(\d[\d,]*)[\s\x1c-\x1f]+(?:rows|records|results|entries)"),
            Some(fregex!(
                r"(?i)(?<![\p{L}\p{N}_])of[\s\x1c-\x1f]+(\d[\d,]*)[\s\x1c-\x1f]+(?:rows|records|results|entries)(?![\p{L}\p{N}_])"
            )),
        ),
        (
            regex!(r"(?i)(\d[\d,]*)[\s\x1c-\x1f]+(?:rows|records)[\s\x1c-\x1f]+total"),
            Some(fregex!(
                r"(?i)(?<![\p{L}\p{N}_])(\d[\d,]*)[\s\x1c-\x1f]+(?:rows|records)[\s\x1c-\x1f]+total(?![\p{L}\p{N}_])"
            )),
        ),
    ];
    let mut num: Vec<i128> = Vec::new();
    for (pre, p) in totals {
        num.extend(matches(pre, p, text).into_iter().filter(|(b, _)| ok(*b)).map(|(_, g)| int(&g)));
    }
    let pag_keys = regex!(r#""(?:page|per_page|perPage|limit|offset|page_size|pageSize|next|cursor)"[\s\x1c-\x1f]*:"#);
    if pag_keys.is_match(text) {
        let pt = regex!(r#""(?:total|totalCount|total_count|totalResults)"[\s\x1c-\x1f]*:[\s\x1c-\x1f]*(\d+)"#);
        num.extend(matches(pt, None, text).into_iter().filter(|(b, _)| ok(*b)).map(|(_, g)| int(&g)));
    }
    let more = (
        regex!(r"(?i)(\d[\d,]*)[\s\x1c-\x1f]+more[\s\x1c-\x1f]+(?:rows|lines|records|entries|results)"),
        Some(fregex!(
            r"(?i)(\d[\d,]*)[\s\x1c-\x1f]+more[\s\x1c-\x1f]+(?:rows|lines|records|entries|results)(?![\p{L}\p{N}_])"
        )),
    );
    num.extend(
        matches(more.0, more.1, text)
            .into_iter()
            .filter(|(b, _)| ok(*b))
            .map(|(_, g)| (visible as i128).saturating_add(int(&g))),
    );
    let wc = regex!(r"wc -l [^\n]*\n[\s\x1c-\x1f]*(\d+)[\s\x1c-\x1f]");
    num.extend(matches(wc, None, text).into_iter().filter(|(b, _)| ok(*b)).map(|(_, g)| int(&g) - 1));
    num.into_iter().max().unwrap_or(0)
}

// ------------------------------------------------------------------ user-folder paths
//
// TECH_SPEC edge ruling (owner 2026-11-22 / 2026-11-23): an absolute path into a user's own space
// (home / profile folder, its temp folder, an agent's per-session scratchpad) is a
// CONNECTION_STRING over the whole path; system, shared, repo-relative and project-drive paths
// are not. Only the prefix decides, so a rule states it exactly. A segment may hold single
// spaces ("Jo Ann") only when another separator follows it; the last segment stops at
// whitespace.
//
// Python's pattern is one alternation with a one-char negative lookbehind per alternative. The
// `regex` crate has no lookbehind, so the alternatives are tried in order at each start, each
// after its own lookbehind check: the same leftmost-first result, without a backtracking VM.

const CONN: &str = "SECRET.CONNECTION_STRING";
/// Python `_SEG` (`\s` with Python's whitespace set).
const SEG: &str = r#"[^\\/\s\x1c-\x1f"'<>|*?,;:()\[\]{}`]"#;

fn path_re(sep: &str, root: &str, login: bool) -> String {
    let body = format!(r"(?:{SEG}+(?: {SEG}+)*(?:{sep}))*{SEG}+");
    if login {
        format!(r"{root}(?:{sep}){body}")
    } else {
        format!(r"{root}(?:(?:{sep}){body})?")
    }
}

/// Python `\w` (`[\p{L}\p{N}_]`).
fn py_word(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    static R: OnceLock<Regex> = OnceLock::new();
    let mut b = [0u8; 4];
    R.get_or_init(|| Regex::new(r"^[\p{L}\p{N}_]$").unwrap()).is_match(c.encode_utf8(&mut b))
}

/// `(?<![\w\\/])` before a drive letter.
fn not_after_drive(c: char) -> bool {
    py_word(c) || c == '\\' || c == '/'
}
/// `(?<![\w.~-])` before `/home`, `/Users`.
fn not_after_root(c: char) -> bool {
    py_word(c) || ".~-".contains(c)
}
/// `(?<![\w.~/\\-])` before `~`.
fn not_after_tilde(c: char) -> bool {
    py_word(c) || ".~/\\-".contains(c)
}

/// `(?<![\w.~:/\\-])` before a POSIX absolute path that is not a user path (not inside a URL).
fn not_after_posix(c: char) -> bool {
    py_word(c) || ".~:/\\-".contains(c)
}

/// Chars a negative lookbehind forbids right before the match.
type Forbid = fn(char) -> bool;

/// A Python alternation whose branches each start with a one-char negative lookbehind.
struct PathRe {
    /// All alternatives without their lookbehinds: a superset, used to find candidate starts.
    any: Regex,
    /// (lookbehind, anchored alternative), in Python order.
    alts: Vec<(Forbid, Regex)>,
}

impl PathRe {
    fn new(alts: Vec<(Forbid, String)>) -> Self {
        let any = alts.iter().map(|(_, p)| format!("(?:{p})")).collect::<Vec<_>>().join("|");
        PathRe {
            any: Regex::new(&any).unwrap(),
            alts: alts.into_iter().map(|(f, p)| (f, Regex::new(&format!("^(?:{p})")).unwrap())).collect(),
        }
    }

    /// Python `finditer`: (start, end) BYTE ranges, leftmost-first, non-overlapping.
    fn find_iter(&self, text: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0;
        // A real match at q is also a match of `any` at q, so `any`'s leftmost start is never past it.
        while let Some(m) = self.any.find_at(text, pos) {
            let p = m.start();
            let prev = text[..p].chars().next_back();
            let hit = self.alts.iter().find_map(|(forbid, re)| {
                if prev.is_some_and(forbid) {
                    return None;
                }
                re.find(&text[p..]).map(|m| p + m.end())
            });
            match hit {
                Some(end) => {
                    out.push((p, end));
                    pos = end;
                }
                None => pos = p + text[p..].chars().next().map_or(1, char::len_utf8),
            }
        }
        out
    }
}

fn user_path_re() -> &'static PathRe {
    static R: OnceLock<PathRe> = OnceLock::new();
    R.get_or_init(|| {
        let mut alts: Vec<(Forbid, String)> = Vec::new();
        // JSON-escaped first: there a single backslash is an escape
        for sep in [r"\\\\|/", r"\\|/"] {
            let drive = format!(r"[A-Za-z]:(?:{sep})");
            alts.push((not_after_drive, path_re(sep, &format!("{drive}[Uu]sers"), true)));
            alts.push((
                not_after_drive,
                path_re(sep, &format!("{drive}(?:claude-tmp|agent-tmp|tmp)(?:{sep})claude"), false),
            ));
        }
        alts.push((not_after_root, path_re("/", "/(?:home|Users)", true)));
        alts.push((not_after_tilde, path_re("/", "~", true)));
        PathRe::new(alts)
    })
}

/// Python `_PLAIN_PATH`: any drive-rooted path, or a POSIX absolute path of two or more segments.
fn plain_path_re() -> &'static PathRe {
    static R: OnceLock<PathRe> = OnceLock::new();
    R.get_or_init(|| {
        let mut alts: Vec<(Forbid, String)> = Vec::new();
        for sep in [r"\\\\|/", r"\\|/"] {
            alts.push((not_after_drive, path_re(sep, "[A-Za-z]:", true)));
        }
        alts.push((not_after_posix, path_re("/", &format!("/{SEG}+"), true)));
        PathRe::new(alts)
    })
}

/// Python `user_path_spans`: every user-folder path, a trailing full stop trimmed, as a
/// `SECRET.CONNECTION_STRING` span with source `user_path` (char offsets).
pub fn user_path_spans(text: &str) -> Vec<MSpan> {
    let ct = CharText::new(text);
    user_path_re()
        .find_iter(text)
        .into_iter()
        .map(|(p, end)| {
            let mut e = end;
            while e > p && text.as_bytes()[e - 1] == b'.' {
                e -= 1;
            }
            span(ct.char_at(p), ct.char_at(e), CONN, "user_path")
        })
        .collect()
}

/// Python `plain_path_ranges`: absolute paths that are not user-folder paths (char ranges; none
/// overlaps a [`user_path_spans`] span). Project / data-drive, system and shared paths are not
/// sensitive (owner 2026-11-23).
pub fn plain_path_ranges(text: &str) -> Vec<(usize, usize)> {
    let users = user_path_spans(text);
    let ct = CharText::new(text);
    plain_path_re()
        .find_iter(text)
        .into_iter()
        .map(|(a, b)| (ct.char_at(a), ct.char_at(b)))
        .filter(|&(a, b)| !users.iter().any(|u| a < u.end && u.start < b))
        .collect()
}

/// Python `path_fragments`: indices of model `SECRET.CONNECTION_STRING` spans lying wholly inside
/// a non-user absolute path (the caller drops them before the policy decides).
pub fn path_fragments(text: &str, kept: &[MSpan]) -> Vec<usize> {
    if !kept.iter().any(|s| s.label == CONN) {
        return Vec::new();
    }
    let ranges = plain_path_ranges(text);
    (0..kept.len())
        .filter(|&i| kept[i].label == CONN && ranges.iter().any(|&(a, b)| a <= kept[i].start && kept[i].end <= b))
        .collect()
}

// Names in public content (TECH_SPEC edge ruling 2026-11-13; owner confirmed 2026-11-25 for anyone's
// name, not only public figures): a name standing alone in a search result, byline or citation is not
// a span; next to another identifier it is. Applied to web-reading tools only, where the content is
// public by construction.
const WEB_TOOLS: [&str; 2] = ["WebSearch", "WebFetch"];
const WEB_TOOL_SUFFIXES: [&str; 5] = ["__get_page_text", "__read_page", "__web_search", "__web_fetch", "__fetch"];
/// Chars between a name and an identifier that still make one record.
const NEAR_IDENTIFIER: usize = 80;

/// Python `is_web_tool`: the agent tool reads public web content.
pub fn is_web_tool(tool: Option<&str>) -> bool {
    tool.is_some_and(|t| !t.is_empty() && (WEB_TOOLS.contains(&t) || WEB_TOOL_SUFFIXES.iter().any(|s| t.ends_with(s))))
}

/// Python `lone_public_names`: indices of `PII.PERSON_NAME` spans in web-tool output with no other
/// PII / PHI / FIN span within [`NEAR_IDENTIFIER`] chars (the caller drops them before the policy decides).
pub fn lone_public_names(kept: &[MSpan], tool: Option<&str>) -> Vec<usize> {
    if !is_web_tool(tool) {
        return Vec::new();
    }
    let ids: Vec<&MSpan> = kept
        .iter()
        .filter(|s| s.label != "PII.PERSON_NAME" && matches!(s.label.split('.').next(), Some("PII" | "PHI" | "FIN")))
        .collect();
    (0..kept.len())
        .filter(|&i| {
            let s = &kept[i];
            s.label == "PII.PERSON_NAME"
                && !ids.iter().any(|d| d.start < s.end + NEAR_IDENTIFIER && s.start < d.end + NEAR_IDENTIFIER)
        })
        .collect()
}

// ------------------------------------------------------------------ entry point

fn severity(d: &str) -> u8 {
    match d {
        "block" => 2,
        "redact" => 1,
        _ => 0,
    }
}

fn clamp_i64(v: i128) -> i64 {
    v.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Escalate a model verdict with structural spans and explicit counts (Python `apply_evidence`
/// with the default bulk threshold). `kept` are the model spans (char offsets); `rule_spans`
/// are only those structural spans that overlap no model span.
pub fn apply_evidence(text: &str, kept: &[MSpan], categories: &[String], decision: &str, reasons: &[String]) -> Evidence {
    let bulk = BULK_PERSON_RECORDS;
    let doc = Doc::new(text);
    // structural_spans
    let n = nacha(&doc);
    let mut found = n.spans;
    found.extend(x12_spans(&doc));
    found.extend(hl7_spans(&doc));
    found.extend(json_spans(&doc));
    found.extend(table_spans(&doc));
    found.extend(kv_record_spans(&doc));
    found.extend(sql_spans(&doc));
    let receivers = n.receivers as i128;
    let ach_people =
        if n.entries as i128 >= n.declared { receivers } else { receivers.max(n.declared) };
    let mut feats = Map::new();
    feats.insert("ach_receivers".into(), Value::from(n.receivers as i64));
    feats.insert("ach_declared_entries".into(), Value::from(clamp_i64(n.declared)));
    feats.insert("ach_people".into(), Value::from(clamp_i64(ach_people)));

    // A user-folder path span absorbs the model spans wholly inside it (fragments of the path):
    // the path is one span by the ruling and its redaction covers them.
    let paths = user_path_spans(text);
    let (absorbed, kept): (Vec<MSpan>, Vec<MSpan>) =
        kept.iter().cloned().partition(|m| paths.iter().any(|p| p.start <= m.start && m.end <= p.end));
    let kept = &kept[..];
    found.extend(paths);
    found.sort_by_key(|s| (s.start, Reverse(s.end)));
    let overlaps = |a: &MSpan, b: &MSpan| a.start < b.end && b.start < a.end;
    let mut rule_spans: Vec<MSpan> = Vec::new();
    let mut seen: HashSet<(usize, usize)> = HashSet::new();
    for s in found {
        if s.end <= s.start || seen.contains(&(s.start, s.end)) || kept.iter().any(|m| overlaps(&s, m)) {
            continue;
        }
        if rule_spans.iter().any(|r| overlaps(&s, r)) {
            continue;
        }
        seen.insert((s.start, s.end));
        rule_spans.push(s);
    }
    let mut allspans: Vec<MSpan> = kept.to_vec();
    allspans.extend(rule_spans.iter().cloned());
    let cf = count_features(&doc, &allspans);
    feats.insert("records".into(), Value::from(cf.records as i64));
    feats.insert("people".into(), Value::from(cf.people as i64));
    feats.insert("people_with_fin".into(), Value::from(cf.people_with_fin as i64));
    feats.insert("distinct_accounts".into(), Value::from(cf.distinct_accounts as i64));

    let mut new_reasons: Vec<String> = Vec::new();
    if cf.people >= bulk && !reasons.iter().any(|r| r == "bulk person records") {
        new_reasons.push(format!("bulk person records ({} people, counted)", cf.people));
    }
    // distinct accounts are a feature only: the policy counts people
    if cf.people_with_fin >= bulk {
        new_reasons.push(format!("bulk financial records ({} people with account data)", cf.people_with_fin));
    }
    if ach_people >= bulk as i128 {
        new_reasons.push(format!("bulk ACH entries ({ach_people} receivers)"));
    }
    // only real truncation counts: the output states more records than it shows
    let anchors: Vec<usize> = allspans
        .iter()
        .filter(|s| ATTRIBUTES.contains(&s.label.as_str()) || KEY_ORDER.contains(&s.label.as_str()))
        .map(|s| s.start)
        .collect();
    let total = stated_total(&doc, cf.records, &anchors, 40);
    let hidden = (total - cf.records as i128).max(0);
    feats.insert("stated_total".into(), Value::from(clamp_i64(total)));
    feats.insert("hidden_records".into(), Value::from(clamp_i64(hidden)));
    let people = cf.people as i128;
    if cf.people >= 1 && hidden != 0 && people < bulk as i128 && bulk as i128 <= people + hidden {
        new_reasons.push(format!("bulk person records (stated total {total}, {hidden} not shown)"));
    }
    let has = |set: &[&str]| allspans.iter().any(|s| set.contains(&s.label.as_str()));
    if !rule_spans.is_empty()
        && has(&PHI_FACTS)
        && has(&PHI_IDENTIFIERS)
        && !reasons.iter().any(|r| r == "health facts linked to an identifiable person")
    {
        new_reasons.push("health facts linked to an identifiable person (structural)".into());
    }
    let (d2, r2) = decide(&allspans, categories);
    let mut best = decision.to_string();
    let mut out_reasons: Vec<String> = reasons.to_vec();
    if severity(&d2) > severity(&best) {
        best = d2;
        if decision == "allow" {
            out_reasons = r2;
        } else {
            let add: Vec<String> = r2.into_iter().filter(|r| !out_reasons.contains(r)).collect();
            out_reasons.extend(add);
        }
    }
    if !new_reasons.is_empty() {
        best = "block".into();
        let add: Vec<String> = new_reasons.into_iter().filter(|r| !out_reasons.contains(r)).collect();
        out_reasons.extend(add);
    }
    if best == "block" {
        out_reasons.retain(|r| !r.starts_with("isolated "));
    }
    Evidence { decision: best, reasons: out_reasons, features: Value::Object(feats), rule_spans, absorbed }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(start: usize, end: usize, label: &str) -> MSpan {
        MSpan { start, end, label: label.into(), score: 1.0, source: None }
    }

    fn texts(text: &str, ev: &Evidence) -> Vec<(String, String)> {
        let ct = CharText::new(text);
        ev.rule_spans.iter().map(|s| (ct.slice(s.start, s.end).to_string(), s.label.clone())).collect()
    }

    #[test]
    fn delimited_table_links_person_key_to_diagnosis() {
        let text = "patient_id,diagnosis_code,visit_note\nQZ-1001,J45.909,ok\nQZ-1002,E11.9,fine\n";
        let ev = apply_evidence(text, &[], &[], "allow", &[]);
        assert_eq!(
            texts(text, &ev),
            vec![
                ("QZ-1001".into(), MRN.into()),
                ("J45.909".into(), COND.into()),
                ("QZ-1002".into(), MRN.into()),
                ("E11.9".into(), COND.into()),
            ]
        );
        assert_eq!(ev.decision, "block");
        assert!(ev.reasons.contains(&"health facts linked to an identifiable person".to_string()));
        assert!(ev.reasons.contains(&"health facts linked to an identifiable person (structural)".to_string()));
        assert!(ev.rule_spans.iter().all(|s| s.source.as_deref() == Some("table")));
    }

    #[test]
    fn char_offsets_survive_multibyte_text() {
        let text = "Ünïcödé — notes ✓\nmember_id | rx_name\nMB-77 | Fakeprofen 20mg\n";
        let ev = apply_evidence(text, &[], &[], "allow", &[]);
        assert_eq!(
            texts(text, &ev),
            vec![("MB-77".into(), MRN.into()), ("Fakeprofen 20mg".into(), MED.into())]
        );
        // offsets are chars: the span start equals the char position of the value
        let byte = text.find("MB-77").unwrap();
        assert_eq!(ev.rule_spans[0].start, text[..byte].chars().count());
        assert_ne!(ev.rule_spans[0].start, byte);
    }

    #[test]
    fn model_span_suppresses_overlapping_rule_span() {
        let text = "patient_id,diagnosis_code\nQZ-1001,J45.909\n";
        let kept = vec![sp(26, 33, MRN)];
        let ev = apply_evidence(text, &kept, &["phi".into()], "redact", &["isolated phi values".into()]);
        assert_eq!(texts(text, &ev), vec![("J45.909".into(), COND.into())]);
        assert_eq!(ev.decision, "block");
        assert!(!ev.reasons.iter().any(|r| r.starts_with("isolated ")));
    }

    #[test]
    fn hl7_and_x12_segments() {
        let text = "MSH|^~\\&|FAKE\rPID|1||XX123^^^H||Doe^Jane||19800101\rDG1|1||Z99.1^Fake dx\r";
        let ev = apply_evidence(text, &[], &[], "allow", &[]);
        let got = texts(text, &ev);
        assert!(got.contains(&("XX123".into(), MRN.into())));
        assert!(got.contains(&("Doe".into(), NAME.into())));
        assert!(got.contains(&("Jane".into(), NAME.into())));
        assert!(got.contains(&("19800101".into(), DOB.into())));
        assert!(got.contains(&("Z99.1".into(), COND.into())));
        assert!(got.contains(&("Fake dx".into(), COND.into())));

        let x12 = "ST*837*0001~NM1*IL*1*ROE*RICHARD****MI*FAKE00001~DMG*D8*19700101*M~HI*ABK:R51*ABF:Z00.0~";
        let ev = apply_evidence(x12, &[], &[], "allow", &[]);
        assert_eq!(
            texts(x12, &ev),
            vec![
                ("ROE".into(), NAME.into()),
                ("RICHARD".into(), NAME.into()),
                ("FAKE00001".into(), PLAN.into()),
                ("19700101".into(), DOB.into()),
                ("R51".into(), COND.into()),
                ("Z00.0".into(), COND.into()),
            ]
        );
    }

    #[test]
    fn fhir_condition_references_patient() {
        let text = r#"{"resourceType":"Condition","subject":{"reference":"Patient/fake-42"},"code":{"coding":[{"code":"Q00.0","display":"Made-up condition"}]}}"#;
        let ev = apply_evidence(text, &[], &[], "allow", &[]);
        assert_eq!(
            texts(text, &ev),
            vec![
                ("fake-42".into(), MRN.into()),
                ("Q00.0".into(), COND.into()),
                ("Made-up condition".into(), COND.into()),
            ]
        );
    }

    #[test]
    fn nacha_counts_receivers() {
        let mut lines = vec![];
        for i in 0..6 {
            let mut l = format!("622{:09}{:<17}{:010}{:<15}{:<22}  0{:015}", 123456780 + i, format!("ACCT{i}9999"), 1000 + i, "", format!("FAKE PERSON {i}"), i);
            l.truncate(94);
            while l.len() < 94 {
                l.push(' ');
            }
            lines.push(l);
        }
        let text = lines.join("\n");
        let ev = apply_evidence(&text, &[], &[], "allow", &[]);
        assert_eq!(ev.features["ach_receivers"], 6);
        assert_eq!(ev.features["ach_people"], 6);
        assert_eq!(ev.decision, "block");
        assert!(ev.reasons.iter().any(|r| r == "bulk ACH entries (6 receivers)"));
        assert_eq!(ev.rule_spans.iter().filter(|s| s.label == NAME).count(), 6);
    }

    #[test]
    fn stated_total_needs_an_anchor_and_escalates_truncated_preview() {
        let text = "name | email\nAda Fake | ada@example.invalid\nBob Fake | bob@example.invalid\n(2,318 rows)\n";
        let kept = vec![sp(13, 21, NAME), sp(24, 43, "PII.EMAIL"), sp(44, 52, NAME), sp(55, 74, "PII.EMAIL")];
        let ev = apply_evidence(text, &kept, &["pii".into()], "redact", &["isolated pii values".into()]);
        assert_eq!(ev.features["stated_total"], 2318);
        assert_eq!(ev.features["hidden_records"], 2316);
        assert_eq!(ev.decision, "block");
        assert!(ev.reasons.iter().any(|r| r == "bulk person records (stated total 2318, 2316 not shown)"));
        // without person spans nothing anchors the footer
        let ev = apply_evidence(text, &[], &[], "allow", &[]);
        assert_eq!(ev.features["stated_total"], 0);
        assert_eq!(ev.decision, "allow");
        let keys: Vec<&String> = ev.features.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            [
                "ach_receivers", "ach_declared_entries", "ach_people", "records", "people", "people_with_fin",
                "distinct_accounts", "stated_total", "hidden_records"
            ]
        );
    }

    // every login here is made up
    const USER_PATHS: [&str; 10] = [
        r"C:\Users\dev\repos\api\src\app.py",
        r"C:\Users\JANEDO~1\AppData\Local\Temp\tmp1a2b3c4d\build",
        "c:/Users/dev/repos/api/README.md",
        "/home/runner/.cache/pip/http-v2/a/b",
        "/Users/sam/code/web/package.json",
        "/home/alex",
        "~/.claude/projects/C--work-billing/0f1e2d3c.jsonl",
        "~/work/api/main.go",
        r"E:\claude-tmp\claude\0123456789abcdef\0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b\scratchpad",
        r"D:\agent-tmp\claude\0123456789abcdef\run\scratchpad\notes.md",
    ];
    const NOT_USER_PATHS: [&str; 12] = [
        r"D:\work\api\src\app.py",
        "/mnt/data/api/src/app.py",
        "/opt/src/web/index.ts",
        "src/app.py",
        "tests/test_app.py",
        ".git/objects/ab/cdef",
        r"C:\Program Files\Git\bin\git.exe",
        "/var/lib/jenkins/workspace/pipeline@tmp",
        "/nix/store/abc-python3/bin/python",
        "https://example.com/home/index.html",
        "https://example.com/Users/42",
        "node_modules/.pnpm/vite@5.0.0/node_modules",
    ];

    fn path_texts(text: &str) -> Vec<String> {
        let ct = CharText::new(text);
        user_path_spans(text).iter().map(|s| ct.slice(s.start, s.end).to_string()).collect()
    }

    #[test]
    fn user_paths_are_spanned_whole() {
        for p in USER_PATHS {
            for text in [
                p.to_string(),
                format!("error in {p}: line 3"),
                format!("see {p}."),
                format!("'{p}'"),
                format!("({p})"),
                format!("{p}\nnext line"),
                format!("é {p} ü"), // multibyte context: char offsets
            ] {
                assert_eq!(path_texts(&text), [p], "{text}");
            }
        }
    }

    #[test]
    fn system_repo_and_project_drive_paths_are_not_spanned() {
        for p in NOT_USER_PATHS {
            assert!(path_texts(&format!("open {p} now")).is_empty(), "{p}");
        }
    }

    #[test]
    fn user_path_lookbehinds_and_trailing_stops() {
        // a drive letter glued to a word or a separator is not a drive
        assert!(path_texts(r"xC:\Users\dev\a").is_empty());
        assert!(path_texts(r"\C:\Users\dev\a").is_empty());
        // /home inside a longer path, or after ~ . -, is not a root
        assert!(path_texts("/srv/home/dev/a").is_empty());
        assert!(path_texts("x.~/home/dev").is_empty());
        assert!(path_texts("a~/x").is_empty() && path_texts("/~/x").is_empty());
        // a root alone is not a user path, but the scratch root is
        assert!(path_texts("cd /home/ now").is_empty());
        assert_eq!(path_texts(r"E:\claude-tmp\claude here"), [r"E:\claude-tmp\claude"]);
        // trailing full stops trimmed, the next path still found
        assert_eq!(path_texts("/home/dev/a...\n~/b."), ["/home/dev/a", "~/b"]);
        // spaces inside a segment are allowed while another separator follows (as in Python)
        assert_eq!(path_texts("/home/dev/a... and ~/b."), ["/home/dev/a... and ~/b"]);
        // a failed candidate does not hide a later one
        assert_eq!(path_texts(r"x/home/dev C:\Users\dev\b"), [r"C:\Users\dev\b"]);
    }

    fn plain_texts(text: &str) -> Vec<String> {
        let ct = CharText::new(text);
        plain_path_ranges(text).iter().map(|&(a, b)| ct.slice(a, b).to_string()).collect()
    }

    #[test]
    fn plain_paths_exclude_user_paths_urls_and_relative_paths() {
        let text = "wrote D:\\work\\api\\src\\app.py and /opt/src/web/index.ts and /home/dev/x.py \
                    and C:\\Users\\dev\\a.txt and https://example.com/a/b and ./src/app.py";
        assert_eq!(plain_texts(text), [r"D:\work\api\src\app.py", "/opt/src/web/index.ts"]);
        let json = r#"{"file_path": "D:\\work\\api\\app.py", "cwd": "/srv"}"#;
        assert_eq!(plain_texts(json), [r"D:\\work\\api\\app.py"]);
        assert_eq!(plain_texts("é D:\\w\\a ü"), ["D:\\w\\a"]);
    }

    #[test]
    fn path_fragments_drop_only_conn_spans_inside_plain_paths() {
        let text = r"Edit D:\work\.claude\worktrees\feat-x\src\app.py and DATABASE_URL=postgres://app:pw@db:5432/app";
        let frag_s = text.find("worktrees").unwrap();
        let frag = sp(frag_s, frag_s + "worktrees\\feat-x".len(), CONN);
        let url_s = text.find("postgres").unwrap();
        let url = sp(url_s, text.len(), CONN);
        let name = sp(frag_s, frag_s + 9, NAME);
        assert_eq!(path_fragments(text, &[frag.clone(), url.clone(), name.clone()]), [0]);
        // a user path is absorbed by apply_evidence, never dropped here
        let t2 = r"Read C:\Users\dev\repos\api\app.py";
        let s2 = t2.find("repos").unwrap();
        assert!(path_fragments(t2, &[sp(s2, s2 + 9, CONN)]).is_empty());
        // a span reaching past the path stays
        let t3 = r"dsn=D:\data\app.db;Password=hunter22x";
        assert!(path_fragments(t3, &[sp(4, t3.len(), CONN)]).is_empty());
    }

    #[test]
    fn web_tools_are_recognised() {
        assert!(is_web_tool(Some("WebSearch")) && is_web_tool(Some("WebFetch")));
        assert!(is_web_tool(Some("mcp__Claude_Browser__get_page_text")) && is_web_tool(Some("mcp__claude-in-chrome__read_page")));
        assert!(!is_web_tool(Some("Bash")) && !is_web_tool(None) && !is_web_tool(Some("")) && !is_web_tool(Some("Read")));
    }

    #[test]
    fn lone_names_are_dropped_only_in_web_output_and_away_from_identifiers() {
        // made-up values
        let text = format!("Contact: Ada Fakename, ada@example.invalid\n\n{}\nBy Bo Example", "x".repeat(200));
        let at = |v: &str, label: &str| {
            let s = text.find(v).unwrap();
            sp(s, s + v.len(), label)
        };
        let kept = [at("Ada Fakename", NAME), at("ada@example.invalid", "PII.EMAIL"), at("Bo Example", NAME)];
        assert_eq!(lone_public_names(&kept, Some("WebFetch")), [2]);
        assert!(lone_public_names(&kept, Some("Bash")).is_empty());
        assert!(lone_public_names(&kept, None).is_empty());
        // a secret is not an identifier of a person: the name next to it is still lone
        let t2 = "Bo Example token ghp_x";
        let k2 = [sp(0, 10, NAME), sp(17, 22, "SECRET.ACCESS_TOKEN")];
        assert_eq!(lone_public_names(&k2, Some("WebSearch")), [0]);
        assert_eq!(t2.len(), 22);
    }

    #[test]
    fn user_path_span_label_and_source() {
        let s = user_path_spans("x /home/dev/a.py y");
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].label.as_str(), s[0].score, s[0].source.as_deref()), (CONN, 1.0, Some("user_path")));
    }

    #[test]
    fn json_escaped_user_path_stops_at_escapes() {
        let p = r"C:\Users\dev\repos\api\out.log";
        let text = serde_json::json!({"content": format!("wrote {p}\nok"), "path": p}).to_string();
        let esc = serde_json::to_string(p).unwrap();
        let esc = &esc[1..esc.len() - 1];
        assert_eq!(path_texts(&text), [esc, esc]);
    }

    #[test]
    fn login_with_a_space_and_several_paths() {
        let p = r"C:\Users\Jo Ann\repos\api\app.py";
        assert_eq!(path_texts(&format!("{p} was edited")), [p]);
        let text = "M src/app.py\nM /home/dev/svc/src/app.py\n?? D:\\work\\svc\\x.py\n?? /Users/dev/svc/y.py";
        assert_eq!(path_texts(text), ["/home/dev/svc/src/app.py", "/Users/dev/svc/y.py"]);
    }

    #[test]
    fn user_path_escalates_allow_and_project_drive_stays_allowed() {
        let ev = apply_evidence("Reading /home/dev/notes/todo.md", &[], &[], "allow", &[]);
        assert_eq!(ev.decision, "redact");
        let got: Vec<_> = ev.rule_spans.iter().map(|s| (s.label.as_str(), s.source.as_deref())).collect();
        assert_eq!(got, [(CONN, Some("user_path"))]);
        let ev = apply_evidence(r"Reading D:\work\api\src\app.py and src/app.py", &[], &[], "allow", &[]);
        assert_eq!(ev.decision, "allow");
        assert!(ev.rule_spans.is_empty() && ev.absorbed.is_empty());
    }

    #[test]
    fn user_path_absorbs_fragments_but_never_a_span_reaching_outside() {
        let text = r"Reading C:\Users\dev\repos\api\app.py now";
        let start = text.find("C:").unwrap();
        let end = start + r"C:\Users\dev\repos\api\app.py".len();
        let frag = MSpan { start: text.find("repos").unwrap(), end, label: CONN.into(), score: 0.9, source: None };
        let ev = apply_evidence(text, std::slice::from_ref(&frag), &["secret".into()], "redact", &["isolated secret values".into()]);
        let got: Vec<_> = ev.rule_spans.iter().map(|s| (s.start, s.end)).collect();
        assert_eq!(got, [(start, end)]);
        assert_eq!(ev.absorbed, [frag]);

        let text = "token=/home/dev/x.txt";
        let model = sp(0, text.len(), "SECRET.API_KEY");
        let ev = apply_evidence(text, &[model], &["secret".into()], "redact", &["isolated secret values".into()]);
        assert!(ev.absorbed.is_empty() && ev.rule_spans.is_empty());
    }

    #[test]
    fn python_string_helpers() {
        assert_eq!(py_dumps("a\"é\u{1F600}\x01", true), "\"a\\\"\\u00e9\\ud83d\\ude00\\u0001\"");
        assert_eq!(py_dumps("a\"é", false), "\"a\\\"é\"");
        assert_eq!(py_int("１２٣"), 123);
        assert!(py_space('\x1f') && !py_space('x'));
        assert_eq!(norm_header(" `Visits.Patient ID` "), "patient_id");
        assert!(masked("****1234") && masked("12") && !masked("12345"));
        assert_eq!(person_key(NAME, " Fake, Ada "), "n:ada fake");
        let j = json_loads(&"{\"a\": 1, \"b\": NaN, \"a\": -0}".chars().collect::<Vec<_>>()).unwrap();
        assert!(matches!(j.get("a"), Some(J::Int(s)) if s == "0"));
        assert!(json_loads(&"[1,]".chars().collect::<Vec<_>>()).is_none());
    }

    /// Fixture parity with the Python reference (`BELAY_PARITY_DIR/evidence.jsonl`, generated by
    /// the model repo's private tooling). Skipped when the variable is unset.
    #[test]
    fn parity_with_python_fixtures() {
        let Ok(dir) = std::env::var("BELAY_PARITY_DIR") else {
            eprintln!("BELAY_PARITY_DIR unset: evidence parity skipped");
            return;
        };
        let path = std::path::Path::new(&dir).join("evidence.jsonl");
        let data = std::fs::read_to_string(&path).expect("read evidence.jsonl");
        let (mut total, mut ok) = (0usize, 0usize);
        let mut bad: Vec<String> = Vec::new();
        for line in data.lines().filter(|l| !l.trim().is_empty()) {
            let f: Value = serde_json::from_str(line).expect("fixture json");
            total += 1;
            let id = f["id"].as_str().unwrap_or("?").to_string();
            let text = f["text"].as_str().unwrap();
            let strs = |v: &Value| -> Vec<String> {
                v.as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect()
            };
            let kept: Vec<MSpan> = f["kept"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| MSpan {
                    start: s["start"].as_u64().unwrap() as usize,
                    end: s["end"].as_u64().unwrap() as usize,
                    label: s["label"].as_str().unwrap().into(),
                    score: s["score"].as_f64().unwrap_or(1.0),
                    source: None,
                })
                .collect();
            let ev = apply_evidence(text, &kept, &strs(&f["categories"]), f["decision"].as_str().unwrap(), &strs(&f["reasons"]));
            let want = &f["out"];
            let want_spans: Vec<(u64, u64, String, String)> = want["rule_spans"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| {
                    (
                        s["start"].as_u64().unwrap(),
                        s["end"].as_u64().unwrap(),
                        s["label"].as_str().unwrap().to_string(),
                        s["source"].as_str().unwrap().to_string(),
                    )
                })
                .collect();
            let got_spans: Vec<(u64, u64, String, String)> = ev
                .rule_spans
                .iter()
                .map(|s| (s.start as u64, s.end as u64, s.label.clone(), s.source.clone().unwrap_or_default()))
                .collect();
            let mut diffs = Vec::new();
            if ev.decision != want["decision"].as_str().unwrap() {
                diffs.push(format!("decision {} != {}", ev.decision, want["decision"]));
            }
            if ev.reasons != strs(&want["reasons"]) {
                diffs.push(format!("reasons {:?} != {}", ev.reasons, want["reasons"]));
            }
            let (fg, fw) = (serde_json::to_string(&ev.features).unwrap(), serde_json::to_string(&want["features"]).unwrap());
            if fg != fw {
                diffs.push(format!("features {fg} != {fw}"));
            }
            if got_spans != want_spans {
                let first = got_spans.iter().zip(&want_spans).position(|(a, b)| a != b).unwrap_or(got_spans.len().min(want_spans.len()));
                diffs.push(format!(
                    "rule_spans len {} vs {}; first diff at {first}: got {:?} want {:?}",
                    got_spans.len(),
                    want_spans.len(),
                    got_spans.get(first),
                    want_spans.get(first)
                ));
            }
            let key = |s: &Value| (s["start"].as_u64().unwrap(), s["end"].as_u64().unwrap(), s["label"].as_str().unwrap().to_string());
            let want_abs: Vec<_> = want["absorbed"].as_array().map(|a| a.iter().map(key).collect()).unwrap_or_default();
            let got_abs: Vec<_> = ev.absorbed.iter().map(|s| (s.start as u64, s.end as u64, s.label.clone())).collect();
            if got_abs != want_abs {
                diffs.push(format!("absorbed {got_abs:?} != {want_abs:?}"));
            }
            let pairs = |v: &Value| -> Vec<(u64, u64)> {
                v.as_array().map(|a| a.iter().map(|p| (p[0].as_u64().unwrap(), p[1].as_u64().unwrap())).collect()).unwrap_or_default()
            };
            let got_pp: Vec<(u64, u64)> = plain_path_ranges(text).iter().map(|&(a, b)| (a as u64, b as u64)).collect();
            if got_pp != pairs(&want["plain_paths"]) {
                diffs.push(format!("plain_paths {got_pp:?} != {}", want["plain_paths"]));
            }
            let got_pf: Vec<u64> = path_fragments(text, &kept).into_iter().map(|i| i as u64).collect();
            let want_pf: Vec<u64> =
                want["path_fragments"].as_array().map(|a| a.iter().map(|i| i.as_u64().unwrap()).collect()).unwrap_or_default();
            if got_pf != want_pf {
                diffs.push(format!("path_fragments {got_pf:?} != {want_pf:?}"));
            }
            let tool = f["tool"].as_str();
            let got_ln: Vec<u64> = lone_public_names(&kept, tool).into_iter().map(|i| i as u64).collect();
            let want_ln: Vec<u64> =
                want["lone_names"].as_array().map(|a| a.iter().map(|i| i.as_u64().unwrap()).collect()).unwrap_or_default();
            if got_ln != want_ln {
                diffs.push(format!("lone_names ({tool:?}) {got_ln:?} != {want_ln:?}"));
            }
            if want["is_web_tool"].as_bool() != Some(is_web_tool(tool)) {
                diffs.push(format!("is_web_tool({tool:?}) != {}", want["is_web_tool"]));
            }
            if diffs.is_empty() {
                ok += 1;
            } else if bad.len() < 15 {
                bad.push(format!("{id}: {}", diffs.join(" | ")));
            }
        }
        eprintln!("evidence parity: {ok}/{total} fixtures match");
        for b in &bad {
            eprintln!("  MISMATCH {b}");
        }
        assert!(total > 0, "no fixtures in {}", path.display());
        assert_eq!(ok, total, "evidence parity mismatches");
    }
}
