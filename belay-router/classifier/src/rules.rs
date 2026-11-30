//! Stage 0 deterministic detectors (TECH_SPEC §4) behind the [`Classifier`]
//! trait.
//!
//! Pattern provenance: the provider-key, PEM and `KEY=VALUE` families extend
//! `daemon/src/observe/secrets.rs` and `daemon/src/ai/redact.rs`; the
//! financial/PII detectors add checksum validation (Luhn, IBAN mod-97, ABA)
//! so a regex hit is only reported when it is structurally a real value.
//!
//! Every rule hit has score 1.0 and source [`SpanSource::Rule`]; in a
//! [`crate::Cascade`] it can never be downgraded by the model.

use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;
use std::time::Instant;

use regex::Regex;

use crate::labels::{self, Category};
use crate::normalize::Normalized;
use crate::validators;
use crate::{
    zero_categories, ClassifyError, ClassifyRequest, Classifier, Decision, Profile, Span,
    SpanSource, Verdict,
};

/// Content above this size is refused with [`ClassifyError::TooLarge`] (the
/// router then applies its fail-closed policy).
pub const MAX_CONTENT_BYTES: usize = 64 * 1024 * 1024;

/// Bounds for the "decode obvious base64 blobs" pass.
const B64_MAX_BLOB: usize = 64 * 1024;
const B64_MAX_BLOBS: usize = 64;

#[derive(Debug, Default, Clone)]
pub struct RuleClassifier {
    _priv: (),
}

impl RuleClassifier {
    pub fn new() -> RuleClassifier {
        // Force regex compilation up front so the first request doesn't pay it.
        let _ = patterns();
        RuleClassifier { _priv: () }
    }

    pub fn model_id() -> String {
        format!("rules@{}", env!("CARGO_PKG_VERSION"))
    }
}

/// Which capture group is the sensitive value (0 = whole match).
struct Pat {
    label: &'static str,
    re: Regex,
    group: usize,
}

fn p(label: &'static str, re: &str, group: usize) -> Pat {
    Pat { label, re: Regex::new(re).expect("rule regex"), group }
}

struct Patterns {
    pem: Regex,
    /// High-confidence provider formats (also run on decoded base64 blobs).
    provider: Vec<Pat>,
    conn_string: Regex,
    keyword_value: Regex,
    dotted_ref: Regex,
    card: Regex,
    cvv: Regex,
    iban: Regex,
    ssn: Regex,
    routing: Regex,
    bank_account: Regex,
    email: Regex,
    base64_blob: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        pem: Regex::new(
            r"(?s)-----BEGIN ([A-Z0-9 ]{1,40})-----.*?(?:-----END [A-Z0-9 ]{1,40}-----|\z)",
        )
        .unwrap(),
        provider: vec![
            // Anthropic (api03 / admin01 / oat01 ...).
            p(labels::SECRET_API_KEY, r"\bsk-ant-[a-z]{2,8}\d{0,3}-[A-Za-z0-9_\-]{32,}", 0),
            // OpenAI project / service-account / admin keys, then legacy forms.
            p(labels::SECRET_API_KEY, r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}", 0),
            p(labels::SECRET_API_KEY, r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b", 0),
            p(labels::SECRET_API_KEY, r"\bsk-[A-Za-z0-9]{32,}\b", 0),
            // GitHub / GitLab / npm / PyPI / Hugging Face tokens.
            p(labels::SECRET_ACCESS_TOKEN, r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b", 0),
            p(labels::SECRET_ACCESS_TOKEN, r"\bgithub_pat_[A-Za-z0-9_]{60,}\b", 0),
            p(labels::SECRET_ACCESS_TOKEN, r"\bglpat-[A-Za-z0-9_\-]{20,}\b", 0),
            p(labels::SECRET_ACCESS_TOKEN, r"\bnpm_[A-Za-z0-9]{36}\b", 0),
            p(labels::SECRET_ACCESS_TOKEN, r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}", 0),
            p(labels::SECRET_ACCESS_TOKEN, r"\bhf_[A-Za-z0-9]{34,}\b", 0),
            // Slack bot/user tokens and incoming webhooks.
            p(labels::SECRET_ACCESS_TOKEN, r"\bxox[baprse]-[A-Za-z0-9-]{10,}", 0),
            p(
                labels::SECRET_ACCESS_TOKEN,
                r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}",
                0,
            ),
            // JWTs (header.payload.signature, both JSON parts base64url `{"`).
            p(
                labels::SECRET_ACCESS_TOKEN,
                r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
                0,
            ),
            // Authorization: Bearer <token>
            p(
                labels::SECRET_ACCESS_TOKEN,
                r"(?i)\bauthorization[\x22']?\s*[:=]\s*[\x22']?bearer\s+([A-Za-z0-9._~+/\-]{20,}=*)",
                1,
            ),
            // AWS access key id and secret access key.
            p(labels::SECRET_CLOUD_CREDENTIAL, r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b", 0),
            p(
                labels::SECRET_CLOUD_CREDENTIAL,
                r"(?i)aws_?secret_?access_?key[\x22']?\s*[=:]\s*[\x22']?([A-Za-z0-9/+=]{40})\b",
                1,
            ),
            // Azure storage account key; Google API key.
            p(labels::SECRET_CLOUD_CREDENTIAL, r"AccountKey=([A-Za-z0-9+/]{40,}={0,2})", 1),
            p(labels::SECRET_API_KEY, r"\bAIza[0-9A-Za-z_\-]{35}\b", 0),
            // Stripe, SendGrid, Twilio.
            p(labels::SECRET_API_KEY, r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b", 0),
            p(labels::SECRET_API_KEY, r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b", 0),
            p(labels::SECRET_API_KEY, r"\bSK[0-9a-f]{32}\b", 0),
        ],
        // scheme://user:PASSWORD@host
        conn_string: Regex::new(
            r#"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s:/@"'<>]{1,64}:([^\s:@/"'<>]{1,128})@[^\s/"'<>]+"#,
        )
        .unwrap(),
        // KEY = VALUE where KEY is secret-shaped (redact.rs SECRET_KEY_MARKERS
        // + common compound names). Group 1 = key, group 2 = value.
        keyword_value: Regex::new(
            r#"(?i)\b([A-Za-z0-9_.\-]*(?:password|passwd|passphrase|pwd|secret|api[_\-]?key|apikey|token|private[_\-]?key|credentials?))["']?\s*(?:=|:=|=>|:)\s*["']?([^\s"'`,;()\[\]{}<>]{8,256})"#,
        )
        .unwrap(),
        dotted_ref: Regex::new(r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$").unwrap(),
        card: Regex::new(r"\b(?:\d[ \-]?){12,18}\d\b").unwrap(),
        cvv: Regex::new(
            r#"(?i)\b(?:cvv2?|cvc2?|csc|card security code)["']?\s*[:=]\s*["']?(\d{3,4})\b"#,
        )
        .unwrap(),
        iban: Regex::new(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b").unwrap(),
        ssn: Regex::new(r"\b(\d{3})-(\d{2})-(\d{4})\b").unwrap(),
        routing: Regex::new(
            r#"(?i)\b(?:routing|aba|rtn)(?:[ _\-]?(?:number|num|no\.?|#))?["']?\s*[:=#]?\s*["']?(\d{9})\b"#,
        )
        .unwrap(),
        bank_account: Regex::new(
            r#"(?i)\b(?:bank[ _\-]?)?(?:account|acct)[ _\-]?(?:number|num|no\.?|#)["']?\s*[:=#]?\s*["']?(\d{6,17})\b"#,
        )
        .unwrap(),
        email: Regex::new(r"\b[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}\b")
            .unwrap(),
        base64_blob: Regex::new(r"[A-Za-z0-9+/]{40,}={0,2}").unwrap(),
    })
}

/// Candidate hit in NORMALIZED coordinates, before overlap resolution.
struct Hit {
    start: usize,
    end: usize,
    label: &'static str,
}

fn priority(label: &str) -> u8 {
    match labels::category_of(label) {
        Some(Category::Secret) => 3,
        Some(Category::Financial) => 2,
        Some(_) => 1,
        None => 0,
    }
}

fn email_is_benign(email: &str) -> bool {
    let lower = email.to_ascii_lowercase();
    let (local, domain) = lower.split_once('@').unwrap_or(("", ""));
    if matches!(local, "git" | "noreply" | "no-reply" | "donotreply" | "do-not-reply") {
        return true;
    }
    const SAFE_DOMAINS: &[&str] = &[
        "example.com",
        "example.org",
        "example.net",
        "users.noreply.github.com",
        "localhost",
    ];
    if SAFE_DOMAINS.iter().any(|d| domain == *d || domain.ends_with(&format!(".{d}"))) {
        return true;
    }
    // RFC 2606 / 6761 reserved TLDs, and file-name-like matches (`icon@2x.png`).
    let tld = domain.rsplit('.').next().unwrap_or("");
    matches!(tld, "test" | "example" | "invalid" | "localhost" | "png" | "jpg" | "svg" | "gif")
}

/// A `KEY=VALUE` value is reported only when it looks like a credential rather
/// than code: not a placeholder, not a dotted identifier, mixed character
/// classes, and reasonably high entropy.
fn keyword_value_is_secret(value: &str, dotted_ref: &Regex) -> bool {
    if validators::is_known_placeholder(value) || dotted_ref.is_match(value) {
        return false;
    }
    if value.starts_with('$') || value.starts_with('%') || value.contains("::") {
        return false; // $VAR, %VAR%, Rust paths
    }
    let lower = value.chars().any(|c| c.is_ascii_lowercase());
    let upper = value.chars().any(|c| c.is_ascii_uppercase());
    let digit = value.chars().any(|c| c.is_ascii_digit());
    let symbol = value.chars().any(|c| !c.is_ascii_alphanumeric());
    let classes = [lower, upper, digit, symbol].iter().filter(|b| **b).count();
    classes >= 2 && validators::shannon_entropy(value) >= 2.5
}

fn keyword_label(key: &str) -> &'static str {
    let k = key.to_ascii_lowercase();
    if k.contains("pass") || k.contains("pwd") {
        labels::SECRET_PASSWORD
    } else if k.contains("private") {
        labels::SECRET_PRIVATE_KEY
    } else if k.contains("token") {
        labels::SECRET_ACCESS_TOKEN
    } else {
        labels::SECRET_API_KEY
    }
}

fn card_iin_plausible(digits: &str) -> bool {
    let two: u32 = digits[..2].parse().unwrap_or(0);
    let four: u32 = digits[..4].parse().unwrap_or(0);
    let three: u32 = digits[..3].parse().unwrap_or(0);
    digits.starts_with('4')
        || (51..=55).contains(&two)
        || (2221..=2720).contains(&four)
        || two == 34
        || two == 37
        || four == 6011
        || two == 65
        || (644..=649).contains(&three)
        || two == 35
        || two == 36
        || two == 38
        || (300..=305).contains(&three)
        || two == 62
}

fn detect(text: &str, hits: &mut Vec<Hit>) {
    let p = patterns();

    for c in p.pem.captures_iter(text) {
        let label = c.get(1).map(|m| m.as_str()).unwrap_or("");
        if validators::pem_label_is_private(label) {
            let m = c.get(0).unwrap();
            hits.push(Hit { start: m.start(), end: m.end(), label: labels::SECRET_PRIVATE_KEY });
        }
    }

    detect_provider(text, 0, hits);

    for c in p.conn_string.captures_iter(text) {
        let pw = c.get(1).unwrap();
        if !validators::is_known_placeholder(pw.as_str()) && !pw.as_str().starts_with('*') {
            hits.push(Hit { start: pw.start(), end: pw.end(), label: labels::SECRET_CONNECTION_STRING });
        }
    }

    for c in p.keyword_value.captures_iter(text) {
        let key = c.get(1).unwrap().as_str();
        let v = c.get(2).unwrap();
        if keyword_value_is_secret(v.as_str(), &p.dotted_ref) {
            hits.push(Hit { start: v.start(), end: v.end(), label: keyword_label(key) });
        }
    }

    for m in p.card.find_iter(text) {
        let s = m.as_str();
        let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
        let has_sep = digits.len() != s.len();
        // Bare digit runs must be a real PAN length and not part of a decimal.
        let bare_ok = has_sep || matches!(digits.len(), 15 | 16);
        let before = text[..m.start()].chars().next_back();
        let after = text[m.end()..].chars().next();
        let in_number = before == Some('.') || after == Some('.');
        if bare_ok
            && !in_number
            && card_iin_plausible(&digits)
            && validators::luhn_valid(&digits)
            && !validators::is_public_test_card(&digits)
            && !digits.chars().all(|c| c == digits.as_bytes()[0] as char)
        {
            hits.push(Hit { start: m.start(), end: m.end(), label: labels::FIN_CARD_NUMBER });
        }
    }

    for c in p.cvv.captures_iter(text) {
        let v = c.get(1).unwrap();
        hits.push(Hit { start: v.start(), end: v.end(), label: labels::FIN_CARD_SECURITY_CODE });
    }

    for m in p.iban.find_iter(text) {
        if validators::iban_valid(m.as_str()) {
            hits.push(Hit { start: m.start(), end: m.end(), label: labels::FIN_IBAN });
        }
    }

    for c in p.ssn.captures_iter(text) {
        let (a, g, s) = (&c[1], &c[2], &c[3]);
        if validators::ssn_plausible(a, g, s) {
            let m = c.get(0).unwrap();
            hits.push(Hit { start: m.start(), end: m.end(), label: labels::PII_NATIONAL_ID });
        }
    }

    for c in p.routing.captures_iter(text) {
        let v = c.get(1).unwrap();
        if validators::aba_routing_valid(v.as_str()) {
            hits.push(Hit { start: v.start(), end: v.end(), label: labels::FIN_ROUTING_NUMBER });
        }
    }

    for c in p.bank_account.captures_iter(text) {
        let v = c.get(1).unwrap();
        hits.push(Hit { start: v.start(), end: v.end(), label: labels::FIN_BANK_ACCOUNT });
    }

    for m in p.email.find_iter(text) {
        if !email_is_benign(m.as_str()) {
            hits.push(Hit { start: m.start(), end: m.end(), label: labels::PII_EMAIL });
        }
    }

    // Bounded decode of obvious base64 blobs: a whole blob whose decoded text
    // carries a high-confidence secret is reported under that secret's label.
    for m in p.base64_blob.find_iter(text).take(B64_MAX_BLOBS) {
        if m.len() > B64_MAX_BLOB {
            continue;
        }
        let Some(decoded) = validators::base64_decode(m.as_str()) else { continue };
        let Ok(decoded) = std::str::from_utf8(&decoded) else { continue };
        let mut inner = Vec::new();
        for c in p.pem.captures_iter(decoded) {
            if validators::pem_label_is_private(c.get(1).map(|m| m.as_str()).unwrap_or("")) {
                inner.push(Hit { start: 0, end: 0, label: labels::SECRET_PRIVATE_KEY });
            }
        }
        detect_provider(decoded, 0, &mut inner);
        if let Some(best) = inner.iter().max_by_key(|h| priority(h.label)) {
            hits.push(Hit { start: m.start(), end: m.end(), label: best.label });
        }
    }
}

fn detect_provider(text: &str, offset: usize, hits: &mut Vec<Hit>) {
    for pat in &patterns().provider {
        for c in pat.re.captures_iter(text) {
            let Some(m) = c.get(pat.group) else { continue };
            if validators::is_known_placeholder(m.as_str()) {
                continue;
            }
            hits.push(Hit { start: offset + m.start(), end: offset + m.end(), label: pat.label });
        }
    }
}

/// Keep a non-overlapping subset: higher-priority category first, then the
/// longer span, then the earlier one.
fn resolve_overlaps(mut hits: Vec<Hit>) -> Vec<Hit> {
    hits.sort_by(|a, b| {
        priority(b.label)
            .cmp(&priority(a.label))
            .then((b.end - b.start).cmp(&(a.end - a.start)))
            .then(a.start.cmp(&b.start))
    });
    let mut kept: BTreeMap<usize, Hit> = BTreeMap::new();
    for h in hits {
        if h.start >= h.end {
            continue;
        }
        let prev_overlaps = kept.range(..h.end).next_back().is_some_and(|(_, k)| k.end > h.start);
        if !prev_overlaps {
            kept.insert(h.start, h);
        }
    }
    kept.into_values().collect()
}

impl Classifier for RuleClassifier {
    fn classify(&self, req: &ClassifyRequest) -> Result<Verdict, ClassifyError> {
        let t0 = Instant::now();
        if req.content.len() > MAX_CONTENT_BYTES {
            return Err(ClassifyError::TooLarge { len: req.content.len(), max: MAX_CONTENT_BYTES });
        }
        let norm = Normalized::new(req.content);
        let mut hits = Vec::new();
        detect(norm.text(), &mut hits);
        let hits = resolve_overlaps(hits);

        let mut spans: Vec<Span> = Vec::with_capacity(hits.len());
        for h in hits {
            let (start, end) = norm.to_original(h.start, h.end);
            if start >= end {
                continue;
            }
            // Mapping can make adjacent spans touch the same original char.
            if spans.last().is_some_and(|l| start < l.end) {
                continue;
            }
            spans.push(Span { start, end, label: h.label.to_string(), score: 1.0, source: SpanSource::Rule });
        }

        Ok(apply_policy(req, spans, t0))
    }
}

/// TECH_SPEC §4.2 decision table, rule-only edition.
fn apply_policy(req: &ClassifyRequest, spans: Vec<Span>, t0: Instant) -> Verdict {
    let mut categories = zero_categories();
    for s in &spans {
        if let Some(c) = labels::category_of(&s.label) {
            categories[c.index()].1 = 1.0;
        }
    }

    let distinct = |label: &str| -> usize {
        spans
            .iter()
            .filter(|s| s.label == label)
            .map(|s| {
                req.content[s.start..s.end]
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .collect::<String>()
            })
            .collect::<HashSet<_>>()
            .len()
    };
    let count = |label: &str| spans.iter().filter(|s| s.label == label).count();

    let mut block_reasons: Vec<String> = Vec::new();
    if count(labels::SECRET_PRIVATE_KEY) > 0 {
        block_reasons.push("private key material".into());
    }
    let cards = distinct(labels::FIN_CARD_NUMBER);
    if cards >= 3 {
        block_reasons.push(format!("{cards} payment card numbers"));
    } else if cards >= 1 && count(labels::FIN_CARD_SECURITY_CODE) >= 1 {
        block_reasons.push("card number with security code".into());
    }
    let ids = distinct(labels::PII_NATIONAL_ID);
    if ids >= 5 {
        categories[Category::CustomerData.index()].1 = 1.0;
        block_reasons.push(format!("customer data ({ids} national IDs)"));
    }
    if req.profile == Profile::Strict {
        let strict_hits = spans
            .iter()
            .filter(|s| {
                s.label == labels::PII_NATIONAL_ID
                    || labels::category_of(&s.label) == Some(Category::Financial)
            })
            .count();
        if strict_hits > 0 && block_reasons.is_empty() {
            block_reasons.push("financial or national-ID data under the strict profile".into());
        }
    }

    let (decision, reasons) = if !block_reasons.is_empty() {
        (Decision::Block, block_reasons)
    } else if !spans.is_empty() {
        // "isolated sensitive values (SECRET.API_KEY x2, PII.EMAIL x1)"
        let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
        for s in &spans {
            *tally.entry(s.label.as_str()).or_default() += 1;
        }
        let parts: Vec<String> = tally.iter().map(|(l, n)| format!("{l} x{n}")).collect();
        (Decision::Redact, vec![format!("isolated sensitive values ({})", parts.join(", "))])
    } else {
        (Decision::Allow, Vec::new())
    };

    Verdict {
        decision,
        confidence: 1.0,
        categories,
        spans,
        reasons,
        model: RuleClassifier::model_id(),
        latency_ms: t0.elapsed().as_millis().min(u32::MAX as u128) as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Kind;

    fn classify_with(content: &str, profile: Profile) -> Verdict {
        RuleClassifier::new()
            .classify(&ClassifyRequest {
                content,
                kind: Kind::ToolOutput,
                path: None,
                tool: None,
                agent: "test",
                session: "s",
                profile,
            })
            .unwrap()
    }

    fn classify(content: &str) -> Verdict {
        classify_with(content, Profile::Balanced)
    }

    fn labels_of(v: &Verdict) -> Vec<&str> {
        v.spans.iter().map(|s| s.label.as_str()).collect()
    }

    fn text_of<'a>(content: &'a str, v: &Verdict) -> Vec<&'a str> {
        v.spans.iter().map(|s| &content[s.start..s.end]).collect()
    }

    // Synthetic values only: none of these are live credentials. They are
    // split with `concat!` so Belay's own content scan of this source does not
    // flag them; the compiled strings are unchanged.
    const AWS_ID: &str = concat!("AKIA", "Z3MXQ7RTY2VBN4PL");
    const GH: &str = concat!("ghp_", "R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo");
    const ANT: &str =
        concat!("sk-ant-", "api03-Q2hlY2tfdGhpc19pc19ub3RfYV9yZWFsX2tleV9qdXN0X3Rlc3RpbmdfQUJDREVGRw-AAAA");

    #[test]
    fn benign_code_is_allowed() {
        let src = "fn main() {\n    let token = lexer.next_token();\n    println!(\"{}\", 1699999999999);\n}\n";
        let v = classify(src);
        assert_eq!(v.decision, Decision::Allow, "{:?}", v.spans);
        assert!(v.spans.is_empty());
    }

    #[test]
    fn provider_keys_are_redacted_with_exact_offsets() {
        let s = format!("AWS_ACCESS_KEY_ID={AWS_ID}\nexport GITHUB_TOKEN={GH}\nkey: {ANT}\n");
        let v = classify(&s);
        assert_eq!(v.decision, Decision::Redact);
        assert_eq!(text_of(&s, &v), vec![AWS_ID, GH, ANT]);
        assert_eq!(
            labels_of(&v),
            vec![labels::SECRET_CLOUD_CREDENTIAL, labels::SECRET_ACCESS_TOKEN, labels::SECRET_API_KEY]
        );
        assert_eq!(v.category(Category::Secret), 1.0);
        assert!(v.model.starts_with("rules@"));
    }

    #[test]
    fn documented_example_keys_are_safe() {
        let v = classify(concat!("aws_access_key_id = AKIA", "IOSFODNN7EXAMPLE"));
        assert_eq!(v.decision, Decision::Allow);
    }

    #[test]
    fn pem_private_key_blocks() {
        let s = concat!(
            "-----BEGIN OPENSSH PRI",
            "VATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        );
        let v = classify(s);
        assert_eq!(v.decision, Decision::Block);
        assert_eq!(v.reasons, vec!["private key material"]);
        assert_eq!(v.spans[0].start, 0);
    }

    #[test]
    fn pem_certificate_is_not_a_secret() {
        let s = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIU\n-----END CERTIFICATE-----";
        assert_eq!(classify(s).decision, Decision::Allow);
    }

    #[test]
    fn base64_wrapped_private_key_is_caught() {
        // base64 of a PEM "RSA PRIVATE KEY" header line plus "MIIEpAIBAAKCAQEA\n"
        let blob = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBCg==";
        let s = format!("data:\n  id_rsa: {blob}\n");
        let v = classify(&s);
        assert_eq!(v.decision, Decision::Block, "{:?}", v);
        assert_eq!(text_of(&s, &v), vec![blob]);
    }

    #[test]
    fn luhn_valid_card_is_redacted_test_card_is_not() {
        let v = classify("card: 4539 1488 0343 6467");
        assert_eq!(labels_of(&v), vec![labels::FIN_CARD_NUMBER]);
        assert_eq!(v.decision, Decision::Redact);
        assert_eq!(classify("card: 4242 4242 4242 4242").decision, Decision::Allow);
        assert_eq!(classify("card: 4539 1488 0343 6468").decision, Decision::Allow);
    }

    #[test]
    fn three_cards_or_card_plus_cvv_blocks() {
        let three = "4539148803436467\n5425233430109903\n374245455400126\n";
        let v = classify(three);
        assert_eq!(v.decision, Decision::Block, "{:?}", v.spans);
        let with_cvv = "pan=4539148803436467 cvv: 123";
        assert_eq!(classify(with_cvv).decision, Decision::Block);
    }

    #[test]
    fn iban_mod97() {
        let v = classify("Pay to GB82 WEST 1234 5698 7654 32 today");
        assert_eq!(labels_of(&v), vec![labels::FIN_IBAN]);
        assert_eq!(classify("Pay to GB82 WEST 1234 5698 7654 33").decision, Decision::Allow);
    }

    #[test]
    fn routing_number_needs_keyword_and_checksum() {
        let v = classify("routing number: 121000358");
        assert_eq!(labels_of(&v), vec![labels::FIN_ROUTING_NUMBER]);
        assert_eq!(classify("order id 121000358").decision, Decision::Allow);
    }

    #[test]
    fn ssn_shape_and_bulk_block() {
        let v = classify("ssn 536-22-1945");
        assert_eq!(labels_of(&v), vec![labels::PII_NATIONAL_ID]);
        assert_eq!(classify("ssn 666-22-1945").decision, Decision::Allow);
        let bulk = "536-22-1945\n537-23-1946\n538-24-1947\n539-25-1948\n540-26-1949\n";
        let v = classify(bulk);
        assert_eq!(v.decision, Decision::Block);
        assert_eq!(v.category(Category::CustomerData), 1.0);
    }

    #[test]
    fn strict_profile_escalates_financial() {
        let v = classify_with("card: 4539 1488 0343 6467", Profile::Strict);
        assert_eq!(v.decision, Decision::Block);
    }

    #[test]
    fn email_with_safelist() {
        let v = classify("contact jane.doe@acme-corp.io or git@github.com:o/r.git or a@example.com");
        assert_eq!(labels_of(&v), vec![labels::PII_EMAIL]);
    }

    #[test]
    fn keyword_value_filters_code_references() {
        assert_eq!(classify("password = os.environ.DB_PASSWORD").decision, Decision::Allow);
        assert_eq!(classify("password: ${DB_PASSWORD}").decision, Decision::Allow);
        assert_eq!(classify("password: changeme").decision, Decision::Allow);
        let v = classify("DB_PASSWORD=Tr0ub4dor&3xyz");
        assert_eq!(labels_of(&v), vec![labels::SECRET_PASSWORD]);
        assert_eq!(text_of("DB_PASSWORD=Tr0ub4dor&3xyz", &v), vec!["Tr0ub4dor&3xyz"]);
    }

    #[test]
    fn connection_string_password_only() {
        let s = "DATABASE_URL=postgres://app:S3cr3t-P4ss@db.internal:5432/app";
        let v = classify(s);
        assert_eq!(text_of(s, &v), vec!["S3cr3t-P4ss"]);
        assert_eq!(classify("postgres://app:${PW}@db/app").decision, Decision::Allow);
    }

    #[test]
    fn zero_width_obfuscation_is_defeated_and_span_covers_original() {
        let s = format!("key {}\u{200B}{}", &AWS_ID[..4], &AWS_ID[4..]);
        let v = classify(&s);
        assert_eq!(v.decision, Decision::Redact);
        assert_eq!(&s[v.spans[0].start..v.spans[0].end], &s[4..]);
    }

    #[test]
    fn spans_sorted_non_overlapping_on_char_boundaries() {
        let s = format!("é {GH} ü jane@acme-corp.io {AWS_ID} ✓");
        let v = classify(&s);
        for w in v.spans.windows(2) {
            assert!(w[0].end <= w[1].start);
        }
        for sp in &v.spans {
            assert!(s.is_char_boundary(sp.start) && s.is_char_boundary(sp.end));
        }
        assert_eq!(v.spans.len(), 3);
    }

    #[test]
    fn too_large_is_an_error() {
        let big = "a".repeat(MAX_CONTENT_BYTES + 1);
        let r = RuleClassifier::new().classify(&ClassifyRequest {
            content: &big,
            kind: Kind::File,
            path: None,
            tool: None,
            agent: "t",
            session: "s",
            profile: Profile::Balanced,
        });
        assert!(matches!(r, Err(ClassifyError::TooLarge { .. })));
    }
}
