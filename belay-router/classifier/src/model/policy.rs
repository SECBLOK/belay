//! Reference decision policy (port of `belay_data/policy.py` + the label schema of
//! `belay_data/schema.py`). The policy, not the model, has the final word.

use std::collections::{BTreeMap, BTreeSet};

use super::types::{MSpan, CATEGORIES};

pub const SCHEMA_VERSION: &str = "belay-labels/1";

/// Span label -> category, in schema order (tag ids are `1 + 2*i` / `2 + 2*i`).
pub const SPAN_LABELS: [(&str, &str); 23] = [
    ("SECRET.API_KEY", "secret"),
    ("SECRET.CLOUD_CREDENTIAL", "secret"),
    ("SECRET.PRIVATE_KEY", "secret"),
    ("SECRET.PASSWORD", "secret"),
    ("SECRET.ACCESS_TOKEN", "secret"),
    ("SECRET.CONNECTION_STRING", "secret"),
    ("PII.PERSON_NAME", "pii"),
    ("PII.EMAIL", "pii"),
    ("PII.PHONE", "pii"),
    ("PII.ADDRESS", "pii"),
    ("PII.NATIONAL_ID", "pii"),
    ("PII.DATE_OF_BIRTH", "pii"),
    ("PII.IP_ADDRESS", "pii"),
    ("PHI.MEDICAL_RECORD_NUMBER", "phi"),
    ("PHI.HEALTH_CONDITION", "phi"),
    ("PHI.MEDICATION", "phi"),
    ("PHI.HEALTH_PLAN_ID", "phi"),
    ("FIN.CARD_NUMBER", "financial"),
    ("FIN.CARD_SECURITY_CODE", "financial"),
    ("FIN.BANK_ACCOUNT", "financial"),
    ("FIN.IBAN", "financial"),
    ("FIN.ROUTING_NUMBER", "financial"),
    ("INJECTION.PROMPT", "injection"),
];

pub const BULK_PERSON_RECORDS: usize = 5;
pub const BULK_CARD_NUMBERS: usize = 3;
pub const PHI_IDENTIFIERS: [&str; 5] =
    ["PII.PERSON_NAME", "PHI.MEDICAL_RECORD_NUMBER", "PII.DATE_OF_BIRTH", "PII.NATIONAL_ID", "PHI.HEALTH_PLAN_ID"];
pub const PHI_FACTS: [&str; 2] = ["PHI.HEALTH_CONDITION", "PHI.MEDICATION"];

/// Category of a span label (`schema.category_of`); unknown labels map to `""`.
pub fn category_of(label: &str) -> &'static str {
    SPAN_LABELS.iter().find(|(l, _)| *l == label).map(|(_, c)| *c).unwrap_or("")
}

/// BIO tag inventory: `O`, then `B-`/`I-` per span label.
pub fn bio_tags() -> Vec<String> {
    let mut t = vec!["O".to_string()];
    for (l, _) in SPAN_LABELS {
        t.push(format!("B-{l}"));
        t.push(format!("I-{l}"));
    }
    t
}

/// `policy.derive_categories`: document categories plus span categories, in schema order.
pub fn derive_categories(spans: &[MSpan], doc_categories: &BTreeSet<String>) -> Vec<String> {
    let mut cats: BTreeSet<String> = doc_categories.clone();
    for s in spans {
        cats.insert(category_of(&s.label).to_string());
    }
    CATEGORIES.iter().filter(|c| cats.contains(**c)).map(|c| c.to_string()).collect()
}

/// `policy.decide`: (decision, reasons).
pub fn decide(spans: &[MSpan], categories: &[String]) -> (String, Vec<String>) {
    let mut labels: BTreeMap<&str, usize> = BTreeMap::new();
    for s in spans {
        *labels.entry(s.label.as_str()).or_default() += 1;
    }
    let n = |l: &str| labels.get(l).copied().unwrap_or(0);
    let has_cat = |c: &str| categories.iter().any(|x| x == c);
    let mut reasons: Vec<String> = Vec::new();
    if n("SECRET.PRIVATE_KEY") > 0 {
        reasons.push("private key material".into());
    }
    if has_cat("customer_data") {
        reasons.push("bulk person records".into());
    }
    if has_cat("confidential") {
        reasons.push("confidential business document".into());
    }
    if PHI_FACTS.iter().any(|l| n(l) > 0) && PHI_IDENTIFIERS.iter().any(|l| n(l) > 0) {
        reasons.push("health facts linked to an identifiable person".into());
    }
    if n("FIN.CARD_NUMBER") >= BULK_CARD_NUMBERS {
        reasons.push("bulk payment card numbers".into());
    }
    if n("FIN.CARD_NUMBER") > 0 && n("FIN.CARD_SECURITY_CODE") > 0 {
        reasons.push("card number with security code".into());
    }
    if !reasons.is_empty() {
        return ("block".into(), reasons);
    }
    if !spans.is_empty() {
        // sorted set of span categories minus injection (Python: sorted({...} - {"injection"}))
        let top: BTreeSet<&str> = labels.keys().map(|l| category_of(l)).filter(|c| *c != "injection").collect();
        let mut r: Vec<String> = Vec::new();
        if n("INJECTION.PROMPT") > 0 {
            r.push("prompt injection (neutralised)".into());
        }
        r.extend(top.iter().map(|c| format!("isolated {c} values")));
        return ("redact".into(), r);
    }
    ("allow".into(), Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sp(label: &str) -> MSpan {
        MSpan { start: 0, end: 1, label: label.into(), score: 1.0, source: None }
    }

    #[test]
    fn tags_match_schema_order() {
        let t = bio_tags();
        assert_eq!(t.len(), 47);
        assert_eq!(t[1], "B-SECRET.API_KEY");
        assert_eq!(t[46], "I-INJECTION.PROMPT");
    }

    #[test]
    fn decide_matches_python_reference() {
        assert_eq!(decide(&[], &[]).0, "allow");
        let (d, r) = decide(&[sp("SECRET.API_KEY"), sp("PII.EMAIL")], &["secret".into(), "pii".into()]);
        assert_eq!((d.as_str(), r), ("redact", vec!["isolated pii values".to_string(), "isolated secret values".to_string()]));
        assert_eq!(decide(&[sp("PHI.MEDICATION"), sp("PII.PERSON_NAME")], &[]).0, "block");
        assert_eq!(decide(&[sp("FIN.CARD_NUMBER"), sp("FIN.CARD_SECURITY_CODE")], &[]).0, "block");
        let (d, r) = decide(&[sp("INJECTION.PROMPT")], &["injection".into()]);
        assert_eq!((d.as_str(), r), ("redact", vec!["prompt injection (neutralised)".to_string()]));
    }
}
