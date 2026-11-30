//! The machine owner's own identity (port of `belay_data/identity.py` in the model repo).
//!
//! Decided 2026-11-19: the owner's own name is sensitive in their own tool output, like any other
//! person's. The tagger finds a spaced full name but never tags the joined forms that paths and
//! identifiers use (`First_Last`, `first-last`) or a first name alone, so [`super::decode::doc_verdict`]
//! adds every match no kept span covers as a span (score 1.0, source `"identity"`).
//!
//! Patterns (same strings as Python, emails matched first so a name inside an address is skipped):
//! * full name: any case, parts joined by up to 3 of whitespace / `_` / `.` / `-`, not inside a
//!   longer ASCII word -> `PII.PERSON_NAME`;
//! * first name: exact case, whole word -> `PII.PERSON_NAME`;
//! * email: whole address, any case -> `PII.EMAIL`.
//!
//! Where the identity comes from ([`Identity::resolve`]):
//! * `BELAY_IDENTITY=off`: none;
//! * any of `BELAY_IDENTITY_NAMES`, `BELAY_IDENTITY_FIRST_NAMES`, `BELAY_IDENTITY_EMAILS` set
//!   (`;`-separated): exactly those;
//! * otherwise detected: the OS account name and `git config --global user.name` when they look
//!   like "First Last" (two or more alphabetic words), the first word of each as a first name, and
//!   `git config --global user.email` (no-reply addresses skipped). A single-word handle is not
//!   taken for a name.

use serde::Deserialize;

use super::types::{CharText, MSpan};

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Identity {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub first_names: Vec<String>,
    #[serde(default)]
    pub emails: Vec<String>,
}

/// Compiled identity patterns, in match order.
#[derive(Debug, Clone)]
pub struct IdentityMatcher {
    pats: Vec<(fancy_regex::Regex, &'static str)>,
}

fn looks_like_full_name(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();
    words.len() >= 2 && words.iter().all(|w| w.chars().all(|c| c.is_alphabetic() || c == '\'' || c == '-'))
}

fn split_list(v: &str) -> Vec<String> {
    v.split(';').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x.eq_ignore_ascii_case(s)) {
        v.push(s.to_string());
    }
}

impl Identity {
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.first_names.is_empty() && self.emails.is_empty()
    }

    /// Detection over already-read values (pure; [`Identity::detect`] supplies them).
    pub fn detect_from(account: Option<&str>, git_name: Option<&str>, git_email: Option<&str>) -> Identity {
        let mut id = Identity::default();
        for n in [account, git_name].into_iter().flatten().map(str::trim) {
            if looks_like_full_name(n) {
                push_unique(&mut id.names, n);
                if let Some(first) = n.split_whitespace().next().filter(|f| f.chars().count() >= 3) {
                    push_unique(&mut id.first_names, first);
                }
            }
        }
        if let Some(e) = git_email.map(str::trim).filter(|e| e.contains('@') && !e.to_ascii_lowercase().contains("noreply")) {
            push_unique(&mut id.emails, e);
        }
        id
    }

    /// Read the OS account name and git's global user name / email.
    pub fn detect() -> Identity {
        let account = std::env::var("USERNAME").or_else(|_| std::env::var("USER")).ok();
        let git = |key: &str| {
            std::process::Command::new("git")
                .args(["config", "--global", key])
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
        };
        Identity::detect_from(account.as_deref(), git("user.name").as_deref(), git("user.email").as_deref())
    }

    /// From explicit `BELAY_IDENTITY*` values (pure; [`Identity::resolve`] reads the environment).
    /// `None` means "nothing explicit: detect".
    pub fn from_vars(off: Option<&str>, names: Option<&str>, first: Option<&str>, emails: Option<&str>) -> Option<Identity> {
        if off.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "none")) {
            return Some(Identity::default());
        }
        if names.is_none() && first.is_none() && emails.is_none() {
            return None;
        }
        Some(Identity {
            names: names.map(split_list).unwrap_or_default(),
            first_names: first.map(split_list).unwrap_or_default(),
            emails: emails.map(split_list).unwrap_or_default(),
        })
    }

    /// Explicit environment first, else detection.
    pub fn resolve() -> Identity {
        let v = |k: &str| std::env::var(k).ok();
        Identity::from_vars(
            v("BELAY_IDENTITY").as_deref(),
            v("BELAY_IDENTITY_NAMES").as_deref(),
            v("BELAY_IDENTITY_FIRST_NAMES").as_deref(),
            v("BELAY_IDENTITY_EMAILS").as_deref(),
        )
        .unwrap_or_else(Identity::detect)
    }

    /// `None` for an empty identity.
    pub fn matcher(&self) -> Option<IdentityMatcher> {
        if self.is_empty() {
            return None;
        }
        let re = |p: String| fancy_regex::Regex::new(&p).expect("identity pattern");
        let mut pats = Vec::new();
        for e in &self.emails {
            pats.push((re(format!(r"(?i)(?<![\w.+-]){}(?![\w-])", regex::escape(e))), "PII.EMAIL"));
        }
        for n in &self.names {
            let parts: Vec<String> = n.split_whitespace().map(regex::escape).collect();
            if !parts.is_empty() {
                pats.push((re(format!(r"(?i)(?<![A-Za-z0-9]){}(?![A-Za-z0-9])", parts.join(r"[\s_.\-]{0,3}"))), "PII.PERSON_NAME"));
            }
        }
        for f in &self.first_names {
            pats.push((re(format!(r"\b{}\b", regex::escape(f))), "PII.PERSON_NAME"));
        }
        Some(IdentityMatcher { pats })
    }
}

fn overlaps(s: usize, e: usize, spans: &[MSpan]) -> bool {
    spans.iter().any(|x| s < x.end && x.start < e)
}

/// Spans for every identity match overlapping neither `existing` nor an earlier match (char offsets).
pub fn identity_spans(t: &CharText, m: &IdentityMatcher, existing: &[MSpan]) -> Vec<MSpan> {
    let mut taken: Vec<MSpan> = existing.to_vec();
    let mut out = Vec::new();
    for (re, label) in &m.pats {
        for hit in re.find_iter(t.text).flatten() {
            let (s, e) = (t.char_at(hit.start()), t.char_at(hit.end()));
            if s < e && !overlaps(s, e, &taken) {
                let span = MSpan { start: s, end: e, label: (*label).into(), score: 1.0, source: Some("identity".into()) };
                taken.push(span.clone());
                out.push(span);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jane() -> IdentityMatcher {
        Identity {
            names: vec!["Jane Doe".into()],
            first_names: vec!["Jane".into()],
            emails: vec!["jane.doe@example.com".into()],
        }
        .matcher()
        .unwrap()
    }

    fn found(text: &str, existing: &[MSpan]) -> Vec<(String, String)> {
        let t = CharText::new(text);
        identity_spans(&t, &jane(), existing).into_iter().map(|s| (t.slice(s.start, s.end).to_string(), s.label)).collect()
    }

    #[test]
    fn variants_match_like_python() {
        // same case as tests/test_identity.py, plus a non-ASCII prefix for char offsets
        let got = found("é cd C:\\Users\\Jane Doe\\x && ls /tmp/Jane_Doe jane-doe Jane; mail jane.doe@example.com", &[]);
        let want = [
            ("jane.doe@example.com", "PII.EMAIL"),
            ("Jane Doe", "PII.PERSON_NAME"),
            ("Jane_Doe", "PII.PERSON_NAME"),
            ("jane-doe", "PII.PERSON_NAME"),
            ("Jane", "PII.PERSON_NAME"),
        ];
        assert_eq!(got, want.map(|(a, b)| (a.to_string(), b.to_string())));
    }

    #[test]
    fn inside_words_and_other_case_first_name_skipped() {
        assert!(found("JaneDoeFactory xJane Doe janet jane", &[]).is_empty());
    }

    #[test]
    fn existing_spans_win() {
        let cs = MSpan { start: 0, end: 26, label: "SECRET.CONNECTION_STRING".into(), score: 0.9, source: None };
        let got = found("postgres://Jane Doe:pw@h/db and Jane Doe", &[cs]);
        assert_eq!(got, vec![("Jane Doe".to_string(), "PII.PERSON_NAME".to_string())]);
    }

    #[test]
    fn detection_takes_full_names_not_handles() {
        let id = Identity::detect_from(Some("Jane Doe"), Some("janedoe42"), Some("jane@example.com"));
        assert_eq!(id.names, vec!["Jane Doe"]);
        assert_eq!(id.first_names, vec!["Jane"]);
        assert_eq!(id.emails, vec!["jane@example.com"]);
        let id = Identity::detect_from(Some("jdoe"), Some("Jane Doe"), Some("1+jdoe@users.noreply.github.com"));
        assert_eq!((id.names.len(), id.emails.len()), (1, 0));
        assert!(Identity::detect_from(Some("jdoe"), None, None).matcher().is_none());
    }

    #[test]
    fn env_vars_override_or_switch_off() {
        assert_eq!(Identity::from_vars(Some("off"), Some("Jane Doe"), None, None), Some(Identity::default()));
        assert_eq!(Identity::from_vars(None, None, None, None), None);
        let id = Identity::from_vars(None, Some("Jane Doe; John Roe"), None, Some("a@b.c")).unwrap();
        assert_eq!(id.names, vec!["Jane Doe", "John Roe"]);
        assert_eq!(id.emails, vec!["a@b.c"]);
    }
}
