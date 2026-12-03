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

impl IdentityMatcher {
    /// Byte ranges of every identity match in `text`.
    pub fn matches(&self, text: &str) -> Vec<(usize, usize)> {
        self.pats.iter().flat_map(|(re, _)| re.find_iter(text).flatten().map(|m| (m.start(), m.end())).collect::<Vec<_>>()).collect()
    }
}

/// Whether every letter and digit of `text[start..end]` (and there is one) lies in one of `ranges`.
fn covered(text: &str, start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    let Some(part) = text.get(start..end) else {
        return false;
    };
    let mut any = false;
    for (i, c) in part.char_indices().filter(|(_, c)| c.is_alphanumeric()) {
        let at = start + i;
        if !ranges.iter().any(|(s, e)| *s <= at && at + c.len_utf8() <= *e) {
            return false;
        }
        any = true;
    }
    any
}

/// Characters a plain path below the owner's folder does not hold: with one of these the text
/// is more than a path (a connection string with its file first, a command line, a URL).
const NOT_A_PLAIN_PATH: &[char] = &[';', '=', '?', '@', '|', '&', '"', '\'', '<', '>', '*', ':'];

fn is_sep(c: char) -> bool {
    c == '/' || c == '\\'
}

/// The owner's own folders: their profile folder as the OS names it and as Git Bash and WSL
/// write it. A path below one of them is on this machine by construction and names its owner.
#[derive(Debug, Clone, Default)]
pub struct OwnPaths {
    /// With `/` for every separator and none at the end; the flag says ASCII case is ignored.
    homes: Vec<(String, bool)>,
}

impl OwnPaths {
    /// The profile folder of the account the router runs as (`USERPROFILE` on Windows, `HOME`
    /// elsewhere); none with `BELAY_IDENTITY=off`.
    pub fn resolve() -> OwnPaths {
        let off = std::env::var("BELAY_IDENTITY").is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "none"));
        let home = std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).ok();
        match (off, home) {
            (false, Some(h)) => OwnPaths::of(&h),
            _ => OwnPaths::default(),
        }
    }

    /// For the profile folder `home`. A folder that is a drive or the root is not taken.
    pub fn of(home: &str) -> OwnPaths {
        let parts: Vec<&str> = home.trim().split(is_sep).filter(|p| !p.is_empty()).collect();
        let rooted = home.trim().starts_with(is_sep);
        let drive = parts.first().filter(|p| p.len() == 2 && p.ends_with(':') && p.as_bytes()[0].is_ascii_alphabetic()).copied();
        let mut homes = Vec::new();
        match drive {
            Some(d) if parts.len() >= 2 => {
                let below = parts[1..].join("/");
                let letter = d[..1].to_ascii_lowercase();
                homes.push((format!("{d}/{below}"), true));
                homes.push((format!("/{letter}/{below}"), true));
                homes.push((format!("/mnt/{letter}/{below}"), true));
            }
            None if rooted && !parts.is_empty() => homes.push((format!("/{}", parts.join("/")), false)),
            _ => {}
        }
        OwnPaths { homes }
    }

    pub fn is_empty(&self) -> bool {
        self.homes.is_empty()
    }

    /// Bytes of `text` the folder `home` takes up at its start. A run of separators of either
    /// kind stands for one (`C:\\Users` in JSON, `C:/Users`).
    fn match_at(text: &str, home: &str, ignore_case: bool) -> Option<usize> {
        let mut rest = text;
        for h in home.chars() {
            if h == '/' {
                let n = rest.bytes().take_while(|b| *b == b'/' || *b == b'\\').count();
                if n == 0 {
                    return None;
                }
                rest = &rest[n..];
            } else {
                let c = rest.chars().next()?;
                if c != h && !(ignore_case && c.eq_ignore_ascii_case(&h)) {
                    return None;
                }
                rest = &rest[c.len_utf8()..];
            }
        }
        Some(text.len() - rest.len())
    }

    /// Whether `text[start..end]` is a path in the owner's folder, or a piece of one: the folder
    /// stands in `text` so that the range starts in it (a tagger stops at a space in a folder
    /// name), and what the range holds beyond the folder is a plain path below it.
    ///
    /// Below the folder the path holds no whitespace. The user-path rule lets a folder name
    /// hold single spaces, so its span runs on through the words behind a path up to the last
    /// separator on the line ("..\deploy.cmd with password hunter2 on prod/api"), and it takes
    /// in whatever the tagger found there. Such a span is not the owner's path alone, and a
    /// path with a spaced folder below the owner's cannot be told from it: both stay findings.
    pub fn covers(&self, text: &str, start: usize, end: usize) -> bool {
        if start >= end || text.get(start..end).is_none() {
            return false;
        }
        self.homes.iter().any(|(home, ignore_case)| {
            let from = start.saturating_sub(2 * home.len());
            (from..=start).filter(|i| text.is_char_boundary(*i)).any(|at| {
                let Some(n) = Self::match_at(&text[at..], home, *ignore_case) else {
                    return false;
                };
                let folder_end = at + n;
                // Not the tail of a longer name, not the head of another folder's name.
                let before = text[..at].chars().next_back().is_some_and(char::is_alphanumeric);
                let after = text[folder_end..].chars().next().is_some_and(char::is_alphanumeric);
                if before || after || start > folder_end {
                    return false;
                }
                if end <= folder_end {
                    return true;
                }
                let below = &text[folder_end..end];
                below.starts_with(is_sep) && !below.contains(|c: char| c.is_whitespace() || c.is_control() || NOT_A_PLAIN_PATH.contains(&c))
            })
        })
    }
}

/// Give the owner's own values the source [`crate::SpanSource::Identity`] whoever found them.
///
/// [`identity_spans`] adds the owner's name where the tagger missed it. Where the tagger found
/// it, the value is the owner's all the same, and what a caller may do with an owner's value
/// (restore it into local tool calls, send a prompt that holds nothing else as typed) must not
/// depend on which of the two found it. So a span becomes an identity span when it is
/// * a tagger's `PII.*` span whose every letter and digit is in a match of the owner's name or
///   email, or
/// * a `SECRET.CONNECTION_STRING` span that is a plain path in the owner's folder
///   ([`OwnPaths`]), from the tagger or from the user-path rule of the model's own pipeline
///   (`evidence::user_path_spans`, which is where Windows paths come from).
///
/// The span stays a finding with its label: it is redacted as before. `spans` are those of the
/// model's pipeline; a span of the rule classifier in front of it is never seen here.
pub fn mark_own(text: &str, spans: &mut [crate::Span], names: Option<&IdentityMatcher>, paths: &OwnPaths) {
    use crate::SpanSource::{Identity, Model};
    if names.is_none() && paths.is_empty() {
        return;
    }
    let mut name_hits: Option<Vec<(usize, usize)>> = None;
    for s in spans.iter_mut().filter(|s| s.source != Identity) {
        let own = if s.label == "SECRET.CONNECTION_STRING" {
            paths.covers(text, s.start, s.end)
        } else if s.source == Model && s.label.starts_with("PII.") {
            names.is_some_and(|m| covered(text, s.start, s.end, name_hits.get_or_insert_with(|| m.matches(text))))
        } else {
            false
        };
        if own {
            s.source = crate::SpanSource::Identity;
        }
    }
}

#[cfg(test)]
mod own_tests {
    use super::*;
    use crate::{Span, SpanSource};

    const HOME: &str = r"C:\Users\Jane Doe";

    fn names() -> IdentityMatcher {
        Identity { names: vec!["Jane Doe".into()], first_names: vec!["Jane".into()], emails: vec!["jane.doe@example.com".into()] }
            .matcher()
            .unwrap()
    }

    /// The source `mark_own` gives a span over `value` in `text`, found by `source` as `label`.
    fn marked_as(text: &str, value: &str, label: &str, source: SpanSource) -> SpanSource {
        let start = text.find(value).expect("value in text");
        let mut spans = vec![Span { start, end: start + value.len(), label: label.into(), score: 0.9, source }];
        mark_own(text, &mut spans, Some(&names()), &OwnPaths::of(HOME));
        spans[0].source
    }

    fn name(text: &str, value: &str) -> SpanSource {
        marked_as(text, value, "PII.PERSON_NAME", SpanSource::Model)
    }

    fn path(text: &str, value: &str) -> SpanSource {
        marked_as(text, value, "SECRET.CONNECTION_STRING", SpanSource::Model)
    }

    #[test]
    fn the_owners_name_is_theirs_when_the_model_finds_it() {
        assert_eq!(name("this note was written by Jane Doe last week", "Jane Doe"), SpanSource::Identity);
        assert_eq!(name("ask Jane about the release", "Jane"), SpanSource::Identity);
        assert_eq!(name("the folder is called Jane_Doe", "Jane_Doe"), SpanSource::Identity);
        assert_eq!(name("written by Jane Doe, last week", "Jane Doe,"), SpanSource::Identity);
        assert_eq!(marked_as("mail jane.doe@example.com today", "jane.doe@example.com", "PII.EMAIL", SpanSource::Model), SpanSource::Identity);
    }

    #[test]
    fn another_persons_name_is_not() {
        assert_eq!(name("this note was written by John Roe last week", "John Roe"), SpanSource::Model);
        assert_eq!(name("ask Jane Smith about the release", "Jane Smith"), SpanSource::Model, "a shared first name is not enough");
        assert_eq!(name("Jane Doe and John Roe signed", "Jane Doe and John Roe"), SpanSource::Model);
        assert_eq!(name("ask janet about it", "janet"), SpanSource::Model);
        assert_eq!(marked_as("mail john.roe@example.com", "john.roe@example.com", "PII.EMAIL", SpanSource::Model), SpanSource::Model);
        assert_eq!(name("sign as ...", "..."), SpanSource::Model, "nothing to match is not a match");
    }

    #[test]
    fn only_the_taggers_spans_of_personal_labels_are_looked_at_as_names() {
        assert_eq!(marked_as("by Jane Doe", "Jane Doe", "PII.PERSON_NAME", SpanSource::Rule), SpanSource::Rule);
        assert_eq!(marked_as("password Jane", "Jane", "SECRET.PASSWORD", SpanSource::Model), SpanSource::Model);
    }

    #[test]
    fn a_path_the_pipelines_path_rule_found_is_looked_at_too() {
        let file = r"C:\Users\Jane Doe\.claude\settings.json";
        assert_eq!(marked_as(&format!("open {file}"), file, "SECRET.CONNECTION_STRING", SpanSource::Rule), SpanSource::Identity);
        let other = r"C:\Users\John Roe\.claude\settings.json";
        assert_eq!(marked_as(&format!("open {other}"), other, "SECRET.CONNECTION_STRING", SpanSource::Rule), SpanSource::Rule);
        let more = r"C:\Users\Jane Doe\app.db;Password=hunter2!";
        assert_eq!(marked_as(more, more, "SECRET.CONNECTION_STRING", SpanSource::Rule), SpanSource::Rule);
    }

    #[test]
    fn a_path_in_the_owners_folder_is_theirs() {
        let file = r"C:\Users\Jane Doe\.claude\settings.json";
        assert_eq!(path(&format!("open {file} and check the hooks"), file), SpanSource::Identity);
        assert_eq!(path(&format!("{file}: unchanged\n  hooks already registered"), file), SpanSource::Identity);
        assert_eq!(path(HOME, HOME), SpanSource::Identity);
        // Other spellings of the same folder.
        for file in [
            "C:/Users/Jane Doe/.claude/settings.json",
            r"c:\users\jane doe\AppData\Local\Temp\x.log",
            r"C:\\Users\\Jane Doe\\notes.txt",
            "/c/Users/Jane Doe/.claude/settings.json",
            "/mnt/c/Users/Jane Doe/src/app-old/main.rs",
        ] {
            assert_eq!(path(&format!("open {file}"), file), SpanSource::Identity, "{file}");
        }
        // A tagger stops at the space in the folder's name: the piece is still the owner's folder.
        assert_eq!(path(r"PS C:\Users\Jane Doe> git status", r"C:\Users\Jane"), SpanSource::Identity);
        assert_eq!(path(r"PS C:\Users\Jane Doe> git status", r"Jane Doe"), SpanSource::Identity);
        assert_eq!(path(r"see C:\Users\Jane Doe\notes.txt", r"Doe\notes.txt"), SpanSource::Identity);
    }

    #[test]
    fn other_paths_and_more_than_a_path_are_not() {
        for (text, value) in [
            // Another account whose name starts like the owner's, or goes on after it.
            (r"PS C:\Users\Jane> git status", r"C:\Users\Jane"),
            (r"open C:\Users\Jane\notes.txt", r"C:\Users\Jane\notes.txt"),
            (r"open C:\Users\Jane Doe2\notes.txt", r"C:\Users\Jane Doe2\notes.txt"),
            (r"open C:\Users\John Roe\notes.txt", r"C:\Users\John Roe\notes.txt"),
            (r"open D:\Users\Jane Doe\notes.txt", r"D:\Users\Jane Doe\notes.txt"),
            (r"open XC:\Users\Jane Doe\notes.txt", r"C:\Users\Jane Doe\notes.txt"),
            // Outside the folder.
            (r"open M:\Projects\app\start.ps1", r"M:\Projects\app\start.ps1"),
            (r"open C:\Users\Public\notes.txt", r"C:\Users\Public\notes.txt"),
            // A file in the folder with more behind it.
            (r"Data Source=C:\Users\Jane Doe\app.db;Password=hunter2!", r"C:\Users\Jane Doe\app.db;Password=hunter2!"),
            (r"Data Source=C:\Users\Jane Doe\app.db;Password=hunter2!", r"Data Source=C:\Users\Jane Doe\app.db"),
            ("sqlite:///C:/Users/Jane Doe/app.db?key=abc123", "C:/Users/Jane Doe/app.db?key=abc123"),
            ("C:/Users/Jane Doe/a.txt\npostgres://u:pw@h/db", "C:/Users/Jane Doe/a.txt\npostgres://u:pw@h/db"),
            // The folder's name and something else, not a path below it.
            (r"C:\Users\Jane Doe and postgres u pw", r"C:\Users\Jane Doe and postgres u pw"),
            // The path rule's span runs on through the words behind a path to the last separator
            // on the line, and takes in what the tagger found there.
            (
                r"run C:\Users\Jane Doe\deploy.cmd with password hunter2 on prod/api",
                r"C:\Users\Jane Doe\deploy.cmd with password hunter2 on prod/api",
            ),
            (r"run C:\Users\Jane Doe\tool.exe --token abc123", r"C:\Users\Jane Doe\tool.exe --token abc123"),
            // So a spaced folder below the owner's is not taken either.
            ("open /mnt/c/Users/Jane Doe/src/app (old)/main.rs", "/mnt/c/Users/Jane Doe/src/app (old)/main.rs"),
            ("open C:/Users/Jane Doe/a.txt\tC:/x", "C:/Users/Jane Doe/a.txt\tC:/x"),
        ] {
            assert_eq!(path(text, value), SpanSource::Model, "{value}");
        }
        // A connection string is not looked at as a name, a name not as a path.
        assert_eq!(path("user Jane Doe", "Jane Doe"), SpanSource::Model);
        assert_eq!(name(r"open C:\Users\Jane Doe\notes.txt", r"C:\Users\Jane Doe\notes.txt"), SpanSource::Model);
    }

    #[test]
    fn a_folder_that_is_a_drive_or_the_root_is_not_taken() {
        for home in ["", "/", r"C:\", "C:", "relative/folder"] {
            assert!(OwnPaths::of(home).is_empty(), "{home:?}");
        }
        let unix = OwnPaths::of("/home/jane");
        let at = |text: &str, value: &str| {
            let start = text.find(value).unwrap();
            unix.covers(text, start, start + value.len())
        };
        assert!(at("cat /home/jane/.ssh/config", "/home/jane/.ssh/config"));
        assert!(!at("cat /home/Jane/.ssh/config", "/home/Jane/.ssh/config"), "case counts outside Windows paths");
        assert!(!at("cat /home/janet/.ssh/config", "/home/janet/.ssh/config"));
    }

    #[test]
    fn nothing_is_marked_without_an_identity() {
        let text = r"Jane Doe opened C:\Users\Jane Doe\notes.txt";
        let mut spans = vec![
            Span { start: 0, end: 8, label: "PII.PERSON_NAME".into(), score: 0.9, source: SpanSource::Model },
            Span { start: 16, end: text.len(), label: "SECRET.CONNECTION_STRING".into(), score: 0.9, source: SpanSource::Model },
        ];
        mark_own(text, &mut spans, None, &OwnPaths::default());
        assert!(spans.iter().all(|s| s.source == SpanSource::Model));
        mark_own(text, &mut spans, Some(&names()), &OwnPaths::of(HOME));
        assert!(spans.iter().all(|s| s.source == SpanSource::Identity));
    }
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
