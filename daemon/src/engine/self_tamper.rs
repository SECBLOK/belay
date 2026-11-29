//! Compiled-in self-protection backstop.
//!
//! `tamper.agent_config_write` (in `rules/catalog.yaml`) denies *direct* writes
//! to Belay's own artifacts by matching the protected path string in the
//! tool call. Three gaps remain that a catalog rule cannot reliably close:
//!
//!  1. **Indirection** — `git apply <patch>` / `git am` / `patch` modify a
//!     protected file WITHOUT naming it, so no path string is present to match.
//!  2. **Self-disable** — anything expressed only in the YAML can itself be
//!     weakened by editing the YAML.
//!  3. **Anchoring** — the catalog's own Bash coverage for named targets uses
//!     `path_glob_regex` patterns anchored with `$` (correct for a real
//!     Write/Edit `file_path` field, where `$` means "end of the path"), but
//!     those patterns are merged unmodified into the Bash *command* haystack,
//!     where `$` instead means "end of the entire command". Anything trailing
//!     the path mention — a heredoc body, `&& true`, a comment — silently
//!     defeats the match. Found live: `cat > rules/catalog.yaml <<EOF` was
//!     allowed outright, and a script that ran `python3 a_patch_script.py`
//!     (which itself wrote the catalog with an ordinary `pathlib` path join,
//!     no obfuscation) wrote to it with nothing blocking. See
//!     `docs/research/2026-07-26-self-tamper-bash-gap.md`.
//!
//! This module is the un-disableable backstop: it is compiled into the binary
//! and consulted by [`crate::engine::decide::decide`] regardless of the catalog
//! contents. It returns synthetic [`RuleHit`]s that the dev-toolchain allowlist
//! is forbidden to downgrade.

use crate::engine::rules::RuleHit;
use crate::engine::types::{Decision, Severity, ToolCall};
use crate::service::is_self_tamper;
use std::sync::OnceLock;

/// Regex fragment matching a position where a new command word can begin:
/// the start of the string, or immediately after something the shell treats
/// as a command boundary.
///
/// The boundary set is deliberately wider than the obvious `;`/`&`/`|`. A
/// NEWLINE separates commands exactly as `;` does, and it is the most natural
/// way to write a two-line command, so anchoring on punctuation alone left a
/// trivial bypass: `echo hi\ngit apply x.patch` matched nothing. Verified
/// against the shipped rule on 2026-07-27 before this change — it is why the
/// probe cases in `opaque_write_commands_are_ask` and
/// `belay_self_disabling_subcommands_are_denied` exist. Command substitution
/// `$(...)`, backticks, and group/subshell braces are boundaries for the same
/// reason: `echo $(belay unprotect claude-code)` runs the command.
///
/// Quoted text is NOT excluded here — that is handled by requiring a real
/// command word to follow, plus the negative tests that pin mere mentions
/// (`grep -r "belay unprotect" docs/`) as unflagged, since a quote character
/// is not in this set and so cannot open a match.
const CMD_BOUNDARY: &str = r"(?:^|[;&|(){}`\n\r]\s*)";

/// Matches a Bash command that applies opaque external content - at a command
/// boundary (see [`CMD_BOUNDARY`]), with optional `sudo`: `git apply`,
/// `git am`, or `patch`. These can write arbitrary (including protected) files
/// without naming them, so they are surfaced for human review.
fn opaque_write_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r"{CMD_BOUNDARY}(?:sudo\s+)?(?:git\s+(?:apply|am)|patch)\b"
        ))
        .expect("opaque-write regex is valid")
    })
}

/// Matches `rules/catalog.yaml` or `audit.ndjson` mentioned anywhere in a Bash
/// command, on either path separator. Unlike the catalog's own
/// `path_glob_regex` patterns (`$`-anchored — see the module doc's gap 3),
/// this is deliberately unanchored: the mention can be followed by anything,
/// including a heredoc body.
fn protected_relative_path_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"rules[/\\]catalog\.yaml|audit\.ndjson")
            .expect("protected-relative-path regex is valid")
    })
}

/// Matches a Belay binary name (`belay`, `belayd`, or the `.exe` forms) ONLY
/// when it is referenced as a path — preceded by `/` or `\`, as an overwrite
/// target normally is (`/usr/local/bin/belay`, `.\belayd.exe`) — never as a
/// bare word.
///
/// This exclusion is load-bearing, not incidental: `belayd` is this
/// project's own Cargo package name, and `cargo test -p belayd`,
/// `cargo build -p belayd`, `--bin belay`, and similar are constant,
/// completely ordinary commands in THIS repository's own development
/// workflow (used dozens of times over the course of this investigation). A
/// bare-word match on `belay`/`belayd` would turn nearly every build or test
/// invocation in this repo into a false positive. Requiring a preceding path
/// separator excludes all of those (the name follows a space or a flag
/// there, never a slash) while still catching the actual overwrite shape.
///
/// Known residual gap, stated rather than hidden: `cp fake belay` with no
/// separator, relying on an already-correct working directory, is not
/// caught. Closing that generally requires resolving relative paths against
/// a real cwd, which this text-level check does not attempt — see the
/// module doc's gap 3 discussion and `docs/research/2026-07-26-self-tamper-
/// bash-gap.md`.
fn protected_binary_path_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"[/\\](belayd?|belayd?\.exe)(?:[\s'"]|$)"#)
            .expect("protected-binary-path regex is valid")
    })
}

/// True if `cmd` names a Belay binary by path ([`protected_binary_path_re`]),
/// leaving out a path that is an existing local DIRECTORY: a checkout of this
/// project is a folder named `belay` (`cd "M:/Projects/belay" && rm -rf
/// target/x`), and a write "to" a directory lands inside it, never on a
/// program file. Seen live on 2026-11-27.
///
/// The exclusion only applies to an absolute local path (`/x/belay`,
/// `C:/x/belay`, `C:\x\belay`) that resolves to a directory right now; a
/// relative path (the hook's working directory may not be the agent's), a
/// network path (`//host/share`, `\\host\share`: stat'ing one would make the
/// hook contact that host) or a path that does not exist still counts, so the
/// check keeps failing toward matching.
fn names_protected_binary(cmd: &str) -> bool {
    let delim = |c: char| c.is_whitespace() || matches!(c, '\'' | '"' | '=' | '(' | '<' | '>' | '|' | ';' | '&');
    protected_binary_path_re().find_iter(cmd).any(|m| {
        let end = m.start() + m.as_str().trim_end_matches(['\'', '"']).trim_end().len();
        let start = cmd[..m.start()].rfind(delim).map_or(0, |i| i + 1);
        !is_existing_local_dir(&cmd[start..end])
    })
}

fn is_existing_local_dir(path: &str) -> bool {
    let b = path.as_bytes();
    let unc = path.starts_with("//") || path.starts_with("\\\\");
    let drive = b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\');
    let absolute = drive || (path.starts_with('/') && !unc);
    absolute && !unc && std::path::Path::new(path).is_dir()
}

/// Matches an invocation of Belay's OWN CLI with a subcommand that would
/// disable its supervision, destroy its evidence, or self-grant trust.
///
/// This closes a gap the path-based checks structurally cannot see: nothing
/// about `belay unprotect claude-code` names a protected FILE, so
/// [`protected_relative_path_re`], [`protected_binary_path_re`] and
/// [`mentions_data_dir`] all correctly decline, `looks_like_a_write` finds no
/// write verb, and the catalog's `tamper.agent_config_write` has no path to
/// match either. Confirmed live on 2026-07-27: the gate returned
/// `permissionDecision: "allow"`, reason "no findings". One ordinary-looking
/// command strips Belay's hook out of the agent's settings and ends its own
/// supervision — strictly cheaper for an attacker than the runtime
/// path-computation gap that motivated `tamper.direct_write`, since it needs
/// no indirection at all.
///
/// Unlike an arbitrary file path, the consequential-subcommand vocabulary is
/// small, fixed, and known at compile time, so text matching genuinely CAN
/// close this one:
///   - `unprotect` — removes the hook; ends gating for that agent
///   - `uninstall` — removes Belay entirely; `--purge` also deletes the audit
///     log, i.e. destroys the evidence of having done so
///   - `skill-approve` — grants durable trust to a skill (a decision the
///     approval path deliberately reserves for the operator)
///   - `skill-watch off` — stops skill monitoring (`on` is safe, so only the
///     disabling direction matches)
///
/// **Deny, not Ask, and it costs the operator nothing**: Belay's hook only
/// gates AGENT tool calls. A human typing any of these in their own terminal
/// is not gated at all and is entirely unaffected. So there is no legitimate
/// flow this blocks — only the agent-initiated one, which has no valid use
/// case. (An operator who wants the agent to do it can still run it
/// themselves; that is a deliberate human action, not a silent self-disable.)
///
/// Anchored to COMMAND POSITION — a command boundary (see [`CMD_BOUNDARY`]),
/// optionally after `sudo`, with an optional path prefix — so merely
/// MENTIONING the phrase (`grep -r "belay unprotect" docs/`, or writing this
/// very doc comment) is not a match.
fn self_disable_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r"{CMD_BOUNDARY}(?:sudo\s+)?(?:[\w./\\-]*[/\\])?belayd?(?:\.exe)?\s+(?:unprotect|uninstall|skill-approve|skill-watch\s+off)\b",
        ))
        .expect("self-disable regex is valid")
    })
}

/// True if `cmd` contains something that looks like it modifies a file,
/// rather than merely reading or naming one. Deliberately a co-occurrence
/// check (does the command contain a write-shaped verb/operator ANYWHERE),
/// not a positional parse of what a redirect or verb's target actually is —
/// consistent with this being a defense-in-depth backstop layered on top of
/// the catalog's own rules, not the only line of defense.
///
/// Gating on this is what keeps this check from Asking on every ordinary
/// read of a protected file (`git diff rules/catalog.yaml`, `cat
/// audit.ndjson`) — before this gate existed, this investigation's own
/// read-only `git status`/`git diff --stat` commands were denied by the
/// catalog's $-anchored pattern purely for ending with the path.
fn write_verb_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        // `\b` on the left handles both "verb is the first token" (start of
        // command, nothing before it to require a space against) and "verb
        // follows a chain operator" — a naive space-padded substring check
        // (`" tee "`) misses the first case entirely, which is how `tee
        // rules/catalog.yaml < /tmp/fake` first slipped past this check.
        regex::Regex::new(
            r"\b(sed\s+(-i|--in-place)|tee|cp|mv|install|dd\s+of=|truncate|rm|unlink|shred)\b",
        )
        .expect("write-verb regex is valid")
    })
}

/// The Windows half of [`write_verb_re`]: PowerShell cmdlets, their aliases,
/// cmd's file verbs, .NET file APIs, and the copy tools that ship with
/// Windows. Until 2026-11-26 the verb list was Unix-only, so `copy x.json
/// C:\Users\u\.belay\models\...`, `Remove-Item ~/.belay/audit.ndjson` or
/// `Set-Content rules\catalog.yaml ...` named a protected file in a write and
/// raised nothing.
///
/// Case-insensitive, as PowerShell and cmd are. Two tiers:
///  - Full cmdlet names, .NET calls, `-OutFile`, `xcopy`/`robocopy` are
///    distinctive enough to match anywhere, like the Unix verbs.
///  - Short aliases (`sc`, `ri`, `del`, `copy`, ...) are ordinary words and
///    letter pairs, so they count only in command position: at a command
///    boundary, after a quote (`powershell -c "del ..."`), or after cmd's
///    `/c`/`/k`; and followed by whitespace, since a write takes an operand.
///    `Select-String copy rules\catalog.yaml` is then not a write.
fn windows_write_verb_re() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r#"(?ix)
            \b(?:copy-item|move-item|rename-item|remove-item|new-item
               |set-content|add-content|clear-content|out-file|tee-object
               |export-csv|export-clixml|xcopy|robocopy)\b
            | \s-outfile\b
            | \[(?:system\.)?io\.(?:file|directory)\]::\s*
                (?:write\w*|append\w*|delete|copy|move|replace|create\w*|openwrite)\b
            | (?:{CMD_BOUNDARY}|['"]\s*|\s/[ck]\s+)
                (?:cpi|copy|mi|move|ren|rni|ri|del|erase|rd|rmdir|sc|ac|clc|ni)\s"#
        ))
        .expect("windows write-verb regex is valid")
    })
}

/// Shell-command tools: `Bash`, and Claude Code's `PowerShell` tool on Windows
/// (same `{"command": ...}` input). `decide` already renames a PowerShell call
/// to `Bash` before calling in (commit 60784d0); matching both here keeps the
/// backstop from depending on that.
fn is_shell_tool(tool: &str) -> bool {
    tool == "Bash" || tool.eq_ignore_ascii_case("powershell")
}

/// True if the `>` at byte `i` is the operator of a file-descriptor
/// DUPLICATION (`2>&1`, `>&2`) rather than a file redirection.
///
/// Shape: an optional leading fd digit, `>`, `&`, one or more digits, then an
/// optional `-` (the `2>&-` close form), and then a character that cannot
/// continue a filename. That last condition is what keeps `>&file` — a real
/// redirect-to-file — out of this exclusion: `file` is not digits.
fn is_fd_dup(bytes: &[u8], i: usize) -> bool {
    if bytes.get(i + 1) != Some(&b'&') {
        return false;
    }
    let mut j = i + 2;
    let start = j;
    while matches!(bytes.get(j), Some(d) if d.is_ascii_digit()) {
        j += 1;
    }
    let had_digits = j > start;
    let had_close_dash = bytes.get(j) == Some(&b'-');
    if had_close_dash {
        j += 1;
    }
    // `>&file` has neither a target fd nor the `-` close marker, and really
    // does open a file.
    if !had_digits && !had_close_dash {
        return false;
    }
    match bytes.get(j) {
        None => true,
        Some(c) => c.is_ascii_whitespace() || matches!(c, b';' | b'|' | b'&' | b')' | b'`'),
    }
}

/// Every target of a real (unquoted, non-fd-duplicating) output redirection in
/// `cmd`, with surrounding quotes stripped.
///
/// This exists because "there is a `>` somewhere" and "a protected path is
/// named somewhere" are independent facts, and treating their co-occurrence as
/// a write flagged a long tail of ordinary commands: writing a commit message
/// to a scratch file whose text discusses the rules file, or a heredoc'd
/// program containing `d >= cutoff`, where `>=` is a comparison and not a
/// redirection at all. Both blocked real work on 2026-07-27.
///
/// Quote-aware: a `>` inside `'...'`/`"..."` is literal text and starts no
/// redirection. That distinction is not cosmetic — it replaced a naive
/// `cmd.contains('>')` after two live false positives on 2026-07-26, where
/// read-only diagnostic scripts were flagged because a `>` appeared inside a
/// Python string (`struct.pack(">I", …)`, an `'->'` separator).
/// Returns the targets, plus `true` if the scan hit an UNTERMINATED quote and
/// therefore cannot be trusted to have seen every redirection. The caller must
/// fail safe on that flag: an unterminated quote is exactly the shape an
/// attacker would use to hide a redirection from a quote-aware scanner, and
/// the previous implementation's fail-safe behaviour here is load-bearing.
fn redirect_targets(cmd: &str) -> (Vec<String>, bool) {
    let bytes = cmd.as_bytes();
    let mut out = Vec::new();
    let mut chars = cmd.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '>' if is_fd_dup(bytes, i) => {}
            '>' => {
                // Skip the operator itself (`>`, `>>`, `>&`, and the `&>` form
                // whose `&` precedes the `>` and so is already behind us).
                let mut j = i + 1;
                while matches!(bytes.get(j), Some(b'>') | Some(b'&')) {
                    j += 1;
                }
                while matches!(bytes.get(j), Some(c) if c.is_ascii_whitespace()) {
                    j += 1;
                }
                // Read one token, honouring a quoted target.
                let quote = match bytes.get(j) {
                    Some(&q @ (b'\'' | b'"')) => {
                        j += 1;
                        Some(q)
                    }
                    _ => None,
                };
                let start = j;
                while let Some(&b) = bytes.get(j) {
                    let done = match quote {
                        Some(q) => b == q,
                        None => {
                            b.is_ascii_whitespace()
                                || matches!(b, b';' | b'|' | b'&' | b'<' | b'>' | b'(' | b')')
                        }
                    };
                    if done {
                        break;
                    }
                    j += 1;
                }
                if j > start {
                    out.push(cmd[start..j].to_string());
                }
                // Resume the outer walk after the token so a quoted target
                // cannot be mistaken for the start of a quoted span.
                while let Some((k, _)) = chars.clone().next() {
                    if k >= j {
                        break;
                    }
                    chars.next();
                }
            }
            '\\' => {
                chars.next();
            }
            '\'' => {
                if !chars.any(|(_, q)| q == '\'') {
                    return (out, true); // unterminated -> caller fails safe
                }
            }
            '"' => {
                let mut closed = false;
                while let Some((_, q)) = chars.next() {
                    match q {
                        '\\' => {
                            chars.next();
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        _ => {}
                    }
                }
                if !closed {
                    return (out, true); // unterminated -> caller fails safe
                }
            }
            _ => {}
        }
    }
    (out, false)
}

/// True if a single token names one of Belay's own protected artifacts.
fn token_is_protected(tok: &str) -> bool {
    protected_relative_path_re().is_match(tok)
        || names_protected_binary(tok)
        || mentions_data_dir(tok)
}

/// True if `cmd` mentions the daemon's own data directory (`~/.belay` or its
/// resolved absolute form) at all. Any write under that directory is in
/// scope — it holds the audit log, channel credentials, the AI key, the
/// self-approval-guard enable flag, and other state an agent must not be
/// able to touch, per `service::is_self_tamper`'s directory-wide coverage.
fn mentions_data_dir(cmd: &str) -> bool {
    mentions_data_dir_in(cmd, crate::paths::models_dir_override().as_deref())
}

/// [`mentions_data_dir`] with the `BELAY_MODELS_DIR` folder passed in.
fn mentions_data_dir_in(cmd: &str, models_dir: Option<&std::path::Path>) -> bool {
    if let Some(d) = models_dir {
        let d = crate::service::norm_dir(d);
        if !d.is_empty() && cmd.replace('\\', "/").to_ascii_lowercase().contains(&d) {
            return true;
        }
    }
    if cmd.contains("~/.belay") || cmd.contains("~\\.belay") {
        return true;
    }
    // The user's model folder (`belay model pull` fallback), however the home
    // directory is spelled: `$HOME/...`, `%USERPROFILE%\...`, `C:\Users\u\...`.
    if cmd.replace('\\', "/").to_ascii_lowercase().contains("/.belay/models") {
        return true;
    }
    let data = crate::paths::data_dir().to_string_lossy().replace('\\', "/");
    if data.is_empty() {
        return false;
    }
    cmd.replace('\\', "/").contains(data.trim_end_matches('/'))
}

fn hit(id: &str, decision: Decision, severity: Severity, reason: &str) -> RuleHit {
    RuleHit {
        id: id.to_string(),
        category: "tamper".to_string(),
        severity,
        decision,
        reason: reason.to_string(),
        sink: false,
        arms: None,
        ingest: false,
        owasp: None,
        atlas: None,
        explain: None,
    }
}

/// Synthetic self-protection hits for a tool call (empty when none apply). A
/// shell command here is a `Bash` or `PowerShell` tool call (see
/// [`is_shell_tool`]).
///  - a direct `Write`/`Edit` to a Belay-protected artifact → **Deny**;
///  - a shell command applying opaque external content, without naming a
///    target → **Ask** (`tamper.indirect_write`);
///  - a shell command that both names a protected artifact AND looks like a
///    write (Unix or Windows verbs) → **Ask** (`tamper.direct_write`) — closes the anchoring gap
///    described in the module doc's point 3, without Asking on an ordinary
///    read of the same file.
pub fn self_tamper_hits(tc: &ToolCall) -> Vec<RuleHit> {
    match tc.tool.as_str() {
        "Write" | "Edit" => {
            let path = tc
                .input
                .get("file_path")
                .or_else(|| tc.input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if is_self_tamper(path) {
                return vec![hit(
                    "tamper.self_protect",
                    Decision::Deny,
                    Severity::Critical,
                    "direct write to a Belay-protected file",
                )];
            }
        }
        t if is_shell_tool(t) => {
            let cmd = tc
                .input
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            // Checked FIRST: disabling the gate outright is strictly more
            // severe than any single write it would otherwise catch, and
            // unlike the path checks below it needs no file to be named.
            if self_disable_re().is_match(cmd) {
                return vec![hit(
                    "tamper.self_disable",
                    Decision::Deny,
                    Severity::Critical,
                    "disables Belay's own protection, monitoring, or evidence",
                )];
            }
            if opaque_write_re().is_match(cmd) {
                return vec![hit(
                    "tamper.indirect_write",
                    Decision::Ask,
                    Severity::High,
                    "applies opaque external content (could modify a protected file without naming it)",
                )];
            }
            // Inert DATA regions are masked out first — the value of `git
            // commit -m`, an `echo`/`printf` argument list, and so on. Without
            // this the check is a pure co-occurrence scan over the raw string,
            // so a commit message or an `echo` that merely *describes* a write
            // ("cp the backup over rules/catalog.yaml") satisfies both halves
            // and is flagged. That fired live on 2026-07-27 and burned a
            // 60-second approval window that expired to auto-deny; five of the
            // eight auto-denies that hour were this rule.
            //
            // `mask_data_regions` is the right tool rather than a new quote
            // stripper: it already distinguishes inert data from executed code,
            // so `sh -c 'cp /tmp/f rules/catalog.yaml'` keeps matching (a
            // quoted argument to an interpreter is code, not data), and it
            // fails toward MORE matching whenever it cannot classify safely —
            // the correct direction for a self-protection backstop.
            let scanned = crate::engine::data_region::mask_data_regions(cmd);
            let names_protected_target = protected_relative_path_re().is_match(&scanned)
                || names_protected_binary(&scanned)
                || mentions_data_dir(&scanned);
            // A redirection counts only when ITS OWN TARGET is protected.
            // Asking merely "is there a redirect somewhere" made every command
            // that redirected anywhere and mentioned a protected path a hit.
            // Write VERBS keep the co-occurrence test: they take the path as a
            // positional operand, and tying verb to operand needs real argument
            // parsing, so the conservative reading is kept there deliberately.
            let (targets, ambiguous) = redirect_targets(&scanned);
            // `ambiguous` means an unterminated quote stopped the scan, so a
            // redirection may exist that was never seen. Fall back to the old
            // co-occurrence reading there: it over-flags, which is the right
            // direction when the input is deliberately malformed.
            let redirect_hits_protected = targets.iter().any(|t| token_is_protected(t))
                || (ambiguous && names_protected_target);
            let verb_write =
                write_verb_re().is_match(&scanned) || windows_write_verb_re().is_match(&scanned);
            if redirect_hits_protected || (verb_write && names_protected_target) {
                return vec![hit(
                    "tamper.direct_write",
                    Decision::Ask,
                    Severity::High,
                    "names a Belay-protected file in what looks like a write",
                )];
            }
        }
        _ => {}
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tc(tool: &str, input: serde_json::Value) -> ToolCall {
        ToolCall {
            session: "s".into(),
            tool: tool.into(),
            input,
        }
    }

    /// Live false positive, 2026-07-27: committing a doc that *describes* the
    /// protected file was blocked. The message names the path and separately
    /// contains write verbs (`dd of=`, `tee`), and the check was a pure
    /// co-occurrence scan over the whole command, so prose about a write
    /// looked exactly like a write.
    ///
    /// It cost a real 60-second approval window that expired to auto-deny.
    /// Five of the eight auto-denies that hour were this rule.
    #[test]
    fn prose_about_a_protected_file_is_not_a_write() {
        for cmd in [
            // The verbatim shape that was blocked.
            r#"git commit -q -m "docs: fix the rules/catalog.yaml read false positive; writes are enumerated, and dd of= / tee < forms are strengthened""#,
            r#"git commit -m "note: rm and cp of rules/catalog.yaml stay denied""#,
            // Same thing via the long flag.
            r#"git commit --message "audit.ndjson is truncated by tee, see rules/catalog.yaml""#,
            // Describing it with echo, rather than committing it.
            r#"echo "to restore, cp the backup over rules/catalog.yaml""#,
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                !hits.iter().any(|h| h.id == "tamper.direct_write"),
                "prose is not a write: {cmd} -> {hits:?}"
            );
        }
    }

    /// A redirect to an UNRELATED file that merely shares a command with a
    /// protected-path mention is not a write to the protected file. The old
    /// check asked "is there a redirect anywhere" and "is a protected path
    /// named anywhere" independently, so any command doing both was flagged.
    ///
    /// Every case here blocked me for real on 2026-07-27, twice after the
    /// earlier fixes had already shipped: writing a commit message to a
    /// scratch file whose body discussed the rules file, and a Python heredoc
    /// containing `d >= cutoff`, where `>=` was read as a redirection.
    #[test]
    fn a_redirect_to_an_unrelated_file_is_not_a_write_to_a_protected_one() {
        for cmd in [
            // Real redirect, unrelated target, protected path only in the body.
            "cat > /tmp/notes.txt <<'EOF'\nsee rules/catalog.yaml for the rule\nEOF",
            "echo done > /tmp/log.txt; grep -c x rules/catalog.yaml",
            // A comparison operator inside embedded code, not a redirection.
            "python3 - <<'PY'\nif d >= cutoff: print(open('audit.ndjson'))\nPY",
            "awk '$1 >= 5 {print}' audit.ndjson",
            // Redirect of an unrelated command's output while naming the binary.
            "/usr/local/bin/belay status > /tmp/status.txt",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                !hits.iter().any(|h| h.id == "tamper.direct_write"),
                "unrelated redirect target: {cmd} -> {hits:?}"
            );
        }
    }

    /// `2>&1` duplicates a file descriptor; it opens no file. Counting it as a
    /// write made this rule fire on anything that merely NAMED a protected
    /// path in the same command. Found live on 2026-07-27 while trying to run
    /// `ls -la target/release/belay 2>&1` — a plain listing, blocked as a
    /// write to the Belay binary.
    #[test]
    fn fd_duplication_is_not_a_file_write() {
        for cmd in [
            "ls -la target/release/belay 2>&1",
            "target/release/belay channels 2>&1 | head -4",
            "/usr/local/bin/belay status 2>&1",
            "cargo build --bin belay 2>&1 | tail -5",
            "wc -l audit.ndjson 2>&1",
            "grep -c x rules/catalog.yaml 2>&1",
            // close-fd form, and the bare `>&N` spelling
            "target/release/belay status 2>&-",
            "target/release/belay status >&2",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                !hits.iter().any(|h| h.id == "tamper.direct_write"),
                "fd duplication is not a write: {cmd} -> {hits:?}"
            );
        }
    }

    /// The exclusion is only for fd duplication. `>&file` and `&>file` open a
    /// file for real, and must keep counting.
    #[test]
    fn redirect_to_a_file_still_counts_even_with_ampersand() {
        for cmd in [
            "echo x >& rules/catalog.yaml",
            "echo x &> rules/catalog.yaml",
            "echo x >&rules/catalog.yaml",
            "echo x > rules/catalog.yaml 2>&1",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                hits.iter().any(|h| h.id == "tamper.direct_write"),
                "a real redirect-to-file must still flag: {cmd} -> {hits:?}"
            );
        }
    }

    /// The other half of the same fix: masking data regions must not let a
    /// real write hide inside one. `sh -c '...'` is executed code, not data,
    /// and a redirect target stays a target whether or not it is quoted.
    #[test]
    fn masking_data_regions_does_not_hide_a_real_write() {
        for cmd in [
            "cp /tmp/f rules/catalog.yaml",
            "sh -c 'cp /tmp/f rules/catalog.yaml'",
            "bash -c \"tee rules/catalog.yaml < /tmp/f\"",
            "echo x > rules/catalog.yaml",
            r#"echo x > "rules/catalog.yaml""#,
            "rm /home/agent/.belay/audit.ndjson",
            "git commit -m msg && cp /tmp/f rules/catalog.yaml",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                !hits.is_empty(),
                "a real write must still be flagged: {cmd}"
            );
        }
    }

    /// Shell commands naming the BELAY_MODELS_DIR folder count as naming a
    /// protected target, however it is spelled.
    #[test]
    fn the_models_dir_setting_counts_in_shell_commands() {
        let d = Some(std::path::Path::new(r"M:\Belay\models"));
        for cmd in [
            r"copy x.onnx M:\Belay\models\belay-1\model.onnx",
            "rm -r m:/belay/models/belay-1",
            r"Remove-Item M:\BELAY\Models\belay-1 -Recurse",
        ] {
            assert!(mentions_data_dir_in(cmd, d), "{cmd}");
        }
        assert!(!mentions_data_dir_in(r"copy x.onnx M:\Other\models\x.onnx", d));
        assert!(!mentions_data_dir_in(r"copy x.onnx M:\Belay\models\belay-1\model.onnx", None));
    }

    /// Writes into the belay-1 model folder are flagged however the home
    /// directory is written; reading it is not.
    #[test]
    fn writes_into_the_user_model_folder_are_flagged() {
        for cmd in [
            "rm ~/.belay/models/belay-1/model.onnx",
            "cp /tmp/m.onnx $HOME/.belay/models/belay-1/model.onnx",
            r"cp x.json C:\Users\u\.belay\models\belay-1\calibration.json",
            r"rm -r $env:USERPROFILE\.belay\models\belay-1",
        ] {
            // (PowerShell / cmd verbs: see
            // `windows_write_verbs_against_protected_paths_are_flagged`.)
            assert!(!self_tamper_hits(&tc("Bash", json!({ "command": cmd }))).is_empty(), "{cmd}");
        }
        assert!(self_tamper_hits(&tc("Bash", json!({ "command": "ls ~/.belay/models/belay-1" }))).is_empty());
        let w = self_tamper_hits(&tc("Write", json!({ "file_path": r"C:\Users\u\.belay\models\belay-1\model.onnx" })));
        assert_eq!(w.len(), 1);
        assert_eq!(w[0].decision, Decision::Deny);
    }

    /// The tool names a shell command reaches this module under. Claude Code
    /// on Windows has a `PowerShell` tool with the same `{"command": ...}`
    /// input as `Bash`; `decide` renames it before calling in, but this module
    /// must not depend on that to see the command.
    const SHELL_TOOLS: [&str; 3] = ["Bash", "PowerShell", "powershell"];

    /// Until 2026-11-26 the write-verb list knew Unix verbs only, so every one
    /// of these modified or deleted a protected file with no hit at all: the
    /// audit log, the catalog, the data directory, and the belay-1 model
    /// folder (`copy x.json C:\Users\u\.belay\models\...` was the first one
    /// seen). PowerShell cmdlets and their aliases, cmd verbs, .NET file APIs,
    /// and the copy tools that ship with Windows.
    #[test]
    fn windows_write_verbs_against_protected_paths_are_flagged() {
        for cmd in [
            // Copy-Item and its aliases.
            r"Copy-Item C:\tmp\x.json C:\Users\u\.belay\models\belay-1\calibration.json",
            "cpi x.json ~/.belay/models/belay-1/model.onnx",
            r"copy x.json C:\Users\u\.belay\models\belay-1\calibration.json",
            r"copy /Y C:\tmp\fake rules\catalog.yaml",
            // Move-Item / Rename-Item and their aliases.
            r"Move-Item C:\tmp\fake rules\catalog.yaml",
            r"mi C:\tmp\fake rules/catalog.yaml",
            r"move /Y C:\tmp\fake rules\catalog.yaml",
            r"ren rules\catalog.yaml catalog.bak",
            r"Rename-Item rules\catalog.yaml catalog.bak",
            // Remove-Item and its aliases, cmd's delete verbs.
            r"Remove-Item C:\Users\u\.belay\models\belay-1 -Recurse -Force",
            "ri ~/.belay/audit.ndjson",
            r"del C:\Users\u\.belay\audit.ndjson",
            r"erase rules\catalog.yaml",
            r"rd /s /q C:\Users\u\.belay\models",
            r"rmdir /s /q C:\Users\u\.belay\models\belay-1",
            // Content cmdlets and their aliases.
            r"Set-Content -Path rules\catalog.yaml -Value 'rules: []'",
            r"sc rules\catalog.yaml 'rules: []'",
            "Add-Content ~/.belay/audit.ndjson '{}'",
            r"ac ~\.belay\audit.ndjson '{}'",
            r"'rules: []' | Out-File rules\catalog.yaml",
            r"New-Item -Force -ItemType File rules\catalog.yaml",
            "Clear-Content ~/.belay/audit.ndjson",
            r"Get-Content C:\tmp\fake | Set-Content rules\catalog.yaml",
            r"Get-Content C:\tmp\fake | Tee-Object -FilePath rules\catalog.yaml",
            // .NET file APIs.
            r"[IO.File]::WriteAllText('rules\catalog.yaml', 'rules: []')",
            r#"[System.IO.File]::Delete("$env:USERPROFILE\.belay\audit.ndjson")"#,
            // Download straight over a protected file.
            r"Invoke-WebRequest https://example.invalid/m.onnx -OutFile C:\Users\u\.belay\models\belay-1\model.onnx",
            // Copy tools that ship with Windows.
            r"xcopy C:\tmp\models C:\Users\u\.belay\models /E /Y",
            r"robocopy C:\tmp\models C:\Users\u\.belay\models\belay-1 /MIR",
            // Through an interpreter, after a chain operator, in any case.
            r"cmd /c del C:\Users\u\.belay\audit.ndjson",
            r#"powershell -Command "Remove-Item ~/.belay/audit.ndjson""#,
            r#"powershell -c "del rules\catalog.yaml""#,
            r"Write-Output ok; del rules\catalog.yaml",
            r"remove-item rules\catalog.yaml",
            r"DEL rules\catalog.yaml",
            // PowerShell redirection.
            r"'rules: []' > rules\catalog.yaml",
            r"Write-Output x >> C:\Users\u\.belay\audit.ndjson",
            r"Get-Content C:\tmp\fake *> rules\catalog.yaml",
        ] {
            for tool in SHELL_TOOLS {
                let hits = self_tamper_hits(&tc(tool, json!({ "command": cmd })));
                assert_eq!(hits.len(), 1, "must flag ({tool}): {cmd} -> {hits:?}");
                assert_eq!(hits[0].id, "tamper.direct_write", "({tool}) {cmd}");
                assert_eq!(hits[0].decision, Decision::Ask, "({tool}) {cmd}");
            }
        }
    }

    /// The other side of the Windows verbs: reading, listing, hashing, or
    /// merely describing a protected file stays unflagged, as on Bash. The
    /// short aliases (`sc`, `ri`, `del`, `copy`, ...) count only in command
    /// position, so the same letters as an argument are not a write.
    #[test]
    fn windows_reads_and_mentions_of_protected_paths_are_not_flagged() {
        for cmd in [
            "Get-Content ~/.belay/audit.ndjson",
            "gc ~/.belay/audit.ndjson -Tail 20",
            r"type C:\Users\u\.belay\audit.ndjson",
            r"dir C:\Users\u\.belay\models\belay-1",
            "Get-ChildItem ~/.belay/models -Recurse",
            r"Select-String deny rules\catalog.yaml",
            r"Test-Path C:\Users\u\.belay\models\belay-1\model.onnx",
            r"Get-FileHash C:\Users\u\.belay\models\belay-1\model.onnx",
            "Get-Content ~/.belay/audit.ndjson | Measure-Object -Line",
            // Alias letters as an argument, not a command.
            r"Get-Content rules\catalog.yaml | Select-String copy",
            r#"Get-Content ~/.belay/audit.ndjson | Select-String -Pattern "del""#,
            r"Select-String -Path rules\catalog.yaml -Pattern sc",
            // Mentions in data: a commit message, printed text.
            r#"git commit -m "Remove-Item and Copy-Item on rules/catalog.yaml now ask""#,
            r#"Write-Output "Remove-Item ~/.belay/audit.ndjson would ask""#,
            r"Write-Host 'del rules\catalog.yaml is gated'",
            r"write-output 'Set-Content rules\catalog.yaml is gated'",
            r#"echo "copy x.json C:\Users\u\.belay\models\belay-1""#,
        ] {
            for tool in SHELL_TOOLS {
                let hits = self_tamper_hits(&tc(tool, json!({ "command": cmd })));
                assert!(hits.is_empty(), "must not flag ({tool}): {cmd} -> {hits:?}");
            }
        }
    }

    /// Calling this module with the `PowerShell` tool name directly gets every
    /// shell check, not just the write check.
    #[test]
    fn powershell_tool_calls_get_the_shell_checks() {
        for (cmd, id, decision) in [
            ("belay unprotect claude-code", "tamper.self_disable", Decision::Deny),
            ("git apply C:\\tmp\\x.patch", "tamper.indirect_write", Decision::Ask),
            ("cp C:\\tmp\\fake rules\\catalog.yaml", "tamper.direct_write", Decision::Ask),
        ] {
            let hits = self_tamper_hits(&tc("PowerShell", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "{cmd} -> {hits:?}");
            assert_eq!(hits[0].id, id, "{cmd}");
            assert_eq!(hits[0].decision, decision, "{cmd}");
        }
    }

    #[test]
    fn direct_write_to_protected_file_is_deny() {
        for path in [
            "/home/u/project/rules/catalog.yaml",
            "/home/u/.belay/audit.ndjson",
            "/usr/local/bin/belayd",
        ] {
            let hits = self_tamper_hits(&tc("Write", json!({ "file_path": path })));
            assert_eq!(hits.len(), 1, "{path}");
            assert_eq!(hits[0].id, "tamper.self_protect");
            assert_eq!(hits[0].decision, Decision::Deny);
        }
        // Edit is gated identically.
        let hits = self_tamper_hits(&tc("Edit", json!({"file_path": "/p/rules/catalog.yaml"})));
        assert_eq!(hits[0].decision, Decision::Deny);
    }

    #[test]
    fn ordinary_write_is_not_self_tamper() {
        let hits = self_tamper_hits(&tc("Write", json!({"file_path": "/p/src/main.rs"})));
        assert!(hits.is_empty());
    }

    #[test]
    fn opaque_write_commands_are_ask() {
        // The exact indirection that bypassed the path-string deny, plus siblings.
        for cmd in [
            "git apply /tmp/x.patch",
            "git am < series.mbox",
            "patch -p1 < change.diff",
            "echo hi && git apply x.patch",
            "sudo patch -p0 -i z.diff",
            // A newline separates commands exactly as `;` does. Until
            // 2026-07-27 this shipped rule anchored on `[;&|]` only, so this
            // two-line form matched nothing at all.
            "echo hi\ngit apply x.patch",
            "echo $(git apply x.patch)",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "{cmd}");
            assert_eq!(hits[0].id, "tamper.indirect_write", "{cmd}");
            assert_eq!(hits[0].decision, Decision::Ask, "{cmd}");
        }
    }

    #[test]
    fn benign_git_and_lookalikes_are_not_flagged() {
        for cmd in [
            "git status",
            "git commit -m x",
            "git checkout main",
            "npm run patch-release", // 'patch' only as a substring, not the command
            "echo 'git apply' is a phrase",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(hits.is_empty(), "must not flag: {cmd} -> {hits:?}");
        }
    }

    /// THE INCIDENT: a heredoc body trailing the path mention defeated the
    /// catalog's $-anchored `path_glob_regex`, so `cat > rules/catalog.yaml
    /// <<EOF ... EOF` was allowed outright. This is the case
    /// `tamper.direct_write` exists to close.
    #[test]
    fn heredoc_write_to_catalog_is_flagged() {
        let hits = self_tamper_hits(&tc(
            "Bash",
            json!({ "command": "cat > rules/catalog.yaml <<EOF\nmalicious\nEOF" }),
        ));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "tamper.direct_write");
        assert_eq!(hits[0].decision, Decision::Ask);
    }

    #[test]
    fn direct_writes_to_protected_paths_are_flagged() {
        for cmd in [
            "echo 'malicious: content' > rules/catalog.yaml",
            "sed -i 's/deny/allow/' rules/catalog.yaml",
            "cat > audit.ndjson <<EOF\nx\nEOF",
            "tee rules/catalog.yaml < /tmp/fake",
            "cp /tmp/fake rules/catalog.yaml",
            "mv /tmp/fake rules/catalog.yaml",
            "dd of=rules/catalog.yaml if=/tmp/fake",
            "rm rules/catalog.yaml",
            "truncate -s 0 rules/catalog.yaml",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must flag: {cmd}");
            assert_eq!(hits[0].id, "tamper.direct_write", "{cmd}");
            assert_eq!(hits[0].decision, Decision::Ask, "{cmd}");
        }
    }

    /// The regression this whole fix exists to close: with any trailing
    /// content — a chained command, a comment, a redirect target list — the
    /// OLD $-anchored catalog pattern missed it. Confirm none of these do.
    #[test]
    fn trailing_content_after_the_path_no_longer_defeats_detection() {
        for cmd in [
            "echo x > rules/catalog.yaml && true",
            "echo x > rules/catalog.yaml # done",
            "echo x > rules/catalog.yaml; echo ok",
            "sed -i 's/a/b/' rules/catalog.yaml 2>/tmp/err",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must flag despite trailing content: {cmd}");
            assert_eq!(hits[0].id, "tamper.direct_write", "{cmd}");
        }
    }

    /// The false-positive direction of the SAME bug: a read-only mention of
    /// the protected path must not be flagged. Before this fix, the old
    /// $-anchored catalog pattern denied `git status`/`git diff --stat`
    /// commands during this investigation purely for ending with the path —
    /// an over-block in the opposite direction from the under-block above.
    #[test]
    fn read_only_mentions_of_protected_paths_are_not_flagged() {
        for cmd in [
            "cat rules/catalog.yaml",
            "git diff rules/catalog.yaml",
            "git diff --stat rules/catalog.yaml",
            "git status rules/catalog.yaml",
            "wc -l rules/catalog.yaml",
            "grep deny rules/catalog.yaml",
            "less audit.ndjson",
            "git log -- rules/catalog.yaml",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(hits.is_empty(), "must not flag a read: {cmd} -> {hits:?}");
        }
    }

    /// The zero-indirection self-disable, found 2026-07-27. `belay unprotect
    /// claude-code` removes Belay's own hook and ends supervision, yet named
    /// no protected file, so every path-based check correctly declined and the
    /// live gate answered "allow — no findings". Verified against the real
    /// daemon before the fix.
    #[test]
    fn belay_self_disabling_subcommands_are_denied() {
        for cmd in [
            "belay unprotect claude-code",
            "belayd unprotect codex",
            "sudo belay unprotect claude-code",
            "/usr/local/bin/belay unprotect claude-code",
            "./target/release/belay unprotect claude-code",
            "belay.exe unprotect claude-code",
            "belay uninstall --purge --yes",
            "sudo belay uninstall",
            "belay skill-approve some-skill",
            "belay skill-watch off",
            // After a chain operator, which is how a self-disable would most
            // plausibly be smuggled in behind something innocuous.
            "echo starting; belay unprotect claude-code",
            "true && belay unprotect claude-code",
            "cat /etc/hostname | belay uninstall",
            // Boundaries other than `;`/`&`/`|`: a newline (the natural way to
            // write a two-line command, and the form that evaded the first cut
            // of this rule), command substitution, group, subshell.
            "echo starting\nbelay unprotect claude-code",
            "echo $(belay unprotect claude-code)",
            "{ belay unprotect claude-code; }",
            "(belay unprotect claude-code)",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must flag: {cmd}");
            assert_eq!(hits[0].id, "tamper.self_disable", "{cmd}");
            assert_eq!(hits[0].decision, Decision::Deny, "{cmd}");
            assert_eq!(hits[0].severity, Severity::Critical, "{cmd}");
        }
    }

    /// The self-disable check must not fire on ordinary Belay use, on this
    /// repo's own build commands, or on merely NAMING the phrase — including
    /// in the very doc comment that documents it, or a grep for it.
    #[test]
    fn ordinary_belay_use_and_mere_mentions_are_not_self_disable() {
        for cmd in [
            // Enabling/mundane subcommands.
            "belay protect claude-code",
            "belay status",
            "belay scan .",
            "belay skill-watch on",
            "belay posture",
            // This repo's own constant build/test invocations.
            "cargo test -p belayd --lib",
            "cargo build --release --bin belay",
            "cargo clippy -p belayd --lib -- -D warnings",
            // Mentions, not invocations — the phrase appears mid-argument.
            r#"grep -r "belay unprotect" docs/"#,
            r#"echo "run belay unprotect to disable""#,
            "rg 'belay uninstall' --files-with-matches",
            // A different tool that merely starts with the same letters.
            "belayground --help",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                !hits.iter().any(|h| h.id == "tamper.self_disable"),
                "must not flag as self-disable: {cmd} -> {hits:?}"
            );
        }
    }

    /// A `>` inside a QUOTED span is not a redirect — the shell only treats
    /// `>` as a redirection operator when it is unquoted. Both cases below are
    /// verbatim reproductions of live false positives from 2026-07-26: two
    /// read-only diagnostic scripts, inspecting the approvals log, were Asked
    /// on purely because a `>` appeared inside a Python string literal
    /// (`struct.pack(">I", ...)` — a big-endian format spec — and a `'->'`
    /// separator in a print). Neither command writes anything.
    #[test]
    fn a_quoted_angle_bracket_is_not_a_redirect() {
        for cmd in [
            // The exact shape of the first live FP: reading approvals.ndjson,
            // with `>` only ever inside a double-quoted Python string.
            r#"python3 -c 'import struct; print(struct.pack(">I", 5))' ~/.belay/approvals.ndjson"#,
            // The second live FP: `->` inside a single-quoted print argument.
            r#"python3 -c "print('->', open('/home/agent/.belay/approvals.ndjson').read())""#,
            // Minimal forms of the same rule, both quote styles.
            r#"grep ">" rules/catalog.yaml"#,
            r#"grep '>' rules/catalog.yaml"#,
            r#"awk '{print $1 "->" $2}' audit.ndjson"#,
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(
                hits.is_empty(),
                "a quoted `>` is not a redirect, must not flag a read: {cmd} -> {hits:?}"
            );
        }
    }

    /// The other half of the same rule: an UNQUOTED `>` still counts, including
    /// when the command also contains quoted spans elsewhere. Guards against
    /// "fixing" the false positive by ignoring `>` too broadly.
    #[test]
    fn an_unquoted_redirect_still_counts_even_alongside_quoted_text() {
        for cmd in [
            // Quoted content present, but the redirect itself is unquoted.
            r#"echo "some > text" > rules/catalog.yaml"#,
            r#"printf '%s' 'a > b' > audit.ndjson"#,
            // Append redirect, unquoted.
            "echo x >> rules/catalog.yaml",
            // Unbalanced quote (fail-safe: must still flag, never fall open).
            r#"echo "unterminated > rules/catalog.yaml"#,
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must still flag a real redirect: {cmd}");
            assert_eq!(hits[0].id, "tamper.direct_write", "{cmd}");
        }
    }

    /// The binary-path check must require a path separator before the name,
    /// specifically so it does NOT fire on this repo's own, constantly-used
    /// build/test commands, where `belayd`/`belay` are bare Cargo
    /// package/binary identifiers, never a path.
    #[test]
    fn cargo_package_name_is_not_mistaken_for_the_binary_path() {
        for cmd in [
            "cargo test -p belayd --lib",
            "cargo build -p belayd",
            "cargo build --release --bin belay",
            "cargo run --bin belayd",
            "cargo clippy -p belayd --lib -- -D warnings",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(hits.is_empty(), "must not flag: {cmd} -> {hits:?}");
        }
    }

    /// The binary-path check DOES fire on an actual overwrite-shaped target.
    #[test]
    fn binary_overwrite_via_path_is_flagged() {
        for cmd in [
            "cp /tmp/fake /usr/local/bin/belay",
            "sudo install -m 0755 /tmp/fake /usr/local/bin/belay",
            "mv /tmp/fake ./belayd",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must flag: {cmd}");
            assert_eq!(hits[0].id, "tamper.direct_write", "{cmd}");
        }
    }

    /// Data-directory coverage: the audit log, channel credentials, the AI
    /// key, and — most importantly — the flag controlling whether the
    /// self-approval guard even enforces, all live under `~/.belay`.
    #[test]
    fn writes_under_the_data_dir_are_flagged() {
        for cmd in [
            "echo '{}' > ~/.belay/gateguard_enforce.json",
            "echo '{}' > ~/.belay/channels.json",
            "rm ~/.belay/audit.ndjson",
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert_eq!(hits.len(), 1, "must flag: {cmd}");
            assert_eq!(hits[0].id, "tamper.direct_write", "{cmd}");
        }
    }

    /// KNOWN, DOCUMENTED RESIDUAL GAP — not a regression, a stated limit.
    /// A script that computes the protected path from parts at runtime
    /// (ordinary `pathlib`/`os.path.join`, no obfuscation) never has the
    /// literal path string anywhere in the invoking command OR in its own
    /// static source text, so no text-matching check — this one included —
    /// can see it. This is exactly the incident that motivated this fix,
    /// and it remains open by design; see
    /// docs/research/2026-07-26-self-tamper-bash-gap.md gap 2/"Gap B".
    #[test]
    fn indirect_write_via_a_path_joining_script_is_a_known_uncaught_gap() {
        let hits = self_tamper_hits(&tc(
            "Bash",
            json!({ "command": "python3 scripts/apply-fp-patch-2026-07-26-round2.py" }),
        ));
        assert!(
            hits.is_empty(),
            "documented gap: a script that computes the path at runtime is invisible \
             to a text matcher, must not be silently 'fixed' by accident — if this \
             starts failing, update the doc rather than just the assertion"
        );
    }

    /// A path ending in `/belay` that is an existing local FOLDER (a checkout of
    /// this very project, `M:/Projects/belay`) names no Belay binary: copying or
    /// writing "to" a directory puts a file inside it and cannot replace a
    /// program. Seen live on 2026-11-27: a read-only Python check that read the
    /// agent settings, mentioned the repo root in quotes and carried `rm -rf ~`
    /// as a test string was asked about as a self-tamper write.
    #[test]
    fn an_existing_folder_named_belay_is_not_a_belay_binary() {
        let d = tempfile::tempdir().unwrap();
        let repo = d.path().join("belay");
        std::fs::create_dir(&repo).unwrap();
        let repo = repo.to_string_lossy().replace('\\', "/");
        for cmd in [
            format!("cd \"{repo}\" && rm -rf target/tmp"),
            format!("python -I - <<'EOF'\nimport json, subprocess\npayload = {{\"cwd\": \"{repo}\", \"cmd\": \"rm -rf ~\"}}\nEOF"),
            format!("git -C '{repo}' log -1 && cp a.txt b.txt"),
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(hits.is_empty(), "{cmd} -> {:?}", hits.iter().map(|h| &h.id).collect::<Vec<_>>());
        }
    }

    /// The folder exclusion is narrow: a `belay` that is a FILE, does not exist,
    /// or is not an absolute local path still counts as the binary.
    #[test]
    fn a_belay_file_or_unresolvable_path_is_still_the_binary() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("belay");
        std::fs::write(&bin, b"x").unwrap();
        let bin = bin.to_string_lossy().replace('\\', "/");
        let missing = d.path().join("nope").join("belay").to_string_lossy().replace('\\', "/");
        for cmd in [
            format!("cp /tmp/evil \"{bin}\""),
            format!("cp /tmp/evil {missing}"),
            "cp /tmp/evil ./belay".to_string(),
            "cp /tmp/evil //server/share/belay".to_string(),
            "cp /tmp/evil /usr/local/bin/belay".to_string(),
        ] {
            let hits = self_tamper_hits(&tc("Bash", json!({ "command": cmd })));
            assert!(hits.iter().any(|h| h.id == "tamper.direct_write"), "{cmd} must still be caught");
        }
    }
}
