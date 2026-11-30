//! `belay router watch` and `belay router status-line`: what the router (rules + belay-1)
//! decided, read from the audit log it writes. Only labels, places in the request, counts and
//! timings are shown; the log itself holds no content (a keyed hash per value at most).

use std::collections::BTreeMap;
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

const EVENT: &str = "router/request";

fn sgr(on: bool, code: &str, s: &str) -> String {
    if on {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

/// Colour on a terminal unless NO_COLOR is set.
pub fn color_default() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

/// `2026-11-26T13:41:01.130Z` -> Unix seconds (UTC). None if it does not parse.
pub fn parse_ts(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, mo, d, h, mi, s) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    // days from civil (Howard Hinnant's algorithm)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// "just now", "42s ago", "5m ago", "3h ago", "2d ago".
pub fn age(ts: &str, now: i64) -> String {
    let Some(t) = parse_ts(ts) else { return "?".into() };
    let s = (now - t).max(0);
    match s {
        0..=4 => "just now".into(),
        5..=59 => format!("{s}s ago"),
        60..=3599 => format!("{}m ago", s / 60),
        3600..=86_399 => format!("{}h ago", s / 3600),
        _ => format!("{}d ago", s / 86_400),
    }
}

/// Labels with counts, most frequent first (ties by name).
pub fn label_counts(row: &Value) -> Vec<(String, usize)> {
    let mut m: BTreeMap<String, usize> = BTreeMap::new();
    for f in row.get("findings").and_then(Value::as_array).into_iter().flatten() {
        if let Some(l) = f.get("label").and_then(Value::as_str) {
            *m.entry(l.to_string()).or_default() += 1;
        }
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v
}

/// "PII.EMAIL ×2, SECRET.API_KEY ×1" (at most `max` labels, then "+N more").
pub fn labels_text(row: &Value, max: usize) -> String {
    let v = label_counts(row);
    let mut parts: Vec<String> = v.iter().take(max).map(|(l, n)| format!("{l} ×{n}")).collect();
    if v.len() > max {
        parts.push(format!("+{} more", v.len() - max));
    }
    parts.join(", ")
}

fn s(row: &Value, k: &str) -> String {
    row.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn u(row: &Value, k: &str) -> u64 {
    row.get(k).and_then(Value::as_u64).unwrap_or(0)
}

/// "no findings", or, when every block that held something came from the session cache,
/// "no new findings (N found earlier)": the decision still rests on those.
fn no_new_findings(row: &Value) -> String {
    match u(row, "cached_findings_total") {
        0 => "no findings".to_string(),
        n => format!("no new findings ({n} found earlier)"),
    }
}

fn decision_painted(color: bool, d: &str) -> String {
    let code = match d {
        "block" => "1;31",
        "redact" => "1;33",
        "allow" => "32",
        _ => "0",
    };
    sgr(color, code, &format!("{:<6}", d.to_uppercase()))
}

fn secs(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    }
}

/// One `watch` entry: a summary line, then (with `detail`) the places findings were in.
pub fn watch_entry(row: &Value, color: bool, detail: bool, now: i64) -> String {
    let total = u(row, "findings_total");
    let found = if total == 0 {
        sgr(color, "2", &no_new_findings(row))
    } else {
        format!("{total} finding{}: {}", if total == 1 { "" } else { "s" }, labels_text(row, 4))
    };
    let mut out = format!(
        "{:>9}  {}  {}  {}  {}",
        age(&s(row, "ts"), now),
        decision_painted(color, &s(row, "decision")),
        sgr(color, "2", &format!("{:<7}", s(row, "mode"))),
        found,
        sgr(
            color,
            "2",
            &format!(
                "· {} block{} ({} cached) · {}",
                u(row, "blocks_classified") + u(row, "blocks_cached"),
                if u(row, "blocks_classified") + u(row, "blocks_cached") == 1 { "" } else { "s" },
                u(row, "blocks_cached"),
                secs(u(row, "latency_ms"))
            )
        ),
    );
    let errs = row.get("classifier_errors").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
    if errs > 0 {
        out.push_str(&sgr(color, "1;31", &format!("  ⚠ {errs} classifier error(s)")));
    }
    if detail && total > 0 {
        let mut by_at: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
        for f in row.get("findings").and_then(Value::as_array).into_iter().flatten() {
            let at = f.get("at").and_then(Value::as_str).unwrap_or("?").to_string();
            let l = f.get("label").and_then(Value::as_str).unwrap_or("?").to_string();
            *by_at.entry(at).or_default().entry(l).or_default() += 1;
        }
        for (at, labels) in by_at {
            let ls: Vec<String> = labels.iter().map(|(l, n)| if *n > 1 { format!("{l} ×{n}") } else { l.clone() }).collect();
            out.push_str(&format!("\n{:>11}{}  {}", "", sgr(color, "2", &format!("{at:<26}")), ls.join(", ")));
        }
        let shown = row.get("findings").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0) as u64;
        if total > shown {
            out.push_str(&format!("\n{:>11}{}", "", sgr(color, "2", &format!("(+{} more not itemised in the log)", total - shown))));
        }
    }
    out
}

/// The status line: whether this window goes through the router, whether it is up, and its last
/// decision for this session (`session` from Claude Code's status-line input), else the latest.
pub fn status_line(base_url: Option<&str>, up: bool, rows: &[Value], session: Option<&str>, color: bool, now: i64) -> String {
    let shield = "🛡 Belay";
    let Some(base) = base_url.filter(|b| is_local(b)) else {
        return sgr(color, "2", &format!("{shield} off (this window is not routed)"));
    };
    if !up {
        return sgr(color, "1;31", &format!("{shield} router not running at {base}: requests will fail"));
    }
    let mine = session.and_then(|sid| rows.iter().rev().find(|r| r.get("session").and_then(Value::as_str) == Some(sid)));
    let Some(row) = mine.or_else(|| rows.last()) else {
        return format!("{shield} · on · no requests yet");
    };
    let total = u(row, "findings_total");
    let found = if total == 0 { no_new_findings(row) } else { labels_text(row, 2) };
    format!(
        "{shield} · {} · last: {} {} · {} blocks ({} cached) · {} · {}{}",
        s(row, "mode"),
        decision_painted(color, &s(row, "decision")).trim_end(),
        found,
        u(row, "blocks_classified") + u(row, "blocks_cached"),
        u(row, "blocks_cached"),
        secs(u(row, "latency_ms")),
        age(&s(row, "ts"), now),
        if mine.is_none() && session.is_some() { " (other window)" } else { "" }
    )
}

fn is_local(base: &str) -> bool {
    let rest = base.trim().trim_start_matches("http://").trim_start_matches("https://");
    let host = rest.split(['/', ':']).next().unwrap_or("");
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// `host:port` of a local base URL (default port 80).
fn host_port(base: &str) -> Option<String> {
    let rest = base.trim().strip_prefix("http://")?;
    let hp = rest.split('/').next()?;
    Some(if hp.contains(':') && !hp.ends_with(']') { hp.to_string() } else { format!("{hp}:80") })
}

fn router_up(base: &str) -> bool {
    use std::net::ToSocketAddrs;
    let Some(hp) = host_port(base) else { return false };
    let Ok(mut addrs) = hp.to_socket_addrs() else { return false };
    addrs.any(|a| std::net::TcpStream::connect_timeout(&a, Duration::from_millis(250)).is_ok())
}

/// Router rows in the last `max_bytes` of `path` (oldest first).
pub fn tail_rows(path: &Path, max_bytes: u64) -> Vec<Value> {
    let Ok(mut f) = std::fs::File::open(path) else { return Vec::new() };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    let start = len.saturating_sub(max_bytes);
    if f.seek(SeekFrom::Start(start)).is_err() {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = f.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    if start > 0 {
        lines.next(); // a partial first line
    }
    lines.filter(|l| l.contains(EVENT)).filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|v| v.get("event").and_then(Value::as_str) == Some(EVENT)).collect()
}

fn rows_from(paths: &[PathBuf], max_bytes: u64) -> Vec<Value> {
    let mut rows: Vec<Value> = paths.iter().flat_map(|p| tail_rows(p, max_bytes)).collect();
    rows.sort_by_key(|r| parse_ts(&s(r, "ts")).unwrap_or(0));
    rows
}

/// `belay router status-line`: one line for Claude Code's `statusLine` (reads its JSON on stdin
/// for the session id; never fails, never blocks for long).
pub fn run_status_line(paths: &[PathBuf]) {
    let mut input = String::new();
    if !std::io::stdin().is_terminal() {
        let _ = std::io::stdin().take(1 << 20).read_to_string(&mut input);
    }
    let session = serde_json::from_str::<Value>(&input).ok().and_then(|v| v.get("session_id").and_then(Value::as_str).map(String::from));
    let base = std::env::var("ANTHROPIC_BASE_URL").ok();
    let up = base.as_deref().filter(|b| is_local(b)).map(router_up).unwrap_or(false);
    let rows = rows_from(paths, 512 * 1024);
    println!("{}", status_line(base.as_deref(), up, &rows, session.as_deref(), true, now_secs()));
}

/// `belay router watch`: the last `last` decisions, then (with `follow`) new ones as they come.
pub fn run_watch(paths: &[PathBuf], last: usize, follow: bool, detail: bool) {
    let color = color_default();
    let rows = rows_from(paths, 4 * 1024 * 1024);
    let now = now_secs();
    println!("{}", sgr(color, "2", &format!("watching {}", paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(" and "))));
    for r in rows.iter().skip(rows.len().saturating_sub(last)) {
        println!("{}", watch_entry(r, color, detail, now));
    }
    if !follow {
        return;
    }
    println!("{}", sgr(color, "2", "-- new requests (Ctrl+C to stop) --"));
    let mut pos: Vec<u64> = paths.iter().map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)).collect();
    let mut partial: Vec<String> = vec![String::new(); paths.len()];
    loop {
        for (i, p) in paths.iter().enumerate() {
            let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            if len < pos[i] {
                pos[i] = 0; // rotated or truncated
                partial[i].clear();
            }
            if len == pos[i] {
                continue;
            }
            let Ok(mut f) = std::fs::File::open(p) else { continue };
            if f.seek(SeekFrom::Start(pos[i])).is_err() {
                continue;
            }
            let mut buf = Vec::new();
            let _ = (&mut f).take(len - pos[i]).read_to_end(&mut buf);
            pos[i] += buf.len() as u64;
            partial[i].push_str(&String::from_utf8_lossy(&buf));
            while let Some(nl) = partial[i].find('\n') {
                let line: String = partial[i].drain(..=nl).collect();
                if !line.contains(EVENT) {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(line.trim()) {
                    if v.get("event").and_then(Value::as_str) == Some(EVENT) {
                        println!("{}", watch_entry(&v, color, detail, now_secs()));
                        let _ = std::io::stdout().flush();
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(session: &str, decision: &str, labels: &[&str], ts: &str) -> Value {
        json!({
            "ts": ts, "event": EVENT, "session": session, "mode": "observe", "decision": decision,
            "blocks_classified": 2, "blocks_cached": 19, "latency_ms": 420,
            "findings_total": labels.len(),
            "findings": labels.iter().enumerate().map(|(i, l)| json!({"at": format!("messages[{i}].content[0]"), "label": l, "start": 0, "end": 4, "source": "classifier", "value_hmac": "x"})).collect::<Vec<_>>(),
            "classifier_errors": []
        })
    }

    #[test]
    fn timestamps_and_ages() {
        assert_eq!(parse_ts("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_ts("2026-11-26T13:41:01.130Z"), Some(1_795_700_461));
        assert_eq!(parse_ts("nonsense"), None);
        let t = 1_795_700_461;
        assert_eq!(age("2026-11-26T13:41:01Z", t + 2), "just now");
        assert_eq!(age("2026-11-26T13:41:01Z", t + 42), "42s ago");
        assert_eq!(age("2026-11-26T13:41:01Z", t + 300), "5m ago");
        assert_eq!(age("2026-11-26T13:41:01Z", t + 3 * 3600), "3h ago");
    }

    #[test]
    fn labels_are_counted_most_frequent_first() {
        let r = row("s", "redact", &["PII.EMAIL", "SECRET.API_KEY", "PII.EMAIL", "PII.PERSON_NAME", "PII.PHONE"], "2026-11-26T13:41:01Z");
        assert_eq!(labels_text(&r, 2), "PII.EMAIL ×2, PII.PERSON_NAME ×1, +2 more");
        assert_eq!(labels_text(&r, 9), "PII.EMAIL ×2, PII.PERSON_NAME ×1, PII.PHONE ×1, SECRET.API_KEY ×1");
    }

    #[test]
    fn watch_entry_has_decision_labels_places_and_timing_but_no_values() {
        let r = row("s", "redact", &["SECRET.API_KEY", "PII.EMAIL"], "2026-11-26T13:41:01Z");
        let e = watch_entry(&r, false, true, 1_795_700_461 + 60);
        assert!(e.contains("REDACT") && e.contains("observe") && e.contains("2 findings: PII.EMAIL ×1, SECRET.API_KEY ×1"), "{e}");
        assert!(e.contains("21 blocks (19 cached)") && e.contains("420 ms") && e.contains("1m ago"), "{e}");
        assert!(e.contains("messages[0].content[0]") && e.contains("messages[1].content[0]"), "{e}");
        assert!(!e.contains("value_hmac") && !e.contains("\"x\""), "{e}");
        let quiet = watch_entry(&row("s", "allow", &[], "2026-11-26T13:41:01Z"), false, true, 1_795_700_461);
        assert!(quiet.contains("ALLOW") && quiet.contains("no findings") && !quiet.contains('\n'), "{quiet}");
    }

    #[test]
    fn a_request_whose_findings_all_came_from_the_cache_says_so() {
        let mut r = row("s", "redact", &[], "2026-11-26T13:41:01Z");
        r["cached_findings_total"] = json!(3);
        let e = watch_entry(&r, false, true, 1_795_700_461);
        assert!(e.contains("REDACT") && e.contains("no new findings (3 found earlier)") && !e.contains('\n'), "{e}");
        let line = status_line(Some("http://127.0.0.1:8788"), true, &[r], Some("s"), false, 1_795_700_461);
        assert!(line.contains("last: REDACT no new findings (3 found earlier)"), "{line}");
    }

    #[test]
    fn status_line_states() {
        let rows = vec![
            row("a", "redact", &["SECRET.API_KEY"], "2026-11-26T13:40:00Z"),
            row("b", "allow", &[], "2026-11-26T13:41:00Z"),
        ];
        let now = 1_795_700_461;
        let off = status_line(None, false, &rows, Some("a"), false, now);
        assert!(off.contains("off"), "{off}");
        let remote = status_line(Some("https://api.anthropic.com"), true, &rows, Some("a"), false, now);
        assert!(remote.contains("off"), "{remote}");
        let down = status_line(Some("http://127.0.0.1:8788"), false, &rows, Some("a"), false, now);
        assert!(down.contains("not running"), "{down}");
        let mine = status_line(Some("http://127.0.0.1:8788"), true, &rows, Some("a"), false, now);
        assert!(mine.contains("last: REDACT SECRET.API_KEY ×1") && mine.contains("observe") && !mine.contains("other window"), "{mine}");
        let other = status_line(Some("http://127.0.0.1:8788"), true, &rows, Some("zzz"), false, now);
        assert!(other.contains("last: ALLOW no findings") && other.contains("(other window)"), "{other}");
        let empty = status_line(Some("http://localhost:8788"), true, &[], None, false, now);
        assert!(empty.contains("no requests yet"), "{empty}");
    }

    #[test]
    fn tail_reads_only_router_rows_and_skips_a_partial_first_line() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("audit.ndjson");
        let mut text = String::new();
        text.push_str(&json!({"event": "hook/pretooluse", "ts": "2026-11-26T13:00:00Z"}).to_string());
        text.push('\n');
        for i in 0..3 {
            text.push_str(&row("s", "allow", &[], &format!("2026-11-26T13:4{i}:00Z")).to_string());
            text.push('\n');
        }
        std::fs::write(&p, &text).unwrap();
        assert_eq!(tail_rows(&p, 1 << 20).len(), 3);
        let one = text.lines().last().unwrap().len() as u64 + 10;
        assert_eq!(tail_rows(&p, one).len(), 1, "partial first line is skipped");
        assert!(tail_rows(&d.path().join("missing"), 100).is_empty());
    }
}
