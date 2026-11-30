//! Audit sinks. A row describes a decision with labels, offsets and HMACs of
//! values, never raw content or credentials.
//!
//! The `belay` binary plugs in a sink that appends to Belay's hash-chained
//! audit log (`belayd::audit::AuditWriter`); this crate stays independent of
//! the daemon so it builds and tests on its own.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub trait AuditSink: Send + Sync {
    fn record(&self, row: Value);
}

/// Discards rows.
pub struct NullAudit;

impl AuditSink for NullAudit {
    fn record(&self, _row: Value) {}
}

/// Keeps rows in memory (tests, diagnostics).
#[derive(Default)]
pub struct MemoryAudit {
    pub rows: Mutex<Vec<Value>>,
}

impl AuditSink for MemoryAudit {
    fn record(&self, row: Value) {
        self.rows.lock().unwrap_or_else(|e| e.into_inner()).push(row);
    }
}

/// Plain NDJSON append (no hash chain). For standalone use of the crate.
pub struct NdjsonAudit {
    path: PathBuf,
    lock: Mutex<()>,
}

impl NdjsonAudit {
    pub fn new(path: impl Into<PathBuf>) -> NdjsonAudit {
        NdjsonAudit { path: path.into(), lock: Mutex::new(()) }
    }
}

impl AuditSink for NdjsonAudit {
    fn record(&self, row: Value) {
        let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = writeln!(f, "{row}");
        }
    }
}

/// RFC 3339 UTC timestamp with millisecond precision.
pub fn now_rfc3339() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as i64;
    let millis = d.subsec_millis();
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_shape() {
        let ts = now_rfc3339();
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z') && ts.as_bytes()[10] == b'T');
        assert!(ts.starts_with("20"));
    }

    #[test]
    fn ndjson_appends_lines() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a").join("audit.ndjson");
        let sink = NdjsonAudit::new(&p);
        sink.record(serde_json::json!({"a": 1}));
        sink.record(serde_json::json!({"a": 2}));
        let text = std::fs::read_to_string(p).unwrap();
        assert_eq!(text.lines().count(), 2);
    }
}
