//! Tauri commands that feed the React dashboard REAL data.
//!
//! Data is read LOCALLY from `~/.belay/audit.ndjson` and processed with the
//! already-public audit-reader functions — NOT via the daemon (whose `get_posture`
//! is a hardcoded stub). The command JSON intentionally matches what the web
//! `/api/*` routes (`server/src/lib.rs`) return, so the existing React views render
//! unchanged inside the desktop window.
//!
//! The pure data logic is factored into `*_from_rows(rows: &[Value])` functions so
//! it is testable under `cargo test --no-default-features` (no Tauri runtime needed).

use serde_json::Value;

use belay_server::audit_reader;

/// The web routes (`server/src/lib.rs::load_rows`) read the *entire* audit file with
/// no row cap. We mirror that by reading all rows via `belayd::audit::recent`
/// with an effectively-unbounded `n`.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
const ROW_LIMIT: usize = usize::MAX;

/// Path to the local audit store the daemon writes. Resolved through the
/// daemon's own path helper so the LocalSystem daemon and the user desktop always
/// read the SAME file: `~/.belay/audit.ndjson` on Unix,
/// `%PROGRAMDATA%\Belay\audit.ndjson` on Windows.
/// Only used by the Tauri command wrappers (compiled with the `tauri` feature).
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn audit_path() -> String {
    belayd::paths::audit_path().to_string_lossy().into_owned()
}

/// Read the last `n` audit rows (oldest-first). Missing file -> empty vec (never panics).
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn rows(n: usize) -> Vec<Value> {
    belayd::audit::recent(&audit_path(), n)
}

// ──────────────────────────────────────────────────────────────
// Pure data-layer functions (testable without a Tauri runtime)
// ──────────────────────────────────────────────────────────────

/// Posture summary — matches `GET /api/posture`.
pub fn posture_from_rows(rows: &[Value]) -> Value {
    serde_json::to_value(audit_reader::summarize(rows)).unwrap_or_else(|_| serde_json::json!({}))
}

/// Findings list (reversed) — matches `GET /api/findings`.
pub fn findings_from_rows(rows: &[Value]) -> Value {
    audit_reader::to_findings(rows)
}

/// Sessions list — matches `GET /api/sessions`.
pub fn sessions_from_rows(rows: &[Value]) -> Value {
    audit_reader::sessions(rows)
}

/// Fleet summary — matches `GET /api/fleet`. Enterprise-only (paid plane).
#[cfg(feature = "enterprise")]
pub fn fleet_from_rows(rows: &[Value]) -> Value {
    audit_reader::fleet_summary(rows)
}

/// Egress map — matches `GET /api/egress`.
pub fn egress_from_rows(rows: &[Value]) -> Value {
    audit_reader::egress(rows)
}

// ──────────────────────────────────────────────────────────────
// Tauri command wrappers (thin; only compiled with the `tauri` feature)
// ──────────────────────────────────────────────────────────────

#[cfg(feature = "tauri")]
#[tauri::command]
pub async fn get_posture() -> Value {
    posture_from_rows(&rows(ROW_LIMIT))
}

#[cfg(feature = "tauri")]
#[tauri::command]
pub async fn get_findings() -> Value {
    findings_from_rows(&rows(ROW_LIMIT))
}

#[cfg(feature = "tauri")]
#[tauri::command]
pub async fn get_sessions() -> Value {
    sessions_from_rows(&rows(ROW_LIMIT))
}

#[cfg(all(feature = "tauri", feature = "enterprise"))]
#[tauri::command]
pub async fn get_fleet() -> Value {
    fleet_from_rows(&rows(ROW_LIMIT))
}

#[cfg(feature = "tauri")]
#[tauri::command]
pub async fn get_egress() -> Value {
    egress_from_rows(&rows(ROW_LIMIT))
}

// ──────────────────────────────────────────────────────────────
// Live-approval commands (talk to the daemon over UDS)
// ──────────────────────────────────────────────────────────────
//
// These three are the desktop side of the daemon's interactive-approval queue.
// They issue a `command` frame via `crate::uds::request` and return the JSON the
// daemon replies with. Fail-soft for the UI: if the daemon is unreachable,
// `get_pending` degrades to an empty queue rather than erroring the dashboard.

/// Pending approvals snapshot — `{"pending":[...]}`. Daemon-unreachable ⇒ `{"pending":[]}`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_pending() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_pending","args":{}});
    match crate::uds::request(&frame).await {
        Ok(v) => v,
        Err(_) => serde_json::json!({"pending": []}),
    }
}

/// Per-session trust grades — `{"sessions":[{session,grade,demerits}...]}`,
/// worst-first. Daemon-unreachable ⇒ `{"sessions":[]}` so the Overview degrades
/// to an empty trust panel rather than erroring.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_trust() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_trust","args":{}});
    match crate::uds::request(&frame).await {
        Ok(v) => v,
        Err(_) => serde_json::json!({"sessions": []}),
    }
}

/// Resolve a parked approval. Returns the daemon's `{"ok":...}` reply, or an
/// `{"ok":false,"error":...}` string-mapped error if the daemon is unreachable.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn respond_approval(id: String, decision: String, scope: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"respond_approval",
        "args":{"id":id,"decision":decision,"scope":scope}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Active rule-scoped deny mutes — `{"mutes":[{rule,installed_ms,expires_ms,
/// origin,hits}...]}`. Daemon-unreachable ⇒ `{"mutes":[]}` so the Overview
/// panel reads as "nothing muted" rather than erroring.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_deny_mutes() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_deny_mutes","args":{}});
    match crate::uds::request(&frame).await {
        Ok(v) => v,
        Err(_) => serde_json::json!({"mutes": []}),
    }
}

/// Revoke one rule's mute early. Returns `{"ok":true,"removed":bool}`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn revoke_deny_mute(rule: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"revoke_deny_mute","args":{"rule":rule}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Revoke every active mute. Returns `{"ok":true,"removed":N}`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn revoke_all_deny_mutes() -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"revoke_all_deny_mutes","args":{}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Read the daemon's REAL, live protection flag - `{"protection":"on"|"off"}`.
/// Distinct from `get_posture` above: that one reads the local audit summary
/// and has no idea whether protection is paused. This one round-trips to the
/// daemon's in-memory `Approvals::protection_on()` (see the `get_protection_status`
/// arm in `daemon/src/ipc.rs`), the same flag `set_protection` below writes.
///
/// Daemon-unreachable ⇒ `{"protection":"unknown"}`, never a guessed "on" - a
/// caller that cannot confirm the state must not render a confident label
/// (see `TrayPopover.tsx`'s `protection` state).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_protection_status() -> Value {
    let frame = serde_json::json!({
        "type":"command","name":"get_protection_status","args":{}
    });
    match crate::uds::request(&frame).await {
        Ok(v) => v,
        Err(_) => serde_json::json!({"protection": "unknown"}),
    }
}

/// Toggle daemon protection (`on:false` = observe mode). Returns `{"ok":true,"protection":on}`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_protection(on: bool) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_protection","args":{"on":on}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// On-demand AI explanation for a flagged action. Daemon without the `ai`
/// feature answers `{"error":"unknown command"}`, which the web treats as
/// "AI unavailable". Owner-gating is inherited from the 0600 daemon socket.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn explain_action(tool: String, input: Value, rule: Option<String>) -> Value {
    let frame = serde_json::json!({
        "type":"command","name":"explain_action",
        "args":{"tool":tool,"input":input,"rule":rule}
    });
    crate::uds::request(&frame).await.unwrap_or_else(|_| serde_json::json!({"ok": false}))
}

/// Whether the daemon has AI explanations enabled. Fail-soft to disabled.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn ai_status() -> Value {
    let frame = serde_json::json!({"type":"command","name":"ai_status","args":{}});
    crate::uds::request(&frame).await.unwrap_or_else(|_| serde_json::json!({"ok": false, "enabled": false}))
}

/// Fetch the AI explainer settings (mode/provider/model/consent + `key_present`).
/// Daemon without the `ai` feature answers `{"error":"unknown command"}`, which the
/// settings panel renders as unavailable. Owner-gating is inherited from the 0600
/// daemon socket, same as `explain_action`/`ai_status` above.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_ai_config() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_ai_config","args":{}});
    crate::uds::request(&frame).await.unwrap_or_else(|_| serde_json::json!({"ok": false}))
}

/// Persist AI explainer settings. The daemon re-validates (cloud mode requires
/// `cloud_consent`), so a UI bug can never bypass the consent gate — this proxy
/// adds no extra logic, it only forwards.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_ai_config(config: Value) -> Value {
    let frame = serde_json::json!({
        "type":"command","name":"set_ai_config","args":{"config":config}
    });
    crate::uds::request(&frame)
        .await
        .unwrap_or_else(|_| serde_json::json!({"ok": false, "error": "ipc failed"}))
}

/// Persist (or clear, with an empty string) the BYOK cloud API key. Write-only:
/// the daemon stores it owner-only 0600 on disk and never returns it — the
/// response only ever carries `key_present`. This proxy adds no extra logic,
/// it only forwards, same as `set_ai_config` above.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_ai_key(key: String) -> Value {
    let frame = serde_json::json!({
        "type":"command","name":"set_ai_key","args":{"key":key}
    });
    crate::uds::request(&frame)
        .await
        .unwrap_or_else(|_| serde_json::json!({"ok": false, "error": "ipc failed"}))
}

// ──────────────────────────────────────────────────────────────
// Network destination enrichment (owner-gated daemon IPC; feature `netenrich`)
// ──────────────────────────────────────────────────────────────
//
// Display-only owner/ASN/country lookups for egress destinations. A daemon
// built WITHOUT the `netenrich` feature answers `{"error":"unknown
// command"}`, which these fail-soft to a benign "no enrichment"/"disabled"
// shape — same precedent as the AI proxies above. Never gates anything.

/// Enrich `dest` (host[:port]) with owner/ASN/country info. Fail-soft to
/// `{"ok":false}` if the daemon is unreachable or errors.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn enrich_dest(dest: String) -> Value {
    let frame = serde_json::json!({
        "type":"command","name":"enrich_dest","args":{"dest":dest}
    });
    crate::uds::request(&frame).await.unwrap_or_else(|_| serde_json::json!({"ok": false}))
}

/// Whether destination enrichment is currently enabled. Fail-soft to disabled.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_net_enrich() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_net_enrich","args":{}});
    crate::uds::request(&frame)
        .await
        .unwrap_or_else(|_| serde_json::json!({"ok": false, "enabled": false}))
}

/// Read the operator's language. Falls back to English if the daemon is
/// unreachable — the GUI must still render, and English is the source locale
/// every string is guaranteed to have.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_locale() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_locale","args":{}});
    crate::uds::request(&frame)
        .await
        .unwrap_or_else(|_| serde_json::json!({"locale": "en", "supported": ["en"]}))
}

/// Change the operator's language. The daemon refuses an unsupported locale,
/// and that refusal is propagated rather than swallowed: a picker that appears
/// to accept a language it did not save is worse than one that errors.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_locale(locale: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_locale","args":{"locale":locale}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Toggle destination enrichment on/off.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_net_enrich(enabled: bool) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_net_enrich","args":{"enabled":enabled}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

// ──────────────────────────────────────────────────────────────
// Messaging channels (owner-gated daemon IPC; channels build only)
// ──────────────────────────────────────────────────────────────
//
// These proxy the daemon's owner-gated channel commands. The daemon socket is
// already 0600 + peer-uid checked, so no extra gating is added here. A daemon
// built WITHOUT the channels feature answers `{"ok":false,"error":"unknown
// command"}` / `"channels not enabled"`, which the Messaging view renders as a
// disabled state. Never carries secrets: get_channels returns a redacted view.

/// Redacted channels config (platforms / allowlist / inbound shape — no secrets).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_channels() -> Value {
    let frame = serde_json::json!({"type":"command","name":"get_channels","args":{}});
    crate::uds::request(&frame)
        .await
        .unwrap_or_else(|_| serde_json::json!({"ok": false, "error": "daemon unreachable"}))
}

/// Enroll a `(platform, principal)` into the allowlist (live + persisted).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn channel_allow_add(platform: String, principal: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"channel_allow_add",
        "args":{"platform":platform,"principal":principal}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Unenroll a `(platform, principal)` from the allowlist (live + persisted).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn channel_allow_remove(platform: String, principal: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"channel_allow_remove",
        "args":{"platform":platform,"principal":principal}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Start an interactive pairing for `platform`; returns `{ok,code,instructions}`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn channel_pair_start(platform: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"channel_pair_start","args":{"platform":platform}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Upsert a connector's config (credentials) + optionally replace its allowlist.
/// `config` is the platform's field object; `allow` is a list of principal ids.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_channel(
    platform: String,
    config: Value,
    allow: Option<Vec<String>>,
) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_channel",
        "args":{"platform":platform,"config":config,"allow":allow}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Remove a connector's config + its allowlist entries.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn remove_channel(platform: String) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"remove_channel","args":{"platform":platform}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Set (or clear, with `null`) the inbound-receiver config block.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_inbound(inbound: Value) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_inbound","args":{"inbound":inbound}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Administratively enable/disable a configured connector (credentials are kept;
/// only the adapter/verifier is skipped on next start). Mirrors Hermes's platform
/// enable Switch, backed by a real toggle rather than a decorative one.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_channel_enabled(platform: String, enabled: bool) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"set_channel_enabled","args":{"platform":platform,"enabled":enabled}
    });
    crate::uds::request(&frame).await.map_err(|e| e.to_string())
}

/// Open a URL in the OS's default browser — never the app's own webview, which
/// would navigate the UI away to that page. Used by the Messaging setup guide /
/// per-field docs links. Only ever called with static, hardcoded reference URLs
/// baked into the frontend (never a user-supplied/remote value), but the guard
/// below still fails closed on anything that isn't a plain https:// URL.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn open_external_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err("refusing to open a non-https URL".into());
    }
    tokio::task::spawn_blocking(move || open::that(&url).map_err(|e| e.to_string()))
        .await
        .map_err(|e| format!("open task panicked: {e}"))?
}

/// Restart the daemon so a channels.json change takes effect: ask it to exit
/// (it acks, then exits ~300ms later), wait for the socket to free, then respawn
/// a fresh daemon that re-reads the config. Used by the Messaging save flow.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn restart_daemon() -> Result<Value, String> {
    let frame = serde_json::json!({"type":"command","name":"shutdown","args":{}});
    let _ = crate::uds::request(&frame).await; // best-effort; may already be down
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    ensure_daemon().await;
    Ok(serde_json::json!({"ok": true}))
}

// ──────────────────────────────────────────────────────────────
// Host / EDR commands (daemon IPC over UDS — piece 2 stateful path + reads)
// ──────────────────────────────────────────────────────────────
//
// Each issues a `command` frame via `crate::uds::request` to the daemon.
// READS fail soft (daemon-unreachable ⇒ a benign default so the dashboard
// renders); MUTATIONS surface a string error so the UI can toast it. Daemon
// command names and arg shapes mirror `daemon/src/ipc.rs::host_command_stateful`
// and the piece-1 read handlers; the TS contract is `web/src/lib/hostTypes.ts`.

/// Read a daemon `command`, returning `default` if the daemon is unreachable.
#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn host_read(name: &str, default: Value) -> Value {
    let frame = serde_json::json!({"type":"command","name":name,"args":{}});
    crate::uds::request(&frame).await.unwrap_or(default)
}

/// Hardening posture (`HardeningPosture`). Default ⇒ perfect score, no checks.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_hardening_posture() -> Value {
    host_read("get_hardening_posture", serde_json::json!({"score":100,"checks":[]})).await
}

/// Vulnerability posture (`VulnPosture`). Returns the last `scan_host_vuln`
/// result (stamped with `scanned_at`/`job_id`) if one exists, else proxies the
/// daemon; default ⇒ empty posture.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_vuln_posture() -> Value {
    if let Some(v) = vuln_cache().lock().ok().and_then(|c| c.clone()) {
        return v;
    }
    host_read(
        "get_vuln_posture",
        serde_json::json!({"scanned_at":null,"job_id":null,"total":0,
                           "critical":0,"high":0,"medium":0,"low":0,"findings":[]}),
    )
    .await
}

/// Least-privilege firewall proposal (`ProposedRuleset`). Default ⇒ empty.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_proposed_ruleset() -> Value {
    host_read(
        "get_proposed_ruleset",
        serde_json::json!({"description":"unavailable","rules":[],"generated_at":""}),
    )
    .await
}

/// One-click auto-setup proposal (`ProposedRuleset`): auto-detect the system and
/// propose a least-privilege ruleset pre-filled for confirm. Default ⇒ empty.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_auto_proposed_ruleset() -> Value {
    host_read(
        "get_auto_proposed_ruleset",
        serde_json::json!({"description":"unavailable","rules":[],"generated_at":""}),
    )
    .await
}

/// Live firewall status (`FirewallStatus`). Default ⇒ inactive/off.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_firewall_status() -> Value {
    host_read(
        "get_firewall_status",
        serde_json::json!({"active":false,"mode":"off","handle":null,
                           "revert_deadline":null,"rule_count":0}),
    )
    .await
}

/// Operator egress allowlist (`EgressRule[]`). Default ⇒ empty array.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_egress_allowlist() -> Value {
    host_read("get_egress_allowlist", serde_json::json!([])).await
}

/// Active SSH bans (`Ban[]`). Default ⇒ empty array.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn list_bans() -> Value {
    host_read("get_ssh_bans", serde_json::json!([])).await
}

/// Send a mutating daemon command and require `{"ok":true}` in the reply.
#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn host_mutate_ok(name: &str, args: Value) -> Result<(), String> {
    let frame = serde_json::json!({"type":"command","name":name,"args":args});
    let reply = crate::uds::request(&frame).await.map_err(|e| e.to_string())?;
    if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(())
    } else {
        Err(reply
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("daemon rejected the request")
            .to_string())
    }
}

/// Apply a firewall ruleset with the dead-man's-switch. Returns
/// `{revertDeadline, handle}` (camelCase per the TS contract) on success.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn apply_firewall(ruleset: Value) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"firewall_apply","args":{"ruleset":ruleset}
    });
    let reply = crate::uds::request(&frame).await.map_err(|e| e.to_string())?;
    if reply.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        Ok(serde_json::json!({
            "revertDeadline": reply.get("revert_deadline").cloned().unwrap_or(Value::Null),
            "handle": reply.get("handle").cloned().unwrap_or(Value::Null),
        }))
    } else {
        Err(reply
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("firewall apply failed")
            .to_string())
    }
}

/// Confirm a pending firewall change (keep it; cancel the auto-revert).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn confirm_firewall(handle: String) -> Result<(), String> {
    host_mutate_ok("firewall_confirm", serde_json::json!({"handle":handle})).await
}

/// Revert a pending firewall change immediately.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn revert_firewall(handle: String) -> Result<(), String> {
    host_mutate_ok("firewall_revert", serde_json::json!({"handle":handle})).await
}

/// Add an egress allowlist rule; returns the stored `EgressRule` (with id).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn add_egress_rule(rule: Value) -> Result<Value, String> {
    let frame = serde_json::json!({
        "type":"command","name":"egress_add","args":{"rule":rule}
    });
    let reply = crate::uds::request(&frame).await.map_err(|e| e.to_string())?;
    // egress_add returns the rule DTO on success, or {"ok":false,"error":...}.
    if reply.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        return Err(reply
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("egress rule rejected")
            .to_string());
    }
    Ok(reply)
}

/// Remove an egress allowlist rule by id.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn remove_egress_rule(id: String) -> Result<(), String> {
    host_mutate_ok("egress_remove", serde_json::json!({"id":id})).await
}

/// Set the egress mode ("off" | "monitor" | "enforce").
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_egress_mode(mode: String) -> Result<(), String> {
    host_mutate_ok("egress_mode", serde_json::json!({"mode":mode})).await
}

/// Toggle inline NFQUEUE egress enforcement.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_inline_egress(enabled: bool) -> Result<(), String> {
    host_mutate_ok("set_inline_egress", serde_json::json!({"enabled":enabled})).await
}

/// Lift an SSH ban by id.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn unban(id: String) -> Result<(), String> {
    host_mutate_ok("ssh_unban", serde_json::json!({"id":id})).await
}

// ──────────────────────────────────────────────────────────────
// Host scan / quarantine / ssh-guard / schedule (in-process, daemon-free)
// ──────────────────────────────────────────────────────────────
//
// These operate on `~/.belay/` state directly (the desktop binary links
// `belayd` + `belay-server`), so they do not round-trip the daemon:
//   - host scan reuses `belay_server::run_host_scan_json` — the SAME bounded
//     YARA scan + JSON mapping the `POST /api/host/scan` route uses;
//   - quarantine lists/removes files under `~/.belay/quarantine`;
//   - the ssh-guard config and scan schedule are small JSON files that round-trip
//     get/set, with sensible defaults when absent — delegated to the shared
//     `belayd::host_config` module so they match the server routes exactly.
// TS contract: `web/src/lib/hostTypes.ts` (HostFinding, QuarantineEntry,
// SshGuardConfig, ScanSchedule).

// ── Host scan ─────────────────────────────────────────────────────────────────

/// In-process cache shared between `run_host_scan` and `get_scan_results`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
fn scan_cache() -> &'static std::sync::Mutex<Vec<Value>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Vec<Value>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Run a bounded malware scan over `$HOME`, cache the findings, and return a job
/// handle. Mirrors `POST /api/host/scan` but in-process (no daemon round-trip).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn run_host_scan(options: Value) -> Result<Value, String> {
    // Quick (default false) reads only the top level of the home dir; Full walks
    // subdirectories with the bounded malware-pass collector. Honouring this is
    // what makes the Full/Quick selector mean something (it was a no-op before).
    let quick = options.get("quick").and_then(|v| v.as_bool()).unwrap_or(false);
    // User profile root: %USERPROFILE% on Windows (no $HOME there), else $HOME.
    let scope = std::path::PathBuf::from(
        std::env::var(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .unwrap_or_else(|_| ".".into()),
    );
    // CPU-bound (file reads + YARA) — keep it off the async runtime threads.
    let (findings, scanned) = tokio::task::spawn_blocking(move || {
        belay_server::run_host_scan_json_ext(&scope, 200, !quick)
    })
    .await
    .map_err(|e| format!("host scan task failed: {e}"))?;
    if let Ok(mut cache) = scan_cache().lock() {
        *cache = findings;
    }
    // `scanned` lets the UI show "scanned N files — no threats" so a clean scan
    // is visibly a completed scan, not a no-op.
    Ok(serde_json::json!({ "jobId": "host-scan", "scanned": scanned }))
}

/// Return the findings from the most recent `run_host_scan` (`HostFinding[]`).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn get_scan_results(job_id: Option<String>) -> Value {
    let _ = job_id; // single in-process cache; the handle is informational
    let results = scan_cache().lock().map(|c| c.clone()).unwrap_or_default();
    Value::Array(results)
}

// ── Vulnerability scan ──────────────────────────────────────────────────────────

/// In-process cache holding the last `scan_host_vuln` posture, served by
/// `get_vuln_posture` so the dashboard shows the last scan's stamps.
#[cfg(all(feature = "tauri", feature = "tokio"))]
fn vuln_cache() -> &'static std::sync::Mutex<Option<Value>> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Option<Value>>> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(None))
}

/// Stamp a daemon-provided vuln posture with `scanned_at` / `job_id` and return
/// `(value_to_cache, {jobId} handle)`. Pure and feature-gate-free so the scan's
/// carry-through behaviour is unit-testable without a running daemon.
///
/// The input MUST be the posture the daemon returned. The daemon binary is the
/// single source of truth for advisory data (it is built for the host's real
/// ecosystem, e.g. Debian:sid); the desktop binary carries its own, possibly
/// mismatched, bundle. This helper only stamps — it never recomputes — so the
/// daemon's `supported`/`findings` survive verbatim.
fn finalize_vuln_scan(mut posture: Value, secs: u64) -> (Value, Value) {
    let job_id = format!("vuln-{secs}");
    if let Some(obj) = posture.as_object_mut() {
        obj.insert(
            "scanned_at".into(),
            Value::String(belayd::host_config::rfc3339_utc(secs)),
        );
        obj.insert("job_id".into(), Value::String(job_id.clone()));
    }
    (posture, serde_json::json!({ "jobId": job_id }))
}

/// Refresh the vuln posture by asking the DAEMON to recompute it (over the UDS,
/// same as `get_vuln_posture`'s initial read), stamp `scanned_at`/`job_id`, cache
/// it for `get_vuln_posture`, and return a `{ jobId }` handle. Mirrors
/// `POST /api/host/vuln/scan`.
///
/// It deliberately does NOT compute the posture in-process: the desktop binary's
/// compiled-in advisory bundle can differ from the host's ecosystem (it defaults
/// to Debian:12), which made a working on-load posture flip to "Not available"
/// the moment the user pressed Scan. Delegating to the daemon keeps one source of
/// truth and means the desktop binary never needs the ecosystem baked in.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn scan_host_vuln() -> Result<Value, String> {
    let default = serde_json::json!({
        "scanned_at": null, "job_id": null, "total": 0,
        "critical": 0, "high": 0, "medium": 0, "low": 0, "findings": []
    });
    let posture = host_read("get_vuln_posture", default).await;

    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (cached, handle) = finalize_vuln_scan(posture, secs);
    if let Ok(mut cache) = vuln_cache().lock() {
        *cache = Some(cached);
    }
    Ok(handle)
}

// ── Scan schedule ─────────────────────────────────────────────────────────────

/// Read the persisted scan schedule (`ScanSchedule`), or defaults when unset.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn get_host_scan_schedule() -> Value {
    belayd::host_config::scan_schedule()
}

/// Persist the scan schedule.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn set_host_scan_schedule(schedule: Value) -> Result<(), String> {
    belayd::host_config::set_scan_schedule(&schedule)
}

// ── Quarantine ────────────────────────────────────────────────────────────────

/// List files currently under `~/.belay/quarantine` as `QuarantineEntry[]`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn list_quarantine() -> Value {
    Value::Array(belayd::host_config::list_quarantine())
}

/// Restore a quarantined file (unavailable until the metadata store lands).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn restore_quarantine(id: String) -> Result<(), String> {
    belayd::host_config::restore_quarantine(&id)
}

/// Permanently delete a quarantined file by id (its filename).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn delete_quarantine(id: String) -> Result<(), String> {
    belayd::host_config::delete_quarantine(&id)
}

// ── Skills ────────────────────────────────────────────────────────────────────

/// List installed agent skills as `SkillSummary[]` — enumerated identity,
/// current scan verdict, and baseline-drift state for each.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn list_skills() -> Value {
    belayd::skills::skills_summary_json()
}

/// Re-approve an installed skill: snapshot its CURRENT manifest as the approved
/// baseline (the "yes, this update is fine" action behind `belay skill-approve`).
/// `path` is the skill directory as returned in `SkillSummary.path`. Returns the
/// baseline permission list; errors if the dir has no parseable `SKILL.md`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn approve_skill(path: String) -> Result<Vec<String>, String> {
    belayd::skills::approve(std::path::Path::new(&path))
}

// ── SSH guard ─────────────────────────────────────────────────────────────────

/// Read the persisted SSH-guard config (`SshGuardConfig`), or defaults when unset.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn get_ssh_guard() -> Value {
    belayd::host_config::ssh_guard()
}

/// Persist an SSH-guard config patch (merged over the current/default config).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn set_ssh_guard(config: Value) -> Result<(), String> {
    belayd::host_config::set_ssh_guard(&config)
}

// ──────────────────────────────────────────────────────────────
// Shell-out commands (invoke the `belay` binary, no heavy crate deps)
// ──────────────────────────────────────────────────────────────

/// Result of `belay scan <path> --format json`.
#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct ScanFinding {
    pub rule_id: String,
    pub severity: String,
    pub reason: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct ScanResult {
    pub score: i64,
    pub severity: String,
    pub recommendation: String,
    pub findings: Vec<ScanFinding>,
}

/// Result of one element from `belay detect --json`.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct DetectedAgentDto {
    pub name: String,
    pub settings: Vec<String>,
    pub risky: Vec<String>,
    pub interception: String,
    pub mcp_config: Vec<String>,
    // `default` keeps this tolerant of an older `belay` binary that
    // predates these fields (the sidecar should match, but be defensive).
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub protected: bool,
}

/// Search `path_var` (a `$PATH`-style value) for an executable named `name` and
/// return its ABSOLUTE path. Pure over its input so it is unit-testable.
///
/// Resolving the fallback to an absolute path matters: the spawned `belay`
/// then runs `protect`, which embeds *its own* path into the agent hook. If we
/// spawn a bare name, a hook installed off a non-absolute path can fail later
/// with "belay: not found". Returning an absolute path keeps the whole
/// chain anchored regardless of the caller's runtime `$PATH`.
fn which_in(name: &str, path_var: Option<std::ffi::OsString>) -> Option<std::path::PathBuf> {
    let paths = path_var?;
    for dir in std::env::split_paths(&paths) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(std::fs::canonicalize(&cand).unwrap_or(cand));
        }
    }
    None
}

/// `which_in` against the live `$PATH`.
fn which_in_path(name: &str) -> Option<std::path::PathBuf> {
    which_in(name, std::env::var_os("PATH"))
}

/// The daemon binary's file name for this platform. `belay.exe` on Windows
/// (the sidecar and the built binary both carry the `.exe` suffix), else
/// `belay`. Pure — unit-testable without env/fs.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn belay_bin_name() -> &'static str {
    if cfg!(windows) {
        "belay.exe"
    } else {
        "belay"
    }
}

/// Resolve the `belay` binary path using a four-step priority:
///  (a) `$BELAY_BIN` env var (absolute path or name);
///  (b) sibling of the current executable (desktop app bundle layout);
///  (c) absolute path resolved from `$PATH`;
///  (d) bare `"belay"` (last-resort PATH lookup at spawn time).
fn belay_bin() -> std::path::PathBuf {
    // (a) explicit env override
    if let Ok(val) = std::env::var("BELAY_BIN") {
        return std::path::PathBuf::from(val);
    }
    // (b) sibling of current exe (`.exe` suffix on Windows)
    if let Some(parent) = std::env::current_exe().ok().and_then(|e| e.parent().map(|p| p.to_path_buf())) {
        let candidate = parent.join(belay_bin_name());
        if candidate.is_file() {
            return candidate;
        }
    }
    // (c) resolve via $PATH to an ABSOLUTE path (so an installed hook can't end
    // up anchored to a bare name that fails at the agent's runtime)
    if let Some(abs) = which_in_path("belay") {
        return abs;
    }
    // (d) last resort: bare name (spawn-time PATH lookup)
    std::path::PathBuf::from("belay")
}

/// Build a `tokio::process::Command` that never flashes a console window on
/// Windows. `belay.exe` and `sc.exe` are console-subsystem binaries, so a GUI
/// app spawning them with the default flags pops a terminal window for the whole
/// life of the child - and the read commands the dashboard runs on every tab
/// switch (detect/scan/status) would each flash one. CREATE_NO_WINDOW
/// (0x08000000) suppresses it. No-op on non-Windows (returns a plain Command).
#[cfg(all(feature = "tauri", feature = "tokio"))]
fn hidden_command<S: AsRef<std::ffi::OsStr>>(program: S) -> tokio::process::Command {
    // `mut` is only used on Windows (creation_flags); harmless elsewhere.
    #[allow(unused_mut)]
    let mut cmd = tokio::process::Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000);
    cmd
}

/// How long `ensure_daemon` waits for an installed service to answer, in
/// half-second tries.
#[cfg(all(feature = "tauri", feature = "tokio"))]
const SERVICE_WAIT_TRIES: u32 = 40;

/// Whether the app may start its own daemon when none answers. Not on Windows
/// with the Belay service installed: the service and a daemon started here
/// serve the same named pipe, which admits a single owner, so a daemon the app
/// starts while the service is down holds the pipe and every later start of
/// the service fails ("Access is denied") until that daemon exits. That is what
/// left the service stopped after an upgrade. Pure, for tests.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn may_start_user_daemon(service_installed: bool) -> bool {
    !(cfg!(windows) && service_installed)
}

/// On launch, make sure the daemon is reachable; if its UDS socket can't be
/// connected, spawn `belay daemon` so the host features work out of the box
/// (status, firewall proposals, scans, approval queue) instead of failing with
/// "daemon is not running".
///
/// NOTE: a desktop-spawned daemon runs UNPRIVILEGED. Firewall *enforcement*
/// (applying rules via netfilter) needs root — install the systemd unit
/// (`packaging/belay.service`) for that. This fallback still powers every
/// read path and surfaces a clear permission error on apply rather than ENOENT.
#[cfg(all(feature = "tauri", feature = "tokio"))]
pub async fn ensure_daemon() {
    // Already reachable (e.g. systemd already runs it)? A cheap unauthenticated
    // read the daemon answers — avoids double-spawning.
    let probe = serde_json::json!({"type": "command", "name": "get_posture", "args": {}});
    if crate::uds::request(&probe).await.is_ok() {
        return;
    }
    if !may_start_user_daemon(boot_start_enabled().await) {
        // The service is installed but not answering yet: starting at logon,
        // restarting, or just started by an upgrade. Give it time to bind.
        for _ in 0..SERVICE_WAIT_TRIES {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            if crate::uds::request(&probe).await.is_ok() {
                return;
            }
        }
        eprintln!(
            "belay: the Belay service is installed but not answering; not starting a \
             second daemon, which would keep the service from starting. Start it with: sc start Belay"
        );
        return;
    }
    let bin = belay_bin();
    // Detached: the child keeps running after this handle drops (tokio does not
    // kill on drop by default), and the daemon binds the socket on startup.
    // Hidden on Windows (see hidden_command): the console-subsystem belay.exe
    // would otherwise pop a stray terminal window the user must not close
    // (closing it kills the daemon).
    let mut cmd = hidden_command(&bin);
    cmd.arg("daemon");
    match cmd.spawn() {
        Ok(_child) => eprintln!("belay: auto-started daemon ({bin:?})"),
        Err(e) => eprintln!("belay: could not auto-start daemon ({bin:?}): {e}"),
    }
}

/// On launch, run `belay router autostart resume`: when the router's logon
/// entry is on and no router is running, it starts the router as logon
/// would. An upgrade stops every Belay program and the installer opens this
/// app at the end, so this is what brings the router back without a sign-out.
/// Best-effort and silent: `belay` decides, and reports nothing to the UI.
#[cfg(all(feature = "tauri", feature = "tokio"))]
pub async fn resume_router() {
    // No pipes: resume starts the router, which would hold a pipe open (see
    // run_belay_without_pipes).
    if let Err(e) = run_belay_without_pipes(&["router", "autostart", "resume"]).await {
        eprintln!("belay: router resume failed: {e}");
    }
}

// ──────────────────────────────────────────────────────────────
// "Route Claude Code through Belay" switch.
//
// Where machine-wide routing is supported (Windows) the switch is the machine's:
// `belay router protect enable | disable`, run behind the elevation prompt, sets
// Claude Code's API address and Belay's hooks for every account, and turning it
// off needs an administrator like turning it on. The router itself is started as
// the signed-in user, never elevated.
//
// Elsewhere it is the account's own: `belay router install | uninstall --agent
// claude-code`, which edits ~/.claude/settings.json and needs no rights.
// ──────────────────────────────────────────────────────────────

/// The switch's state from `belay router status --json` (`None`: that command
/// failed, e.g. belay-router is not installed). The switch is shown only
/// where `install` also keeps the router running (autostart); elsewhere
/// pointing Claude Code at a router nobody starts would cut it off.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn router_setup_view(status: Option<Value>) -> Value {
    let Some(s) = status else {
        return serde_json::json!({ "supported": false });
    };
    let claude = &s["claude_code"];
    let machine = &s["machine"];
    let machine_wide = machine["supported"] == true;
    // What the switch shows. Machine-wide, it is the administrator's switch: on from the
    // moment it is set, also while the router is still starting and nothing is routed yet.
    let on = if machine_wide { machine["switch"] == "on" } else { claude["routed"] == true };
    serde_json::json!({
        "supported": s["autostart_supported"] == true,
        "on": on,
        "machine": machine_wide,
        "switch": machine["switch"],
        "state": machine["state"],
        "routed_by": claude["routed_by"],
        "problems": machine["problems"].as_array().cloned().unwrap_or_default(),
        "routed": claude["routed"] == true,
        "other_base_url": claude["other_base_url"],
        "error": claude["error"],
        "codex_routed": s["codex"]["routed"] == true,
        "autostart": s["autostart"] == true,
        "running": s["running"] == true,
        "port": s["port"],
    })
}

#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn router_status() -> Option<Value> {
    let out = hidden_command(belay_bin()).args(["router", "status", "--json"]).output().await.ok()?;
    if !out.status.success() {
        return None;
    }
    serde_json::from_slice(&out.stdout).ok()
}

/// Run `belay <args>` and wait for it, with no pipes: stdout is discarded and
/// stderr goes to a temporary file. `router install` (and `resume`) can start
/// the router as a long-lived background process, and on Windows that process
/// inherits `belay`'s inheritable handles; with a stdout/stderr pipe, reading
/// the output would wait until the router exits. A file has no such wait.
/// `Err` carries the last line `belay` wrote to stderr.
#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn run_belay_without_pipes(args: &[&str]) -> Result<(), String> {
    let what = args.iter().take(3).copied().collect::<Vec<_>>().join(" ");
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let err_path = std::env::temp_dir().join(format!("belay-desktop-{}-{nanos}.err", std::process::id()));
    let err_file = std::fs::File::create(&err_path).map_err(|e| format!("Failed to create {}: {e}", err_path.display()))?;
    let status = hidden_command(belay_bin())
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(err_file))
        .status()
        .await;
    let stderr = std::fs::read_to_string(&err_path).unwrap_or_default();
    let _ = std::fs::remove_file(&err_path);
    let status = status.map_err(|e| format!("Failed to launch belay: {e}"))?;
    if status.success() {
        return Ok(());
    }
    Err(last_error_line(&stderr).unwrap_or_else(|| format!("belay {what} failed ({status})")))
}

/// The last non-empty line of `belay`'s stderr, without the `belay router: ` prefix.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn last_error_line(stderr: &str) -> Option<String> {
    stderr
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.trim_start_matches("belay router: ").to_string())
}

/// The PowerShell that runs `bin args..` behind the Windows elevation prompt, waits for it
/// and exits with its exit code; 1223 (ERROR_CANCELLED) when the prompt was declined or
/// could not be shown. The elevated program gets no window.
#[cfg_attr(not(all(feature = "tauri", windows)), allow(dead_code))]
fn elevated_script(bin: &str, args: &[&str]) -> String {
    let quote = |s: &str| format!("'{}'", s.replace('\'', "''"));
    let list = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(",");
    format!(
        "try {{ $p = Start-Process -FilePath {} -ArgumentList {list} -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop; \
         exit $p.ExitCode }} catch {{ exit 1223 }}",
        quote(bin)
    )
}

/// What a finished elevated run means for the user. `code`: the exit code, if any.
#[cfg_attr(not(all(feature = "tauri", windows)), allow(dead_code))]
fn elevated_outcome(what: &str, code: Option<i32>) -> Result<(), String> {
    match code {
        Some(0) => Ok(()),
        Some(1223) => Err("Administrator rights were not given, so nothing was changed.".to_string()),
        Some(c) => Err(format!("`belay {what}` did not succeed (exit code {c}). `belay router status` in a terminal says what is wrong.")),
        None => Err(format!("`belay {what}` was ended before it finished.")),
    }
}

/// Run `belay <args>` behind the OS elevation prompt and wait for it. Windows only: the
/// machine-wide switch exists only there.
#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn run_belay_elevated(args: &[&str]) -> Result<(), String> {
    let what = args.join(" ");
    #[cfg(windows)]
    {
        // Only the program installed next to this app runs behind the prompt. `$BELAY_BIN`
        // and `PATH` are the account's to set, and must not choose what an administrator
        // approves.
        let bin = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.join(belay_bin_name())))
            .filter(|bin| bin.is_file())
            .ok_or_else(|| format!("`belay {what}` needs administrator rights, and the belay program was not found next to this app"))?
            .to_string_lossy()
            .to_string();
        let status = hidden_command("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &elevated_script(&bin, args)])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .await
            .map_err(|e| format!("could not open the Administrator prompt: {e}"))?;
        elevated_outcome(&what, status.code())
    }
    #[cfg(not(windows))]
    {
        Err(format!("`belay {what}` needs administrator rights, and this platform has no machine-wide switch"))
    }
}

/// Start the supervised router as the signed-in user (`belay router start`): what the switch
/// offers when routing is on and the router is not running. No rights needed.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn start_router() -> Result<Value, String> {
    run_belay_without_pipes(&["router", "start"]).await?;
    Ok(router_setup_view(router_status().await))
}

/// State for the routing switch: `{ supported, on, machine, switch, state, routed_by,
/// problems, routed, other_base_url, error, codex_routed, autostart, running, port }`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_router_setup() -> Value {
    router_setup_view(router_status().await)
}

/// Machine-wide (Windows), the change is made behind the elevation prompt and nothing
/// changes when that is declined:
/// * On: the router is started first, as this user (`belay router start`), then
///   `belay router protect enable` elevated, which arms routing at once when the router
///   answers. If it does not answer yet, routing is on and not armed: Claude Code is not
///   routed, nothing is blocked, and the Belay service arms it once the router is there.
/// * Off: `belay router protect disable` elevated; then this account's own copy of the
///   routing and the hooks is removed (no rights needed), and its logon entry unless Codex
///   still uses the router.
///
/// Elsewhere: `belay router install | uninstall --agent claude-code` as the user. Install
/// refuses to replace an address it did not set, and that error is returned.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_router_setup(enabled: bool) -> Result<Value, String> {
    let machine_wide = router_setup_view(router_status().await)["machine"] == true;
    match (machine_wide, enabled) {
        (true, true) => {
            let started = run_belay_without_pipes(&["router", "start"]).await;
            run_belay_elevated(&["router", "protect", "enable"]).await?;
            if let Err(e) = started {
                return Err(format!("Routing is on, but the router did not start, so nothing is routed yet: {e}"));
            }
        }
        (true, false) => {
            run_belay_elevated(&["router", "protect", "disable"]).await?;
            // Best-effort: there may be nothing of this account's own to remove.
            let _ = run_belay_without_pipes(&["router", "uninstall", "--agent", "claude-code"]).await;
            let _ = run_belay_without_pipes(&["router", "uninstall", "--agent", "claude-code", "--hooks"]).await;
            if router_setup_view(router_status().await)["codex_routed"] != true {
                let _ = run_belay_without_pipes(&["router", "autostart", "disable"]).await;
            }
        }
        (false, true) => run_belay_without_pipes(&["router", "install", "--agent", "claude-code"]).await?,
        (false, false) => {
            run_belay_without_pipes(&["router", "uninstall", "--agent", "claude-code"]).await?;
            if router_setup_view(router_status().await)["codex_routed"] != true {
                run_belay_without_pipes(&["router", "autostart", "disable"]).await?;
            }
        }
    }
    Ok(router_setup_view(router_status().await))
}

// ──────────────────────────────────────────────────────────────
// Boot-start (autostart) toggle - GUI control over the OS service.
// ──────────────────────────────────────────────────────────────
// get_boot_start does a read-only OS query (no privilege). set_boot_start runs
// the existing `belay install-service --enable|--uninstall` ELEVATED, since
// writing the systemd unit / launchd plist / SCM service needs privilege. The OS
// shows the elevation prompt (UAC / pkexec / osascript); the state changes only
// after the user approves it, so the UI re-queries get_boot_start afterwards.

/// True if Belay's boot-start service is currently installed/enabled. Read-only,
/// no privilege. Paths mirror src/bin/belay.rs (run_install_service /
/// uninstall_boot_service) and daemon/src/service.rs.
#[cfg(all(feature = "tauri", feature = "tokio"))]
async fn boot_start_enabled() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = tokio::process::Command::new("systemctl")
            .args(["is-enabled", "belay.service"])
            .output()
            .await
        {
            if String::from_utf8_lossy(&out.stdout).trim() == "enabled" {
                return true;
            }
        }
        std::path::Path::new("/etc/systemd/system/belay.service").exists()
    }
    #[cfg(target_os = "macos")]
    {
        std::path::Path::new("/Library/LaunchDaemons/com.secblok.belay.plist").exists()
    }
    #[cfg(target_os = "windows")]
    {
        hidden_command("sc")
            .args(["query", "Belay"])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Boot-start state for the GUI toggle: `{ enabled, supported }`.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn get_boot_start() -> Value {
    serde_json::json!({ "enabled": boot_start_enabled().await, "supported": true })
}

/// Enable/disable boot-start by launching `belay install-service` behind an OS
/// elevation prompt. Returns once the prompt is launched; the change applies
/// after the user approves it (the caller re-queries get_boot_start to confirm).
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn set_boot_start(enabled: bool) -> Result<Value, String> {
    let bin = belay_bin();
    let bin_s = bin.to_string_lossy().to_string();
    let action = if enabled { "--enable" } else { "--uninstall" };
    spawn_elevated_install_service(&bin_s, action)?;
    Ok(serde_json::json!({ "ok": true, "pending": true }))
}

/// Launch `belay install-service <action>` with an OS-native elevation prompt
/// (UAC on Windows, pkexec on Linux, osascript on macOS). Detached: the elevated
/// process is interactive, so we do not wait on it.
#[cfg(all(feature = "tauri", feature = "tokio"))]
fn spawn_elevated_install_service(bin: &str, action: &str) -> Result<(), String> {
    use std::process::Command;
    #[cfg(target_os = "windows")]
    {
        // Start-Process -Verb RunAs triggers the UAC consent dialog. Single-quote
        // the path (spaces safe) and double any embedded quote for PowerShell.
        let ps = format!(
            "Start-Process -FilePath '{}' -ArgumentList 'install-service','{}' -Verb RunAs",
            bin.replace('\'', "''"),
            action
        );
        // Hide the launcher's own console flash; the UAC consent dialog (a
        // separate secure-desktop prompt from Start-Process -Verb RunAs) still shows.
        use std::os::windows::process::CommandExt;
        Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .creation_flags(0x0800_0000)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("could not open the Administrator prompt: {e}"))
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("pkexec")
            .arg(bin)
            .args(["install-service", action])
            .spawn()
            .map(|_| ())
            .map_err(|e| {
                format!("could not launch pkexec (is a polkit agent running?): {e}. Run manually: sudo {bin} install-service {action}")
            })
    }
    #[cfg(target_os = "macos")]
    {
        let inner = format!("{bin} install-service {action}");
        let script = format!(
            "do shell script \"{}\" with administrator privileges",
            inner.replace('\\', "\\\\").replace('"', "\\\"")
        );
        Command::new("osascript")
            .args(["-e", &script])
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("could not run osascript: {e}"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = (bin, action);
        Err("boot-start toggle is not supported on this platform".to_string())
    }
}

// ──────────────────────────────────────────────────────────────
// In-app updater - check + install, driven by a dashboard banner.
// ──────────────────────────────────────────────────────────────
// The updater plugin verifies each update's minisign signature against the
// pubkey baked into tauri.conf.json before installing, so an unsigned/tampered
// update is rejected. These wrap the Rust updater API so the frontend can show
// an "Update available -> Install" prompt without touching plugin permissions.

/// Check the configured endpoint for a newer signed release.
/// Returns `{ available, version?, current?, notes? }`; fail-soft to unavailable.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn check_update(app: tauri::AppHandle) -> Value {
    use tauri_plugin_updater::UpdaterExt;
    let updater = match app.updater() {
        Ok(u) => u,
        Err(e) => return serde_json::json!({ "available": false, "error": e.to_string() }),
    };
    match updater.check().await {
        Ok(Some(u)) => serde_json::json!({
            "available": true,
            "version": u.version,
            "current": u.current_version,
            "notes": u.body,
        }),
        Ok(None) => serde_json::json!({ "available": false }),
        Err(e) => serde_json::json!({ "available": false, "error": e.to_string() }),
    }
}

/// Download + install the available update (signature-verified), then relaunch.
/// On Windows Tauri quits the app itself before installing, so this call may not
/// return on the success path.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn install_update(app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    let update = updater
        .check()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no update available".to_string())?;
    update
        .download_and_install(|_downloaded, _total| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    app.restart()
}

/// Parse `belay scan` stdout into a `ScanResult`.
///
/// The scanner intentionally exits 1 when risk score > 50 while still printing
/// valid JSON to stdout. So we attempt to parse stdout FIRST; if it deserialises
/// we return `Ok` regardless of `status_ok`. Only when stdout cannot be parsed
/// do we return `Err` (include the first stderr line for context).
pub fn parse_scan_output(stdout: &[u8], _status_ok: bool, stderr: &str) -> Result<ScanResult, String> {
    match serde_json::from_slice::<ScanResult>(stdout) {
        Ok(result) => Ok(result),
        Err(e) => {
            let stderr_first = stderr.lines().next().unwrap_or("(no stderr)");
            Err(format!("Failed to parse scan output: {e}; stderr: {stderr_first}"))
        }
    }
}

/// Run `belay scan <target> --format json` and parse the result.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn run_scan(target: String) -> Result<ScanResult, String> {
    let bin = belay_bin();
    let out = hidden_command(&bin)
        .args(["scan", &target, "--format", "json"])
        .output()
        .await
        .map_err(|e| format!("Failed to launch belay: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    parse_scan_output(&out.stdout, out.status.success(), &stderr)
}

/// Run `belay detect --json` and parse the agent list.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn list_agents() -> Result<Vec<DetectedAgentDto>, String> {
    let bin = belay_bin();
    let out = hidden_command(&bin)
        .args(["detect", "--json"])
        .output()
        .await
        .map_err(|e| format!("Failed to launch belay: {e}"))?;
    if !out.status.success() {
        let stderr_first = String::from_utf8_lossy(&out.stderr)
            .lines()
            .next()
            .unwrap_or("(no stderr)")
            .to_string();
        return Err(format!("belay detect failed: {stderr_first}"));
    }
    serde_json::from_slice::<Vec<DetectedAgentDto>>(&out.stdout)
        .map_err(|e| {
            let stderr_first = String::from_utf8_lossy(&out.stderr)
                .lines()
                .next()
                .unwrap_or("(no stderr)")
                .to_string();
            format!("Failed to parse detect output: {e}; stderr: {stderr_first}")
        })
}

/// Run `belay protect <name>` and return trimmed stdout on success.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn protect_agent(name: String) -> Result<String, String> {
    let bin = belay_bin();
    let out = hidden_command(&bin)
        .args(["protect", &name])
        .output()
        .await
        .map_err(|e| format!("Failed to launch belay: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("belay protect failed: {stderr}"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if stdout.is_empty() {
        format!("Protected {name}")
    } else {
        stdout
    })
}

/// Run `belay unprotect <name>` and return trimmed stdout on success.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub async fn unprotect_agent(name: String) -> Result<String, String> {
    let bin = belay_bin();
    let out = hidden_command(&bin)
        .args(["unprotect", &name])
        .output()
        .await
        .map_err(|e| format!("Failed to launch belay: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("belay unprotect failed: {stderr}"));
    }
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Ok(if stdout.is_empty() {
        format!("Unprotected {name}")
    } else {
        stdout
    })
}

/// Surface the main window from the tray popover's "Open dashboard" button.
/// Hides the popover after bringing the main window to the foreground.
#[cfg(feature = "tauri")]
#[tauri::command]
pub fn focus_main(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.unminimize();
        let _ = main.show();
        let _ = main.set_focus();
    }
    if let Some(pop) = app.get_webview_window("popover") {
        let _ = pop.hide();
    }
}

/// Hide the bottom-right toast window. Called by the toast UI once its
/// auto-dismiss timer elapses (or the user clicks it away).
#[cfg(feature = "tauri")]
#[tauri::command]
pub fn hide_toast(app: tauri::AppHandle) {
    use tauri::Manager;
    if let Some(toast) = app.get_webview_window("toast") {
        let _ = toast.hide();
    }
}

/// Recent audit rows (newest-first) to seed the Live Feed when it opens, before
/// the live `audit-event` stream takes over. The streamed events only cover
/// activity that happens *after* the view is open, so without this snapshot a
/// freshly-opened feed looks empty even when recent activity exists. Missing
/// file → empty list (never an error). Capped at 500.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn get_recent_audit(limit: Option<usize>) -> Vec<Value> {
    let n = limit.unwrap_or(200).min(500);
    let mut r = rows(n); // oldest-first
    r.reverse(); // newest-first to match the live feed's prepend order
    r
}

/// Path to the approvals-provenance store the daemon writes (separate from the
/// gate audit log). Resolved through the daemon's own helper so desktop and
/// daemon agree: `<data_dir>/approvals.ndjson`.
#[cfg_attr(not(feature = "tauri"), allow(dead_code))]
fn approvals_path() -> String {
    belayd::paths::approvals_path().to_string_lossy().into_owned()
}

/// Recent approval-provenance rows (newest-first) for the Alerts feed: the
/// `approval.resolved`/`approval.respond` events carrying resolver channel,
/// human-verified lineage, and self-approval-blocked state. Missing file →
/// empty list (never an error). Capped at 500.
#[cfg(all(feature = "tauri", feature = "tokio"))]
#[tauri::command]
pub fn get_recent_approvals(limit: Option<usize>) -> Vec<Value> {
    let n = limit.unwrap_or(200).min(500);
    let mut r = belayd::audit::recent(&approvals_path(), n); // oldest-first
    r.reverse(); // newest-first
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Write;

    #[test]
    fn an_installed_service_keeps_the_app_from_starting_its_own_daemon_on_windows() {
        assert!(may_start_user_daemon(false));
        assert_eq!(may_start_user_daemon(true), !cfg!(windows));
    }

    #[test]
    fn the_routing_switch_shows_only_where_the_router_can_be_kept_running() {
        // A belay without the router (no `router status`) hides the switch.
        assert_eq!(router_setup_view(None)["supported"], false);
        // No autostart on this platform: `install` would not start the router,
        // so the switch would cut Claude Code off. Hidden.
        let status = json!({
            "claude_code": {"routed": false, "other_base_url": null},
            "codex": {"routed": false},
            "autostart": false, "autostart_supported": false, "port": 8788, "running": false
        });
        assert_eq!(router_setup_view(Some(status))["supported"], false);

        let status = json!({
            "claude_code": {"routed": true, "other_base_url": null},
            "codex": {"routed": false},
            "autostart": true, "autostart_supported": true, "port": 8788, "running": false
        });
        let v = router_setup_view(Some(status));
        assert_eq!(v["supported"], true);
        assert_eq!(v["routed"], true);
        assert_eq!(v["running"], false, "on but not running: the UI warns");
        assert_eq!(v["other_base_url"], serde_json::Value::Null);

        let status = json!({
            "claude_code": {"routed": false, "other_base_url": "https://gw.example", "error": null},
            "codex": {"routed": true},
            "autostart": true, "autostart_supported": true, "port": 8788, "running": true
        });
        let v = router_setup_view(Some(status));
        assert_eq!(v["routed"], false);
        assert_eq!(v["other_base_url"], "https://gw.example");
        assert_eq!(v["codex_routed"], true);
    }

    /// Machine-wide, the switch is the administrator's: on as soon as it is set, with the
    /// state next to it so the UI can say when nothing is routed yet.
    #[test]
    fn the_routing_switch_follows_the_machine_where_it_is_machine_wide() {
        let status = |routed: bool, switch: Value, state: &str| {
            json!({
                "claude_code": {"routed": routed, "routed_by": if routed { json!("machine") } else { Value::Null }, "other_base_url": null},
                "codex": {"routed": false},
                "autostart": true, "autostart_supported": true, "port": 8788, "running": routed,
                "machine": {"supported": true, "switch": switch, "state": state, "problems": ["routing is on but not armed yet"]}
            })
        };
        let v = router_setup_view(Some(status(false, json!("on"), "pending")));
        assert_eq!((&v["machine"], &v["on"], &v["routed"], &v["state"]), (&json!(true), &json!(true), &json!(false), &json!("pending")));
        assert_eq!(v["problems"][0], "routing is on but not armed yet");
        let v = router_setup_view(Some(status(true, json!("on"), "armed")));
        assert_eq!((&v["on"], &v["routed"], &v["routed_by"]), (&json!(true), &json!(true), &json!("machine")));
        for off in [json!("off"), json!("paused"), Value::Null] {
            assert_eq!(router_setup_view(Some(status(false, off.clone(), "absent")))["on"], false, "{off}");
        }
        // Not machine-wide: the switch is the account's own routing, as before.
        let own = json!({
            "claude_code": {"routed": true, "routed_by": "settings", "other_base_url": null},
            "codex": {"routed": false},
            "autostart": true, "autostart_supported": true, "port": 8788, "running": true,
            "machine": {"supported": false}
        });
        let v = router_setup_view(Some(own));
        assert_eq!((&v["machine"], &v["on"]), (&json!(false), &json!(true)));
        assert_eq!(v["problems"], json!([]));
    }

    #[test]
    fn the_elevated_command_is_quoted_and_a_declined_prompt_changes_nothing() {
        let script = elevated_script(r"C:\Program Files\Belay\it's\belay.exe", &["router", "protect", "disable"]);
        assert!(script.contains(r"-FilePath 'C:\Program Files\Belay\it''s\belay.exe'"), "{script}");
        assert!(script.contains("-ArgumentList 'router','protect','disable' -Verb RunAs"), "{script}");
        assert!(script.contains("-Wait") && script.contains("catch { exit 1223 }"), "{script}");
        assert_eq!(elevated_outcome("router protect disable", Some(0)), Ok(()));
        assert!(elevated_outcome("router protect disable", Some(1223)).unwrap_err().contains("nothing was changed"));
        assert!(elevated_outcome("router protect disable", Some(1)).unwrap_err().contains("exit code 1"));
        assert!(elevated_outcome("router protect disable", None).is_err());
    }

    #[test]
    fn the_switch_shows_belays_own_error_line() {
        let stderr = "\nbelay router: ANTHROPIC_BASE_URL is already set to https://gw.example (another gateway?).\n\n";
        assert_eq!(
            last_error_line(stderr).as_deref(),
            Some("ANTHROPIC_BASE_URL is already set to https://gw.example (another gateway?).")
        );
        assert_eq!(last_error_line("  \n"), None);
    }

    #[test]
    fn belay_bin_name_has_exe_on_windows() {
        let name = belay_bin_name();
        if cfg!(windows) {
            assert_eq!(name, "belay.exe");
        } else {
            assert_eq!(name, "belay");
        }
    }

    fn synthetic_rows() -> Vec<Value> {
        vec![
            json!({"ts":"2026-06-26T14:00:00Z","event":"gate","session":"s1","tool":"Bash",
                   "verdict":"deny","reason":"destructive","rules":["destructive.rm_rf"]}),
            json!({"ts":"2026-06-26T14:01:00Z","event":"gate","session":"s1","tool":"Read",
                   "verdict":"allow","reason":"","rules":[]}),
            json!({"ts":"2026-06-26T14:02:00Z","event":"gate","session":"s2","tool":"Write",
                   "verdict":"ask","reason":"sensitive path","rules":["persistence.cron"]}),
        ]
    }

    /// Write rows as NDJSON to a temp file and read them back via the same
    /// `belayd::audit::recent` path the commands use.
    fn write_temp_ndjson(rows: &[Value]) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().expect("temp file");
        for r in rows {
            writeln!(f, "{}", serde_json::to_string(r).unwrap()).unwrap();
        }
        f.flush().unwrap();
        f
    }

    #[test]
    fn which_in_returns_absolute_path_or_none() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin = dir.path().join("belay");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();

        // Found in a PATH that includes the dir → absolute, canonicalized path.
        let path_var = std::env::join_paths([dir.path()]).unwrap();
        let got = which_in("belay", Some(path_var)).expect("should find");
        assert!(got.is_absolute(), "resolved path must be absolute: {got:?}");
        assert_eq!(got, std::fs::canonicalize(&bin).unwrap());

        // Not present in PATH → None (caller falls through to bare name).
        let empty = tempfile::tempdir().expect("tempdir2");
        let path_var2 = std::env::join_paths([empty.path()]).unwrap();
        assert_eq!(which_in("belay", Some(path_var2)), None);

        // No PATH at all → None.
        assert_eq!(which_in("belay", None), None);
    }

    #[test]
    fn posture_from_rows_matches_audit_reader() {
        let rows = synthetic_rows();
        let got = posture_from_rows(&rows);
        let want = serde_json::to_value(audit_reader::summarize(&rows)).unwrap();
        assert_eq!(got, want);
        // Sanity-check the shape: 3 total, 1 each verdict.
        assert_eq!(got["total"], json!(3));
        assert_eq!(got["allow"], json!(1));
        assert_eq!(got["ask"], json!(1));
        assert_eq!(got["deny"], json!(1));
        // score = 100 - 1*15 - 1*5 = 80
        assert_eq!(got["score"], json!(80));
    }

    #[test]
    fn findings_from_rows_matches_audit_reader_and_is_reversed() {
        let rows = synthetic_rows();
        let got = findings_from_rows(&rows);
        assert_eq!(got, audit_reader::to_findings(&rows));
        // Reversed: last synthetic row (ask) comes first.
        assert_eq!(got[0]["verdict"], json!("ask"));
        assert_eq!(got[2]["verdict"], json!("deny"));
    }

    #[test]
    fn sessions_from_rows_groups_by_session() {
        let rows = synthetic_rows();
        let got = sessions_from_rows(&rows);
        assert_eq!(got, audit_reader::sessions(&rows));
        // s1 has 2 events, s2 has 1.
        let arr = got.as_array().unwrap();
        assert_eq!(arr.len(), 2);
    }

    #[test]
    fn egress_and_fleet_match_audit_reader() {
        let rows = synthetic_rows();
        assert_eq!(egress_from_rows(&rows), audit_reader::egress(&rows));
        #[cfg(feature = "enterprise")]
        assert_eq!(fleet_from_rows(&rows), audit_reader::fleet_summary(&rows));
    }

    #[test]
    fn reads_rows_back_through_recent() {
        let rows = synthetic_rows();
        let f = write_temp_ndjson(&rows);
        let read = belayd::audit::recent(f.path().to_str().unwrap(), usize::MAX);
        assert_eq!(read.len(), 3);
        assert_eq!(posture_from_rows(&read), posture_from_rows(&rows));
    }

    #[test]
    fn missing_file_returns_empty_zero_shapes() {
        // recent() on a nonexistent path -> empty vec, never panics.
        let empty = belayd::audit::recent("/nonexistent/belay/audit.ndjson", usize::MAX);
        assert!(empty.is_empty());

        let posture = posture_from_rows(&empty);
        assert_eq!(posture["total"], json!(0));
        assert_eq!(posture["allow"], json!(0));
        assert_eq!(posture["ask"], json!(0));
        assert_eq!(posture["deny"], json!(0));
        assert_eq!(posture["score"], json!(100));

        assert_eq!(findings_from_rows(&empty), json!([]));
        assert_eq!(sessions_from_rows(&empty), json!([]));
        assert_eq!(egress_from_rows(&empty), json!([]));
    }

    /// parse_scan_output: valid JSON + non-zero exit (exit code 1) → Ok(ScanResult).
    /// This mirrors the real scanner behaviour: exits 1 when risk > 50 but still
    /// prints full JSON to stdout.
    #[test]
    fn parse_scan_output_nonzero_exit_valid_json_returns_ok() {
        let raw = r#"{
            "score": 80,
            "severity": "HIGH",
            "recommendation": "DO_NOT_INSTALL",
            "findings": [
                {
                    "rule_id": "rce.pipe_to_shell",
                    "severity": "CRITICAL",
                    "reason": "pipes to interpreter"
                }
            ]
        }"#;
        // status_ok=false simulates exit code 1
        let result = parse_scan_output(raw.as_bytes(), false, "");
        assert!(result.is_ok(), "expected Ok, got: {result:?}");
        let r = result.unwrap();
        assert_eq!(r.score, 80);
        assert_eq!(r.recommendation, "DO_NOT_INSTALL");
        assert_eq!(r.findings.len(), 1);
    }

    /// parse_scan_output: garbage stdout + non-zero exit → Err containing stderr.
    #[test]
    fn parse_scan_output_garbage_stdout_returns_err() {
        let result = parse_scan_output(b"not json at all", false, "binary not found");
        assert!(result.is_err(), "expected Err, got: {result:?}");
        let msg = result.unwrap_err();
        assert!(msg.contains("Failed to parse scan output"), "message: {msg}");
        assert!(msg.contains("binary not found"), "stderr not in message: {msg}");
    }

    /// Pure parse test: scan JSON captured from the real binary → ScanResult.
    #[test]
    fn parse_scan_result_from_captured_json() {
        let raw = r#"{
            "score": 100,
            "severity": "HIGH",
            "recommendation": "DO_NOT_INSTALL",
            "findings": [
                {
                    "rule_id": "rce.pipe_to_shell",
                    "severity": "CRITICAL",
                    "reason": "downloads and pipes to an interpreter [file: x.py]"
                }
            ]
        }"#;
        let result: ScanResult = serde_json::from_str(raw).expect("parse ScanResult");
        assert_eq!(result.score, 100);
        assert_eq!(result.severity, "HIGH");
        assert_eq!(result.recommendation, "DO_NOT_INSTALL");
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule_id, "rce.pipe_to_shell");
        assert_eq!(result.findings[0].severity, "CRITICAL");
        assert_eq!(result.findings[0].reason, "downloads and pipes to an interpreter [file: x.py]");
    }

    /// Pure parse test: detect --json array → Vec<DetectedAgentDto>.
    #[test]
    fn parse_detected_agents_from_captured_json() {
        let raw = r#"[
            {
                "name": "claude-code",
                "settings": ["/home/user/.claude/settings.json"],
                "risky": ["bypassPermissions"],
                "interception": "hook",
                "mcp_config": []
            },
            {
                "name": "cursor",
                "settings": [],
                "risky": [],
                "interception": "mcp-proxy",
                "mcp_config": ["/home/user/.cursor/mcp.json"]
            }
        ]"#;
        let agents: Vec<DetectedAgentDto> = serde_json::from_str(raw).expect("parse DetectedAgentDto[]");
        assert_eq!(agents.len(), 2);
        assert_eq!(agents[0].name, "claude-code");
        assert_eq!(agents[0].settings, vec!["/home/user/.claude/settings.json"]);
        assert_eq!(agents[0].risky, vec!["bypassPermissions"]);
        assert_eq!(agents[0].interception, "hook");
        assert!(agents[0].mcp_config.is_empty());
        assert_eq!(agents[1].name, "cursor");
        assert_eq!(agents[1].interception, "mcp-proxy");
    }

    /// Regression for the "Scan now → Not available for Debian:sid" bug: the
    /// desktop's vuln scan MUST carry the daemon's posture through (the daemon is
    /// the single source of truth for advisory data), not replace it with a
    /// locally recomputed one. `finalize_vuln_scan` takes the daemon's posture
    /// and only stamps it — it must preserve `supported`/`findings` verbatim.
    #[test]
    fn finalize_vuln_scan_carries_daemon_posture_through_and_stamps_it() {
        // A posture as the daemon (built for the host's real ecosystem) returns it:
        // supported, with findings. The old code ignored this and recomputed in
        // the desktop process against its own bundle, yielding supported:false.
        let from_daemon = json!({
            "supported": true,
            "reason": "Rolling release (Kali / Debian testing): matched against Debian unstable (sid) — results are approximate.",
            "total": 139, "critical": 0, "high": 0, "medium": 0, "low": 139,
            "findings": [{"id": "CVE-2026-9547", "severity": "low"}],
            "scanned_at": null, "job_id": null,
        });

        let (cached, handle) = finalize_vuln_scan(from_daemon, 1_700_000_000);

        // The daemon's verdict + data survive verbatim (the fix).
        assert_eq!(cached["supported"], json!(true));
        assert_eq!(cached["total"], json!(139));
        assert_eq!(cached["low"], json!(139));
        assert_eq!(cached["findings"].as_array().unwrap().len(), 1);
        assert_eq!(cached["findings"][0]["id"], json!("CVE-2026-9547"));
        // ...and the scan is stamped so the UI can show "scanned <when>".
        assert!(cached["scanned_at"].is_string());
        assert_eq!(cached["job_id"], json!("vuln-1700000000"));
        assert_eq!(handle["jobId"], json!("vuln-1700000000"));
    }
}
