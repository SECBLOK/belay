//! The HTTP side: axum on 127.0.0.1, reqwest to the upstreams.
//!
//! Routes:
//!
//! | Path | Upstream | Handling |
//! |---|---|---|
//! | `POST /v1/messages` | Anthropic | inspect, redact/block, SSE restore |
//! | `POST /v1/messages/count_tokens` | Anthropic | inspect like messages, or 404 |
//! | `HEAD/GET /api/hello` | — | answered locally (Claude Code warm-up probe) |
//! | `POST /codex/responses` | ChatGPT backend (ChatGPT login) or `api.openai.com/v1` (API key) | inspect, SSE restore |
//! | `POST /openai/v1/responses` | `api.openai.com/v1` | inspect, SSE restore |
//! | `POST /belay/hook` | — | Claude Code hook: inspect a prompt or a tool result (see [`crate::hook`]) |
//! | `GET /belay/hook` | — | what this router is, for `belay router status` (see [`crate::install::hook_info`]) |
//! | other `GET`/`HEAD` under `/v1`, `/codex`, `/openai` | matching upstream | byte passthrough |
//! | anything else | — | 404 (enforcing) / passthrough (observe) |

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Read;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, post};
use axum::Router;
use belay_classifier::{Classifier, Decision, Ocr};
use bytes::Bytes;
use futures_util::Stream;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::audit::{now_rfc3339, AuditSink};
use crate::config::{CountTokens, RouterConfig};
use crate::sse::{restore_value, Dialect, SseRestorer};
use crate::transform::{self, Ctx, Outcome, Session};
use crate::vault::{RestorePolicy, RestoreTable, PLACEHOLDER_OPEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Anthropic,
    Codex,
    OpenAi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Api {
    Messages,
    CountTokens,
    Responses,
}

pub struct RouterState {
    pub cfg: RouterConfig,
    classifier: Arc<dyn Classifier>,
    /// Reads the text in images so it can be classified; `None`: images cannot be inspected.
    ocr: Option<Arc<dyn Ocr>>,
    sessions: Mutex<HashMap<String, Arc<Mutex<Session>>>>,
    http: reqwest::Client,
    audit: Arc<dyn AuditSink>,
}

impl RouterState {
    /// A router without an OCR engine: it cannot inspect images, so when enforcing it does not
    /// send them (see [`RouterState::with_ocr`]).
    pub fn new(
        cfg: RouterConfig,
        classifier: Arc<dyn Classifier>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Arc<RouterState>, String> {
        Self::with_ocr(cfg, classifier, audit, None)
    }

    /// A router that reads images with `ocr` and classifies the text they hold.
    pub fn with_ocr(
        cfg: RouterConfig,
        classifier: Arc<dyn Classifier>,
        audit: Arc<dyn AuditSink>,
        ocr: Option<Arc<dyn Ocr>>,
    ) -> Result<Arc<RouterState>, String> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .map_err(|e| format!("building HTTP client: {e}"))?;
        Ok(Arc::new(RouterState { cfg, classifier, ocr, sessions: Mutex::new(HashMap::new()), http, audit }))
    }

    fn session(&self, key: &str) -> Arc<Mutex<Session>> {
        let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = map.get(key) {
            return s.clone();
        }
        if map.len() >= self.cfg.max_sessions.max(1) {
            // Evict the least-recently-used idle session.
            let oldest = map
                .iter()
                .filter_map(|(k, s)| s.try_lock().ok().map(|g| (k.clone(), g.last_used)))
                .min_by_key(|(_, t)| *t)
                .map(|(k, _)| k);
            if let Some(k) = oldest {
                map.remove(&k);
            }
        }
        let s = Arc::new(Mutex::new(Session::new()));
        map.insert(key.to_string(), s.clone());
        s
    }
}

/// Build the router app (exposed for tests).
pub fn app(state: Arc<RouterState>) -> Router {
    let limit = state.cfg.max_body_bytes;
    Router::new()
        .route("/v1/messages", post(messages))
        .route("/v1/messages/count_tokens", post(count_tokens))
        .route("/api/hello", any(hello))
        .route("/codex/responses", post(codex_responses))
        .route("/openai/v1/responses", post(openai_responses))
        .route(crate::hook::PATH, post(hook).get(hook_info))
        .fallback(fallback)
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn(host_guard))
        .with_state(state)
}

/// Bind `cfg.listen` (loopback only) and serve until the process exits.
pub async fn serve(state: Arc<RouterState>) -> std::io::Result<()> {
    let addr = state.cfg.listen;
    if !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to listen on non-loopback address {addr}"),
        ));
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    serve_on(listener, state).await
}

pub async fn serve_on(listener: tokio::net::TcpListener, state: Arc<RouterState>) -> std::io::Result<()> {
    axum::serve(listener, app(state).into_make_service_with_connect_info::<SocketAddr>()).await
}

/// DNS-rebinding guard: only `127.0.0.1`, `localhost` and `[::1]` Host headers.
async fn host_guard(req: Request, next: Next) -> Response {
    if let Some(host) = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()) {
        let name = if let Some(rest) = host.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else {
            host.split(':').next().unwrap_or("")
        };
        if !matches!(name.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "::1") {
            return (StatusCode::FORBIDDEN, "Belay router: forbidden Host header").into_response();
        }
    }
    next.run(req).await
}

async fn hello() -> Response {
    StatusCode::OK.into_response()
}

/// `GET /belay/hook`: that a Belay router with the hook endpoint listens here, its process id,
/// and whether it was started from inside a Claude session (it then stops when Claude quits).
/// `belay router status` and `install --hooks` ask before they call hooks that block safe.
async fn hook_info() -> Response {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], crate::install::hook_info().to_string()).into_response()
}

async fn messages(State(st): State<Arc<RouterState>>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    inspect(st, Family::Anthropic, Api::Messages, uri, headers, body).await
}

async fn count_tokens(State(st): State<Arc<RouterState>>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    if st.cfg.count_tokens == CountTokens::Reject && !st.cfg.observe() {
        return error_response(Family::Anthropic, StatusCode::NOT_FOUND, "not_found_error", "count_tokens is disabled by Belay router");
    }
    inspect(st, Family::Anthropic, Api::CountTokens, uri, headers, body).await
}

async fn codex_responses(State(st): State<Arc<RouterState>>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    inspect(st, Family::Codex, Api::Responses, uri, headers, body).await
}

async fn openai_responses(State(st): State<Arc<RouterState>>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    inspect(st, Family::OpenAi, Api::Responses, uri, headers, body).await
}

/// A Claude Code hook call (`"type": "http"` hook pointed at [`crate::hook::PATH`]). The body is
/// the hook's JSON input and the answer is its JSON output. A body that is not JSON, or an
/// internal error, is answered with an error status: registered with `"onFailure": "block"`,
/// that stops the prompt or the tool call.
async fn hook(State(st): State<Arc<RouterState>>, body: Bytes) -> Response {
    let t0 = Instant::now();
    let input = match serde_json::from_slice::<Value>(&body) {
        Ok(v) if v.is_object() => v,
        _ => return (StatusCode::BAD_REQUEST, "Belay router: the hook input is not a JSON object").into_response(),
    };
    let sid = input.get("session_id").and_then(Value::as_str).unwrap_or("default").to_string();
    let session = st.session(&format!("claude-code:{sid}"));
    let st2 = st.clone();
    let sid2 = sid.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_used = Instant::now();
        let mut ctx = Ctx {
            classifier: &*st2.classifier,
            session: &mut guard,
            agent: "claude-code",
            session_id: &sid2,
            profile: st2.cfg.profile,
            hmac_key: &st2.cfg.hmac_key,
            ocr: st2.ocr.as_deref(),
            out: Outcome::default(),
            tools: Default::default(),
        };
        let reply = crate::hook::handle(&mut ctx, st2.cfg.restore, &input);
        (reply, ctx.out)
    })
    .await;
    let (reply, out) = match joined {
        Ok(r) => r,
        Err(e) => {
            let reason = format!("router internal error: {e}");
            st.audit.record(base_row(&st, Family::Anthropic, crate::hook::PATH, "claude-code", &sid, "block", std::slice::from_ref(&reason)));
            return (StatusCode::INTERNAL_SERVER_ERROR, format!("Belay router: {reason}")).into_response();
        }
    };
    if reply.audit {
        let mut row = outcome_row(&st, Family::Anthropic, crate::hook::PATH, "claude-code", &sid, &out, reply.action, t0);
        let obj = row.as_object_mut().expect("object");
        obj.insert("upstream".into(), json!("none"));
        obj.insert("hook".into(), json!(reply.event));
        obj.insert("hook_tool".into(), json!(reply.tool));
        st.audit.record(row);
    }
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], reply.body.to_string()).into_response()
}

async fn fallback(
    State(st): State<Arc<RouterState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let path = uri.path();
    let family = if path == "/codex" || path.starts_with("/codex/") {
        Family::Codex
    } else if path.starts_with("/openai/") {
        Family::OpenAi
    } else if path.starts_with("/v1/") {
        Family::Anthropic
    } else {
        return (StatusCode::NOT_FOUND, "Belay router: unknown path").into_response();
    };
    let read_only = (method == Method::GET || method == Method::HEAD) && body.is_empty();
    if read_only || st.cfg.observe() {
        if !read_only {
            st.audit.record(base_row(&st, family, path, "unknown", "", "allow", &["unrecognized endpoint forwarded uninspected (observe)".into()]));
        }
        return forward(&st, family, method, &uri, &headers, body, false, None).await;
    }
    let reason = format!("Belay router does not forward {method} {path}");
    st.audit.record(base_row(&st, family, path, "unknown", "", "block", std::slice::from_ref(&reason)));
    error_response(family, StatusCode::NOT_FOUND, "not_found_error", &reason)
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok()).filter(|s| !s.is_empty())
}

fn agent_name(family: Family, h: &HeaderMap) -> &'static str {
    let ua = header_str(h, "user-agent").unwrap_or("").to_ascii_lowercase();
    match family {
        Family::Anthropic if h.contains_key("x-claude-code-session-id") || ua.contains("claude-cli") => "claude-code",
        Family::Anthropic => "anthropic-client",
        Family::Codex => "codex",
        Family::OpenAi if ua.contains("codex") => "codex",
        Family::OpenAi => "openai-client",
    }
}

fn short_hash(parts: &[&str]) -> String {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p.as_bytes());
        h.update([0u8]);
    }
    h.finalize()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Stable per-conversation key: the agent's session header when present,
/// otherwise a hash of the conversation's first item.
fn session_id(family: Family, h: &HeaderMap, body: &Value) -> String {
    match family {
        Family::Anthropic => {
            if let Some(s) = header_str(h, "x-claude-code-session-id") {
                return s.to_string();
            }
            let first = body.pointer("/messages/0").map(|v| v.to_string()).unwrap_or_default();
            format!("h:{}", short_hash(&[&first]))
        }
        Family::Codex | Family::OpenAi => {
            for name in ["session_id", "session-id", "conversation_id", "x-session-id"] {
                if let Some(s) = header_str(h, name) {
                    return s.to_string();
                }
            }
            if let Some(k) = body.get("prompt_cache_key").and_then(Value::as_str) {
                return k.to_string();
            }
            let instructions = body.get("instructions").and_then(Value::as_str).unwrap_or("");
            let first = body.pointer("/input/0").map(|v| v.to_string()).unwrap_or_default();
            format!("h:{}", short_hash(&[instructions, &first]))
        }
    }
}

fn gunzip(body: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("gzip request body did not decode: {e}"))?;
    if out.len() > max {
        return Err("decoded request body exceeds the router's size limit".into());
    }
    Ok(out)
}

fn base_row(st: &RouterState, family: Family, endpoint: &str, agent: &str, session: &str, decision: &str, reasons: &[String]) -> Value {
    json!({
        "ts": now_rfc3339(),
        "event": "router/request",
        "tool": "router",
        "agent": agent,
        "session": session,
        "upstream": match family { Family::Anthropic => "anthropic", Family::Codex => "codex", Family::OpenAi => "openai" },
        "endpoint": endpoint,
        "mode": if st.cfg.observe() { "observe" } else { "enforce" },
        "decision": decision,
        "verdict": if decision == "block" && !st.cfg.observe() { "deny" } else { "allow" },
        "reason": reasons.join("; "),
        "reasons": reasons,
    })
}

#[allow(clippy::too_many_arguments)]
fn outcome_row(st: &RouterState, family: Family, endpoint: &str, agent: &str, session: &str, out: &Outcome, forwarded: &str, t0: Instant) -> Value {
    let decision = out.decision();
    let mut row = base_row(st, family, endpoint, agent, session, decision.as_str(), &out.reasons);
    let obj = row.as_object_mut().expect("object");
    obj.insert("forwarded".into(), json!(forwarded));
    obj.insert("classifier".into(), json!(out.classifier_model));
    obj.insert("blocks_classified".into(), json!(out.blocks_classified));
    obj.insert("blocks_cached".into(), json!(out.blocks_cached));
    obj.insert("findings".into(), json!(out.findings));
    obj.insert("findings_total".into(), json!(out.findings_total));
    obj.insert("cached_findings".into(), json!(out.cached_findings));
    obj.insert("cached_findings_total".into(), json!(out.cached_findings_total));
    obj.insert("uninspected".into(), json!(out.uninspected));
    obj.insert("images_read".into(), json!(out.images_read));
    obj.insert("images_withheld".into(), json!(out.images_withheld));
    obj.insert("classifier_errors".into(), json!(out.classifier_errors));
    obj.insert("latency_ms".into(), json!(t0.elapsed().as_millis() as u64));
    row
}

async fn inspect(st: Arc<RouterState>, family: Family, api: Api, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let t0 = Instant::now();
    let observe = st.cfg.observe();
    let endpoint = uri.path().to_string();
    let agent = agent_name(family, &headers);

    // 1. Decode + parse. A body we can't read is a body we can't inspect.
    let encoding = header_str(&headers, "content-encoding").unwrap_or("identity").to_ascii_lowercase();
    let decoded: Result<Cow<[u8]>, String> = match encoding.as_str() {
        "identity" => Ok(Cow::Borrowed(&body[..])),
        "gzip" | "x-gzip" => gunzip(&body, st.cfg.max_body_bytes).map(Cow::Owned),
        other => Err(format!("unsupported request content-encoding '{other}'")),
    };
    let parsed = decoded.and_then(|d| {
        serde_json::from_slice::<Value>(&d).map_err(|e| format!("request body is not JSON ({e})"))
    });
    let value = match parsed {
        Ok(v) => v,
        Err(reason) => {
            let decision = if observe { "allow" } else { "block" };
            st.audit.record(base_row(&st, family, &endpoint, agent, "", decision, std::slice::from_ref(&reason)));
            if observe {
                return forward(&st, family, Method::POST, &uri, &headers, body, false, None).await;
            }
            return block_response(family, &[reason]);
        }
    };

    // 2. Inspect on the blocking pool (classification is CPU-bound and, with
    //    the model, may take tens of milliseconds).
    let sid = session_id(family, &headers, &value);
    let session = st.session(&format!("{agent}:{sid}"));
    let st2 = st.clone();
    let sid2 = sid.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let mut value = value;
        let mut guard = session.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_used = Instant::now();
        if !st2.cfg.block_cache {
            guard.clear_block_cache();
        }
        let mut ctx = Ctx {
            classifier: &*st2.classifier,
            session: &mut guard,
            agent,
            session_id: &sid2,
            profile: st2.cfg.profile,
            hmac_key: &st2.cfg.hmac_key,
            ocr: st2.ocr.as_deref(),
            out: Outcome::default(),
            tools: Default::default(),
        };
        match api {
            Api::Messages | Api::CountTokens => transform::anthropic(&mut ctx, &mut value, &st2.cfg.attribution_prefix),
            Api::Responses => transform::openai_responses(&mut ctx, &mut value),
        }
        let out = ctx.out;
        let table = guard.vault.restore_table(st2.cfg.restore);
        (value, out, table)
    })
    .await;
    let (value, out, table) = match joined {
        Ok(r) => r,
        Err(e) => {
            let reason = format!("router internal error: {e}");
            st.audit.record(base_row(&st, family, &endpoint, agent, &sid, if observe { "allow" } else { "block" }, std::slice::from_ref(&reason)));
            if observe {
                return forward(&st, family, Method::POST, &uri, &headers, body, false, None).await;
            }
            return block_response(family, &[reason]);
        }
    };

    // 3. Decide.
    let decision = out.decision();
    let blocked = decision == Decision::Block && !observe;
    let rewrite = !observe && !blocked && out.modified;
    let forwarded = if blocked { "blocked" } else if rewrite { "redacted" } else { "original" };
    st.audit.record(outcome_row(&st, family, &endpoint, agent, &sid, &out, forwarded, t0));
    if blocked {
        return block_response(family, &out.reasons);
    }

    let send = if rewrite {
        match serde_json::to_vec(&value) {
            Ok(v) => Bytes::from(v),
            Err(e) => return block_response(family, &[format!("could not re-encode request: {e}")]),
        }
    } else {
        body
    };
    let restore = if observe || st.cfg.restore == RestorePolicy::None || table.is_empty() {
        None
    } else {
        let dialect = if family == Family::Anthropic { Dialect::Anthropic } else { Dialect::OpenAiResponses };
        Some((dialect, table))
    };
    forward(&st, family, Method::POST, &uri, &headers, send, rewrite, restore).await
}

fn upstream_url(cfg: &RouterConfig, family: Family, uri: &Uri, headers: &HeaderMap) -> String {
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or_else(|| uri.path());
    let join = |base: &str, rest: &str| format!("{}{}", base.trim_end_matches('/'), rest);
    match family {
        Family::Anthropic => join(&cfg.anthropic_upstream, pq),
        Family::Codex => {
            let rest = pq.strip_prefix("/codex").unwrap_or(pq);
            // ChatGPT-login traffic carries the account header; API-key traffic does not.
            let base = if headers.contains_key("chatgpt-account-id") { &cfg.chatgpt_upstream } else { &cfg.openai_upstream };
            join(base, rest)
        }
        Family::OpenAi => join(&cfg.openai_upstream, pq.strip_prefix("/openai/v1").unwrap_or(pq)),
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer"
            | "transfer-encoding" | "upgrade" | "proxy-connection"
    )
}

#[allow(clippy::too_many_arguments)]
async fn forward(
    st: &RouterState,
    family: Family,
    method: Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: Bytes,
    body_rewritten: bool,
    restore: Option<(Dialect, Arc<RestoreTable>)>,
) -> Response {
    let url = upstream_url(&st.cfg, family, uri, headers);
    let mut req = st.http.request(method, &url);
    for (name, value) in headers.iter() {
        if is_hop_by_hop(name)
            || name == header::HOST
            || name == header::CONTENT_LENGTH
            // Ask upstream for identity encoding so SSE can be inspected.
            || name == header::ACCEPT_ENCODING
            || (body_rewritten && name == header::CONTENT_ENCODING)
        {
            continue;
        }
        req = req.header(name, value);
    }
    let resp = match req.body(body).send().await {
        Ok(r) => r,
        Err(e) => {
            return error_response(
                family,
                StatusCode::BAD_GATEWAY,
                "api_error",
                &format!("Belay router could not reach the upstream API: {}", e.without_url()),
            )
        }
    };

    let status = resp.status();
    let mut out_headers = HeaderMap::new();
    for (name, value) in resp.headers().iter() {
        if !is_hop_by_hop(name) {
            out_headers.append(name.clone(), value.clone());
        }
    }
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();

    let body = match restore {
        Some((dialect, table)) if status.is_success() && content_type.starts_with("text/event-stream") => {
            out_headers.remove(header::CONTENT_LENGTH);
            Body::from_stream(RestoringStream {
                inner: Box::pin(resp.bytes_stream()),
                restorer: SseRestorer::new(dialect, table),
                done: false,
            })
        }
        Some((_, table)) if status.is_success() && content_type.contains("json") => {
            let bytes = match resp.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    return error_response(family, StatusCode::BAD_GATEWAY, "api_error", &format!("upstream body: {}", e.without_url()))
                }
            };
            let needle = PLACEHOLDER_OPEN.as_bytes();
            if bytes.windows(needle.len()).any(|w| w == needle) {
                if let Ok(mut v) = serde_json::from_slice::<Value>(&bytes) {
                    if restore_value(&mut v, &table) {
                        out_headers.remove(header::CONTENT_LENGTH);
                        let new = serde_json::to_vec(&v).unwrap_or_else(|_| bytes.to_vec());
                        return build(status, out_headers, Body::from(new));
                    }
                }
            }
            Body::from(bytes)
        }
        // Error statuses, non-restored traffic: exact upstream bytes, streamed.
        _ => Body::from_stream(resp.bytes_stream()),
    };
    build(status, out_headers, body)
}

fn build(status: StatusCode, headers: HeaderMap, body: Body) -> Response {
    let mut r = Response::new(body);
    *r.status_mut() = status;
    *r.headers_mut() = headers;
    r
}

struct RestoringStream {
    inner: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    restorer: SseRestorer,
    done: bool,
}

impl Stream for RestoringStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if self.done {
                return Poll::Ready(None);
            }
            match self.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(chunk))) => {
                    let out = self.restorer.push(&chunk);
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                    }
                }
                Poll::Ready(Some(Err(e))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(std::io::Error::other(e.without_url()))));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    let out = self.restorer.finish();
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                    }
                    return Poll::Ready(None);
                }
            }
        }
    }
}

fn error_response(family: Family, status: StatusCode, kind: &str, message: &str) -> Response {
    let body = match family {
        Family::Anthropic => json!({"type": "error", "error": {"type": kind, "message": message}}),
        Family::Codex | Family::OpenAi => {
            json!({"error": {"message": message, "type": kind, "param": null, "code": "belay_router"}})
        }
    };
    let mut r = (status, axum::Json(body)).into_response();
    if status.is_client_error() {
        r.headers_mut().insert("x-should-retry", HeaderValue::from_static("false"));
    }
    r
}

/// Non-retryable 400 (ROUTER_CONTRACT §3.5). Reasons carry labels and counts,
/// never content.
fn block_response(family: Family, reasons: &[String]) -> Response {
    let why = if reasons.is_empty() { "sensitive content".to_string() } else { reasons.join("; ") };
    let message = format!("Belay blocked this request: {why}. See belay activity.");
    let body = match family {
        Family::Anthropic => json!({"type": "error", "error": {"type": "invalid_request_error", "message": message}}),
        Family::Codex | Family::OpenAi => json!({"error": {
            "message": message, "type": "invalid_request_error", "param": null, "code": "belay_blocked"
        }}),
    };
    let mut r = (StatusCode::BAD_REQUEST, axum::Json(body)).into_response();
    r.headers_mut().insert("x-should-retry", HeaderValue::from_static("false"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_routing() {
        let cfg = RouterConfig::default();
        let mut h = HeaderMap::new();
        let uri: Uri = "/v1/messages?beta=true".parse().unwrap();
        assert_eq!(upstream_url(&cfg, Family::Anthropic, &uri, &h), "https://api.anthropic.com/v1/messages?beta=true");
        let uri: Uri = "/codex/responses".parse().unwrap();
        assert_eq!(upstream_url(&cfg, Family::Codex, &uri, &h), "https://api.openai.com/v1/responses");
        h.insert("chatgpt-account-id", HeaderValue::from_static("acct"));
        assert_eq!(upstream_url(&cfg, Family::Codex, &uri, &h), "https://chatgpt.com/backend-api/codex/responses");
        let uri: Uri = "/openai/v1/responses".parse().unwrap();
        assert_eq!(upstream_url(&cfg, Family::OpenAi, &uri, &h), "https://api.openai.com/v1/responses");
    }

    #[test]
    fn session_ids() {
        let mut h = HeaderMap::new();
        let body = json!({"messages": [{"role": "user", "content": "hi"}]});
        let a = session_id(Family::Anthropic, &h, &body);
        assert!(a.starts_with("h:"));
        assert_eq!(a, session_id(Family::Anthropic, &h, &body));
        h.insert("x-claude-code-session-id", HeaderValue::from_static("abc"));
        assert_eq!(session_id(Family::Anthropic, &h, &body), "abc");
        let codex = json!({"prompt_cache_key": "conv-1", "input": []});
        assert_eq!(session_id(Family::Codex, &HeaderMap::new(), &codex), "conv-1");
    }
}
