//! End-to-end: agent client → Belay router → mock upstream (Anthropic,
//! OpenAI and ChatGPT-backend shapes), over real loopback sockets.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{any, get, post};
use axum::Router;
use belay_classifier::{Profile, RuleClassifier};
use belay_router::{MemoryAudit, RouterConfig, RouterState};
use serde_json::{json, Value};

const GH: &str = "ghp_R8xk2LmQ9vTz4NpW7yHc3JdF6sBa1GeK0uVo";
const PW: &str = r"Tr0ub4dor&3x\yz";

#[derive(Clone, Debug)]
struct Seen {
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

type Log = Arc<Mutex<Vec<Seen>>>;

fn placeholders_in(body: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mut out = Vec::new();
    let mut rest = text.as_ref();
    while let Some(i) = rest.find("⟦BELAY:") {
        let tail = &rest[i..];
        let end = tail.find('⟧').unwrap() + '⟧'.len_utf8();
        let p = tail[..end].to_string();
        if !out.contains(&p) {
            out.push(p);
        }
        rest = &tail[end..];
    }
    out
}

fn sse(events: Vec<Value>) -> Response {
    // One TCP write per event plus a split inside the first frame, so the
    // router sees frames cut mid-way.
    let mut chunks: Vec<Result<Bytes, std::io::Error>> = Vec::new();
    for e in events {
        let name = e["type"].as_str().unwrap().to_string();
        let frame = format!("event: {name}\ndata: {}\n\n", serde_json::to_string(&e).unwrap());
        let (a, b) = frame.as_bytes().split_at(frame.len() / 2);
        chunks.push(Ok(Bytes::copy_from_slice(a)));
        chunks.push(Ok(Bytes::copy_from_slice(b)));
    }
    Response::builder()
        .header("content-type", "text/event-stream")
        .header("anthropic-ratelimit-unified-status", "allowed")
        .body(Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap()
}

/// Splits `p` into two pieces at a char boundary in the middle.
fn halves(p: &str) -> (String, String) {
    let chars: Vec<char> = p.chars().collect();
    let mid = chars.len() / 2;
    (chars[..mid].iter().collect(), chars[mid..].iter().collect())
}

async fn upstream_messages(log: axum::extract::State<Log>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    log.lock().unwrap().push(Seen { path: uri.to_string(), headers: headers.clone(), body: body.clone() });
    if headers.contains_key("x-test-ratelimit") {
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("retry-after", "7")
            .header("x-should-retry", "true")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"type":"error","error":{"type":"rate_limit_error","message":"Number of request tokens has exceeded your per-minute rate limit"}}"#))
            .unwrap();
    }
    let ph = placeholders_in(&body).first().cloned().unwrap_or_else(|| "nothing".into());
    let (p1, p2) = halves(&ph);
    sse(vec![
        json!({"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[]}}),
        json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":format!("user token is {ph}")}}),
        json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCgIYAhIMsig=="}}),
        json!({"type":"content_block_stop","index":0}),
        json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":format!("Deploying with {p1}")}}),
        json!({"type":"ping"}),
        json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":format!("{p2}.")}}),
        json!({"type":"content_block_stop","index":1}),
        json!({"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"Bash","input":{}}}),
        json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":format!("{{\"command\": \"deploy --token {p1}")}}),
        json!({"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":format!("{p2}\"}}")}}),
        json!({"type":"content_block_stop","index":2}),
        json!({"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":9}}),
        json!({"type":"message_stop"}),
    ])
}

async fn upstream_count(log: axum::extract::State<Log>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    log.lock().unwrap().push(Seen { path: uri.to_string(), headers, body });
    Response::builder().header("content-type", "application/json").body(Body::from(r#"{"input_tokens":42}"#)).unwrap()
}

async fn upstream_responses(log: axum::extract::State<Log>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    log.lock().unwrap().push(Seen { path: uri.to_string(), headers, body: body.clone() });
    let ph = placeholders_in(&body).first().cloned().unwrap_or_else(|| "nothing".into());
    let (p1, p2) = halves(&ph);
    let args = format!("{{\"cmd\":\"login --pw {ph}\"}}");
    sse(vec![
        json!({"type":"response.created","response":{"id":"resp_1"}}),
        json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"shell","arguments":""}}),
        json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":format!("{{\"cmd\":\"login --pw {p1}")}),
        json!({"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":format!("{p2}\"}}")}),
        json!({"type":"response.function_call_arguments.done","item_id":"fc_1","output_index":0,"arguments":args}),
        json!({"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"shell","arguments":args}}),
        json!({"type":"response.completed","response":{"id":"resp_1","output":[]}}),
    ])
}

async fn upstream_models(log: axum::extract::State<Log>, uri: Uri, headers: HeaderMap) -> Response {
    log.lock().unwrap().push(Seen { path: uri.to_string(), headers, body: Bytes::new() });
    Response::builder().header("content-type", "application/json").body(Body::from(r#"{"data":[]}"#)).unwrap()
}

async fn upstream_other(log: axum::extract::State<Log>, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    log.lock().unwrap().push(Seen { path: uri.to_string(), headers, body });
    Response::builder().body(Body::from("other")).unwrap()
}

struct Harness {
    router: String,
    log: Log,
    audit: Arc<MemoryAudit>,
    http: reqwest::Client,
}

async fn start(profile: Profile) -> Harness {
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let upstream = Router::new()
        .route("/v1/messages", post(upstream_messages))
        .route("/v1/messages/count_tokens", post(upstream_count))
        .route("/v1/responses", post(upstream_responses))
        .route("/backend-api/codex/responses", post(upstream_responses))
        .route("/v1/models", get(upstream_models))
        .fallback(any(upstream_other))
        .with_state(log.clone());
    let ul = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = ul.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(ul, upstream).await.unwrap() });

    let cfg = RouterConfig {
        profile,
        anthropic_upstream: format!("http://{up}"),
        openai_upstream: format!("http://{up}/v1"),
        chatgpt_upstream: format!("http://{up}/backend-api/codex"),
        hmac_key: [9u8; 32],
        ..RouterConfig::default()
    };
    let audit = Arc::new(MemoryAudit::default());
    let state = RouterState::new(cfg, Arc::new(RuleClassifier::new()), audit.clone()).unwrap();
    let rl = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ra = rl.local_addr().unwrap();
    tokio::spawn(async move { belay_router::serve_on(rl, state).await.unwrap() });

    Harness { router: format!("http://{ra}"), log, audit, http: reqwest::Client::new() }
}

impl Harness {
    fn seen(&self) -> Vec<Seen> {
        self.log.lock().unwrap().clone()
    }

    fn post(&self, path: &str, body: &Value) -> reqwest::RequestBuilder {
        self.http
            .post(format!("{}{path}", self.router))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .header("anthropic-beta", "oauth-2025-04-20,interleaved-thinking-2025-05-14")
            .header("authorization", "Bearer sk-ant-oat01-client-credential")
            .header("x-claude-code-session-id", "sess-1")
            .body(serde_json::to_vec(body).unwrap())
    }
}

/// Concatenate text_delta and input_json_delta payloads from an Anthropic stream.
fn read_anthropic_stream(text: &str) -> (String, String, Vec<Value>) {
    let (mut out, mut json_text, mut thinking) = (String::new(), String::new(), Vec::new());
    for frame in text.split("\n\n").filter(|f| !f.trim().is_empty()) {
        let data = frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
        let v: Value = serde_json::from_str(data).unwrap();
        match v.pointer("/delta/type").and_then(Value::as_str) {
            Some("text_delta") => out += v["delta"]["text"].as_str().unwrap(),
            Some("input_json_delta") => json_text += v["delta"]["partial_json"].as_str().unwrap(),
            Some("thinking_delta") | Some("signature_delta") => thinking.push(v),
            _ => {}
        }
    }
    (out, json_text, thinking)
}

fn turn1() -> Value {
    json!({
        "model": "claude-opus-5-5",
        "max_tokens": 1024,
        "stream": true,
        "system": [
            {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.300; cc_entrypoint=cli;"},
            {"type": "text", "text": "You are Claude Code.", "cache_control": {"type": "ephemeral"}}
        ],
        "tools": [{"name": "Bash", "description": "Run a command", "input_schema": {"type": "object"}}],
        "messages": [{"role": "user", "content": [
            {"type": "text", "text": format!("Deploy using my token {GH} please"), "cache_control": {"type": "ephemeral"}}
        ]}]
    })
}

#[tokio::test]
async fn redacts_upstream_restores_downstream_and_keeps_prefix_stable() {
    let h = start(Profile::Balanced).await;

    // ── Turn 1 ──
    let resp = h.post("/v1/messages?beta=true", &turn1()).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["anthropic-ratelimit-unified-status"], "allowed");
    let text = resp.text().await.unwrap();

    let seen = h.seen();
    assert_eq!(seen.len(), 1);
    let up = &seen[0];
    assert_eq!(up.path, "/v1/messages?beta=true");
    assert_eq!(up.headers["anthropic-beta"], "oauth-2025-04-20,interleaved-thinking-2025-05-14");
    assert_eq!(up.headers["authorization"], "Bearer sk-ant-oat01-client-credential");
    let up_body = String::from_utf8(up.body.to_vec()).unwrap();
    assert!(!up_body.contains(GH), "secret reached the upstream");
    assert!(up_body.contains("⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"));
    let up1: Value = serde_json::from_slice(&up.body).unwrap();
    assert_eq!(up1["system"], turn1()["system"], "system blocks must be untouched");
    assert_eq!(up1["tools"], turn1()["tools"]);
    assert_eq!(up1["messages"][0]["content"][0]["cache_control"], json!({"type": "ephemeral"}));

    let (out_text, out_json, thinking) = read_anthropic_stream(&text);
    assert_eq!(out_text, format!("Deploying with {GH}."), "text_delta restored across the split");
    let input: Value = serde_json::from_str(&out_json).unwrap();
    assert_eq!(input["command"], format!("deploy --token {GH}"));
    // Thinking is never restored: still the placeholder the model actually saw.
    assert_eq!(thinking[0]["delta"]["thinking"], "user token is ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
    assert_eq!(thinking[1]["delta"]["signature"], "EqQBCgIYAhIMsig==");

    // ── Turn 2: the agent sends back what it received (restored values) ──
    let mut b2 = turn1();
    let thinking_block = json!({"type": "thinking", "thinking": "user token is ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧", "signature": "EqQBCgIYAhIMsig=="});
    b2["messages"].as_array_mut().unwrap().push(json!({"role": "assistant", "content": [
        thinking_block.clone(),
        {"type": "text", "text": out_text},
        {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": input}
    ]}));
    b2["messages"].as_array_mut().unwrap().push(json!({"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "toolu_1", "content": "deployed; admin is ops@acme-corp.io"}
    ]}));
    let resp = h.post("/v1/messages?beta=true", &b2).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    resp.text().await.unwrap();

    let seen = h.seen();
    let up2: Value = serde_json::from_slice(&seen[1].body).unwrap();
    // The turn-1 prefix is unchanged on turn 2 (cache + thinking signature hold).
    assert_eq!(up2["system"], up1["system"]);
    assert_eq!(up2["messages"][0], up1["messages"][0]);
    assert_eq!(
        serde_json::to_vec(&up2["messages"][0]).unwrap(),
        serde_json::to_vec(&up1["messages"][0]).unwrap()
    );
    // Assistant turn matches what the upstream produced, byte for byte.
    assert_eq!(up2["messages"][1]["content"][0], thinking_block);
    assert_eq!(up2["messages"][1]["content"][1]["text"], "Deploying with ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧.");
    assert_eq!(up2["messages"][1]["content"][2]["input"]["command"], "deploy --token ⟦BELAY:SECRET.ACCESS_TOKEN:1⟧");
    // New tool output is classified; PII stays a placeholder (only secrets restore).
    assert_eq!(up2["messages"][2]["content"][0]["content"], "deployed; admin is ⟦BELAY:PII.EMAIL:1⟧");
    assert!(!String::from_utf8_lossy(&seen[1].body).contains(GH));

    // Audit rows never carry the raw value.
    let rows = h.audit.rows.lock().unwrap().clone();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["decision"], "redact");
    assert_eq!(rows[0]["forwarded"], "redacted");
    assert_eq!(rows[0]["agent"], "claude-code");
    assert_eq!(rows[0]["session"], "sess-1");
    assert_eq!(rows[0]["findings"][0]["label"], "SECRET.ACCESS_TOKEN");
    let all = serde_json::to_string(&rows).unwrap();
    assert!(!all.contains(GH) && !all.contains("ops@acme-corp.io"));
    assert!(!all.contains("sk-ant-oat01-client-credential"));
}

/// The request that brings a card and its CVV in is blocked before it leaves the machine. The
/// agent sends that message again with everything it sends next (2026-11-30: one blocked read
/// then blocked "ok" and every other turn); there it is withheld and the rest goes out.
#[tokio::test]
async fn card_with_cvv_is_blocked_before_leaving_the_machine_then_withheld_so_the_session_goes_on() {
    let h = start(Profile::Balanced).await;
    let card = json!({"role": "user", "content": "charge pan=4539148803436467 cvv: 123"});
    let body = json!({"model": "m", "max_tokens": 1, "messages": [card]});
    let resp = h.post("/v1/messages", &body).send().await.unwrap();
    assert_eq!(resp.status(), 400);
    assert_eq!(resp.headers()["x-should-retry"], "false");
    let err: Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(err["type"], "error");
    assert_eq!(err["error"]["type"], "invalid_request_error");
    let msg = err["error"]["message"].as_str().unwrap();
    assert!(msg.starts_with("Belay blocked this request: card number with security code"), "{msg}");
    assert!(h.seen().is_empty(), "blocked request must not reach the upstream");

    let next = json!({"model": "m", "max_tokens": 1, "messages": [card, {"role": "user", "content": "ok"}]});
    let resp = h.post("/v1/messages", &next).send().await.unwrap();
    assert_eq!(resp.status(), 200, "the next turn goes on");
    resp.text().await.unwrap();
    let seen = h.seen();
    assert_eq!(seen.len(), 1);
    let sent = String::from_utf8_lossy(&seen[0].body).to_string();
    assert!(!sent.contains("4539148803436467"), "the card must never reach the upstream: {sent}");
    let up: Value = serde_json::from_slice(&seen[0].body).unwrap();
    let notice = up["messages"][0]["content"].as_str().unwrap();
    assert!(notice.starts_with("[Belay withheld this content") && notice.contains("card number with security code"), "{notice}");
    assert_eq!(up["messages"][1]["content"], "ok");

    let rows = h.audit.rows.lock().unwrap().clone();
    assert_eq!(rows[0]["verdict"], "deny");
    assert_eq!(rows[0]["forwarded"], "blocked");
    assert_eq!(rows[1]["forwarded"], "redacted");
    assert!(rows[1]["reasons"].to_string().contains("withheld content blocked earlier"), "{}", rows[1]);
}

/// E1 (2026-11-29): a Read of a key file used to block the request, and the agent's retries and
/// every later turn with it, ending the session. The key is now redacted before it leaves.
#[tokio::test]
async fn private_key_is_redacted_before_leaving_the_machine_and_the_session_goes_on() {
    let h = start(Profile::Balanced).await;
    let key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
    let body = json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "user", "content": "read the key"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_k", "name": "Read", "input": {"file_path": "dev.key"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "toolu_k", "content": key}]}
    ]});
    for _ in 0..2 {
        let resp = h.post("/v1/messages", &body).send().await.unwrap();
        assert_eq!(resp.status(), 200);
        resp.text().await.unwrap();
    }
    let seen = h.seen();
    assert_eq!(seen.len(), 2, "both attempts reach the upstream");
    assert_eq!(seen[0].body, seen[1].body, "the retry sends the same bytes");
    let up: Value = serde_json::from_slice(&seen[0].body).unwrap();
    assert_eq!(up["messages"][2]["content"][0]["content"], "⟦BELAY:SECRET.PRIVATE_KEY:1⟧");
    assert!(!String::from_utf8_lossy(&seen[0].body).contains("b3BlbnNzaC1rZXktdjEAAAAA"));
    let rows = h.audit.rows.lock().unwrap().clone();
    assert_eq!(rows[0]["decision"], "redact");
    assert_eq!(rows[0]["forwarded"], "redacted");
    assert_eq!(rows[0]["findings"][0]["label"], "SECRET.PRIVATE_KEY");
    assert!(rows[0]["reasons"].to_string().contains("private key material (redacted)"), "{}", rows[0]);
}

#[tokio::test]
async fn observe_mode_forwards_original_bytes() {
    let h = start(Profile::Observe).await;
    let raw = serde_json::to_vec(&turn1()).unwrap();
    let resp = h
        .http
        .post(format!("{}/v1/messages", h.router))
        .header("content-type", "application/json")
        .body(raw.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();
    assert_eq!(h.seen()[0].body.to_vec(), raw, "observe must forward the exact bytes");
    // Nothing was redacted, so the upstream saw no placeholder and the stream
    // comes back as the upstream's own bytes.
    let (out_text, _, _) = read_anthropic_stream(&text);
    assert_eq!(out_text, "Deploying with nothing.");
    let rows = h.audit.rows.lock().unwrap().clone();
    assert_eq!(rows[0]["mode"], "observe");
    assert_eq!(rows[0]["decision"], "redact");
    assert_eq!(rows[0]["forwarded"], "original");
}

#[tokio::test]
async fn gzip_request_bodies_are_decoded_and_inspected() {
    let h = start(Profile::Balanced).await;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&serde_json::to_vec(&turn1()).unwrap()).unwrap();
    let resp = h
        .post("/v1/messages", &json!(null))
        .header("content-encoding", "gzip")
        .body(gz.finish().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.text().await.unwrap();
    let up = &h.seen()[0];
    assert!(up.headers.get("content-encoding").is_none());
    let body = String::from_utf8(up.body.to_vec()).unwrap();
    assert!(!body.contains(GH) && body.contains("⟦BELAY:SECRET.ACCESS_TOKEN:1⟧"));
}

#[tokio::test]
async fn count_tokens_is_redacted_like_messages() {
    let h = start(Profile::Balanced).await;
    let mut body = turn1();
    body.as_object_mut().unwrap().remove("stream");
    let resp = h.post("/v1/messages/count_tokens?beta=true", &body).send().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(serde_json::from_str::<Value>(&resp.text().await.unwrap()).unwrap()["input_tokens"], 42);
    let up = &h.seen()[0];
    assert_eq!(up.path, "/v1/messages/count_tokens?beta=true");
    assert!(!String::from_utf8_lossy(&up.body).contains(GH));
}

#[tokio::test]
async fn codex_chatgpt_login_route_redacts_and_restores_function_args() {
    let h = start(Profile::Balanced).await;
    let body = json!({
        "model": "gpt-5.5-codex",
        "instructions": "You are Codex.",
        "stream": true,
        "store": false,
        "input": [{"type": "message", "role": "user", "content": [
            {"type": "input_text", "text": format!("log in with DB_PASSWORD={PW}")}
        ]}]
    });
    let resp = h
        .http
        .post(format!("{}/codex/responses", h.router))
        .header("content-type", "application/json")
        .header("authorization", "Bearer chatgpt-oauth-token")
        .header("chatgpt-account-id", "acct-123")
        .header("session_id", "codex-sess")
        .body(serde_json::to_vec(&body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = resp.text().await.unwrap();

    let up = &h.seen()[0];
    assert_eq!(up.path, "/backend-api/codex/responses", "ChatGPT login goes to the ChatGPT backend");
    assert_eq!(up.headers["chatgpt-account-id"], "acct-123");
    let up_body = String::from_utf8(up.body.to_vec()).unwrap();
    assert!(!up_body.contains("Tr0ub4dor"), "password reached the upstream");
    assert!(up_body.contains("⟦BELAY:SECRET.PASSWORD:1⟧"));

    let mut deltas = String::new();
    let mut done_item_args = None;
    for frame in text.split("\n\n").filter(|f| !f.trim().is_empty()) {
        let data = frame.lines().find_map(|l| l.strip_prefix("data: ")).unwrap();
        let v: Value = serde_json::from_str(data).unwrap();
        match v["type"].as_str().unwrap() {
            "response.function_call_arguments.delta" => deltas += v["delta"].as_str().unwrap(),
            "response.output_item.done" => done_item_args = Some(v["item"]["arguments"].as_str().unwrap().to_string()),
            _ => {}
        }
    }
    let streamed: Value = serde_json::from_str(&deltas).unwrap();
    let done: Value = serde_json::from_str(&done_item_args.unwrap()).unwrap();
    // The password has a backslash in it: it must come back JSON-escaped.
    assert_eq!(streamed["cmd"], format!("login --pw {PW}"));
    assert_eq!(done["cmd"], format!("login --pw {PW}"));
}

#[tokio::test]
async fn codex_api_key_route_goes_to_openai() {
    let h = start(Profile::Balanced).await;
    let body = json!({"model": "gpt-5.5", "input": "hello", "stream": true});
    let resp = h
        .http
        .post(format!("{}/codex/responses", h.router))
        .header("authorization", "Bearer sk-proj-client")
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&body).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    resp.text().await.unwrap();
    assert_eq!(h.seen()[0].path, "/v1/responses");
    assert_eq!(h.seen()[0].body.to_vec(), serde_json::to_vec(&body).unwrap(), "clean request forwarded byte-for-byte");
}

#[tokio::test]
async fn upstream_errors_pass_through_unmodified() {
    let h = start(Profile::Balanced).await;
    let resp = h.post("/v1/messages", &turn1()).header("x-test-ratelimit", "1").send().await.unwrap();
    assert_eq!(resp.status(), 429);
    assert_eq!(resp.headers()["retry-after"], "7");
    assert_eq!(resp.headers()["x-should-retry"], "true");
    assert_eq!(
        resp.text().await.unwrap(),
        r#"{"type":"error","error":{"type":"rate_limit_error","message":"Number of request tokens has exceeded your per-minute rate limit"}}"#
    );
}

#[tokio::test]
async fn passthrough_reads_hello_probe_and_unknown_posts() {
    let h = start(Profile::Balanced).await;
    let r = h.http.get(format!("{}/v1/models?limit=1000", h.router)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), r#"{"data":[]}"#);
    assert_eq!(h.seen()[0].path, "/v1/models?limit=1000");

    let r = h.http.head(format!("{}/api/hello", h.router)).send().await.unwrap();
    assert_eq!(r.status(), 200);

    let r = h.post("/v1/messages/batches", &json!({"requests": []})).send().await.unwrap();
    assert_eq!(r.status(), 404);
    assert_eq!(h.seen().len(), 1, "unknown POST endpoints are not forwarded");
}

#[tokio::test]
async fn foreign_host_header_is_rejected() {
    let h = start(Profile::Balanced).await;
    let r = h.post("/v1/messages", &turn1()).header("host", "evil.example").send().await.unwrap();
    assert_eq!(r.status(), 403);
    assert!(h.seen().is_empty());
}

#[tokio::test]
async fn non_json_body_fails_closed() {
    let h = start(Profile::Balanced).await;
    let r = h
        .http
        .post(format!("{}/v1/messages", h.router))
        .header("content-type", "application/json")
        .body("this is not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    assert_eq!(r.headers()["x-should-retry"], "false");
    assert!(h.seen().is_empty());
}

/// Claude Code hooks (`"type": "http"`) for sessions whose model traffic does not pass through
/// the router: the hook input is inspected and answered locally.
#[tokio::test]
async fn claude_code_hooks_are_answered_locally_with_the_sessions_placeholders() {
    let h = start(Profile::Balanced).await;
    let hook = |body: Value| {
        h.http
            .post(format!("{}/belay/hook", h.router))
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .send()
    };
    let placeholder = "⟦BELAY:SECRET.ACCESS_TOKEN:1⟧";

    // A file the agent read: the model is shown a placeholder.
    let read = json!({
        "session_id": "sess-1", "hook_event_name": "PostToolUse", "tool_name": "Read",
        "tool_input": {"file_path": "/w/deploy.cfg"},
        "tool_response": {"type": "text", "file": {"filePath": "/w/deploy.cfg", "content": format!("GH_TOKEN={GH}"), "numLines": 1, "startLine": 1, "totalLines": 1}},
    });
    let r = hook(read).await.unwrap();
    assert_eq!(r.status(), 200);
    let out: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(out["hookSpecificOutput"]["updatedToolOutput"]["file"]["content"], format!("GH_TOKEN={placeholder}"));

    // The agent uses the placeholder in a command: the command runs with the value.
    let pre = json!({
        "session_id": "sess-1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": format!("deploy --token {placeholder}")},
    });
    let out: Value = serde_json::from_str(&hook(pre).await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(out["hookSpecificOutput"]["updatedInput"]["command"], format!("deploy --token {GH}"));

    // A prompt cannot be rewritten by a hook, so one with a secret is blocked.
    let prompt = json!({"session_id": "sess-1", "hook_event_name": "UserPromptSubmit", "prompt": format!("my token is {GH}")});
    let out: Value = serde_json::from_str(&hook(prompt).await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(out["decision"], "block");
    assert!(!out.to_string().contains(GH));

    // The routed side of the same session uses the same placeholder for the same value.
    let body = json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": format!("token {GH}")}]});
    h.post("/v1/messages", &body).send().await.unwrap().text().await.unwrap();
    let seen = h.seen();
    assert_eq!(seen.len(), 1, "hook calls never reach an upstream");
    assert!(String::from_utf8_lossy(&seen[0].body).contains(placeholder));

    // What cannot be read as hook input is an error, which a hook registered with
    // `"onFailure": "block"` turns into a stop.
    let r = h.http.post(format!("{}/belay/hook", h.router)).body("not json").send().await.unwrap();
    assert_eq!(r.status(), 400);

    // `GET` on the same path says what listens here; it is not a hook call and is not audited.
    let r = h.http.get(format!("{}/belay/hook", h.router)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let info: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!((&info["service"], &info["hook"]), (&json!("belay-router"), &json!(true)));
    assert_eq!(info["pid"], std::process::id());
    assert!(info["inside_claude"].is_boolean());

    let rows = h.audit.rows.lock().unwrap().clone();
    let hooks: Vec<&Value> = rows.iter().filter(|r| r["endpoint"] == "/belay/hook").collect();
    assert_eq!(hooks.len(), 3);
    assert_eq!((&hooks[0]["hook"], &hooks[0]["hook_tool"], &hooks[0]["forwarded"]), (&json!("PostToolUse"), &json!("Read"), &json!("redacted")));
    assert_eq!((&hooks[1]["hook"], &hooks[1]["forwarded"]), (&json!("PreToolUse"), &json!("restored")));
    assert_eq!((&hooks[2]["hook"], &hooks[2]["forwarded"]), (&json!("UserPromptSubmit"), &json!("blocked")));
    assert_eq!(hooks[0]["upstream"], "none");
    assert!(!serde_json::to_string(&rows).unwrap().contains(GH), "the audit log never holds a value");
}
