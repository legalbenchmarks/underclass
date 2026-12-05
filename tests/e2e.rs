use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use underclass::claude::ClaudeBackend;
use underclass::codex::CodexBackend;
use underclass::copilot::CopilotBackend;
use underclass::flows::FlowRegistry;
use underclass::models::{
    Account, AccountStatus, BackendId, ModelInfo, RequestLogEntry, Surface, now_ms,
};
use underclass::opencode::OpenCodeBackend;
use underclass::pool::PoolCore;
use underclass::provider::BackendMap;
use underclass::proxy::AppState;
use underclass::store::Store;
use underclass::tokens::TokenManager;

#[derive(Default)]
struct MockState {
    failing: BTreeSet<String>,
    served_by: VecDeque<String>,
    fourtwonined: VecDeque<String>,
    chat_usage_options: VecDeque<bool>,
    reject_stream_usage: bool,
    /// Remaining 403 responses to serve per bearer token, modelling a redemption-triggered
    /// credential rejection that a token refresh clears.
    forbidden: std::collections::HashMap<String, u32>,
    /// Every refresh-grant body the mock Claude token endpoint received.
    refresh_requests: Vec<serde_json::Value>,
    /// `(x-opencode-session, user-agent)` of every request carrying an OpenCode key.
    opencode_requests: Vec<(Option<String>, Option<String>)>,
    /// `(bearer, path, model)` of every inference request that reached the mock upstream.
    requests: Vec<(String, String, String)>,
}

/// The mock Claude OAuth token endpoint. The refresh token's prefix picks the issuer's answer:
/// `refresh-scope-` is rejected with `invalid_scope`, `refresh-dead-` with `invalid_grant`, and
/// anything else rotates to `rotated-<token>` with a fresh access token.
async fn mock_token_endpoint(state: &Arc<Mutex<MockState>>, body: &str) -> Response {
    // Claude sends JSON; Codex sends a form. Test tokens need no percent-decoding.
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_else(|_| {
        body.split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| (k.to_string(), serde_json::Value::String(v.to_string())))
            .collect::<serde_json::Map<_, _>>()
            .into()
    });
    let refresh = request["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    state.lock().unwrap().refresh_requests.push(request);
    // Slow enough that concurrent callers overlap while the first refresh is in flight.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let reject = |code: &str| {
        (
            axum::http::StatusCode::BAD_REQUEST,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            format!(r#"{{"error":"{code}","error_description":"rejected by mock issuer"}}"#),
        )
            .into_response()
    };
    if refresh.starts_with("refresh-scope-") {
        return reject("invalid_scope");
    }
    if refresh.starts_with("refresh-dead-") {
        return reject("invalid_grant");
    }
    axum::Json(serde_json::json!({
        "access_token": format!("claude-fresh-{refresh}"),
        "refresh_token": format!("rotated-{refresh}"),
        "expires_in": 28_800,
        "scope": "user:inference user:profile",
    }))
    .into_response()
}

async fn mock_responses(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: String,
) -> Response {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("unknown")
        .to_string();
    let wants_stream = body.contains("\"stream\": true") || body.contains("\"stream\":true");

    if uri.path() == "/v1/oauth/token" {
        return mock_token_endpoint(&state, &body).await;
    }

    // The mock OpenCode Go gateway: keys start with `oc-`.
    if bearer.starts_with("oc-") && uri.path() == "/oc-usage" {
        let weekly = if bearer == "oc-key-spent" {
            r#"{"status":"rate-limited","percent":100,"resetsAt":"2099-01-05T00:00:00.000Z"}"#
        } else {
            r#"{"status":"ok","percent":10,"resetsAt":"2099-01-05T00:00:00.000Z"}"#
        };
        return axum::response::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(format!(
                r#"{{"usage":{{"rolling":{{"status":"ok","percent":0,"resetsAt":"2099-01-01T05:00:00.000Z"}},"weekly":{weekly},"monthly":{{"status":"ok","percent":20,"resetsAt":"2099-01-30T00:00:00.000Z"}}}}}}"#
            )))
            .unwrap();
    }
    if bearer.starts_with("oc-") && uri.path().ends_with("/models") {
        return axum::response::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Body::from(r#"{"object":"list","data":[]}"#))
            .unwrap();
    }

    let requested_model = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    state.lock().unwrap().requests.push((
        bearer.clone(),
        uri.path().to_string(),
        requested_model.clone(),
    ));
    if bearer.starts_with("oc-") {
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let session = header("x-opencode-session");
        state
            .lock()
            .unwrap()
            .opencode_requests
            .push((session.clone(), header("user-agent")));
        let json = |status: u16, body: String| {
            axum::response::Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        if session.is_none() || body.contains("oc-bad-request") {
            return json(400, r#"{"type":"error","error":{"type":"MissingSessionID","message":"missing session"}}"#.into());
        }
        return json(200, r#"{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":7,"completion_tokens":2,"opencode":{"billing_source":"go-plus"}}}"#.into());
    }

    if bearer.starts_with("bad-") {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"message":"bad token"}}"#.to_string(),
        )
            .into_response();
    }

    let remaining = state
        .lock()
        .unwrap()
        .forbidden
        .get(&bearer)
        .copied()
        .unwrap_or(0);
    if remaining > 0 {
        state
            .lock()
            .unwrap()
            .forbidden
            .insert(bearer.clone(), remaining - 1);
        return (
            axum::http::StatusCode::FORBIDDEN,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"message":"credential rejected"}}"#.to_string(),
        )
            .into_response();
    }

    if bearer.starts_with("claude-overload-") && uri.path().ends_with("/messages") {
        let status = if bearer.ends_with("529") { 529 } else { 429 };
        return axum::response::Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-status", "rejected")
            .header("anthropic-ratelimit-unified-7d-status", "rejected")
            .header("anthropic-ratelimit-unified-7d-utilization", "1.0")
            .header("anthropic-ratelimit-unified-7d-reset", (now_ms() / 1000 + 6 * 86400).to_string())
            .header("retry-after", "45")
            .body(Body::from(r#"{"error":{"type":"overloaded_error","message":"Server is temporarily limiting requests (not your usage limit)"}}"#))
            .unwrap();
    }

    // A model-scoped refusal applies to one model only, the way Anthropic's weekly
    // other-models window does.
    let model_scoped_refusal = bearer.starts_with("claude-model-quota-")
        && uri.path().ends_with("/messages")
        && requested_model == "claude-opus-5-5";
    let failing = state.lock().unwrap().failing.contains(&bearer)
        || (bearer.starts_with("claude-quota-") && uri.path().ends_with("/messages"))
        || model_scoped_refusal;
    if failing {
        state.lock().unwrap().fourtwonined.push_back(bearer.clone());
        if uri.path().ends_with("/messages") {
            // Anthropic reports the exhausted subscription window on the response headers: a
            // rejected shared window blocks the account, a rejected model window blocks the
            // model only.
            let reset = (now_ms() / 1000 + 3600).to_string();
            let model_scoped = bearer.starts_with("claude-model-quota-");
            fn name(value: &'static str) -> axum::http::header::HeaderName {
                axum::http::header::HeaderName::from_static(value)
            }
            let mut headers = vec![
                (
                    name("anthropic-ratelimit-unified-status"),
                    "rejected".to_string(),
                ),
                (name("anthropic-ratelimit-unified-reset"), reset.clone()),
            ];
            if model_scoped {
                headers.push((
                    name("anthropic-ratelimit-unified-5h-status"),
                    "allowed".to_string(),
                ));
                headers.push((
                    name("anthropic-ratelimit-unified-7d-status"),
                    "allowed".to_string(),
                ));
                headers.push((
                    name("anthropic-ratelimit-unified-7d_oi-status"),
                    "rejected".to_string(),
                ));
            }
            if !model_scoped {
                headers.push((
                    name("anthropic-ratelimit-unified-7d-utilization"),
                    "1.0".to_string(),
                ));
                headers.push((name("anthropic-ratelimit-unified-7d-reset"), reset));
            }
            let mut builder = axum::response::Response::builder()
                .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
                .header(axum::http::header::CONTENT_TYPE, "application/json");
            for (name, value) in headers {
                builder = builder.header(name, value);
            }
            return builder
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"rate limit exceeded"}}"#,
                ))
                .unwrap();
        }
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"code":"usage_limit_reached","message":"usage limit reached"}}"#
                .to_string(),
        )
            .into_response();
    }

    state.lock().unwrap().served_by.push_back(bearer.clone());
    if uri.path().ends_with("/messages") {
        // Echo what the Anthropic upstream received, so the test can assert the credential
        // swap, the forwarded client headers, and the verbatim body.
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json".to_string())],
            serde_json::json!({
                "account": bearer,
                "app": header("x-app"),
                "beta": header("anthropic-beta"),
                "session": header("x-claude-code-session-id"),
                "body": serde_json::from_str::<serde_json::Value>(&body).unwrap_or(serde_json::Value::Null),
                "raw": body,
                "usage": {"input_tokens": 11, "output_tokens": 3}
            })
            .to_string(),
        )
            .into_response();
    }
    let chat = uri.path().ends_with("/chat/completions");
    if chat {
        let enabled = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/stream_options/include_usage")
                    .and_then(|v| v.as_bool())
            })
            == Some(true);
        let mut mock = state.lock().unwrap();
        mock.chat_usage_options.push_back(enabled);
        if enabled && mock.reject_stream_usage {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "application/json".to_string(),
                )],
                r#"{"error":{"message":"stream_options.include_usage unsupported"}}"#.to_string(),
            )
                .into_response();
        }
    }
    if serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("overload").and_then(|flag| flag.as_bool()))
        == Some(true)
    {
        // A 200 stream that fails before any output, like upstream capacity errors in practice.
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            "event: response.created\ndata: {\"type\":\"response.created\"}\n\nevent: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity. Please try a different model.\"}}}\n\n",
        ).into_response();
    }
    if bearer.starts_with("tok-ovl-") && wants_stream {
        // The shape Codex upstream sends today: a 200 stream, a pause, then a stream `error` event
        // whose code is nested under `error`.
        let stream = futures::stream::unfold(0, |step| async move {
            match step {
                0 => Some((
                    Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                        b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n",
                    )),
                    1,
                )),
                1 => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Some((Ok(axum::body::Bytes::from_static(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"service_unavailable_error\",\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity. Please try a different model.\"}}\n\n")), 2))
                }
                _ => None,
            }
        });
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    if bearer.starts_with("tok-late-ovl-") && wants_stream {
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"code\":\"server_is_overloaded\"}}\n\n",
        ).into_response();
    }
    if serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("slow_abort").and_then(|flag| flag.as_bool()))
        == Some(true)
    {
        let stream = futures::stream::unfold(0, |step| async move {
            match step {
                0 => Some((Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n")), 1)),
                1 => {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    Some((Ok(axum::body::Bytes::from_static(b"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":3}}}\n\n")), 2))
                }
                _ => None,
            }
        });
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    let usage_event = if chat {
        "data: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":3}}\n\n"
    } else {
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":3}}}\n\n"
    };
    let payload = format!(
        "data: {{\"type\":\"response.started\",\"account\":\"{bearer}\"}}\n\ndata: {{\"type\":\"output_text.delta\",\"delta\":\"hello from {bearer}\"}}\n\n{usage_event}data: [DONE]\n\n"
    );
    if wants_stream {
        (
            axum::http::StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/event-stream".to_string(),
            )],
            payload,
        )
            .into_response()
    } else {
        (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json".to_string())],
            if chat { format!(r#"{{"account":"{bearer}","usage":{{"prompt_tokens":11,"completion_tokens":3}}}}"#) }
            else { format!(r#"{{"account":"{bearer}","output_text":"hello from {bearer}","usage":{{"input_tokens":11,"output_tokens":3}}}}"#) },
        ).into_response()
    }
}

/// Starts the shared mock upstream on a dedicated OS thread and returns its state.
///
/// The server deliberately does not live on a test's own runtime: every `#[tokio::test]` builds
/// and then drops its runtime, which would cancel the server task and leave the cached URL
/// pointing at a dead port for every later test in the binary. A dedicated thread with its own
/// runtime keeps the server reachable for the lifetime of the test process.
fn mock_upstream() -> &'static Arc<Mutex<MockState>> {
    static STATE: OnceLock<Arc<Mutex<MockState>>> = OnceLock::new();
    static URL: OnceLock<String> = OnceLock::new();
    let state = STATE.get_or_init(Default::default);
    URL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        let served = state.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let app = axum::Router::new()
                    .fallback(mock_responses)
                    .with_state(served);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(addr).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let addr = rx.recv().expect("mock upstream failed to bind");
        unsafe {
            std::env::set_var("UNDERCLASS_CODEX_UPSTREAM", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_COPILOT_UPSTREAM", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_CLAUDE_UPSTREAM", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_OPENCODE_UPSTREAM", format!("http://{addr}"));
            std::env::set_var(
                "UNDERCLASS_OPENCODE_USAGE_URL",
                format!("http://{addr}/oc-usage"),
            );
            std::env::set_var(
                "UNDERCLASS_CLAUDE_TOKEN_URL",
                format!("http://{addr}/v1/oauth/token"),
            );
            std::env::set_var(
                "UNDERCLASS_CODEX_TOKEN_URL",
                format!("http://{addr}/v1/oauth/token"),
            );
        }
        format!("http://{addr}")
    });
    state
}

fn account(id: &str, backend: BackendId, token: &str) -> Account {
    let ts = now_ms();
    Account {
        id: id.into(),
        backend,
        label: id.into(),
        refresh_token: Some(format!("refresh-{id}")),
        access_token: Some(token.into()),
        expires_at: ts + 3_600_000,
        token_refreshed_at: ts,
        account_id: Some(format!("chatgpt-{id}")),
        residency: None,
        enterprise_url: None,
        plan: None,
        disabled_reason: None,
        status: AccountStatus::Healthy,
        reset_at: 0,
        created_at: ts,
        updated_at: ts,
    }
}

fn codex_account(id: &str, token: &str) -> Account {
    account(id, BackendId::Codex, token)
}

fn copilot_account(id: &str, token: &str) -> Account {
    let mut a = account(id, BackendId::Copilot, "unused-access");
    a.refresh_token = Some(token.to_string());
    a
}

/// The surfaces the end-to-end app serves.
fn openai_surfaces() -> std::collections::HashMap<BackendId, Vec<Surface>> {
    std::collections::HashMap::from([
        (BackendId::Codex, vec![Surface::OpenAI]),
        (BackendId::Copilot, vec![Surface::OpenAI]),
        (BackendId::Claude, vec![Surface::Anthropic]),
    ])
}

fn backend_surfaces(backends: &BackendMap) -> std::collections::HashMap<BackendId, Vec<Surface>> {
    backends
        .iter()
        .map(|(id, backend)| (*id, backend.surfaces().to_vec()))
        .collect()
}

fn model(id: &str) -> ModelInfo {
    ModelInfo {
        id: id.into(),
        name: id.into(),
        context: 400_000,
        input: 272_000,
        output: 128_000,
    }
}

async fn spawn_app(
    store: Arc<Store>,
    cooldown_ms: i64,
) -> (String, Arc<Mutex<VecDeque<RequestLogEntry>>>) {
    let (base, logs, _) = spawn_app_with_state(store, cooldown_ms).await;
    (base, logs)
}

async fn spawn_app_with_state(
    store: Arc<Store>,
    cooldown_ms: i64,
) -> (String, Arc<Mutex<VecDeque<RequestLogEntry>>>, Arc<AppState>) {
    let client = reqwest::Client::new();
    let tokens = Arc::new(TokenManager::new(store.clone(), client.clone()));
    let mut backends: BackendMap = std::collections::HashMap::new();
    backends.insert(BackendId::Codex, Arc::new(CodexBackend { cooldown_ms }));
    backends.insert(BackendId::Copilot, Arc::new(CopilotBackend { cooldown_ms }));
    backends.insert(BackendId::Claude, Arc::new(ClaudeBackend { cooldown_ms }));
    backends.insert(
        BackendId::OpenCode,
        Arc::new(OpenCodeBackend { cooldown_ms }),
    );
    let core = PoolCore::new(&store, backend_surfaces(&backends));
    let pool = Arc::new(Mutex::new(core));
    let logs: Arc<Mutex<VecDeque<RequestLogEntry>>> = Arc::new(Mutex::new(VecDeque::new()));
    let state = Arc::new(AppState {
        store,
        pool,
        tokens,
        backends: Arc::new(backends),
        client,
        logs: logs.clone(),
        flows: FlowRegistry::default(),
        proxy_key: Some("test-key".to_string()),
        ui_token: "unused".to_string(),
        resets: Arc::new(underclass::resets::ResetManager::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1".to_string(),
            false,
        )),
        stream_usage_unsupported: Mutex::new(Default::default()),
        observations: Mutex::new(Default::default()),
        stats_retention_days: 730,
    });

    let v1 = axum::Router::new()
        .route("/models", axum::routing::get(underclass::proxy::models))
        .route("/responses", axum::routing::post(underclass::proxy::infer))
        .route(
            "/chat/completions",
            axum::routing::post(underclass::proxy::infer),
        )
        .route(
            "/messages",
            axum::routing::post(underclass::proxy::messages),
        )
        .route(
            "/messages/count_tokens",
            axum::routing::post(underclass::proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    let anthropic_alias = axum::Router::new()
        .route(
            "/messages",
            axum::routing::post(underclass::proxy::messages),
        )
        .route(
            "/messages/count_tokens",
            axum::routing::post(underclass::proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    let admin = axum::Router::new()
        .route(
            "/admin/api/monitor",
            axum::routing::get(underclass::monitor::snapshot),
        )
        .route(
            "/admin/api/usage",
            axum::routing::get(underclass::ui::usage_summary),
        )
        .route(
            "/admin/api/usage/requests",
            axum::routing::get(underclass::ui::usage_requests),
        )
        .route(
            "/admin/api/stats",
            axum::routing::get(underclass::stats_api::stats_handler),
        )
        .route(
            "/admin/api/accounts/{id}/enable",
            axum::routing::post(underclass::ui::enable_account),
        )
        .route(
            "/admin/api/accounts/api-key",
            axum::routing::post(underclass::ui::add_api_key),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::ui::require_ui_token,
        ));
    let app = axum::Router::new()
        .nest("/v1", v1)
        .merge(anthropic_alias)
        .merge(admin)
        .layer(axum::middleware::from_fn(
            underclass::correlation::middleware,
        ))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), logs, state)
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_mid_stream_overload_is_recorded() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("acc-ovl", "tok-overload"));
    let (base, logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();
    let response = http.post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": true, "overload": true}))
        .send().await.unwrap();
    assert_eq!(
        response.status(),
        200,
        "mid-stream failures keep the upstream status"
    );
    assert!(
        response.text().await.unwrap().contains("response.failed"),
        "failure passes through to the client"
    );

    let mut row = None;
    for _ in 0..50 {
        row = store
            .usage_records(&Default::default())
            .unwrap()
            .into_iter()
            .next();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let row = row.expect("usage row written when the stream ends");
    assert_eq!(row.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(row.error_code.as_deref(), Some("server_is_overloaded"));
    assert_eq!(row.saw_output, Some(false));
    assert!(row.duration_ms.is_some());
    let entry = logs
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.request_id == row.request_id)
        .cloned()
        .unwrap();
    assert_eq!(entry.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(entry.error_code.as_deref(), Some("server_is_overloaded"));

    // Windows are half-open at `now`; step past the millisecond the event was stamped with.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let stats: serde_json::Value = http
        .get(format!("{base}/admin/api/stats?since=1h&bucket=minute"))
        .header("Authorization", "Bearer unused")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["totals"]["events"]["overloaded"], 1, "{stats}");
    assert_eq!(stats["totals"]["outcomes"]["failed"], 1, "{stats}");
    assert_eq!(stats["totals"]["requests"], 1);
    assert!(
        !stats.to_string().contains("capacity. Please"),
        "upstream message text must not be stored"
    );
    let denied = http
        .get(format!("{base}/admin/api/stats"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_full_pool_story() {
    let mock = mock_upstream();

    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("gpt-5.5");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&codex_account("acc-1", "tok-acc-1"));
    store.upsert_account(&copilot_account("acc-2", "cop-acc-2"));
    let (base, logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();

    let post = |key: Option<&str>, stream: bool| {
        let http = http.clone();
        let base = base.clone();
        let key = key.map(str::to_string);
        async move {
            let mut body = serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": stream});
            if let Some(k) = &key {
                body["prompt_cache_key"] = serde_json::Value::String(k.clone());
            }
            let request_id = uuid::Uuid::new_v4().to_string();
            let response = http
                .post(format!("{base}/v1/responses"))
                .header("Authorization", "Bearer test-key")
                .header("x-request-id", &request_id)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.headers()["x-request-id"], request_id);
            response
        }
    };

    // phase 1: success + streaming passthrough + stickiness
    let r1 = post(Some("sess-a"), true).await;
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );
    let body1 = r1.text().await.unwrap();
    assert!(
        body1.contains("[DONE]"),
        "stream passthrough broken: {body1}"
    );
    assert!(
        body1.contains("hello from tok-acc-1"),
        "unexpected payload: {body1}"
    );

    let r2 = post(Some("sess-a"), true).await;
    let body2 = r2.text().await.unwrap();
    assert!(
        body2.contains("hello from tok-acc-1"),
        "sticky session moved accounts: {body2}"
    );
    let rows = store
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("sess-a".into()),
            ..Default::default()
        })
        .unwrap();
    let denied = http
        .get(format!("{base}/admin/api/monitor"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    let monitor = http
        .get(format!("{base}/admin/api/monitor"))
        .bearer_auth("unused")
        .send()
        .await
        .unwrap();
    assert_eq!(monitor.status(), 200);
    let monitor_text = monitor.text().await.unwrap();
    assert!(!monitor_text.contains("sess-a"));
    assert!(!monitor_text.contains("tok-acc-1"));
    assert!(!monitor_text.contains("refresh-acc-1"));
    let monitor: serde_json::Value = serde_json::from_str(&monitor_text).unwrap();
    assert_eq!(monitor["accounts"].as_array().unwrap().len(), 2);
    assert_eq!(monitor["month"]["attempts"], 2);
    assert_eq!(monitor["minute_bins"].as_array().unwrap().len(), 60);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.input_tokens == Some(11)
        && r.output_tokens == Some(3)
        && r.account_id == "acc-1"));

    // phase 2: an unsticky request is served by the pool
    let r3 = post(None, false).await;
    assert_eq!(r3.status(), 200);

    // phase 3: quota on the bound account -> transparent failover to the other backend
    mock.lock().unwrap().failing.insert("tok-acc-1".into());
    let r4 = post(Some("sess-a"), true).await;
    assert_eq!(r4.status(), 200, "quota on bound account must fail over");
    let failover_id = r4.headers()["x-request-id"].to_str().unwrap().to_owned();
    let body4 = r4.text().await.unwrap();
    assert!(
        body4.contains("hello from cop-acc-2"),
        "failover should land on the healthy copilot account (bearer = its stored token): {body4}"
    );
    assert!(
        mock.lock()
            .unwrap()
            .fourtwonined
            .contains(&"tok-acc-1".to_string()),
        "mock never saw the 429-causing request for acc-1"
    );
    assert!(
        logs.lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.request_id == failover_id)
            .count()
            >= 2,
        "failed and successful attempts must share the correlation ID in request history"
    );
    let rows = store
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("sess-a".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        rows.iter().filter(|r| r.request_id == failover_id).count(),
        2
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.request_id == failover_id && r.account_id == "acc-1")
            .unwrap()
            .input_tokens,
        None
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.request_id == failover_id && r.account_id == "acc-2")
            .unwrap()
            .input_tokens,
        Some(11)
    );

    let summary = http
        .get(format!(
            "{base}/admin/api/usage?from_ms=0&group_by=account_id"
        ))
        .header("Authorization", "Bearer unused")
        .send()
        .await
        .unwrap();
    assert_eq!(summary.status(), 200);
    let groups: serde_json::Value = summary.json().await.unwrap();
    assert!(
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["account_id"] == "acc-2" && g["input_tokens"].as_i64().unwrap() >= 11)
    );
    let filtered = http.get(format!("{base}/admin/api/usage/requests?from_ms=0&to_ms={}&model=gpt-5.5&account_id=acc-2&cache_key=sess-a", now_ms() + 100_000))
        .header("Authorization", "Bearer unused").send().await.unwrap();
    assert_eq!(filtered.status(), 200);
    let filtered_body: serde_json::Value = filtered.json().await.unwrap();
    let filtered_rows = filtered_body["requests"].as_array().unwrap();
    assert_eq!(filtered_rows.len(), 1);
    assert_eq!(filtered_rows[0]["input_tokens"], 11);
    let forbidden = http
        .get(format!("{base}/admin/api/usage"))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 401);
    let forbidden_details = http
        .get(format!("{base}/admin/api/usage/requests"))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_details.status(), 401);

    // phase 4: both accounts exhausted -> fail fast with earliest reset
    mock.lock().unwrap().failing.insert("cop-acc-2".into());
    let r5 = post(Some("sess-c"), true).await;
    assert_eq!(r5.status(), 429, "saturation must fail fast");
    let retry_after = r5
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .expect("saturation response missing Retry-After")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        retry_after.parse::<u64>().is_ok(),
        "Retry-After not numeric"
    );

    let accounts = store.list_accounts();
    let cooling: Vec<_> = accounts
        .iter()
        .filter(|a| a.status == AccountStatus::Cooling)
        .collect();
    assert_eq!(
        cooling.len(),
        2,
        "both accounts should be cooling after 429s"
    );

    // phase 5: cooldown expiry restores the pool automatically
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    mock.lock().unwrap().failing.clear();
    let r6 = post(Some("sess-d"), true).await;
    assert_eq!(
        r6.status(),
        200,
        "accounts must return to rotation after cooldown"
    );
    let body6 = r6.text().await.unwrap();
    assert!(
        body6.contains("hello from tok-acc-"),
        "served by a pool account"
    );

    // persisted cooling rows are normalized (what the sync loop / a restart does)
    let mut fresh_core = PoolCore::new(&store, openai_surfaces());
    fresh_core.sync_from_store(&store);
    let accounts = store.list_accounts();
    assert!(
        accounts.iter().all(|a| a.status == AccountStatus::Healthy),
        "stale cooling rows must be normalized in the store: {accounts:?}"
    );

    // phase 6: request log records the serving account
    {
        let log = logs.lock().unwrap();
        let entry = log
            .iter()
            .find(|e| e.sticky == "sess-a")
            .expect("log entry for sess-a");
        assert_eq!(entry.account.as_deref(), Some("acc-1"));
        assert_eq!(entry.backend.as_deref(), Some("codex"));
        assert_eq!(entry.status, 200);
    }

    // phase 7: 401 on one backend, then a refresh the issuer rejects (`invalid_grant`), fails
    // over and marks auth_error
    let store2 = Arc::new(Store::in_memory().unwrap());
    let m2 = model("m");
    store2.set_catalog(BackendId::Codex, &[m2.clone()]);
    store2.set_catalog(BackendId::Copilot, &[m2]);
    let mut rejected = codex_account("acc-1", "bad-token");
    rejected.refresh_token = Some("refresh-dead-acc-1".into());
    store2.upsert_account(&rejected);
    store2.upsert_account(&copilot_account("acc-2", "tok-good"));
    let (base2, _logs2) = spawn_app(store2.clone(), 400).await;
    let resp = http
        .post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "m", "messages": [{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "401 on codex must fail over to copilot account"
    );
    let acc1 = store2.get_account("acc-1").unwrap();
    assert_eq!(
        acc1.status,
        AccountStatus::AuthError,
        "401 must mark auth_error"
    );
    let acc2 = store2.get_account("acc-2").unwrap();
    assert_eq!(acc2.status, AccountStatus::Healthy);
    let streamed_chat = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-session"}))
        .send().await.unwrap();
    assert_eq!(streamed_chat.status(), 200);
    streamed_chat.text().await.unwrap();
    assert_eq!(mock.lock().unwrap().chat_usage_options.back(), Some(&true));
    let chat_rows = store2
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("chat-session".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(chat_rows.len(), 1);
    assert_eq!(
        (chat_rows[0].input_tokens, chat_rows[0].output_tokens),
        (Some(11), Some(3))
    );
    mock.lock().unwrap().reject_stream_usage = true;
    let fallback_chat = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-fallback"}))
        .send().await.unwrap();
    assert_eq!(fallback_chat.status(), 200);
    fallback_chat.text().await.unwrap();
    let after_fallback = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-after-fallback"}))
        .send().await.unwrap();
    assert_eq!(after_fallback.status(), 200);
    after_fallback.text().await.unwrap();
    let options = mock.lock().unwrap().chat_usage_options.clone();
    assert!(options.len() >= 4);
    assert_eq!(
        options.iter().rev().take(3).copied().collect::<Vec<_>>(),
        vec![false, false, true]
    );
    let fallback_rows = store2
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("chat-fallback".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(fallback_rows.len(), 2);
    assert!(
        fallback_rows
            .iter()
            .any(|r| r.status == 400 && r.input_tokens.is_none())
    );
    assert!(
        fallback_rows
            .iter()
            .any(|r| r.status == 200 && r.input_tokens == Some(11))
    );
    mock.lock().unwrap().reject_stream_usage = false;

    let aborted = http.post(format!("{base2}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","input":"hi","stream":true,"prompt_cache_key":"aborted-session","slow_abort":true}))
        .send().await.unwrap();
    assert_eq!(aborted.status(), 200);
    drop(aborted);
    let abort_rows = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let rows = store2
                .usage_records(&underclass::store::UsageQuery {
                    cache_key: Some("aborted-session".into()),
                    ..Default::default()
                })
                .unwrap();
            if !rows.is_empty() {
                break rows;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("aborted stream was never recorded");
    assert_eq!(abort_rows.len(), 1);
    assert_eq!(
        (abort_rows[0].input_tokens, abort_rows[0].output_tokens),
        (None, None)
    );

    // phase 8: models endpoint + auth enforcement
    let models = http
        .get(format!("{base}/v1/models"))
        .header("Authorization", "Bearer test-key")
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 200);
    let models_body: serde_json::Value = models.json().await.unwrap();
    let ids: Vec<&str> = models_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"gpt-5.5"));

    let unauth = http
        .post(format!("{base}/v1/responses"))
        .json(&serde_json::json!({"model": "gpt-5.5"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401, "missing proxy key must be rejected");

    store.delete_account("acc-1");
    let history = store
        .usage_records(&underclass::store::UsageQuery {
            account_id: Some("acc-1".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        !history.is_empty(),
        "account removal must retain token accounting history"
    );
}

/// A 403 that clears after a token refresh must not escalate the account to `auth_error`:
/// selection never returns an `AuthError` account, so a single redemption-triggered 403 would
/// otherwise strand a perfectly good subscription outside the pool with no way back.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_forbidden_403_refreshes_instead_of_bricking_account() {
    let mock = mock_upstream();
    // Copilot accounts are used deliberately: their `force_refresh` returns the stored token
    // without a network round trip, so this exercises the 403 path hermetically.
    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("m");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&copilot_account("cop-403", "cop-403-token"));
    store.upsert_account(&copilot_account("cop-spare", "cop-spare-token"));
    mock.lock()
        .unwrap()
        .forbidden
        .insert("cop-403-token".into(), 1);
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "m", "input": "hi", "stream": true}))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 200, "403 account body: {body}");
    assert!(
        body.contains("cop-403-token"),
        "the 403 account must be retried after refresh and serve the request, got: {body}"
    );
    assert_eq!(
        store.get_account("cop-403").unwrap().status,
        AccountStatus::Healthy,
        "a 403 that survives one token refresh must not mark the account auth_error"
    );
    assert_eq!(
        mock.lock().unwrap().forbidden.get("cop-403-token"),
        Some(&0)
    );
}

/// `enable` is the operator's recovery lever. It must clear a stranded `auth_error` account, and it
/// must not silently discard an upstream quota deadline that `PoolCore::sweep` would honour.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_enable_clears_auth_error_but_preserves_quota_cooldown() {
    let _mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("m");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&copilot_account("acct-auth", "tok-auth"));
    store.upsert_account(&copilot_account("acct-cooling", "tok-cooling"));
    store.upsert_account(&copilot_account("acct-disabled", "tok-disabled"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();

    let enable = |id: &str| {
        let http = http.clone();
        let base = base.clone();
        let id = id.to_string();
        async move {
            http.post(format!("{base}/admin/api/accounts/{id}/enable"))
                .header("Authorization", "Bearer unused")
                .send()
                .await
                .unwrap()
        }
    };

    assert_eq!(enable("no-such-account").await.status(), 404);

    // A stranded auth_error account is exactly the dead end this endpoint exists to undo.
    store.update_account_status("acct-auth", AccountStatus::AuthError, 0);
    assert_eq!(enable("acct-auth").await.status(), 204);
    let authed = store.get_account("acct-auth").unwrap();
    assert_eq!(authed.status, AccountStatus::Healthy);
    assert_eq!(authed.reset_at, 0);

    // An operator-set disable still clears.
    store.update_account_status("acct-disabled", AccountStatus::Disabled, 0);
    assert_eq!(enable("acct-disabled").await.status(), 204);
    assert_eq!(
        store.get_account("acct-disabled").unwrap().status,
        AccountStatus::Healthy
    );

    // A quota cooldown is upstream state, not an operator block: enabling must not wipe it,
    // otherwise the account is re-selected while still out of quota.
    let deadline = now_ms() + 3_600_000;
    store.update_account_status("acct-cooling", AccountStatus::Cooling, deadline);
    assert_eq!(enable("acct-cooling").await.status(), 204);
    let cooling = store.get_account("acct-cooling").unwrap();
    assert_eq!(cooling.status, AccountStatus::Cooling);
    assert_eq!(
        cooling.reset_at, deadline,
        "enable must preserve an upstream quota deadline"
    );
}

async fn wait_for_rows(store: &Store, count: usize) -> Vec<underclass::store::UsageRecord> {
    for _ in 0..100 {
        let rows = store.usage_records(&Default::default()).unwrap();
        if rows.len() >= count {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    store.usage_records(&Default::default()).unwrap()
}

async fn post_stream(base: &str, key: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": true, "prompt_cache_key": key}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_before_output_fails_over_to_another_account() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    // `fo-a` sorts first, so a new sticky key binds to the overloaded account.
    store.upsert_account(&codex_account("fo-a", "tok-ovl-fo-a"));
    store.upsert_account(&codex_account("fo-b", "tok-fo-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "failover-session").await;
    assert_eq!(status, 200);
    assert!(
        body.contains("hello from tok-fo-b"),
        "served by the healthy account: {body}"
    );
    assert!(
        !body.contains("server_is_overloaded"),
        "the discarded attempt never reaches the client"
    );

    let rows = wait_for_rows(&store, 2).await;
    let failed = rows
        .iter()
        .find(|r| r.account_id == "fo-a")
        .expect("overloaded attempt recorded");
    assert_eq!(failed.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(failed.error_code.as_deref(), Some("server_is_overloaded"));
    assert_eq!(failed.saw_output, Some(false));
    let served = rows
        .iter()
        .find(|r| r.account_id == "fo-b")
        .expect("retry recorded");
    assert_eq!(
        served.request_id, failed.request_id,
        "one client request, two attempts"
    );

    // The session was rebound, so the next turn goes straight to the healthy account.
    let (_, body) = post_stream(&base, "failover-session").await;
    assert!(body.contains("hello from tok-fo-b"));
    assert_eq!(
        wait_for_rows(&store, 3).await.len(),
        3,
        "no second overloaded attempt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_on_every_account_replays_upstream_error() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("all-a", "tok-ovl-all-a"));
    store.upsert_account(&codex_account("all-b", "tok-ovl-all-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "doomed-session").await;
    assert_eq!(status, 200, "the upstream status is preserved");
    assert!(
        body.contains("server_is_overloaded"),
        "the client sees the upstream error: {body}"
    );
    let rows = wait_for_rows(&store, 2).await;
    let accounts: BTreeSet<_> = rows.iter().map(|r| r.account_id.as_str()).collect();
    assert_eq!(
        accounts,
        BTreeSet::from(["all-a", "all-b"]),
        "each account tried once"
    );
    for account in ["all-a", "all-b"] {
        let healthy = store
            .list_accounts()
            .into_iter()
            .find(|a| a.id == account)
            .unwrap()
            .status;
        assert_eq!(
            healthy,
            AccountStatus::Healthy,
            "an overload must not cool the account"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_after_output_passes_through() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("late-a", "tok-late-ovl-late-a"));
    store.upsert_account(&codex_account("late-b", "tok-late-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "late-session").await;
    assert_eq!(status, 200);
    assert!(
        body.contains("partial") && body.contains("server_is_overloaded"),
        "{body}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let rows = wait_for_rows(&store, 1).await;
    assert_eq!(
        rows.len(),
        1,
        "output already reached the client, so no retry"
    );
    assert_eq!(rows[0].saw_output, Some(true));
}

/// The Anthropic surface serves only official Claude Code clients, forwards their headers and
/// body verbatim, and spends the pooled account's credential instead of the client's own.
#[tokio::test]
async fn e2e_anthropic_surface_serves_claude_code_clients_only() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-token-1");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store, 60_000).await;

    // A client that is not Claude Code is rejected before a pooled credential is spent.
    let foreign = reqwest::Client::new()
        .post(format!("{base}/v1/messages"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        foreign.status(),
        403,
        "only Claude Code clients are admitted"
    );
    let spent = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-token-1");
    assert!(
        !spent,
        "a rejected client must not spend a pooled credential"
    );

    // Claude Code traffic travels upstream with the pooled credential and the client's own
    // headers and body.
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/messages?beta=true"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header(
            "anthropic-beta",
            "oauth-2025-04-20,claude-code-20250219",
        )
        .header("x-claude-code-session-id", "sess-claude")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "system": [
                {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"},
                {"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(
        body["account"], "claude-token-1",
        "the pooled credential replaces the client's own"
    );
    assert_eq!(body["app"], "cli", "client headers travel upstream");
    assert_eq!(body["session"], "sess-claude");
    assert!(
        body["beta"].as_str().unwrap().contains("oauth-2025-04-20"),
        "the oauth beta is present: {}",
        body["beta"]
    );
    assert_eq!(
        body["body"]["system"][0]["text"],
        "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;",
        "the request body travels upstream unchanged"
    );
}

#[tokio::test]
async fn e2e_anthropic_overload_backs_off_without_cooling_account() {
    mock_upstream();
    for status in [429, 529] {
        let store = Arc::new(Store::in_memory().unwrap());
        store.upsert_account(&account(
            "claude-overload",
            BackendId::Claude,
            &format!("claude-overload-{status}"),
        ));
        let (base, _) = spawn_app(store.clone(), 1_800_000).await;
        let request = || async {
            reqwest::Client::new().post(format!("{base}/v1/messages"))
                .header("Authorization", "Bearer test-key")
                .header("x-app", "cli")
                .header("user-agent", "claude-cli/2.1.304")
                .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
                .json(&serde_json::json!({
                    "model": "claude-haiku-5-5", "max_tokens": 16,
                    "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304;"}],
                    "messages": [{"role": "user", "content": "hi"}]
                })).send().await.unwrap()
        };
        let response = request().await;
        assert_eq!(response.status().as_u16(), status);
        let a = store.list_accounts().pop().unwrap();
        assert_eq!(a.status, AccountStatus::Healthy);
        assert_eq!(a.reset_at, 0);
        let retry = request().await;
        assert_eq!(retry.status(), 429);
        let wait: i64 = retry
            .headers()
            .get("retry-after")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=45).contains(&wait), "short model backoff, got {wait}");
        assert_eq!(store.list_accounts()[0].status, AccountStatus::Healthy);
    }
}

/// A Claude Code subscription window that is exhausted cools the account until the window
/// resets, and the next Claude account serves the request.
#[tokio::test]
async fn e2e_anthropic_window_quota_cools_the_account() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    for id in ["claude-1", "claude-2"] {
        let token = if id == "claude-1" {
            "claude-quota-1".to_string()
        } else {
            format!("{id}-token")
        };
        let mut claude = account(id, BackendId::Claude, &token);
        claude.refresh_token = Some(format!("{id}-refresh"));
        store.upsert_account(&claude);
    }
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let request = || async {
        reqwest::Client::new()
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header(
                "anthropic-beta",
                "oauth-2025-04-20,claude-code-20250219",
            )
            .json(&serde_json::json!({
                "model": "claude-haiku-5-5",
                "max_tokens": 16,
                "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap()
    };

    let first = request().await;
    assert_eq!(
        first.status(),
        200,
        "the second Claude account serves the request"
    );
    let served_healthy = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-2-token");
    assert!(served_healthy, "the healthy account served the request");

    // The exhausted account is cooling until the window reset the upstream reported.
    let accounts = store.list_accounts();
    let cooling = accounts
        .iter()
        .find(|a| a.id == "claude-1")
        .expect("the exhausted account");
    assert_eq!(cooling.status, AccountStatus::Cooling);
    assert!(
        cooling.reset_at > now_ms(),
        "the cooldown follows the window reset"
    );
}

/// A model-scoped rejection cools that model on the account; the account keeps serving its
/// other models.
#[tokio::test]
async fn e2e_anthropic_model_scoped_limit_leaves_other_models_alone() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-model-quota-1");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let request = |model: &'static str| {
        let base = base.clone();
        async move {
            reqwest::Client::new()
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header(
                "anthropic-beta",
                "oauth-2025-04-20,claude-code-20250219",
            )
            .json(&serde_json::json!({
                "model": model,
                "max_tokens": 16,
                "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap()
        }
    };

    let refused = request("claude-opus-5-5").await;
    assert_eq!(
        refused.status(),
        429,
        "the refused model is reported to the client"
    );

    // The account is not cooling as a whole: another model still reaches it.
    let accounts = store.list_accounts();
    let account = accounts.first().expect("the account");
    assert_ne!(
        account.status,
        AccountStatus::Cooling,
        "a model-scoped limit must not cool the account"
    );

    let other = request("claude-sonnet-5-5").await;
    assert_eq!(
        other.status(),
        200,
        "the account still serves its other models"
    );
    let served = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|t| t == "claude-model-quota-1");
    assert!(served, "the account served the other model");
}

/// The root-level `/messages` alias serves the same Anthropic surface as `/v1/messages`.
#[tokio::test]
async fn e2e_anthropic_messages_alias_serves_the_same_surface() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-alias-token");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store, 60_000).await;

    let response = reqwest::Client::new()
        .post(format!("{base}/messages"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["account"], "claude-alias-token");
    let served = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-alias-token");
    assert!(served, "the alias reached the upstream");
}

/// Sends one Claude Code request through the Anthropic surface on its own session.
async fn claude_code_message(base: &str, session: &str) -> (u16, serde_json::Value) {
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/messages?beta=true"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
        .header("x-claude-code-session-id", session)
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "system": [
                {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"},
                {"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_default())
}

fn refreshes_of(mock: &Arc<Mutex<MockState>>, refresh_token: &str) -> Vec<serde_json::Value> {
    mock.lock()
        .unwrap()
        .refresh_requests
        .iter()
        .filter(|r| r["refresh_token"] == refresh_token)
        .cloned()
        .collect()
}

fn expired_claude(id: &str, refresh_token: &str) -> Account {
    let mut claude = account(id, BackendId::Claude, &format!("claude-stale-{id}"));
    claude.refresh_token = Some(refresh_token.into());
    claude.expires_at = now_ms() - 1_000;
    claude
}

/// An expired Claude token is refreshed without a `scope` (the login scope list is rejected with
/// `invalid_scope`), the rotated refresh token and granted scope are persisted, and concurrent
/// requests holding the same stale snapshot share a single refresh.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_expired_claude_token_refreshes_once_without_scope() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.upsert_account(&expired_claude("cl-exp", "refresh-ok-exp"));
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let requests = (0..5).map(|i| {
        let base = base.clone();
        async move { claude_code_message(&base, &format!("sess-exp-{i}")).await }
    });
    for (status, body) in futures::future::join_all(requests).await {
        assert_eq!(status, 200, "body: {body}");
        assert_eq!(body["account"], "claude-fresh-refresh-ok-exp");
    }

    let refreshes = refreshes_of(mock, "refresh-ok-exp");
    assert_eq!(
        refreshes.len(),
        1,
        "concurrent callers must share one refresh"
    );
    assert!(
        refreshes[0].get("scope").is_none(),
        "the refresh grant must not request a scope: {}",
        refreshes[0]
    );
    let stored = store.get_account("cl-exp").unwrap();
    assert_eq!(
        stored.refresh_token.as_deref(),
        Some("rotated-refresh-ok-exp")
    );
    assert_eq!(stored.status, AccountStatus::Healthy);
    assert_eq!(
        store.oauth_scope("cl-exp").as_deref(),
        Some("user:inference user:profile"),
        "the scope the issuer granted is recorded"
    );
}

/// A refresh the issuer refuses without rejecting the credential (`invalid_scope`) cools the
/// account briefly and keeps its refresh token; only `invalid_grant` marks it `auth_error`. Both
/// fail over to a working account before any byte reaches the client.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_claude_refresh_failures_strand_only_dead_credentials() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    // Both failing accounts sort before the spare, so each is attempted first.
    store.upsert_account(&expired_claude("cl-a-scope", "refresh-scope-a"));
    store.upsert_account(&expired_claude("cl-b-dead", "refresh-dead-b"));
    let mut spare = account("cl-z-spare", BackendId::Claude, "claude-spare-token");
    spare.refresh_token = Some("refresh-ok-spare".into());
    store.upsert_account(&spare);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let before = now_ms();
    let (status, body) = claude_code_message(&base, "sess-refresh-failures").await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["account"], "claude-spare-token");
    assert_eq!(refreshes_of(mock, "refresh-scope-a").len(), 1);
    assert_eq!(refreshes_of(mock, "refresh-dead-b").len(), 1);

    let scoped = store.get_account("cl-a-scope").unwrap();
    assert_eq!(
        scoped.status,
        AccountStatus::Cooling,
        "invalid_scope must not strand the account in auth_error"
    );
    assert!(
        scoped.reset_at > before
            && scoped.reset_at <= now_ms() + underclass::tokens::REFRESH_PROTOCOL_BACKOFF_MS,
        "the cooldown is bounded: {}",
        scoped.reset_at
    );
    assert_eq!(scoped.refresh_token.as_deref(), Some("refresh-scope-a"));

    let dead = store.get_account("cl-b-dead").unwrap();
    assert_eq!(
        dead.status,
        AccountStatus::AuthError,
        "invalid_grant means the credential is gone"
    );
}

/// A 401 whose forced refresh succeeds is retried on the same account with the new token, even
/// when it is the only account: the pool's copy of the account must not keep the rejected token,
/// and the same-account retry must not use up the request's failover budget.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_unauthorized_retries_same_account_with_refreshed_token() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    // `bad-` access tokens get 401 from the mock; the refresh issues `claude-fresh-...`.
    let mut claude = account("cl-401", BackendId::Claude, "bad-claude-401");
    claude.refresh_token = Some("refresh-ok-401".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let (status, body) = claude_code_message(&base, "sess-401").await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["account"], "claude-fresh-refresh-ok-401");
    assert_eq!(refreshes_of(mock, "refresh-ok-401").len(), 1);
    assert_eq!(
        store.get_account("cl-401").unwrap().status,
        AccountStatus::Healthy
    );

    // The next request uses the refreshed token straight away, without another refresh.
    let (status, body) = claude_code_message(&base, "sess-401-again").await;
    assert_eq!(status, 200, "body: {body}");
    assert_eq!(body["account"], "claude-fresh-refresh-ok-401");
    assert_eq!(refreshes_of(mock, "refresh-ok-401").len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_opencode_sends_a_session_learns_the_plan_and_never_cools_on_400() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::OpenCode, &[model("glm-oc")]);
    let mut go = account("acc-oc", BackendId::OpenCode, "unused-access");
    go.refresh_token = Some("oc-key-1".into());
    store.upsert_account(&go);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;
    let http = reqwest::Client::new();
    let post = |body: serde_json::Value| {
        http.post(format!("{base}/v1/chat/completions"))
            .header("Authorization", "Bearer test-key")
            .json(&body)
            .send()
    };

    let ok =
        post(serde_json::json!({"model": "glm-oc", "messages": [], "prompt_cache_key": "sess-oc"}))
            .await
            .unwrap();
    assert_eq!(ok.status(), 200);
    assert!(ok.text().await.unwrap().contains("go-plus"));
    let anonymous = post(serde_json::json!({"model": "glm-oc", "messages": []}))
        .await
        .unwrap();
    assert_eq!(
        anonymous.status(),
        200,
        "a fresh session is sent without a cache key"
    );
    let rejected =
        post(serde_json::json!({"model": "glm-oc", "messages": [], "user": "oc-bad-request"}))
            .await
            .unwrap();
    assert_eq!(rejected.status(), 400);

    let seen = mock.lock().unwrap().opencode_requests.clone();
    assert!(seen.len() >= 3);
    assert_eq!(seen[0].0.as_deref(), Some("sess-oc"));
    assert!(
        seen.iter()
            .all(|(session, _)| session.as_deref().is_some_and(|s| !s.is_empty()))
    );
    assert!(seen.iter().all(|(_, ua)| {
        ua.as_deref()
            .is_some_and(|ua| ua.starts_with("underclass/"))
    }));

    let account = store.get_account("acc-oc").unwrap();
    assert_eq!(
        account.status,
        AccountStatus::Healthy,
        "a 400 never cools the account"
    );
    assert_eq!(
        account.plan.as_deref(),
        Some("go-plus"),
        "plan learned from usage"
    );
    let rows = store.usage_records(&Default::default()).unwrap();
    assert!(rows.iter().any(|r| r.backend == "opencode"
        && r.input_tokens == Some(7)
        && r.output_tokens == Some(2)));
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_opencode_key_add_keeps_disables_cools_spent_keys_and_refuses_duplicates() {
    let _mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut disabled = account("acc-oc-off", BackendId::OpenCode, "unused-access");
    disabled.refresh_token = Some("oc-key-old".into());
    disabled.status = AccountStatus::Disabled;
    store.upsert_account(&disabled);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;
    let http = reqwest::Client::new();
    let add = |body: serde_json::Value| {
        http.post(format!("{base}/admin/api/accounts/api-key"))
            .header("Authorization", "Bearer unused")
            .json(&body)
            .send()
    };

    let replaced = add(serde_json::json!({
        "backend": "opencode", "key": "oc-key-new", "replace_account": "acc-oc-off"
    }))
    .await
    .unwrap();
    assert_eq!(replaced.status(), 200, "{}", replaced.text().await.unwrap());
    let after = store.get_account("acc-oc-off").unwrap();
    assert_eq!(
        after.status,
        AccountStatus::Disabled,
        "a new key must not undo a disable"
    );
    assert_eq!(after.refresh_token.as_deref(), Some("oc-key-new"));

    let spent =
        add(serde_json::json!({"backend": "opencode", "label": "spent", "key": "oc-key-spent"}))
            .await
            .unwrap();
    assert_eq!(spent.status(), 200);
    let spent_account = store
        .list_accounts()
        .into_iter()
        .find(|a| a.refresh_token.as_deref() == Some("oc-key-spent"))
        .unwrap();
    assert_eq!(
        spent_account.status,
        AccountStatus::Cooling,
        "a spent key cools at once"
    );
    assert!(spent_account.reset_at > 0);

    let duplicate =
        add(serde_json::json!({"backend": "opencode", "label": "again", "key": "oc-key-spent"}))
            .await
            .unwrap();
    assert_eq!(duplicate.status(), 409);
    let body = duplicate.text().await.unwrap();
    assert!(!body.contains("oc-key-spent"), "the key is never echoed");
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_surface_model_guards_reject_cross_surface_models_without_cooling() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(
        BackendId::Codex,
        &[model("gpt-6-astra"), model("gpt-6.1-sol"), model("gpt-5.5")],
    );
    store.set_catalog(BackendId::Copilot, &[model("claude-copilot")]);
    store.set_catalog(BackendId::Claude, &[model("claude-opus-5-5")]);
    store.set_catalog(BackendId::OpenCode, &[model("glm-oc")]);
    store.upsert_account(&codex_account("codex-guard", "tok-guard-codex"));
    store.upsert_account(&copilot_account("cop-guard", "tok-guard-copilot"));
    let mut claude = account("claude-guard", BackendId::Claude, "tok-guard-claude");
    claude.refresh_token = Some("refresh-guard-claude".into());
    store.upsert_account(&claude);
    let mut oc = account("oc-guard", BackendId::OpenCode, "unused");
    oc.refresh_token = Some("oc-guard-key".into());
    store.upsert_account(&oc);

    let (base, _logs, state) = spawn_app_with_state(store.clone(), 60_000).await;
    let http = reqwest::Client::new();

    let count_calls = |bearer: &str| {
        mock.lock()
            .unwrap()
            .requests
            .iter()
            .filter(|(b, _, _)| b == bearer)
            .count()
    };
    let codex_before = count_calls("tok-guard-codex");
    let copilot_before = count_calls("tok-guard-copilot");
    let claude_before = count_calls("tok-guard-claude");
    let oc_before = count_calls("oc-guard-key");

    // Claude model on OpenAI surface (/v1/responses and /v1/chat/completions) -> 404 model_not_found
    for (route, payload) in [
        (
            "/v1/responses",
            serde_json::json!({"model": "claude-fable-5-2", "input": "hi", "prompt_cache_key": "guard-sess"}),
        ),
        (
            "/v1/responses",
            serde_json::json!({"model": "  Claude-Fable-5-2(high)  ", "input": "hi"}),
        ),
        (
            "/v1/responses",
            serde_json::json!({"model": "anthropic/claude-fable-5-2", "input": "hi"}),
        ),
        (
            "/v1/chat/completions",
            serde_json::json!({"model": "claude-fable-5-2", "messages": [{"role": "user", "content": "hi"}]}),
        ),
    ] {
        let req_id = uuid::Uuid::new_v4().to_string();
        let resp = http
            .post(format!("{base}{route}"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{route} {payload}");
        assert_eq!(resp.headers()["x-request-id"], req_id);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["type"], "model_not_found", "{body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("/v1/messages"),
            "{body}"
        );
    }

    // Gemini model on OpenAI surface (/v1/responses and /v1/chat/completions) -> 404 model_not_found
    for (route, payload) in [
        (
            "/v1/responses",
            serde_json::json!({"model": "gemini-4-neon-high", "input": "hi"}),
        ),
        (
            "/v1/chat/completions",
            serde_json::json!({"model": "gemini-4-neon-high", "messages": [{"role": "user", "content": "hi"}]}),
        ),
    ] {
        let req_id = uuid::Uuid::new_v4().to_string();
        let resp = http
            .post(format!("{base}{route}"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{route}");
        assert_eq!(resp.headers()["x-request-id"], req_id);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["type"], "model_not_found", "{body}");
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("/v1beta/models/"),
            "{body}"
        );
    }

    // Non-Claude models on Anthropic surface (/v1/messages, /messages, /v1/messages/count_tokens,
    // /messages/count_tokens) -> 404 model_not_found
    for (route, requested_model) in [
        ("/v1/messages", "gpt-6-astra"),
        ("/messages", "gpt-6-astra"),
        ("/v1/messages/count_tokens", "gpt-6-astra"),
        ("/messages/count_tokens", "gpt-6-astra"),
        ("/v1/messages", "gemini-4-neon-high"),
        ("/v1/messages", "anthropic/claude-fable-5-2"),
    ] {
        let req_id = uuid::Uuid::new_v4().to_string();
        let resp = http
            .post(format!("{base}{route}"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
            .json(&serde_json::json!({
                "model": requested_model,
                "max_tokens": 16,
                "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61;"}],
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "{route} {requested_model}");
        assert_eq!(resp.headers()["x-request-id"], req_id);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["type"], "model_not_found", "{body}");
        if requested_model == "anthropic/claude-fable-5-2" {
            assert!(
                body["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("bare claude-* ids"),
                "{body}"
            );
        }
    }

    // Unadmitted Anthropic client still gets 403 client_not_allowed before model validation (404/400).
    for model_field in [serde_json::json!("gpt-6-astra"), serde_json::json!("")] {
        let req_id = uuid::Uuid::new_v4().to_string();
        let resp = http
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .json(&serde_json::json!({
                "model": model_field,
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{model_field}");
        assert_eq!(resp.headers()["x-request-id"], req_id);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["type"], "client_not_allowed", "{body}");
    }

    // Missing, null, numeric, empty, and whitespace-only models -> 400 invalid_request_error on both surfaces.
    for (label, model_patch) in [
        ("missing", None),
        ("null", Some(serde_json::Value::Null)),
        ("numeric", Some(serde_json::json!(123))),
        ("empty", Some(serde_json::json!(""))),
        ("whitespace", Some(serde_json::json!("   "))),
    ] {
        let mut openai_payload = serde_json::json!({"input": "hi"});
        let mut anthropic_payload = serde_json::json!({
            "max_tokens": 16,
            "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61;"}],
            "messages": [{"role": "user", "content": "hi"}]
        });
        if let Some(value) = model_patch {
            openai_payload["model"] = value.clone();
            anthropic_payload["model"] = value;
        }

        let req_id = uuid::Uuid::new_v4().to_string();
        let openai_resp = http
            .post(format!("{base}/v1/responses"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .json(&openai_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(openai_resp.status(), 400, "openai {label}");
        assert_eq!(openai_resp.headers()["x-request-id"], req_id);
        let openai_body: serde_json::Value = openai_resp.json().await.unwrap();
        assert_eq!(
            openai_body["error"]["type"], "invalid_request_error",
            "{openai_body}"
        );

        let req_id = uuid::Uuid::new_v4().to_string();
        let anthropic_resp = http
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-request-id", &req_id)
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
            .json(&anthropic_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(anthropic_resp.status(), 400, "anthropic {label}");
        assert_eq!(anthropic_resp.headers()["x-request-id"], req_id);
        let anthropic_body: serde_json::Value = anthropic_resp.json().await.unwrap();
        assert_eq!(
            anthropic_body["error"]["type"], "invalid_request_error",
            "{anthropic_body}"
        );
    }

    // Zero upstream calls, zero model_cooling, zero account status changes, zero usage rows.
    assert_eq!(count_calls("tok-guard-codex"), codex_before);
    assert_eq!(count_calls("tok-guard-copilot"), copilot_before);
    assert_eq!(count_calls("tok-guard-claude"), claude_before);
    assert_eq!(count_calls("oc-guard-key"), oc_before);
    assert!(store.usage_records(&Default::default()).unwrap().is_empty());
    {
        let pool = state.pool.lock().unwrap();
        assert_eq!(
            pool.model_cooling_until("codex-guard", "claude-fable-5-2"),
            None
        );
        assert_eq!(
            pool.model_cooling_until("codex-guard", "gemini-4-neon-high"),
            None
        );
        assert_eq!(
            pool.model_cooling_until("claude-guard", "gpt-6-astra"),
            None
        );
        assert!(pool.bindings().is_empty());
    }
    assert_eq!(
        store.get_account("codex-guard").unwrap().status,
        AccountStatus::Healthy
    );
    assert_eq!(
        store.get_account("claude-guard").unwrap().status,
        AccountStatus::Healthy
    );

    // Even when every Codex account is cooling, claude-fable-5-2 still returns 404 (not 429)
    // and leaves the cooling account untouched.
    let cooling_deadline = now_ms() + 60_000;
    {
        let mut pool = state.pool.lock().unwrap();
        pool.set_status("codex-guard", AccountStatus::Cooling, cooling_deadline);
    }
    let req_id = uuid::Uuid::new_v4().to_string();
    let saturated_check = http
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .header("x-request-id", &req_id)
        .json(&serde_json::json!({"model": "claude-fable-5-2", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(saturated_check.status(), 404);
    assert_eq!(saturated_check.headers()["x-request-id"], req_id);
    let saturated_body: serde_json::Value = saturated_check.json().await.unwrap();
    assert_eq!(saturated_body["error"]["type"], "model_not_found");
    assert_eq!(count_calls("tok-guard-codex"), codex_before);
    {
        let mut pool = state.pool.lock().unwrap();
        let codex = pool.account("codex-guard").unwrap();
        assert_eq!(codex.status, AccountStatus::Cooling);
        assert_eq!(codex.reset_at, cooling_deadline);
        pool.set_status("codex-guard", AccountStatus::Healthy, 0);
    }

    // Legitimate models on each surface still work normally (including Copilot-cataloged Claude id
    // and Anthropic whitespace + thinking suffix normalization).
    let openai_resp = http
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-6.1-sol", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(openai_resp.status(), 200);
    assert!(
        openai_resp
            .text()
            .await
            .unwrap()
            .contains("tok-guard-codex")
    );

    let passthrough_resp = http
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-6.2-unknown", "input": "hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(passthrough_resp.status(), 200);
    assert!(
        passthrough_resp
            .text()
            .await
            .unwrap()
            .contains("tok-guard-codex")
    );

    let copilot_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "claude-copilot", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(copilot_resp.status(), 200);
    assert!(
        copilot_resp
            .text()
            .await
            .unwrap()
            .contains("tok-guard-copilot")
    );

    let opencode_resp = http
        .post(format!("{base}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "glm-oc", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(opencode_resp.status(), 200);
    assert_eq!(count_calls("oc-guard-key"), oc_before + 1);

    let anthropic_resp = http
        .post(format!("{base}/v1/messages"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
        .json(&serde_json::json!({
            "model": "  Claude-Fable-5-2(high)  ",
            "max_tokens": 16,
            "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61;"}],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(anthropic_resp.status(), 200);
    let anthropic_body: serde_json::Value = anthropic_resp.json().await.unwrap();
    assert_eq!(anthropic_body["account"], "tok-guard-claude");

    // /v1/models continues to serve the union catalog across backends.
    let models_resp = http
        .get(format!("{base}/v1/models"))
        .header("Authorization", "Bearer test-key")
        .send()
        .await
        .unwrap();
    assert_eq!(models_resp.status(), 200);
    let models_body: serde_json::Value = models_resp.json().await.unwrap();
    let ids: Vec<&str> = models_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"gpt-6.1-sol"));
    assert!(ids.contains(&"claude-opus-5-5"));
    assert!(ids.contains(&"glm-oc"));
}
