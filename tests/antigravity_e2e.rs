//! End-to-end tests of the Gemini surface and the Antigravity backend against a mock Cloud Code
//! host. Each bearer token picks the mock's answer: `tok-ok` streams a reply, `tok-tos` answers
//! 200 with an in-band `TOS_VIOLATION`, `tok-429` answers a bare 429, `tok-403` answers 403.

use axum::body::Body;
use futures::StreamExt;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use underclass::antigravity::AntigravityBackend;
use underclass::flows::FlowRegistry;
use underclass::models::{Account, AccountStatus, BackendId, ModelInfo, RequestLogEntry, now_ms};
use underclass::pool::PoolCore;
use underclass::provider::{Admission, BackendMap};
use underclass::proxy::AppState;
use underclass::store::Store;
use underclass::tokens::TokenManager;

/// What the mock saw: (bearer token, user agent, accept header, body).
type Seen = Arc<Mutex<Vec<(String, String, Option<String>, serde_json::Value)>>>;

fn seen() -> &'static Seen {
    static SEEN: OnceLock<Seen> = OnceLock::new();
    SEEN.get_or_init(Default::default)
}

async fn mock_hub(
    State(seen): State<Seen>,
    axum::extract::Path(method): axum::extract::Path<String>,
    headers: http::HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string();
    let user_agent = headers
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let accept = headers
        .get("accept")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    seen.lock()
        .unwrap()
        .push((token.clone(), user_agent, accept, value));
    let sse = |events: &[serde_json::Value]| {
        let text: String = events.iter().map(|e| format!("data: {e}\r\n\r\n")).collect();
        Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(Body::from(text))
            .unwrap()
    };
    if method.ends_with("fetchAvailableModels") {
        let model = |id: &str| (id.to_string(), serde_json::json!({"maxTokens": 1048576, "maxOutputTokens": 65536,
            "quotaInfo": {"remainingFraction": 0.5, "resetTime": "2099-01-01T00:00:00Z"}}));
        return match token.as_str() {
            "tok-models-403" | "tok-fresh-403" => (http::StatusCode::FORBIDDEN, "forbidden").into_response(),
            "tok-models-a" => axum::Json(serde_json::json!({"models":
                serde_json::Map::from_iter([model("gemini-4-neon-high")])})).into_response(),
            "tok-models-b" => axum::Json(serde_json::json!({"models":
                serde_json::Map::from_iter([model("gemini-4-neon-high"), model("gemini-4-carbon-high")])})).into_response(),
            _ => axum::Json(serde_json::json!({"models": {
                "gemini-4-neon-high": {"displayName": "Gemini 4 Neon", "maxTokens": 1048576, "maxOutputTokens": 262144,
                    "quotaInfo": {"remainingFraction": 0.75, "resetTime": "2099-01-01T00:00:00Z"}}
            }}))
            .into_response(),
        };
    }
    match token.as_str() {
        "tok-ok" => sse(&[
            serde_json::json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "hi"}]}}]}, "traceId": "t"}),
            serde_json::json!({"response": {"candidates": [{"content": {"role": "model", "parts": [{"text": "!"}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 7, "candidatesTokenCount": 2, "thoughtsTokenCount": 3}}}),
        ]),
        "tok-tos" | "tok-tos-2" => sse(&[serde_json::json!({"error": {
            "code": 403, "status": "PERMISSION_DENIED",
            "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "TOS_VIOLATION"}]
        }})]),
        "tok-open-tos" => {
            // The refusal arrives, then the connection stays open.
            let event = serde_json::json!({"error": {
                "code": 403, "status": "PERMISSION_DENIED",
                "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "TOS_VIOLATION"}]
            }});
            let first = futures::stream::once(async move {
                Ok::<_, std::io::Error>(axum::body::Bytes::from(format!("data: {event}\r\n\r\n")))
            });
            Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(first.chain(futures::stream::pending())))
                .unwrap()
        }
        "tok-busy" => sse(&[serde_json::json!({"error": {"code": 503, "status": "UNAVAILABLE"}})]),
        "tok-json-tos" => (
            http::StatusCode::OK,
            axum::Json(serde_json::json!({"error": {
                "code": 403, "status": "PERMISSION_DENIED",
                "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "TOS_VIOLATION"}]
            }})),
        )
            .into_response(),
        "tok-429" => (
            http::StatusCode::TOO_MANY_REQUESTS,
            axum::Json(serde_json::json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "message": "Resource has been exhausted"}})),
        )
            .into_response(),
        _ => (http::StatusCode::FORBIDDEN, "forbidden").into_response(),
    }
}

/// Starts the mock Cloud Code host once for this test binary and points the backend at it.
fn mock_upstream() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let app = axum::Router::new()
                    .route("/{method}", axum::routing::post(mock_hub))
                    .with_state(seen().clone());
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                // SAFETY: set once, before any test reads it, from the only thread that sets it.
                unsafe {
                    std::env::set_var("UNDERCLASS_ANTIGRAVITY_UPSTREAM", format!("http://{addr}"));
                }
                tx.send(()).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        rx.recv().unwrap();
    });
}

fn account(id: &str, token: &str) -> Account {
    let mut account = underclass::flows::new_account(BackendId::Antigravity, id.to_string());
    account.id = id.to_string();
    account.access_token = Some(token.to_string());
    account.refresh_token = Some(format!("refresh-{token}"));
    account.expires_at = now_ms() + 3_600_000;
    account.account_id = Some(format!("project-{id}"));
    account.plan = Some("pro".into());
    account
}

fn neon() -> ModelInfo {
    ModelInfo {
        id: "gemini-4-neon-high".into(),
        name: "Gemini 4 Neon (high)".into(),
        context: 1_048_576,
        input: 1_048_576,
        output: 262_144,
    }
}

async fn spawn_app(store: Arc<Store>) -> String {
    spawn_app_with_state(store).await.0
}

async fn spawn_app_with_state(store: Arc<Store>) -> (String, Arc<AppState>) {
    let client = reqwest::Client::new();
    let tokens = Arc::new(TokenManager::new(store.clone(), client.clone()));
    let mut backends: BackendMap = std::collections::HashMap::new();
    backends.insert(
        BackendId::Antigravity,
        Arc::new(AntigravityBackend::new(
            60_000,
            Admission {
                max_inflight: 2,
                min_interval_ms: 0,
                max_wait_ms: 1_000,
            },
        )),
    );
    let surfaces = backends
        .iter()
        .map(|(id, backend)| (*id, backend.surfaces().to_vec()))
        .collect();
    let pool = Arc::new(Mutex::new(PoolCore::new(&store, surfaces)));
    let logs: Arc<Mutex<VecDeque<RequestLogEntry>>> = Arc::new(Mutex::new(VecDeque::new()));
    let state = Arc::new(AppState {
        store,
        pool,
        tokens,
        backends: Arc::new(backends),
        client,
        logs,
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
    let app = axum::Router::new()
        .route(
            "/v1beta/models/{model_action}",
            axum::routing::post(underclass::proxy::gemini),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::proxy::require_proxy_key,
        ))
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

async fn store_with(accounts: &[Account]) -> Arc<Store> {
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Antigravity, &[neon()]);
    for account in accounts {
        store.upsert_account(account);
    }
    store
}

async fn stream(base: &str, session: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!(
            "{base}/v1beta/models/gemini-4-neon-high:streamGenerateContent?alt=sse"
        ))
        .header("x-goog-api-key", "test-key")
        .header("x-session-id", session)
        .json(&serde_json::json!({
            "contents": [{"role": "user", "parts": [{"text": "hello"}]}],
            "systemInstruction": {"parts": [{"text": "You are opencode, an agent.\nBe brief."}]},
            "safetySettings": []
        }))
        .send()
        .await
        .unwrap()
}

async fn wait_for_status(store: &Store, id: &str, status: AccountStatus) -> bool {
    for _ in 0..100 {
        if store.get_account(id).is_some_and(|a| a.status == status) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_are_unwrapped_and_the_envelope_matches_the_hub() {
    mock_upstream();
    let store = store_with(&[account("acct-ok", "tok-ok")]).await;
    let base = spawn_app(store.clone()).await;
    let response = stream(&base, "conv-ok").await;
    assert_eq!(response.status(), 200);
    let text = response.text().await.unwrap();
    assert!(text.starts_with("data: {\"candidates\""), "{text}");
    assert!(!text.contains("\"response\""));
    assert!(!text.contains("traceId"));

    let (token, user_agent, accept, body) = seen()
        .lock()
        .unwrap()
        .iter()
        .find(|(t, ..)| t == "tok-ok")
        .cloned()
        .unwrap();
    assert_eq!(token, "tok-ok");
    assert!(user_agent.starts_with("antigravity/hub/2.35.2 "), "{user_agent}");
    // The proxy's own `text/event-stream, application/json` is removed; reqwest then sends its
    // generic default, which cannot be turned off.
    assert_eq!(accept.as_deref(), Some("*/*"), "no synthetic Accept header");
    assert_eq!(body["project"], "project-acct-ok");
    assert_eq!(body["model"], "gemini-4-neon-high");
    assert!(body["requestId"].as_str().unwrap().starts_with("agent/"));
    assert!(body["request"]["sessionId"].as_str().unwrap().parse::<i64>().is_ok());
    assert!(body["request"].get("safetySettings").is_none());
    assert_eq!(
        body["request"]["systemInstruction"]["parts"][0]["text"],
        "Be brief.",
        "the other agent's self-introduction is removed"
    );

    let mut row = None;
    for _ in 0..100 {
        row = store.usage_records(&Default::default()).unwrap().into_iter().next();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let row = row.expect("usage row");
    assert_eq!(row.stream_outcome.as_deref(), Some("completed"));
    assert_eq!(row.input_tokens, Some(7));
    assert_eq!(row.output_tokens, Some(5));
    assert_eq!(
        store.get_account("acct-ok").unwrap().status,
        AccountStatus::Healthy
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn in_band_refusals_quarantine_accounts_and_trip_the_breaker() {
    mock_upstream();
    let store = store_with(&[account("acct-tos-1", "tok-tos"), account("acct-tos-2", "tok-tos-2")])
        .await;
    let base = spawn_app(store.clone()).await;

    let first = stream(&base, "conv-tos-1").await;
    assert_eq!(first.status(), 200, "the refusal reaches the client as it came");
    assert!(first.text().await.unwrap().contains("TOS_VIOLATION"));
    let refused_one = wait_for_status(&store, "acct-tos-1", AccountStatus::AuthError).await
        || wait_for_status(&store, "acct-tos-2", AccountStatus::AuthError).await;
    assert!(refused_one, "an in-band TOS_VIOLATION refuses the account");

    let second = stream(&base, "conv-tos-2").await;
    assert_eq!(second.status(), 200);
    let _ = second.text().await;
    assert!(wait_for_status(&store, "acct-tos-1", AccountStatus::AuthError).await);
    assert!(wait_for_status(&store, "acct-tos-2", AccountStatus::AuthError).await);

    // Two refusals inside the window: the breaker closes the surface.
    let third = stream(&base, "conv-tos-3").await;
    assert_eq!(third.status(), 403);
    assert!(third.text().await.unwrap().contains("circuit breaker"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bare_429_is_returned_without_rotation() {
    mock_upstream();
    let store = store_with(&[account("acct-429-a", "tok-429"), account("acct-429-b", "tok-429")])
        .await;
    let base = spawn_app(store.clone()).await;
    let before = seen()
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, ..)| t == "tok-429")
        .count();
    let response = stream(&base, "conv-429").await;
    assert_eq!(response.status(), 429);
    let after = seen()
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, ..)| t == "tok-429")
        .count();
    assert_eq!(after - before, 1, "one upstream attempt: no rotation to the second account");
    for id in ["acct-429-a", "acct-429-b"] {
        assert_eq!(store.get_account(id).unwrap().status, AccountStatus::Healthy);
    }
    let row = store
        .usage_records(&Default::default())
        .unwrap()
        .into_iter()
        .next()
        .expect("usage row for non-2xx Gemini response");
    assert_eq!(row.status, 429);
    assert_eq!(row.error_code.as_deref(), Some("resource_exhausted"));
}

#[tokio::test(flavor = "multi_thread")]
async fn control_plane_actions_and_other_models_never_reach_upstream() {
    mock_upstream();
    let store = store_with(&[account("acct-guard", "tok-guard")]).await;
    let base = spawn_app(store).await;
    let http = reqwest::Client::new();
    for (path, expected) in [
        ("gemini-4-neon-high:onboardUser", 404),
        ("gemini-4-neon-high:countTokens", 404),
        ("claude-opus-4-6:generateContent", 404),
        ("gpt-6-astra:generateContent", 404),
    ] {
        let response = http
            .post(format!("{base}/v1beta/models/{path}"))
            .header("x-goog-api-key", "test-key")
            .json(&serde_json::json!({"contents": []}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{path}");
    }
    let unauthenticated = http
        .post(format!("{base}/v1beta/models/gemini-4-neon-high:generateContent"))
        .json(&serde_json::json!({"contents": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauthenticated.status(), 401);
    assert!(
        !seen().lock().unwrap().iter().any(|(t, ..)| t == "tok-guard"),
        "no request reached the upstream"
    );
}

fn upstream_calls(token: &str) -> usize {
    seen().lock().unwrap().iter().filter(|(t, ..)| t == token).count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_on_an_open_stream_quarantines_before_the_stream_ends() {
    mock_upstream();
    let store = store_with(&[account("acct-open", "tok-open-tos")]).await;
    let base = spawn_app(store.clone()).await;
    let response = stream(&base, "conv-open").await;
    assert_eq!(response.status(), 200);
    // The body never ends; the account must be refused while it is still open.
    assert!(
        wait_for_status(&store, "acct-open", AccountStatus::AuthError).await,
        "quarantined as soon as the refusal is seen"
    );
    drop(response);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unavailable_stream_is_not_replayed_on_another_account() {
    mock_upstream();
    let store = store_with(&[account("acct-busy-a", "tok-busy"), account("acct-busy-b", "tok-busy")])
        .await;
    let base = spawn_app(store.clone()).await;
    let before = upstream_calls("tok-busy");
    let response = stream(&base, "conv-busy").await;
    assert_eq!(response.status(), 200, "the failure reaches the client as it came");
    assert!(response.text().await.unwrap().contains("UNAVAILABLE"));
    assert_eq!(upstream_calls("tok-busy") - before, 1, "no replay on the second account");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_in_a_whole_json_body_quarantines_the_account() {
    mock_upstream();
    let store = store_with(&[account("acct-json", "tok-json-tos")]).await;
    let base = spawn_app(store.clone()).await;
    let response = reqwest::Client::new()
        .post(format!("{base}/v1beta/models/gemini-4-neon-high:generateContent"))
        .header("x-goog-api-key", "test-key")
        .json(&serde_json::json!({"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.text().await.unwrap().contains("TOS_VIOLATION"));
    assert!(wait_for_status(&store, "acct-json", AccountStatus::AuthError).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn tool_results_reach_the_hub_in_its_shape() {
    mock_upstream();
    let store = store_with(&[account("acct-tools", "tok-ok")]).await;
    let base = spawn_app(store).await;
    let response = reqwest::Client::new()
        .post(format!(
            "{base}/v1beta/models/gemini-4-neon-high:streamGenerateContent?alt=sse"
        ))
        .header("x-goog-api-key", "test-key")
        .header("x-session-id", "conv-tools")
        .json(&serde_json::json!({"contents": [
            {"role": "user", "parts": [{"text": "weather?"}]},
            {"role": "model", "parts": [{"functionCall": {"name": "a", "id": "1"}}, {"functionCall": {"name": "b", "id": "2"}}]},
            {"role": "user", "parts": [{"functionResponse": {"name": "b", "id": "2"}}, {"functionResponse": {"name": "a", "id": "1"}}]}
        ]}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.text().await;
    let body = seen()
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(t, _, _, b)| t == "tok-ok" && b["request"]["contents"].as_array().is_some_and(|c| c.len() == 3))
        .map(|(_, _, _, b)| b.clone())
        .unwrap();
    let turn = &body["request"]["contents"][2];
    assert_eq!(turn["role"], "model");
    assert_eq!(turn["parts"][0]["functionResponse"]["id"], "1");
    assert_eq!(turn["parts"][1]["functionResponse"]["id"], "2");
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_refresh_reads_once_a_minute_and_never_a_refused_account() {
    use underclass::antigravity::{RefreshError, refresh_quota};
    mock_upstream();
    let mut refused = account("acct-refused", "tok-never");
    refused.status = AccountStatus::AuthError;
    let store = store_with(&[
        account("acct-models", "tok-models"),
        account("acct-models-403", "tok-models-403"),
        refused,
    ])
    .await;
    let (_, state) = spawn_app_with_state(store.clone()).await;

    assert_eq!(refresh_quota(&state, "acct-models").await, Ok(1));
    let view = state.observations.lock().unwrap().get("acct-models").cloned().unwrap();
    assert_eq!(view["models"][0]["id"], "gemini-4-neon-high");
    assert_eq!(view["models"][0]["remaining"], 0.75);
    assert!(matches!(
        refresh_quota(&state, "acct-models").await,
        Err(RefreshError::TooSoon(_))
    ));
    assert_eq!(upstream_calls("tok-models"), 1, "the second click makes no call");

    assert_eq!(refresh_quota(&state, "acct-refused").await, Err(RefreshError::NotEligible));
    assert_eq!(upstream_calls("tok-never"), 0);

    assert_eq!(refresh_quota(&state, "acct-models-403").await, Err(RefreshError::Refused));
    assert_eq!(
        store.get_account("acct-models-403").unwrap().status,
        AccountStatus::AuthError
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_403_on_a_fresh_account_is_saved_as_refused() {
    use underclass::antigravity::{RefreshError, refresh_quota};
    mock_upstream();
    let store = store_with(&[]).await;
    let (_, state) = spawn_app_with_state(store.clone()).await;
    // Signed in after the pool was built: the store has it, the pool does not yet.
    store.upsert_account(&account("acct-fresh", "tok-fresh-403"));
    assert!(state.pool.lock().unwrap().account("acct-fresh").is_none());
    assert_eq!(refresh_quota(&state, "acct-fresh").await, Err(RefreshError::Refused));
    assert_eq!(
        store.get_account("acct-fresh").unwrap().status,
        AccountStatus::AuthError,
        "saved as refused, so the next pool sync cannot admit it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_another_account_adds_later_is_cooled_on_the_first() {
    use underclass::antigravity::refresh_quota;
    mock_upstream();
    let store = store_with(&[account("acct-grow-a", "tok-models-a"), account("acct-grow-b", "tok-models-b")])
        .await;
    let (_, state) = spawn_app_with_state(store.clone()).await;
    assert_eq!(refresh_quota(&state, "acct-grow-a").await, Ok(1));
    assert_eq!(refresh_quota(&state, "acct-grow-b").await, Ok(2));
    let pool = state.pool.lock().unwrap();
    assert!(
        pool.model_cooling_until("acct-grow-a", "gemini-4-carbon-high").is_some_and(|u| u > now_ms()),
        "A does not list carbon, which B added after A was read"
    );
    assert!(pool.model_cooling_until("acct-grow-b", "gemini-4-carbon-high").is_none());
    assert!(pool.serves(BackendId::Antigravity, "gemini-4-carbon-high"));
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_refreshes_keep_every_accounts_models() {
    use underclass::antigravity::refresh_quota;
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.upsert_account(&account("acct-par-a", "tok-models-a"));
    store.upsert_account(&account("acct-par-b", "tok-models-b"));
    let (_, state) = spawn_app_with_state(store.clone()).await;
    let (a, b) = tokio::join!(refresh_quota(&state, "acct-par-a"), refresh_quota(&state, "acct-par-b"));
    assert!(a.is_ok() && b.is_ok());
    let ids: Vec<String> = store.catalog(BackendId::Antigravity).into_iter().map(|m| m.id).collect();
    assert!(ids.contains(&"gemini-4-neon-high".to_string()));
    assert!(ids.contains(&"gemini-4-carbon-high".to_string()));
}
