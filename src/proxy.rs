use crate::logging;
use crate::models::{AccountStatus, BackendId, Outcome, RequestLogEntry, Surface, now_ms};
use crate::pool::{Decision, PoolCore, SelectError, Selection};
use crate::provider::BackendMap;
use crate::store::Store;
use crate::store::{UpstreamEvent, UsageRecord};
use crate::tokens::TokenManager;
use crate::usage::{StreamEnd, StreamOutcome, UsageTap, usage_from_dialect};
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use serde_json::Value;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tower_http::request_id::RequestId;

pub const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const LOG_BUFFER: usize = 200;
/// How long a streamed response is held back waiting for its first output or terminal event.
/// Upstream capacity failures before output observed in practice arrive within 60s (265 of 266).
const PRE_OUTPUT_HOLD: std::time::Duration = std::time::Duration::from_secs(60);
/// Upper bound on bytes buffered while holding a stream before its first output.
const PRE_OUTPUT_HOLD_BYTES: usize = 1024 * 1024;

/// Client headers that never travel upstream: credentials and transport-level headers. The
/// proxy injects the selected account's credential itself (CONTRACTS
/// `outbound-credential-stripping`), and the transport headers belong to the client's hop.
const STRIPPED_CLIENT_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-goog-user-project",
    "cookie",
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "accept-encoding",
    "x-forwarded-for",
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-request-id",
];

pub struct AppState {
    pub store: Arc<Store>,
    pub pool: Arc<Mutex<PoolCore>>,
    pub tokens: Arc<TokenManager>,
    pub backends: Arc<BackendMap>,
    pub client: reqwest::Client,
    pub logs: Arc<Mutex<VecDeque<RequestLogEntry>>>,
    pub flows: crate::flows::FlowRegistry,
    pub proxy_key: Option<String>,
    pub ui_token: String,
    pub resets: Arc<crate::resets::ResetManager>,
    pub stream_usage_unsupported: Mutex<std::collections::HashSet<BackendId>>,
    /// Per-account observations a backend reported about its last upstream response, keyed by
    /// account id. Backends decide what to report; the proxy only stores it.
    pub observations: Mutex<std::collections::HashMap<String, Value>>,
    /// How long usage rows, upstream events, and daily rollups are kept.
    pub stats_retention_days: i64,
}

/// @cc [owner:ghuntley,label:accounting] stream-finish-recorded
/// When a 2xx response body ends for any reason (EOF, upstream error, or client drop),
/// `UsageFinish` MUST persist exactly one usage row carrying the stream outcome, sanitized error
/// code, `saw_output`, and duration; MUST log `stream.finished`; MUST annotate the attempt's
/// ring-buffer entry; and MUST record an upstream event for every `failed` outcome and for an
/// `incomplete` outcome whose reason is a capacity, policy, or quota code.
struct UsageFinish {
    store: Arc<Store>,
    logs: Arc<Mutex<VecDeque<RequestLogEntry>>>,
    record: UsageRecord,
    tap: UsageTap,
    ended: Option<StreamEnd>,
    /// Where an upstream event surfaced: `stream`, or `stream_failover` when the attempt was
    /// discarded and retried on another account.
    detail: &'static str,
    /// Learns the account's plan from the body's usage object, for backends that report it.
    plan: PlanHook,
    /// Applies the backend's verdict on a failure the body reported (`stream_failure_outcome`).
    refusal: RefusalHook,
}

struct RefusalHook {
    backend: Arc<dyn crate::provider::Backend>,
    pool: Arc<Mutex<PoolCore>>,
    account_id: String,
    label: String,
    /// The verdict was applied; it is applied at most once per attempt.
    applied: bool,
    /// Whether whole (non-streamed) bodies are checked as they arrive. Only backends that
    /// transform their body set it: their whole body arrives as one chunk, so the check parses
    /// it once.
    check_whole_body: bool,
}

impl RefusalHook {
    /// @cc [owner:ghuntley,label:proxy] body-failure-verdict
    /// When a 2xx body reports a failure code, streamed or whole, the backend's
    /// `stream_failure_outcome` verdict MUST be applied to the account as soon as the proxy sees
    /// the complete failure (after the pre-output hold, or after the chunk that completes it),
    /// and again when the body is dropped only if it was not applied yet: exactly once per
    /// attempt (status persisted, `account_refused` told on `AuthFailed`). The body already sent
    /// to the client is never replayed.
    fn apply(&mut self, store: &Store, code: &str) {
        if self.applied {
            return;
        }
        self.applied = true;
        let Some(outcome) = self.backend.stream_failure_outcome(code, now_ms()) else {
            return;
        };
        if matches!(outcome, Outcome::AuthFailed) {
            self.backend.account_refused(&self.account_id);
            logging::log_account_state(
                &self.account_id,
                Some(&self.label),
                "auth_error",
                &format!("upstream refused the account in the response body ({code})"),
            );
        }
        let mut pool = self.pool.lock().unwrap();
        if let Some(new_status) = pool.report(&self.account_id, outcome) {
            let reset_at = pool
                .account(&self.account_id)
                .map(|a| a.reset_at)
                .unwrap_or(0);
            store.update_account_status(&self.account_id, new_status, reset_at);
        }
    }
}

impl UsageFinish {
    /// Applies the backend's verdict once the body has reported a complete failure.
    fn check_refusal(&mut self) {
        if self.refusal.applied {
            return;
        }
        if let Some(code) = self.tap.failure_code(self.refusal.check_whole_body) {
            self.refusal.apply(&self.store, &code);
        }
    }
}

struct PlanHook {
    backend: Arc<dyn crate::provider::Backend>,
    account_id: String,
    current: Option<String>,
}

impl PlanHook {
    /// @cc [owner:ghuntley,label:proxy] plan-learned-from-usage
    /// A plan the backend reads from a response's usage object MUST be stored on the account only
    /// when it differs from the known plan; the pool picks it up on its next store sync.
    fn learn(&self, store: &Store, usage: Option<&Value>) {
        let Some(plan) = usage.and_then(|u| self.backend.plan_from_usage(u)) else {
            return;
        };
        if self.current.as_deref() != Some(plan.as_str()) {
            store.update_plan(&self.account_id, &plan);
        }
    }
}

impl Drop for UsageFinish {
    fn drop(&mut self) {
        if let Some(counts) = self.tap.counts() {
            self.record.input_tokens = Some(counts.input_tokens);
            self.record.output_tokens = Some(counts.output_tokens);
        }
        self.plan
            .learn(&self.store, self.tap.usage_object().as_ref());
        let report = self.tap.report(self.ended.unwrap_or(StreamEnd::Dropped));
        if report.outcome == StreamOutcome::Failed
            && let Some(code) = report.error_code.as_deref()
        {
            self.refusal.apply(&self.store, code);
        }
        let duration_ms = (now_ms() - self.record.ts).max(0);
        self.record.duration_ms = Some(duration_ms);
        self.record.stream_outcome = Some(report.outcome.as_str().to_string());
        self.record.error_code = report.error_code.clone();
        self.record.saw_output = Some(report.saw_output);
        logging::log_stream_finished(
            &self.record.request_id,
            &self.record.model,
            &self.record.account_label,
            report.outcome.as_str(),
            report.error_code.as_deref(),
            report.saw_output,
            duration_ms,
        );
        if let Some(entry) = self.logs.lock().unwrap().iter_mut().rev().find(|entry| {
            entry.request_id == self.record.request_id
                && entry.account.as_deref() == Some(self.record.account_id.as_str())
        }) {
            entry.stream_outcome = self.record.stream_outcome.clone();
            entry.error_code = self.record.error_code.clone();
        }
        let kind = crate::usage::event_kind(report.error_code.as_deref());
        let notable = match report.outcome {
            StreamOutcome::Failed => true,
            StreamOutcome::Incomplete => kind != "upstream_failed",
            _ => false,
        };
        if notable {
            self.store.insert_upstream_event(&event_for(
                &self.record,
                kind,
                self.detail,
                report.error_code.clone(),
            ));
        }
        // Written last: once the usage row is visible, the event and annotation already exist.
        persist_usage(&self.store, &self.record);
    }
}

fn event_for(
    record: &UsageRecord,
    kind: &str,
    detail: &str,
    error_code: Option<String>,
) -> UpstreamEvent {
    UpstreamEvent {
        ts: now_ms(),
        source: "proxy".into(),
        kind: kind.into(),
        detail: Some(detail.into()),
        error_code,
        backend: Some(record.backend.clone()),
        model: Some(record.model.clone()),
        account_id: Some(record.account_id.clone()),
        account_label: Some(record.account_label.clone()),
        request_id: Some(record.request_id.clone()),
        until_ms: None,
        dedupe_key: None,
    }
}

fn record_saturated(state: &AppState, request_id: &str, model: &str, until_ms: i64) {
    let now = now_ms();
    logging::log_saturated(request_id, until_ms, now);
    state.store.insert_upstream_event(&UpstreamEvent {
        ts: now,
        source: "proxy".into(),
        kind: "pool_saturated".into(),
        detail: Some("pool".into()),
        model: Some(model.to_string()),
        request_id: Some(request_id.to_string()),
        until_ms: Some(until_ms),
        ..Default::default()
    });
}

fn persist_usage(store: &Store, record: &UsageRecord) {
    let mut record = record.clone();
    if record.duration_ms.is_none() {
        record.duration_ms = Some((now_ms() - record.ts).max(0));
    }
    let record = &record;
    if let Err(error) = store.insert_usage(record) {
        tracing::error!(request_id = %record.request_id, error = %error, "usage.persist_failed");
    } else {
        tracing::info!(request_id = %record.request_id, measured = record.input_tokens.is_some(), input_tokens = record.input_tokens, output_tokens = record.output_tokens, "usage.recorded");
    }
}

/// `started_ms` is when the attempt began, so `ts .. ts + duration_ms` is the attempt's lifetime.
#[allow(clippy::too_many_arguments)]
fn usage_record(
    request_id: &str,
    path: &str,
    model: &str,
    sticky: Option<&str>,
    selection: &Selection,
    account: &crate::models::Account,
    status: u16,
    started_ms: i64,
) -> UsageRecord {
    UsageRecord {
        id: 0,
        request_id: request_id.to_string(),
        ts: started_ms,
        endpoint: path.to_string(),
        backend: selection.backend.as_str().to_string(),
        model: model.to_string(),
        account_id: selection.account_id.clone(),
        account_label: account.label.clone(),
        cache_key: sticky.map(str::to_string),
        status,
        input_tokens: None,
        output_tokens: None,
        ..Default::default()
    }
}

pub fn extract_sticky_key(body: &Value, session_header: Option<&str>) -> Option<String> {
    body.get("prompt_cache_key")
        .or_else(|| body.get("promptCacheKey"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| session_header.map(str::to_string))
        .filter(|s| !s.is_empty())
}

fn usage_is_stream(body: &Value, content_type: &[u8]) -> bool {
    body.get("stream").and_then(Value::as_bool) == Some(true)
        || content_type.starts_with(b"text/event-stream")
}

/// @cc [owner:ghuntley,label:security] proxy-key-gate
/// When a proxy key is configured, requests to `/v1/*` and `/v1beta/*` MUST be rejected with 401
/// unless the `Authorization` header carries exactly `Bearer <proxy_key>`, or the `x-api-key` or
/// `x-goog-api-key` header carries exactly `<proxy_key>`. When no key is configured
/// (localhost-only mode) requests pass.
pub async fn require_proxy_key(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    if let Some(expected) = &state.proxy_key {
        let provided = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_string)
            .or_else(|| {
                ["x-api-key", "x-goog-api-key"].iter().find_map(|name| {
                    req.headers()
                        .get(*name)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                })
            });
        match provided {
            Some(key) if key == *expected => {}
            _ => {
                return (
                    StatusCode::UNAUTHORIZED,
                    axum::Json(serde_json::json!({
                        "error": {"message": "invalid or missing proxy api key", "type": "authentication_error"}
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// @cc [owner:ghuntley,label:proxy] inflight-released-on-drop
/// Dropping `InflightGuard` MUST decrement the guarded account's in-flight counter exactly once —
/// including on early returns, error paths, and client-aborted streams.
struct InflightGuard {
    pool: Arc<Mutex<PoolCore>>,
    account_id: String,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.pool.lock().unwrap().release(&self.account_id);
    }
}

fn error_response(status: StatusCode, message: &str, error_type: &str) -> Response {
    (
        status,
        axum::Json(serde_json::json!({
            "error": {"message": message, "type": error_type}
        })),
    )
        .into_response()
}

fn upstream_error_response(status: StatusCode, content_type: &str, body: String) -> Response {
    (
        status,
        [(http::header::CONTENT_TYPE, content_type.to_string())],
        body,
    )
        .into_response()
}

fn saturated_response(until_ms: i64) -> Response {
    let now = now_ms();
    let retry_after_secs = ((until_ms - now).max(0) + 999) / 1000;
    let mut resp = error_response(
        StatusCode::TOO_MANY_REQUESTS,
        "all subscriptions for this model are out of quota; retry when the pool resets",
        "quota_exhausted",
    )
    .into_response();
    resp.headers_mut().insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from_str(&retry_after_secs.to_string()).expect("retry-after"),
    );
    resp
}

fn attach_request_id(mut resp: Response, request_id: &str) -> Response {
    if let Ok(v) = http::HeaderValue::from_str(request_id) {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

enum Attempt {
    Respond(Response),
    Failover(Option<Response>),
    /// The upstream rejected the credential and a forced refresh succeeded: the same account is
    /// retried once with the new token, on an attempt of its own.
    Refreshed,
    /// The stream failed with a capacity code before any output; `replay` holds what upstream
    /// sent, for the client if no other account succeeds.
    Overloaded {
        account_id: String,
        replay: Response,
    },
}

/// @cc [owner:ghuntley,label:proxy] saturation-fail-fast-429
/// When selection returns `Saturated`, `infer` MUST first make one automatic Codex reset attempt
/// for a live Codex-pool outage, then select again. If no account recovers, it MUST respond with
/// 429 and `Retry-After` equal to the seconds until `until_ms`. Exception: once an account has
/// been excluded for an overload before output, a failed selection MUST return that held upstream
/// response instead, without a reset attempt.
pub async fn infer(State(state): State<Arc<AppState>>, req: Request) -> Response {
    run(state, req, Surface::OpenAI).await
}

/// The Anthropic Messages API surface. Only official Claude Code clients are admitted.
pub async fn messages(State(state): State<Arc<AppState>>, req: Request) -> Response {
    run(state, req, Surface::Anthropic).await
}

/// The Gemini API surface (`/v1beta/models/{model}:{action}`). The model comes from the route.
pub async fn gemini(State(state): State<Arc<AppState>>, req: Request) -> Response {
    run(state, req, Surface::Gemini).await
}

/// @cc [owner:ghuntley,label:proxy] surface-client-admission
/// A request MUST be rejected with 403 before any pooled credential is used when no backend
/// serving the requested surface admits it as a client.
fn surface_accepts_client(
    state: &AppState,
    surface: Surface,
    headers: &HeaderMap,
    body: &Value,
) -> bool {
    let serving: Vec<_> = state
        .backends
        .values()
        .filter(|backend| backend.surfaces().contains(&surface))
        .collect();
    if serving.is_empty() {
        return true;
    }
    serving
        .iter()
        .any(|backend| backend.accepts_client(headers, body))
}

fn is_claude_family(model: &str) -> bool {
    model == "claude" || model.starts_with("claude-") || model.starts_with("anthropic/claude-")
}

fn is_gemini_family(model: &str) -> bool {
    model == "gemini" || model.starts_with("gemini-") || model.starts_with("google/gemini-")
}

fn bound_log_field(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// @cc [owner:ghuntley,label:proxy] surface-model-guard
/// Every surface MUST validate the requested action and model before `maybe_reset`, account
/// selection, or any `model_cooling`: `Surface::Gemini` enforces `gemini-actions-allowed` and
/// `gemini-models-only`; `Surface::Anthropic` rejects empty models with 400 and enforces
/// `claude-models-only` (404 `model_not_found`); `Surface::OpenAI` rejects empty models with 400
/// and, when no OpenAI-surface backend catalogs the model, rejects Claude/Gemini families and
/// models cataloged on another surface (including admin-set cross-surface catalogs) with 404
/// `model_not_found` while preserving ADR 0007 pass-through for unknown non-family models.
fn surface_request_error(
    state: &AppState,
    surface: Surface,
    path: &str,
    model: &str,
) -> Option<(StatusCode, &'static str, &'static str)> {
    match surface {
        Surface::Gemini => {
            if !crate::gemini::action_allowed(path) {
                return Some((
                    StatusCode::NOT_FOUND,
                    "this endpoint serves generateContent and streamGenerateContent only",
                    "not_found",
                ));
            }
            if !crate::gemini::model_allowed(model) {
                return Some((
                    StatusCode::NOT_FOUND,
                    "this endpoint serves Gemini models only (gemini-*)",
                    "model_not_found",
                ));
            }
        }
        Surface::Anthropic => {
            if model.is_empty() {
                return Some((
                    StatusCode::BAD_REQUEST,
                    "request body must include a non-empty model",
                    "invalid_request_error",
                ));
            }
            if !crate::claude::model_allowed(model) {
                let message = if is_claude_family(model) {
                    "this endpoint serves Claude models with bare claude-* ids (for example claude-opus-5-5)"
                } else if is_gemini_family(model)
                    || state
                        .pool
                        .lock()
                        .unwrap()
                        .serves_on_surface(model, Surface::Gemini)
                {
                    "this endpoint serves Claude models only (claude-*); send Gemini models to /v1beta/models/{model}:generateContent or :streamGenerateContent"
                } else {
                    "this endpoint serves Claude models only (claude-*); send OpenAI-compatible models to /v1/responses or /v1/chat/completions"
                };
                return Some((StatusCode::NOT_FOUND, message, "model_not_found"));
            }
        }
        Surface::OpenAI => {
            if model.is_empty() {
                return Some((
                    StatusCode::BAD_REQUEST,
                    "request body must include a non-empty model",
                    "invalid_request_error",
                ));
            }
            let pool = state.pool.lock().unwrap();
            if pool.serves_on_surface(model, Surface::OpenAI) {
                return None;
            }
            if is_claude_family(model) {
                return Some((
                    StatusCode::NOT_FOUND,
                    "this endpoint serves OpenAI-compatible models only; send Claude models to /v1/messages",
                    "model_not_found",
                ));
            }
            if is_gemini_family(model) {
                return Some((
                    StatusCode::NOT_FOUND,
                    "this endpoint serves OpenAI-compatible models only; send Gemini models to /v1beta/models/{model}:generateContent or :streamGenerateContent",
                    "model_not_found",
                ));
            }
            if pool.serves_on_surface(model, Surface::Anthropic)
                || pool.serves_on_surface(model, Surface::Gemini)
            {
                return Some((
                    StatusCode::NOT_FOUND,
                    "this model is not served on the OpenAI surface",
                    "model_not_found",
                ));
            }
        }
    }
    None
}

async fn run(state: Arc<AppState>, req: Request, surface: Surface) -> Response {
    let started = Instant::now();
    let request_id = req
        .extensions()
        .get::<RequestId>()
        .and_then(|r| r.header_value().to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    let path = req.uri().path().to_string();
    // The routes are nested under `/v1`, so the router hands the handler a path without that
    // prefix. The upstream URL is built from it; the usage record keeps the client's route.
    let endpoint = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map(|uri| uri.path().to_string())
        .unwrap_or_else(|| path.clone());
    // The Anthropic API is called with the client's own query string (`?beta=true`).
    let target = match surface {
        Surface::Anthropic | Surface::Gemini => req
            .uri()
            .path_and_query()
            .map(|value| value.as_str().to_string())
            .unwrap_or_else(|| path.clone()),
        Surface::OpenAI => path.clone(),
    };
    let client_headers = req.headers().clone();
    let session_header = client_headers
        .get("session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(e) => {
            return attach_request_id(
                error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    &format!("request body error: {e}"),
                    "invalid_request_error",
                ),
                &request_id,
            );
        }
    };

    let body: Value = match serde_json::from_slice(&body_bytes) {
        Ok(v) => v,
        Err(e) => {
            return attach_request_id(
                error_response(
                    StatusCode::BAD_REQUEST,
                    &format!("request body must be valid json: {e}"),
                    "invalid_request_error",
                ),
                &request_id,
            );
        }
    };

    if !surface_accepts_client(&state, surface, &client_headers, &body) {
        let message = match surface {
            Surface::Gemini => {
                "this endpoint is paused by the pool's circuit breaker; see the server log"
            }
            _ => "this endpoint only accepts official Claude Code clients",
        };
        return attach_request_id(
            error_response(StatusCode::FORBIDDEN, message, "client_not_allowed"),
            &request_id,
        );
    }

    let model = match surface {
        Surface::Gemini => {
            // A bare family (`gemini-4-neon`, as the Gemini SDKs and `agy` send it) resolves to
            // the served thinking-level variant (`gemini-4-neon-high`).
            let requested = crate::gemini::model_from_path(&path);
            let pool = state.pool.lock().unwrap();
            crate::gemini::resolve_variant(&requested, &body, |m| {
                pool.serves_on_surface(m, Surface::Gemini)
            })
        }
        _ => crate::models::normalize_model_name(
            body.get("model")
                .and_then(|v| v.as_str())
                .unwrap_or_default(),
        ),
    };
    if let Some((status, message, error_type)) =
        surface_request_error(&state, surface, &path, &model)
    {
        tracing::warn!(
            request_id = %request_id,
            surface = ?surface,
            model = %bound_log_field(&model, 128),
            status = status.as_u16(),
            error_type,
            "request.surface_rejected"
        );
        return attach_request_id(error_response(status, message, error_type), &request_id);
    }
    let sticky = match surface {
        Surface::Anthropic => crate::claude::sticky_key(&client_headers, &body),
        Surface::Gemini => crate::gemini::sticky_key(&client_headers, &body),
        Surface::OpenAI => extract_sticky_key(&body, session_header.as_deref()),
    };

    state
        .resets
        .maybe_reset(&state.pool, &state.store, &state.tokens, &request_id)
        .await;

    let total_accounts = state.pool.lock().unwrap().accounts.len().max(1);
    let mut last_upstream: Option<Response> = None;
    let mut refreshed: std::collections::HashSet<String> = Default::default();
    let mut reset_after_quota = false;
    let mut attempts = 0;
    let mut max_attempts = total_accounts;
    // Accounts with a transient backoff or a pre-output capacity failure, skipped for this request.
    let mut overloaded: std::collections::HashSet<String> = Default::default();

    while attempts < max_attempts {
        attempts += 1;
        let mut selection = state.pool.lock().unwrap().select_excluding(
            now_ms(),
            sticky.as_deref(),
            &model,
            surface,
            &overloaded,
        );

        if selection.is_err()
            && !overloaded.is_empty()
            && let Some(replay) = last_upstream.take()
        {
            logging::log_request_completed(
                &request_id,
                replay.status().as_u16(),
                started.elapsed().as_millis() as u64,
            );
            return attach_request_id(replay, &request_id);
        }

        if matches!(selection, Err(SelectError::Saturated { .. })) && !reset_after_quota {
            reset_after_quota = true;
            // Always select again: the reset attempt can wait on the shared reset lock and on
            // usage fetches, during which cooling deadlines may pass even if nothing was redeemed.
            state
                .resets
                .maybe_reset(&state.pool, &state.store, &state.tokens, &request_id)
                .await;
            selection = state.pool.lock().unwrap().select_excluding(
                now_ms(),
                sticky.as_deref(),
                &model,
                surface,
                &overloaded,
            );
        }

        let selection = match selection {
            Ok(sel) => sel,
            Err(SelectError::Saturated { until_ms }) => {
                record_saturated(&state, &request_id, &model, until_ms);
                return attach_request_id(saturated_response(until_ms), &request_id);
            }
            Err(SelectError::NoAccounts) => {
                return attach_request_id(
                    last_upstream.take().unwrap_or_else(|| {
                        error_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "no subscriptions are configured for this model",
                            "no_accounts",
                        )
                    }),
                    &request_id,
                );
            }
        };

        logging::log_request_selected(
            &request_id,
            &model,
            selection.decision,
            selection.backend.as_str(),
            &selection.account_id,
            account_label(&state, &selection.account_id).as_deref(),
        );

        if selection.decision == Decision::NewBinding
            || selection.decision == Decision::StickyRebind
        {
            if let Some(key) = &sticky {
                if let Some(binding) = state
                    .pool
                    .lock()
                    .unwrap()
                    .bindings()
                    .into_iter()
                    .find(|b| b.cache_key == *key)
                {
                    state.store.upsert_binding(&binding);
                    state.store.prune_bindings(
                        now_ms(),
                        crate::pool::BINDING_TTL_MS,
                        crate::pool::DEFAULT_BINDING_CAP,
                    );
                }
            }
        }

        match attempt_account(
            &state,
            &request_id,
            &endpoint,
            &target,
            &model,
            sticky.as_deref(),
            &selection,
            body_bytes.clone(),
            &client_headers,
            &mut refreshed,
        )
        .await
        {
            Attempt::Respond(resp) => {
                logging::log_request_completed(
                    &request_id,
                    resp.status().as_u16(),
                    started.elapsed().as_millis() as u64,
                );
                return resp;
            }
            Attempt::Overloaded { account_id, replay } => {
                overloaded.insert(account_id);
                last_upstream = Some(replay);
            }
            // Bounded: `refreshed` admits one forced refresh per account per request.
            Attempt::Refreshed => max_attempts += 1,
            Attempt::Failover(passthrough) => {
                last_upstream = passthrough.or(last_upstream);
                if attempts == max_attempts && !reset_after_quota {
                    reset_after_quota = true;
                    if state
                        .resets
                        .maybe_reset(&state.pool, &state.store, &state.tokens, &request_id)
                        .await
                    {
                        max_attempts += 1;
                    }
                }
            }
        }
    }

    if !overloaded.is_empty()
        && let Some(replay) = last_upstream.take()
    {
        return attach_request_id(replay, &request_id);
    }

    let saturated = state
        .pool
        .lock()
        .unwrap()
        .select(now_ms(), sticky.as_deref(), &model, surface);
    if let Err(SelectError::Saturated { until_ms }) = saturated {
        record_saturated(&state, &request_id, &model, until_ms);
        return attach_request_id(saturated_response(until_ms), &request_id);
    }

    attach_request_id(
        last_upstream.take().unwrap_or_else(|| {
            error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "pool exhausted: every subscription attempt failed",
                "pool_exhausted",
            )
        }),
        &request_id,
    )
}

/// @cc [owner:ghuntley,label:proxy] failover-bounded-by-accounts
/// A request MUST make at most as many attempts as configured accounts, plus one additional attempt
/// after a successful banked reset and one per account whose credential was refreshed after a 401
/// or 403, and the first successful upstream response MUST be returned
/// to the client; a 2xx stream that fails with a capacity code before any output is not successful:
/// the account MUST be excluded for the rest of the request (without changing its health) and
/// the next account tried, unless the backend opts out (`Backend::replay_on_overload`), in which
/// case the stream reaches the client as it came. Upstream error bodies MUST be preserved and
/// returned when every attempt fails (or a 503 `pool_exhausted` error when no upstream response
/// was ever received). An upstream status for which the backend asks a refresh
/// (`Backend::refresh_on_status`, 401 and 403 by default) MUST trigger exactly one forced token
/// refresh and one same-account retry per request; a second such status MUST be classified by the
/// backend and fail over when the backend allows it (`Backend::failover_on`). A failed refresh MUST fail over and report
/// `tokens::refresh_failure_outcome`, so only a rejected credential marks the account
/// `auth_error`. A non-2xx response the backend does not fail over (`Backend::failover_on`) MUST
/// be returned to the client as it came.
async fn attempt_account(
    state: &Arc<AppState>,
    request_id: &str,
    endpoint: &str,
    target: &str,
    model: &str,
    sticky: Option<&str>,
    selection: &Selection,
    body_bytes: axum::body::Bytes,
    client_headers: &HeaderMap,
    refreshed: &mut std::collections::HashSet<String>,
) -> Attempt {
    let started = Instant::now();
    let started_ms = now_ms();
    let Some(backend) = state.backends.get(&selection.backend).cloned() else {
        return Attempt::Failover(None);
    };
    let account = state
        .pool
        .lock()
        .unwrap()
        .account(&selection.account_id)
        .cloned();
    let Some(account) = account else {
        return Attempt::Failover(None);
    };
    let label = Some(account.label.as_str());

    // One wait budget for the slot and the send time together.
    let admission_deadline = backend
        .admission()
        .map(|a| now_ms().saturating_add(a.max_wait_ms.max(0)))
        .unwrap_or(i64::MAX);
    match backend.admission() {
        Some(admission) => match admit(
            state,
            &*backend,
            &selection.account_id,
            model,
            admission,
            admission_deadline,
        )
        .await
        {
            Admit::Admitted => {}
            Admit::Ineligible => return Attempt::Failover(None),
            Admit::TimedOut => {
                tracing::warn!(request_id = %request_id, backend = %selection.backend.as_str(), "admission.timed_out");
                return Attempt::Respond(attach_request_id(
                    error_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "this subscription is at its concurrency limit; retry shortly",
                        "admission_timeout",
                    ),
                    request_id,
                ));
            }
        },
        None => {
            let mut pool = state.pool.lock().unwrap();
            pool.acquire(&selection.account_id);
        }
    }
    let guard = InflightGuard {
        pool: state.pool.clone(),
        account_id: selection.account_id.clone(),
    };

    let token = match state.tokens.access_token(&account).await {
        Ok(token) => {
            // A refresh wrote new credentials to the store; the pool's copy still holds the old
            // ones until the housekeeping tick, so later requests would refresh again.
            if account.access_token.as_deref() != Some(token.as_str()) {
                sync_account_from_store(state, &selection.account_id);
            }
            token
        }
        Err(e) => {
            logging::log_token_failure(request_id, "unavailable", &e);
            report_refresh_failure(state, &selection.account_id, label, &e);
            drop(guard);
            return Attempt::Failover(None);
        }
    };

    let url = backend.rewrite_url(target, &account);
    let mut headers = HeaderMap::new();
    if backend.forward_client_headers() {
        for (name, value) in client_headers.iter() {
            if STRIPPED_CLIENT_HEADERS.contains(&name.as_str()) {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }
    }
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    if !headers.contains_key(http::header::ACCEPT) {
        headers.insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("text/event-stream, application/json"),
        );
    }
    let mut outbound_body: Value = serde_json::from_slice(&body_bytes).unwrap_or(Value::Null);
    backend.inject_headers(
        &account,
        &token,
        sticky,
        &outbound_body,
        client_headers,
        &mut headers,
    );
    let fallback_body = outbound_body.clone();
    let auto_usage = !state
        .stream_usage_unsupported
        .lock()
        .unwrap()
        .contains(&selection.backend)
        && backend.auto_stream_usage(endpoint, &mut outbound_body);
    let outbound_bytes = if backend.forward_body_verbatim() {
        // The upstream validates the client's own body, so it travels byte for byte.
        body_bytes.to_vec()
    } else {
        backend.prepare_body_for(
            &mut outbound_body,
            &crate::provider::BodyContext {
                account: &account,
                sticky,
                model,
                target,
            },
        );
        serde_json::to_vec(&outbound_body).unwrap_or_else(|_| body_bytes.to_vec())
    };

    let client = backend
        .http_client(&account)
        .unwrap_or_else(|| state.client.clone());
    if let Some(admission) = backend.admission() {
        // The grant re-checks eligibility (the account may have been refused, cooled for the
        // model, or the breaker tripped while this request waited for its slot or its token),
        // and nothing that can block stands between the grant and the send below.
        match pace_dispatch(
            state,
            &*backend,
            &selection.account_id,
            model,
            admission.min_interval_ms,
            admission_deadline,
        )
        .await
        {
            Admit::Admitted => {}
            Admit::Ineligible => {
                drop(guard);
                return Attempt::Failover(None);
            }
            Admit::TimedOut => {
                tracing::warn!(request_id = %request_id, backend = %selection.backend.as_str(), "admission.pacing_timed_out");
                drop(guard);
                return Attempt::Respond(attach_request_id(
                    error_response(
                        StatusCode::TOO_MANY_REQUESTS,
                        "this subscription is at its request rate limit; retry shortly",
                        "admission_timeout",
                    ),
                    request_id,
                ));
            }
        }
    }
    let mut response = match client
        .post(&url)
        .headers(headers.clone())
        .body(outbound_bytes)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(e) => {
            tracing::warn!(request_id = %request_id, error = %e, backend = %selection.backend.as_str(), "upstream.network_error");
            let record = usage_record(
                request_id, endpoint, model, sticky, selection, &account, 0, started_ms,
            );
            persist_usage(&state.store, &record);
            report_outcome(state, &selection.account_id, Outcome::Transient);
            drop(guard);
            return Attempt::Failover(None);
        }
    };

    if auto_usage && matches!(response.status().as_u16(), 400 | 422) {
        let status = response.status();
        let rejection = response.text().await.unwrap_or_default();
        if rejection.contains("stream_options") || rejection.contains("include_usage") {
            let rejected = usage_record(
                request_id,
                endpoint,
                model,
                sticky,
                selection,
                &account,
                status.as_u16(),
                started_ms,
            );
            persist_usage(&state.store, &rejected);
            state
                .stream_usage_unsupported
                .lock()
                .unwrap()
                .insert(selection.backend);
            tracing::warn!(request_id = %request_id, backend = %selection.backend.as_str(), "usage.stream_option_unsupported");
            let retry_bytes =
                serde_json::to_vec(&fallback_body).unwrap_or_else(|_| body_bytes.to_vec());
            response = match client
                .post(&url)
                .headers(headers)
                .body(retry_bytes)
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(error) => {
                    tracing::warn!(request_id = %request_id, error = %error, "upstream.network_error");
                    let record = usage_record(
                        request_id, endpoint, model, sticky, selection, &account, 0, started_ms,
                    );
                    persist_usage(&state.store, &record);
                    drop(guard);
                    return Attempt::Failover(None);
                }
            };
        } else {
            let record = usage_record(
                request_id,
                endpoint,
                model,
                sticky,
                selection,
                &account,
                status.as_u16(),
                started_ms,
            );
            persist_usage(&state.store, &record);
            push_log(
                state,
                request_id,
                model,
                Some(selection.backend.as_str().to_string()),
                Some(selection.account_id.clone()),
                Some(account.label.clone()),
                sticky.unwrap_or("none"),
                status.as_u16(),
                started.elapsed().as_millis() as u64,
            );
            drop(guard);
            return Attempt::Failover(Some(upstream_error_response(
                status,
                "application/json",
                rejection,
            )));
        }
    }

    let response_headers = response.headers().clone();
    let status = response.status();
    if status.is_success() {
        observe_response(
            state,
            &*backend,
            &account,
            &selection.account_id,
            &response_headers,
        );
    }

    if backend.refresh_on_status(status.as_u16()) && refreshed.insert(selection.account_id.clone())
    {
        let body_text = response.text().await.unwrap_or_default();
        let mut record = usage_record(
            request_id,
            endpoint,
            model,
            sticky,
            selection,
            &account,
            status.as_u16(),
            started_ms,
        );
        if let Ok(value) = serde_json::from_str::<Value>(&body_text)
            && let Some(counts) = usage_from_dialect(&value, backend.usage_dialect(endpoint))
        {
            record.input_tokens = Some(counts.input_tokens);
            record.output_tokens = Some(counts.output_tokens);
        }
        persist_usage(&state.store, &record);
        match state.tokens.force_refresh(&selection.account_id).await {
            Ok(_) => {
                sync_account_from_store(state, &selection.account_id);
                report_outcome(state, &selection.account_id, Outcome::Transient);
                drop(guard);
                return Attempt::Refreshed;
            }
            Err(e) => {
                logging::log_token_failure(request_id, "refresh_failed", &e);
                report_refresh_failure(state, &selection.account_id, label, &e);
                drop(guard);
                return Attempt::Failover(None);
            }
        }
    }

    if !status.is_success() {
        let resp_headers = response.headers().clone();
        let body_text = response.text().await.unwrap_or_default();
        let mut record = usage_record(
            request_id,
            endpoint,
            model,
            sticky,
            selection,
            &account,
            status.as_u16(),
            started_ms,
        );
        if let Ok(value) = serde_json::from_str::<Value>(&body_text) {
            let dialect = backend.usage_dialect(endpoint);
            if let Some(counts) = usage_from_dialect(&value, dialect) {
                record.input_tokens = Some(counts.input_tokens);
                record.output_tokens = Some(counts.output_tokens);
            }
            record.error_code = if dialect == crate::usage::UsageDialect::Gemini {
                value.get("error").and_then(crate::usage::gemini_error_code)
            } else {
                value
                    .get("error")
                    .and_then(crate::usage::error_code)
                    .or_else(|| crate::usage::error_code(&value))
            };
        }
        persist_usage(&state.store, &record);
        let kind = crate::usage::event_kind(record.error_code.as_deref());
        if record.error_code.is_some() && matches!(kind, "overloaded" | "policy_blocked") {
            state.store.insert_upstream_event(&event_for(
                &record,
                kind,
                "http",
                record.error_code.clone(),
            ));
        }
        let outcome = backend.classify(status.as_u16(), &body_text, &resp_headers, now_ms());
        let failover = backend.failover_on(status.as_u16(), &body_text);
        let transient_backoff = matches!(outcome, Outcome::Transient)
            .then(|| backend.transient_backoff_until_ms(&resp_headers, now_ms()))
            .flatten();
        if let Some(until_ms) = transient_backoff {
            state
                .pool
                .lock()
                .unwrap()
                .report_model_quota(&selection.account_id, model, until_ms);
        }
        if let Outcome::ModelQuotaExhausted { until_ms } = outcome {
            state
                .pool
                .lock()
                .unwrap()
                .report_model_quota(&selection.account_id, &model, until_ms);
            let mut event = event_for(&record, "quota_cooling", "http", record.error_code.clone());
            event.until_ms = Some(until_ms);
            state.store.insert_upstream_event(&event);
            logging::log_account_state(
                &selection.account_id,
                label,
                "model_cooling",
                &format!("{model} until {until_ms}"),
            );
        }
        if matches!(outcome, Outcome::AuthFailed) || status == StatusCode::UNAUTHORIZED {
            backend.account_refused(&selection.account_id);
        }
        // The transition and its persistence happen under one pool lock, so a concurrent
        // refusal can never be overwritten by this attempt's older result.
        if let Some(_changed) = {
            let mut pool = state.pool.lock().unwrap();
            let change = pool.report(&selection.account_id, outcome.clone());
            if let Some(new_status) = change {
                let reset_at = pool
                    .account(&selection.account_id)
                    .map(|a| a.reset_at)
                    .unwrap_or(0);
                state
                    .store
                    .update_account_status(&selection.account_id, new_status, reset_at);
            }
            change
        } {
            match &outcome {
                Outcome::QuotaExhausted { until_ms } => {
                    logging::log_account_state(
                        &selection.account_id,
                        label,
                        "cooling",
                        &format!("until {until_ms}"),
                    );
                    let mut event =
                        event_for(&record, "quota_cooling", "http", record.error_code.clone());
                    event.until_ms = Some(*until_ms);
                    state.store.insert_upstream_event(&event);
                }
                Outcome::AuthFailed => {
                    logging::log_account_state(
                        &selection.account_id,
                        label,
                        "auth_error",
                        "upstream rejected credentials",
                    );
                }
                _ => {}
            }
        }
        report_outcome(state, &selection.account_id, Outcome::Ok);
        drop(guard);
        push_log(
            state,
            request_id,
            model,
            Some(selection.backend.as_str().to_string()),
            Some(selection.account_id.clone()),
            Some(account.label.clone()),
            sticky.unwrap_or("none"),
            status.as_u16(),
            started.elapsed().as_millis() as u64,
        );
        let replay = upstream_error_response(
            status,
            &resp_headers
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/json")
                .to_string(),
            body_text,
        );
        if !failover {
            Attempt::Respond(attach_request_id(replay, request_id))
        } else if transient_backoff.is_some() {
            Attempt::Overloaded {
                account_id: selection.account_id.clone(),
                replay,
            }
        } else {
            Attempt::Failover(Some(replay))
        }
    } else {
        let content_type = response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .cloned()
            .unwrap_or(http::HeaderValue::from_static("application/json"));
        let status_code = status;
        let is_stream = usage_is_stream(&outbound_body, content_type.as_bytes())
            || crate::gemini::is_stream_target(target);
        let transform = backend.response_transform(target, is_stream);
        let has_transform = transform.is_some();
        let mut stream: futures::stream::BoxStream<'static, reqwest::Result<axum::body::Bytes>> =
            match transform {
                Some(transform) => transformed(response.bytes_stream(), transform).boxed(),
                None => response.bytes_stream().boxed(),
            };
        let mut finish = UsageFinish {
            store: state.store.clone(),
            logs: state.logs.clone(),
            record: usage_record(
                request_id,
                endpoint,
                model,
                sticky,
                selection,
                &account,
                status.as_u16(),
                started_ms,
            ),
            tap: UsageTap::new(is_stream, backend.usage_dialect(endpoint)),
            ended: None,
            detail: "stream",
            plan: PlanHook {
                backend: backend.clone(),
                account_id: selection.account_id.clone(),
                current: account.plan.clone(),
            },
            refusal: RefusalHook {
                backend: backend.clone(),
                pool: state.pool.clone(),
                account_id: selection.account_id.clone(),
                label: account.label.clone(),
                applied: false,
                check_whole_body: has_transform,
            },
        };
        let mut held: VecDeque<axum::body::Bytes> = VecDeque::new();
        if is_stream {
            hold_until_output(&mut stream, &mut finish, &mut held).await;
        }
        finish.check_refusal();
        if backend.replay_on_overload()
            && let Some(code) = finish.tap.overload_before_output().map(str::to_string)
        {
            logging::log_overload_failover(
                request_id,
                model,
                &selection.account_id,
                &account.label,
                &code,
                started.elapsed().as_millis() as u64,
            );
            push_log(
                state,
                request_id,
                model,
                Some(selection.backend.as_str().to_string()),
                Some(selection.account_id.clone()),
                Some(account.label.clone()),
                sticky.unwrap_or("none"),
                status_code.as_u16(),
                started.elapsed().as_millis() as u64,
            );
            finish.ended.get_or_insert(StreamEnd::Eof);
            finish.detail = "stream_failover";
            // Dropping `finish` persists the failed attempt and its `overloaded` event.
            drop(finish);
            drop(guard);
            let mut replay = Response::builder()
                .status(status_code)
                .body(Body::from(held.into_iter().flatten().collect::<Vec<u8>>()))
                .expect("valid replay response");
            replay
                .headers_mut()
                .insert(http::header::CONTENT_TYPE, content_type);
            return Attempt::Overloaded {
                account_id: selection.account_id.clone(),
                replay,
            };
        }
        let body_stream = Body::from_stream(futures::stream::unfold(
            (stream, Some(guard), finish, held),
            |(mut stream, guard, mut finish, mut held)| async move {
                if let Some(chunk) = held.pop_front() {
                    return Some((
                        Ok::<_, std::io::Error>(chunk),
                        (stream, guard, finish, held),
                    ));
                }
                if finish.ended.is_some() {
                    // The hold already reached EOF or an upstream error; do not poll again.
                    return match finish.ended {
                        Some(StreamEnd::UpstreamError) if guard.is_some() => Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "upstream stream error",
                            )),
                            (stream, None, finish, held),
                        )),
                        _ => None,
                    };
                }
                match stream.next().await {
                    Some(Ok(chunk)) => {
                        finish.tap.feed(&chunk);
                        finish.check_refusal();
                        Some((
                            Ok::<_, std::io::Error>(chunk),
                            (stream, guard, finish, held),
                        ))
                    }
                    Some(Err(_)) => {
                        finish.ended.get_or_insert(StreamEnd::UpstreamError);
                        Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "upstream stream error",
                            )),
                            (stream, None, finish, held),
                        ))
                    }
                    None => {
                        finish.ended.get_or_insert(StreamEnd::Eof);
                        None
                    }
                }
            },
        ));
        push_log(
            state,
            request_id,
            model,
            Some(selection.backend.as_str().to_string()),
            Some(selection.account_id.clone()),
            Some(account.label.clone()),
            sticky.unwrap_or("none"),
            status_code.as_u16(),
            started.elapsed().as_millis() as u64,
        );
        let mut resp = Response::builder()
            .status(status_code)
            .body(body_stream)
            .expect("valid stream response");
        resp.headers_mut()
            .insert(http::header::CONTENT_TYPE, content_type);
        Attempt::Respond(resp)
    }
}

/// @cc [owner:ghuntley,label:proxy] response-transform-before-tap
/// A backend's response transform MUST apply to every byte of a 2xx body before the usage tap, the
/// pre-output hold, an overload replay and the client see it, and an upstream transport error
/// MUST end the transformed stream after the bytes already emitted, without a `finish` flush.
fn transformed<S>(
    inner: S,
    transform: Box<dyn crate::provider::BodyTransform>,
) -> impl futures::Stream<Item = reqwest::Result<axum::body::Bytes>> + Send + 'static
where
    S: futures::Stream<Item = reqwest::Result<axum::body::Bytes>> + Send + Unpin + 'static,
{
    futures::stream::unfold(
        Some((inner, transform)),
        |state| async move {
            let (mut inner, mut transform) = state?;
            loop {
                match inner.next().await {
                    Some(Ok(chunk)) => {
                        let out = transform.push(&chunk);
                        if !out.is_empty() {
                            return Some((
                                Ok(axum::body::Bytes::from(out)),
                                Some((inner, transform)),
                            ));
                        }
                    }
                    Some(Err(error)) => return Some((Err(error), None)),
                    None => {
                        let out = transform.finish();
                        if out.is_empty() {
                            return None;
                        }
                        return Some((Ok(axum::body::Bytes::from(out)), None));
                    }
                }
            }
        },
    )
}

/// @cc [owner:ghuntley,label:proxy] pre-output-hold-bounded
/// `hold_until_output` MUST buffer upstream chunks (fed to the tap, in order) only until the tap
/// sees model output or a terminal event, the stream ends or errors, `PRE_OUTPUT_HOLD` elapses,
/// or `PRE_OUTPUT_HOLD_BYTES` are buffered, whichever comes first. It MUST NOT drop or reorder a
/// chunk, and a stream end observed while holding MUST be recorded in `finish.ended`.
async fn hold_until_output<S>(
    stream: &mut S,
    finish: &mut UsageFinish,
    held: &mut VecDeque<axum::body::Bytes>,
) where
    S: futures::Stream<Item = reqwest::Result<axum::body::Bytes>> + Unpin,
{
    let deadline = tokio::time::Instant::now() + PRE_OUTPUT_HOLD;
    let mut bytes = 0usize;
    while !finish.tap.decided() && bytes < PRE_OUTPUT_HOLD_BYTES {
        match tokio::time::timeout_at(deadline, stream.next()).await {
            Ok(Some(Ok(chunk))) => {
                finish.tap.feed(&chunk);
                bytes += chunk.len();
                held.push_back(chunk);
            }
            Ok(Some(Err(_))) => {
                finish.ended = Some(StreamEnd::UpstreamError);
                return;
            }
            Ok(None) => {
                finish.ended = Some(StreamEnd::Eof);
                return;
            }
            Err(_) => return,
        }
    }
}

/// When each account last sent a request upstream, for `Backend::admission` pacing.
fn last_dispatches() -> &'static Mutex<std::collections::HashMap<String, i64>> {
    static LAST: std::sync::OnceLock<Mutex<std::collections::HashMap<String, i64>>> =
        std::sync::OnceLock::new();
    LAST.get_or_init(Default::default)
}

enum Admit {
    Admitted,
    /// The account stopped being eligible while the request waited (refused, cooling for the
    /// model, or the backend closed its surface): the request moves on without a slot.
    Ineligible,
    TimedOut,
}

/// Whether the account can still take this request: Healthy, not cooling for the model, and
/// admitted by its backend (for example, a breaker that has not tripped).
fn still_eligible(
    state: &Arc<AppState>,
    backend: &dyn crate::provider::Backend,
    account_id: &str,
    model: &str,
) -> bool {
    if !backend.accepts_client(&HeaderMap::new(), &Value::Null) {
        return false;
    }
    let now = now_ms();
    let pool = state.pool.lock().unwrap();
    pool.account(account_id)
        .is_some_and(|a| a.status == AccountStatus::Healthy)
        && !pool
            .model_cooling_until(account_id, model)
            .is_some_and(|until| until > now)
}

/// @cc [owner:ghuntley,label:proxy] admission-hard-limit
/// `admit` MUST acquire the account's in-flight slot only while it holds fewer than
/// `max_inflight` requests, checking and acquiring under the pool lock so two requests never
/// both take the last slot. Before every grant, the first included, it MUST confirm the account
/// is still eligible (`still_eligible`), else return `Ineligible` without a slot, and MUST
/// return `TimedOut` without a slot once `deadline` has passed, judged by the time read while
/// holding the lock. No lock is held across an await.
async fn admit(
    state: &Arc<AppState>,
    backend: &dyn crate::provider::Backend,
    account_id: &str,
    model: &str,
    admission: crate::provider::Admission,
    deadline: i64,
) -> Admit {
    loop {
        if !still_eligible(state, backend, account_id, model) {
            return Admit::Ineligible;
        }
        {
            let mut pool = state.pool.lock().unwrap();
            if now_ms() > deadline {
                return Admit::TimedOut;
            }
            let inflight = pool.accounts.get(account_id).map(|a| a.inflight).unwrap_or(0);
            if inflight < admission.max_inflight.max(1) {
                pool.acquire(account_id);
                return Admit::Admitted;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// @cc [owner:ghuntley,label:proxy] admission-dispatch-spacing
/// `pace_dispatch` MUST grant a send only when the account is still eligible and at least
/// `min_interval_ms` have passed since its last granted send, checking eligibility first and
/// then, under the pacing lock, the deadline and the spacing, and recording the grant time under
/// that lock, so two requests never send within one interval however late a task wakes. The
/// caller sends right after the grant with no blocking step between. It reserves nothing
/// ahead, so a cancelled wait leaves no trace, MUST NOT hold a lock while it sleeps, and MUST
/// return `TimedOut` once `deadline` has passed and `Ineligible` once the account is not.
async fn pace_dispatch(
    state: &Arc<AppState>,
    backend: &dyn crate::provider::Backend,
    account_id: &str,
    model: &str,
    min_interval_ms: i64,
    deadline: i64,
) -> Admit {
    loop {
        if !still_eligible(state, backend, account_id, model) {
            return Admit::Ineligible;
        }
        let wait_ms = {
            let mut last = last_dispatches().lock().unwrap();
            let now = now_ms();
            if now > deadline {
                return Admit::TimedOut;
            }
            let previous = last.get(account_id).copied().unwrap_or(i64::MIN / 2);
            let since = now.saturating_sub(previous);
            if since >= min_interval_ms.max(0) {
                last.insert(account_id.to_string(), now);
                // Entries older than a minute can no longer delay anyone.
                last.retain(|_, at| now.saturating_sub(*at) < 60_000.max(min_interval_ms));
                return Admit::Admitted;
            }
            min_interval_ms - since
        };
        tokio::time::sleep(std::time::Duration::from_millis(wait_ms.clamp(1, 1_000) as u64)).await;
    }
}

fn account_label(state: &AppState, account_id: &str) -> Option<String> {
    state
        .pool
        .lock()
        .unwrap()
        .account(account_id)
        .map(|a| a.label.clone())
}

/// Records what the backend observed about an upstream response, and cools the account when the
/// upstream reports a window it cannot serve.
fn observe_response(
    state: &Arc<AppState>,
    backend: &dyn crate::provider::Backend,
    account: &crate::models::Account,
    account_id: &str,
    headers: &HeaderMap,
) {
    let now = now_ms();
    if let Some(observation) = backend.observe_response(account, headers, now) {
        state
            .observations
            .lock()
            .unwrap()
            .insert(account_id.to_string(), observation);
    }
    let Some(until) = backend.exhausted_until_ms(headers) else {
        return;
    };
    if until <= now {
        return;
    }
    let mut core = state.pool.lock().unwrap();
    let Some(current) = core.account(account_id) else {
        return;
    };
    let Some(deadline) =
        crate::resets::blocked_cooling_deadline(current.status, current.reset_at, until)
    else {
        return;
    };
    core.set_status(account_id, AccountStatus::Cooling, deadline);
    state
        .store
        .update_account_status(account_id, AccountStatus::Cooling, deadline);
    drop(core);
    logging::log_account_state(
        account_id,
        Some(&account.label),
        "cooling",
        &format!("upstream window exhausted until {until}"),
    );
}

/// Reloads one account from the store into the pool, keeping its in-flight count. The store is
/// read under the pool lock, which every status writer holds while it persists, so a refusal
/// saved meanwhile cannot be replaced by an older snapshot.
fn sync_account_from_store(state: &Arc<AppState>, account_id: &str) {
    let mut pool = state.pool.lock().unwrap();
    if let Some(account) = state.store.get_account(account_id) {
        pool.sync_account(account);
    }
}

/// Takes an account out of rotation after its token could not be refreshed: `auth_error` when the
/// issuer rejected the credential, otherwise a short cooldown that the housekeeping tick lifts.
fn report_refresh_failure(
    state: &Arc<AppState>,
    account_id: &str,
    label: Option<&str>,
    error: &crate::tokens::TokenError,
) {
    let outcome = crate::tokens::refresh_failure_outcome(error, now_ms());
    let (state_name, detail) = match &outcome {
        Outcome::QuotaExhausted { until_ms } => (
            "refresh_backoff",
            format!("{error}; retrying after {until_ms}"),
        ),
        _ => ("auth_error", error.to_string()),
    };
    report_outcome(state, account_id, outcome);
    logging::log_account_state(account_id, label, state_name, &detail);
}

/// @cc [owner:ghuntley,label:proxy] status-persisted-under-pool-lock
/// `report_outcome` MUST apply an outcome to the pool and persist the resulting status while
/// holding the pool lock, so status writes reach the store in the order the pool made them and a
/// later refusal is never overwritten by an earlier attempt's result.
fn report_outcome(state: &Arc<AppState>, account_id: &str, outcome: Outcome) {
    let mut pool = state.pool.lock().unwrap();
    if let Some(new_status) = pool.report(account_id, outcome) {
        let reset_at = pool.account(account_id).map(|a| a.reset_at).unwrap_or(0);
        state
            .store
            .update_account_status(account_id, new_status, reset_at);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_log(
    state: &Arc<AppState>,
    request_id: &str,
    model: &str,
    backend: Option<String>,
    account: Option<String>,
    label: Option<String>,
    sticky: &str,
    status: u16,
    duration_ms: u64,
) {
    let mut logs = state.logs.lock().unwrap();
    logs.push_back(RequestLogEntry {
        ts: now_ms(),
        request_id: request_id.to_string(),
        model: model.to_string(),
        backend,
        account,
        label,
        sticky: sticky.to_string(),
        status,
        duration_ms,
        stream_outcome: None,
        error_code: None,
    });
    while logs.len() > LOG_BUFFER {
        logs.pop_front();
    }
}

pub async fn models(State(state): State<Arc<AppState>>) -> Response {
    let mut merged: std::collections::BTreeMap<String, Value> = Default::default();
    for backend in BackendId::all() {
        for m in state.store.catalog(backend) {
            let entry = serde_json::json!({
                "id": m.id,
                "object": "model",
                "name": m.name,
                "context_window": m.context,
                "max_input_tokens": m.input,
                "max_output_tokens": m.output,
                "owned_by": format!("underclass-{}", backend.as_str()),
            });
            merged
                .entry(m.id)
                .and_modify(|existing| {
                    if m.context > existing["context_window"].as_i64().unwrap_or(0) {
                        *existing = entry.clone();
                    }
                })
                .or_insert(entry);
        }
    }
    let data: Vec<Value> = merged.into_values().collect();
    axum::Json(serde_json::json!({ "object": "list", "data": data })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pacing_state() -> Arc<AppState> {
        let store = Arc::new(Store::in_memory().unwrap());
        let mut account = crate::flows::new_account(BackendId::Antigravity, "pace".into());
        account.id = "acct-pace".into();
        store.upsert_account(&account);
        let pool = PoolCore::new(&store, Default::default());
        let client = reqwest::Client::new();
        Arc::new(AppState {
            store: store.clone(),
            pool: Arc::new(Mutex::new(pool)),
            tokens: Arc::new(TokenManager::new(store, client.clone())),
            backends: Arc::new(Default::default()),
            client: client.clone(),
            logs: Default::default(),
            flows: Default::default(),
            proxy_key: None,
            ui_token: String::new(),
            resets: Arc::new(crate::resets::ResetManager::new(client, String::new(), false)),
            stream_usage_unsupported: Default::default(),
            observations: Default::default(),
            stats_retention_days: 1,
        })
    }

    struct Open;
    impl crate::provider::Backend for Open {
        fn id(&self) -> BackendId {
            BackendId::Antigravity
        }
        fn surfaces(&self) -> &'static [Surface] {
            &[Surface::Gemini]
        }
        fn default_cooldown_ms(&self) -> i64 {
            0
        }
        fn rewrite_url(&self, path: &str, _: &crate::models::Account) -> String {
            path.into()
        }
        fn inject_headers(
            &self,
            _: &crate::models::Account,
            _: &str,
            _: Option<&str>,
            _: &Value,
            _: &HeaderMap,
            _: &mut HeaderMap,
        ) {
        }
    }

    #[tokio::test]
    async fn pacing_spaces_sends_and_honours_one_deadline() {
        let state = pacing_state();
        let far = now_ms() + 60_000;
        assert!(matches!(
            pace_dispatch(&state, &Open, "acct-pace", "m", 10_000, far).await,
            Admit::Admitted
        ));
        // The next send would have to wait 10 s, but the deadline is 200 ms away.
        let soon = now_ms() + 200;
        let started = std::time::Instant::now();
        assert!(matches!(
            pace_dispatch(&state, &Open, "acct-pace", "m", 10_000, soon).await,
            Admit::TimedOut
        ));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        // An expired deadline grants nothing, not even on the first check.
        assert!(matches!(
            admit(
                &state,
                &Open,
                "acct-pace",
                "m",
                crate::provider::Admission { max_inflight: 2, min_interval_ms: 0, max_wait_ms: 0 },
                now_ms() - 1,
            )
            .await,
            Admit::TimedOut
        ));
        // A refused account is never granted.
        state
            .pool
            .lock()
            .unwrap()
            .set_status("acct-pace", AccountStatus::AuthError, 0);
        assert!(matches!(
            pace_dispatch(&state, &Open, "acct-pace", "m", 0, far).await,
            Admit::Ineligible
        ));
    }

    #[test]
    fn sticky_key_from_body_cache_key() {
        let body = json!({"model": "gpt-5.5", "prompt_cache_key": "sess-1"});
        assert_eq!(extract_sticky_key(&body, None).as_deref(), Some("sess-1"));
    }

    #[test]
    fn sticky_key_camel_case_fallback() {
        let body = json!({"model": "gpt-5.5", "promptCacheKey": "sess-2"});
        assert_eq!(extract_sticky_key(&body, None).as_deref(), Some("sess-2"));
    }

    #[test]
    fn sticky_key_falls_back_to_session_header() {
        let body = json!({"model": "gpt-5.5"});
        assert_eq!(
            extract_sticky_key(&body, Some("sess-3")).as_deref(),
            Some("sess-3")
        );
    }

    #[test]
    fn sticky_key_none_when_absent() {
        let body = json!({"model": "gpt-5.5"});
        assert!(extract_sticky_key(&body, None).is_none());
        let empty = json!({"prompt_cache_key": ""});
        assert!(extract_sticky_key(&empty, None).is_none());
    }

    #[test]
    fn stream_request_overrides_incorrect_json_content_type() {
        let body = json!({"stream": true});
        assert!(usage_is_stream(&body, b"application/json"));
        assert!(usage_is_stream(
            &json!({}),
            b"text/event-stream; charset=utf-8"
        ));
        assert!(!usage_is_stream(&json!({}), b"application/json"));
    }

    fn routing_state() -> Arc<AppState> {
        let state = pacing_state();
        let surfaces = std::collections::HashMap::from([
            (BackendId::Codex, vec![Surface::OpenAI]),
            (BackendId::Copilot, vec![Surface::OpenAI]),
            (BackendId::OpenCode, vec![Surface::OpenAI]),
            (BackendId::Claude, vec![Surface::Anthropic]),
            (BackendId::Antigravity, vec![Surface::Gemini]),
        ]);
        let mut pool = PoolCore::new(&state.store, surfaces);
        pool.set_catalog(
            BackendId::Codex,
            vec!["gpt-6-astra".into(), "gpt-6.1-sol".into()],
        );
        pool.set_catalog(
            BackendId::Copilot,
            vec!["claude-copilot".into(), "shared-model".into()],
        );
        pool.set_catalog(BackendId::OpenCode, vec!["glm-5.3-flash".into()]);
        pool.set_catalog(
            BackendId::Claude,
            vec![
                "claude-opus-5-5".into(),
                "anthropic-alias".into(),
                "shared-model".into(),
            ],
        );
        pool.set_catalog(
            BackendId::Antigravity,
            vec!["gemini-4-neon-high".into(), "custom-neon".into()],
        );
        *state.pool.lock().unwrap() = pool;
        state
    }

    #[test]
    fn surface_guard_rejects_cross_surface_and_empty_models() {
        let state = routing_state();
        for model in [
            "claude-fable-5-2",
            "claude-opus-5-5",
            "claude",
            "anthropic/claude-fable-5-2",
        ] {
            let (status, message, err_type) =
                surface_request_error(&state, Surface::OpenAI, "/responses", model)
                    .expect("expected OpenAI surface to reject Claude model");
            assert_eq!(status, StatusCode::NOT_FOUND, "{model}");
            assert_eq!(err_type, "model_not_found", "{model}");
            assert!(message.contains("/v1/messages"), "{model}: {message}");
        }
        for model in [
            "gemini-4-neon-high",
            "gemini-4-neon",
            "gemini",
            "google/gemini-4-neon-high",
        ] {
            let (status, message, err_type) =
                surface_request_error(&state, Surface::OpenAI, "/chat/completions", model)
                    .expect("expected OpenAI surface to reject Gemini model");
            assert_eq!(status, StatusCode::NOT_FOUND, "{model}");
            assert_eq!(err_type, "model_not_found", "{model}");
            assert!(message.contains("/v1beta/models/"), "{model}: {message}");
        }
        for model in ["anthropic-alias", "custom-neon"] {
            let (status, message, err_type) =
                surface_request_error(&state, Surface::OpenAI, "/responses", model)
                    .expect("expected OpenAI surface to reject catalog-only other-surface model");
            assert_eq!(status, StatusCode::NOT_FOUND, "{model}");
            assert_eq!(err_type, "model_not_found", "{model}");
            assert!(
                message.contains("not served on the OpenAI surface"),
                "{model}: {message}"
            );
        }
        for model in [
            "gpt-6-astra",
            "gpt-6.1-sol",
            "gpt-6.2-unknown",
            "glm-5.3-flash",
            "o3",
            "claude-copilot",
            "shared-model",
        ] {
            assert!(
                surface_request_error(&state, Surface::OpenAI, "/responses", model).is_none(),
                "expected OpenAI surface to allow {model}"
            );
        }

        for model in [
            "gpt-6-astra",
            "gemini-4-neon-high",
            "custom-neon",
            "glm-5.3-flash",
        ] {
            let (status, message, err_type) =
                surface_request_error(&state, Surface::Anthropic, "/messages", model)
                    .expect("expected Anthropic surface to reject non-Claude model");
            assert_eq!(status, StatusCode::NOT_FOUND, "{model}");
            assert_eq!(err_type, "model_not_found", "{model}");
            assert!(message.contains("claude-*"), "{model}: {message}");
        }
        for model in ["claude", "claude-", "anthropic/claude-fable-5-2"] {
            let (status, message, err_type) =
                surface_request_error(&state, Surface::Anthropic, "/messages", model)
                    .expect("expected Anthropic surface to reject malformed Claude model");
            assert_eq!(status, StatusCode::NOT_FOUND, "{model}");
            assert_eq!(err_type, "model_not_found", "{model}");
            assert!(
                message.contains("bare claude-* ids"),
                "must not redirect malformed Claude id to OpenAI: {message}"
            );
        }
        for model in ["claude-fable-5-2", "claude-opus-5-5"] {
            assert!(
                surface_request_error(&state, Surface::Anthropic, "/messages", model).is_none(),
                "expected Anthropic surface to allow {model}"
            );
        }

        for surface in [Surface::OpenAI, Surface::Anthropic] {
            let (status, _, err_type) = surface_request_error(&state, surface, "/responses", "")
                .expect("expected empty model rejection");
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(err_type, "invalid_request_error");
        }

        let (status, _, err_type) = surface_request_error(
            &state,
            Surface::Gemini,
            "/v1beta/models/gemini-4-neon-high:countTokens",
            "gemini-4-neon-high",
        )
        .unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(err_type, "not_found");

        let (status, _, err_type) = surface_request_error(
            &state,
            Surface::Gemini,
            "/v1beta/models/gpt-6-astra:generateContent",
            "gpt-6-astra",
        )
        .unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(err_type, "model_not_found");

        assert_eq!(bound_log_field("claude-fable-5-2", 128), "claude-fable-5-2");
        assert_eq!(bound_log_field("aa\u{00e9}bb", 3), "aa");
    }
}
