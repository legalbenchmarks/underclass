use crate::models::{AccountStatus, BackendId, RequestLogEntry, now_ms};
use crate::proxy::AppState;
use crate::store::UsageQuery;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::Datelike;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

pub const UI_HTML: &str = include_str!("ui.html");

pub async fn index() -> impl IntoResponse {
    (
        [(http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
        UI_HTML,
    )
}

/// @cc [owner:ghuntley,label:security] admin-token-gate
/// Every `/admin/api/*` route MUST be rejected with 401 unless the `Authorization` header carries
/// exactly `Bearer <ui_token>`; the HTML page at `/` MUST stay reachable without a token so the
/// token can be entered in the UI.
pub async fn require_ui_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let provided = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if provided != state.ui_token {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    next.run(req).await
}

fn account_view(state: &AppState, account: &crate::models::Account) -> serde_json::Value {
    let pool = state.pool.lock().unwrap();
    let inflight = pool
        .accounts
        .get(&account.id)
        .map(|s| s.inflight)
        .unwrap_or(0);
    let binding_count = pool
        .bindings()
        .iter()
        .filter(|b| b.account_id == account.id)
        .count();
    drop(pool);
    json!({
        "id": account.id,
        "backend": account.backend.as_str(),
        "plan": account.plan_label(),
        "label": account.label,
        "status": account.status,
        "reset_at": account.reset_at,
        "cooling_remaining_ms": (account.reset_at - now_ms()).max(0),
        "inflight": inflight,
        "sticky_sessions": binding_count,
        "account_id": account.account_id,
        "enterprise_url": account.enterprise_url,
        "created_at": account.created_at,
        "usage": state.resets.snapshot(&account.id),
        "observation": state.observations.lock().unwrap().get(&account.id).cloned(),
    })
}

pub async fn state(State(state): State<Arc<AppState>>) -> Response {
    let accounts: Vec<serde_json::Value> = state
        .store
        .list_accounts()
        .iter()
        .map(|a| account_view(&state, a))
        .collect();
    let requests: Vec<RequestLogEntry> = state.logs.lock().unwrap().iter().rev().cloned().collect();
    let catalog: serde_json::Map<String, serde_json::Value> = BackendId::all()
        .iter()
        .map(|b| (b.as_str().to_string(), json!(state.store.catalog(*b))))
        .collect();
    Json(json!({
        "accounts": accounts,
        "requests": requests,
        "catalog": catalog,
        "now_ms": now_ms(),
    }))
    .into_response()
}

fn usage_query(mut query: UsageQuery) -> Result<UsageQuery, Response> {
    if query.from_ms.is_none() && query.to_ms.is_none() {
        let now = chrono::Utc::now();
        let start = now
            .date_naive()
            .with_day(1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc()
            .timestamp_millis();
        query.from_ms = Some(start);
    }
    if query
        .from_ms
        .zip(query.to_ms)
        .is_some_and(|(from, to)| from >= to)
    {
        return Err((StatusCode::BAD_REQUEST, "from_ms must precede to_ms").into_response());
    }
    if query
        .group_by
        .as_deref()
        .unwrap_or("")
        .split(',')
        .any(|part| !part.is_empty() && !matches!(part, "model" | "account_id" | "cache_key"))
    {
        return Err((StatusCode::BAD_REQUEST, "invalid group_by").into_response());
    }
    if query.cache_key.is_some() && query.missing_key == Some(true) {
        return Err((
            StatusCode::BAD_REQUEST,
            "cache_key conflicts with missing_key",
        )
            .into_response());
    }
    Ok(query)
}

/// @cc [owner:ghuntley,label:security] usage-admin-query
/// Usage summaries MUST be available only under the admin token gate and MUST report unknown
/// requests separately from measured input and output totals.
pub async fn usage_summary(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UsageQuery>,
) -> Response {
    let query = match usage_query(query) {
        Ok(query) => query,
        Err(response) => return response,
    };
    match state.store.usage_summary(&query) {
        Ok(groups) => {
            let total_query = UsageQuery {
                group_by: None,
                ..query.clone()
            };
            match state.store.usage_summary(&total_query) {
                Ok(totals) => Json(json!({"groups": groups, "totals": totals.first(), "from_ms": query.from_ms, "to_ms": query.to_ms})).into_response(),
                Err(error) => { tracing::error!(error = %error, "usage.query_failed"); (StatusCode::INTERNAL_SERVER_ERROR, "usage query failed").into_response() }
            }
        }
        Err(error) => {
            tracing::error!(error = %error, "usage.query_failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "usage query failed").into_response()
        }
    }
}

pub async fn usage_requests(
    State(state): State<Arc<AppState>>,
    Query(query): Query<UsageQuery>,
) -> Response {
    let query = match usage_query(query) {
        Ok(query) => query,
        Err(response) => return response,
    };
    match state.store.usage_records(&query) {
        Ok(requests) => {
            Json(json!({"requests": requests, "from_ms": query.from_ms, "to_ms": query.to_ms}))
                .into_response()
        }
        Err(error) => {
            tracing::error!(error = %error, "usage.query_failed");
            (StatusCode::INTERNAL_SERVER_ERROR, "usage query failed").into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct StartFlowBody {
    pub backend: String,
    #[serde(default)]
    pub enterprise_url: Option<String>,
}

pub async fn start_flow(
    State(state): State<Arc<AppState>>,
    body: Option<Json<StartFlowBody>>,
) -> Response {
    let Some(Json(body)) = body else {
        return (StatusCode::BAD_REQUEST, "missing body").into_response();
    };
    let Some(backend) = BackendId::parse(&body.backend) else {
        return (StatusCode::BAD_REQUEST, "unknown backend").into_response();
    };
    let result = match backend {
        BackendId::Codex => crate::codex::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            None,
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Copilot => crate::copilot::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            None,
            body.enterprise_url.clone(),
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Claude => crate::claude::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            None,
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Antigravity => crate::antigravity::start_flow(state.flows.clone(), None)
            .await
            .map_err(|e| e.to_string()),
        BackendId::OpenCode => {
            return (
                StatusCode::BAD_REQUEST,
                "OpenCode Go accounts are added with an API key: POST /admin/api/accounts/api-key",
            )
                .into_response();
        }
    };
    match result {
        Ok(flow_id) => {
            let flow = state.flows.get(&flow_id);
            Json(json!({ "flow_id": flow_id, "flow": flow })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            format!("failed to start device flow: {e}"),
        )
            .into_response(),
    }
}

pub async fn flow_status(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state.flows.get(&id) {
        Some(flow) => Json(json!({ "flow_id": id, "flow": flow })).into_response(),
        None => (StatusCode::NOT_FOUND, "unknown flow").into_response(),
    }
}

#[derive(Deserialize)]
pub struct FlowCodeBody {
    pub code: String,
}

/// @cc [owner:ghuntley,label:security] claude-flow-code-never-echoed
/// `submit_flow_code` MUST exchange the pasted authorization code for tokens and MUST NOT echo
/// the code, the state, or any token back to the caller.
pub async fn submit_flow_code(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<FlowCodeBody>,
) -> Response {
    let backend = state.flows.get(&id).map(|flow| flow.backend);
    let result = match backend {
        Some(BackendId::Antigravity) => {
            match crate::antigravity::submit_code(
                state.client.clone(),
                state.store.clone(),
                state.flows.clone(),
                &id,
                &body.code,
            )
            .await
            {
                // Read the new account's models now: this merges and publishes the catalog
                // under its lock and stores the quota view; a refusal marks the account.
                Ok(account_id) => match crate::antigravity::refresh_quota(&state, &account_id).await {
                    Err(crate::antigravity::RefreshError::Refused) => Err(
                        "Google refused this account (403); it is added but out of the pool".to_string(),
                    ),
                    _ => Ok(account_id),
                },
                Err(e) => Err(e.to_string()),
            }
        }
        _ => crate::claude::submit_code(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            &id,
            &body.code,
        )
        .await
        .map_err(|e| e.to_string()),
    };
    match result {
        Ok(account_id) => {
            Json(json!({ "account_id": account_id, "status": "authorized" })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "flow_failed", "message": e })),
        )
            .into_response(),
    }
}

/// Reads one Antigravity account's model list and quota now, for the admin UI's refresh button.
pub async fn refresh_quota(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    use crate::antigravity::RefreshError;
    match crate::antigravity::refresh_quota(&state, &id).await {
        Ok(models) => Json(json!({ "status": "refreshed", "models": models })).into_response(),
        Err(RefreshError::TooSoon(ms)) => (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too_soon", "retry_after_ms": ms,
                "message": format!("this account was read less than a minute ago; try again in {}s", (ms + 999) / 1000) })),
        )
            .into_response(),
        Err(RefreshError::Paused) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "paused", "message": "the Antigravity breaker has tripped; restart the server after checking the log" })),
        )
            .into_response(),
        Err(RefreshError::NotEligible) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "not_eligible", "message": "only healthy or cooling Antigravity accounts are read" })),
        )
            .into_response(),
        Err(RefreshError::Refused) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "refused", "message": "Google refused this account (403); it is out of the pool" })),
        )
            .into_response(),
        Err(RefreshError::Failed(message)) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": "failed", "message": message })),
        )
            .into_response(),
    }
}

pub async fn delete_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    state.store.delete_account(&id);
    state.pool.lock().unwrap().remove_account(&id);
    StatusCode::NO_CONTENT.into_response()
}

pub async fn disable_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    set_status(&state, &id, AccountStatus::Disabled, 0)
}

/// @cc [owner:ghuntley,label:pool] enable-clears-recoverable-status
/// `enable_account` MUST return 404 for an unknown account id. For a `Disabled` or `AuthError`
/// account it MUST set the status to `Healthy` and clear `reset_at` to 0, so an operator can
/// recover an account that `PoolCore::select` would otherwise never return. For a `Cooling`
/// account it MUST preserve both the `Cooling` status and its existing `reset_at` deadline, since
/// that deadline originates from upstream quota rather than an operator action. For an already
/// `Healthy` account it MUST leave the status `Healthy` and clear `reset_at` to 0.
pub async fn enable_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let Some(account) = state.store.get_account(&id) else {
        return (StatusCode::NOT_FOUND, "unknown account").into_response();
    };
    let (next, reset_at) = match account.status {
        AccountStatus::Cooling => (AccountStatus::Cooling, account.reset_at),
        AccountStatus::Disabled | AccountStatus::AuthError => (AccountStatus::Healthy, 0),
        AccountStatus::Healthy => (AccountStatus::Healthy, 0),
    };
    set_status(&state, &id, next, reset_at)
}

pub async fn relogin_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Response {
    let Some(account) = state.store.get_account(&id) else {
        return (StatusCode::NOT_FOUND, "unknown account").into_response();
    };
    let result = match account.backend {
        BackendId::Codex => crate::codex::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            Some(id.clone()),
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Copilot => crate::copilot::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            Some(id.clone()),
            account.enterprise_url.clone(),
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Claude => crate::claude::start_flow(
            state.client.clone(),
            state.store.clone(),
            state.flows.clone(),
            Some(id.clone()),
        )
        .await
        .map_err(|e| e.to_string()),
        BackendId::Antigravity => {
            crate::antigravity::start_flow(state.flows.clone(), Some(id.clone()))
                .await
                .map_err(|e| e.to_string())
        }
        BackendId::OpenCode => {
            return (
                StatusCode::BAD_REQUEST,
                "re-login an OpenCode Go account by replacing its key: POST /admin/api/accounts/api-key with replace_account",
            )
                .into_response();
        }
    };
    match result {
        Ok(flow_id) => {
            let flow = state.flows.get(&flow_id);
            Json(json!({ "flow_id": flow_id, "flow": flow })).into_response()
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            format!("failed to start flow: {e}"),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
pub struct ApiKeyBody {
    pub backend: String,
    #[serde(default)]
    pub label: Option<String>,
    pub key: String,
    /// Replace this account's key (re-login) instead of adding an account.
    #[serde(default)]
    pub replace_account: Option<String>,
}

fn key_error(status: StatusCode, error: &str, message: &str) -> Response {
    (status, Json(json!({ "error": error, "message": message }))).into_response()
}

/// @cc [owner:ghuntley,label:security] api-key-onboarding
/// `add_api_key` MUST accept only backends onboarded by API key (OpenCode), MUST validate the key
/// against the upstream usage API before storing it (401/403 → 400 `key_rejected`, other failures
/// → 502), MUST reject with 409 a key that another account of the backend already holds, and MUST
/// never echo the key in a response or log. With `replace_account` it MUST replace that account's
/// key and return it to Healthy; otherwise it MUST create an account labeled as given.
/// Serializes API-key adds, so two concurrent requests cannot both pass the duplicate check.
static API_KEY_ADD: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn add_api_key(
    State(state): State<Arc<AppState>>,
    body: Option<Json<ApiKeyBody>>,
) -> Response {
    let _serialized = API_KEY_ADD.lock().await;
    let Some(Json(body)) = body else {
        return key_error(StatusCode::BAD_REQUEST, "bad_request", "missing body");
    };
    if BackendId::parse(&body.backend) != Some(BackendId::OpenCode) {
        return key_error(
            StatusCode::BAD_REQUEST,
            "unsupported_backend",
            "only OpenCode Go accounts are added with an API key",
        );
    }
    let key = body.key.trim().to_string();
    if key.is_empty() || http::HeaderValue::from_str(&format!("Bearer {key}")).is_err() {
        return key_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "the key is empty or malformed",
        );
    }
    let label = body
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string);
    let replacing = match &body.replace_account {
        Some(id) => match state.store.get_account(id) {
            Some(account) if account.backend == BackendId::OpenCode => Some(account),
            Some(_) => {
                return key_error(
                    StatusCode::BAD_REQUEST,
                    "unsupported_backend",
                    "that account is not an OpenCode Go account",
                );
            }
            None => return key_error(StatusCode::NOT_FOUND, "unknown_account", "unknown account"),
        },
        None => None,
    };
    if replacing.is_none() && label.is_none() {
        return key_error(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "a label is required",
        );
    }
    let duplicate = state.store.list_accounts().into_iter().any(|a| {
        a.backend == BackendId::OpenCode
            && a.refresh_token.as_deref() == Some(key.as_str())
            && replacing.as_ref().is_none_or(|r| r.id != a.id)
    });
    if duplicate {
        return key_error(
            StatusCode::CONFLICT,
            "duplicate_key",
            "another account already holds this key",
        );
    }
    let snapshot = match crate::opencode::fetch_usage(&state.client, &key).await {
        Ok(snapshot) => snapshot,
        Err(e) if e.rejected_key() => {
            return key_error(
                StatusCode::BAD_REQUEST,
                "key_rejected",
                "OpenCode rejected the key",
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "opencode.key_validation_failed");
            return key_error(
                StatusCode::BAD_GATEWAY,
                "upstream_error",
                &format!("could not validate the key: {e}"),
            );
        }
    };
    let account = match replacing {
        Some(stale) => {
            // Re-read after the validation call: the account may have changed meanwhile.
            let Some(mut account) = state.store.get_account(&stale.id) else {
                return key_error(StatusCode::NOT_FOUND, "unknown_account", "unknown account");
            };
            account.refresh_token = Some(key.clone());
            // A new key heals a credential failure or a spent quota; an operator's disable
            // (or the free-plan gate) stays.
            if matches!(
                account.status,
                AccountStatus::AuthError | AccountStatus::Cooling
            ) {
                account.status = AccountStatus::Healthy;
                account.reset_at = 0;
            }
            if let Some(label) = label {
                account.label = label;
            }
            account.updated_at = now_ms();
            account
        }
        None => {
            let mut account =
                crate::flows::new_account(BackendId::OpenCode, label.unwrap_or_default());
            account.refresh_token = Some(key.clone());
            account
        }
    };
    let mut account = account;
    // The validated usage already says whether the key is spent: cool it now rather than
    // serving 429s until the next poll.
    if let Some((status, until)) = snapshot.cooling_transition(&account, now_ms()) {
        account.status = status;
        account.reset_at = until;
    }
    state.store.upsert_account(&account);
    {
        let mut pool = state.pool.lock().unwrap();
        pool.sync_account(account.clone());
        pool.set_weekly_renewal(&account.id, snapshot.weekly.resets_at_ms);
    }
    state.observations.lock().unwrap().insert(
        account.id.clone(),
        crate::opencode::usage_view(&snapshot, account.plan.as_deref()),
    );
    let models = match crate::opencode::refresh_catalog(
        &state.client,
        &state.store,
        &state.pool,
        &key,
    )
    .await
    {
        Ok(count) => count.unwrap_or(0),
        Err(e) => {
            tracing::warn!(error = %e, "opencode.catalog_refresh_failed");
            0
        }
    };
    crate::logging::log_account_state(&account.id, Some(&account.label), "added", "api key stored");
    Json(json!({
        "account_id": account.id,
        "label": account.label,
        "backend": BackendId::OpenCode.as_str(),
        "models": models,
    }))
    .into_response()
}

#[derive(Deserialize, Default)]
pub struct ResetQuery {
    #[serde(default)]
    pub force: bool,
}

/// @cc [owner:ghuntley,label:pool] manual-reset-endpoint-outcomes
/// `reset_account` MUST return 404 for an unknown account id and otherwise delegate to
/// `ResetManager::manual_reset` with the `force` query flag for a ChatGPT/Codex account, or to
/// the Claude Code redemption path for a Claude account. Every non-2xx response MUST carry a
/// JSON body with a stable `error` code and a human `message`; refusals that `force` can override
/// (`not_rate_limited`, `already_redeemed`) and `no_credit` MUST be 409, `not_codex` 400, and
/// upstream failures 502.
pub async fn reset_account(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<ResetQuery>,
) -> Response {
    use crate::resets::ManualResetError;
    let Some(account) = state.store.get_account(&id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown_account", "message": "unknown account" })),
        )
            .into_response();
    };
    if account.backend == BackendId::Claude {
        let token = match state.tokens.access_token(&account).await {
            Ok(token) => token,
            Err(e) => {
                tracing::warn!(error = %e, "claude.reset.token_unavailable");
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(json!({ "error": "upstream_error", "message": "no usable credential" })),
                )
                    .into_response();
            }
        };
        return match crate::claude::manual_reset(
            &state.client,
            &account,
            &token,
            &state.pool,
            &state.store,
            query.force,
        )
        .await
        {
            Ok(outcome) => Json(json!({
                "account_id": account.id,
                "label": account.label,
                "outcome": outcome.outcome,
                "credit_id": outcome.credit_id,
                "status": outcome.status,
                "available_resets": outcome.available_resets,
            }))
            .into_response(),
            Err(error) => (
                StatusCode::CONFLICT,
                Json(json!({ "error": error.code(), "message": error.message() })),
            )
                .into_response(),
        };
    }
    match state
        .resets
        .manual_reset(
            &account,
            &state.tokens,
            &state.pool,
            &state.store,
            query.force,
        )
        .await
    {
        Ok(outcome) => Json(json!({
            "account_id": account.id,
            "label": account.label,
            "outcome": outcome.outcome,
            "credit_id": outcome.credit_id,
            "status": outcome.status,
            "available_resets": outcome.available_resets,
        }))
        .into_response(),
        Err(err) => {
            let status = match err {
                ManualResetError::NotCodex => StatusCode::BAD_REQUEST,
                ManualResetError::NotRateLimited
                | ManualResetError::AlreadyRedeemed
                | ManualResetError::NoCredit => StatusCode::CONFLICT,
                ManualResetError::Upstream(_) => StatusCode::BAD_GATEWAY,
            };
            (
                status,
                Json(json!({ "error": err.code(), "message": err.message() })),
            )
                .into_response()
        }
    }
}

fn set_status(state: &Arc<AppState>, id: &str, status: AccountStatus, reset_at: i64) -> Response {
    if state.store.get_account(id).is_none() {
        return (StatusCode::NOT_FOUND, "unknown account").into_response();
    }
    state.store.update_account_status(id, status, reset_at);
    // An operator decision supersedes any automatic disable, so the plan gate leaves it alone.
    state.store.set_disabled_reason(id, None);
    state.pool.lock().unwrap().set_status(id, status, reset_at);
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Deserialize)]
pub struct CatalogBody {
    pub models: Vec<crate::models::ModelInfo>,
}

pub async fn get_catalog(
    State(state): State<Arc<AppState>>,
    Path(backend): Path<String>,
) -> Response {
    let Some(backend) = BackendId::parse(&backend) else {
        return (StatusCode::NOT_FOUND, "unknown backend").into_response();
    };
    Json(json!({ "backend": backend.as_str(), "models": state.store.catalog(backend) }))
        .into_response()
}

pub async fn put_catalog(
    State(state): State<Arc<AppState>>,
    Path(backend): Path<String>,
    Json(body): Json<CatalogBody>,
) -> Response {
    let Some(backend) = BackendId::parse(&backend) else {
        return (StatusCode::NOT_FOUND, "unknown backend").into_response();
    };
    state.store.set_catalog(backend, &body.models);
    let ids: Vec<String> = body.models.iter().map(|m| m.id.clone()).collect();
    state.pool.lock().unwrap().set_catalog(backend, ids);
    Json(json!({ "backend": backend.as_str(), "models": state.store.catalog(backend) }))
        .into_response()
}

pub async fn client_key(State(state): State<Arc<AppState>>) -> Response {
    Json(json!({ "proxy_key": state.proxy_key })).into_response()
}

pub async fn refresh_copilot_catalog(State(state): State<Arc<AppState>>) -> Response {
    let accounts: Vec<_> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == BackendId::Copilot)
        .collect();
    let mut refreshed = 0usize;
    let mut errors = Vec::new();
    for account in accounts {
        let Some(token) = account.refresh_token.clone() else {
            continue;
        };
        match crate::copilot::fetch_catalog(&state.client, &account, &token).await {
            Ok(models) if !models.is_empty() => {
                state.store.set_catalog(BackendId::Copilot, &models);
                let ids: Vec<String> = models.iter().map(|m| m.id.clone()).collect();
                state
                    .pool
                    .lock()
                    .unwrap()
                    .set_catalog(BackendId::Copilot, ids);
                refreshed += 1;
            }
            Ok(_) => {}
            Err(e) => errors.push(format!("{}: {e}", account.label)),
        }
    }
    Json(json!({ "refreshed_accounts": refreshed, "errors": errors })).into_response()
}
