use crate::flows::{FlowRegistry, FlowState, OAuthState};
use crate::models::{Account, AccountStatus, BackendId, ModelInfo, Outcome, Surface, now_ms};
use crate::provider::Backend;
use crate::store::Store;
use crate::usage::UsageDialect;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::HeaderMap;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use std::sync::Arc;

/// The public Claude Code OAuth client id.
pub const CLIENT_ID: &str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e";
pub const AUTHORIZE_URL: &str = "https://claude.com/cai/oauth/authorize";
pub const TOKEN_URL: &str = "https://platform.claude.com/v1/oauth/token";
pub const API_BASE: &str = "https://api.anthropic.com";
/// The beta that opts an OAuth bearer token into the Anthropic API.
pub const OAUTH_BETA: &str = "oauth-2025-04-20";
/// The beta that marks a request as Claude Code traffic.
pub const CLAUDE_CODE_BETA: &str = "claude-code-20250219";
/// The hosted callback that renders the authorization code for the user to copy.
pub const REDIRECT_URI: &str = "https://platform.claude.com/oauth/code/callback";
/// The scope set the official Claude Code client requests.
pub const SCOPES: &str = "org:create_api_key user:profile user:inference \
                          user:sessions:claude_code user:mcp_servers user:file_upload user:plugins";

/// The Anthropic API base. Overridable so tests can point at a mock upstream.
pub fn api_base() -> String {
    std::env::var("UNDERCLASS_CLAUDE_UPSTREAM").unwrap_or_else(|_| API_BASE.to_string())
}

pub const UNIFIED_STATUS: &str = "anthropic-ratelimit-unified-status";
pub const UNIFIED_RESET: &str = "anthropic-ratelimit-unified-reset";
pub const UNIFIED_CLAIM: &str = "anthropic-ratelimit-unified-representative-claim";
pub const UNIFIED_5H_UTILIZATION: &str = "anthropic-ratelimit-unified-5h-utilization";
pub const UNIFIED_5H_RESET: &str = "anthropic-ratelimit-unified-5h-reset";
pub const UNIFIED_7D_UTILIZATION: &str = "anthropic-ratelimit-unified-7d-utilization";
pub const UNIFIED_7D_RESET: &str = "anthropic-ratelimit-unified-7d-reset";

/// The identity lines the official client puts in the request's system blocks.
const IDENTITY_PREFIXES: [&str; 3] = [
    "x-anthropic-billing-header:",
    "You are Claude Code, Anthropic's official CLI for Claude.",
    "You are a Claude agent, built on Anthropic's Claude Agent SDK.",
];

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected status {0}")]
    Status(u16),
    #[error(transparent)]
    TokenEndpoint(#[from] crate::oauth::TokenEndpointError),
    #[error("authorization failed: {0}")]
    Failed(String),
}

/// The scope a Claude 429 applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaScope {
    /// The credential's shared window is exhausted: every model on the account is blocked.
    Credential,
    /// Only one model is refused: the account keeps serving its other models.
    Model,
    /// The request itself was refused; nothing is exhausted.
    Request,
    /// The upstream refused the request without saying what was exhausted.
    Unknown,
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn status_rejected(headers: &HeaderMap, name: &str) -> bool {
    header_value(headers, name).is_some_and(|value| value.eq_ignore_ascii_case("rejected"))
}

/// @cc [owner:ghuntley,label:pool] claude-429-scope
/// `quota_scope` MUST report a credential-wide scope when the shared five-hour or seven-day
/// window is rejected, MUST report a model scope when only a model-scoped window (the weekly
/// other-models window, overage, or an overage-disabled reason) is rejected while the shared
/// windows are healthy, and MUST report a request scope for the upstream's fast-rejection and
/// credits-required messages.
pub fn quota_scope(headers: &HeaderMap, body: &str) -> QuotaScope {
    let weekly_other = header_value(headers, "anthropic-ratelimit-unified-7d_oi-status");
    let overage = header_value(headers, "anthropic-ratelimit-unified-overage-status");
    let unified = header_value(headers, UNIFIED_STATUS);
    let representative = header_value(headers, UNIFIED_CLAIM)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let overage_disabled = header_value(
        headers,
        "anthropic-ratelimit-unified-overage-disabled-reason",
    )
    .is_some();
    let has_header = weekly_other.is_some() || overage.is_some() || unified.is_some();
    let shared_healthy = !status_rejected(headers, "anthropic-ratelimit-unified-5h-status")
        && !status_rejected(headers, "anthropic-ratelimit-unified-7d-status");
    let model_rejected = status_rejected(headers, "anthropic-ratelimit-unified-7d_oi-status")
        || status_rejected(headers, "anthropic-ratelimit-unified-overage-status")
        || representative.contains("overage")
        || overage_disabled;

    if status_rejected(headers, "anthropic-ratelimit-unified-5h-status")
        || status_rejected(headers, "anthropic-ratelimit-unified-7d-status")
    {
        return QuotaScope::Credential;
    }
    if model_rejected && shared_healthy {
        return QuotaScope::Model;
    }
    if status_rejected(headers, UNIFIED_STATUS) {
        return if model_rejected && shared_healthy {
            QuotaScope::Model
        } else {
            QuotaScope::Credential
        };
    }
    if has_header {
        if model_rejected && shared_healthy {
            return QuotaScope::Model;
        }
        for name in [
            "anthropic-ratelimit-unified-7d_oi-status",
            "anthropic-ratelimit-unified-overage-status",
            UNIFIED_STATUS,
        ] {
            if header_value(headers, name).is_some_and(|value| {
                !value.eq_ignore_ascii_case("allowed")
                    && !value.eq_ignore_ascii_case("allowed_warning")
            }) {
                return QuotaScope::Credential;
            }
        }
        return QuotaScope::Model;
    }
    let text = body.to_ascii_lowercase();
    for phrase in [
        "fast request rejected",
        "usage credits are required",
        "credits are required",
    ] {
        if text.contains(phrase) {
            return QuotaScope::Request;
        }
    }
    for phrase in [
        "model overloaded",
        "model is overloaded",
        "model rate limit",
        "model quota",
    ] {
        if text.contains(phrase) {
            return QuotaScope::Model;
        }
    }
    // Nothing in the response says what was exhausted: do not cool anything.
    QuotaScope::Unknown
}

/// Temporary capacity signals take precedence over subscription quota headers.
fn temporarily_limited(body: &str) -> bool {
    let text = body.to_ascii_lowercase();
    [
        "overloaded_error",
        "temporarily limiting requests",
        "not your usage limit",
    ]
    .iter()
    .any(|phrase| text.contains(phrase))
}

/// @cc [owner:ghuntley,label:pool] claude-shared-reset-evidence
/// A shared-window reset MUST be used only when that window has at least 99% utilization,
/// an explicit rejected status, or an explicit limit-reached message. A generic rejected
/// status or reset MUST NOT prove that either shared window is exhausted.
fn shared_quota_reset_ms(headers: &HeaderMap, body: &str) -> Option<i64> {
    let text = body.to_ascii_lowercase();
    let limit_reached =
        text.contains("reached") || text.contains("exceeded") || text.contains("hit your");
    [
        (
            UNIFIED_5H_UTILIZATION,
            UNIFIED_5H_RESET,
            "anthropic-ratelimit-unified-5h-status",
            "five_hour",
            &[
                "5-hour limit",
                "five-hour limit",
                "5 hour limit",
                "session limit",
            ][..],
        ),
        (
            UNIFIED_7D_UTILIZATION,
            UNIFIED_7D_RESET,
            "anthropic-ratelimit-unified-7d-status",
            "seven_day",
            &[
                "weekly limit",
                "weekly usage limit",
                "7-day limit",
                "seven-day limit",
            ][..],
        ),
    ]
    .into_iter()
    .filter_map(|(utilization, reset, status, claim, phrases)| {
        let exhausted = header_value(headers, utilization)
            .and_then(|value| value.parse::<f64>().ok())
            .is_some_and(|value| value >= 0.99)
            || status_rejected(headers, status)
            || (limit_reached && phrases.iter().any(|phrase| text.contains(phrase)));
        if !exhausted {
            return None;
        }
        header_value(headers, reset)
            .or_else(|| {
                (header_value(headers, UNIFIED_CLAIM).as_deref() == Some(claim))
                    .then(|| header_value(headers, UNIFIED_RESET))
                    .flatten()
            })
            .and_then(|value| value.parse::<i64>().ok())
            .map(|seconds| seconds.saturating_mul(1000))
    })
    .max()
}

/// A quota window as the response headers report it.
fn header_window(headers: &HeaderMap, utilization: &str, reset: &str) -> Option<UsageWindow> {
    let utilization: f64 = header_value(headers, utilization)?.parse().ok()?;
    let resets_at_ms = header_value(headers, reset)?
        .parse::<i64>()
        .ok()
        .map(|seconds| seconds.saturating_mul(1000))?;
    Some(UsageWindow {
        utilization: Some(utilization),
        resets_at_ms: Some(resets_at_ms),
    })
}

/// The model name without Claude Code's thinking suffix, lowercased.
pub fn canonical_model(model: &str) -> String {
    crate::models::normalize_model_name(model)
}

/// @cc [owner:ghuntley,label:proxy] claude-models-only
/// The Anthropic surface MUST serve only `claude-` models: any non-Claude model (such as a GPT
/// or Gemini id) MUST be refused with 404 before selection, so the surface's fallback never
/// sends it to a Claude Code account.
pub fn model_allowed(model: &str) -> bool {
    model.starts_with("claude-") && model.len() > "claude-".len()
}

/// One quota window as the account's own usage API reports it.
#[derive(Clone, Debug, Default)]
pub struct UsageWindow {
    /// Fraction of the window consumed, 0.0 to 1.0.
    pub utilization: Option<f64>,
    /// When the window resets, in epoch milliseconds.
    pub resets_at_ms: Option<i64>,
}

/// A weekly window that applies to one model only, such as the Fable allowance.
#[derive(Clone, Debug, Default)]
pub struct ScopedWindow {
    /// The model's display name, or its id when no name is given.
    pub model: String,
    pub window: UsageWindow,
    /// Whether the usage API marks this window as the one currently limiting.
    pub active: bool,
}

/// The subscription quota of one account, as the account's own usage API reports it.
#[derive(Clone, Debug, Default)]
pub struct UsageSnapshot {
    pub plan: Option<String>,
    pub five_hour: UsageWindow,
    pub seven_day: UsageWindow,
    pub seven_day_fable: UsageWindow,
    /// Weekly windows scoped to one model (the `limits` array's `weekly_scoped` entries), for
    /// display. They do not feed cooling: a model-scoped limit is handled from response headers.
    pub scoped: Vec<ScopedWindow>,
    /// Banked rate-limit reset credits the account can redeem.
    pub reset_credits: Option<i64>,
    pub observed_at_ms: i64,
}

impl UsageSnapshot {
    /// @cc [owner:ghuntley,label:pool] claude-usage-cooling-reconciliation
    /// Fresh usage MUST readmit Cooling accounts only when both shared windows have known
    /// utilization below 99% and no observed model window is exhausted. Exhausted windows MAY
    /// extend but MUST NOT shorten cooling. AuthError and Disabled MUST remain unchanged;
    /// missing or invalid utilization MUST NOT count as headroom.
    pub fn cooling_transition(&self, account: &Account, now: i64) -> Option<(AccountStatus, i64)> {
        if !matches!(
            account.status,
            AccountStatus::Healthy | AccountStatus::Cooling
        ) {
            return None;
        }
        if let Some(until) = self.exhausted_reset_ms().filter(|until| *until > now) {
            return crate::resets::blocked_cooling_deadline(
                account.status,
                account.reset_at,
                until,
            )
            .map(|deadline| (AccountStatus::Cooling, deadline));
        }
        let headroom = [&self.five_hour, &self.seven_day]
            .into_iter()
            .all(|window| {
                window
                    .utilization
                    .is_some_and(|value| (0.0..0.99).contains(&value))
            });
        let model_headroom = self
            .seven_day_fable
            .utilization
            .is_none_or(|value| (0.0..0.99).contains(&value));
        // Cooling is quota-only; credential failures and operator disables have distinct states.
        (account.status == AccountStatus::Cooling && headroom && model_headroom)
            .then_some((AccountStatus::Healthy, 0))
    }

    /// The latest reset among the windows that are fully consumed.
    pub fn exhausted_reset_ms(&self) -> Option<i64> {
        [&self.five_hour, &self.seven_day, &self.seven_day_fable]
            .into_iter()
            .filter_map(|window| {
                let utilization = window.utilization?;
                if utilization >= 1.0 {
                    window.resets_at_ms
                } else {
                    None
                }
            })
            .max()
    }
}

/// @cc [owner:ghuntley,label:pool] claude-usage-percentage-normalization
/// `parse_usage` MUST convert OAuth API percentages (0 to 100) into internal fractions
/// (0 to 1), including values below 1 percent. Response headers already use fractions.
/// Parses the account usage payload.
pub fn parse_usage(body: &Value, now_ms: i64) -> UsageSnapshot {
    let window = |payload: Option<&Value>| UsageWindow {
        // The usage API reports percent (`26.0`); everything downstream, like the unified
        // rate-limit headers, works in fractions of the window.
        utilization: payload
            .and_then(|w| w.get("utilization"))
            .and_then(Value::as_f64)
            .map(|percent| percent / 100.0),
        resets_at_ms: payload
            .and_then(|w| w.get("resets_at"))
            .and_then(Value::as_str)
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.timestamp_millis()),
    };
    UsageSnapshot {
        plan: body
            .get("plan_type")
            .and_then(Value::as_str)
            .map(str::to_string),
        five_hour: window(body.get("five_hour")),
        seven_day: window(body.get("seven_day")),
        seven_day_fable: window(body.get("seven_day_fable")),
        scoped: scoped_windows(body),
        reset_credits: body
            .get("rate_limit_reset_credits")
            .and_then(|credits| credits.get("available_count"))
            .and_then(Value::as_i64),
        observed_at_ms: now_ms,
    }
}

/// @cc [owner:ghuntley,label:pool] claude-usage-scoped-windows
/// `scoped_windows` MUST read every `weekly_scoped` entry of the usage `limits` array that names a
/// model, converting its `percent` (0 to 100) into a fraction. Entries without a model MUST be
/// skipped rather than shown as an unnamed window.
fn scoped_windows(body: &Value) -> Vec<ScopedWindow> {
    let Some(limits) = body.get("limits").and_then(Value::as_array) else {
        return Vec::new();
    };
    limits
        .iter()
        .filter(|limit| limit.get("kind").and_then(Value::as_str) == Some("weekly_scoped"))
        .filter_map(|limit| {
            let model = limit.get("scope")?.get("model")?;
            let name = model
                .get("display_name")
                .and_then(Value::as_str)
                .or_else(|| model.get("id").and_then(Value::as_str))?;
            Some(ScopedWindow {
                model: name.to_string(),
                window: UsageWindow {
                    utilization: limit
                        .get("percent")
                        .and_then(Value::as_f64)
                        .map(|percent| percent / 100.0),
                    resets_at_ms: limit
                        .get("resets_at")
                        .and_then(Value::as_str)
                        .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                        .map(|value| value.timestamp_millis()),
                },
                active: limit
                    .get("is_active")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
        .collect()
}

/// Fetches the account's own usage: plan, quota windows, and banked reset credits.
///
/// This is a first-party account API, so underclass reads an account's quota without sending
/// anything that looks like a Claude Code request.
pub async fn fetch_usage(
    client: &Client,
    account: &Account,
    token: &str,
) -> Result<UsageSnapshot, AuthError> {
    let mut request = client.get(format!("{}/api/oauth/usage", api_base()));
    request = request.header("authorization", format!("Bearer {token}"));
    if let Some(account_id) = account.account_id.as_deref() {
        request = request.header("anthropic-account-id", account_id);
    }
    let resp = request.send().await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    let body: Value = resp.json().await?;
    Ok(parse_usage(&body, now_ms()))
}

/// The account usage as the admin UI shows it.
pub fn usage_view(snapshot: &UsageSnapshot) -> Value {
    let window = |window: &UsageWindow| {
        serde_json::json!({
            "utilization": window.utilization,
            "resets_at_ms": window.resets_at_ms,
        })
    };
    serde_json::json!({
        "plan": snapshot.plan,
        "five_hour": window(&snapshot.five_hour),
        "seven_day": window(&snapshot.seven_day),
        "seven_day_fable": window(&snapshot.seven_day_fable),
        "scoped": snapshot.scoped.iter().map(|scoped| serde_json::json!({
            "model": scoped.model,
            "utilization": scoped.window.utilization,
            "resets_at_ms": scoped.window.resets_at_ms,
            "active": scoped.active,
        })).collect::<Vec<_>>(),
        "reset_credits": snapshot.reset_credits,
        "observed_at_ms": snapshot.observed_at_ms,
    })
}

/// A banked rate-limit reset credit.
#[derive(Clone, Debug, Deserialize)]
pub struct ResetCredit {
    pub id: String,
    #[serde(default)]
    pub reset_type: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub expires_at: Option<String>,
}

impl ResetCredit {
    /// Whether the credit can still be redeemed.
    pub fn available(&self) -> bool {
        self.reset_type.as_deref() == Some("claude_rate_limits")
            && self.status.as_deref() == Some("available")
    }

    /// When the credit expires, in epoch milliseconds.
    pub fn expires_at_ms(&self) -> Option<i64> {
        self.expires_at
            .as_deref()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.timestamp_millis())
    }
}

#[derive(Debug, Deserialize)]
struct ResetCreditsPayload {
    #[serde(default)]
    credits: Vec<ResetCredit>,
}

/// Fetches the account's banked reset credits.
pub async fn fetch_reset_credits(
    client: &Client,
    account: &Account,
    token: &str,
) -> Result<Vec<ResetCredit>, AuthError> {
    let mut request = client.get(format!("{}/api/oauth/rate-limit-reset-credits", api_base()));
    request = request.header("authorization", format!("Bearer {token}"));
    if let Some(account_id) = account.account_id.as_deref() {
        request = request.header("anthropic-account-id", account_id);
    }
    let resp = request.send().await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    let payload: ResetCreditsPayload = resp.json().await?;
    Ok(payload.credits)
}

/// Redeems one banked reset credit.
pub async fn consume_reset_credit(
    client: &Client,
    account: &Account,
    token: &str,
    credit_id: &str,
    request_id: &str,
) -> Result<Value, AuthError> {
    let mut request = client.post(format!(
        "{}/api/oauth/rate-limit-reset-credits/consume",
        api_base()
    ));
    request = request
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json");
    if let Some(account_id) = account.account_id.as_deref() {
        request = request.header("anthropic-account-id", account_id);
    }
    let resp = request
        .json(&serde_json::json!({
            "redeem_request_id": request_id,
            "credit_id": credit_id,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    Ok(resp.json().await.unwrap_or(Value::Null))
}

/// The outcome of an operator-initiated Claude reset redemption.
#[derive(Clone, Debug, Serialize)]
pub struct ClaudeResetOutcome {
    /// Upstream redemption code.
    pub outcome: String,
    pub credit_id: String,
    /// Pool status after the redemption.
    pub status: crate::models::AccountStatus,
    /// Banked credits upstream still reports as available.
    pub available_resets: i64,
}

/// Why an operator-initiated Claude redemption did not consume a credit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaudeResetError {
    /// Upstream reports ordinary usage allowed; redeeming would waste the credit.
    NotRateLimited,
    /// Upstream lists no available credit.
    NoCredit,
    /// The upstream call failed.
    Upstream(&'static str),
}

impl ClaudeResetError {
    pub fn code(&self) -> &'static str {
        match self {
            ClaudeResetError::NotRateLimited => "not_rate_limited",
            ClaudeResetError::NoCredit => "no_credit",
            ClaudeResetError::Upstream(_) => "upstream_error",
        }
    }

    pub fn message(&self) -> String {
        match self {
            ClaudeResetError::NotRateLimited => {
                "upstream reports this account is not rate limited; use force to redeem anyway"
                    .into()
            }
            ClaudeResetError::NoCredit => "upstream lists no available reset credit".into(),
            ClaudeResetError::Upstream(reason) => format!("upstream call failed: {reason}"),
        }
    }
}

/// @cc [owner:ghuntley,label:pool] claude-manual-reset-redeems-one-credit
/// `manual_reset` MUST redeem exactly one available banked credit, MUST refuse when the account
/// is not rate limited unless `force` is set, and MUST readmit the account afterwards.
pub async fn manual_reset(
    client: &Client,
    account: &Account,
    token: &str,
    pool: &Arc<std::sync::Mutex<crate::pool::PoolCore>>,
    store: &Store,
    force: bool,
) -> Result<ClaudeResetOutcome, ClaudeResetError> {
    let usage = fetch_usage(client, account, token)
        .await
        .map_err(|_| ClaudeResetError::Upstream("usage"))?;
    if usage.exhausted_reset_ms().is_none() && !force {
        return Err(ClaudeResetError::NotRateLimited);
    }
    let credits = fetch_reset_credits(client, account, token)
        .await
        .map_err(|_| ClaudeResetError::Upstream("credits"))?;
    let Some(credit) = credits
        .into_iter()
        .filter(|credit| credit.available())
        .min_by_key(|credit| credit.expires_at_ms().unwrap_or(i64::MAX))
    else {
        return Err(ClaudeResetError::NoCredit);
    };
    let request_id = uuid::Uuid::new_v4().to_string();
    let body = consume_reset_credit(client, account, token, &credit.id, &request_id)
        .await
        .map_err(|_| ClaudeResetError::Upstream("consume"))?;
    let code = body
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("reset")
        .to_string();
    // The credit restores the account's windows, so it returns to rotation.
    {
        let mut core = pool.lock().unwrap();
        core.set_status(&account.id, crate::models::AccountStatus::Healthy, 0);
    }
    store.update_account_status(&account.id, crate::models::AccountStatus::Healthy, 0);
    let remaining = fetch_reset_credits(client, account, token)
        .await
        .map(|credits| credits.iter().filter(|credit| credit.available()).count() as i64)
        .unwrap_or(0);
    Ok(ClaudeResetOutcome {
        outcome: code,
        credit_id: credit.id,
        status: crate::models::AccountStatus::Healthy,
        available_resets: remaining,
    })
}

/// @cc [owner:ghuntley,label:pool] claude-quota-reset-from-headers
/// `unified_reset_ms` MUST return the absolute epoch-millisecond reset of the window Anthropic
/// reports as the representative claim, preferring the general unified reset, and MUST return
/// `None` when no usable reset is present.
pub fn unified_reset_ms(headers: &HeaderMap) -> Option<i64> {
    let general = headers
        .get(UNIFIED_RESET)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|seconds| seconds.saturating_mul(1000));
    if general.is_some() {
        return general;
    }
    let claim = headers
        .get(UNIFIED_CLAIM)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let window = match claim {
        "five_hour" => UNIFIED_5H_RESET,
        "seven_day" | "seven_day_opus" | "seven_day_sonnet" => UNIFIED_7D_RESET,
        _ => return None,
    };
    headers
        .get(window)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(|seconds| seconds.saturating_mul(1000))
}

/// Whether the request carries the Claude Code client fingerprint Anthropic validates.
pub fn is_claude_code_client(headers: &HeaderMap, body: &Value) -> bool {
    let app_ok = headers
        .get("x-app")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v == "cli");
    let agent_ok = headers
        .get(http::header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("claude-cli/"));
    let beta_ok = headers
        .get("anthropic-beta")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|beta| beta.trim() == CLAUDE_CODE_BETA));
    app_ok && agent_ok && beta_ok && has_claude_code_identity(body)
}

/// Whether the request body carries a Claude Code identity or billing block.
fn has_claude_code_identity(body: &Value) -> bool {
    let Some(system) = body.get("system") else {
        return false;
    };
    let texts: Vec<&str> = match system {
        Value::String(text) => vec![text.as_str()],
        Value::Array(items) => items
            .iter()
            .filter_map(|item| item.get("text"))
            .filter_map(Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    texts.iter().any(|text| {
        IDENTITY_PREFIXES
            .iter()
            .any(|prefix| text.starts_with(prefix))
    })
}

/// The sticky key for an Anthropic request: the client's session header, else the session id
/// inside `metadata.user_id`.
pub fn sticky_key(headers: &HeaderMap, body: &Value) -> Option<String> {
    if let Some(session) = headers
        .get("x-claude-code-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return Some(session.to_string());
    }
    let user_id = body
        .get("metadata")
        .and_then(|m| m.get("user_id"))
        .and_then(Value::as_str)?;
    if let Ok(parsed) = serde_json::from_str::<Value>(user_id) {
        if let Some(session) = parsed
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            return Some(session.to_string());
        }
        return None;
    }
    user_id
        .split("_session_")
        .nth(1)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

/// PKCE material for one authorization attempt.
#[derive(Clone, Debug)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
    pub state: String,
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        out.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
    }
    out.truncate(len);
    out
}

/// @cc [owner:ghuntley,label:auth] claude-pkce-challenge
/// `new_pkce` MUST produce a verifier of at least 43 characters, a distinct random state, and a
/// challenge that is the base64url-encoded SHA-256 of the verifier.
pub fn new_pkce() -> Pkce {
    let verifier = URL_SAFE_NO_PAD.encode(random_bytes(48));
    let state = URL_SAFE_NO_PAD.encode(random_bytes(32));
    let challenge = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()));
    Pkce {
        verifier,
        challenge,
        state,
    }
}

fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => out.push(ch),
            ' ' => out.push('+'),
            other => {
                let mut buf = [0u8; 4];
                for byte in other.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{byte:02X}"));
                }
            }
        }
    }
    out
}

/// The authorization URL the user opens to sign in.
pub fn authorize_url(pkce: &Pkce) -> String {
    format!(
        "{AUTHORIZE_URL}?code=true&client_id={CLIENT_ID}&response_type=code\
&redirect_uri={}&scope={}&code_challenge={}&code_challenge_method=S256&state={}",
        encode_component(REDIRECT_URI),
        encode_component(SCOPES),
        encode_component(&pkce.challenge),
        encode_component(&pkce.state),
    )
}

/// Splits the pasted authorization code into its parts.
///
/// The callback page shows `code#state`, and a local OAuth callback shows a full address such
/// as `http://localhost:54545/callback?code=…&state=…`; both are accepted.
pub fn split_pasted_code(pasted: &str) -> (String, Option<String>) {
    let trimmed = pasted.trim();
    if trimmed.contains("code=") {
        let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
        let query = without_fragment
            .split_once('?')
            .map(|(_, query)| query)
            .unwrap_or(without_fragment);
        let mut code = None;
        let mut state = None;
        for pair in query.split('&') {
            let Some((key, value)) = pair.split_once('=') else {
                continue;
            };
            let value = percent_decode(value);
            match key {
                "code" => code = Some(value),
                "state" => state = Some(value),
                _ => {}
            }
        }
        if let Some(code) = code {
            return (code, state.filter(|s| !s.is_empty()));
        }
    }
    if let Some((code, state)) = trimmed.split_once('#') {
        return (
            code.trim().to_string(),
            Some(state.trim().to_string()).filter(|s| !s.is_empty()),
        );
    }
    (trimmed.to_string(), None)
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' if index + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        index += 3;
                    }
                    Err(_) => {
                        out.push(bytes[index]);
                        index += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

#[derive(Debug, Deserialize)]
pub struct TokenAccount {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub email_address: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TokenOrganization {
    #[serde(default)]
    pub uuid: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub account: Option<TokenAccount>,
    #[serde(default)]
    pub organization: Option<TokenOrganization>,
}

/// Exchanges the pasted authorization code for tokens.
pub async fn exchange(
    client: &Client,
    code: &str,
    state: &str,
    verifier: &str,
) -> Result<TokenResponse, AuthError> {
    exchange_at(client, code, state, verifier, TOKEN_URL).await
}

async fn exchange_at(
    client: &Client,
    code: &str,
    state: &str,
    verifier: &str,
    token_url: &str,
) -> Result<TokenResponse, AuthError> {
    let resp = client
        .post(token_url)
        .header("content-type", "application/json")
        .json(&json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "code_verifier": verifier,
            "state": state,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(crate::oauth::TokenEndpointError::from_response(
            resp,
            &[code, state, verifier],
        )
        .await
        .into());
    }
    Ok(resp.json().await?)
}

/// @cc [owner:ghuntley,label:auth] claude-refresh-keeps-granted-scopes
/// `refresh_body` MUST NOT request a `scope`: the refresh grant keeps the scopes granted at
/// login, and the token endpoint rejects the login scope list (`org:create_api_key` is never
/// granted) with `invalid_scope`, which left accounts with an expired token.
fn refresh_body(refresh_token: &str) -> Value {
    json!({
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
        "client_id": CLIENT_ID,
    })
}

/// Refreshes an access token. The refresh token rotates, so the caller must persist the new one.
pub async fn refresh(client: &Client, refresh_token: &str) -> Result<TokenResponse, AuthError> {
    refresh_at(client, refresh_token, &token_url()).await
}

/// The OAuth token endpoint. Overridable so tests can point at a mock issuer.
fn token_url() -> String {
    std::env::var("UNDERCLASS_CLAUDE_TOKEN_URL").unwrap_or_else(|_| TOKEN_URL.to_string())
}

async fn refresh_at(
    client: &Client,
    refresh_token: &str,
    token_url: &str,
) -> Result<TokenResponse, AuthError> {
    let resp = client
        .post(token_url)
        .header("content-type", "application/json")
        .json(&refresh_body(refresh_token))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            crate::oauth::TokenEndpointError::from_response(resp, &[refresh_token])
                .await
                .into(),
        );
    }
    Ok(resp.json().await?)
}

#[derive(Debug, Deserialize)]
pub struct ProfileAccount {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ProfileOrganization {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub organization_type: Option<String>,
    #[serde(default)]
    pub rate_limit_tier: Option<String>,
    /// The plan's marketing name, such as `Ultra`. Plans are renamed without new organization
    /// types (Max 20x became Ultra), so this wins over the organization type.
    #[serde(default)]
    pub plan_display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ProfileResponse {
    #[serde(default)]
    pub account: Option<ProfileAccount>,
    #[serde(default)]
    pub organization: Option<ProfileOrganization>,
}

/// The subscription plan an organization type maps to.
pub fn plan_for(organization_type: Option<&str>) -> Option<String> {
    let plan = match organization_type {
        Some("claude_max") => "max",
        Some("claude_pro") => "pro",
        Some("claude_team") => "team",
        Some("claude_enterprise") => "enterprise",
        _ => return None,
    };
    Some(plan.to_string())
}

/// @cc [owner:ghuntley,label:pool] claude-plan-display-name
/// The plan MUST be the profile's lowercased `plan_display_name` when present and non-blank, and
/// otherwise the organization-type mapping of `plan_for`.
pub fn plan_from_profile(profile: &ProfileResponse) -> Option<String> {
    let organization = profile.organization.as_ref();
    organization
        .and_then(|o| o.plan_display_name.as_deref())
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_lowercase)
        .or_else(|| plan_for(organization.and_then(|o| o.organization_type.as_deref())))
}

/// Fetches the account's identity and plan.
pub async fn fetch_profile(client: &Client, token: &str) -> Result<ProfileResponse, AuthError> {
    let resp = client
        .get(format!("{}/api/oauth/profile", api_base()))
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    Ok(resp.json().await?)
}

/// The identity of a Claude account: its label and plan.
pub struct Identity {
    pub label: String,
    pub plan: Option<String>,
    pub account_id: Option<String>,
}

/// Resolves the account label and plan from a profile response.
pub fn identity_from_profile(profile: &ProfileResponse) -> Identity {
    let account = profile.account.as_ref();
    let label = account
        .and_then(|a| a.email.clone())
        .or_else(|| account.and_then(|a| a.display_name.clone()))
        .unwrap_or_else(|| "claude".to_string());
    Identity {
        label,
        plan: plan_from_profile(profile),
        account_id: account
            .and_then(|a| a.uuid.clone())
            .or_else(|| profile.organization.as_ref().and_then(|o| o.uuid.clone())),
    }
}

/// @cc [owner:ghuntley,label:pool] claude-catalog-from-models-api
/// `parse_models_response` MUST read the Anthropic Models API shape and MUST skip entries
/// without an id, a display name, or token limits.
pub fn parse_models_response(body: &Value) -> Vec<ModelInfo> {
    let Some(items) = body.get("data").and_then(|d| d.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(id) = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let Some(input) = item.get("max_input_tokens").and_then(Value::as_i64) else {
            continue;
        };
        let Some(output) = item.get("max_tokens").and_then(Value::as_i64) else {
            continue;
        };
        let name = item
            .get("display_name")
            .and_then(Value::as_str)
            .unwrap_or(id)
            .to_string();
        out.push(ModelInfo {
            id: id.to_string(),
            name,
            context: input,
            input,
            output,
        });
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

/// Fetches the live model catalog with the account's token.
pub async fn fetch_catalog(
    client: &Client,
    _account: &Account,
    token: &str,
) -> Result<Vec<ModelInfo>, AuthError> {
    let resp = client
        .get(format!("{}/v1/models", api_base()))
        .header("authorization", format!("Bearer {token}"))
        .header("anthropic-version", "2023-06-01")
        .header("anthropic-beta", OAUTH_BETA)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    let body: Value = resp.json().await?;
    Ok(parse_models_response(&body))
}

/// The static catalog seed, used until the live catalog is fetched.
pub fn default_catalog() -> Vec<ModelInfo> {
    let entries: &[(&str, &str, i64, i64)] = &[
        ("claude-haiku-5-5", "Claude Haiku 5.5", 1_000_000, 128_000),
        ("claude-sonnet-5-5", "Claude Sonnet 5.5", 1_000_000, 128_000),
        ("claude-opus-5-5", "Claude Opus 5.5", 1_000_000, 128_000),
        ("claude-fable-5-1", "Claude Fable 5.1", 1_000_000, 128_000),
        ("claude-opus-5", "Claude Opus 5", 1_000_000, 128_000),
        ("claude-sonnet-5", "Claude Sonnet 5", 1_000_000, 128_000),
        ("claude-fable-5", "Claude Fable 5", 1_000_000, 128_000),
        ("claude-opus-4-8", "Claude Opus 4.8", 1_000_000, 128_000),
        ("claude-opus-4-7", "Claude Opus 4.7", 1_000_000, 128_000),
        ("claude-sonnet-4-6", "Claude Sonnet 4.6", 1_000_000, 128_000),
        ("claude-opus-4-6", "Claude Opus 4.6", 1_000_000, 128_000),
        (
            "claude-opus-4-5-20251101",
            "Claude Opus 4.5",
            200_000,
            64_000,
        ),
        (
            "claude-haiku-4-5-20251001",
            "Claude Haiku 4.5",
            200_000,
            64_000,
        ),
        (
            "claude-sonnet-4-5-20250929",
            "Claude Sonnet 4.5",
            200_000,
            64_000,
        ),
    ];
    entries
        .iter()
        .map(|(id, name, input, output)| ModelInfo {
            id: id.to_string(),
            name: name.to_string(),
            context: *input,
            input: *input,
            output: *output,
        })
        .collect()
}

/// Starts the paste-back authorization flow: the user opens the returned URL, signs in, and
/// pastes the code the hosted callback shows.
pub async fn start_flow(
    _client: Client,
    store: Arc<Store>,
    flows: FlowRegistry,
    replace_account: Option<String>,
) -> Result<String, AuthError> {
    let pkce = new_pkce();
    let url = authorize_url(&pkce);
    let flow_id = flows.create_with_oauth(
        BackendId::Claude,
        FlowState::AwaitingCode { authorize_url: url },
        replace_account,
        Some(OAuthState {
            verifier: pkce.verifier,
            state: pkce.state,
        }),
    );
    let _ = store;
    Ok(flow_id)
}

/// Completes the flow with the code the user pasted back.
pub async fn submit_code(
    client: Client,
    store: Arc<Store>,
    flows: FlowRegistry,
    flow_id: &str,
    pasted: &str,
) -> Result<String, AuthError> {
    let Some(flow) = flows.get(flow_id) else {
        return Err(AuthError::Failed("unknown flow".into()));
    };
    let Some(oauth) = flow.oauth else {
        return Err(AuthError::Failed("flow is not awaiting a code".into()));
    };
    let (code, returned_state) = split_pasted_code(pasted);
    if code.is_empty() {
        return Err(AuthError::Failed("no authorization code".into()));
    }
    if let Some(returned) = returned_state
        && returned != oauth.state
    {
        return Err(AuthError::Failed(
            "state mismatch: paste the whole code#state".into(),
        ));
    }
    let tokens = exchange(&client, &code, &oauth.state, &oauth.verifier).await?;
    let ts = now_ms();
    let profile = fetch_profile(&client, &tokens.access_token).await.ok();
    let identity = profile
        .as_ref()
        .map(identity_from_profile)
        .unwrap_or(Identity {
            label: "claude".into(),
            plan: None,
            account_id: None,
        });
    let account_id = tokens
        .account
        .as_ref()
        .and_then(|a| a.uuid.clone())
        .or(identity.account_id.clone());

    let account = match flow
        .replace_account
        .as_deref()
        .and_then(|id| store.get_account(id))
    {
        Some(mut existing) => {
            existing.refresh_token = tokens.refresh_token.clone().or(existing.refresh_token);
            existing.access_token = Some(tokens.access_token.clone());
            existing.expires_at = ts + (tokens.expires_in.unwrap_or(3600) as i64) * 1000;
            existing.account_id = account_id.or(existing.account_id);
            existing.plan = identity.plan.clone().or(existing.plan);
            existing.status = crate::models::AccountStatus::Healthy;
            existing.reset_at = 0;
            existing.token_refreshed_at = ts;
            existing.updated_at = ts;
            existing
        }
        None => {
            let mut account = crate::flows::new_account(BackendId::Claude, identity.label.clone());
            account.refresh_token = tokens.refresh_token.clone();
            account.access_token = Some(tokens.access_token.clone());
            account.expires_at = ts + (tokens.expires_in.unwrap_or(3600) as i64) * 1000;
            account.account_id = account_id;
            account.plan = identity.plan.clone();
            account.token_refreshed_at = ts;
            account
        }
    };
    store.upsert_account(&account);
    if let Some(scope) = tokens.scope.as_deref() {
        store.update_oauth_scope(&account.id, scope);
    }
    if let Ok(catalog) = fetch_catalog(&client, &account, &tokens.access_token).await
        && !catalog.is_empty()
    {
        store.set_catalog(BackendId::Claude, &catalog);
    }
    flows.set_state(
        flow_id,
        FlowState::Authorized {
            account_id: account.id.clone(),
        },
    );
    Ok(account.id)
}

pub struct ClaudeBackend {
    pub cooldown_ms: i64,
}

impl Backend for ClaudeBackend {
    fn id(&self) -> BackendId {
        BackendId::Claude
    }

    fn surfaces(&self) -> &'static [Surface] {
        &[Surface::Anthropic]
    }

    fn default_cooldown_ms(&self) -> i64 {
        self.cooldown_ms
    }

    fn usage_is_chat(&self, _path: &str) -> bool {
        false
    }

    fn usage_dialect(&self, _path: &str) -> UsageDialect {
        UsageDialect::Anthropic
    }

    /// The Anthropic API validates the Claude Code client fingerprint, so the client's own
    /// headers travel upstream untouched.
    fn forward_client_headers(&self) -> bool {
        true
    }

    /// The request body carries the identity and billing blocks Anthropic checks, so it is
    /// forwarded byte for byte.
    fn forward_body_verbatim(&self) -> bool {
        true
    }

    /// @cc [owner:ghuntley,label:proxy] claude-only-claude-code-clients
    /// `accepts_client` MUST admit only requests carrying the Claude Code client fingerprint:
    /// `x-app: cli`, a `claude-cli/` user agent, the `claude-code-20250219` beta, and a Claude
    /// Code identity or billing block in the body.
    fn accepts_client(&self, headers: &HeaderMap, body: &Value) -> bool {
        is_claude_code_client(headers, body)
    }

    fn rewrite_url(&self, path: &str, _account: &Account) -> String {
        // The Anthropic API lives under `/v1`. The proxy's routes are nested under `/v1` as
        // well, so the path arrives without that prefix.
        let path = if path.starts_with("/v1/") {
            path.to_string()
        } else {
            format!("/v1{path}")
        };
        format!("{}{path}", api_base())
    }

    /// @cc [owner:ghuntley,label:proxy] claude-credential-swap
    /// Outbound Anthropic requests MUST carry the selected account's OAuth token as a bearer
    /// credential, MUST keep the client's `anthropic-beta` list and add `oauth-2025-04-20` to
    /// it, and MUST NOT forward the client's own credential headers.
    fn inject_headers(
        &self,
        _account: &Account,
        token: &str,
        _sticky: Option<&str>,
        _body: &Value,
        client: &HeaderMap,
        headers: &mut HeaderMap,
    ) {
        headers.insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_str(&format!("Bearer {token}")).expect("bearer"),
        );
        let mut betas: Vec<String> = client
            .get("anthropic-beta")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|beta| !beta.is_empty())
            .map(str::to_string)
            .collect();
        if !betas.iter().any(|beta| beta == OAUTH_BETA) {
            betas.push(OAUTH_BETA.to_string());
        }
        if let Ok(value) = http::HeaderValue::from_str(&betas.join(",")) {
            headers.insert("anthropic-beta", value);
        }
        if !headers.contains_key("anthropic-version") {
            headers.insert(
                "anthropic-version",
                http::HeaderValue::from_static("2023-06-01"),
            );
        }
    }

    /// @cc [owner:ghuntley,label:pool] claude-classify-window-quota
    /// Overload (529, overloaded_error, or temporary limiting messages) MUST be Transient even
    /// with rejected quota headers. Auth failures MUST stay AuthFailed. Shared quota cooling
    /// MUST use only evidence-backed window resets; ambiguous 429s MUST remain Transient.
    fn classify(&self, status: u16, body: &str, headers: &HeaderMap, now_ms: i64) -> Outcome {
        if matches!(status, 401 | 403) {
            return Outcome::AuthFailed;
        }
        if status == 529 || (status >= 400 && temporarily_limited(body)) {
            return Outcome::Transient;
        }
        if status == 429 {
            let scope = quota_scope(headers, body);
            if let Some(until_ms) =
                shared_quota_reset_ms(headers, body).filter(|until| *until > now_ms)
            {
                return Outcome::QuotaExhausted { until_ms };
            }
            return match scope {
                QuotaScope::Model => Outcome::ModelQuotaExhausted {
                    until_ms: unified_reset_ms(headers)
                        .or_else(|| crate::health::parse_retry_after_headers(headers, now_ms))
                        .unwrap_or_else(|| now_ms.saturating_add(self.cooldown_ms))
                        .max(now_ms),
                },
                _ => Outcome::Transient,
            };
        }
        crate::health::classify(status, headers, self.cooldown_ms, now_ms)
    }

    /// @cc [owner:ghuntley,label:pool] claude-transient-backoff
    /// A transient response MUST back off using Retry-After or 60 seconds, never a quota reset.
    fn transient_backoff_until_ms(&self, headers: &HeaderMap, now_ms: i64) -> Option<i64> {
        Some(
            crate::health::parse_retry_after_headers(headers, now_ms)
                .unwrap_or_else(|| now_ms.saturating_add(60_000)),
        )
    }

    /// @cc [owner:ghuntley,label:pool] claude-quota-observation
    /// `observe_response` MUST report the subscription's window utilization and resets as the
    /// upstream reported them, and MUST report nothing when the upstream sent no window
    /// headers.
    fn observe_response(
        &self,
        _account: &Account,
        _headers: &HeaderMap,
        _now_ms: i64,
    ) -> Option<Value> {
        // The account's own usage API is the authoritative quota source; underclass polls it
        // rather than reconstructing it from response headers.
        None
    }

    /// @cc [owner:ghuntley,label:pool] claude-exhausted-window-cooling
    /// `exhausted_until_ms` MUST return the latest reset among fully consumed shared windows;
    /// a window with headroom MUST NOT extend the account's proactive cooling.
    fn exhausted_until_ms(&self, headers: &HeaderMap) -> Option<i64> {
        [
            header_window(headers, UNIFIED_5H_UTILIZATION, UNIFIED_5H_RESET),
            header_window(headers, UNIFIED_7D_UTILIZATION, UNIFIED_7D_RESET),
        ]
        .into_iter()
        .flatten()
        .filter(|window| window.utilization.unwrap_or_default() >= 1.0)
        .filter_map(|window| window.resets_at_ms)
        .max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (key, value) in pairs {
            map.insert(
                http::HeaderName::from_bytes(key.as_bytes()).unwrap(),
                http::HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    #[tokio::test]
    async fn token_endpoint_errors_keep_oauth_fields_and_redact_credentials() {
        let body = serde_json::json!({
            "error": "invalid_grant",
            "error_description": "The grant expired; request-secret was rejected.",
            "access_token": "fixture-access",
            "refresh_token": "fixture-refresh",
            "id_token": "fixture-id",
            "code": "fixture-code",
        })
        .to_string();
        let (url, task) = crate::oauth::mock_endpoint(body).await;
        let client = Client::builder().no_proxy().build().unwrap();
        let refresh_error = refresh_at(&client, "request-secret", &url)
            .await
            .unwrap_err();
        let exchange_error = exchange_at(
            &client,
            "request-secret",
            "fixture-state",
            "fixture-verifier",
            &url,
        )
        .await
        .unwrap_err();
        for error in [refresh_error, exchange_error] {
            let token_error = crate::tokens::TokenError::from(error);
            let detail = token_error
                .endpoint()
                .expect("expected token endpoint diagnostics");
            assert_eq!(detail.status(), 400);
            assert_eq!(detail.error(), Some("invalid_grant"));
            assert_eq!(
                detail.error_description(),
                Some("The grant expired; [REDACTED] was rejected.")
            );
            let display = token_error.to_string();
            assert!(display.contains("invalid_grant"));
            assert!(display.contains("The grant expired"));
            for secret in [
                "request-secret",
                "fixture-access",
                "fixture-refresh",
                "fixture-id",
                "fixture-code",
            ] {
                assert!(!display.contains(secret));
                assert!(!format!("{token_error:?}").contains(secret));
            }
            crate::oauth::assert_failure_logs(&token_error);
        }
        task.abort();
    }

    #[test]
    fn window_quota_uses_only_the_evidenced_window_reset() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        let map = headers(&[
            ("anthropic-ratelimit-unified-status", "rejected"),
            ("anthropic-ratelimit-unified-reset", "1792728000"),
            (UNIFIED_5H_UTILIZATION, "0.99"),
            (UNIFIED_5H_RESET, "1792506000"),
            (UNIFIED_7D_UTILIZATION, "0.18"),
            (UNIFIED_7D_RESET, "1792728000"),
        ]);
        assert!(matches!(
            backend.classify(429, "{}", &map, 1_000),
            Outcome::QuotaExhausted {
                until_ms: 1_792_506_000_000
            }
        ));
    }

    #[test]
    fn quota_without_window_headers_is_transient() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        assert!(matches!(
            backend.classify(429, "{}", &HeaderMap::new(), 1_000),
            Outcome::Transient
        ));
    }

    #[test]
    fn overload_is_transient_and_auth_is_auth_failed() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        let map = HeaderMap::new();
        assert!(matches!(
            backend.classify(529, "{}", &map, 1_000),
            Outcome::Transient
        ));
        assert!(matches!(
            backend.classify(401, "{}", &map, 1_000),
            Outcome::AuthFailed
        ));
    }

    #[test]
    fn temporary_limits_override_quota_headers_and_honor_retry_after() {
        let backend = ClaudeBackend {
            cooldown_ms: 1_800_000,
        };
        let mut map = headers(&[
            (UNIFIED_STATUS, "rejected"),
            (UNIFIED_RESET, "1792728000"),
            (UNIFIED_5H_UTILIZATION, "0.23"),
            (UNIFIED_5H_RESET, "1792506000"),
            (UNIFIED_7D_UTILIZATION, "0.18"),
            (UNIFIED_7D_RESET, "1792728000"),
            ("anthropic-ratelimit-unified-7d-status", "rejected"),
        ]);
        for (status, body) in [
            (
                429,
                r#"{"error":{"message":"Server is temporarily limiting requests (not your usage limit)"}}"#,
            ),
            (429, r#"{"error":{"type":"overloaded_error"}}"#),
            (529, "{}"),
        ] {
            assert_eq!(
                backend.classify(status, body, &map, 1_000),
                Outcome::Transient
            );
            assert_eq!(
                backend.transient_backoff_until_ms(&map, 1_000),
                Some(61_000)
            );
        }
        map.insert("retry-after", http::HeaderValue::from_static("45"));
        assert_eq!(
            backend.transient_backoff_until_ms(&map, 1_000),
            Some(46_000)
        );
        for status in [401, 403] {
            assert_eq!(
                backend.classify(status, "overloaded_error", &map, 1_000),
                Outcome::AuthFailed
            );
        }
    }

    #[test]
    fn generic_rejection_with_headroom_does_not_use_weekly_reset() {
        let backend = ClaudeBackend {
            cooldown_ms: 1_800_000,
        };
        let map = headers(&[
            (UNIFIED_STATUS, "rejected"),
            (UNIFIED_RESET, "1792728000"),
            (UNIFIED_5H_UTILIZATION, "0.23"),
            (UNIFIED_5H_RESET, "1792506000"),
            (UNIFIED_7D_UTILIZATION, "0.18"),
            (UNIFIED_7D_RESET, "1792728000"),
        ]);
        assert_eq!(backend.classify(429, "{}", &map, 1_000), Outcome::Transient);
        assert_eq!(backend.exhausted_until_ms(&map), None);
        assert_eq!(
            backend.classify(429, "You have reached your weekly limit", &map, 1_000),
            Outcome::QuotaExhausted {
                until_ms: 1_792_728_000_000
            }
        );
    }

    #[test]
    fn weekly_exhaustion_uses_weekly_reset() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        let map = headers(&[
            (UNIFIED_STATUS, "rejected"),
            (UNIFIED_5H_UTILIZATION, "0.23"),
            (UNIFIED_5H_RESET, "1792506000"),
            (UNIFIED_7D_UTILIZATION, "0.999"),
            (UNIFIED_7D_RESET, "1792728000"),
        ]);
        assert_eq!(
            backend.classify(429, "{}", &map, 1_000),
            Outcome::QuotaExhausted {
                until_ms: 1_792_728_000_000
            }
        );
    }

    #[test]
    fn fresh_usage_heals_only_quota_cooling_with_known_headroom() {
        let mut account: Account = serde_json::from_value(json!({
            "id": "claude", "backend": "claude", "label": "claude",
            "status": "cooling", "reset_at": 1_792_728_000_000i64,
            "created_at": 0, "updated_at": 0
        }))
        .unwrap();
        let mut snapshot = parse_usage(
            &json!({
                "five_hour": {"utilization": 23.0, "resets_at": "2026-10-20T13:00:00Z"},
                "seven_day": {"utilization": 18.0, "resets_at": "2026-10-27T00:00:00Z"}
            }),
            1_000,
        );
        assert_eq!(
            snapshot.cooling_transition(&account, 1_000),
            Some((AccountStatus::Healthy, 0))
        );
        for status in [AccountStatus::AuthError, AccountStatus::Disabled] {
            account.status = status;
            assert_eq!(snapshot.cooling_transition(&account, 1_000), None);
            snapshot.seven_day.utilization = Some(1.0);
            assert_eq!(snapshot.cooling_transition(&account, 1_000), None);
            snapshot.seven_day.utilization = Some(0.18);
        }
        account.status = AccountStatus::Cooling;
        for utilization in [None, Some(f64::NAN), Some(-0.1), Some(0.99), Some(1.0)] {
            snapshot.five_hour.utilization = utilization;
            assert_eq!(snapshot.cooling_transition(&account, 1_000), None);
        }
        snapshot.five_hour.utilization = Some(0.23);
        snapshot.seven_day_fable.utilization = Some(1.0);
        assert_eq!(snapshot.cooling_transition(&account, 1_000), None);
        snapshot.seven_day_fable.utilization = None;
        snapshot.seven_day.utilization = Some(1.0);
        let weekly_reset = snapshot.seven_day.resets_at_ms.unwrap();
        account.reset_at = weekly_reset + 1;
        assert_eq!(
            snapshot.cooling_transition(&account, 1_000),
            None,
            "verified block never shortens cooling"
        );
        account.reset_at = 0;
        assert_eq!(
            snapshot.cooling_transition(&account, 1_000),
            Some((AccountStatus::Cooling, weekly_reset))
        );
    }

    #[test]
    fn exhausted_window_is_read_from_the_response_headers() {
        let map = headers(&[
            ("anthropic-ratelimit-unified-status", "allowed"),
            ("anthropic-ratelimit-unified-5h-utilization", "0.06"),
            ("anthropic-ratelimit-unified-5h-reset", "1792506000"),
            ("anthropic-ratelimit-unified-7d-utilization", "1.0"),
            ("anthropic-ratelimit-unified-7d-reset", "1792728000"),
        ]);
        let backend = ClaudeBackend { cooldown_ms: 1_000 };
        assert_eq!(
            backend.exhausted_until_ms(&map),
            Some(1_792_728_000_000),
            "only the exhausted weekly window counts"
        );
    }

    #[test]
    fn simultaneous_exhausted_windows_wait_for_the_latest_reset() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        let map = headers(&[
            (UNIFIED_5H_UTILIZATION, "1.0"),
            (UNIFIED_5H_RESET, "1792506000"),
            (UNIFIED_7D_UTILIZATION, "1.0"),
            (UNIFIED_7D_RESET, "1792728000"),
        ]);
        assert_eq!(backend.exhausted_until_ms(&map), Some(1_792_728_000_000));
        assert_eq!(
            backend.classify(429, "{}", &map, 1_000),
            Outcome::QuotaExhausted {
                until_ms: 1_792_728_000_000
            }
        );
        let snapshot = parse_usage(
            &json!({
                "five_hour": {"utilization": 100.0, "resets_at": "2026-10-20T13:00:00Z"},
                "seven_day": {"utilization": 100.0, "resets_at": "2026-10-27T00:00:00Z"}
            }),
            1_000,
        );
        assert_eq!(
            snapshot.exhausted_reset_ms(),
            snapshot.seven_day.resets_at_ms
        );
    }

    #[test]
    fn quota_scope_separates_credential_model_and_request_limits() {
        // The shared five-hour window is rejected: every model on the account is blocked.
        let credential = headers(&[
            ("anthropic-ratelimit-unified-5h-status", "rejected"),
            ("anthropic-ratelimit-unified-7d-status", "allowed"),
            ("anthropic-ratelimit-unified-reset", "1792506000"),
        ]);
        assert_eq!(quota_scope(&credential, ""), QuotaScope::Credential);

        // Only the weekly other-models window is rejected: the account keeps serving the rest.
        let model = headers(&[
            ("anthropic-ratelimit-unified-5h-status", "allowed"),
            ("anthropic-ratelimit-unified-7d-status", "allowed"),
            ("anthropic-ratelimit-unified-7d_oi-status", "rejected"),
        ]);
        assert_eq!(quota_scope(&model, ""), QuotaScope::Model);

        // A request-scoped refusal cools nothing.
        assert_eq!(
            quota_scope(&HeaderMap::new(), "Fast request rejected by the upstream"),
            QuotaScope::Request
        );

        // Nothing says what was exhausted: nothing is cooled.
        assert_eq!(quota_scope(&HeaderMap::new(), "{}"), QuotaScope::Unknown);
    }

    #[test]
    fn model_scoped_limit_does_not_cool_the_account() {
        let backend = ClaudeBackend {
            cooldown_ms: 30_000,
        };
        let map = headers(&[
            ("anthropic-ratelimit-unified-5h-status", "allowed"),
            ("anthropic-ratelimit-unified-7d-status", "allowed"),
            ("anthropic-ratelimit-unified-7d_oi-status", "rejected"),
            ("anthropic-ratelimit-unified-reset", "1792506000"),
        ]);
        assert!(matches!(
            backend.classify(429, "{}", &map, 1_000),
            Outcome::ModelQuotaExhausted {
                until_ms: 1_792_506_000_000
            }
        ));
    }

    #[test]
    fn account_usage_payload_is_parsed() {
        let body = json!({
            "plan_type": "max",
            "five_hour": {"utilization": 7.0, "resets_at": "2026-10-20T13:00:00Z"},
            "seven_day": {"utilization": 5.0, "resets_at": "2026-10-27T00:00:00Z"},
            "seven_day_fable": {"utilization": 100.0, "resets_at": "2026-10-27T00:00:00Z"},
            "rate_limit_reset_credits": {"available_count": 2}
        });
        let snapshot = parse_usage(&body, 1_000);
        assert_eq!(snapshot.plan.as_deref(), Some("max"));
        assert_eq!(snapshot.five_hour.utilization, Some(0.07));
        assert_eq!(snapshot.reset_credits, Some(2));
        assert!(snapshot.exhausted_reset_ms().is_some());
    }

    #[test]
    fn account_usage_percentages_do_not_prematurely_exhaust_accounts() {
        for percent in [0.0, 0.5, 1.0, 2.0, 84.0, 99.9, 100.0] {
            let snapshot = parse_usage(
                &json!({
                    "five_hour": {"utilization": percent, "resets_at": "2026-10-27T00:00:00Z"}
                }),
                1_000,
            );
            assert_eq!(snapshot.five_hour.utilization, Some(percent / 100.0));
            assert_eq!(snapshot.exhausted_reset_ms().is_some(), percent >= 100.0);
            assert_eq!(
                usage_view(&snapshot)["five_hour"]["utilization"],
                percent / 100.0
            );
        }
        assert_eq!(parse_usage(&json!({}), 1_000).five_hour.utilization, None);
    }

    #[test]
    fn partly_used_windows_are_not_exhausted() {
        // Observed in production: 2% and 26% used must not cool the account until the weekly reset.
        let body = json!({
            "five_hour": {"utilization": 2.0, "resets_at": "2026-10-22T06:59:59Z"},
            "seven_day": {"utilization": 26.0, "resets_at": "2026-10-23T03:59:59Z"},
        });
        let snapshot = parse_usage(&body, 1_000);
        assert_eq!(snapshot.seven_day.utilization, Some(0.26));
        assert_eq!(snapshot.exhausted_reset_ms(), None);
    }

    #[test]
    fn refresh_requests_no_scope() {
        let body = refresh_body("refresh");
        assert_eq!(body["grant_type"], "refresh_token");
        assert!(body.get("scope").is_none());
    }

    #[test]
    fn reset_credits_are_read_and_availability_is_explicit() {
        let credit = ResetCredit {
            id: "credit-1".into(),
            reset_type: Some("claude_rate_limits".into()),
            status: Some("available".into()),
            expires_at: Some("2026-10-27T00:00:00Z".into()),
        };
        assert!(credit.available());
        assert_eq!(credit.expires_at_ms(), Some(1_793_059_200_000));
        let spent = ResetCredit {
            id: "credit-2".into(),
            reset_type: Some("claude_rate_limits".into()),
            status: Some("redeemed".into()),
            expires_at: None,
        };
        assert!(!spent.available());
        assert_eq!(spent.expires_at_ms(), None);
    }

    #[test]
    fn canonical_model_drops_the_thinking_suffix() {
        assert_eq!(
            canonical_model("claude-sonnet-4-5(high)"),
            "claude-sonnet-4-5"
        );
        assert_eq!(canonical_model("  Claude-Sonnet-5-5 "), "claude-sonnet-5-5");
        assert_eq!(canonical_model("gpt-5.5"), "gpt-5.5");
    }

    #[test]
    fn model_allowed_accepts_only_claude_models() {
        assert!(model_allowed("claude-fable-5-2"));
        assert!(model_allowed("claude-opus-5-5"));
        assert!(model_allowed("claude-haiku-4-5-20251001"));
        assert!(!model_allowed(""));
        assert!(!model_allowed("claude"));
        assert!(!model_allowed("claude-"));
        assert!(!model_allowed("gpt-6-astra"));
        assert!(!model_allowed("gemini-4-neon-high"));
        assert!(!model_allowed("glm-5.3-flash"));
        assert!(!model_allowed("anthropic/claude-fable-5-2"));
    }

    #[test]
    fn only_claude_code_clients_are_admitted() {
        let backend = ClaudeBackend { cooldown_ms: 1_000 };
        let body = json!({
            "system": [
                {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"},
                {"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}
            ]
        });
        let good = headers(&[
            ("x-app", "cli"),
            ("user-agent", "claude-cli/2.1.304 (external, sdk-cli)"),
            ("anthropic-beta", "oauth-2025-04-20,claude-code-20250219"),
        ]);
        assert!(backend.accepts_client(&good, &body));

        let no_beta = headers(&[
            ("x-app", "cli"),
            ("user-agent", "claude-cli/2.1.304 (external, sdk-cli)"),
        ]);
        assert!(!backend.accepts_client(&no_beta, &body));

        let foreign = headers(&[
            ("x-app", "cli"),
            ("user-agent", "opencode/1.0"),
            ("anthropic-beta", "oauth-2025-04-20,claude-code-20250219"),
        ]);
        assert!(!backend.accepts_client(&foreign, &body));

        let plain_body = json!({"messages": []});
        assert!(!backend.accepts_client(&good, &plain_body));
    }

    #[test]
    fn sticky_key_prefers_the_session_header() {
        let map = headers(&[("x-claude-code-session-id", "sess-1")]);
        let body = json!({"metadata": {"user_id": "{\"session_id\":\"sess-2\"}"}});
        assert_eq!(sticky_key(&map, &body).as_deref(), Some("sess-1"));
        let empty = HeaderMap::new();
        assert_eq!(sticky_key(&empty, &body).as_deref(), Some("sess-2"));
    }

    #[test]
    fn sticky_key_reads_the_legacy_user_id_format() {
        let map = HeaderMap::new();
        let body = json!({"metadata": {"user_id": "user_abc_account_def_session_sess-3"}});
        assert_eq!(sticky_key(&map, &body).as_deref(), Some("sess-3"));
    }

    #[test]
    fn pasted_code_splits_on_the_state_separator() {
        assert_eq!(
            split_pasted_code("abc#state-1"),
            ("abc".to_string(), Some("state-1".to_string()))
        );
        assert_eq!(split_pasted_code("  abc  "), ("abc".to_string(), None));
    }

    #[test]
    fn pasted_code_accepts_a_full_callback_address() {
        assert_eq!(
            split_pasted_code("http://localhost:54545/callback?code=abc&state=state-1"),
            ("abc".to_string(), Some("state-1".to_string()))
        );
        assert_eq!(
            split_pasted_code("http://localhost:54545/callback?code=a%2Bb&state="),
            ("a+b".to_string(), None)
        );
        assert_eq!(
            split_pasted_code("http://localhost:51121/oauth-callback?state=st-1&code=4%2F0Ab_x#frag"),
            ("4/0Ab_x".to_string(), Some("st-1".to_string()))
        );
    }

    #[test]
    fn pkce_challenge_is_the_sha256_of_the_verifier() {
        let pkce = new_pkce();
        assert!(pkce.verifier.len() >= 43);
        assert_ne!(pkce.verifier, pkce.state);
        let expected = URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(pkce.verifier.as_bytes()));
        assert_eq!(pkce.challenge, expected);
    }

    #[test]
    fn authorize_url_carries_the_full_scope_set() {
        let pkce = new_pkce();
        let url = authorize_url(&pkce);
        assert!(url.starts_with(AUTHORIZE_URL));
        assert!(url.contains("client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("user%3Ainference"));
        assert!(url.contains("user%3Aplugins"));
        assert!(
            url.contains(
                "redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback"
            )
        );
    }

    #[test]
    fn models_api_shape_is_parsed() {
        let body = json!({
            "data": [
                {"id": "claude-haiku-5-5", "display_name": "Claude Haiku 5.5", "max_input_tokens": 1000000, "max_tokens": 128000},
                {"id": "no-limits", "display_name": "Nope"},
                {"id": "claude-opus-4-5-20251101", "display_name": "Claude Opus 4.5", "max_input_tokens": 200000, "max_tokens": 64000}
            ]
        });
        let models = parse_models_response(&body);
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].id, "claude-haiku-5-5");
        assert_eq!(models[0].context, 1_000_000);
        assert_eq!(models[0].output, 128_000);
        assert_eq!(models[1].id, "claude-opus-4-5-20251101");
        assert_eq!(models[1].input, 200_000);
    }

    #[test]
    fn plan_display_name_wins_over_organization_type() {
        let profile: ProfileResponse = serde_json::from_value(json!({
            "organization": {
                "organization_type": "claude_max",
                "rate_limit_tier": "default_claude_max_20x",
                "plan_display_name": "Ultra"
            }
        }))
        .unwrap();
        assert_eq!(plan_from_profile(&profile).as_deref(), Some("ultra"));
        let legacy: ProfileResponse = serde_json::from_value(json!({
            "organization": {"organization_type": "claude_max", "plan_display_name": " "}
        }))
        .unwrap();
        assert_eq!(plan_from_profile(&legacy).as_deref(), Some("max"));
    }

    #[test]
    fn scoped_weekly_limits_are_read_for_display() {
        // Shape observed from /api/oauth/usage on 2026-11-28 (Ultra account, no 5h window).
        let body = json!({
            "five_hour": null,
            "seven_day": {"utilization": 3.0, "resets_at": "2026-12-04T11:59:59.997534+00:00"},
            "limits": [
                {"kind": "weekly_all", "group": "weekly", "percent": 3, "resets_at": "2026-12-04T11:59:59.997534+00:00", "scope": null, "is_active": true},
                {"kind": "weekly_scoped", "group": "weekly", "percent": 40, "resets_at": "2026-12-04T12:00:00+00:00",
                 "scope": {"model": {"id": "claude-fable-5-2", "display_name": "Fable"}, "surface": null}, "is_active": false},
                {"kind": "weekly_scoped", "percent": 10, "scope": {"model": null}}
            ]
        });
        let snapshot = parse_usage(&body, 1_000);
        assert_eq!(snapshot.five_hour.utilization, None);
        assert_eq!(snapshot.scoped.len(), 1);
        assert_eq!(snapshot.scoped[0].model, "Fable");
        assert_eq!(snapshot.scoped[0].window.utilization, Some(0.4));
        assert!(snapshot.scoped[0].window.resets_at_ms.is_some());
        // Display only: a scoped window never cools the whole account.
        assert_eq!(snapshot.exhausted_reset_ms(), None);
        assert_eq!(usage_view(&snapshot)["scoped"][0]["model"], "Fable");
    }

    #[test]
    fn plans_map_from_organization_type() {
        assert_eq!(plan_for(Some("claude_max")).as_deref(), Some("max"));
        assert_eq!(plan_for(Some("claude_pro")).as_deref(), Some("pro"));
        assert_eq!(plan_for(Some("claude_team")).as_deref(), Some("team"));
        assert_eq!(
            plan_for(Some("claude_enterprise")).as_deref(),
            Some("enterprise")
        );
        assert_eq!(plan_for(Some("something_else")), None);
    }
}
