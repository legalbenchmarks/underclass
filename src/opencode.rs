//! OpenCode Go: an OpenAI-compatible gateway billed as a flat subscription and reached with an
//! API key (ADR 0028).
//!
//! The key never expires and is never rotated, so it is stored like Copilot's GitHub token (in
//! `refresh_token`). Quota is read from the gateway's own usage API rather than from response
//! headers, which carry none.

use crate::models::{Account, AccountStatus, BackendId, ModelInfo, Outcome, Surface, now_ms};
use crate::provider::Backend;
use http::HeaderMap;
use reqwest::Client;
use serde_json::Value;
use std::collections::HashSet;

pub const DEFAULT_API_BASE: &str = "https://opencode.ai/inference/go/openai";
/// The usage API sits beside the OpenAI-compatible base, not under it.
pub const DEFAULT_USAGE_URL: &str = "https://opencode.ai/inference/go/v1/usage";
/// The upstream rejects chat requests without it (`MissingSessionID`).
pub const SESSION_HEADER: &str = "x-opencode-session";
/// Our own, honest user agent: OpenCode asks clients to identify themselves.
pub const USER_AGENT: &str = concat!("underclass/", env!("CARGO_PKG_VERSION"));

/// The OpenAI-compatible base for every OpenCode request, overridable for tests.
pub fn api_base() -> String {
    std::env::var("UNDERCLASS_OPENCODE_UPSTREAM")
        .unwrap_or_else(|_| DEFAULT_API_BASE.to_string())
        .trim_end_matches('/')
        .to_string()
}

fn usage_url() -> String {
    std::env::var("UNDERCLASS_OPENCODE_USAGE_URL").unwrap_or_else(|_| DEFAULT_USAGE_URL.to_string())
}

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected status {0}")]
    Status(u16),
    #[error("unexpected response: {0}")]
    Malformed(&'static str),
}

impl ApiError {
    /// Whether the gateway refused the key itself.
    pub fn rejected_key(&self) -> bool {
        matches!(self, Self::Status(401 | 403))
    }
}

/// @cc [owner:ghuntley,label:proxy] opencode-session-header
/// `session_id` MUST return the client's own `x-opencode-session` when it sent a nonempty,
/// header-safe ASCII one, else the request's sticky key, else a fresh random value. It MUST never
/// return an empty value, so the upstream never answers `MissingSessionID`.
pub fn session_id(client: &HeaderMap, sticky: Option<&str>) -> String {
    let usable = |value: &str| {
        let value = value.trim();
        (!value.is_empty() && value.is_ascii() && http::HeaderValue::from_str(value).is_ok())
            .then(|| value.to_string())
    };
    client
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(usable)
        .or_else(|| sticky.and_then(usable))
        .unwrap_or_else(crate::models::new_id)
}

/// One OpenCode Go usage meter (`rolling` 5 hours, `weekly`, `monthly`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Meter {
    /// `ok`, or the reason the meter is limiting (such as `rate-limited`).
    pub status: Option<String>,
    /// Percent of the meter used, 0 to 100.
    pub percent: Option<f64>,
    pub resets_at_ms: Option<i64>,
}

impl Meter {
    /// A meter limits the account when its status is anything other than `ok`, or it is spent.
    pub fn exhausted(&self) -> bool {
        self.status.as_deref().is_some_and(|s| s != "ok")
            || self.percent.is_some_and(|p| p >= 100.0)
    }

    /// A meter has headroom only when it says so: status `ok` and not spent.
    fn has_headroom(&self) -> bool {
        self.status.as_deref() == Some("ok") && !self.exhausted()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct UsageSnapshot {
    pub rolling: Meter,
    pub weekly: Meter,
    pub monthly: Meter,
    pub observed_at_ms: i64,
}

/// @cc [owner:ghuntley,label:pool] opencode-usage-parsing
/// `parse_usage` MUST read `usage.rolling`, `usage.weekly` and `usage.monthly` (`status`,
/// `percent` 0 to 100, RFC 3339 `resetsAt`). Missing or malformed fields MUST stay `None` rather
/// than read as headroom, and parsing MUST never panic.
pub fn parse_usage(body: &Value, now_ms: i64) -> UsageSnapshot {
    let usage = body.get("usage");
    let meter = |name: &str| {
        let m = usage.and_then(|u| u.get(name));
        Meter {
            status: m
                .and_then(|m| m.get("status"))
                .and_then(Value::as_str)
                .map(str::to_string),
            percent: m
                .and_then(|m| m.get("percent"))
                .and_then(Value::as_f64)
                .filter(|p| p.is_finite()),
            resets_at_ms: m
                .and_then(|m| m.get("resetsAt"))
                .and_then(Value::as_str)
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .map(|v| v.timestamp_millis()),
        }
    };
    UsageSnapshot {
        rolling: meter("rolling"),
        weekly: meter("weekly"),
        monthly: meter("monthly"),
        observed_at_ms: now_ms,
    }
}

impl UsageSnapshot {
    fn meters(&self) -> [&Meter; 3] {
        [&self.rolling, &self.weekly, &self.monthly]
    }

    /// The latest reset among the meters that limit the account.
    pub fn exhausted_reset_ms(&self) -> Option<i64> {
        self.meters()
            .into_iter()
            .filter(|m| m.exhausted())
            .filter_map(|m| m.resets_at_ms)
            .max()
    }

    /// @cc [owner:ghuntley,label:pool] opencode-usage-cooling-reconciliation
    /// A Healthy or Cooling account MUST cool until the latest `resetsAt` among limiting meters
    /// (never shortening an existing cooldown). A Cooling account MUST be readmitted only when all
    /// three meters report `ok` with headroom. AuthError and Disabled MUST remain unchanged.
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
        let headroom = self.meters().into_iter().all(Meter::has_headroom);
        (account.status == AccountStatus::Cooling && headroom)
            .then_some((AccountStatus::Healthy, 0))
    }
}

/// The usage as the admin UI shows it.
pub fn usage_view(snapshot: &UsageSnapshot, plan: Option<&str>) -> Value {
    let meter = |m: &Meter| {
        serde_json::json!({
            "status": m.status,
            "percent": m.percent,
            "utilization": m.percent.map(|p| p / 100.0),
            "resets_at_ms": m.resets_at_ms,
        })
    };
    serde_json::json!({
        "plan": plan,
        "rolling": meter(&snapshot.rolling),
        "weekly": meter(&snapshot.weekly),
        "monthly": meter(&snapshot.monthly),
        "observed_at_ms": snapshot.observed_at_ms,
    })
}

/// Reads the key's own usage meters. This costs no model call.
pub async fn fetch_usage(client: &Client, key: &str) -> Result<UsageSnapshot, ApiError> {
    let resp = client
        .get(usage_url())
        .bearer_auth(key)
        .header(http::header::USER_AGENT, USER_AGENT)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(ApiError::Status(resp.status().as_u16()));
    }
    let body: Value = resp.json().await?;
    if body.get("usage").is_none() {
        return Err(ApiError::Malformed("no usage object"));
    }
    Ok(parse_usage(&body, now_ms()))
}

/// @cc [owner:ghuntley,label:pool] opencode-catalog-chat-models
/// `parse_models_response` MUST keep only chat models: entries whose `type` is `chat`, or, when
/// `type` is absent, whose id does not name an embedding model. Context and output MUST come
/// from `limit`, input from `limit.input` falling back to context. Malformed entries MUST be
/// skipped, never panic.
pub fn parse_models_response(body: &Value) -> Vec<ModelInfo> {
    let Some(items) = body.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out: Vec<ModelInfo> = items
        .iter()
        .filter_map(|item| {
            let id = item.get("id").and_then(Value::as_str)?.trim();
            if id.is_empty() {
                return None;
            }
            let chat = match item.get("type").and_then(Value::as_str) {
                Some(kind) => kind == "chat",
                None => !id.contains("embedding"),
            };
            if !chat {
                return None;
            }
            let limit = item.get("limit");
            let get = |k: &str| limit.and_then(|l| l.get(k)).and_then(Value::as_i64);
            let context = get("context").unwrap_or(0);
            Some(ModelInfo {
                id: id.to_string(),
                name: item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(id)
                    .to_string(),
                context,
                input: get("input").unwrap_or(context),
                output: get("output").unwrap_or(0),
            })
        })
        .collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    out
}

/// Model families the subscription backends own. An unknown id of these families falls back to
/// Codex, so OpenCode must not list it even when no stored catalog names it yet.
const FIRST_PARTY_PREFIXES: &[&str] = &["gpt-", "claude-", "codex-"];

/// @cc [owner:ghuntley,label:pool] opencode-catalog-never-shadows
/// `exclude_served` MUST drop every model whose id another backend's catalog already serves, and
/// every id of a first-party family (`gpt-`, `claude-`, `codex-`), so OpenCode never takes
/// traffic meant for a Codex, Copilot or Claude subscription.
pub fn exclude_served(models: Vec<ModelInfo>, served: &HashSet<String>) -> Vec<ModelInfo> {
    models
        .into_iter()
        .filter(|m| !served.contains(&m.id))
        .filter(|m| {
            let id = m.id.to_ascii_lowercase();
            !FIRST_PARTY_PREFIXES.iter().any(|p| id.starts_with(p))
        })
        .collect()
}

/// Model ids that every other backend's stored catalog serves on OpenCode's surface. Antigravity
/// serves only the Gemini surface, so its catalog never takes a model from OpenCode's.
pub fn served_elsewhere(store: &crate::store::Store) -> HashSet<String> {
    BackendId::all()
        .into_iter()
        .filter(|b| *b != BackendId::OpenCode && *b != BackendId::Antigravity)
        .flat_map(|b| store.catalog(b))
        .map(|m| m.id)
        .collect()
}

pub async fn fetch_catalog(client: &Client, key: &str) -> Result<Vec<ModelInfo>, ApiError> {
    let resp = client
        .get(format!("{}/v1/models", api_base()))
        .bearer_auth(key)
        .header(http::header::USER_AGENT, USER_AGENT)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(ApiError::Status(resp.status().as_u16()));
    }
    let body: Value = resp.json().await?;
    Ok(parse_models_response(&body))
}

/// Fetches the catalog with `key` and stores it, minus the models other backends serve. Returns
/// the number of models stored, or `None` when the gateway listed none.
pub async fn refresh_catalog(
    client: &Client,
    store: &crate::store::Store,
    pool: &std::sync::Mutex<crate::pool::PoolCore>,
    key: &str,
) -> Result<Option<usize>, ApiError> {
    let models = exclude_served(fetch_catalog(client, key).await?, &served_elsewhere(store));
    if models.is_empty() {
        return Ok(None);
    }
    store.set_catalog(BackendId::OpenCode, &models);
    let ids: Vec<String> = models.iter().map(|m| m.id.clone()).collect();
    pool.lock().unwrap().set_catalog(BackendId::OpenCode, ids);
    Ok(Some(models.len()))
}

/// @cc [owner:ghuntley,label:pool] opencode-plan-from-usage
/// `plan_from_usage` MUST return the `usage.opencode.billing_source` of a response body's usage
/// object (`go`, `go-plus`), lowercased, or None; it MUST NOT make any call.
pub fn plan_from_usage(usage: &Value) -> Option<String> {
    usage
        .get("opencode")
        .and_then(|o| o.get("billing_source"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= 32)
}

pub struct OpenCodeBackend {
    pub cooldown_ms: i64,
}

impl Backend for OpenCodeBackend {
    fn id(&self) -> BackendId {
        BackendId::OpenCode
    }

    fn yields_shared_models(&self) -> bool {
        true
    }

    fn surfaces(&self) -> &'static [Surface] {
        &[Surface::OpenAI]
    }

    fn default_cooldown_ms(&self) -> i64 {
        self.cooldown_ms
    }

    fn rewrite_url(&self, path: &str, _account: &Account) -> String {
        // The proxy's routes are nested under `/v1`, so the path arrives without it.
        let path = if path.starts_with("/v1/") {
            path.to_string()
        } else {
            format!("/v1{path}")
        };
        format!("{}{path}", api_base())
    }

    /// @cc [owner:ghuntley,label:proxy] opencode-headers
    /// Outbound OpenCode requests MUST carry the account's key as a bearer credential, our own
    /// `underclass/<version>` user agent (never another client's), and an `x-opencode-session`
    /// chosen by `session_id`.
    fn inject_headers(
        &self,
        _account: &Account,
        token: &str,
        sticky: Option<&str>,
        _body: &Value,
        client: &HeaderMap,
        headers: &mut HeaderMap,
    ) {
        if let Ok(value) = http::HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(http::header::AUTHORIZATION, value);
        }
        headers.insert(
            http::header::USER_AGENT,
            http::HeaderValue::from_static(USER_AGENT),
        );
        if let Ok(value) = http::HeaderValue::from_str(&session_id(client, sticky)) {
            headers.insert(SESSION_HEADER, value);
        }
    }

    /// For streamed chat completions, request final usage unless the client chose already.
    fn auto_stream_usage(&self, path: &str, body: &mut Value) -> bool {
        if !path.ends_with("/chat/completions")
            || body.get("stream").and_then(Value::as_bool) != Some(true)
        {
            return false;
        }
        let Some(obj) = body.as_object_mut() else {
            return false;
        };
        match obj.get_mut("stream_options") {
            Some(options) => {
                let Some(options) = options.as_object_mut() else {
                    return false;
                };
                if options.contains_key("include_usage") {
                    return false;
                }
                options.insert("include_usage".into(), Value::Bool(true));
            }
            None => {
                obj.insert(
                    "stream_options".into(),
                    serde_json::json!({"include_usage": true}),
                );
            }
        }
        true
    }

    /// @cc [owner:ghuntley,label:pool] opencode-classify
    /// 401/403 MUST be AuthFailed; 429 MUST be QuotaExhausted (Retry-After or the default
    /// cooldown; the usage poll then moves the deadline to the meters' reset); 5xx MUST be
    /// Transient. Every other status, including a 400 `MissingSessionID`, MUST be Ok so a
    /// request error never cools the account.
    fn classify(&self, status: u16, _body: &str, headers: &HeaderMap, now_ms: i64) -> Outcome {
        match status {
            401 | 403 => Outcome::AuthFailed,
            429 => Outcome::QuotaExhausted {
                until_ms: crate::health::parse_retry_after_headers(headers, now_ms)
                    .unwrap_or_else(|| now_ms.saturating_add(self.cooldown_ms))
                    .max(now_ms),
            },
            s if s >= 500 => Outcome::Transient,
            _ => Outcome::Ok,
        }
    }

    fn plan_from_usage(&self, usage: &Value) -> Option<String> {
        plan_from_usage(usage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn backend() -> OpenCodeBackend {
        OpenCodeBackend { cooldown_ms: 1_000 }
    }

    fn account(status: AccountStatus, reset_at: i64) -> Account {
        let mut a = crate::flows::new_account(BackendId::OpenCode, "go".into());
        a.status = status;
        a.reset_at = reset_at;
        a
    }

    fn headers_for(client: &HeaderMap, sticky: Option<&str>) -> HeaderMap {
        let mut out = HeaderMap::new();
        backend().inject_headers(
            &account(AccountStatus::Healthy, 0),
            "sk-test",
            sticky,
            &json!({}),
            client,
            &mut out,
        );
        out
    }

    #[test]
    fn urls_target_the_go_openai_base() {
        let a = account(AccountStatus::Healthy, 0);
        assert_eq!(
            backend().rewrite_url("/chat/completions", &a),
            "https://opencode.ai/inference/go/openai/v1/chat/completions"
        );
        assert_eq!(
            backend().rewrite_url("/v1/responses", &a),
            "https://opencode.ai/inference/go/openai/v1/responses"
        );
    }

    #[test]
    fn headers_carry_key_own_user_agent_and_a_session() {
        let out = headers_for(&HeaderMap::new(), Some("cache-1"));
        assert_eq!(out["authorization"], "Bearer sk-test");
        let ua = out["user-agent"].to_str().unwrap();
        assert!(ua.starts_with("underclass/"));
        assert!(
            !ua.contains("opencode"),
            "never impersonate the OpenCode CLI"
        );
        assert_eq!(out[SESSION_HEADER], "cache-1");
    }

    #[test]
    fn session_prefers_client_header_then_sticky_then_fresh() {
        let mut client = HeaderMap::new();
        client.insert(SESSION_HEADER, "client-sess".parse().unwrap());
        assert_eq!(
            headers_for(&client, Some("cache-1"))[SESSION_HEADER],
            "client-sess"
        );
        client.insert(SESSION_HEADER, "  ".parse().unwrap());
        assert_eq!(
            headers_for(&client, Some("cache-1"))[SESSION_HEADER],
            "cache-1"
        );
        let a = headers_for(&HeaderMap::new(), None);
        let b = headers_for(&HeaderMap::new(), None);
        assert!(!a[SESSION_HEADER].is_empty());
        assert_ne!(a[SESSION_HEADER], b[SESSION_HEADER], "fresh per request");
        assert!(!headers_for(&HeaderMap::new(), Some(""))[SESSION_HEADER].is_empty());
        assert!(!headers_for(&HeaderMap::new(), Some("bad\nvalue"))[SESSION_HEADER].is_empty());
    }

    #[test]
    fn classify_separates_quota_auth_transient_and_request_errors() {
        let h = HeaderMap::new();
        let b = backend();
        assert_eq!(b.classify(401, "", &h, 10), Outcome::AuthFailed);
        assert_eq!(b.classify(403, "", &h, 10), Outcome::AuthFailed);
        assert_eq!(
            b.classify(429, "", &h, 10),
            Outcome::QuotaExhausted { until_ms: 1_010 }
        );
        let mut retry = HeaderMap::new();
        retry.insert("retry-after", "30".parse().unwrap());
        assert_eq!(
            b.classify(429, "", &retry, 10),
            Outcome::QuotaExhausted { until_ms: 30_010 }
        );
        assert_eq!(b.classify(502, "", &h, 10), Outcome::Transient);
        assert_eq!(b.classify(529, "", &h, 10), Outcome::Transient);
        let missing = r#"{"type":"error","error":{"type":"MissingSessionID"}}"#;
        assert_eq!(b.classify(400, missing, &h, 10), Outcome::Ok);
        assert_eq!(b.classify(200, "", &h, 10), Outcome::Ok);
    }

    #[test]
    fn stream_usage_is_requested_only_for_streamed_chat() {
        let b = backend();
        let mut body = json!({"stream": true});
        assert!(b.auto_stream_usage("/chat/completions", &mut body));
        assert_eq!(body["stream_options"]["include_usage"], true);
        let mut explicit = json!({"stream": true, "stream_options": {"include_usage": false}});
        assert!(!b.auto_stream_usage("/chat/completions", &mut explicit));
        assert_eq!(explicit["stream_options"]["include_usage"], false);
        let mut plain = json!({"stream": false});
        assert!(!b.auto_stream_usage("/chat/completions", &mut plain));
        let mut responses = json!({"stream": true});
        assert!(!b.auto_stream_usage("/responses", &mut responses));
    }

    const USAGE: &str = r#"{"usage":{
        "rolling":{"status":"ok","percent":0,"resetsAt":"2026-11-28T07:24:06.190Z"},
        "weekly":{"status":"ok","percent":12.5,"resetsAt":"2026-11-30T00:00:00.000Z"},
        "monthly":{"status":"ok","percent":50,"resetsAt":"2026-12-14T13:15:23.000Z"}}}"#;

    #[test]
    fn usage_meters_are_parsed() {
        let snap = parse_usage(&serde_json::from_str(USAGE).unwrap(), 5);
        assert_eq!(snap.rolling.status.as_deref(), Some("ok"));
        assert_eq!(snap.weekly.percent, Some(12.5));
        assert_eq!(snap.weekly.resets_at_ms, Some(1_795_996_800_000));
        assert_eq!(snap.monthly.percent, Some(50.0));
        assert_eq!(snap.observed_at_ms, 5);
        let view = usage_view(&snap, Some("go-plus"));
        assert_eq!(view["plan"], "go-plus");
        assert_eq!(view["monthly"]["utilization"], 0.5);
        let empty = parse_usage(&json!({"usage": {"rolling": {"percent": "x"}}}), 0);
        assert_eq!(empty.rolling, Meter::default());
        assert_eq!(parse_usage(&json!(null), 0).weekly, Meter::default());
    }

    #[test]
    fn limited_meter_cools_until_its_reset_and_never_shortens() {
        let mut snap = parse_usage(&serde_json::from_str(USAGE).unwrap(), 0);
        let now = 1_795_800_000_000;
        assert_eq!(
            snap.cooling_transition(&account(AccountStatus::Healthy, 0), now),
            None
        );
        snap.rolling.status = Some("rate-limited".into());
        assert_eq!(
            snap.cooling_transition(&account(AccountStatus::Healthy, 0), now),
            Some((AccountStatus::Cooling, snap.rolling.resets_at_ms.unwrap()))
        );
        snap.weekly.percent = Some(100.0);
        assert_eq!(
            snap.cooling_transition(&account(AccountStatus::Healthy, 0), now),
            Some((AccountStatus::Cooling, snap.weekly.resets_at_ms.unwrap())),
            "the latest limiting reset wins"
        );
        let later = snap.weekly.resets_at_ms.unwrap() + 1;
        assert_eq!(
            snap.cooling_transition(&account(AccountStatus::Cooling, later), now),
            None,
            "never shortens"
        );
        for status in [AccountStatus::AuthError, AccountStatus::Disabled] {
            assert_eq!(snap.cooling_transition(&account(status, 0), now), None);
        }
    }

    #[test]
    fn cooling_account_is_readmitted_only_when_all_meters_are_ok() {
        let snap = parse_usage(&serde_json::from_str(USAGE).unwrap(), 0);
        let cooling = account(AccountStatus::Cooling, i64::MAX);
        assert_eq!(
            snap.cooling_transition(&cooling, 0),
            Some((AccountStatus::Healthy, 0))
        );
        let mut partial = snap.clone();
        partial.monthly = Meter::default();
        assert_eq!(partial.cooling_transition(&cooling, 0), None);
    }

    #[test]
    fn catalog_keeps_chat_models_and_drops_embeddings_and_served_ids() {
        let body = json!({"data": [
            {"id": "glm-5.3-flash", "type": "chat", "name": "GLM", "limit": {"context": 1000000, "output": 131072}},
            {"id": "gpt-6-luna", "type": "chat", "limit": {"context": 1050000, "input": 922000, "output": 128000}},
            {"id": "text-embedding-3-small", "type": "embedding", "limit": {"context": 8192}},
            {"id": "qwen3-embedding-8b"},
            {"id": "gpt-6-luna-decision", "type": "decision"},
            {"id": ""},
            {"name": "no id"},
            {"id": "legacy-chat"}
        ]});
        let models = parse_models_response(&body);
        let ids: Vec<&str> = models.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(ids, ["glm-5.3-flash", "gpt-6-luna", "legacy-chat"]);
        let luna = &models[1];
        assert_eq!(
            (luna.context, luna.input, luna.output),
            (1_050_000, 922_000, 128_000)
        );
        assert_eq!(models[0].input, 1_000_000);
        let served: HashSet<String> = ["legacy-chat".to_string()].into();
        let kept: Vec<String> = exclude_served(models, &served)
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(
            kept,
            ["glm-5.3-flash"],
            "served ids and first-party families drop"
        );
        let families = parse_models_response(&json!({"data": [
            {"id": "claude-haiku-5-5", "type": "chat"}, {"id": "GPT-5.6-luna", "type": "chat"},
            {"id": "kimi-k3", "type": "chat"}
        ]}));
        let kept: Vec<String> = exclude_served(families, &HashSet::new())
            .into_iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(kept, ["kimi-k3"]);
        assert!(parse_models_response(&json!({"data": "x"})).is_empty());
    }

    #[test]
    fn plan_comes_from_the_billing_source() {
        let usage = json!({"prompt_tokens": 1, "opencode": {"billing_source": "Go-Plus"}});
        assert_eq!(plan_from_usage(&usage).as_deref(), Some("go-plus"));
        assert_eq!(plan_from_usage(&json!({"prompt_tokens": 1})), None);
        assert_eq!(
            plan_from_usage(&json!({"opencode": {"billing_source": ""}})),
            None
        );
    }
}
