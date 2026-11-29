//! Google Antigravity subscriptions (Google AI Pro / Ultra) as a pooled backend (ADR 0029).
//!
//! Antigravity's quota is served by the Cloud Code Assist private API (`v1internal`) to the
//! Antigravity Hub's OAuth client. underclass signs each account in with that client (a
//! paste-back PKCE flow), resolves the account's Cloud Code project, and serves the Gemini API
//! surface by wrapping each client request in the Cloud Code envelope and unwrapping each reply.

use crate::flows::{FlowRegistry, FlowState, OAuthState};
use crate::models::{Account, AccountStatus, BackendId, ModelInfo, Outcome, Surface, now_ms};
use crate::provider::{Admission, Backend, BodyContext, BodyTransform};
use crate::store::Store;
use crate::usage::UsageDialect;
use http::HeaderMap;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::sync::{Mutex, OnceLock};

/// The Antigravity Hub's public OAuth client id (an installed-app client).
pub const DEFAULT_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
pub const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v2/userinfo?alt=json";
/// The Hub's loopback redirect. On a server nothing listens there: the browser shows an error
/// page whose address carries the code, and the operator pastes that address back.
pub const REDIRECT_URI: &str = "http://localhost:51121/oauth-callback";
pub const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform \
https://www.googleapis.com/auth/userinfo.email \
https://www.googleapis.com/auth/userinfo.profile \
https://www.googleapis.com/auth/aicode \
https://www.googleapis.com/auth/cclog \
https://www.googleapis.com/auth/experimentsandconfigs";
/// The Cloud Code host consumer Hub clients use for every call.
pub const API_BASE: &str = "https://daily-cloudcode-pa.googleapis.com";
/// The project the Hub falls back to when an account reports none.
pub const FALLBACK_PROJECT: &str = "rising-fact-p41fc";
/// The Hub release reported when none is configured. Cloud Code serves newer models only to
/// recent Hub versions, so this moves with the Hub's releases (`antigravity_hub_version`).
pub const DEFAULT_HUB_VERSION: &str = "2.35.2";
/// Build changelists of Hub releases, oldest first. A version and its changelist always travel
/// together: an unmapped version falls back to the newest mapped pair, never to a version
/// without `cl=` or with another build's changelist.
const HUB_CHANGELISTS: &[(&str, &str)] = &[
    ("2.23.0", "998057262"),
    ("2.24.0", "1000335682"),
    ("2.29.0", "1013060670"),
    ("2.32.1", "1021296516"),
    ("2.32.2", "1022991777"),
    ("2.33.0", "1023160026"),
    ("2.34.0", "1026637980"),
    ("2.35.0", "1028447422"),
    ("2.35.1", "1029194470"),
    ("2.35.2", "1029311855"),
];

/// Operator settings for the backend, read once from the config at startup.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    pub client_id: Option<String>,
    /// The Hub OAuth client's secret. Google requires it for installed-app clients; it is public
    /// in the Hub, but it is not committed here: set `UNDERCLASS_ANTIGRAVITY_CLIENT_SECRET` or
    /// `antigravity_client_secret` in the config file.
    pub client_secret: Option<String>,
    pub hub_version: Option<String>,
    /// Text prepended to every request's system instruction, for an upstream that requires the
    /// Hub's own instruction. Empty by default: underclass does not change the client's prompt.
    pub system_prefix: Option<String>,
    /// Whether other agents' self-introductions are removed from system instructions (default
    /// on): Google answers them with a bare 429 and has suspended accounts after such refusals.
    pub identity_filter: Option<bool>,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Installs the operator settings. Later calls are ignored.
pub fn configure(settings: Settings) {
    let _ = SETTINGS.set(settings);
}

fn settings() -> Settings {
    SETTINGS.get().cloned().unwrap_or_default()
}

fn client_id() -> String {
    settings()
        .client_id
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CLIENT_ID.to_string())
}

fn client_secret() -> Result<String, AuthError> {
    settings()
        .client_secret
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("UNDERCLASS_ANTIGRAVITY_CLIENT_SECRET")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            AuthError::Failed(
                "the Antigravity client secret is not configured: set \
UNDERCLASS_ANTIGRAVITY_CLIENT_SECRET or antigravity_client_secret"
                    .into(),
            )
        })
}

/// The Cloud Code API base. Overridable so tests can point at a mock upstream.
pub fn api_base() -> String {
    std::env::var("UNDERCLASS_ANTIGRAVITY_UPSTREAM").unwrap_or_else(|_| API_BASE.to_string())
}

fn token_url() -> String {
    std::env::var("UNDERCLASS_ANTIGRAVITY_TOKEN_URL").unwrap_or_else(|_| TOKEN_URL.to_string())
}

/// @cc [owner:ghuntley,label:proxy] antigravity-hub-release
/// `hub_release` MUST return the requested version with its own changelist when the version is
/// mapped, and otherwise the newest mapped (version, changelist) pair, so a version is never
/// sent without its changelist or with another build's.
pub fn hub_release(version: &str) -> (&'static str, &'static str) {
    let newest = HUB_CHANGELISTS[HUB_CHANGELISTS.len() - 1];
    HUB_CHANGELISTS
        .iter()
        .find(|(release, _)| *release == version.trim())
        .copied()
        .unwrap_or(newest)
}

/// @cc [owner:ghuntley,label:proxy] antigravity-hub-user-agent
/// `hub_user_agent` MUST render a Hub release in the Hub's own format,
/// `antigravity/hub/<version> (aidev_client; os_type=darwin; arch=arm64; cl=<changelist>)`.
pub fn hub_user_agent(version: &str) -> String {
    let (version, cl) = hub_release(version);
    format!("antigravity/hub/{version} (aidev_client; os_type=darwin; arch=arm64; cl={cl})")
}

fn configured_version() -> String {
    settings()
        .hub_version
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_HUB_VERSION.to_string())
}

fn current_user_agent() -> String {
    hub_user_agent(&configured_version())
}

fn hub_version() -> String {
    hub_release(&configured_version()).0.to_string()
}

/// An HTTP/1.1-only client with a small idle pool, as the Hub connects. Each account gets its
/// own for generation (no overall timeout: a stream may run long), so no connection ever
/// carries two Google identities.
pub fn hub_client() -> Client {
    Client::builder()
        .http1_only()
        .pool_max_idle_per_host(2)
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default()
}

/// How long one control call (sign-in, project, model list) may take before it fails.
pub const CONTROL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// A client for one account's control calls: like `hub_client`, with an overall timeout so a
/// stalled Google endpoint cannot hold up a sign-in or the server's startup.
pub fn hub_control_client() -> Client {
    Client::builder()
        .http1_only()
        .pool_max_idle_per_host(2)
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(CONTROL_TIMEOUT)
        .build()
        .unwrap_or_default()
}

/// The OAuth token endpoint client, shared: token exchange and refresh go to Google's OAuth
/// host, not to Cloud Code.
fn oauth_client() -> &'static Client {
    static OAUTH: OnceLock<Client> = OnceLock::new();
    OAUTH.get_or_init(hub_control_client)
}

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

// ---------------------------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------------------------

fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// @cc [owner:ghuntley,label:auth] antigravity-authorize-url
/// `authorize_url` MUST request an offline (refresh-token) grant with forced consent, the Hub's
/// client id, redirect URI and scopes, and an S256 PKCE challenge bound to the flow's state.
pub fn authorize_url(pkce: &crate::claude::Pkce) -> String {
    format!(
        "{AUTHORIZE_URL}?client_id={}&response_type=code&redirect_uri={}&scope={}\
&code_challenge={}&code_challenge_method=S256&state={}&access_type=offline&prompt=consent",
        encode_component(&client_id()),
        encode_component(REDIRECT_URI),
        encode_component(SCOPES),
        encode_component(&pkce.challenge),
        encode_component(&pkce.state),
    )
}

#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
}

async fn token_request(
    client: &Client,
    form: &[(&str, &str)],
    secrets: &[&str],
) -> Result<TokenResponse, AuthError> {
    let _ = client;
    let resp = oauth_client()
        .post(token_url())
        .form(form)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(crate::oauth::TokenEndpointError::from_response(resp, secrets)
            .await
            .into());
    }
    Ok(resp.json().await?)
}

/// Exchanges the pasted authorization code for tokens.
pub async fn exchange(
    client: &Client,
    code: &str,
    verifier: &str,
) -> Result<TokenResponse, AuthError> {
    let secret = client_secret()?;
    let id = client_id();
    token_request(
        client,
        &[
            ("client_id", id.as_str()),
            ("client_secret", secret.as_str()),
            ("code", code),
            ("grant_type", "authorization_code"),
            ("redirect_uri", REDIRECT_URI),
            ("code_verifier", verifier),
        ],
        &[code, verifier, secret.as_str()],
    )
    .await
}

/// @cc [owner:ghuntley,label:auth] antigravity-refresh
/// `refresh` MUST use the refresh-token grant with the Hub's client id and secret and MUST NOT
/// request scopes; Google keeps the refresh token, so a response without one keeps the stored
/// token (the caller persists `refresh_token` only when present).
pub async fn refresh(client: &Client, refresh_token: &str) -> Result<TokenResponse, AuthError> {
    let secret = client_secret()?;
    let id = client_id();
    token_request(
        client,
        &[
            ("client_id", id.as_str()),
            ("client_secret", secret.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ],
        &[refresh_token, secret.as_str()],
    )
    .await
}

/// The signed-in Google account's address, used as the account label.
pub async fn fetch_email(client: &Client, token: &str) -> Result<Option<String>, AuthError> {
    let resp = client
        .get(USERINFO_URL)
        .bearer_auth(token)
        .header(http::header::USER_AGENT, current_user_agent())
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    let body: Value = resp.json().await?;
    Ok(body
        .get("email")
        .and_then(Value::as_str)
        .map(str::to_string))
}

// ---------------------------------------------------------------------------------------------
// Project and plan
// ---------------------------------------------------------------------------------------------

async fn post_internal(
    client: &Client,
    token: &str,
    method: &str,
    body: &Value,
    user_agent: &str,
    extra: &[(&str, &str)],
) -> Result<Value, AuthError> {
    let mut request = client
        .post(format!("{}/v1internal:{method}", api_base()))
        .bearer_auth(token)
        .header(http::header::USER_AGENT, user_agent)
        .header(http::header::CONTENT_TYPE, "application/json");
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let resp = request.json(body).send().await?;
    if !resp.status().is_success() {
        return Err(AuthError::Status(resp.status().as_u16()));
    }
    Ok(resp.json().await?)
}

fn project_id(value: Option<&Value>) -> Option<String> {
    let value = value?;
    value
        .as_str()
        .or_else(|| value.get("id").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// What `loadCodeAssist` reports about an account.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CodeAssist {
    pub project: Option<String>,
    pub plan: Option<String>,
    /// The tier to onboard with when the account has no project yet.
    pub onboard_tier: String,
}

/// @cc [owner:ghuntley,label:auth] antigravity-plan-from-tier
/// `plan_for_tier` MUST map a Cloud Code tier id or name to a plan label: one naming `ultra` to
/// `ultra`, one naming `pro` to `pro`, `free-tier` (or a name containing `free`) to `free`, and
/// any other non-empty id to itself, sanitized. A paid tier, when the payload has one, MUST win
/// over the current tier, so a paid account is never labeled `free` and gated out.
pub fn plan_for_tier(tier: &str) -> Option<String> {
    let lower = tier.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("ultra") {
        Some("ultra".into())
    } else if lower.contains("pro") {
        Some("pro".into())
    } else if lower.contains("free") {
        Some("free".into())
    } else {
        crate::usage::sanitize_code(&lower)
    }
}

fn tier_label(tier: Option<&Value>) -> Option<String> {
    let tier = tier?;
    tier.get("id")
        .and_then(Value::as_str)
        .or_else(|| tier.get("name").and_then(Value::as_str))
        .and_then(plan_for_tier)
}

/// Reads a `loadCodeAssist` payload.
pub fn parse_code_assist(body: &Value) -> CodeAssist {
    let plan = tier_label(body.get("paidTier")).or_else(|| tier_label(body.get("currentTier")));
    let allowed = body
        .get("allowedTiers")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let onboard_tier = allowed
        .iter()
        .find(|t| t.get("isDefault").and_then(Value::as_bool) == Some(true))
        .or_else(|| allowed.first())
        .and_then(|t| t.get("id").and_then(Value::as_str))
        .or_else(|| {
            body.get("currentTier")
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str)
        })
        .unwrap_or("free-tier")
        .to_string();
    CodeAssist {
        project: project_id(body.get("cloudaicompanionProject")),
        plan,
        onboard_tier,
    }
}

pub async fn load_code_assist(client: &Client, token: &str) -> Result<CodeAssist, AuthError> {
    let body = post_internal(
        client,
        token,
        "loadCodeAssist",
        &json!({"metadata": {"ideType": "ANTIGRAVITY"}}),
        &current_user_agent(),
        &[],
    )
    .await?;
    Ok(parse_code_assist(&body))
}

/// How many times `onboardUser` is posted before giving up, as the Hub does.
const ONBOARD_ATTEMPTS: u32 = 5;

/// Provisions the account's managed project, polling the long-running operation.
pub async fn onboard(client: &Client, token: &str, tier: &str) -> Result<Option<String>, AuthError> {
    let body = json!({
        "tier_id": tier,
        "metadata": {
            "ide_type": "ANTIGRAVITY",
            "ide_version": hub_version(),
            "ide_name": "antigravity",
        },
    });
    let user_agent = format!("{} google-api-nodejs-client/10.3.0", current_user_agent());
    let extra = [("accept", "*/*"), ("x-goog-api-client", "gl-node/22.21.1")];
    for attempt in 0..ONBOARD_ATTEMPTS {
        let payload =
            post_internal(client, token, "onboardUser", &body, &user_agent, &extra).await?;
        if payload.get("done").and_then(Value::as_bool) == Some(true) {
            return Ok(project_id(
                payload
                    .get("response")
                    .and_then(|r| r.get("cloudaicompanionProject")),
            ));
        }
        if attempt + 1 < ONBOARD_ATTEMPTS {
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    }
    Ok(None)
}

/// The account's project and plan, provisioning a project when it has none.
pub async fn resolve_project(client: &Client, token: &str) -> Result<CodeAssist, AuthError> {
    let mut assist = load_code_assist(client, token).await?;
    if assist.project.is_none() {
        assist.project = onboard(client, token, &assist.onboard_tier).await?;
    }
    Ok(assist)
}

// ---------------------------------------------------------------------------------------------
// Models and quota
// ---------------------------------------------------------------------------------------------

/// One model an account may call, with its quota as `fetchAvailableModels` reports it.
#[derive(Clone, Debug)]
pub struct ModelQuota {
    pub info: ModelInfo,
    /// Fraction of the model's quota left, 0.0 to 1.0; None when the upstream reports no quota.
    pub remaining: Option<f64>,
    pub resets_at_ms: Option<i64>,
}

/// @cc [owner:ghuntley,label:pool] antigravity-catalog-gemini-only
/// `parse_available_models` MUST keep only enabled models whose id starts with `gemini-`, so an
/// Antigravity account never takes traffic meant for a Claude or other first-party subscription.
/// A `quotaInfo` without `remainingFraction` MUST read as 0 remaining (proto3 omits zero), a
/// missing `quotaInfo` as unknown, and a fraction MUST be clamped to 0..=1.
pub fn parse_available_models(body: &Value) -> Vec<ModelQuota> {
    let Some(models) = body.get("models").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<ModelQuota> = models
        .iter()
        .filter(|(id, _)| id.starts_with("gemini-"))
        .filter(|(_, entry)| entry.get("disabled").and_then(Value::as_bool) != Some(true))
        .map(|(id, entry)| {
            let quota = entry.get("quotaInfo").filter(|q| q.is_object());
            let remaining = quota.map(|q| {
                q.get("remainingFraction")
                    .and_then(Value::as_f64)
                    .filter(|f| f.is_finite())
                    .unwrap_or(0.0)
                    .clamp(0.0, 1.0)
            });
            let resets_at_ms = quota
                .and_then(|q| q.get("resetTime"))
                .and_then(Value::as_str)
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.timestamp_millis());
            let context = entry.get("maxTokens").and_then(Value::as_i64).unwrap_or(0);
            let output = entry
                .get("maxOutputTokens")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            ModelQuota {
                info: ModelInfo {
                    id: id.clone(),
                    name: entry
                        .get("displayName")
                        .and_then(Value::as_str)
                        .unwrap_or(id)
                        .to_string(),
                    context,
                    input: context,
                    output,
                },
                remaining,
                resets_at_ms,
            }
        })
        .collect();
    out.sort_by(|a, b| a.info.id.cmp(&b.info.id));
    out
}

/// @cc [owner:ghuntley,label:pool] antigravity-quota-cooldowns
/// `quota_cooldowns` MUST return one `(model, until_ms)` pair for every model whose remaining
/// quota is known to be 0 and whose reset lies after `now_ms`, with `until_ms` the reset, and for
/// every model of `catalog` that the account does not list at all, with `until_ms` equal to
/// `now_ms + absent_ms`. A model with quota left, or with unknown quota, MUST yield nothing.
pub fn quota_cooldowns(
    models: &[ModelQuota],
    catalog: &[String],
    now_ms: i64,
    absent_ms: i64,
) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = models
        .iter()
        .filter_map(|m| {
            let reset = m.resets_at_ms?;
            (m.remaining == Some(0.0) && reset > now_ms).then(|| (m.info.id.clone(), reset))
        })
        .collect();
    for id in catalog {
        if !models.iter().any(|m| &m.info.id == id) {
            out.push((id.clone(), now_ms.saturating_add(absent_ms)));
        }
    }
    out
}

pub async fn fetch_available_models(
    client: &Client,
    token: &str,
    project: &str,
) -> Result<Vec<ModelQuota>, AuthError> {
    let body = post_internal(
        client,
        token,
        "fetchAvailableModels",
        &json!({"project": project}),
        &current_user_agent(),
        &[],
    )
    .await?;
    Ok(parse_available_models(&body))
}

/// The admin UI's view of an account's model quota.
pub fn usage_view(models: &[ModelQuota], plan: Option<&str>) -> Value {
    json!({
        "kind": "antigravity",
        "plan": plan,
        "models": models.iter().map(|m| json!({
            "id": m.info.id,
            "name": m.info.name,
            "remaining": m.remaining,
            "resets_at_ms": m.resets_at_ms,
        })).collect::<Vec<_>>(),
    })
}

/// The project a request is billed to: the account's own, else the Hub's fallback.
pub fn account_project(account: &Account) -> String {
    account
        .account_id
        .clone()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| FALLBACK_PROJECT.to_string())
}

/// How long a model an Antigravity account does not list stays cooled on it after a model-list
/// read; a 404 renews it per request.
pub const ABSENT_MODEL_COOLDOWN_MS: i64 = 60 * 60 * 1000;
/// The least time between two model-list reads of one account, so a stuck refresh button or a
/// script cannot flood Google with quota probes.
pub const MIN_REFRESH_INTERVAL_MS: i64 = 60 * 1000;

/// Why a model-list read did not happen or did not succeed.
#[derive(Debug, PartialEq, Eq)]
pub enum RefreshError {
    /// The breaker has tripped: no call is made to any account.
    Paused,
    /// The account is refused, disabled or unknown: no call is made.
    NotEligible,
    /// The account was read less than `MIN_REFRESH_INTERVAL_MS` ago; retry after this many ms.
    TooSoon(i64),
    /// Google refused the read (403): the account is now refused.
    Refused,
    Failed(String),
}

/// Per account: when its model list was last sent for, and whether a read is in progress.
#[derive(Default)]
struct RefreshState {
    last_sent_ms: Option<i64>,
    in_progress: bool,
}

fn refresh_states() -> &'static Mutex<std::collections::HashMap<String, RefreshState>> {
    static STATES: OnceLock<Mutex<std::collections::HashMap<String, RefreshState>>> =
        OnceLock::new();
    STATES.get_or_init(Default::default)
}

/// Serializes catalog merges with their publication to the pool, so two reads never drop each
/// other's additions or publish out of order.
pub fn catalog_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(Default::default)
}

/// Clears an account's in-progress mark however its read ends, cancellation included.
struct InProgress(String);

impl Drop for InProgress {
    fn drop(&mut self) {
        if let Some(state) = refresh_states().lock().unwrap().get_mut(&self.0) {
            state.in_progress = false;
        }
    }
}

/// How long one whole read (token and model list) may take.
pub const REFRESH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

fn eligible_now(
    state: &crate::proxy::AppState,
    backend: &dyn Backend,
    account_id: &str,
) -> Result<Account, RefreshError> {
    if !backend.accepts_client(&HeaderMap::new(), &Value::Null) {
        return Err(RefreshError::Paused);
    }
    let account = state
        .store
        .get_account(account_id)
        .ok_or(RefreshError::NotEligible)?;
    if account.backend != BackendId::Antigravity
        || !matches!(account.status, AccountStatus::Healthy | AccountStatus::Cooling)
    {
        return Err(RefreshError::NotEligible);
    }
    Ok(account)
}

/// Marks an account refused by Google, in the store whether or not the pool holds it yet, and
/// in the pool when it does, and counts the refusal toward the breaker.
fn refuse_account(state: &crate::proxy::AppState, backend: &dyn Backend, account: &Account) {
    let _ = backend.stream_failure_outcome("permission_denied", now_ms());
    backend.account_refused(&account.id);
    {
        // Under the pool lock, so the housekeeping sync (which holds it while it copies the
        // store into the pool) cannot overwrite the refusal with an older snapshot.
        let mut pool = state.pool.lock().unwrap();
        state
            .store
            .update_account_status(&account.id, AccountStatus::AuthError, 0);
        pool.set_status(&account.id, AccountStatus::AuthError, 0);
    }
    crate::logging::log_account_state(
        &account.id,
        Some(&account.label),
        "auth_error",
        "Google refused the model list (403)",
    );
}

/// @cc [owner:ghuntley,label:pool] antigravity-publish-models
/// `publish_models` MUST store an account's quota view, merge its models into the catalog and
/// publish the catalog to the pool under `catalog_lock`, cool the models it has exhausted on it,
/// and cool on every account with a stored view the catalog models that account did not list.
/// It makes no upstream call.
pub fn publish_models(state: &crate::proxy::AppState, account: &Account, models: &[ModelQuota]) {
    state.observations.lock().unwrap().insert(
        account.id.clone(),
        usage_view(models, account.plan.as_deref()),
    );
    let _catalog = catalog_lock().lock().unwrap();
    let ids = merge_catalog(&state.store, models);
    let now = now_ms();
    let exhausted = quota_cooldowns(models, &[], now, ABSENT_MODEL_COOLDOWN_MS);
    // Every account read so far (its last model list is its stored view) is cooled for
    // the catalog models it did not list, so a model that a later read adds is covered.
    let listed: Vec<(String, std::collections::HashSet<String>)> = state
        .observations
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, view)| view.get("kind").and_then(Value::as_str) == Some("antigravity"))
        .map(|(id, view)| {
            let models = view
                .get("models")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|m| m.get("id").and_then(Value::as_str).map(str::to_string))
                .collect();
            (id.clone(), models)
        })
        .collect();
    let mut pool = state.pool.lock().unwrap();
    pool.set_catalog(BackendId::Antigravity, ids.clone());
    for (model, until) in exhausted {
        pool.report_model_quota(&account.id, &model, until);
    }
    for (other, its_models) in &listed {
        for model in ids.iter().filter(|m| !its_models.contains(*m)) {
            pool.report_model_quota(other, model, now.saturating_add(ABSENT_MODEL_COOLDOWN_MS));
        }
    }
}

/// @cc [owner:ghuntley,label:pool] antigravity-refresh-quota
/// `refresh_quota` MUST read one Antigravity account's model list and quota only when, both on
/// entry and again right before the call (after the token wait), the breaker admits requests
/// (else `Paused`) and the account, read from the store, is healthy or cooling (else
/// `NotEligible`); never while another read of it is in progress or within
/// `MIN_REFRESH_INTERVAL_MS` of its last call, measured at the call (else `TooSoon`, without a
/// call); and within `REFRESH_TIMEOUT` overall. On success it MUST store the view, merge the
/// models into the catalog and publish it under one lock, and cool on each account the catalog
/// models that account did not list at its last read. A 403 MUST mark the account refused in the
/// store (whether or not the pool holds it) and in the pool, and count toward the breaker.
pub async fn refresh_quota(
    state: &crate::proxy::AppState,
    account_id: &str,
) -> Result<usize, RefreshError> {
    let Some(backend) = state.backends.get(&BackendId::Antigravity).cloned() else {
        return Err(RefreshError::NotEligible);
    };
    eligible_now(state, &*backend, account_id)?;
    let _guard = {
        let mut states = refresh_states().lock().unwrap();
        let now = now_ms();
        states.retain(|_, s| {
            s.in_progress || s.last_sent_ms.is_some_and(|t| now - t < MIN_REFRESH_INTERVAL_MS)
        });
        let entry = states.entry(account_id.to_string()).or_default();
        if entry.in_progress {
            return Err(RefreshError::TooSoon(MIN_REFRESH_INTERVAL_MS));
        }
        if let Some(sent) = entry.last_sent_ms
            && now.saturating_sub(sent) < MIN_REFRESH_INTERVAL_MS
        {
            return Err(RefreshError::TooSoon(MIN_REFRESH_INTERVAL_MS - (now - sent)));
        }
        entry.in_progress = true;
        InProgress(account_id.to_string())
    };
    let read = async {
        let account = eligible_now(state, &*backend, account_id)?;
        let token = state
            .tokens
            .access_token(&account)
            .await
            .map_err(|e| RefreshError::Failed(e.to_string()))?;
        // The account may have been refused, or the breaker tripped, during the token wait.
        let account = eligible_now(state, &*backend, account_id)?;
        let client = backend.http_client(&account).unwrap_or_else(hub_control_client);
        if let Some(entry) = refresh_states().lock().unwrap().get_mut(account_id) {
            entry.last_sent_ms = Some(now_ms());
        }
        let fetched = fetch_available_models(&client, &token, &account_project(&account)).await;
        Ok::<_, RefreshError>((account, fetched))
    };
    let (account, fetched) = tokio::time::timeout(REFRESH_TIMEOUT, read)
        .await
        .map_err(|_| RefreshError::Failed("model list timed out".into()))??;
    match fetched {
        Err(AuthError::Status(403)) => {
            refuse_account(state, &*backend, &account);
            Err(RefreshError::Refused)
        }
        Err(e) => Err(RefreshError::Failed(e.to_string())),
        Ok(models) => {
            publish_models(state, &account, &models);
            Ok(models.len())
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Onboarding flow
// ---------------------------------------------------------------------------------------------

/// Starts the paste-back authorization flow: the user opens the returned URL, signs in, and
/// pastes the address of the page Google redirects to.
pub async fn start_flow(
    flows: FlowRegistry,
    replace_account: Option<String>,
) -> Result<String, AuthError> {
    client_secret()?;
    let pkce = crate::claude::new_pkce();
    let url = authorize_url(&pkce);
    Ok(flows.create_with_oauth(
        BackendId::Antigravity,
        FlowState::AwaitingCode { authorize_url: url },
        replace_account,
        Some(OAuthState {
            verifier: pkce.verifier,
            state: pkce.state,
        }),
    ))
}

/// Completes the flow with the redirect address (or code) the user pasted back.
/// Counts a sign-in refusal toward the breaker and quarantines the account being signed in
/// again, if any (`refuse_account` counts it then).
fn refuse_during_sign_in(
    state: &crate::proxy::AppState,
    backend: &dyn Backend,
    flow: &crate::flows::Flow,
) {
    match flow
        .replace_account
        .as_deref()
        .and_then(|id| state.store.get_account(id))
    {
        Some(existing) => refuse_account(state, backend, &existing),
        None => {
            let _ = backend.stream_failure_outcome("permission_denied", now_ms());
        }
    }
}

/// @cc [owner:ghuntley,label:auth] antigravity-sign-in-validated
/// `submit_code` MUST save an account, and report the flow authorized, only after the account's
/// model list was read successfully, and only while the breaker admits requests. Any failure of
/// that read, or of the project calls before it, MUST reject the sign-in without saving the new
/// credentials; a 401 or 403 from any of them MUST also count toward the breaker and mark the
/// account being signed in again (if any) refused. It MUST save under the pool lock, after
/// checking the breaker again and that the account's refusal generation is unchanged since the
/// sign-in began, so a refusal that arrived meanwhile is never overwritten. The models
/// read MUST be published through `publish_models`.
pub async fn submit_code(
    state: &crate::proxy::AppState,
    flow_id: &str,
    pasted: &str,
) -> Result<String, AuthError> {
    let store = state.store.clone();
    let flows = state.flows.clone();
    let Some(backend) = state.backends.get(&BackendId::Antigravity).cloned() else {
        return Err(AuthError::Failed("the Antigravity backend is not configured".into()));
    };
    let Some(flow) = flows.get(flow_id) else {
        return Err(AuthError::Failed("unknown flow".into()));
    };
    let Some(oauth) = flow.oauth.clone() else {
        return Err(AuthError::Failed("flow is not awaiting a code".into()));
    };
    let (code, returned_state) = crate::claude::split_pasted_code(pasted);
    if code.is_empty() {
        return Err(AuthError::Failed("no authorization code".into()));
    }
    if let Some(returned) = returned_state
        && returned != oauth.state
    {
        return Err(AuthError::Failed(
            "state mismatch: paste the whole address of the page you were sent to".into(),
        ));
    }
    if !backend.accepts_client(&HeaderMap::new(), &Value::Null) {
        return Err(AuthError::Failed(
            "the Antigravity breaker has tripped; check the log and restart before signing in".into(),
        ));
    }
    // The refusal version of the account being signed in again, read before any call: a refusal
    // that arrives while this sign-in runs raises it, and the commit below then refuses to save.
    let refusals_at_start = flow
        .replace_account
        .as_deref()
        .map(|id| state.pool.lock().unwrap().refusal_generation(id));
    // One client for this account's control calls, so no connection carries two identities.
    let client = hub_control_client();
    let tokens = exchange(&client, &code, &oauth.verifier).await?;
    let Some(refresh_token) = tokens.refresh_token.clone() else {
        return Err(AuthError::Failed(
            "Google returned no refresh token; sign in again".into(),
        ));
    };
    let ts = now_ms();
    let label = fetch_email(&client, &tokens.access_token)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "antigravity".into());
    let assist = match resolve_project(&client, &tokens.access_token).await {
        Ok(assist) => assist,
        Err(AuthError::Status(status @ (401 | 403))) => {
            refuse_during_sign_in(state, &*backend, &flow);
            return Err(AuthError::Failed(format!(
                "Google refused this account's project ({status}); nothing was saved"
            )));
        }
        Err(e) => return Err(e),
    };
    if assist.project.is_none() {
        return Err(AuthError::Failed(
            "Google did not provision an Antigravity project for this account; open Antigravity \
once with it, then sign in again"
                .into(),
        ));
    }
    let expires_at = ts + (tokens.expires_in.unwrap_or(3600) as i64) * 1000;

    let account = match flow
        .replace_account
        .as_deref()
        .and_then(|id| store.get_account(id))
    {
        Some(mut existing) => {
            existing.refresh_token = Some(refresh_token);
            existing.access_token = Some(tokens.access_token.clone());
            existing.expires_at = expires_at;
            existing.account_id = assist.project.clone().or(existing.account_id);
            existing.plan = assist.plan.clone().or(existing.plan);
            existing.status = AccountStatus::Healthy;
            existing.reset_at = 0;
            existing.token_refreshed_at = ts;
            existing.updated_at = ts;
            existing
        }
        None => {
            let mut account = crate::flows::new_account(BackendId::Antigravity, label);
            account.refresh_token = Some(refresh_token);
            account.access_token = Some(tokens.access_token.clone());
            account.expires_at = expires_at;
            account.account_id = assist.project.clone();
            account.plan = assist.plan.clone();
            account.token_refreshed_at = ts;
            account
        }
    };
    // Check the account before anything is saved: only a model list read successfully admits it,
    // so a refused or unverified account is never written back as healthy.
    if !backend.accepts_client(&HeaderMap::new(), &Value::Null) {
        return Err(AuthError::Failed("the Antigravity breaker has tripped; nothing was saved".into()));
    }
    let models = match fetch_available_models(&client, &tokens.access_token, &account_project(&account))
        .await
    {
        Ok(models) => models,
        Err(AuthError::Status(status @ (401 | 403))) => {
            refuse_during_sign_in(state, &*backend, &flow);
            return Err(AuthError::Failed(format!(
                "Google refused this account's model list ({status}); nothing was saved"
            )));
        }
        Err(e) => {
            return Err(AuthError::Failed(format!(
                "could not verify the account's models ({e}); nothing was saved, try again"
            )));
        }
    };
    // Commit under the pool lock, which every refusal also holds while it persists: check the
    // breaker and the refusal version, then save, with no refusal able to land in between.
    {
        let mut pool = state.pool.lock().unwrap();
        if !backend.accepts_client(&HeaderMap::new(), &Value::Null) {
            return Err(AuthError::Failed(
                "the Antigravity breaker has tripped; nothing was saved".into(),
            ));
        }
        if let (Some(id), Some(at_start)) = (flow.replace_account.as_deref(), refusals_at_start) {
            if pool.refusal_generation(id) != at_start {
                return Err(AuthError::Failed(
                    "Google refused this account while it was signing in; nothing was saved".into(),
                ));
            }
            if store.get_account(id).is_none() {
                return Err(AuthError::Failed(
                    "this account was removed while it was signing in; nothing was saved".into(),
                ));
            }
        }
        store.upsert_account(&account);
        if pool.account(&account.id).is_some() {
            pool.sync_account(account.clone());
        }
    }
    publish_models(state, &account, &models);
    flows.set_state(
        flow_id,
        FlowState::Authorized {
            account_id: account.id.clone(),
        },
    );
    Ok(account.id)
}

/// Adds an account's models to the backend's catalog. Every account's models stay listed; an
/// account that lacks one is cooled for it instead (`quota_cooldowns`).
pub fn merge_catalog(store: &Store, models: &[ModelQuota]) -> Vec<String> {
    let mut catalog = store.catalog(BackendId::Antigravity);
    for model in models {
        match catalog.iter_mut().find(|m| m.id == model.info.id) {
            Some(existing) => *existing = model.info.clone(),
            None => catalog.push(model.info.clone()),
        }
    }
    catalog.sort_by(|a, b| a.id.cmp(&b.id));
    store.set_catalog(BackendId::Antigravity, &catalog);
    catalog.into_iter().map(|m| m.id).collect()
}

// ---------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------

/// The ids that tie the requests of one conversation on one account together, as the Hub does.
#[derive(Clone, Debug)]
pub struct AgentSession {
    pub cascade: String,
    pub trajectory: String,
    last_ms: i64,
}

impl AgentSession {
    pub fn new() -> Self {
        Self {
            cascade: uuid::Uuid::new_v4().to_string(),
            trajectory: uuid::Uuid::new_v4().to_string(),
            last_ms: 0,
        }
    }

    /// A request timestamp that is strictly increasing within the session, so two parallel
    /// requests of one conversation never share a request id.
    pub fn stamp(&mut self, now_ms: i64) -> i64 {
        let stamp = now_ms.max(self.last_ms.saturating_add(1));
        self.last_ms = stamp;
        stamp
    }
}

impl Default for AgentSession {
    fn default() -> Self {
        Self::new()
    }
}

/// @cc [owner:ghuntley,label:proxy] antigravity-session-id
/// `session_id` MUST be the 64-bit FNV-1a hash of the conversation key and the account id, as a
/// signed decimal (the Hub's `request.sessionId` format), so one conversation gets a different
/// session id on each account and no id links two pooled accounts.
pub fn session_id(conversation: &str, account_id: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let input = format!("{conversation}\0{account_id}\0underclass:antigravity:session");
    for byte in input.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as i64).to_string()
}

/// Model turns and tool results so far, as the Hub counts its steps.
fn progress(contents: Option<&Value>) -> (usize, usize) {
    let mut turns = 0;
    let mut results = 0;
    for content in contents.and_then(Value::as_array).into_iter().flatten() {
        let model = content.get("role").and_then(Value::as_str) == Some("model");
        let mut generated = false;
        for part in content
            .get("parts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if part.get("functionResponse").is_some() || part.get("function_response").is_some() {
                results += 1;
            } else if model {
                generated = true;
            }
        }
        if generated {
            turns += 1;
        }
    }
    (turns, results)
}

/// Self-introductions of other agents. Google answers system prompts that claim another agent's
/// identity with a bare 429 and has suspended accounts after such refusals, so these lines are
/// removed when the identity filter is on.
const FOREIGN_IDENTITIES: &[&str] = &[
    "claude code",
    "claude agent",
    "anthropic's official cli",
    "codex",
    "opencode",
    "cline",
    "roo code",
    "kilo code",
    "hermes",
    "openclaw",
    "cursor",
    "aider",
    "goose",
    "copilot",
    "gemini cli",
    "the pi coding agent",
    "pi, a coding agent",
    "an expert coding assistant operating inside pi",
];

/// @cc [owner:ghuntley,label:proxy] antigravity-identity-filter
/// `strip_foreign_identity` MUST remove every line that begins (after whitespace) with `You are`
/// and names another agent from `FOREIGN_IDENTITIES` (case-insensitive), MUST keep every other
/// line byte for byte, and MUST return how many lines it removed.
pub fn strip_foreign_identity(text: &str) -> (String, usize) {
    let mut removed = 0;
    let kept: Vec<&str> = text
        .split_inclusive('\n')
        .filter(|line| {
            let lower = line.trim_start().to_ascii_lowercase();
            let foreign = lower.starts_with("you are")
                && FOREIGN_IDENTITIES.iter().any(|name| lower.contains(name));
            if foreign {
                removed += 1;
            }
            !foreign
        })
        .collect();
    (kept.concat(), removed)
}

fn filter_system(request: &mut Map<String, Value>) -> usize {
    let mut removed = 0;
    for key in ["systemInstruction", "system_instruction"] {
        match request.get_mut(key) {
            Some(Value::String(text)) => {
                let (kept, n) = strip_foreign_identity(text);
                *text = kept;
                removed += n;
            }
            Some(Value::Object(sys)) => {
                for part in sys
                    .get_mut("parts")
                    .and_then(Value::as_array_mut)
                    .into_iter()
                    .flatten()
                {
                    if let Some(Value::String(text)) = part.get_mut("text") {
                        let (kept, n) = strip_foreign_identity(text);
                        *text = kept;
                        removed += n;
                    }
                }
            }
            _ => {}
        }
    }
    removed
}

fn call_ref(part: &Value, key: &str) -> Option<(String, String)> {
    let call = part.get(key)?;
    let id = call.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
    let name = call.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
    Some((id, name))
}

/// @cc [owner:ghuntley,label:proxy] antigravity-response-names
/// `repair_response_names` MUST give a `functionResponse` whose name is missing, blank or
/// `unknown` the name of the earlier `functionCall` with the same id, as CLIProxyAPI's
/// `repairAntigravityGeminiFunctionResponseNames` does, and MUST leave every other part as it is.
pub fn repair_response_names(contents: &mut [Value]) {
    let mut names: std::collections::HashMap<String, String> = Default::default();
    for content in contents.iter_mut() {
        let Some(parts) = content.get_mut("parts").and_then(Value::as_array_mut) else {
            continue;
        };
        for part in parts.iter_mut() {
            if let Some((id, name)) = call_ref(part, "functionCall")
                && !id.is_empty()
                && !name.is_empty()
            {
                names.insert(id, name);
            } else if let Some(response) = part.get_mut("functionResponse").and_then(Value::as_object_mut)
            {
                let id = response.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
                let name = response.get("name").and_then(Value::as_str).unwrap_or_default();
                if (name.trim().is_empty() || name == "unknown")
                    && let Some(real) = names.get(&id)
                {
                    response.insert("name".into(), Value::String(real.clone()));
                }
            }
        }
    }
}

/// @cc [owner:ghuntley,label:proxy] antigravity-tool-results
/// `normalize_tool_results` MUST give the Hub's shape to tool results, as CLIProxyAPI does: in a
/// turn that answers the calls of the turn before it and holds no call itself, the
/// `functionResponse` parts MUST follow the order of those calls (matched by id, else by name;
/// unmatched responses after them, other parts last), and a turn whose parts are all
/// `functionResponse` MUST carry the role `model`. Every other turn MUST stay unchanged.
pub fn normalize_tool_results(contents: &mut [Value]) {
    repair_response_names(contents);
    let mut pending: Vec<(String, String)> = Vec::new();
    for content in contents.iter_mut() {
        let Some(parts) = content.get("parts").and_then(Value::as_array).cloned() else {
            pending.clear();
            continue;
        };
        if parts.is_empty() {
            pending.clear();
            continue;
        }
        let calls: Vec<(String, String)> = parts
            .iter()
            .filter_map(|p| call_ref(p, "functionCall"))
            .collect();
        let responses: Vec<(usize, (String, String))> = parts
            .iter()
            .enumerate()
            .filter_map(|(i, p)| call_ref(p, "functionResponse").map(|r| (i, r)))
            .collect();
        let has_other = parts.len() > calls.len() + responses.len();
        if !calls.is_empty() && responses.is_empty() {
            pending = calls;
            continue;
        }
        if responses.is_empty() {
            if has_other {
                pending.clear();
            }
            continue;
        }
        if !calls.is_empty() {
            pending.clear();
            continue;
        }
        if !pending.is_empty() {
            let mut used = vec![false; responses.len()];
            let mut ordered: Vec<Value> = Vec::with_capacity(parts.len());
            for (call_id, call_name) in &pending {
                if let Some(k) = responses.iter().enumerate().position(|(k, (_, (id, name)))| {
                    !used[k]
                        && ((!call_id.is_empty() && id == call_id)
                            || (call_id.is_empty() && !call_name.is_empty() && name == call_name))
                }) {
                    used[k] = true;
                    ordered.push(parts[responses[k].0].clone());
                }
            }
            for (k, (index, _)) in responses.iter().enumerate() {
                if !used[k] {
                    ordered.push(parts[*index].clone());
                }
            }
            let response_indexes: Vec<usize> = responses.iter().map(|(i, _)| *i).collect();
            for (i, part) in parts.iter().enumerate() {
                if !response_indexes.contains(&i) {
                    ordered.push(part.clone());
                }
            }
            if let Some(obj) = content.as_object_mut() {
                obj.insert("parts".into(), Value::Array(ordered));
            }
        }
        pending.clear();
        if !has_other && content.get("role").and_then(Value::as_str) != Some("model")
            && let Some(obj) = content.as_object_mut()
        {
            obj.insert("role".into(), Value::String("model".into()));
        }
    }
}

/// Everything `wrap_request` needs besides the client's body.
pub struct EnvelopeInput<'a> {
    pub project: &'a str,
    pub model: &'a str,
    pub session_id: &'a str,
    pub session: &'a AgentSession,
    pub stamp_ms: i64,
    pub identity_filter: bool,
    pub system_prefix: Option<&'a str>,
}

/// The `request` keys in the order the Hub sends them; any other key follows them, and
/// `sessionId` comes last.
const REQUEST_ORDER: &[&str] = &[
    "contents",
    "systemInstruction",
    "tools",
    "toolConfig",
    "labels",
    "generationConfig",
];

/// @cc [owner:ghuntley,label:proxy] antigravity-envelope
/// `wrap_request` MUST put the client's Gemini request under `request` without `model`,
/// `safetySettings` or `generationConfig.maxOutputTokens`, with the Hub's labels, `sessionId`
/// set to the account-scoped session id, and the Hub's key order. The top level MUST carry, in
/// order, `project`, `requestId` (`agent/<cascade>/<stamp>/<trajectory>/<step>`), `request`,
/// `model`, `userAgent: "antigravity"` and `requestType: "agent"`. With the identity filter on,
/// other agents' self-introductions MUST be removed from the system instruction; a configured
/// system prefix MUST be prepended to its first text part; otherwise it MUST stay unchanged.
pub fn wrap_request(client_body: &Value, input: &EnvelopeInput<'_>) -> (Value, usize) {
    let mut request = client_body.as_object().cloned().unwrap_or_default();
    request.remove("model");
    for key in ["safetySettings", "safety_settings", "sessionId", "session_id"] {
        request.remove(key);
    }
    if let Some(Value::Object(snake)) = request.remove("generation_config") {
        let config = request
            .entry("generationConfig")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(config) = config.as_object_mut() {
            for (key, value) in snake {
                config.entry(key).or_insert(value);
            }
        }
    }
    if let Some(config) = request
        .get_mut("generationConfig")
        .and_then(Value::as_object_mut)
    {
        config.remove("maxOutputTokens");
        config.remove("max_output_tokens");
    }
    if let Some(Value::Array(contents)) = request.get_mut("contents") {
        normalize_tool_results(contents);
    }
    let removed = if input.identity_filter {
        filter_system(&mut request)
    } else {
        0
    };
    if let Some(prefix) = input.system_prefix.filter(|p| !p.is_empty()) {
        prepend_system(&mut request, prefix);
    }
    let (turns, results) = progress(request.get("contents"));
    let last_step = turns + results;
    let model = input.model.to_ascii_lowercase();
    let mut labels = request
        .remove("labels")
        .and_then(|l| match l {
            Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    let session = input.session;
    for (key, value) in [
        ("cascade_id", session.cascade.clone()),
        ("root_cascade_id", session.cascade.clone()),
        ("trajectory_id", session.trajectory.clone()),
        ("request_id", format!("{}-{turns}", session.trajectory)),
        ("last_step_index", last_step.to_string()),
    ] {
        labels
            .entry(key.to_string())
            .or_insert(Value::String(value));
    }
    labels.insert(
        "used_claude".into(),
        Value::String(model.contains("claude").to_string()),
    );
    labels.insert("used_claude_conservative".into(), Value::String("false".into()));
    labels.insert(
        "used_non_gemini_model".into(),
        Value::String((!model.contains("gemini")).to_string()),
    );
    request.insert("labels".into(), Value::Object(labels));

    let mut ordered = Map::new();
    for key in REQUEST_ORDER {
        if let Some(value) = request.remove(*key) {
            ordered.insert((*key).to_string(), value);
        }
    }
    for (key, value) in request {
        ordered.insert(key, value);
    }
    ordered.insert(
        "sessionId".into(),
        Value::String(input.session_id.to_string()),
    );

    let mut envelope = Map::new();
    envelope.insert("project".into(), Value::String(input.project.to_string()));
    envelope.insert(
        "requestId".into(),
        Value::String(format!(
            "agent/{}/{}/{}/{}",
            session.cascade,
            input.stamp_ms,
            session.trajectory,
            last_step + 1
        )),
    );
    envelope.insert("request".into(), Value::Object(ordered));
    envelope.insert("model".into(), Value::String(input.model.to_string()));
    envelope.insert("userAgent".into(), Value::String("antigravity".into()));
    envelope.insert("requestType".into(), Value::String("agent".into()));
    (Value::Object(envelope), removed)
}

fn prepend_system(request: &mut Map<String, Value>, prefix: &str) {
    let key = if request.contains_key("system_instruction") {
        "system_instruction"
    } else {
        "systemInstruction"
    };
    let existing = request.remove(key);
    let instruction = match existing {
        Some(Value::String(text)) => {
            json!({"role": "user", "parts": [{"text": format!("{prefix}\n\n{text}")}]})
        }
        Some(Value::Object(mut sys)) => {
            let parts = sys
                .entry("parts")
                .or_insert_with(|| Value::Array(Vec::new()));
            match parts.as_array_mut() {
                Some(parts) => match parts.first_mut().and_then(|p| p.get_mut("text")) {
                    Some(Value::String(text)) => *text = format!("{prefix}\n\n{text}"),
                    _ => parts.insert(0, json!({"text": prefix})),
                },
                None => *parts = json!([{"text": prefix}]),
            }
            sys.insert("role".into(), Value::String("user".into()));
            Value::Object(sys)
        }
        _ => json!({"role": "user", "parts": [{"text": prefix}]}),
    };
    request.insert(key.into(), instruction);
}

/// @cc [owner:ghuntley,label:proxy] antigravity-unwrap-event
/// `unwrap_data` MUST replace a JSON payload that has a `response` object with that object, and
/// MUST return any other payload (an `error`, non-JSON, `[DONE]`) unchanged.
pub fn unwrap_data(payload: &[u8]) -> Vec<u8> {
    match serde_json::from_slice::<Value>(payload) {
        Ok(Value::Object(mut obj)) if obj.get("response").is_some_and(Value::is_object) => {
            let inner = obj.remove("response").unwrap_or(Value::Null);
            serde_json::to_vec(&inner).unwrap_or_else(|_| payload.to_vec())
        }
        _ => payload.to_vec(),
    }
}

/// The longest SSE line or whole body a transform buffers. Past it the transform stops
/// rewriting and passes the bytes through, so a runaway upstream line cannot exhaust memory.
pub const MAX_TRANSFORM_BUFFER: usize = 16 * 1024 * 1024;

/// Unwraps each `data:` line of a Cloud Code SSE stream, keeping every other byte as it came.
#[derive(Default)]
pub struct UnwrapStream {
    line: Vec<u8>,
    /// The current line outgrew `MAX_TRANSFORM_BUFFER` and is passed through to its end.
    passthrough: bool,
}

impl UnwrapStream {
    fn rewrite_line(line: &[u8], out: &mut Vec<u8>) {
        let (body, ending) = match line.strip_suffix(b"\r\n") {
            Some(body) => (body, &b"\r\n"[..]),
            None => match line.strip_suffix(b"\n") {
                Some(body) => (body, &b"\n"[..]),
                None => (line, &b""[..]),
            },
        };
        match body.strip_prefix(b"data:") {
            Some(data) => {
                let space = data.starts_with(b" ");
                let payload = if space { &data[1..] } else { data };
                out.extend_from_slice(b"data:");
                if space {
                    out.push(b' ');
                }
                out.extend_from_slice(&unwrap_data(payload));
            }
            None => out.extend_from_slice(body),
        }
        out.extend_from_slice(ending);
    }
}

impl BodyTransform for UnwrapStream {
    /// @cc [owner:ghuntley,label:proxy] antigravity-unwrap-bounded
    /// `UnwrapStream` MUST buffer at most `MAX_TRANSFORM_BUFFER` bytes of one line; a longer line
    /// MUST be passed through unmodified up to and including its newline, after which rewriting
    /// resumes, and no byte may be dropped or reordered.
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in chunk {
            if self.passthrough {
                out.push(byte);
                if byte == b'\n' {
                    self.passthrough = false;
                }
                continue;
            }
            self.line.push(byte);
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                Self::rewrite_line(&line, &mut out);
            } else if self.line.len() >= MAX_TRANSFORM_BUFFER {
                out.append(&mut self.line);
                self.passthrough = true;
            }
        }
        out
    }

    fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let line = std::mem::take(&mut self.line);
        if !line.is_empty() {
            Self::rewrite_line(&line, &mut out);
        }
        out
    }
}

/// Unwraps a non-streamed Cloud Code reply once the whole body has arrived.
#[derive(Default)]
pub struct UnwrapBody {
    body: Vec<u8>,
    /// The body outgrew `MAX_TRANSFORM_BUFFER` and is passed through unmodified.
    passthrough: bool,
}

impl BodyTransform for UnwrapBody {
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.passthrough {
            return chunk.to_vec();
        }
        self.body.extend_from_slice(chunk);
        if self.body.len() > MAX_TRANSFORM_BUFFER {
            self.passthrough = true;
            return std::mem::take(&mut self.body);
        }
        Vec::new()
    }

    fn finish(&mut self) -> Vec<u8> {
        if self.passthrough {
            return Vec::new();
        }
        unwrap_data(&std::mem::take(&mut self.body))
    }
}

fn retry_delay_ms(text: &str) -> Option<i64> {
    let secs: f64 = text.trim().strip_suffix('s')?.parse().ok()?;
    (secs.is_finite() && secs >= 0.0).then(|| (secs * 1000.0).ceil() as i64)
}

/// @cc [owner:ghuntley,label:pool] antigravity-429-deadline
/// `quota_reset_ms` MUST read a Google RPC error's details: an `ErrorInfo` metadata
/// `quotaResetTimeStamp` (RFC 3339) first, then a `quotaResetDelay`, then a `RetryInfo`
/// `retryDelay` (`"12.5s"`), each relative to `now_ms` where it is a delay; None when none is
/// present.
pub fn quota_reset_ms(body: &str, now_ms: i64) -> Option<i64> {
    let value: Value = serde_json::from_str(body).ok()?;
    let details = value
        .get("error")
        .and_then(|e| e.get("details"))
        .and_then(Value::as_array)?;
    let metadata = details
        .iter()
        .filter_map(|d| d.get("metadata"))
        .collect::<Vec<_>>();
    if let Some(ts) = metadata
        .iter()
        .find_map(|m| m.get("quotaResetTimeStamp").and_then(Value::as_str))
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
    {
        return Some(ts.timestamp_millis());
    }
    if let Some(delay) = metadata
        .iter()
        .find_map(|m| m.get("quotaResetDelay").and_then(Value::as_str))
        .and_then(retry_delay_ms)
    {
        return Some(now_ms.saturating_add(delay));
    }
    details
        .iter()
        .find_map(|d| d.get("retryDelay").and_then(Value::as_str))
        .and_then(retry_delay_ms)
        .map(|delay| now_ms.saturating_add(delay))
}

/// How long a model that an account does not serve (404, or absent from its model list) stays
/// cooled on that account before it is tried again.
pub const MODEL_UNAVAILABLE_MS: i64 = 60 * 60 * 1000;

/// Defaults for the per-account admission limit: Google restricts accounts that burst, so each
/// account serves few requests at once and spaces their starts.
pub const DEFAULT_MAX_INFLIGHT: u32 = 2;
pub const DEFAULT_MIN_INTERVAL_MS: i64 = 1_000;
pub const DEFAULT_MAX_WAIT_MS: i64 = 10 * 60 * 1000;
/// Two account refusals (403) within this window trip the breaker.
pub const BREAKER_WINDOW_MS: i64 = 10 * 60 * 1000;
pub const BREAKER_THRESHOLD: usize = 2;

/// @cc [owner:ghuntley,label:pool] antigravity-breaker
/// `Breaker::record` MUST keep only refusals inside `BREAKER_WINDOW_MS`, and the breaker MUST
/// trip once `BREAKER_THRESHOLD` refusals fall inside one window. A tripped breaker MUST stay
/// tripped until the process restarts, so a ban wave cannot walk through the whole pool.
#[derive(Debug, Default)]
pub struct Breaker {
    refusals: Vec<i64>,
    tripped: bool,
}

impl Breaker {
    /// Records one refusal at `now_ms`; returns true when this refusal trips the breaker.
    pub fn record(&mut self, now_ms: i64) -> bool {
        self.refusals
            .retain(|ts| now_ms.saturating_sub(*ts) < BREAKER_WINDOW_MS);
        self.refusals.push(now_ms);
        if !self.tripped && self.refusals.len() >= BREAKER_THRESHOLD {
            self.tripped = true;
            return true;
        }
        false
    }

    pub fn tripped(&self) -> bool {
        self.tripped
    }
}

/// Whether a Google RPC error body carries a terms-of-service suspension.
pub fn is_tos_violation(body: &str) -> bool {
    body.contains("TOS_VIOLATION")
}

/// @cc [owner:ghuntley,label:pool] antigravity-quota-429
/// `is_quota_429` MUST be true only for a 429 whose body states a quota or a rate limit: an
/// `ErrorInfo` reason containing `QUOTA`, `INSUFFICIENT_G1_CREDITS_BALANCE`, or
/// `RATE_LIMIT_EXCEEDED` together with a `retryDelay`, or a quota reset time or delay. A bare
/// `RESOURCE_EXHAUSTED` is not: Google answers prompts it flags that way, and rotating it
/// spreads the flag.
pub fn is_quota_429(body: &str) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(body) else {
        return false;
    };
    let Some(details) = value
        .get("error")
        .and_then(|e| e.get("details"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    let has_delay = details.iter().any(|d| d.get("retryDelay").is_some());
    details.iter().any(|d| {
        let reason = d
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_uppercase();
        reason.contains("QUOTA")
            || reason == "INSUFFICIENT_G1_CREDITS_BALANCE"
            || (reason == "RATE_LIMIT_EXCEEDED" && has_delay)
            || d.get("metadata").is_some_and(|m| {
                m.get("quotaResetTimeStamp").is_some() || m.get("quotaResetDelay").is_some()
            })
    })
}

pub struct AntigravityBackend {
    pub cooldown_ms: i64,
    pub admission: Admission,
    pub breaker: Mutex<Breaker>,
    /// Hub session ids per (account, conversation).
    sessions: Mutex<lru::LruCache<(String, String), AgentSession>>,
    /// One HTTP/1.1 client per account, dropped when the account is refused so its connections
    /// are never reused.
    clients: Mutex<std::collections::HashMap<String, Client>>,
}

impl AntigravityBackend {
    pub fn new(cooldown_ms: i64, admission: Admission) -> Self {
        Self {
            cooldown_ms,
            admission,
            breaker: Mutex::new(Breaker::default()),
            sessions: Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(4096).expect("non-zero"),
            )),
            clients: Mutex::new(Default::default()),
        }
    }

    fn record_refusal(&self, now_ms: i64) {
        if self.breaker.lock().unwrap().record(now_ms) {
            tracing::error!(
                threshold = BREAKER_THRESHOLD,
                window_ms = BREAKER_WINDOW_MS,
                "antigravity.breaker_tripped"
            );
        }
    }
}

impl Backend for AntigravityBackend {
    fn id(&self) -> BackendId {
        BackendId::Antigravity
    }

    fn surfaces(&self) -> &'static [Surface] {
        &[Surface::Gemini]
    }

    fn default_cooldown_ms(&self) -> i64 {
        self.cooldown_ms
    }

    /// @cc [owner:ghuntley,label:proxy] antigravity-url
    /// `rewrite_url` MUST call `v1internal:<action>` on the Cloud Code host for the action the
    /// client's route names, adding `?alt=sse` for `streamGenerateContent`.
    fn rewrite_url(&self, path: &str, _account: &Account) -> String {
        let action = crate::gemini::split_model_action(path)
            .map(|(_, action)| action)
            .unwrap_or_else(|| "generateContent".into());
        let query = if action == "streamGenerateContent" {
            "?alt=sse"
        } else {
            ""
        };
        format!("{}/v1internal:{action}{query}", api_base())
    }

    /// @cc [owner:ghuntley,label:proxy] antigravity-headers
    /// Antigravity content requests MUST carry exactly `Content-Type`, `Authorization` (the
    /// account's bearer token) and the Hub user agent, besides the transport's own headers
    /// (`Host`, and reqwest's generic `Accept: */*`); the proxy's synthetic `Accept` is removed.
    fn inject_headers(
        &self,
        _account: &Account,
        token: &str,
        _sticky: Option<&str>,
        _body: &Value,
        _client: &HeaderMap,
        headers: &mut HeaderMap,
    ) {
        if let Ok(value) = http::HeaderValue::from_str(&format!("Bearer {token}")) {
            headers.insert(http::header::AUTHORIZATION, value);
        }
        if let Ok(value) = http::HeaderValue::from_str(&current_user_agent()) {
            headers.insert(http::header::USER_AGENT, value);
        }
        // The Hub sends Content-Type, Authorization, User-Agent and Host only.
        headers.remove(http::header::ACCEPT);
    }

    fn prepare_body_for(&self, body: &mut Value, context: &BodyContext<'_>) {
        let settings = settings();
        let conversation = context
            .sticky
            .map(str::to_string)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let key = (context.account.id.clone(), conversation.clone());
        let (session, stamp) = {
            let mut sessions = self.sessions.lock().unwrap();
            let session = sessions.get_or_insert_mut(key, AgentSession::new);
            let stamp = session.stamp(now_ms());
            (session.clone(), stamp)
        };
        let id = session_id(&conversation, &context.account.id);
        let (wrapped, removed) = wrap_request(
            body,
            &EnvelopeInput {
                project: &account_project(context.account),
                model: context.model,
                session_id: &id,
                session: &session,
                stamp_ms: stamp,
                identity_filter: settings.identity_filter.unwrap_or(true),
                system_prefix: settings.system_prefix.as_deref(),
            },
        );
        if removed > 0 {
            tracing::info!(removed, "antigravity.identity_lines_removed");
        }
        *body = wrapped;
    }

    fn replay_on_overload(&self) -> bool {
        false
    }

    fn http_client(&self, account: &Account) -> Option<Client> {
        let mut clients = self.clients.lock().unwrap();
        Some(
            clients
                .entry(account.id.clone())
                .or_insert_with(hub_client)
                .clone(),
        )
    }

    fn account_refused(&self, account_id: &str) {
        self.clients.lock().unwrap().remove(account_id);
    }

    /// @cc [owner:ghuntley,label:pool] antigravity-in-band-refusal
    /// A refusal that arrives inside a 200 stream before any output MUST be classified like its
    /// HTTP status: `permission_denied` or `tos_violation` refuses the account and counts toward
    /// the breaker; every other code changes nothing here.
    fn stream_failure_outcome(&self, code: &str, now_ms: i64) -> Option<Outcome> {
        match code {
            "tos_violation" | "permission_denied" => {
                if code == "tos_violation" {
                    tracing::error!("antigravity.tos_violation");
                }
                self.record_refusal(now_ms);
                Some(Outcome::AuthFailed)
            }
            _ => None,
        }
    }

    fn response_transform(&self, _target: &str, stream: bool) -> Option<Box<dyn BodyTransform>> {
        if stream {
            Some(Box::<UnwrapStream>::default())
        } else {
            Some(Box::<UnwrapBody>::default())
        }
    }

    fn usage_is_chat(&self, _path: &str) -> bool {
        false
    }

    fn usage_dialect(&self, _path: &str) -> UsageDialect {
        UsageDialect::Gemini
    }

    /// The breaker closes the whole surface once it trips.
    fn accepts_client(&self, _headers: &HeaderMap, _body: &Value) -> bool {
        !self.breaker.lock().unwrap().tripped()
    }

    fn admission(&self) -> Option<Admission> {
        Some(self.admission)
    }

    /// @cc [owner:ghuntley,label:pool] antigravity-failover-quota-only
    /// Only a quota 429 (`is_quota_429`) moves a request to another account. A bare 429, a 5xx,
    /// a 403 and every other refusal MUST go back to the client as it came: rotating them would
    /// spread a flagged request across the pool.
    fn failover_on(&self, status: u16, body: &str) -> bool {
        status == 429 && is_quota_429(body)
    }

    /// Only a 401 means a stale access token; a 403 is an account decision (verification,
    /// eligibility, a restriction) that a new token does not change.
    fn refresh_on_status(&self, status: u16) -> bool {
        status == 401
    }

    /// @cc [owner:ghuntley,label:pool] antigravity-classify
    /// 401 (after the one refresh) and 403 MUST be AuthFailed: the account needs the operator, and
    /// a 403 also counts toward the breaker. 404 MUST cool only that model on that account for
    /// `MODEL_UNAVAILABLE_MS` (the account lacks it). A quota 429 MUST cool only the model, until
    /// `quota_reset_ms` or the default cooldown; a bare 429 MUST cool nothing. 500, 502, 503 and
    /// 504 MUST be Transient; every other status MUST be Ok.
    fn classify(&self, status: u16, body: &str, _headers: &HeaderMap, now_ms: i64) -> Outcome {
        match status {
            401 => Outcome::AuthFailed,
            403 => {
                if is_tos_violation(body) {
                    tracing::error!("antigravity.tos_violation");
                }
                self.record_refusal(now_ms);
                Outcome::AuthFailed
            }
            429 if !is_quota_429(body) => Outcome::Ok,
            404 => Outcome::ModelQuotaExhausted {
                until_ms: now_ms.saturating_add(MODEL_UNAVAILABLE_MS),
            },
            429 => Outcome::ModelQuotaExhausted {
                until_ms: quota_reset_ms(body, now_ms)
                    .filter(|until| *until > now_ms)
                    .unwrap_or(now_ms.saturating_add(self.cooldown_ms)),
            },
            500 | 502 | 503 | 504 => Outcome::Transient,
            _ => Outcome::Ok,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_admission() -> Admission {
        Admission {
            max_inflight: DEFAULT_MAX_INFLIGHT,
            min_interval_ms: DEFAULT_MIN_INTERVAL_MS,
            max_wait_ms: DEFAULT_MAX_WAIT_MS,
        }
    }

    #[test]
    fn user_agent_matches_the_hub_format() {
        assert_eq!(
            hub_user_agent("2.24.0"),
            "antigravity/hub/2.24.0 (aidev_client; os_type=darwin; arch=arm64; cl=1000335682)"
        );
        assert_eq!(
            hub_user_agent("9.9.9"),
            "antigravity/hub/2.35.2 (aidev_client; os_type=darwin; arch=arm64; cl=1029311855)",
            "an unmapped version falls back to the newest pair"
        );
        assert_eq!(hub_release(DEFAULT_HUB_VERSION), ("2.35.2", "1029311855"));
    }

    #[test]
    fn authorize_url_requests_offline_pkce_grant() {
        let pkce = crate::claude::new_pkce();
        let url = authorize_url(&pkce);
        assert!(url.starts_with(AUTHORIZE_URL));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("prompt=consent"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains(&format!("state={}", encode_component(&pkce.state))));
        assert!(url.contains("redirect_uri=http%3A%2F%2Flocalhost%3A51121%2Foauth-callback"));
        assert!(url.contains("cclog"));
    }

    #[test]
    fn pasted_redirect_address_yields_code_and_state() {
        let (code, state) = crate::claude::split_pasted_code(
            "http://localhost:51121/oauth-callback?state=st-1&code=4%2F0Ab_x&scope=email",
        );
        assert_eq!(code, "4/0Ab_x");
        assert_eq!(state.as_deref(), Some("st-1"));
    }

    #[test]
    fn plan_prefers_the_paid_tier() {
        let assist = parse_code_assist(&json!({
            "currentTier": {"id": "free-tier"},
            "paidTier": {"id": "g1-pro-tier", "name": "Google AI Pro"},
            "cloudaicompanionProject": "proj-1",
            "allowedTiers": [{"id": "standard-tier"}, {"id": "free-tier", "isDefault": true}]
        }));
        assert_eq!(assist.plan.as_deref(), Some("pro"));
        assert_eq!(assist.project.as_deref(), Some("proj-1"));
        assert_eq!(assist.onboard_tier, "free-tier");
        let free = parse_code_assist(&json!({"currentTier": {"id": "free-tier"}}));
        assert_eq!(free.plan.as_deref(), Some("free"));
        assert_eq!(free.project, None);
        let ultra = parse_code_assist(&json!({
            "currentTier": {"id": "g1-ultra-tier"},
            "cloudaicompanionProject": {"id": "p2"}
        }));
        assert_eq!(ultra.plan.as_deref(), Some("ultra"));
        assert_eq!(ultra.project.as_deref(), Some("p2"));
        assert_eq!(plan_for_tier("standard-tier").as_deref(), Some("standard-tier"));
        assert_eq!(plan_for_tier(" "), None);
    }

    #[test]
    fn catalog_keeps_enabled_gemini_models_with_quota() {
        let models = parse_available_models(&json!({"models": {
            "gemini-4-neon": {
                "displayName": "Gemini 4 Neon",
                "maxTokens": 524288,
                "maxOutputTokens": 65536,
                "quotaInfo": {"remainingFraction": 0.4, "resetTime": "2026-11-29T10:00:00Z"}
            },
            "gemini-4-hydrogen": {"quotaInfo": {"resetTime": "2026-11-29T10:00:00Z"}},
            "gemini-4-carbon": {"disabled": true},
            "gemini-4-argon": {},
            "claude-opus-4-6-thinking": {"quotaInfo": {"remainingFraction": 1.0}},
            "gpt-oss-120b-medium": {}
        }}));
        let ids: Vec<&str> = models.iter().map(|m| m.info.id.as_str()).collect();
        assert_eq!(ids, vec!["gemini-4-argon", "gemini-4-hydrogen", "gemini-4-neon"]);
        let neon = &models[2];
        assert_eq!(neon.info.name, "Gemini 4 Neon");
        assert_eq!(neon.info.context, 524288);
        assert_eq!(neon.info.output, 65536);
        assert_eq!(neon.remaining, Some(0.4));
        assert_eq!(models[1].remaining, Some(0.0));
        assert_eq!(models[0].remaining, None);
        assert!(parse_available_models(&json!({})).is_empty());
    }

    #[test]
    fn exhausted_and_absent_models_cool() {
        let now = 1_000;
        let models = parse_available_models(&json!({"models": {
            "gemini-4-neon": {"quotaInfo": {"remainingFraction": 0.5, "resetTime": "1970-01-01T00:00:05Z"}},
            "gemini-4-hydrogen": {"quotaInfo": {"resetTime": "1970-01-01T00:00:05Z"}},
            "gemini-4-argon": {"quotaInfo": {"resetTime": "1970-01-01T00:00:00Z"}},
        }}));
        let catalog = vec!["gemini-4-neon".to_string(), "gemini-4-carbon".to_string()];
        let mut cooled = quota_cooldowns(&models, &catalog, now, 240_000);
        cooled.sort();
        assert_eq!(
            cooled,
            vec![
                ("gemini-4-carbon".to_string(), 241_000),
                ("gemini-4-hydrogen".to_string(), 5_000),
            ]
        );
    }

    fn input<'a>(session: &'a AgentSession, filter: bool, prefix: Option<&'a str>) -> EnvelopeInput<'a> {
        EnvelopeInput {
            project: "proj-1",
            model: "gemini-4-neon",
            session_id: "-42",
            session,
            stamp_ms: 1_700,
            identity_filter: filter,
            system_prefix: prefix,
        }
    }

    #[test]
    fn envelope_wraps_the_client_request_in_hub_order() {
        let client = json!({
            "model": "gemini-4-neon",
            "generationConfig": {"maxOutputTokens": 99, "temperature": 0.2},
            "safetySettings": [{"category": "x"}],
            "sessionId": "client-chosen",
            "contents": [
                {"role": "user", "parts": [{"text": "hi"}]},
                {"role": "model", "parts": [{"text": "x"}, {"functionCall": {"name": "f"}}]},
                {"role": "user", "parts": [{"functionResponse": {"name": "f"}}]}
            ],
            "systemInstruction": {"parts": [{"text": "be brief"}]},
            "tools": [{"functionDeclarations": []}]
        });
        let session = AgentSession::new();
        let (wrapped, removed) = wrap_request(&client, &input(&session, true, None));
        assert_eq!(removed, 0);
        let top: Vec<&String> = wrapped.as_object().unwrap().keys().collect();
        assert_eq!(top, ["project", "requestId", "request", "model", "userAgent", "requestType"]);
        assert_eq!(wrapped["project"], "proj-1");
        assert_eq!(wrapped["userAgent"], "antigravity");
        assert_eq!(wrapped["requestType"], "agent");
        assert_eq!(
            wrapped["requestId"],
            format!("agent/{}/1700/{}/3", session.cascade, session.trajectory)
        );
        let request = &wrapped["request"];
        let keys: Vec<&String> = request.as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            ["contents", "systemInstruction", "tools", "labels", "generationConfig", "sessionId"]
        );
        assert_eq!(request["sessionId"], "-42");
        assert_eq!(request["generationConfig"], json!({"temperature": 0.2}));
        assert!(request.get("safetySettings").is_none());
        assert!(request.get("model").is_none());
        let snake = json!({"contents": [], "generation_config": {"max_output_tokens": 5, "topK": 3}, "safety_settings": []});
        let (snake, _) = wrap_request(&snake, &input(&session, true, None));
        assert_eq!(snake["request"]["generationConfig"], json!({"topK": 3}));
        assert!(snake["request"].get("generation_config").is_none());
        assert!(snake["request"].get("safety_settings").is_none());
        let labels = &request["labels"];
        assert_eq!(labels["cascade_id"], session.cascade.as_str());
        assert_eq!(labels["root_cascade_id"], session.cascade.as_str());
        assert_eq!(labels["trajectory_id"], session.trajectory.as_str());
        assert_eq!(labels["request_id"], format!("{}-1", session.trajectory));
        assert_eq!(labels["last_step_index"], "2");
        assert_eq!(labels["used_claude"], "false");
        assert_eq!(labels["used_claude_conservative"], "false");
        assert_eq!(labels["used_non_gemini_model"], "false");
        assert_eq!(request["systemInstruction"], json!({"parts": [{"text": "be brief"}]}));

        let (prefixed, _) = wrap_request(&client, &input(&session, true, Some("PREFIX")));
        assert_eq!(
            prefixed["request"]["systemInstruction"]["parts"][0]["text"],
            "PREFIX\n\nbe brief"
        );
    }

    #[test]
    fn identity_filter_removes_other_agents_only() {
        let text = "You are Claude Code, Anthropic's official CLI for Claude.\nKeep answers short.\n  you are opencode, an agent\nYou are a careful reviewer.\n";
        let (kept, removed) = strip_foreign_identity(text);
        assert_eq!(removed, 2);
        assert_eq!(kept, "Keep answers short.\nYou are a careful reviewer.\n");
        let client = json!({"contents": [], "systemInstruction": {"parts": [{"text": text}]}});
        let session = AgentSession::new();
        let (on, removed) = wrap_request(&client, &input(&session, true, None));
        assert_eq!(removed, 2);
        assert_eq!(
            on["request"]["systemInstruction"]["parts"][0]["text"],
            "Keep answers short.\nYou are a careful reviewer.\n"
        );
        let (off, removed) = wrap_request(&client, &input(&session, false, None));
        assert_eq!(removed, 0);
        assert_eq!(off["request"]["systemInstruction"]["parts"][0]["text"], text);
    }

    #[test]
    fn tool_results_take_the_hub_shape() {
        let mut contents = vec![
            json!({"role": "user", "parts": [{"text": "go"}]}),
            json!({"role": "model", "parts": [
                {"functionCall": {"name": "first", "id": "a"}},
                {"functionCall": {"name": "second", "id": "b"}}
            ]}),
            json!({"role": "user", "parts": [
                {"functionResponse": {"name": "second", "id": "b"}},
                {"functionResponse": {"name": "first", "id": "a"}}
            ]}),
            json!({"role": "model", "parts": [{"functionCall": {"name": "third"}}]}),
            json!({"role": "user", "parts": [{"functionResponse": {"name": "third"}}, {"text": "note"}]}),
        ];
        normalize_tool_results(&mut contents);
        let mut unnamed = vec![
            json!({"role": "model", "parts": [{"functionCall": {"name": "lookup", "id": "x1"}}]}),
            json!({"role": "user", "parts": [{"functionResponse": {"name": "unknown", "id": "x1"}}]}),
        ];
        normalize_tool_results(&mut unnamed);
        assert_eq!(unnamed[1]["parts"][0]["functionResponse"]["name"], "lookup");
        assert_eq!(contents[2]["role"], "model");
        assert_eq!(contents[2]["parts"][0]["functionResponse"]["id"], "a");
        assert_eq!(contents[2]["parts"][1]["functionResponse"]["id"], "b");
        assert_eq!(contents[4]["role"], "user", "a turn with other parts keeps its role");
        assert_eq!(contents[4]["parts"][0]["functionResponse"]["name"], "third");
        assert_eq!(contents[4]["parts"][1]["text"], "note");
        assert_eq!(contents[0]["role"], "user");
        assert_eq!(contents[1]["role"], "model");
    }

    #[test]
    fn session_ids_are_per_account_signed_decimals() {
        let a = session_id("conv-1", "acct-a");
        let b = session_id("conv-1", "acct-b");
        assert_ne!(a, b);
        assert_eq!(a, session_id("conv-1", "acct-a"));
        assert!(a.parse::<i64>().is_ok());
        let mut session = AgentSession::new();
        assert_eq!(session.stamp(10), 10);
        assert_eq!(session.stamp(10), 11, "parallel requests never share a stamp");
        assert_eq!(session.stamp(5), 12);
    }

    #[test]
    fn stream_unwrap_is_independent_of_chunking() {
        let body = b"data: {\"response\": {\"candidates\": [{\"content\": {\"parts\": [{\"text\": \"h\"}]}}]}, \"traceId\": \"t\"}\r\n\r\ndata: {\"error\": {\"code\": 503}}\n\n: keepalive\n";
        let mut whole = UnwrapStream::default();
        let mut expected = whole.push(body);
        expected.extend(whole.finish());
        let text = String::from_utf8(expected.clone()).unwrap();
        assert!(text.starts_with("data: {\"candidates\""));
        assert!(!text.contains("traceId"));
        assert!(text.contains("data: {\"error\": {\"code\": 503}}\n\n"));
        assert!(text.ends_with(": keepalive\n"));
        for split in 1..body.len() {
            let mut t = UnwrapStream::default();
            let mut out = t.push(&body[..split]);
            out.extend(t.push(&body[split..]));
            out.extend(t.finish());
            assert_eq!(out, expected, "split at {split}");
        }
    }

    #[test]
    fn oversized_lines_pass_through_unchanged() {
        let mut t = UnwrapStream::default();
        let long = vec![b'x'; MAX_TRANSFORM_BUFFER + 10];
        let mut out = t.push(b"data: ");
        out.extend(t.push(&long));
        out.extend(t.push(b"\ndata: {\"response\": {\"a\": 1}}\n"));
        out.extend(t.finish());
        let mut expected = b"data: ".to_vec();
        expected.extend(&long);
        expected.extend(b"\ndata: {\"a\":1}\n");
        assert_eq!(out, expected);
        let mut body = UnwrapBody::default();
        let mut whole = body.push(&long);
        whole.extend(body.push(b"tail"));
        whole.extend(body.finish());
        assert_eq!(whole.len(), long.len() + 4);
    }

    #[test]
    fn body_unwrap_waits_for_the_end() {
        let mut t = UnwrapBody::default();
        assert!(t.push(b"{\"response\": {\"usageMetadata\"").is_empty());
        assert!(t.push(b": {\"promptTokenCount\": 3}}}").is_empty());
        assert_eq!(t.finish(), b"{\"usageMetadata\":{\"promptTokenCount\":3}}");
        let mut err = UnwrapBody::default();
        err.push(b"{\"error\": {\"code\": 400}}");
        assert_eq!(err.finish(), b"{\"error\": {\"code\": 400}}");
    }

    #[test]
    fn rate_limit_reads_google_rpc_details() {
        let body = json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED", "details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "QUOTA_EXHAUSTED",
             "metadata": {"quotaResetTimeStamp": "1970-01-01T00:01:00Z"}},
            {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "3s"}
        ]}})
        .to_string();
        assert_eq!(quota_reset_ms(&body, 0), Some(60_000));
        let delay = json!({"error": {"details": [
            {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "2.5s"}
        ]}})
        .to_string();
        assert_eq!(quota_reset_ms(&delay, 1_000), Some(3_500));
        assert_eq!(quota_reset_ms("not json", 0), None);

        let backend = AntigravityBackend::new(9_000, test_admission());
        let headers = HeaderMap::new();
        assert_eq!(
            backend.classify(429, &body, &headers, 1_000),
            Outcome::ModelQuotaExhausted { until_ms: 60_000 }
        );
        // A retry delay without a reason is not a stated quota: no cooling, no rotation.
        assert_eq!(backend.classify(429, &delay, &headers, 1_000), Outcome::Ok);
        assert!(!backend.failover_on(429, &delay));
        let rate = json!({"error": {"details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "RATE_LIMIT_EXCEEDED"},
            {"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "4s"}
        ]}})
        .to_string();
        assert!(backend.failover_on(429, &rate));
        assert_eq!(
            backend.classify(429, &rate, &headers, 1_000),
            Outcome::ModelQuotaExhausted { until_ms: 5_000 }
        );
        let credits = json!({"error": {"details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "INSUFFICIENT_G1_CREDITS_BALANCE"}
        ]}})
        .to_string();
        assert!(backend.failover_on(429, &credits));
        let bare = json!({"error": {"code": 429, "status": "RESOURCE_EXHAUSTED"}}).to_string();
        assert_eq!(backend.classify(429, &bare, &headers, 1_000), Outcome::Ok);
        assert!(!backend.failover_on(429, &bare));
        assert!(backend.failover_on(429, &body));
        assert!(!backend.failover_on(503, ""));
        assert!(!backend.failover_on(403, ""));
        let quota_no_time = json!({"error": {"details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "QUOTA_EXHAUSTED"}
        ]}})
        .to_string();
        assert_eq!(
            backend.classify(429, &quota_no_time, &headers, 1_000),
            Outcome::ModelQuotaExhausted { until_ms: 10_000 }
        );
        assert_eq!(backend.classify(401, "", &headers, 0), Outcome::AuthFailed);
        assert!(backend.accepts_client(&headers, &json!({})));
        assert_eq!(backend.classify(403, "TOS_VIOLATION", &headers, 0), Outcome::AuthFailed);
        assert!(backend.accepts_client(&headers, &json!({})));
        assert_eq!(backend.classify(403, "", &headers, 60_000), Outcome::AuthFailed);
        assert!(!backend.accepts_client(&headers, &json!({})), "two 403s in the window trip it");
        let fresh = AntigravityBackend::new(0, test_admission());
        assert_eq!(fresh.stream_failure_outcome("tos_violation", 0), Some(Outcome::AuthFailed));
        assert_eq!(fresh.stream_failure_outcome("overloaded", 0), None);
        assert_eq!(fresh.stream_failure_outcome("permission_denied", 1), Some(Outcome::AuthFailed));
        assert!(!fresh.accepts_client(&headers, &json!({})), "in-band refusals count too");
        assert_eq!(backend.classify(503, "", &headers, 0), Outcome::Transient);
        assert_eq!(backend.classify(400, "", &headers, 0), Outcome::Ok);
        assert_eq!(
            backend.classify(404, "", &headers, 0),
            Outcome::ModelQuotaExhausted { until_ms: MODEL_UNAVAILABLE_MS }
        );
        assert!(backend.refresh_on_status(401));
        assert!(!backend.refresh_on_status(403));
    }

    #[test]
    fn breaker_counts_only_refusals_inside_the_window() {
        let mut breaker = Breaker::default();
        assert!(!breaker.record(0));
        assert!(!breaker.record(BREAKER_WINDOW_MS + 1), "the first refusal fell out");
        assert!(!breaker.tripped());
        assert!(breaker.record(BREAKER_WINDOW_MS + 2));
        assert!(breaker.tripped());
        assert!(!breaker.record(BREAKER_WINDOW_MS + 3), "trips once");
        assert!(breaker.tripped());
    }

    #[test]
    fn url_names_the_clients_action() {
        let backend = AntigravityBackend::new(0, test_admission());
        let account = crate::flows::new_account(BackendId::Antigravity, "a".into());
        assert_eq!(
            backend.rewrite_url(
                "/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse",
                &account
            ),
            format!("{}/v1internal:streamGenerateContent?alt=sse", api_base())
        );
        assert_eq!(
            backend.rewrite_url("/v1beta/models/gemini-4-neon:generateContent", &account),
            format!("{}/v1internal:generateContent", api_base())
        );
    }
}
