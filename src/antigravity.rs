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
use std::sync::{Arc, Mutex, OnceLock};

/// The Antigravity Hub's public OAuth client id (an installed-app client).
pub const DEFAULT_CLIENT_ID: &str =
    "1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com";
pub const AUTHORIZE_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const USERINFO_URL: &str = "https://www.googleapis.com/oauth2/v1/userinfo?alt=json";
/// The Hub's loopback redirect. On a server nothing listens there: the browser shows an error
/// page whose address carries the code, and the operator pastes that address back.
pub const REDIRECT_URI: &str = "http://localhost:51121/oauth-callback";
pub const SCOPES: &str = "https://www.googleapis.com/auth/cloud-platform \
https://www.googleapis.com/auth/userinfo.email \
https://www.googleapis.com/auth/userinfo.profile \
https://www.googleapis.com/auth/cclog \
https://www.googleapis.com/auth/experimentsandconfigs";
/// The Cloud Code host consumer Hub clients use for every call.
pub const API_BASE: &str = "https://daily-cloudcode-pa.googleapis.com";
/// The project the Hub falls back to when an account reports none.
pub const FALLBACK_PROJECT: &str = "rising-fact-p41fc";
/// The Hub release reported when none is configured. Cloud Code serves newer models only to
/// recent Hub versions, so this moves with the Hub's releases (`antigravity_hub_version`).
pub const DEFAULT_HUB_VERSION: &str = "2.24.0";
/// Build changelists of Hub releases; a release without a known one omits the `cl=` field.
const HUB_CHANGELISTS: &[(&str, &str)] = &[
    ("2.23.0", "998057262"),
    ("2.23.1", "998881661"),
    ("2.24.0", "1000335682"),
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

/// @cc [owner:ghuntley,label:proxy] antigravity-hub-user-agent
/// `hub_user_agent` MUST name the configured Hub version (default `DEFAULT_HUB_VERSION`) in the
/// Hub's own format, `antigravity/hub/<version> (aidev_client; os_type=darwin; arch=arm64)`, and
/// MUST add `; cl=<changelist>` inside the parentheses only for a release whose changelist is
/// known.
pub fn hub_user_agent(version: &str) -> String {
    let cl = HUB_CHANGELISTS
        .iter()
        .find(|(release, _)| *release == version)
        .map(|(_, cl)| format!("; cl={cl}"))
        .unwrap_or_default();
    format!("antigravity/hub/{version} (aidev_client; os_type=darwin; arch=arm64{cl})")
}

fn current_user_agent() -> String {
    let version = settings()
        .hub_version
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_HUB_VERSION.to_string());
    hub_user_agent(&version)
}

fn hub_version() -> String {
    settings()
        .hub_version
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_HUB_VERSION.to_string())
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
    let resp = client
        .post(token_url())
        .header("accept", "application/json")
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
) -> Result<Value, AuthError> {
    let resp = client
        .post(format!("{}/v1internal:{method}", api_base()))
        .bearer_auth(token)
        .header(http::header::USER_AGENT, user_agent)
        .header(http::header::CONTENT_TYPE, "application/json")
        .json(body)
        .send()
        .await?;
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
    )
    .await?;
    Ok(parse_code_assist(&body))
}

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
    for attempt in 0..10 {
        let payload = post_internal(client, token, "onboardUser", &body, &user_agent).await?;
        if payload.get("done").and_then(Value::as_bool) == Some(true) {
            return Ok(project_id(
                payload
                    .get("response")
                    .and_then(|r| r.get("cloudaicompanionProject")),
            ));
        }
        if attempt < 9 {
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
    let assist = resolve_project(&client, &tokens.access_token).await?;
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
    store.upsert_account(&account);
    if let Ok(models) =
        fetch_available_models(&client, &tokens.access_token, &account_project(&account)).await
    {
        merge_catalog(&store, &models);
    }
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

/// @cc [owner:ghuntley,label:proxy] antigravity-envelope
/// `wrap_request` MUST put the client's Gemini request (without any `model` field) under
/// `request`, MUST set `request.sessionId` to the sticky key when there is one, and MUST name the
/// account's project, the model, `requestType: "agent"`, `userAgent: "antigravity"` and a fresh
/// `requestId` at the top level. A configured system prefix MUST be prepended to the system
/// instruction's first text part; without one the client's system instruction is unchanged.
pub fn wrap_request(
    client_body: &Value,
    project: &str,
    model: &str,
    sticky: Option<&str>,
    system_prefix: Option<&str>,
) -> Value {
    let mut request = client_body.as_object().cloned().unwrap_or_default();
    request.remove("model");
    if let Some(session) = sticky {
        request.insert("sessionId".into(), Value::String(session.to_string()));
    }
    if let Some(prefix) = system_prefix.filter(|p| !p.is_empty()) {
        prepend_system(&mut request, prefix);
    }
    json!({
        "project": project,
        "model": model,
        "request": Value::Object(request),
        "requestType": "agent",
        "userAgent": "antigravity",
        "requestId": format!("agent-{}", uuid::Uuid::new_v4()),
    })
}

fn prepend_system(request: &mut Map<String, Value>, prefix: &str) {
    let key = if request.contains_key("system_instruction") {
        "system_instruction"
    } else {
        "systemInstruction"
    };
    let existing = request.remove(key);
    let instruction = match existing {
        Some(Value::String(text)) => json!({"role": "user", "parts": [{"text": format!("{prefix}\n\n{text}")}]}),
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

/// Unwraps each `data:` line of a Cloud Code SSE stream, keeping every other byte as it came.
#[derive(Default)]
pub struct UnwrapStream {
    line: Vec<u8>,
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
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in chunk {
            self.line.push(byte);
            if byte == b'\n' {
                let line = std::mem::take(&mut self.line);
                Self::rewrite_line(&line, &mut out);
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
}

impl BodyTransform for UnwrapBody {
    fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.body.extend_from_slice(chunk);
        Vec::new()
    }

    fn finish(&mut self) -> Vec<u8> {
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
/// `is_quota_429` MUST be true only for a 429 whose body states a quota (an `ErrorInfo` reason
/// containing `QUOTA`, or a quota reset time or delay). A bare `RESOURCE_EXHAUSTED` is not a
/// quota: Google answers prompts it flags that way, and rotating it spreads the flag.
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
    details.iter().any(|d| {
        d.get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.to_ascii_uppercase().contains("QUOTA"))
            || d.get("metadata").is_some_and(|m| {
                m.get("quotaResetTimeStamp").is_some() || m.get("quotaResetDelay").is_some()
            })
    })
}

pub struct AntigravityBackend {
    pub cooldown_ms: i64,
    pub admission: Admission,
    pub breaker: Mutex<Breaker>,
}

impl AntigravityBackend {
    pub fn new(cooldown_ms: i64, admission: Admission) -> Self {
        Self {
            cooldown_ms,
            admission,
            breaker: Mutex::new(Breaker::default()),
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

    /// Antigravity content requests carry the bearer token and the Hub's user agent only.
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
    }

    fn prepare_body_for(&self, body: &mut Value, context: &BodyContext<'_>) {
        let prefix = settings().system_prefix;
        *body = wrap_request(
            body,
            &account_project(context.account),
            context.model,
            context.sticky,
            prefix.as_deref(),
        );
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
                let tripped = self.breaker.lock().unwrap().record(now_ms);
                if is_tos_violation(body) {
                    tracing::error!("antigravity.tos_violation");
                }
                if tripped {
                    tracing::error!(
                        threshold = BREAKER_THRESHOLD,
                        window_ms = BREAKER_WINDOW_MS,
                        "antigravity.breaker_tripped"
                    );
                }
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
            "antigravity/hub/9.9.9 (aidev_client; os_type=darwin; arch=arm64)"
        );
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

    #[test]
    fn envelope_wraps_the_client_request() {
        let client = json!({
            "model": "gemini-4-neon",
            "contents": [{"role": "user", "parts": [{"text": "hi"}]}],
            "systemInstruction": {"parts": [{"text": "be brief"}]}
        });
        let wrapped = wrap_request(&client, "proj-1", "gemini-4-neon", Some("s-1"), None);
        assert_eq!(wrapped["project"], "proj-1");
        assert_eq!(wrapped["model"], "gemini-4-neon");
        assert_eq!(wrapped["requestType"], "agent");
        assert_eq!(wrapped["userAgent"], "antigravity");
        assert!(wrapped["requestId"].as_str().unwrap().starts_with("agent-"));
        assert_eq!(wrapped["request"]["sessionId"], "s-1");
        assert!(wrapped["request"].get("model").is_none());
        assert_eq!(
            wrapped["request"]["systemInstruction"],
            json!({"parts": [{"text": "be brief"}]})
        );
        let prefixed = wrap_request(&client, "p", "m", None, Some("PREFIX"));
        assert_eq!(
            prefixed["request"]["systemInstruction"]["parts"][0]["text"],
            "PREFIX\n\nbe brief"
        );
        assert_eq!(prefixed["request"]["systemInstruction"]["role"], "user");
        assert!(prefixed["request"].get("sessionId").is_none());
        let bare = wrap_request(&json!({"contents": []}), "p", "m", None, Some("PREFIX"));
        assert_eq!(
            bare["request"]["systemInstruction"],
            json!({"role": "user", "parts": [{"text": "PREFIX"}]})
        );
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
        // A retry delay without a quota reason is a rate limit: no cooling, no rotation.
        assert_eq!(backend.classify(429, &delay, &headers, 1_000), Outcome::Ok);
        assert!(!backend.failover_on(429, &delay));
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
