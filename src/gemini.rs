//! The Gemini API surface: `/v1beta/models/{model}:{action}` (ADR 0030).
//!
//! These helpers belong to the surface, not to a backend: they read what a Gemini-shaped client
//! sends (the model in the URL, no prompt cache key in the body) so the pool can route it.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::HeaderMap;
use serde_json::Value;
use sha2::Digest;

/// The route prefix the Gemini API uses for model calls.
pub const MODELS_PREFIX: &str = "/v1beta/models/";

/// @cc [owner:ghuntley,label:proxy] gemini-model-and-action-from-path
/// `split_model_action` MUST read `{model}:{action}` from the last segment of a Gemini route
/// (`/v1beta/models/gemini-4-neon:streamGenerateContent`), ignoring any query string, and MUST
/// return None when the segment has no `:` or either side is empty.
pub fn split_model_action(path: &str) -> Option<(String, String)> {
    let path = path.split('?').next().unwrap_or(path);
    let segment = path.rsplit('/').next()?;
    let (model, action) = segment.split_once(':')?;
    if model.is_empty() || action.is_empty() {
        return None;
    }
    Some((model.to_string(), action.to_string()))
}

/// The model a Gemini route names, normalized like every other surface's model.
pub fn model_from_path(path: &str) -> String {
    split_model_action(path)
        .map(|(model, _)| crate::models::normalize_model_name(&model))
        .unwrap_or_default()
}

/// Whether the route asks for a streamed reply.
pub fn is_stream_target(target: &str) -> bool {
    split_model_action(target).is_some_and(|(_, action)| action == "streamGenerateContent")
}

/// @cc [owner:ghuntley,label:proxy] gemini-actions-allowed
/// The Gemini surface MUST serve only `generateContent` and `streamGenerateContent`; any other
/// action (a control-plane method name among them) MUST be refused with 404 before selection, so
/// no route can reach a backend's private methods with a pooled credential.
pub fn action_allowed(path: &str) -> bool {
    split_model_action(path).is_some_and(|(_, action)| {
        action == "generateContent" || action == "streamGenerateContent"
    })
}

/// @cc [owner:ghuntley,label:proxy] gemini-models-only
/// The Gemini surface MUST serve only `gemini-` models: any other model (a Claude or GPT id that
/// a Gemini-routed backend's upstream also offers) MUST be refused with 404 before selection, so
/// the surface's fallback never sends it to a Gemini backend.
pub fn model_allowed(model: &str) -> bool {
    model.starts_with("gemini-") && model.len() > "gemini-".len()
}

/// Client headers that name a conversation, in the order they are preferred.
const SESSION_HEADERS: &[&str] = &["x-session-id", "session-id", "x-underclass-session"];

/// @cc [owner:ghuntley,label:pool] gemini-sticky-key
/// `sticky_key` MUST prefer a client session header (`x-session-id`, `session-id`,
/// `x-underclass-session`), then a `sessionId` the body carries, and otherwise MUST derive a key
/// from the system instruction and the first content entry only, so every turn of one
/// conversation maps to the same key while later turns are appended. A body with neither yields
/// None.
pub fn sticky_key(headers: &HeaderMap, body: &Value) -> Option<String> {
    for name in SESSION_HEADERS {
        if let Some(value) = headers
            .get(*name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            return Some(value.to_string());
        }
    }
    if let Some(session) = body
        .get("sessionId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(session.to_string());
    }
    let system = body
        .get("systemInstruction")
        .or_else(|| body.get("system_instruction"));
    let first = body
        .get("contents")
        .and_then(Value::as_array)
        .and_then(|contents| contents.first());
    if system.is_none() && first.is_none() {
        return None;
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(serde_json::to_vec(&system).unwrap_or_default());
    hasher.update([0u8]);
    hasher.update(serde_json::to_vec(&first).unwrap_or_default());
    let digest = hasher.finalize();
    Some(format!("gemini-{}", URL_SAFE_NO_PAD.encode(&digest[..16])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn splits_model_and_action() {
        assert_eq!(
            split_model_action("/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse"),
            Some(("gemini-4-neon".into(), "streamGenerateContent".into()))
        );
        assert_eq!(
            split_model_action("/v1beta/models/gemini-4-neon:generateContent"),
            Some(("gemini-4-neon".into(), "generateContent".into()))
        );
        assert_eq!(split_model_action("/v1beta/models/gemini-4-neon"), None);
        assert_eq!(split_model_action("/v1beta/models/:generateContent"), None);
        assert_eq!(model_from_path("/v1beta/models/Gemini-4-Neon:x"), "gemini-4-neon");
        assert!(action_allowed("/v1beta/models/gemini-4-neon:streamGenerateContent?alt=sse"));
        assert!(action_allowed("/v1beta/models/gemini-4-neon:generateContent"));
        assert!(!action_allowed("/v1beta/models/gemini-4-neon:onboardUser"));
        assert!(!action_allowed("/v1beta/models/gemini-4-neon:countTokens"));
        assert!(!action_allowed("/v1beta/models/gemini-4-neon"));
    }

    #[test]
    fn sticky_key_prefers_headers_then_body_session() {
        let mut headers = HeaderMap::new();
        headers.insert("session-id", "abc".parse().unwrap());
        assert_eq!(sticky_key(&headers, &json!({})).as_deref(), Some("abc"));
        let body = json!({"sessionId": "s-1", "contents": [{"role": "user"}]});
        assert_eq!(sticky_key(&HeaderMap::new(), &body).as_deref(), Some("s-1"));
    }

    #[test]
    fn derived_key_is_stable_across_turns() {
        let first = json!({
            "systemInstruction": {"parts": [{"text": "be brief"}]},
            "contents": [{"role": "user", "parts": [{"text": "hello"}]}]
        });
        let later = json!({
            "systemInstruction": {"parts": [{"text": "be brief"}]},
            "contents": [
                {"role": "user", "parts": [{"text": "hello"}]},
                {"role": "model", "parts": [{"text": "hi"}]},
                {"role": "user", "parts": [{"text": "again"}]}
            ]
        });
        let other = json!({"contents": [{"role": "user", "parts": [{"text": "other"}]}]});
        let headers = HeaderMap::new();
        let key = sticky_key(&headers, &first).unwrap();
        assert!(key.starts_with("gemini-"));
        assert_eq!(sticky_key(&headers, &later).as_deref(), Some(key.as_str()));
        assert_ne!(sticky_key(&headers, &other).as_deref(), Some(key.as_str()));
        assert_eq!(sticky_key(&headers, &json!({})), None);
    }
}
