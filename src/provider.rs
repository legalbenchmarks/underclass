use crate::models::{Account, BackendId, Outcome, Surface};
use crate::usage::UsageDialect;
use http::HeaderMap;
use serde_json::Value;

pub trait Backend: Send + Sync {
    fn id(&self) -> BackendId;

    /// The request surfaces this backend can serve. The pool only ever selects a backend for a
    /// surface the backend declares, so an Anthropic-shaped request can never land on an
    /// OpenAI-shaped upstream.
    fn surfaces(&self) -> &'static [Surface];

    fn default_cooldown_ms(&self) -> i64;

    fn rewrite_url(&self, path: &str, account: &Account) -> String;

    /// Injects the upstream request headers.
    ///
    /// `client` carries the headers the client sent, for backends that need the client's own
    /// fingerprint; `headers` is the outbound header map the proxy builds.
    fn inject_headers(
        &self,
        account: &Account,
        token: &str,
        sticky: Option<&str>,
        body: &Value,
        client: &HeaderMap,
        headers: &mut HeaderMap,
    );

    fn prepare_body(&self, _body: &mut Value) {}

    /// Rewrites the outbound body with the request's context at hand: the selected account, the
    /// sticky key, the model and the client's route. Backends whose upstream wraps the client's
    /// body (such as Antigravity's Cloud Code envelope) override it; the default is `prepare_body`.
    fn prepare_body_for(&self, body: &mut Value, _context: &BodyContext<'_>) {
        self.prepare_body(body);
    }

    /// A transform applied to the upstream response body before the usage tap, the pre-output
    /// hold and the client see it. `None` (the default) passes the body through unchanged.
    fn response_transform(&self, _target: &str, _stream: bool) -> Option<Box<dyn BodyTransform>> {
        None
    }

    /// Whether this backend steps aside for a model that another backend also serves. A
    /// gateway with a broad catalog (OpenCode Go) yields, so it never takes traffic meant for a
    /// first-party subscription, even when the catalogs overlap after a later refresh or edit.
    fn yields_shared_models(&self) -> bool {
        false
    }

    fn auto_stream_usage(&self, _path: &str, _body: &mut Value) -> bool {
        false
    }

    fn usage_is_chat(&self, path: &str) -> bool {
        path.ends_with("/chat/completions")
    }

    /// The wire dialect of the upstream response bodies, used for token accounting.
    fn usage_dialect(&self, path: &str) -> UsageDialect {
        if self.usage_is_chat(path) {
            UsageDialect::Chat
        } else {
            UsageDialect::Responses
        }
    }

    /// Whether the client's own request headers are forwarded upstream. Backends whose upstream
    /// validates the client fingerprint enable this; the proxy still strips credentials and
    /// hop-by-hop headers before forwarding.
    fn forward_client_headers(&self) -> bool {
        false
    }

    /// Whether the client's request body is forwarded byte for byte. Backends whose upstream
    /// validates the request body's contents enable this; the proxy then neither rewrites nor
    /// re-serializes it.
    fn forward_body_verbatim(&self) -> bool {
        false
    }

    /// Whether this backend admits the given client request. Backends that only serve one
    /// client shape reject anything else before a pooled credential is spent.
    fn accepts_client(&self, _headers: &HeaderMap, _body: &Value) -> bool {
        true
    }

    /// A backend-specific observation of an upstream response, stored per account for the admin
    /// UI. Backends decide what to report; the proxy only stores it.
    fn observe_response(
        &self,
        _account: &Account,
        _headers: &HeaderMap,
        _now_ms: i64,
    ) -> Option<Value> {
        None
    }

    /// The deadline until which the upstream reports the account cannot serve, so the pool can
    /// cool it without waiting for a failed request.
    fn exhausted_until_ms(&self, _headers: &HeaderMap) -> Option<i64> {
        None
    }

    /// Optional per-model backoff after a transient response. This leaves account health intact
    /// and MUST NOT derive its deadline from subscription quota resets.
    fn transient_backoff_until_ms(&self, _headers: &HeaderMap, _now_ms: i64) -> Option<i64> {
        None
    }

    /// The subscription plan a response body's `usage` object reveals, for backends whose
    /// upstream reports it there. The proxy stores a changed plan on the account; it makes no
    /// extra call to learn it.
    fn plan_from_usage(&self, _usage: &Value) -> Option<String> {
        None
    }

    /// Whether an upstream status means the access token may be stale, so the proxy refreshes it
    /// once and retries the same account before classifying the response.
    fn refresh_on_status(&self, status: u16) -> bool {
        matches!(status, 401 | 403)
    }

    /// Whether a non-2xx response that was not refreshed moves the request to another account.
    /// Backends whose upstream penalizes rotation (a fingerprint-type refusal spread across the
    /// pool) return false for those responses, which then go back to the client as they came.
    fn failover_on(&self, _status: u16, _body: &str) -> bool {
        true
    }

    /// A hard admission limit per account, enforced before each attempt: at most `max_inflight`
    /// requests at once and at least `min_interval_ms` between request starts. A request over
    /// the limit waits up to `max_wait_ms` for its account. `None` (the default) admits at once.
    fn admission(&self) -> Option<Admission> {
        None
    }

    /// Whether a 2xx stream that fails with a capacity code before any output is retried on
    /// another account (ADR 0022). Backends whose upstream penalizes rotation return false.
    fn replay_on_overload(&self) -> bool {
        true
    }

    /// The HTTP client for this account's upstream requests; `None` (the default) uses the
    /// proxy's shared client.
    fn http_client(&self, _account: &Account) -> Option<reqwest::Client> {
        None
    }

    /// Told when the upstream refused the account (`AuthFailed`), so a backend can drop state
    /// tied to it, such as its connections.
    fn account_refused(&self, _account_id: &str) {}

    /// How a failure that a 2xx body reported before any output affects the account. `None`
    /// (the default) leaves the account as it is; the stream still reaches the client.
    fn stream_failure_outcome(&self, _code: &str, _now_ms: i64) -> Option<Outcome> {
        None
    }

    fn classify(&self, status: u16, _body: &str, headers: &HeaderMap, now_ms: i64) -> Outcome {
        crate::health::classify(status, headers, self.default_cooldown_ms(), now_ms)
    }
}

/// A per-account admission limit (`Backend::admission`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    pub max_inflight: u32,
    pub min_interval_ms: i64,
    pub max_wait_ms: i64,
}

/// What `Backend::prepare_body_for` knows about the request it prepares.
pub struct BodyContext<'a> {
    pub account: &'a Account,
    pub sticky: Option<&'a str>,
    pub model: &'a str,
    /// The client's route below the surface prefix, with its query string.
    pub target: &'a str,
}

/// A stateful rewrite of a response body that arrives in chunks of arbitrary size.
///
/// @cc [owner:ghuntley,label:proxy] body-transform-chunking
/// A transform's output MUST NOT depend on how the upstream split the body into chunks: the
/// concatenation of every `push` result followed by `finish` MUST equal the transform of the
/// whole body pushed at once.
pub trait BodyTransform: Send {
    /// Consumes the next upstream chunk and returns the bytes ready for the client (possibly none).
    fn push(&mut self, chunk: &[u8]) -> Vec<u8>;
    /// Returns whatever is still buffered once the upstream body has ended.
    fn finish(&mut self) -> Vec<u8>;
}

pub type BackendMap = std::collections::HashMap<BackendId, std::sync::Arc<dyn Backend>>;
