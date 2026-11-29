# 0029 - Google Antigravity Backend over a Gemini API Surface

## Status

Accepted

## Context

The operator wants Google AI Pro / Ultra subscriptions (Google Antigravity) pooled like the other
subscriptions: several accounts behind one endpoint, sticky sessions, cooling on quota, any
client. The first model is `gemini-4-neon` (released 18 November 2026).

Facts, from the source of the open-source routers that serve Antigravity today
(router-for-me/CLIProxyAPI, lbjlaq/Antigravity-Manager, NoeFabris/opencode-antigravity-auth, all
read on 29 November 2026) and verified live against one paid Pro account the same day:

- Antigravity's quota is served by the Cloud Code Assist private API,
  `https://daily-cloudcode-pa.googleapis.com/v1internal:*`, to the Antigravity Hub's OAuth client
  (an installed-app client with a loopback redirect, `http://localhost:51121/oauth-callback`).
  Every router above uses that client.
- A request is a Gemini API `GenerateContentRequest` inside an envelope that names the account's
  Cloud Code project; each SSE event wraps a `GenerateContentResponse` in `{"response": ...}`.
- The account's models come from `fetchAvailableModels`. The thinking level is part of the id:
  `gemini-4-neon-low`, `-medium`, `-high`, `-xhigh` (no bare `gemini-4-neon`). The live Pro
  account listed 32 Gemini models.
- The real Antigravity client cannot be put in front of a proxy: `agy` on a consumer sign-in has
  no endpoint or proxy override (its changelog limits `GOOGLE_GEMINI_BASE_URL` to API keys), so the
  Claude Code pattern of ADR 0023 (admit only the real client, forward verbatim) is not available.
  `agy -p` flattens a conversation into one prompt and drops tool calls, so wrapping it cannot
  serve an agent. The one tool that wraps `agy` (rynfar/meridian) serves one account.

**Terms.** Google's Antigravity terms (section 6) call using third-party software to access the
service with Antigravity OAuth "a breach of this Agreement" and grounds for suspension, and its FAQ
says "automating account rotation, is not supported under consumer plans". In November 2026
Google suspended pooled accounts in waves (`403 PERMISSION_DENIED`, reason `TOS_VIOLATION`; for
example 82 of 109 credentials in one CLIProxyAPI pool, issue #7768). Operators linked the bans,
by correlation, to other agents' system prompts (answered first with a bare 429), bursts, bulk
load on new accounts, rotation after a flagged refusal, quota probes and many accounts on one IP.
Pooling these accounts is the operator's decision and risk; this backend cannot make it safe.

## Decision

- **A Gemini API surface.** `Surface::Gemini` serves `POST /v1beta/models/{model}:{action}`
  (`generateContent`, `streamGenerateContent`) behind the proxy key, which Gemini clients send as
  `x-goog-api-key`. The model comes from the route. Only `gemini-` models are served; any other
  id is refused with 404 before selection, so the surface's fallback never sends a Claude id to
  Google. The sticky key is a client session header, else one derived from the system instruction
  and the first content entry (`gemini::sticky_key`).
- **A fifth backend, `antigravity`,** behind the `Backend` trait, declaring only the Gemini
  surface. It signs accounts in with the Hub's OAuth client through the paste-back flow (the
  operator pastes the address of the localhost page Google redirects to), resolves the Cloud
  Code project (`loadCodeAssist`, then `onboardUser`; sign-in fails when there is none), reads
  the plan from the tier, and reads the model list at sign-in and at startup.
- **The Hub's wire format,** matched to CLIProxyAPI: the Hub user agent with a known
  (version, changelist) pair (default 2.35.2, configurable as `antigravity_hub_version`); the
  `aicode` scope; one HTTP/1.1-only client per account; the Hub's request id, labels and key
  order; an account-scoped FNV-1a `sessionId`; no `safetySettings` or `maxOutputTokens`. The
  OAuth client secret is not committed: it is read from `UNDERCLASS_ANTIGRAVITY_CLIENT_SECRET` or
  `antigravity_client_secret`.
- **Ban protections.**
  - A 403, and a `TOS_VIOLATION` or `PERMISSION_DENIED` inside a 200 stream, is final for the
    account: it leaves rotation, its connections are dropped, and nothing more is sent from it
    (no refresh, no model-list read). Only a 401 refreshes the token.
  - A breaker: two refusals within ten minutes close the whole surface until restart.
  - Only a quota, credits or rate-limit 429 (with a reason or delay) cools the model on that
    account and fails over. A bare 429, a 5xx and every other refusal go back to the client as
    they came, so a flagged request is never rotated across the pool.
  - Per-account admission (`Backend::admission`): at most 2 requests in flight, and 1 second
    between upstream sends (reserved at send time); a request over the limit waits up to 10
    minutes and moves on if the account is refused, cooling for the model or the breaker trips
    meanwhile. Configurable.
  - No overload replay: a capacity failure inside a 200 stream reaches the client instead of
    moving to another account. A refusal anywhere in a 200 body (early, after output, or in a
    whole JSON body) refuses the account. A 403 on the model list refuses it too.
  - Only `generateContent` and `streamGenerateContent` are served; control-plane method names on
    the route are refused before selection. Control calls run on each account's own client with a
    30-second timeout, and the startup model-list read is bounded to 90 seconds.
  - No periodic quota probes by default (`antigravity_quota_poll_secs = 0`). The admin UI's
    **Refresh quota now** button reads one account on demand, at most once a minute, and never
    for a refused account or with the breaker tripped (`antigravity::refresh_quota`).
  - Other agents' self-introductions (`You are Claude Code…`, `You are opencode…`, Pi's) are
    removed from the system instruction (`antigravity_identity_filter`, default on). underclass
    adds no Antigravity identity prompt unless `antigravity_system_prefix` is set.
- **Core hooks, backend-agnostic:** `prepare_body_for` (the body with the account, sticky key,
  model and route at hand), `response_transform` (a chunk-independent rewrite of the 2xx body
  before the tap, the hold, a replay and the client), `refresh_on_status`, `failover_on`,
  `admission`, `http_client`, `account_refused` and `stream_failure_outcome`. Every other backend
  keeps the defaults, so its behaviour is unchanged.
- **Accounting:** `UsageDialect::Gemini` reads `usageMetadata` (input `promptTokenCount`, output
  `candidatesTokenCount + thoughtsTokenCount`) and maps `finishReason`.

## Consequences

- Any Gemini-API client (the Google SDKs, Pi's Google API type, OpenCode's `google` provider) can
  use the pool by pointing its base URL at underclass. OpenAI-shaped clients cannot until a
  translation layer exists; it is not built.
- The backend tracks a private API. A change of the envelope, the minimum Hub version or the
  OAuth client breaks it until underclass is updated; the version is configuration, though a new
  Hub release needs its `(version, changelist)` pair added to the allowlist so a mismatched
  changelist is never sent. CLIProxyAPI's Antigravity executor is the reference to watch.
- The identity filter changes the client's prompt by removing those lines. It can be turned off.
- Thought signatures pass through. After a failover to another account the next turn carries a
  signature from the first account; whether Google accepts it is not tested.
- Per-model cooling is in memory: a restart forgets it, and the next 404 or 429 sets it again.
- Tool-result turns take the Hub's shape, as CLIProxyAPI does
  (`normalizeAntigravityGeminiFunctionResponseRoles`, asserted in its tests): a turn of only
  `functionResponse` parts gets the role `model`, and parallel results follow the order of their
  calls.
- reqwest sends `Accept: */*` on every request and cannot be told not to; the proxy's own
  `Accept` is removed for this backend.
- Not built: a per-account outbound proxy (1 to 2 accounts per IP is the operators' advice) and the
  Hub manifest version fetch. Bare model families (such as `gemini-4-neon`) resolve to a served
  thinking-level variant (`gemini::resolve_variant`).
- The account risk stands. A tripped breaker or a `TOS_VIOLATION` in the log means stop and
  look; the appeal form is in Google's error.
