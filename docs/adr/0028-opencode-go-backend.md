# 0028 - OpenCode Go Backend

## Status

Accepted

## Context

OpenCode Go is a flat-rate subscription (Go, $10 a month; Go Plus, $40 a month) to an
OpenAI-compatible gateway at `https://opencode.ai/inference/go/openai/v1`. Unlike the other
backends it is reached with a long-lived API key, not an OAuth flow. We verified against a live
Go Plus key on 2026-11-28:

- `GET /v1/models` lists 37 ids. Each entry carries a `type` (`chat`, `embedding`, `decision`),
  `limit.context`, `limit.output` and sometimes `limit.input`. Some ids collide with models that
  other backends serve (`gpt-6-luna`, `gpt-5.6-luna`, `claude-haiku-5-5`).
- Chat completions and `/v1/responses` both answer 200, including for models whose
  `recommended_api` is another surface: the gateway translates.
- Every chat request needs an `x-opencode-session` header, stable per conversation. Without it the
  gateway answers `400 MissingSessionID`.
- Responses carry no rate-limit headers. The usage object is OpenAI-shaped plus
  `usage.opencode.billing_source` (`go-plus` for this key) and `usage.cost`; a stream with
  `stream_options.include_usage` sends the usage chunk before `[DONE]`.
- `GET https://opencode.ai/inference/go/v1/usage` reports three meters, `rolling` (5 hours),
  `weekly` and `monthly`, each with `status` (`ok`, or a limiting reason such as `rate-limited`),
  `percent` used and `resetsAt`. It costs no model call.
- The documentation asks clients to send their own user agent.

## Decision

Implement OpenCode Go as a fourth backend behind the `Backend` trait (`BackendId::OpenCode`,
`opencode`), on the OpenAI surface only:

- **API key.** The key is stored like Copilot's GitHub token, in `refresh_token`; the token manager
  returns it as is, a 401 retry re-reads it, and scheduled rotation never selects it. Accounts are
  added through `POST /admin/api/accounts/api-key` (the web UI's *OpenCode Go (API key)* option,
  or `underclass add-key`, which reads the key from stdin or a named environment variable and
  never from the command line). The key is checked against the usage API before it is stored, and
  a key that another account already holds is refused. Re-login replaces the key of the account.
- **Mandatory session header.** `x-opencode-session` is the client's own header when it sent one,
  else the request's sticky key (prompt cache key or session id), else a fresh random value: it is
  never omitted. The user agent is `underclass/<version>`, never another client's.
- **Classification.** 401/403 are auth failures (ADR 0018); 429 cools the account for
  `Retry-After` or the configured default (`opencode_cooldown_secs`), and the next usage poll moves
  the deadline to the meters' reset; 5xx is transient; every other status, a `400 MissingSessionID`
  included, never cools the account.
- **Usage API.** Every 120 seconds underclass polls each key's meters, stores them for the admin UI
  (5h and 1 week columns, the month in the week's tooltip, `utop`), records the weekly renewal for
  selection, cools the account until the latest `resetsAt` among limiting meters (never
  shortening a cooldown) and readmits a cooling account only when all three meters are `ok`.
- **Plan.** The plan is learned from `usage.opencode.billing_source` in proxied responses, through
  the backend-agnostic `Backend::plan_from_usage` hook. No call is spent to learn it.
- **Catalog filtering.** The catalog is fetched on add and on boot (after the other backends'
  catalogs). It keeps chat models only, and drops every id another backend's catalog serves and
  every id of a first-party family (`gpt-`, `claude-`, `codex-`), because an unknown id of those
  families falls back to Codex. So OpenCode never takes traffic meant for a Codex, Copilot or
  Claude subscription. The catalog
  editor still works for `opencode`. OpenCode stays last in `BackendId::all()`, so an unknown
  model still falls back to Codex.

## Consequences

- OpenCode yields shared models (`Backend::yields_shared_models`): when Codex, Copilot or Claude also lists a model, OpenCode is never eligible for it, even if the catalogs come to overlap after a later refresh or a catalog edit. The fetch-time filter stays as a first line.

- OpenCode keys join the flat pool on the OpenAI surface; their models show in `/v1/models` and
  in `underclass connect`.
- The Anthropic-shaped route (`/anthropic/v1/messages`) is not used. OpenCode's own copies of
  first-party models (`gpt-6-luna`, `claude-haiku-5-5`) are not reachable through it.
- A 429 that the usage meters do not reflect cools the account only until the next poll that sees
  all meters `ok`.
- Terms: OpenCode Go is a paid subscription for coding agents. Pooling keys is the operator's
  decision; underclass identifies itself honestly and never impersonates the OpenCode CLI.
