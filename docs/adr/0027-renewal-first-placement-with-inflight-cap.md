# 0027 - Renewal-First Placement with an In-Flight Cap

## Status

Accepted. Amends ADR 0003 (stickiness) and ADR 0010 (flat pool): the "least in flight" rule for sticky misses becomes the placement order below, and a sticky hit on a full account overflows.

## Context

Weekly subscription quota that is unused at a reset is lost. Placing new sessions on the least busy account spreads use evenly, so every account still holds unused quota when its own window renews.

The pool's statistics for 2026-11-14 to 2026-11-28 (about 970,000 requests on 3 Codex and 4 Claude accounts) showed:

- Codex ran out entirely on 2026-11-16 to 2026-11-20 (up to about 9,900 `pool_saturated` refusals a day). In such weeks every token is used whatever the order. From 2026-11-21 load was light, and unused quota expired at the resets.
- Half of all cache keys carry a single request, so placement decides most requests.
- One client key (`judge`) carried 119,000 requests. Stickiness pinned all of it to one account, which reached 243 and 256 requests in flight while other accounts were idle. Normal load stays under about 21 to 34 per Codex account (95th percentile) and 3 to 6 per Claude account.
- `overloaded` replies (0.06% of requests) appeared at every concurrency from 0 to 60, with no clear per-account threshold.
- Accounts on current plans report no 5-hour window (Codex reports only the weekly window; Claude Ultra has none), and an exhausted 5-hour window already cools an account.

## Decision

- Backends report when each account's weekly window renews: `PoolCore::set_weekly_renewal`, fed from the Codex usage poll (the 604,800-second window) and the Claude usage poll (`seven_day`). It orders placement only and never changes health.
- An account is full at `inflight_cap` requests in flight (config `inflight_cap`, env `UNDERCLASS_INFLIGHT_CAP`, default 24: above normal load, so it only spreads bursts).
- Placement order for a sticky miss or rebind: accounts with room first; among them the earliest weekly renewal, unknown renewals last; then fewest in flight. If every account is full, fewest in flight.
- A sticky hit on a full account sends that one request to another account with room (decision `sticky_overflow`) and keeps the binding, so the session returns once its account has room and its prompt cache stays useful. If no other account has room, the bound account serves it.

## Consequences

- In light weeks, quota that is about to renew is spent first; in saturated weeks behaviour is unchanged.
- Load concentrates on one account up to the cap, so the cap, not even spreading, is what limits bursts. Watch `overloaded` events per account after deployment and tune `inflight_cap`.
- A single heavy client key no longer pins hundreds of concurrent requests to one account.
- The cap is soft: selection and the in-flight count take separate locks, so a burst arriving at once can briefly put a few more than `inflight_cap` requests on one account.
- A renewal at or before the current time (a poll that has not caught up) counts as unknown.
- Placement depends on polled data (every 2 minutes); stale data only shifts the order, never health.
- Copilot reports no renewal and sorts after accounts with a known renewal.
