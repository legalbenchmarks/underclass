use underclass::provider::BackendMap;
use underclass::{
    antigravity, claude, cli, codex, config, copilot, flows, logging, models, monitor, opencode, pool, proxy,
    stats_api, store, tokens, top, ui,
};

use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// How often the scheduled rotation loop re-evaluates which refresh tokens are due. The rotation
/// window itself is `tokens::ROTATION_INTERVAL_MS`; this only bounds how late a due token can be,
/// so a coarse tick keeps the 24h cadence cheap without pinning a timer to the exact deadline.
const ROTATION_TICK: std::time::Duration = std::time::Duration::from_secs(900);
/// How often stats retention pruning and finished-day rollups run.
const STATS_TICK: std::time::Duration = std::time::Duration::from_secs(900);
/// How often the Claude Code accounts' own usage is polled: plan, quota windows, and banked
/// reset credits.
const CLAUDE_USAGE_POLL: std::time::Duration = std::time::Duration::from_secs(120);
/// How often each Claude Code account's plan is read again from its profile. Plans change rarely
/// (an upgrade, or a rename such as Max 20x to Ultra), so a slow tick is enough.
const CLAUDE_PLAN_POLL: std::time::Duration = std::time::Duration::from_secs(6 * 3600);
/// How often each OpenCode Go key's usage meters are polled.
const OPENCODE_USAGE_POLL: std::time::Duration = std::time::Duration::from_secs(120);
/// How long a model an Antigravity account does not list stays cooled on it after a model-list
/// read (at startup, or on the optional periodic poll); a 404 renews it per request.
const ABSENT_MODEL_COOLDOWN_MS: i64 = 60 * 60 * 1000;

#[derive(Parser)]
#[command(
    name = "underclass",
    about = "pooled multi-subscription codex/copilot proxy for opencode"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long, value_enum, default_value = "auto", global = true)]
    log_format: logging::LogFormat,
}

#[derive(Subcommand)]
enum Command {
    /// run the proxy server
    Serve {
        #[arg(long)]
        bind: Option<String>,
    },
    /// configure opencode to use this pool
    Connect {
        #[clap(flatten)]
        args: cli::ConnectArgs,
    },
    /// watch live pool activity in a read-only terminal dashboard
    Top {
        #[arg(long, help = "server URL (requires UNDERCLASS_UI_TOKEN)")]
        url: Option<String>,
    },
    /// redeem one banked Codex reset credit for an account via the running server
    Reset {
        #[clap(flatten)]
        args: cli::ResetArgs,
    },
    /// show token, session, concurrency, capacity, and refusal statistics from the running server
    Stats {
        #[clap(flatten)]
        args: underclass::stats_cli::StatsArgs,
    },
    /// add an API-key account (OpenCode Go) via the running server; the key is read from stdin
    /// or from the environment variable named by --from-env, never from the command line
    AddKey {
        #[clap(flatten)]
        args: cli::AddKeyArgs,
    },
}

fn main() {
    let cli = Cli::parse();
    if !matches!(
        cli.command,
        Some(Command::Top { .. })
            | Some(Command::Reset { .. })
            | Some(Command::Stats { .. })
            | Some(Command::AddKey { .. })
    ) {
        logging::init(cli.log_format);
    }
    match cli.command {
        Some(Command::Connect { args }) => {
            let cfg = config::Config::load();
            let store = store::Store::open(&cfg.db_path()).expect("open pool db");
            if let Err(e) = cli::connect(&args, &store) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::Serve { bind }) => serve(bind).expect("server failed"),
        Some(Command::Top { url }) => {
            if let Err(e) = top::run(url) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::Reset { args }) => {
            if let Err(e) = cli::reset(&args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::Stats { args }) => {
            if let Err(e) = underclass::stats_cli::run(&args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        Some(Command::AddKey { args }) => {
            if let Err(e) = cli::add_key(&args) {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
        None => serve(None).expect("server failed"),
    }
}

fn serve(bind_override: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async_serve(bind_override))
}

/// @cc [owner:ghuntley,label:security] keys-minted-once
/// The proxy API key and admin UI token MUST be minted on first run, persisted to the store, and
/// reused on every subsequent start; an explicitly configured key/token MUST take precedence over
/// minted ones. Key and token values MUST NOT be written to diagnostics.
async fn async_serve(bind_override: Option<String>) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = config::Config::load();
    antigravity::configure(cfg.antigravity.clone());
    let store = Arc::new(store::Store::open(&cfg.db_path())?);
    store.prune_bindings(
        models::now_ms(),
        pool::BINDING_TTL_MS,
        pool::DEFAULT_BINDING_CAP,
    );

    let proxy_key = match cfg.proxy_key.clone() {
        Some(key) if !key.is_empty() => Some(key),
        _ => match store.config_get("proxy_key") {
            Some(key) => Some(key),
            None => {
                let key = format!("sk-underclass-{}", crate::models::new_id().replace('-', ""));
                store.config_set("proxy_key", &key);
                Some(key)
            }
        },
    };

    let ui_token = match cfg.ui_token.clone() {
        Some(token) if !token.is_empty() => token,
        _ => match store.config_get("ui_token") {
            Some(token) => token,
            None => {
                let token = crate::models::new_id().replace('-', "");
                store.config_set("ui_token", &token);
                token
            }
        },
    };

    seed_catalog(&store, models::BackendId::Codex, codex::default_catalog());
    seed_catalog(
        &store,
        models::BackendId::Copilot,
        copilot::fallback_catalog(),
    );
    seed_catalog(&store, models::BackendId::Claude, claude::default_catalog());

    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()?;

    let tokens = Arc::new(tokens::TokenManager::new(store.clone(), client.clone()));

    let mut backends: BackendMap = HashMap::new();
    backends.insert(
        models::BackendId::Codex,
        Arc::new(codex::CodexBackend {
            cooldown_ms: cfg.codex_cooldown_ms,
        }),
    );
    backends.insert(
        models::BackendId::Copilot,
        Arc::new(copilot::CopilotBackend {
            cooldown_ms: cfg.copilot_cooldown_ms,
        }),
    );
    backends.insert(
        models::BackendId::Claude,
        Arc::new(claude::ClaudeBackend {
            cooldown_ms: cfg.claude_cooldown_ms,
        }),
    );
    backends.insert(
        models::BackendId::Antigravity,
        Arc::new(antigravity::AntigravityBackend::new(
            cfg.antigravity_cooldown_ms,
            cfg.antigravity_admission,
        )),
    );
    backends.insert(
        models::BackendId::OpenCode,
        Arc::new(opencode::OpenCodeBackend {
            cooldown_ms: cfg.opencode_cooldown_ms,
        }),
    );
    // The pool learns which surfaces each backend serves from the backends themselves.
    let surfaces: HashMap<models::BackendId, Vec<models::Surface>> = backends
        .iter()
        .map(|(id, backend)| (*id, backend.surfaces().to_vec()))
        .collect();
    let backends = Arc::new(backends);

    let mut core = pool::PoolCore::new(&store, surfaces);
    core.set_inflight_cap(cfg.inflight_cap);
    core.set_yielding_backends(
        backends
            .iter()
            .filter(|(_, backend)| backend.yields_shared_models())
            .map(|(id, _)| *id),
    );
    let pool = Arc::new(Mutex::new(core));

    let state = Arc::new(proxy::AppState {
        store: store.clone(),
        pool: pool.clone(),
        tokens: tokens.clone(),
        backends: backends.clone(),
        client: client.clone(),
        logs: Arc::new(Mutex::new(std::collections::VecDeque::new())),
        flows: flows::FlowRegistry::default(),
        proxy_key,
        ui_token: ui_token.clone(),
        resets: Arc::new(underclass::resets::ResetManager::new(
            client.clone(),
            std::env::var("UNDERCLASS_CODEX_USAGE_BASE")
                .unwrap_or_else(|_| "https://chatgpt.com/backend-api".to_string()),
            cfg.auto_codex_resets,
        )),
        stream_usage_unsupported: Mutex::new(Default::default()),
        observations: Mutex::new(Default::default()),
        stats_retention_days: cfg.stats_retention_days,
    });

    {
        let store = store.clone();
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                store.prune_bindings(
                    models::now_ms(),
                    pool::BINDING_TTL_MS,
                    pool::DEFAULT_BINDING_CAP,
                );
                enforce_plan_gates(&state);
                state.pool.lock().unwrap().sync_from_store(&store);
            }
        });
    }

    {
        let store = store.clone();
        let retention_days = cfg.stats_retention_days;
        tokio::spawn(async move {
            loop {
                let store = store.clone();
                let result = tokio::task::spawn_blocking(move || {
                    stats_api::maintain(&store, models::now_ms(), retention_days)
                })
                .await;
                match result {
                    Ok(Ok((pruned, rolled))) => {
                        if pruned > 0 || rolled > 0 {
                            tracing::info!(pruned, rolled, retention_days, "stats.maintained");
                        }
                    }
                    Ok(Err(error)) => tracing::error!(error = %error, "stats.maintenance_failed"),
                    Err(error) => tracing::error!(error = %error, "stats.maintenance_failed"),
                }
                tokio::time::sleep(STATS_TICK).await;
            }
        });
    }

    refresh_copilot_catalogs_on_boot(&state).await;
    refresh_claude_catalogs_on_boot(&state).await;
    // After the other catalogs, so OpenCode's excludes every model they serve.
    refresh_opencode_catalogs_on_boot(&state).await;
    refresh_identities_on_boot(&state).await;
    // Before serving, so an account that lacks a model is already cooled for it.
    if tokio::time::timeout(
        std::time::Duration::from_secs(90),
        poll_antigravity_quota(&state),
    )
    .await
    .is_err()
    {
        tracing::warn!("antigravity.boot_poll_timed_out");
    }
    if cfg.antigravity_quota_poll_secs > 0 {
        let state = state.clone();
        let every = std::time::Duration::from_secs(cfg.antigravity_quota_poll_secs.max(60));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                poll_antigravity_quota(&state).await;
            }
        });
    }
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                refresh_claude_plans(&state).await;
                tokio::time::sleep(CLAUDE_PLAN_POLL).await;
            }
        });
    }
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                poll_claude_usage(&state).await;
                tokio::time::sleep(CLAUDE_USAGE_POLL).await;
            }
        });
    }
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                poll_opencode_usage(&state).await;
                tokio::time::sleep(OPENCODE_USAGE_POLL).await;
            }
        });
    }
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                rotate_due_tokens(&state).await;
                tokio::time::sleep(ROTATION_TICK).await;
            }
        });
    }
    {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                for account in state.store.list_accounts() {
                    state
                        .resets
                        .poll_account(&account, &state.tokens, &state.pool, &state.store)
                        .await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(120)).await;
            }
        });
    }

    let bind_addr = bind_override.unwrap_or_else(|| cfg.bind.clone());
    let v1 = axum::Router::new()
        .route("/models", axum::routing::get(proxy::models))
        .route("/responses", axum::routing::post(proxy::infer))
        .route("/chat/completions", axum::routing::post(proxy::infer))
        .route("/messages", axum::routing::post(proxy::messages))
        .route(
            "/messages/count_tokens",
            axum::routing::post(proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    // The local socket serves only the read-only monitor snapshot. Network admin routes
    // retain their token middleware.
    let local_app = axum::Router::new()
        .route("/monitor", axum::routing::get(monitor::snapshot))
        .with_state(state.clone());

    // Some clients post to `<base>/messages` rather than `<base>/v1/messages`; the alias serves
    // the same Anthropic surface at the root.
    let anthropic_alias = axum::Router::new()
        .route("/messages", axum::routing::post(proxy::messages))
        .route(
            "/messages/count_tokens",
            axum::routing::post(proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    // The Gemini API surface, served at the root as the Gemini SDKs expect.
    let gemini_routes = axum::Router::new()
        .route("/v1beta/models/{model_action}", axum::routing::post(proxy::gemini))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    let app = axum::Router::new()
        .route("/admin/api/state", axum::routing::get(ui::state))
        .route("/admin/api/usage", axum::routing::get(ui::usage_summary))
        .route(
            "/admin/api/usage/requests",
            axum::routing::get(ui::usage_requests),
        )
        .route("/admin/api/monitor", axum::routing::get(monitor::snapshot))
        .route(
            "/admin/api/stats",
            axum::routing::get(stats_api::stats_handler),
        )
        .route(
            "/admin/api/events/import",
            axum::routing::post(stats_api::import_handler),
        )
        .route("/admin/api/flows", axum::routing::post(ui::start_flow))
        .route("/admin/api/flows/{id}", axum::routing::get(ui::flow_status))
        .route(
            "/admin/api/flows/{id}/code",
            axum::routing::post(ui::submit_flow_code),
        )
        .route(
            "/admin/api/accounts/api-key",
            axum::routing::post(ui::add_api_key),
        )
        .route(
            "/admin/api/accounts/{id}",
            axum::routing::delete(ui::delete_account),
        )
        .route(
            "/admin/api/accounts/{id}/disable",
            axum::routing::post(ui::disable_account),
        )
        .route(
            "/admin/api/accounts/{id}/enable",
            axum::routing::post(ui::enable_account),
        )
        .route(
            "/admin/api/accounts/{id}/relogin",
            axum::routing::post(ui::relogin_account),
        )
        .route(
            "/admin/api/accounts/{id}/reset",
            axum::routing::post(ui::reset_account),
        )
        .route(
            "/admin/api/catalog/{backend}",
            axum::routing::get(ui::get_catalog).put(ui::put_catalog),
        )
        .route(
            "/admin/api/catalog/refresh-copilot",
            axum::routing::post(ui::refresh_copilot_catalog),
        )
        .route("/admin/api/client-key", axum::routing::get(ui::client_key))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            ui::require_ui_token,
        ))
        .route("/", axum::routing::get(ui::index))
        .merge(anthropic_alias)
        .merge(gemini_routes)
        .nest("/v1", v1)
        .layer(axum::middleware::from_fn(
            underclass::correlation::middleware,
        ))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let monitor_socket = bind_monitor_socket(&cfg.monitor_socket_path())?;
    println!("underclass listening on http://{bind_addr}");
    println!("web ui: http://{bind_addr}/");
    tokio::try_join!(
        axum::serve(listener, app),
        axum::serve(monitor_socket, local_app)
    )?;
    Ok(())
}

/// @cc [owner:ghuntley,label:security] local-monitor-socket
/// The local monitor socket MUST be a Unix socket with mode 0666 so local users can read its
/// limited monitor endpoint. A stale socket MAY be replaced only when no server accepts it;
/// non-socket paths and live sockets MUST remain untouched.
fn bind_monitor_socket(path: &Path) -> std::io::Result<tokio::net::UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let listener = match tokio::net::UnixListener::bind(path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            let metadata = path.symlink_metadata()?;
            if !metadata.file_type().is_socket() {
                return Err(error);
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Err(connect_error)
                    if connect_error.kind() == std::io::ErrorKind::ConnectionRefused =>
                {
                    std::fs::remove_file(path)?;
                    tokio::net::UnixListener::bind(path)?
                }
                _ => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

#[cfg(test)]
mod monitor_socket_tests {
    use super::bind_monitor_socket;

    #[tokio::test]
    async fn keeps_live_socket_and_recovers_stale_socket() {
        // macOS expands std::env::temp_dir() to a long per-user path that can exceed SUN_LEN.
        let dir = std::path::PathBuf::from("/tmp")
            .join(format!("ucm-{}", &uuid::Uuid::new_v4().to_string()[..8]));
        let path = dir.join("monitor.sock");
        let first = bind_monitor_socket(&path).unwrap();
        assert!(bind_monitor_socket(&path).is_err());
        drop(first);
        let second = bind_monitor_socket(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o666
        );
        drop(second);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    use std::os::unix::fs::PermissionsExt;
}

fn seed_catalog(
    store: &store::Store,
    backend: models::BackendId,
    defaults: Vec<models::ModelInfo>,
) {
    if store.catalog(backend).is_empty() {
        store.set_catalog(backend, &defaults);
    }
}

async fn refresh_copilot_catalogs_on_boot(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::Copilot)
        .collect();
    for account in accounts {
        let Some(token) = account.refresh_token.clone() else {
            continue;
        };
        if let Ok(catalog) = copilot::fetch_catalog(&state.client, &account, &token).await {
            if !catalog.is_empty() {
                state
                    .store
                    .set_catalog(models::BackendId::Copilot, &catalog);
                let ids: Vec<String> = catalog.iter().map(|m| m.id.clone()).collect();
                state
                    .pool
                    .lock()
                    .unwrap()
                    .set_catalog(models::BackendId::Copilot, ids);
            }
        }
    }
}

/// Refreshes the Claude model catalog from Anthropic's Models API.
async fn refresh_claude_catalogs_on_boot(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::Claude)
        .collect();
    for account in accounts {
        let Ok(token) = state.tokens.access_token(&account).await else {
            continue;
        };
        if let Ok(catalog) = claude::fetch_catalog(&state.client, &account, &token).await
            && !catalog.is_empty()
        {
            state.store.set_catalog(models::BackendId::Claude, &catalog);
            let ids: Vec<String> = catalog.iter().map(|m| m.id.clone()).collect();
            state
                .pool
                .lock()
                .unwrap()
                .set_catalog(models::BackendId::Claude, ids);
        }
    }
}

/// Polls each Claude account's own usage API for its plan, quota windows, and banked reset
/// credits, and cools an account whose window is spent.
///
/// The account usage API is a first-party endpoint, so this never sends anything that looks like
/// a Claude Code request.
async fn poll_claude_usage(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::Claude)
        .filter(|a| a.status != models::AccountStatus::Disabled)
        .collect();
    for account in accounts {
        let token = match state.tokens.access_token(&account).await {
            Ok(token) => token,
            Err(e) => {
                logging::log_account_state(
                    &account.id,
                    Some(&account.label),
                    "usage_poll_failed",
                    &e.to_string(),
                );
                continue;
            }
        };
        let snapshot = match claude::fetch_usage(&state.client, &account, &token).await {
            Ok(snapshot) => snapshot,
            Err(e) => {
                logging::log_account_state(
                    &account.id,
                    Some(&account.label),
                    "usage_poll_failed",
                    &e.to_string(),
                );
                continue;
            }
        };
        state
            .observations
            .lock()
            .unwrap()
            .insert(account.id.clone(), claude::usage_view(&snapshot));
        let mut core = state.pool.lock().unwrap();
        core.set_weekly_renewal(&account.id, snapshot.seven_day.resets_at_ms);
        let Some(mut current) = core.account(&account.id).cloned() else {
            continue;
        };
        if let Some(plan) = snapshot.plan.clone()
            && current.plan.as_deref() != Some(plan.as_str())
        {
            // Only the plan column: `current` is the pool's snapshot, whose tokens may predate a
            // rotation the usage poll itself just triggered.
            state.store.update_plan(&account.id, &plan);
            current.plan = Some(plan);
            current.updated_at = models::now_ms();
            core.sync_account(current.clone());
        }
        if let Some((status, until)) = snapshot.cooling_transition(&current, models::now_ms()) {
            core.set_status(&account.id, status, until);
            state
                .store
                .update_account_status(&account.id, status, until);
            logging::log_account_state(
                &account.id,
                Some(&account.label),
                if status == models::AccountStatus::Cooling {
                    "cooling"
                } else {
                    "healthy"
                },
                &format!("subscription usage reconciled until {until}"),
            );
        }
    }
}

/// Refreshes the OpenCode Go catalog from the gateway's model list, minus every model another
/// backend serves. One working key is enough: the catalog is the same for every Go key.
async fn refresh_opencode_catalogs_on_boot(state: &Arc<proxy::AppState>) {
    let keys: Vec<(models::Account, String)> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::OpenCode)
        .filter(|a| a.status != models::AccountStatus::Disabled)
        .filter_map(|a| a.refresh_token.clone().map(|key| (a, key)))
        .collect();
    for (account, key) in keys {
        match opencode::refresh_catalog(&state.client, &state.store, &state.pool, &key).await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(e) => logging::log_account_state(
                &account.id,
                Some(&account.label),
                "catalog_refresh_failed",
                &e.to_string(),
            ),
        }
    }
}

/// Polls each OpenCode Go key's usage meters, stores them for the admin UI, records the weekly
/// renewal for selection, and cools an account whose meter is limiting until it resets.
///
/// The usage API costs no model call, and a failed poll changes nothing: only a proxied request
/// can mark the key rejected (ADR 0018).
async fn poll_opencode_usage(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::OpenCode)
        .filter(|a| a.status != models::AccountStatus::Disabled)
        .collect();
    for account in accounts {
        let Some(key) = account.refresh_token.clone() else {
            continue;
        };
        let snapshot = match opencode::fetch_usage(&state.client, &key).await {
            Ok(snapshot) => snapshot,
            Err(e) => {
                logging::log_account_state(
                    &account.id,
                    Some(&account.label),
                    "usage_poll_failed",
                    &e.to_string(),
                );
                continue;
            }
        };
        state.observations.lock().unwrap().insert(
            account.id.clone(),
            opencode::usage_view(&snapshot, account.plan.as_deref()),
        );
        let mut core = state.pool.lock().unwrap();
        core.set_weekly_renewal(&account.id, snapshot.weekly.resets_at_ms);
        let Some(current) = core.account(&account.id).cloned() else {
            continue;
        };
        if let Some((status, until)) = snapshot.cooling_transition(&current, models::now_ms()) {
            core.set_status(&account.id, status, until);
            state
                .store
                .update_account_status(&account.id, status, until);
            logging::log_account_state(
                &account.id,
                Some(&account.label),
                if status == models::AccountStatus::Cooling {
                    "cooling"
                } else {
                    "healthy"
                },
                &format!("subscription usage reconciled until {until}"),
            );
        }
    }
}

/// @cc [owner:ghuntley,label:pool] antigravity-quota-poll
/// `poll_antigravity_quota` MUST, for every Antigravity account that is healthy or cooling when
/// its turn comes (read again from the store, never a disabled or refused one), and only while
/// the backend's breaker admits requests, read its
/// model list and quota (a call that costs no model quota), store the view for the admin UI, add
/// its models to the backend catalog, and cool each model the account has exhausted or does not
/// list (`antigravity::quota_cooldowns`, against the catalog so far) on that account only, at
/// once, so a later timeout keeps what earlier accounts reported. A 403 MUST refuse the account and
/// count toward the breaker; every other failure (including a timeout of `CONTROL_TIMEOUT`) MUST
/// change nothing.
async fn poll_antigravity_quota(state: &Arc<proxy::AppState>) {
    let Some(backend) = state.backends.get(&models::BackendId::Antigravity).cloned() else {
        return;
    };
    let ids: Vec<String> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::Antigravity)
        .map(|a| a.id)
        .collect();
    for id in ids {
        // A tripped breaker stops every further call, model-list reads included.
        if !backend.accepts_client(&http::HeaderMap::new(), &serde_json::Value::Null) {
            tracing::warn!("antigravity.quota_poll_stopped_by_breaker");
            return;
        }
        // Read the account again before each call: another request may have refused it since.
        let Some(account) = state.store.get_account(&id) else {
            continue;
        };
        if !matches!(
            account.status,
            models::AccountStatus::Healthy | models::AccountStatus::Cooling
        ) {
            continue;
        }
        let token = match state.tokens.access_token(&account).await {
            Ok(token) => token,
            Err(e) => {
                logging::log_account_state(
                    &account.id,
                    Some(&account.label),
                    "quota_poll_failed",
                    &e.to_string(),
                );
                continue;
            }
        };
        let project = antigravity::account_project(&account);
        let client = backend
            .http_client(&account)
            .unwrap_or_else(antigravity::hub_control_client);
        let fetched = tokio::time::timeout(
            antigravity::CONTROL_TIMEOUT,
            antigravity::fetch_available_models(&client, &token, &project),
        )
        .await;
        let Ok(fetched) = fetched else {
            logging::log_account_state(
                &account.id,
                Some(&account.label),
                "quota_poll_failed",
                "model list timed out",
            );
            continue;
        };
        match fetched {
            Err(antigravity::AuthError::Status(403)) => {
                // A refusal of the model list is a refusal of the account: quarantine it and
                // count it toward the breaker, as a refused request would.
                let now = models::now_ms();
                if let Some(outcome) = backend.stream_failure_outcome("permission_denied", now) {
                    backend.account_refused(&account.id);
                    let mut pool = state.pool.lock().unwrap();
                    if let Some(status) = pool.report(&account.id, outcome) {
                        let reset_at = pool.account(&account.id).map(|a| a.reset_at).unwrap_or(0);
                        state.store.update_account_status(&account.id, status, reset_at);
                    }
                }
                logging::log_account_state(
                    &account.id,
                    Some(&account.label),
                    "auth_error",
                    "Google refused the model list (403)",
                );
            }
            Ok(models) => {
                state.observations.lock().unwrap().insert(
                    account.id.clone(),
                    antigravity::usage_view(&models, account.plan.as_deref()),
                );
                let ids = antigravity::merge_catalog(&state.store, &models);
                // Applied now, account by account, so a later timeout keeps what is known.
                let now = models::now_ms();
                let cooled =
                    antigravity::quota_cooldowns(&models, &ids, now, ABSENT_MODEL_COOLDOWN_MS);
                let mut pool = state.pool.lock().unwrap();
                pool.set_catalog(models::BackendId::Antigravity, ids);
                for (model, until) in cooled {
                    pool.report_model_quota(&account.id, &model, until);
                }
            }
            Err(e) => logging::log_account_state(
                &account.id,
                Some(&account.label),
                "quota_poll_failed",
                &e.to_string(),
            ),
        }
    }
}

/// Reads each Claude Code account's plan from its profile and stores it when it changed.
///
/// Writes only the plan column and resyncs the pool from the store, because `access_token` may
/// have rotated the account's tokens since the list was read.
async fn refresh_claude_plans(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| a.backend == models::BackendId::Claude)
        .filter(|a| a.status != models::AccountStatus::Disabled)
        .collect();
    for account in accounts {
        let Ok(token) = state.tokens.access_token(&account).await else {
            continue;
        };
        let Ok(profile) = claude::fetch_profile(&state.client, &token).await else {
            continue;
        };
        let Some(plan) = claude::plan_from_profile(&profile) else {
            continue;
        };
        if account.plan.as_deref() == Some(plan.as_str()) {
            continue;
        }
        state.store.update_plan(&account.id, &plan);
        if let Some(updated) = state.store.get_account(&account.id) {
            state.pool.lock().unwrap().sync_account(updated);
        }
        logging::log_account_state(
            &account.id,
            Some(&account.label),
            "plan_refreshed",
            &format!("subscription plan is {plan}"),
        );
    }
}

/// Disables accounts on a free plan and re-enables those it disabled once they are upgraded.
///
/// Codex plans come from the stored access token's claims, which the daily scheduled rotation
/// keeps current even while the account is disabled.
fn enforce_plan_gates(state: &Arc<proxy::AppState>) {
    for account in state.store.list_accounts() {
        let (status, reason, event) = match account.plan_gate() {
            Some(models::PlanGate::Disable) => (
                models::AccountStatus::Disabled,
                Some(models::FREE_PLAN_REASON),
                "disabled",
            ),
            Some(models::PlanGate::Enable) => (models::AccountStatus::Healthy, None, "enabled"),
            None => continue,
        };
        let plan = account.plan_label().unwrap_or_default();
        state.store.update_account_status(&account.id, status, 0);
        state.store.set_disabled_reason(&account.id, reason);
        state
            .pool
            .lock()
            .unwrap()
            .set_status(&account.id, status, 0);
        logging::log_account_state(
            &account.id,
            Some(&account.label),
            event,
            &format!("subscription plan is {plan}"),
        );
    }
}

fn is_generic_label(label: &str) -> bool {
    matches!(label, "chatgpt" | "github" | "claude" | "antigravity") || label.trim().is_empty()
}

/// @cc [owner:ghuntley,label:auth] scheduled-rotation-never-bricks-account
/// `rotate_due_tokens` MUST call `force_refresh` for every account reported due by
/// `tokens::rotation_due`, and MUST NOT change any account's status, pool state, or cooldown for any
/// outcome, including failure. A failed rotation MUST be logged and left for a later tick to retry
/// rather than reported as `auth_error`, so a transient issuer outage cannot remove a working
/// subscription from the pool.
async fn rotate_due_tokens(state: &Arc<proxy::AppState>) {
    let now = models::now_ms();
    for account in state.store.list_accounts() {
        if !tokens::rotation_due(&account, now) {
            continue;
        }
        match state.tokens.force_refresh(&account.id).await {
            Ok(_) => {
                logging::log_token_rotation(&account.id, &account.label, "rotated", "scheduled")
            }
            Err(e) => logging::log_token_rotation_failed(&account.id, &account.label, &e),
        }
    }
}

async fn refresh_identities_on_boot(state: &Arc<proxy::AppState>) {
    let accounts: Vec<models::Account> = state
        .store
        .list_accounts()
        .into_iter()
        .filter(|a| is_generic_label(&a.label))
        .collect();
    for account in accounts {
        let mut plan = None;
        let identity = match account.backend {
            models::BackendId::Codex => {
                let token = match state.tokens.access_token(&account).await {
                    Ok(token) => token,
                    Err(_) => continue,
                };
                codex::identity_from_token(&token)
            }
            models::BackendId::Copilot => {
                let Some(token) = account.refresh_token.clone() else {
                    continue;
                };
                copilot::fetch_github_identity(&state.client, &token).await
            }
            models::BackendId::Claude => {
                let token = match state.tokens.access_token(&account).await {
                    Ok(token) => token,
                    Err(_) => continue,
                };
                match claude::fetch_profile(&state.client, &token).await {
                    Ok(profile) => {
                        let identity = claude::identity_from_profile(&profile);
                        plan = identity.plan.clone();
                        Some(identity.label)
                    }
                    Err(_) => None,
                }
            }
            models::BackendId::Antigravity => {
                // A refused or disabled account gets no further calls.
                if !matches!(
                    account.status,
                    models::AccountStatus::Healthy | models::AccountStatus::Cooling
                ) {
                    continue;
                }
                let token = match state.tokens.access_token(&account).await {
                    Ok(token) => token,
                    Err(_) => continue,
                };
                antigravity::fetch_email(&antigravity::hub_control_client(), &token)
                    .await
                    .ok()
                    .flatten()
            }
            // An API key carries no identity; the operator names the account when adding it.
            models::BackendId::OpenCode => None,
        };
        let Some(identity) = identity else {
            continue;
        };
        // `account` was read before `access_token` may have rotated its refresh token, so write
        // only the identity columns and reload the rest from the store.
        state
            .store
            .update_identity(&account.id, &identity, plan.as_deref());
        if let Some(updated) = state.store.get_account(&account.id) {
            state.pool.lock().unwrap().sync_account(updated);
        }
        tracing::info!(account = %account.id, "account.identity_refreshed");
    }
}
