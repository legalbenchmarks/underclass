use serde::Deserialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FileConfig {
    pub bind: Option<String>,
    pub proxy_key: Option<String>,
    pub ui_token: Option<String>,
    pub codex_cooldown_secs: Option<u64>,
    pub copilot_cooldown_secs: Option<u64>,
    pub claude_cooldown_secs: Option<u64>,
    pub claude_cooldown_ms: Option<u64>,
    pub copilot_cooldown_ms: Option<u64>,
    pub codex_cooldown_ms: Option<u64>,
    pub opencode_cooldown_secs: Option<u64>,
    pub opencode_cooldown_ms: Option<u64>,
    pub antigravity_cooldown_secs: Option<u64>,
    pub antigravity_client_id: Option<String>,
    pub antigravity_client_secret: Option<String>,
    pub antigravity_hub_version: Option<String>,
    pub antigravity_system_prefix: Option<String>,
    pub antigravity_identity_filter: Option<bool>,
    pub antigravity_max_inflight: Option<u32>,
    pub antigravity_min_interval_ms: Option<i64>,
    pub antigravity_max_wait_secs: Option<i64>,
    pub antigravity_quota_poll_secs: Option<u64>,
    pub auto_codex_resets: Option<bool>,
    pub stats_retention_days: Option<i64>,
    pub inflight_cap: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: String,
    pub proxy_key: Option<String>,
    pub ui_token: Option<String>,
    pub codex_cooldown_ms: i64,
    pub auto_codex_resets: bool,
    pub copilot_cooldown_ms: i64,
    pub claude_cooldown_ms: i64,
    pub opencode_cooldown_ms: i64,
    pub antigravity_cooldown_ms: i64,
    pub antigravity: crate::antigravity::Settings,
    pub antigravity_admission: crate::provider::Admission,
    /// How often each Antigravity account's model list is read again; 0 (the default) reads it
    /// only at sign-in and at startup, because frequent quota probes are linked to bans.
    pub antigravity_quota_poll_secs: u64,
    pub stats_retention_days: i64,
    /// Requests in flight at which an account counts as full and new work spills elsewhere.
    pub inflight_cap: u32,
    pub data_dir: PathBuf,
    #[allow(dead_code)]
    pub config_dir: PathBuf,
}

pub const DEFAULT_COOLDOWN_MS: i64 = 30 * 60 * 1000;
pub const SYSTEM_MONITOR_SOCKET: &str = "/run/underclass/monitor.sock";

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn default_data_dir() -> PathBuf {
    home_dir().join(".local/share/underclass")
}

pub fn default_config_dir() -> PathBuf {
    home_dir().join(".config/underclass")
}

impl Config {
    pub fn load() -> Self {
        let config_dir = std::env::var_os("UNDERCLASS_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(default_config_dir);
        let data_dir = std::env::var_os("UNDERCLASS_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(default_data_dir);

        let mut file_cfg = FileConfig::default();
        let config_path = config_dir.join("config.toml");
        if let Ok(text) = std::fs::read_to_string(&config_path) {
            if let Ok(parsed) = toml::from_str::<FileConfig>(&text) {
                file_cfg = parsed;
            } else {
                eprintln!(
                    "warning: could not parse {}, using defaults",
                    config_path.display()
                );
            }
        }

        let bind = std::env::var("UNDERCLASS_BIND")
            .ok()
            .or(file_cfg.bind)
            .unwrap_or_else(|| "127.0.0.1:8080".to_string());
        let proxy_key = std::env::var("UNDERCLASS_PROXY_KEY")
            .ok()
            .or(file_cfg.proxy_key);
        let ui_token = std::env::var("UNDERCLASS_UI_TOKEN")
            .ok()
            .or(file_cfg.ui_token);
        let codex_cooldown_ms = file_cfg
            .codex_cooldown_ms
            .or(file_cfg.codex_cooldown_secs.map(|s| s * 1000))
            .unwrap_or(DEFAULT_COOLDOWN_MS as u64) as i64;
        let copilot_cooldown_ms = file_cfg
            .copilot_cooldown_ms
            .or(file_cfg.copilot_cooldown_secs.map(|s| s * 1000))
            .unwrap_or(DEFAULT_COOLDOWN_MS as u64) as i64;
        let claude_cooldown_ms = file_cfg
            .claude_cooldown_ms
            .or(file_cfg.claude_cooldown_secs.map(|s| s * 1000))
            .unwrap_or(DEFAULT_COOLDOWN_MS as u64) as i64;
        let opencode_cooldown_ms = file_cfg
            .opencode_cooldown_ms
            .or(file_cfg.opencode_cooldown_secs.map(|s| s * 1000))
            .unwrap_or(DEFAULT_COOLDOWN_MS as u64) as i64;

        let antigravity_cooldown_ms = file_cfg
            .antigravity_cooldown_secs
            .map(|s| s * 1000)
            .unwrap_or(DEFAULT_COOLDOWN_MS as u64) as i64;
        let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let antigravity = crate::antigravity::Settings {
            client_id: env("UNDERCLASS_ANTIGRAVITY_CLIENT_ID")
                .or(file_cfg.antigravity_client_id.clone()),
            client_secret: env("UNDERCLASS_ANTIGRAVITY_CLIENT_SECRET")
                .or(file_cfg.antigravity_client_secret.clone()),
            hub_version: env("UNDERCLASS_ANTIGRAVITY_HUB_VERSION")
                .or(file_cfg.antigravity_hub_version.clone()),
            system_prefix: file_cfg.antigravity_system_prefix.clone(),
            identity_filter: file_cfg.antigravity_identity_filter,
        };

        let antigravity_admission = crate::provider::Admission {
            max_inflight: file_cfg
                .antigravity_max_inflight
                .unwrap_or(crate::antigravity::DEFAULT_MAX_INFLIGHT)
                .max(1),
            min_interval_ms: file_cfg
                .antigravity_min_interval_ms
                .unwrap_or(crate::antigravity::DEFAULT_MIN_INTERVAL_MS)
                .max(0),
            max_wait_ms: file_cfg
                .antigravity_max_wait_secs
                .map(|s| s.max(0) * 1000)
                .unwrap_or(crate::antigravity::DEFAULT_MAX_WAIT_MS),
        };
        let antigravity_quota_poll_secs = file_cfg.antigravity_quota_poll_secs.unwrap_or(0);

        let auto_codex_resets = std::env::var("UNDERCLASS_AUTO_CODEX_RESETS")
            .ok()
            .and_then(|value| value.parse::<bool>().ok())
            .or(file_cfg.auto_codex_resets)
            .unwrap_or(true);

        let stats_retention_days = std::env::var("UNDERCLASS_STATS_RETENTION_DAYS")
            .ok()
            .and_then(|value| value.parse::<i64>().ok())
            .or(file_cfg.stats_retention_days)
            .unwrap_or(crate::stats::DEFAULT_RETENTION_DAYS)
            .max(1);

        let inflight_cap = std::env::var("UNDERCLASS_INFLIGHT_CAP")
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .or(file_cfg.inflight_cap)
            .unwrap_or(crate::pool::DEFAULT_INFLIGHT_CAP)
            .max(1);

        Self {
            bind,
            proxy_key,
            ui_token,
            codex_cooldown_ms,
            auto_codex_resets,
            copilot_cooldown_ms,
            claude_cooldown_ms,
            opencode_cooldown_ms,
            antigravity_cooldown_ms,
            antigravity,
            antigravity_admission,
            antigravity_quota_poll_secs,
            stats_retention_days,
            inflight_cap,
            data_dir,
            config_dir,
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("pool.db")
    }

    /// @cc [owner:ghuntley,label:cli] monitor-socket-location
    /// The server MUST honor a nonempty `UNDERCLASS_MONITOR_SOCKET` and otherwise place its local
    /// monitor socket beside the SQLite database.
    pub fn monitor_socket_path(&self) -> PathBuf {
        std::env::var_os("UNDERCLASS_MONITOR_SOCKET")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.data_dir.join("monitor.sock"))
    }
}
