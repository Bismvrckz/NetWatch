use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_WHITELIST_TOML: &str = include_str!("../config/whitelist.toml");
const DEFAULT_RULES_TOML: &str = include_str!("../config/rules.toml");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistedProcess {
    pub path: String,
    pub signer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistedDestination {
    pub host: String,
    pub port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WhitelistConfig {
    #[serde(default)]
    pub trusted_vendors: Vec<String>,
    #[serde(default)]
    pub trusted_listeners: Vec<String>,
    #[serde(default)]
    pub processes: Vec<WhitelistedProcess>,
    #[serde(default)]
    pub destinations: Vec<WhitelistedDestination>,
    /// Built-in default trusted publisher IDs explicitly removed by the user in Settings.
    /// Defaults to empty so older `whitelist.toml` files migrate automatically with all built-in
    /// default publishers enabled and existing user entries untouched.
    #[serde(default)]
    pub disabled_default_publishers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleWeights {
    pub unsigned_temp_dir: i32,
    pub system_name_wrong_location: i32,
    pub typosquat_system_name: i32,
    pub lolbin_outbound: i32,
    pub suspicious_parent_lolbin: i32,
    pub open_listen_untrusted: i32,
    pub suspicious_port: i32,
    pub rdp_inbound_internet: i32,
    pub beaconing: i32,
    pub wfp_blocked_repeated: i32,
    pub raw_ip_no_dns_headless: i32,
    pub untrusted_vendor: i32,
    pub uncommon_port: i32,
    pub first_seen_process: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleLists {
    pub suspicious_ports: Vec<u16>,
    pub common_ports: Vec<u16>,
    pub lolbins: Vec<String>,
    pub suspicious_parents: Vec<String>,
    pub windows_common_exes: Vec<String>,
    pub windows_common_services: Vec<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    pub suspicious_threshold: i32,
    pub unusual_threshold: i32,
    pub log_retention_days: u64,
    #[serde(default = "default_true")]
    pub flag_new_destination: bool,
    pub weights: RuleWeights,
    pub lists: RuleLists,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LanguageSetting {
    #[default]
    En,
    Id,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeSetting {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DashboardEffects {
    #[default]
    Auto,
    Full,
    Simple,
}

/// Where to check executable hashes. Off by default: VirusTotal sends the file hash (never the
/// file) to the internet, Defender stays local.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HashProvider {
    #[default]
    Off,
    Defender,
    VirusTotal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotificationSettings {
    pub notify_suspicious: bool,
    pub notify_unusual: bool,
    pub notify_events_lost: bool,
    pub quiet_hours_enabled: bool,
    pub quiet_start_hour: u8,
    pub quiet_end_hour: u8,
}

impl Default for NotificationSettings {
    fn default() -> Self {
        Self {
            notify_suspicious: true,
            notify_unusual: false,
            notify_events_lost: true,
            quiet_hours_enabled: false,
            quiet_start_hour: 23,
            quiet_end_hour: 7,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SettingsConfig {
    pub language: LanguageSetting,
    pub theme: ThemeSetting,
    pub suspicious_threshold: i32,
    pub unusual_threshold: i32,
    pub flag_new_destination: bool,
    pub notifications: NotificationSettings,
    pub log_retention_days: u64,
    pub dashboard_effects: DashboardEffects,
    pub start_with_windows: bool,
    pub hash_provider: HashProvider,
    /// User's own VirusTotal API key (free tier: 4 lookups/min, 500/day). Never logged.
    pub vt_api_key: String,
    /// Buka jendela dashboard langsung saat user menjalankan `netwatch.exe` manual.
    /// Memakai `default_true` agar file `settings.toml` versi lama otomatis tetap aktif (`true`).
    #[serde(default = "default_true")]
    pub open_dashboard_on_start: bool,
}

impl Default for SettingsConfig {
    fn default() -> Self {
        Self {
            language: LanguageSetting::En,
            theme: ThemeSetting::System,
            suspicious_threshold: 50,
            unusual_threshold: 20,
            flag_new_destination: true,
            notifications: NotificationSettings::default(),
            log_retention_days: 30,
            dashboard_effects: DashboardEffects::Auto,
            start_with_windows: false,
            hash_provider: HashProvider::Off,
            vt_api_key: String::new(),
            open_dashboard_on_start: true,
        }
    }
}

pub struct AppPaths {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub whitelist_path: PathBuf,
    pub rules_path: PathBuf,
    pub settings_path: PathBuf,
    pub state_path: PathBuf,
}

impl AppPaths {
    pub fn init() -> Result<Self> {
        let data_dir = crate::winutil::program_data().join("NetWatch");
        let logs_dir = data_dir.join("logs");

        fs::create_dir_all(&logs_dir)
            .with_context(|| format!("Failed to create folder {}", logs_dir.display()))?;
        if let Err(err) = crate::winutil::lock_data_dir(&data_dir) {
            crate::winutil::note(format!("Data folder permissions: {err:#}"));
        }

        let whitelist_path = data_dir.join("whitelist.toml");
        let rules_path = data_dir.join("rules.toml");
        let settings_path = data_dir.join("settings.toml");
        let state_path = data_dir.join("state.json");

        if !whitelist_path.exists() {
            fs::write(&whitelist_path, DEFAULT_WHITELIST_TOML)
                .with_context(|| format!("Failed to write {}", whitelist_path.display()))?;
        }
        if !rules_path.exists() {
            fs::write(&rules_path, DEFAULT_RULES_TOML)
                .with_context(|| format!("Failed to write {}", rules_path.display()))?;
        }
        if !settings_path.exists() {
            let mut settings = SettingsConfig::default();
            // Migrasi otomatis dari legacy `theme.txt` jika ada
            let legacy_theme = data_dir.join("theme.txt");
            if let Ok(raw) = fs::read_to_string(&legacy_theme) {
                settings.theme = match raw.trim() {
                    "light" => ThemeSetting::Light,
                    "dark" => ThemeSetting::Dark,
                    _ => ThemeSetting::System,
                };
            }
            let _ = save_settings(&settings_path, &settings);
        } else {
            // Rewrite once so a key saved in clear text by an older version is encrypted and the
            // file is private again after the folder permissions were reset.
            let _ = save_settings(&settings_path, &load_settings(&settings_path));
        }

        Ok(Self {
            data_dir,
            logs_dir,
            whitelist_path,
            rules_path,
            settings_path,
            state_path,
        })
    }
}

/// Parse a config file. A damaged one is kept as `<name>.bad` before defaults replace it, so
/// nothing the user set is lost silently.
fn load_toml<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let text = fs::read_to_string(path).ok()?;
    match toml::from_str(&text) {
        Ok(v) => Some(v),
        Err(err) => {
            keep_damaged(path, &err.to_string());
            None
        }
    }
}

pub fn keep_damaged(path: &Path, err: &str) {
    let mut bad = path.as_os_str().to_os_string();
    bad.push(".bad");
    let _ = fs::copy(path, &bad);
    crate::winutil::note(format!(
        "{} is damaged, using defaults (copy kept as .bad): {}",
        path.display(),
        err.lines().next().unwrap_or_default()
    ));
}

pub fn load_whitelist(path: &Path) -> WhitelistConfig {
    load_toml(path).unwrap_or_else(|| toml::from_str(DEFAULT_WHITELIST_TOML).expect("default whitelist valid"))
}

pub fn save_whitelist(path: &Path, cfg: &WhitelistConfig) -> Result<()> {
    crate::winutil::write_atomic(path, toml::to_string_pretty(cfg)?.as_bytes(), false)
}

pub fn load_settings(path: &Path) -> SettingsConfig {
    let mut cfg: SettingsConfig = load_toml(path).unwrap_or_default();
    cfg.vt_api_key = crate::winutil::unprotect_secret(&cfg.vt_api_key).unwrap_or_else(|err| {
        crate::winutil::note(format!("VirusTotal key could not be decrypted, paste it again: {err:#}"));
        String::new()
    });
    cfg
}

/// Validasi dan rapikan `SettingsConfig` dari UI sebelum disimpan/diterapkan di core.
///
/// Kenapa perlu di sisi core? Proses UI tidak boleh bisa mengirim threshold di luar 1..=100,
/// jam quiet hours >= 24, atau retensi log 0/berlebihan ke core yang berjalan elevated.
pub fn sanitize_settings(mut cfg: SettingsConfig) -> SettingsConfig {
    cfg.suspicious_threshold = cfg.suspicious_threshold.clamp(1, 100);
    cfg.unusual_threshold = cfg.unusual_threshold.clamp(1, cfg.suspicious_threshold);
    cfg.log_retention_days = cfg.log_retention_days.clamp(1, 365);
    cfg.notifications.quiet_start_hour = cfg.notifications.quiet_start_hour.min(23);
    cfg.notifications.quiet_end_hour = cfg.notifications.quiet_end_hour.min(23);
    cfg
}

pub fn save_settings(path: &Path, cfg: &SettingsConfig) -> Result<()> {
    let mut stored = cfg.clone();
    stored.vt_api_key = crate::winutil::protect_secret(&cfg.vt_api_key)?;
    crate::winutil::write_atomic(path, toml::to_string_pretty(&stored)?.as_bytes(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_settings_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("netwatch_settings_{}_{}.toml", tag, nanos))
    }

    #[test]
    fn settings_missing_returns_default() {
        let path = temp_settings_path("missing");
        assert_eq!(load_settings(&path), SettingsConfig::default());
    }

    #[test]
    fn settings_save_load_roundtrip_and_ignore_unknown_fields() {
        let path = temp_settings_path("roundtrip");
        let mut cfg = SettingsConfig::default();
        cfg.language = LanguageSetting::Id;
        cfg.theme = ThemeSetting::Dark;
        cfg.suspicious_threshold = 65;
        cfg.unusual_threshold = 25;
        cfg.flag_new_destination = false;
        cfg.notifications.quiet_hours_enabled = true;
        cfg.log_retention_days = 14;
        cfg.dashboard_effects = DashboardEffects::Simple;
        cfg.start_with_windows = true;
        cfg.open_dashboard_on_start = false;
        cfg.vt_api_key = "f00d".repeat(16);

        save_settings(&path, &cfg).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains(&cfg.vt_api_key));
        let loaded = load_settings(&path);
        assert_eq!(loaded, cfg);

        // Tambahkan field tak dikenal; harus diabaikan tanpa error
        let mut raw = fs::read_to_string(&path).unwrap();
        raw.push_str("\nunknown_future_field = 12345\n");
        fs::write(&path, raw).unwrap();
        assert_eq!(load_settings(&path), cfg);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn damaged_settings_fall_back_and_keep_a_copy() {
        let path = temp_settings_path("damaged");
        fs::write(&path, "language = \"id\"\ntheme = ").unwrap();
        assert_eq!(load_settings(&path), SettingsConfig::default());
        let bad = PathBuf::from(format!("{}.bad", path.display()));
        assert!(fs::read_to_string(&bad).unwrap().contains("language"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&bad);
    }

    #[test]
    fn settings_old_file_without_open_dashboard_defaults_to_true() {
        let path = temp_settings_path("legacy_open_dashboard");
        // Simulasi `settings.toml` lama sebelum field `open_dashboard_on_start` ada.
        let legacy_toml = r#"
language = "id"
theme = "dark"
suspicious_threshold = 55
unusual_threshold = 25
flag_new_destination = false
log_retention_days = 14
dashboard_effects = "simple"
start_with_windows = true

[notifications]
notify_suspicious = true
notify_unusual = true
notify_events_lost = false
quiet_hours_enabled = false
quiet_start_hour = 23
quiet_end_hour = 7
"#;
        fs::write(&path, legacy_toml).unwrap();

        let loaded = load_settings(&path);
        assert!(loaded.open_dashboard_on_start);
        assert_eq!(loaded.language, LanguageSetting::Id);
        assert_eq!(loaded.theme, ThemeSetting::Dark);
        assert_eq!(loaded.suspicious_threshold, 55);
        assert_eq!(loaded.unusual_threshold, 25);
        assert!(!loaded.flag_new_destination);
        assert_eq!(loaded.log_retention_days, 14);
        assert_eq!(loaded.dashboard_effects, DashboardEffects::Simple);
        assert!(loaded.start_with_windows);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn sanitize_settings_clamps_out_of_range_values() {
        let mut cfg = SettingsConfig::default();
        cfg.suspicious_threshold = 250;
        cfg.unusual_threshold = 120;
        cfg.log_retention_days = 0;
        cfg.notifications.quiet_start_hour = 99;
        cfg.notifications.quiet_end_hour = 42;

        let clean = sanitize_settings(cfg);
        assert_eq!(clean.suspicious_threshold, 100);
        assert_eq!(clean.unusual_threshold, 100);
        assert_eq!(clean.log_retention_days, 1);
        assert_eq!(clean.notifications.quiet_start_hour, 23);
        assert_eq!(clean.notifications.quiet_end_hour, 23);

        let mut inverted = SettingsConfig::default();
        inverted.suspicious_threshold = 40;
        inverted.unusual_threshold = 70;
        let clean2 = sanitize_settings(inverted);
        assert_eq!(clean2.suspicious_threshold, 40);
        assert_eq!(clean2.unusual_threshold, 40);
    }

    #[test]
    fn whitelist_migrates_old_file_and_persists_disabled_default_publishers() {
        let path = temp_settings_path("whitelist_migration");
        // Simulasi `whitelist.toml` lama sebelum `disabled_default_publishers` ada.
        let legacy_toml = r#"
trusted_vendors = ["Microsoft Corporation"]
trusted_listeners = ["svchost.exe"]

[[processes]]
path = "C:\\Apps\\mytool.exe"
signer = "My Vendor"

[[destinations]]
host = "api.example.com"
port = 443
"#;
        fs::write(&path, legacy_toml).unwrap();

        let mut wl = load_whitelist(&path);
        assert!(wl.disabled_default_publishers.is_empty());
        assert_eq!(wl.processes.len(), 1);
        assert_eq!(wl.destinations.len(), 1);

        // User menghapus satu default publisher -> tersimpan dan tetap hilang setelah muat ulang.
        wl.disabled_default_publishers.push("Google LLC".to_string());
        save_whitelist(&path, &wl).unwrap();

        let reloaded = load_whitelist(&path);
        assert_eq!(reloaded.disabled_default_publishers, vec!["Google LLC".to_string()]);
        assert_eq!(reloaded.processes, wl.processes);
        assert_eq!(reloaded.destinations, wl.destinations);

        let _ = fs::remove_file(&path);
    }
}

pub fn load_rules(path: &Path) -> RulesConfig {
    load_toml(path).unwrap_or_else(|| toml::from_str(DEFAULT_RULES_TOML).expect("default rules valid"))
}
