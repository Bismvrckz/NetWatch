use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

const DEFAULT_WHITELIST_TOML: &str = include_str!("../config/whitelist.toml");
const DEFAULT_RULES_TOML: &str = include_str!("../config/rules.toml");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhitelistedProcess {
    pub path: String,
    pub signer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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

pub struct AppPaths {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub whitelist_path: PathBuf,
    pub rules_path: PathBuf,
    pub state_path: PathBuf,
}

impl AppPaths {
    pub fn init() -> Result<Self> {
        let program_data =
            std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
        let data_dir = PathBuf::from(program_data).join("NetWatch");
        let logs_dir = data_dir.join("logs");

        fs::create_dir_all(&logs_dir)
            .with_context(|| format!("Gagal membuat folder {}", logs_dir.display()))?;

        let whitelist_path = data_dir.join("whitelist.toml");
        let rules_path = data_dir.join("rules.toml");
        let state_path = data_dir.join("state.json");

        if !whitelist_path.exists() {
            fs::write(&whitelist_path, DEFAULT_WHITELIST_TOML)
                .with_context(|| format!("Gagal menulis {}", whitelist_path.display()))?;
        }
        if !rules_path.exists() {
            fs::write(&rules_path, DEFAULT_RULES_TOML)
                .with_context(|| format!("Gagal menulis {}", rules_path.display()))?;
        }

        Ok(Self {
            data_dir,
            logs_dir,
            whitelist_path,
            rules_path,
            state_path,
        })
    }
}

pub fn load_whitelist(path: &Path) -> WhitelistConfig {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).unwrap_or_else(|_| {
            toml::from_str(DEFAULT_WHITELIST_TOML).expect("default whitelist valid")
        }),
        Err(_) => toml::from_str(DEFAULT_WHITELIST_TOML).expect("default whitelist valid"),
    }
}

pub fn save_whitelist(path: &Path, cfg: &WhitelistConfig) -> Result<()> {
    let text = toml::to_string_pretty(cfg)?;
    fs::write(path, text)?;
    Ok(())
}

pub fn load_rules(path: &Path) -> RulesConfig {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text).unwrap_or_else(|_| {
            toml::from_str(DEFAULT_RULES_TOML).expect("default rules valid")
        }),
        Err(_) => toml::from_str(DEFAULT_RULES_TOML).expect("default rules valid"),
    }
}
