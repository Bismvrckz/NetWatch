use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{RulesConfig, WhitelistConfig};
use crate::default_trust::match_default_trusted_publisher;
use crate::model::{Direction, Proto, Verdict};
use crate::procinfo::{ProcInfo, SignatureStatus};
use crate::strings::{Reason, ReasonKey};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistentState {
    #[serde(default)]
    pub seen_processes: HashSet<String>,
    #[serde(default)]
    pub seen_destinations: HashMap<String, HashSet<String>>,
    #[serde(default)]
    pub beacon_history: HashMap<String, Vec<u64>>,
}

pub struct Classifier {
    pub rules: RulesConfig,
    pub whitelist: WhitelistConfig,
    pub seen_processes: HashSet<String>,
    pub seen_destinations: HashMap<String, HashSet<String>>,
    beacon_windows: HashMap<String, VecDeque<u64>>,
    pub state_dirty: bool,
    /// Hash reputation per lower-case exe path, filled by the hash worker.
    pub hash_verdicts: HashMap<String, crate::hashcheck::CheckedFile>,
    /// True when Settings picked Defender or VirusTotal.
    pub hash_check_enabled: bool,
    hash_requested: HashSet<String>,
    /// Paths worth a hash check, drained by the aggregator after each classify.
    pub hash_wanted: Vec<String>,
}

/// Remembered destinations per process; keeps RAM and `state.json` bounded.
const MAX_SEEN_PER_PROCESS: usize = 2_000;
/// Destinations with beacon timing kept at once.
const MAX_BEACON_KEYS: usize = 10_000;

pub struct ClassifyInput<'a> {
    pub proc_info: &'a ProcInfo,
    pub parent_name: Option<&'a str>,
    pub proto: Proto,
    pub direction: Direction,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub domain: Option<&'a str>,
    pub wfp_blocked_count: u32,
}

impl Classifier {
    pub fn new(rules: RulesConfig, whitelist: WhitelistConfig, state: PersistentState) -> Self {
        let mut beacon_windows = HashMap::new();
        for (k, times) in state.beacon_history {
            beacon_windows.insert(k, VecDeque::from(times));
        }
        Self {
            rules,
            whitelist,
            seen_processes: state.seen_processes,
            seen_destinations: state.seen_destinations,
            beacon_windows,
            state_dirty: false,
            hash_verdicts: HashMap::new(),
            hash_check_enabled: false,
            hash_requested: HashSet::new(),
            hash_wanted: Vec::new(),
        }
    }

    pub fn export_state(&self) -> PersistentState {
        let beacon_history = self
            .beacon_windows
            .iter()
            .map(|(k, v)| (k.clone(), v.iter().copied().collect()))
            .collect();
        PersistentState {
            seen_processes: self.seen_processes.clone(),
            seen_destinations: self.seen_destinations.clone(),
            beacon_history,
        }
    }

    /// Drop beacon timing for destinations silent for a day; beaconing only looks at gaps of up to
    /// one hour, so nothing it could still detect is lost.
    pub fn prune_stale(&mut self) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let before = self.beacon_windows.len();
        self.beacon_windows
            .retain(|_, q| q.back().is_some_and(|&t| now.saturating_sub(t) < 86_400));
        if self.beacon_windows.len() > MAX_BEACON_KEYS {
            // Keep the most recently contacted destinations.
            let mut last: Vec<u64> = self.beacon_windows.values().filter_map(|q| q.back().copied()).collect();
            let cut = last.len() - MAX_BEACON_KEYS;
            let oldest_kept = *last.select_nth_unstable(cut).1;
            self.beacon_windows.retain(|_, q| q.back().is_some_and(|&t| t >= oldest_kept));
        }
        if self.beacon_windows.len() != before {
            self.beacon_windows.shrink_to_fit();
            self.state_dirty = true;
        }
    }

    /// Forget hash results, so a new provider or API key starts over.
    pub fn reset_hash_checks(&mut self) {
        self.hash_verdicts.clear();
        self.hash_requested.clear();
        self.hash_wanted.clear();
    }

    /// Bersihkan seluruh state pembelajaran (dipanggil dari tombol "Reset learned state" di Settings).
    pub fn reset_learned_state(&mut self) {
        self.seen_processes.clear();
        self.seen_destinations.clear();
        self.beacon_windows.clear();
        self.state_dirty = true;
    }

    /// Catat tujuan remote per proses; kembalikan `true` jika ini kontak pertama ke tujuan tersebut.
    pub fn check_and_mark_destination(
        &mut self,
        proc_name: &str,
        remote_addr: IpAddr,
        remote_port: u16,
        domain: Option<&str>,
        direction: Direction,
    ) -> bool {
        if !self.rules.flag_new_destination || is_loopback_or_unspec(remote_addr) {
            return false;
        }
        let proc_key = proc_name.to_ascii_lowercase();
        let host = domain
            .map(|d| d.to_ascii_lowercase())
            .unwrap_or_else(|| remote_addr.to_string());
        // Inbound: remote_port is the sender's random ephemeral port, so key by host only;
        // otherwise every inbound connection looks new and the state file grows forever.
        let dest_key = if direction == Direction::Inbound {
            format!("{} (inbound)", host)
        } else {
            format!("{}:{}", host, remote_port)
        };

        let seen = self.seen_destinations.entry(proc_key).or_default();
        // shortcut: past the cap (torrent and game clients) new hosts are not remembered or flagged;
        // store last-seen times and evict the oldest if "New" must stay exact for those apps.
        if seen.len() >= MAX_SEEN_PER_PROCESS {
            return false;
        }
        let inserted = seen.insert(dest_key);
        if inserted {
            self.state_dirty = true;
        }
        inserted
    }

    /// Catat koneksi baru untuk deteksi beaconing.
    pub fn record_connection_time(&mut self, proc_name: &str, remote_addr: IpAddr, remote_port: u16) {
        if is_loopback_or_unspec(remote_addr) {
            return;
        }
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let key = format!("{}|{}:{}", proc_name.to_ascii_lowercase(), remote_addr, remote_port);
        let q = self.beacon_windows.entry(key).or_default();
        if q.back().copied() == Some(now_secs) {
            return;
        }
        q.push_back(now_secs);
        while q.len() > 12 {
            q.pop_front();
        }
        self.state_dirty = true;
    }

    pub fn classify(&mut self, input: &ClassifyInput<'_>) -> (Verdict, u8, Vec<(Reason, i32)>) {
        // 1. Loopback -> Local
        if is_loopback_or_unspec(input.remote_addr)
            && (is_loopback_or_unspec(input.local_addr) || input.direction != Direction::Listen)
        {
            if input.remote_addr.is_loopback() || input.local_addr.is_loopback() {
                return (
                    Verdict::Local,
                    0,
                    vec![(Reason::simple(ReasonKey::Loopback), 0)],
                );
            }
        }

        let proc_lower = input.proc_info.name.to_ascii_lowercase();
        let path_lower = input
            .proc_info
            .path
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let signer_str = match &input.proc_info.signature {
            SignatureStatus::Signed(s) => s.as_str(),
            _ => "",
        };

        // NetWatch itself (unsigned dev builds would otherwise flag their own traffic).
        if !path_lower.is_empty() && own_exe_lower().is_some_and(|own| own == path_lower) {
            return (Verdict::App, 0, vec![(Reason::simple(ReasonKey::NormalApp), 0)]);
        }

        // 2. Whitelist proses (path + signer), whitelist tujuan, & default trusted publishers
        if self.is_process_whitelisted(&path_lower, signer_str) {
            return (
                Verdict::App,
                0,
                vec![(Reason::simple(ReasonKey::WhitelistProcess), 0)],
            );
        }
        if self.is_destination_whitelisted(input.remote_addr, input.remote_port, input.domain) {
            return (
                Verdict::App,
                0,
                vec![(Reason::simple(ReasonKey::WhitelistDestination), 0)],
            );
        }
        // Built-in default trusted publishers (U4b): matched strictly by valid Authenticode signer
        // CN outside temp/download folders, never LOLBins, never system-name impersonators,
        // and respects user removals stored in `whitelist.disabled_default_publishers`.
        if !is_system_name_wrong_location(&proc_lower, &path_lower)
            && !is_typosquat_system_name(&proc_lower)
        {
            if let Some(publisher) = match_default_trusted_publisher(
                &input.proc_info.name,
                input.proc_info.path.as_deref(),
                &input.proc_info.signature,
                &self.whitelist.disabled_default_publishers,
                &self.rules.lists.lolbins,
            ) {
                return (
                    Verdict::App,
                    0,
                    vec![(
                        Reason::with_arg(ReasonKey::DefaultTrustedPublisher, publisher.id),
                        0,
                    )],
                );
            }
        }

        let mut score: i32 = 0;
        let mut reasons: Vec<(Reason, i32)> = Vec::new();

        // 3. Cek aturan Suspicious (bobot tinggi)
        let is_signed = matches!(input.proc_info.signature, SignatureStatus::Signed(_));
        if !is_signed && is_risky_directory(&path_lower) {
            let w = self.rules.weights.unsigned_temp_dir;
            score += w;
            reasons.push((Reason::simple(ReasonKey::UnsignedRiskyDir), w));
        }

        if is_system_name_wrong_location(&proc_lower, &path_lower) {
            let w = self.rules.weights.system_name_wrong_location;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::SystemNameWrongLocation, path_lower.clone()),
                w,
            ));
        }

        if is_typosquat_system_name(&proc_lower) {
            let w = self.rules.weights.typosquat_system_name;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::TyposquatSystemName, input.proc_info.name.clone()),
                w,
            ));
        }

        let is_lolbin = self.rules.lists.lolbins.iter().any(|l| l == &proc_lower);
        if is_lolbin && input.direction == Direction::Outbound && !input.remote_addr.is_loopback() {
            let w = self.rules.weights.lolbin_outbound;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::LolbinOutbound, input.proc_info.name.clone()),
                w,
            ));
        }

        if is_lolbin {
            if let Some(parent) = input.parent_name {
                let p_low = parent.to_ascii_lowercase();
                if self.rules.lists.suspicious_parents.iter().any(|sp| sp == &p_low) {
                    let w = self.rules.weights.suspicious_parent_lolbin;
                    score += w;
                    reasons.push((
                        Reason::with_args(
                            ReasonKey::SuspiciousParentLolbin,
                            vec![parent.to_string(), input.proc_info.name.clone()],
                        ),
                        w,
                    ));
                }
            }
        }

        // Windows system binaries (wininit, services, spoolsv...) open RPC ports on all interfaces by
        // design; replacing a file in System32 already needs admin, so this is no signal for them.
        if input.direction == Direction::Listen
            && input.proto == Proto::Tcp
            && is_wildcard_addr(input.local_addr)
            && !is_in_system_dir(&path_lower)
            && !self
                .whitelist
                .trusted_listeners
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&input.proc_info.name))
        {
            // A validly signed app (a game, a sync tool) listening is unusual, not an attack sign.
            let signed = !signer_str.is_empty();
            let w = if signed {
                self.rules.weights.open_listen_untrusted / 2
            } else {
                self.rules.weights.open_listen_untrusted
            };
            score += w;
            reasons.push((
                Reason::with_args(
                    if signed { ReasonKey::OpenListenSigned } else { ReasonKey::OpenListenUntrusted },
                    vec![input.local_addr.to_string(), input.local_port.to_string()],
                ),
                w,
            ));
        }

        let check_port = if input.direction == Direction::Listen {
            input.local_port
        } else {
            input.remote_port
        };
        if check_port != 0 && self.rules.lists.suspicious_ports.contains(&check_port) {
            let w = self.rules.weights.suspicious_port;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::SuspiciousPort, check_port.to_string()),
                w,
            ));
        }

        if input.direction == Direction::Inbound
            && input.local_port == 3389
            && !is_private_or_local(input.remote_addr)
        {
            let w = self.rules.weights.rdp_inbound_internet;
            score += w;
            reasons.push((Reason::simple(ReasonKey::RdpInboundInternet), w));
        }

        if self.is_beaconing(&proc_lower, input.remote_addr, input.remote_port) {
            let w = self.rules.weights.beaconing;
            score += w;
            reasons.push((Reason::simple(ReasonKey::Beaconing), w));
        }

        if input.wfp_blocked_count >= 3 {
            let w = self.rules.weights.wfp_blocked_repeated;
            score += w;
            reasons.push((
                Reason::with_arg(
                    ReasonKey::WfpBlockedRepeated,
                    input.wfp_blocked_count.to_string(),
                ),
                w,
            ));
        }

        // 4. Cek apakah memenuhi WindowsCommon (jika tidak kena aturan sus di atas)
        if score == 0 && self.is_windows_common(input, &proc_lower, &path_lower, signer_str) {
            return (
                Verdict::WindowsCommon,
                0,
                vec![(Reason::simple(ReasonKey::WindowsCommon), 0)],
            );
        }

        // 5. Aturan ringan (Unusual)
        if input.direction == Direction::Outbound
            && input.domain.is_none()
            && !input.proc_info.has_visible_window
            && !is_private_or_local(input.remote_addr)
            && input.remote_port != 53
            && input.proc_info.pid != 4
            && input.proc_info.pid != 0
            && !self.is_microsoft_signed(signer_str)
        {
            let w = self.rules.weights.raw_ip_no_dns_headless;
            score += w;
            reasons.push((Reason::simple(ReasonKey::RawIpNoDnsHeadless), w));
        }

        if is_signed && !self.is_trusted_vendor(signer_str) {
            let w = self.rules.weights.untrusted_vendor;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::UntrustedVendor, signer_str.to_string()),
                w,
            ));
        } else if !is_signed && input.proc_info.pid > 4 && !is_risky_directory(&path_lower) {
            let w = self.rules.weights.untrusted_vendor;
            score += w;
            reasons.push((Reason::simple(ReasonKey::UnsignedFile), w));
        }

        if input.direction == Direction::Outbound
            && input.remote_port != 0
            && !self.rules.lists.common_ports.contains(&input.remote_port)
        {
            let w = self.rules.weights.uncommon_port;
            score += w;
            reasons.push((
                Reason::with_arg(ReasonKey::UncommonPort, input.remote_port.to_string()),
                w,
            ));
        }

        // Hash reputation (optional). Only exes that already scored something get checked, so
        // ordinary trusted apps never cost a Defender scan or a VirusTotal lookup.
        if !path_lower.is_empty() {
            // Only exes that scored something cost a file lookup here.
            if score > 0
                && let Some(checked) = self.hash_verdicts.get(&path_lower)
                && !checked.is_current(crate::hashcheck::file_stamp(&path_lower))
            {
                self.hash_verdicts.remove(&path_lower);
                self.hash_requested.remove(&path_lower);
            }
            match self.hash_verdicts.get(&path_lower).map(|c| &c.verdict) {
                Some(crate::hashcheck::HashVerdict::Malicious { engines, source }) => {
                    let w = 90;
                    score += w;
                    reasons.push((
                        Reason::with_arg(ReasonKey::HashMalicious, format!("{source}: {engines}")),
                        w,
                    ));
                }
                Some(crate::hashcheck::HashVerdict::Clean { source }) if source == "VirusTotal" => {
                    score = (score - 20).max(0);
                    reasons.push((Reason::with_arg(ReasonKey::HashClean, source.clone()), -20));
                }
                Some(_) => {}
                None => {
                    if self.hash_check_enabled && score > 0 && self.hash_requested.insert(path_lower.clone()) {
                        self.hash_wanted.push(path_lower.clone());
                    }
                }
            }
        }

        // First-seen process check
        if !path_lower.is_empty() && !self.seen_processes.contains(&path_lower) {
            self.seen_processes.insert(path_lower);
            self.state_dirty = true;
            let w = self.rules.weights.first_seen_process;
            score += w;
            reasons.push((Reason::simple(ReasonKey::FirstSeenProcess), w));
        }

        let has_strong_signal = reasons.iter().any(|(r, _)| r.key.is_strong_signal());
        let verdict = if score >= self.rules.suspicious_threshold && has_strong_signal {
            Verdict::Suspicious
        } else if score >= self.rules.unusual_threshold {
            Verdict::Unusual
        } else {
            if reasons.is_empty() {
                reasons.push((Reason::simple(ReasonKey::NormalApp), 0));
            }
            Verdict::App
        };

        let clamped_score = score.clamp(0, 100) as u8;
        (verdict, clamped_score, reasons)
    }

    fn is_process_whitelisted(&self, path_lower: &str, signer: &str) -> bool {
        if path_lower.is_empty() || signer.is_empty() {
            return false;
        }
        self.whitelist.processes.iter().any(|w| {
            w.path.eq_ignore_ascii_case(path_lower) && w.signer.eq_ignore_ascii_case(signer)
        })
    }

    fn is_destination_whitelisted(
        &self,
        remote_addr: IpAddr,
        remote_port: u16,
        domain: Option<&str>,
    ) -> bool {
        let ip_str = remote_addr.to_string();
        self.whitelist.destinations.iter().any(|d| {
            let port_ok = d.port.map_or(true, |p| p == remote_port);
            let host_ok = d.host.eq_ignore_ascii_case(&ip_str)
                || domain.is_some_and(|dom| dom.eq_ignore_ascii_case(&d.host));
            port_ok && host_ok
        })
    }

    fn is_microsoft_signed(&self, signer: &str) -> bool {
        signer.contains("Microsoft Windows") || signer.contains("Microsoft Corporation")
    }

    fn is_trusted_vendor(&self, signer: &str) -> bool {
        self.whitelist
            .trusted_vendors
            .iter()
            .any(|v| signer.eq_ignore_ascii_case(v) || signer.contains(v.as_str()))
    }

    fn is_windows_common(
        &self,
        input: &ClassifyInput<'_>,
        proc_lower: &str,
        path_lower: &str,
        signer: &str,
    ) -> bool {
        if input.proc_info.pid == 0 || input.proc_info.pid == 4 {
            return matches!(input.remote_port, 445 | 137..=139 | 5357 | 0)
                && is_private_or_local(input.remote_addr);
        }

        let in_win_dir = path_lower.starts_with(r"c:\windows\system32\")
            || path_lower.starts_with(r"c:\windows\syswow64\")
            || path_lower.starts_with(r"c:\windows\systemapps\")
            || path_lower.starts_with(r"c:\program files\windowsapps\microsoft.")
            || path_lower.starts_with(r"c:\programdata\microsoft\windows defender\");

        if !in_win_dir || !self.is_microsoft_signed(signer) {
            return false;
        }

        let known_exe = self
            .rules
            .lists
            .windows_common_exes
            .iter()
            .any(|e| e == proc_lower);
        let known_svc = input.proc_info.service_name.as_deref().is_some_and(|svcs| {
            svcs.split(',').any(|s| {
                let s_low = s.trim().to_ascii_lowercase();
                self.rules
                    .lists
                    .windows_common_services
                    .iter()
                    .any(|ws| ws == &s_low)
            })
        });

        if !known_exe && !known_svc {
            return false;
        }

        let port = if input.direction == Direction::Listen {
            input.local_port
        } else {
            input.remote_port
        };

        if port == 445 && !is_private_or_local(input.remote_addr) {
            return false;
        }

        port == 0 || self.rules.lists.common_ports.contains(&port)
    }

    fn is_beaconing(&self, proc_lower: &str, remote_addr: IpAddr, remote_port: u16) -> bool {
        let key = format!("{}|{}:{}", proc_lower, remote_addr, remote_port);
        let Some(times) = self.beacon_windows.get(&key) else {
            return false;
        };
        if times.len() < 5 {
            return false;
        }
        let mut intervals = Vec::with_capacity(times.len() - 1);
        for pair in times.iter().collect::<Vec<_>>().windows(2) {
            let dt = pair[1].saturating_sub(*pair[0]) as f64;
            if dt >= 1.0 && dt <= 3600.0 {
                intervals.push(dt);
            }
        }
        if intervals.len() < 4 {
            return false;
        }
        let mean = intervals.iter().sum::<f64>() / intervals.len() as f64;
        if mean < 1.0 {
            return false;
        }
        let variance = intervals
            .iter()
            .map(|&x| (x - mean).powi(2))
            .sum::<f64>()
            / intervals.len() as f64;
        let stddev = variance.sqrt();
        (stddev / mean) < 0.10
    }
}

fn is_risky_directory(path_lower: &str) -> bool {
    if path_lower.is_empty() {
        return false;
    }
    if path_lower.contains(r"\temp\")
        || path_lower.contains(r"\appdata\roaming\")
        || path_lower.contains(r"\downloads\")
        || path_lower.starts_with(r"c:\users\public\")
        || path_lower.contains(r"\$recycle.bin\")
    {
        return true;
    }
    if path_lower.contains(r"\appdata\local\") && !path_lower.contains(r"\appdata\local\programs\") {
        return true;
    }
    // Root C:\ProgramData\*.exe
    if let Some(rest) = path_lower.strip_prefix(r"c:\programdata\") {
        if !rest.contains('\\') {
            return true;
        }
    }
    false
}

fn own_exe_lower() -> Option<&'static str> {
    static OWN: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| std::env::current_exe().ok().map(|p| p.to_string_lossy().to_ascii_lowercase()))
        .as_deref()
}

fn is_in_system_dir(path_lower: &str) -> bool {
    path_lower.starts_with(r"c:\windows\system32\") || path_lower.starts_with(r"c:\windows\syswow64\")
}

fn is_system_name_wrong_location(proc_lower: &str, path_lower: &str) -> bool {
    if path_lower.is_empty() {
        return false;
    }
    let sys_names = ["svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe"];
    if sys_names.contains(&proc_lower) {
        return !path_lower.starts_with(r"c:\windows\system32\")
            && !path_lower.starts_with(r"c:\windows\syswow64\");
    }
    false
}

fn is_typosquat_system_name(proc_lower: &str) -> bool {
    let typos = [
        "scvhost.exe",
        "svch0st.exe",
        "svhost.exe",
        "lsas.exe",
        "lssas.exe",
        "csrs.exe",
        "servces.exe",
    ];
    typos.contains(&proc_lower)
}

fn is_wildcard_addr(ip: IpAddr) -> bool {
    ip.is_unspecified()
}

fn is_loopback_or_unspec(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.is_multicast()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_rules, load_whitelist};
    use std::net::Ipv4Addr;
    use std::path::Path;

    fn test_classifier() -> Classifier {
        let rules = load_rules(Path::new("nonexistent-rules.toml"));
        let whitelist = load_whitelist(Path::new("nonexistent-whitelist.toml"));
        Classifier::new(rules, whitelist, PersistentState::default())
    }

    #[test]
    fn score_sums_two_triggered_rules_and_clamps() {
        let mut cls = test_classifier();
        let proc_info = ProcInfo {
            pid: 1234,
            name: "powershell.exe".to_string(),
            path: None, // tidak memicu first_seen_process
            parent_pid: None,
            service_name: None,
            signature: SignatureStatus::Signed("Microsoft Windows".to_string()),
            has_visible_window: true,
        };

        // Memicu tepat 2 aturan: lolbin_outbound (60) + suspicious_port 4444 (60) = 120 -> clamp 100
        let (verdict, score, reasons) = cls.classify(&ClassifyInput {
            proc_info: &proc_info,
            parent_name: None,
            proto: Proto::Tcp,
            direction: Direction::Outbound,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            local_port: 50000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            remote_port: 4444,
            domain: Some("example.com"),
            wfp_blocked_count: 0,
        });

        assert_eq!(verdict, Verdict::Suspicious);
        assert_eq!(score, 100);
        // lolbin_outbound (60) + suspicious_port (60) + uncommon_port (20)
        assert_eq!(reasons.len(), 3);
        assert_eq!(reasons[0].1, 60);
        assert_eq!(reasons[1].1, 60);
        assert_eq!(reasons[2].1, 20);
    }

    #[test]
    fn score_sums_lightweight_rules_without_clamping() {
        let mut cls = test_classifier();
        let proc_info = ProcInfo {
            pid: 5555,
            name: "custom.exe".to_string(),
            path: None,
            parent_pid: None,
            service_name: None,
            signature: SignatureStatus::Signed("Microsoft Corporation".to_string()),
            has_visible_window: true,
        };

        // Memicu 2 aturan ringan: untrusted_vendor? tidak (Microsoft trusted),
        // kita pakai unsigned (20) + uncommon_port 8443 (20) = 40
        let mut unsigned_proc = proc_info;
        unsigned_proc.signature = SignatureStatus::Unsigned;

        let (verdict, score, reasons) = cls.classify(&ClassifyInput {
            proc_info: &unsigned_proc,
            parent_name: None,
            proto: Proto::Tcp,
            direction: Direction::Outbound,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            local_port: 51234,
            remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            remote_port: 8443,
            domain: Some("example.com"),
            wfp_blocked_count: 0,
        });

        assert_eq!(verdict, Verdict::Unusual);
        assert_eq!(score, 40);
        assert_eq!(reasons.len(), 2);
        assert_eq!(reasons[0].1, 20);
        assert_eq!(reasons[1].1, 20);
    }

    #[test]
    fn seen_destination_flags_first_contact_and_persists() {
        let mut cls = test_classifier();
        let ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        assert!(cls.check_and_mark_destination("curl.exe", ip, 443, Some("example.com"), Direction::Outbound));
        assert!(!cls.check_and_mark_destination("curl.exe", ip, 443, Some("example.com"), Direction::Outbound));

        // Simpan dan muat ulang state lewat JSON
        let json = serde_json::to_string(&cls.export_state()).unwrap();
        let reloaded: PersistentState = serde_json::from_str(&json).unwrap();

        let rules = load_rules(Path::new("nonexistent-rules.toml"));
        let whitelist = load_whitelist(Path::new("nonexistent-whitelist.toml"));
        let mut cls2 = Classifier::new(rules, whitelist, reloaded);
        assert!(!cls2.check_and_mark_destination("curl.exe", ip, 443, Some("example.com"), Direction::Outbound));
        assert!(cls2.check_and_mark_destination("curl.exe", ip, 80, Some("example.com"), Direction::Outbound));
    }

    #[test]
    fn inbound_from_same_host_is_new_only_once() {
        let mut cls = test_classifier();
        let ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        // Inbound remote ports are random per connection; only the first should count as new.
        assert!(cls.check_and_mark_destination("sshd.exe", ip, 51234, None, Direction::Inbound));
        assert!(!cls.check_and_mark_destination("sshd.exe", ip, 51999, None, Direction::Inbound));
    }

    #[test]
    fn default_trusted_publisher_trusts_signed_app_and_rejects_unsigned_lolbin_temp_and_removed() {
        use crate::config::save_whitelist;
        use std::time::{SystemTime, UNIX_EPOCH};

        fn make_input<'a>(proc_info: &'a ProcInfo) -> ClassifyInput<'a> {
            ClassifyInput {
                proc_info,
                parent_name: None,
                proto: Proto::Tcp,
                direction: Direction::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 52000,
                remote_addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                // Uncommon port + raw IP headless + first-seen would normally flag Unusual/Suspicious.
                remote_port: 8443,
                domain: None,
                wfp_blocked_count: 0,
            }
        }

        let mut cls = test_classifier();

        // 1. Valid signer in normal install path -> default-trusted as Verdict::App (score 0).
        let signed_app = ProcInfo {
            pid: 2001,
            name: "agy.exe".to_string(),
            path: Some(r"C:\Users\alice\AppData\Local\agy\bin\agy.exe".to_string()),
            parent_pid: None,
            service_name: None,
            signature: SignatureStatus::Signed("Google LLC".to_string()),
            has_visible_window: false,
        };
        let (v, s, r) = cls.classify(&make_input(&signed_app));
        assert_eq!(v, Verdict::App);
        assert_eq!(s, 0);
        assert_eq!(r[0].0, Reason::with_arg(ReasonKey::DefaultTrustedPublisher, "Google LLC"));

        // 2. Unsigned / invalid signature -> NOT default-trusted (evaluated normally -> Unusual/Suspicious).
        let mut unsigned_app = signed_app.clone();
        unsigned_app.signature = SignatureStatus::Unsigned;
        let (v_u, s_u, _) = cls.classify(&make_input(&unsigned_app));
        assert_ne!(v_u, Verdict::App);
        assert!(s_u >= 20);

        // 3. LOLBin signed by Microsoft Corporation -> NEVER default-trusted.
        let ms_lolbin = ProcInfo {
            pid: 2002,
            name: "powershell.exe".to_string(),
            path: Some(r"C:\Program Files\PowerShell\7\powershell.exe".to_string()),
            parent_pid: None,
            service_name: None,
            signature: SignatureStatus::Signed("Microsoft Corporation".to_string()),
            has_visible_window: false,
        };
        let (v_l, s_l, _) = cls.classify(&make_input(&ms_lolbin));
        assert_eq!(v_l, Verdict::Suspicious);
        assert!(s_l >= 50);

        // 4. Valid signer inside %TEMP% or Downloads -> NOT default-trusted.
        let temp_app = ProcInfo {
            pid: 2003,
            name: "Code.exe".to_string(),
            path: Some(r"C:\Users\alice\Downloads\Code.exe".to_string()),
            parent_pid: None,
            service_name: None,
            signature: SignatureStatus::Signed("Microsoft Corporation".to_string()),
            has_visible_window: false,
        };
        let (v_t, s_t, _) = cls.classify(&make_input(&temp_app));
        assert_ne!(v_t, Verdict::App);
        assert!(s_t >= 20);

        // 5. Removing a default publisher persists across save_whitelist + load_whitelist.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let wl_path = std::env::temp_dir().join(format!("netwatch_u4b_cls_{nanos}.toml"));
        let mut wl = load_whitelist(&wl_path);
        wl.disabled_default_publishers.push("Google LLC".to_string());
        save_whitelist(&wl_path, &wl).unwrap();

        let reloaded_wl = load_whitelist(&wl_path);
        let rules = load_rules(Path::new("nonexistent-rules.toml"));
        let mut cls2 = Classifier::new(rules, reloaded_wl, PersistentState::default());
        let (v_after, s_after, _) = cls2.classify(&make_input(&signed_app));
        assert_ne!(v_after, Verdict::App);
        assert!(s_after >= 20);

        let _ = std::fs::remove_file(&wl_path);
    }

    /// Owner rule (U5): every alert must be really sure. Ordinary apps that only trip weak
    /// signals must never reach Suspicious (no toast); real attack patterns still must.
    #[test]
    fn alert_precision_corpus_weak_signals_never_suspicious() {
        fn input<'a>(p: &'a ProcInfo, remote: [u8; 4], port: u16, domain: Option<&'a str>) -> ClassifyInput<'a> {
            ClassifyInput {
                proc_info: p,
                parent_name: None,
                proto: Proto::Tcp,
                direction: Direction::Outbound,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 50000,
                remote_addr: IpAddr::V4(Ipv4Addr::from(remote)),
                remote_port: port,
                domain,
                wfp_blocked_count: 0,
            }
        }
        fn proc_at(name: &str, path: &str, sig: SignatureStatus, window: bool) -> ProcInfo {
            ProcInfo {
                pid: 4321,
                name: name.to_string(),
                path: Some(path.to_string()),
                parent_pid: None,
                service_name: None,
                signature: sig,
                has_visible_window: window,
            }
        }

        // Normal-but-noisy: unsigned tool in Program Files, headless, raw IP, uncommon port,
        // seen for the first time. Weak signals sum past 50 but none is strong.
        let mut cls = test_classifier();
        let tool = proc_at("fdm.exe", r"C:\Program Files\Softdeluxe\FDM\fdm.exe", SignatureStatus::Unsigned, false);
        let (v, score, _) = cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert!(score >= 50, "corpus case should exceed the threshold on weak signals, got {score}");
        assert_ne!(v, Verdict::Suspicious, "weak signals alone must not be Suspicious");

        // Signed by an unknown vendor, uncommon port, first seen: still not Suspicious.
        let mut cls = test_classifier();
        let app = proc_at("sync.exe", r"C:\Program Files\Acme\sync.exe", SignatureStatus::Signed("Acme Ltd".into()), false);
        let (v, _, _) = cls.classify(&input(&app, [198, 51, 100, 7], 9000, None));
        assert_ne!(v, Verdict::Suspicious);

        // Real attack patterns stay Suspicious.
        let mut cls = test_classifier();
        let dropper = proc_at(
            "update.exe",
            r"C:\Users\u\AppData\Local\Temp\update.exe",
            SignatureStatus::Unsigned,
            false,
        );
        let (v, _, _) = cls.classify(&input(&dropper, [203, 0, 113, 77], 4444, None));
        assert_eq!(v, Verdict::Suspicious, "unsigned binary in Temp calling out");

        let mut cls = test_classifier();
        let ps = proc_at(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            SignatureStatus::Signed("Microsoft Windows".into()),
            true,
        );
        let (v, _, _) = cls.classify(&input(&ps, [8, 8, 8, 8], 4444, Some("example.com")));
        assert_eq!(v, Verdict::Suspicious, "LOLBin to a known bad port");

        // Real-log false alarms (15 Dec): Windows RPC listeners and a signed game listening on 443.
        fn listen(p: &ProcInfo, port: u16) -> ClassifyInput<'_> {
            ClassifyInput {
                direction: Direction::Listen,
                local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                local_port: port,
                remote_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                ..input(p, [0, 0, 0, 0], 0, None)
            }
        }
        for (name, path, sig) in [
            ("wininit.exe", r"C:\Windows\System32\wininit.exe", SignatureStatus::Signed("Microsoft Windows Publisher".into())),
            ("spoolsv.exe", r"C:\Windows\System32\spoolsv.exe", SignatureStatus::Unsigned),
            ("TheCrew.exe", r"C:\Games\The Crew\TheCrew.exe", SignatureStatus::Signed("Shanghai Ubi Computer Software Co Ltd".into())),
        ] {
            let mut cls = test_classifier();
            let p = proc_at(name, path, sig, true);
            let (v, score, _) = cls.classify(&listen(&p, 49664));
            assert_ne!(v, Verdict::Suspicious, "{name} listening must not be Suspicious (score {score})");
        }
        let mut cls = test_classifier();
        let backdoor = proc_at("svc.exe", r"C:\Users\u\AppData\Local\Temp\svc.exe", SignatureStatus::Unsigned, false);
        let (v, _, _) = cls.classify(&listen(&backdoor, 4444));
        assert_eq!(v, Verdict::Suspicious, "unsigned Temp binary opening a port stays Suspicious");

        // Hash reputation: the weak-signal tool above becomes Suspicious once a provider flags its
        // hash, and a VirusTotal-clean hash lowers its score. Unknown paths are queued only when enabled.
        let mut cls = test_classifier();
        cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert!(cls.hash_wanted.is_empty(), "hash check is off by default");
        cls.hash_check_enabled = true;
        cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert_eq!(cls.hash_wanted.len(), 1, "each exe is queued once");
        let path = tool.path.clone().unwrap().to_ascii_lowercase();
        // The sample path does not exist, so its stamp is None.
        let checked = |verdict| crate::hashcheck::CheckedFile { verdict, stamp: None, at: std::time::Instant::now() };
        cls.hash_verdicts.insert(path.clone(), checked(crate::hashcheck::HashVerdict::Malicious { engines: 12, source: "VirusTotal".into() }));
        let (v, _, _) = cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert_eq!(v, Verdict::Suspicious, "known-bad hash is a strong signal");
        cls.hash_verdicts.insert(path.clone(), checked(crate::hashcheck::HashVerdict::Unknown));
        let (_, before, _) = cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        cls.hash_verdicts.insert(path.clone(), checked(crate::hashcheck::HashVerdict::Clean { source: "VirusTotal".into() }));
        let (v, after, _) = cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert!(after < before && v != Verdict::Suspicious, "clean hash lowers the score");

        // A file replaced at the same path loses its old "clean" and is queued again.
        cls.hash_verdicts.get_mut(&path).unwrap().stamp = Some((1, SystemTime::UNIX_EPOCH));
        cls.hash_wanted.clear();
        cls.classify(&input(&tool, [203, 0, 113, 9], 6881, None));
        assert_eq!(cls.hash_wanted, vec![path]);
    }
}
