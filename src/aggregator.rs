use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::Receiver;

use crate::classify::{ClassifyInput, Classifier};
use crate::config::{save_whitelist, WhitelistedDestination, WhitelistedProcess};
use crate::dns::DnsCache;
use crate::logger::{save_state, JsonlLogger};
use crate::model::{
    ConnEvent, ConnSource, Connection, ConnectionKey, Direction, Proto, SnapshotEntry, Verdict,
};
use crate::procinfo::{ProcCache, SignatureStatus};
use crate::stats::{
    EventKind, EventRateSnapshot, EventRateTracker, ProcessByteSnapshot, ProcessByteTracker,
};
use crate::strings::{Reason, ReasonKey, format_reasons_list};

/// History kept in memory: connections finished longer ago than this are dropped (the JSONL log
/// still has them). One hour matches the longest window the dashboard draws.
const HISTORY_KEEP: Duration = Duration::from_secs(3600);
/// Hard cap on finished connections, so a port scan or a busy hour cannot fill RAM.
const MAX_FINISHED: usize = 5_000;

#[derive(Debug, Clone)]
pub struct SuspiciousAlert {
    pub key: ConnectionKey,
    pub verdict: Verdict,
    pub process_name: String,
    pub process_path: Option<String>,
    pub signer: String,
    pub remote: String,
    pub reasons: Vec<Reason>,
}

fn format_alert_remote(conn: &Connection) -> String {
    match conn.domain.as_deref() {
        Some(dom) if !dom.is_empty() => format!("{dom}:{}", conn.key.remote_port),
        _ => format!("{}:{}", conn.key.remote_addr, conn.key.remote_port),
    }
}

impl SuspiciousAlert {
    pub fn reason_text(&self, lang: crate::config::LanguageSetting) -> String {
        format_reasons_list(&self.reasons, lang)
    }
}

#[derive(Debug, Default, Clone)]
pub struct SharedState {
    pub connections: Vec<Connection>,
    pub events_processed: u64,
    pub events_per_sec: u64,
    pub events_lost: u32,
    pub buffers_lost: u32,
    pub snapshot_only_count: usize,
    pub wfp_active: bool,
    pub pending_alerts: Vec<SuspiciousAlert>,
    pub process_bytes: HashMap<String, ProcessByteSnapshot>,
    /// Clock of `process_bytes` (see `ProcessByteTracker::snapshot`).
    pub process_bytes_secs: f64,
    pub event_rates: EventRateSnapshot,
    pub trusted_processes: Vec<WhitelistedProcess>,
    pub trusted_destinations: Vec<WhitelistedDestination>,
    pub disabled_default_publishers: Vec<String>,
    pub quarantined: Vec<crate::quarantine::QuarantineEntry>,
    /// Naik setiap kali `whitelist.toml` diubah agar thread IPC otomatis mengirim `WhitelistChanged` ke UI.
    pub whitelist_version: u64,
}

pub struct Aggregator {
    map: HashMap<ConnectionKey, Connection>,
    listening_ports: HashSet<(Proto, u16)>,
    wfp_blocked_counts: HashMap<(u32, std::net::IpAddr, u16), u32>,
    proc_cache: ProcCache,
    dns_cache: DnsCache,
    classifier: Classifier,
    logger: JsonlLogger,
    byte_tracker: ProcessByteTracker,
    rate_tracker: EventRateTracker,
    last_observed_lost: u32,
    whitelist_version: u64,
    state_path: PathBuf,
    whitelist_path: PathBuf,
    paused: Arc<AtomicBool>,
    pending_alerts: Vec<SuspiciousAlert>,
    events_processed: u64,
    last_ev_count: u64,
    last_ev_rate_at: Instant,
    events_per_sec: u64,
    last_prune: Instant,
    last_state_save: Instant,
    quarantined: Vec<crate::quarantine::QuarantineEntry>,
    quarantine_path: PathBuf,
    quarantine_worker: Option<crate::quarantine::Worker>,
    hash_worker: Option<crate::hashcheck::HashWorker>,
    hash_provider: crate::config::HashProvider,
    vt_api_key: String,
}

impl Aggregator {
    pub fn new(
        classifier: Classifier,
        logger: JsonlLogger,
        state_path: PathBuf,
        whitelist_path: PathBuf,
        paused: Arc<AtomicBool>,
    ) -> Self {
        let quarantine_path = whitelist_path.with_file_name("quarantine.json");
        Self {
            map: HashMap::new(),
            listening_ports: HashSet::new(),
            wfp_blocked_counts: HashMap::new(),
            proc_cache: ProcCache::new(),
            dns_cache: DnsCache::new(),
            classifier,
            logger,
            byte_tracker: ProcessByteTracker::new(),
            rate_tracker: EventRateTracker::new(),
            last_observed_lost: 0,
            whitelist_version: 1,
            state_path,
            whitelist_path,
            paused,
            pending_alerts: Vec::new(),
            events_processed: 0,
            last_ev_count: 0,
            last_ev_rate_at: Instant::now(),
            events_per_sec: 0,
            last_prune: Instant::now(),
            last_state_save: Instant::now(),
            quarantined: crate::quarantine::load(&quarantine_path),
            quarantine_path,
            quarantine_worker: None,
            hash_worker: None,
            hash_provider: crate::config::HashProvider::Off,
            vt_api_key: String::new(),
        }
    }

    /// Send newly wanted hash checks to the worker and apply finished ones: store the verdict and
    /// re-classify every live connection of that exe so the UI and toasts update.
    fn pump_hash_checks(&mut self) {
        if self.classifier.hash_check_enabled {
            let wanted = std::mem::take(&mut self.classifier.hash_wanted);
            if !wanted.is_empty() {
                let worker = self.hash_worker.get_or_insert_with(crate::hashcheck::HashWorker::spawn);
                for path in wanted {
                    worker.submit(crate::hashcheck::HashJob {
                        path,
                        provider: self.hash_provider,
                        vt_api_key: self.vt_api_key.clone(),
                    });
                }
            }
        }
        let mut done = Vec::new();
        if let Some(w) = &self.hash_worker {
            while let Some(r) = w.try_result() {
                done.push(r);
            }
        }
        for r in done {
            self.logger.log_capture(
                "hash_check",
                &format!("{} sha256={} {:?}", r.path_lower, r.sha256.as_deref().unwrap_or("-"), r.verdict),
            );
            self.classifier.hash_verdicts.insert(
                r.path_lower.clone(),
                crate::hashcheck::CheckedFile { verdict: r.verdict, stamp: r.stamp, at: Instant::now() },
            );
            self.reclassify_path(&r.path_lower);
        }
    }

    /// Firewall work finished on the quarantine thread: keep the list in step with the real rules.
    fn pump_quarantine(&mut self) {
        use crate::quarantine::Job;
        while let Some(done) = self.quarantine_worker.as_ref().and_then(|w| w.try_done()) {
            match (done.job, done.result) {
                (Job::Apply(path), Ok(stopped)) => {
                    self.logger.log_trust_change("quarantine", &format!("{path} (stopped {stopped})"));
                }
                (Job::Apply(path), Err(err)) => {
                    // The rules were rolled back, so the app is not blocked.
                    self.logger.log_capture("quarantine_failed", &format!("{path}: {err:#}"));
                    self.forget_quarantined(&path);
                }
                (Job::Release(path), Ok(_)) => {
                    self.logger.log_trust_change("release_quarantine", &path);
                    self.forget_quarantined(&path);
                }
                (Job::Release(path), Err(err)) => {
                    self.logger.log_capture("release_failed", &format!("{path}: {err:#}"));
                }
            }
        }
    }

    fn forget_quarantined(&mut self, path: &str) {
        self.quarantined.retain(|q| !q.path.eq_ignore_ascii_case(path));
        if let Err(err) = crate::quarantine::save(&self.quarantine_path, &self.quarantined) {
            self.logger.log_capture("quarantine_save_failed", &format!("{err:#}"));
        }
        self.whitelist_version = self.whitelist_version.wrapping_add(1);
    }

    /// Re-run the classifier for every live connection of one exe (after its hash check ends).
    fn reclassify_path(&mut self, path_lower: &str) {
        let keys: Vec<ConnectionKey> = self
            .map
            .values()
            .filter(|c| {
                c.verdict != Verdict::Local
                    && c.process_path.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(path_lower))
            })
            .map(|c| c.key.clone())
            .collect();
        for key in keys {
            let proc_info = self.proc_cache.get_or_resolve(key.pid);
            let parent_name = proc_info
                .parent_pid
                .map(|ppid| self.proc_cache.get_or_resolve(ppid).name);
            let blocked = self
                .wfp_blocked_counts
                .get(&(key.pid, key.remote_addr, key.remote_port))
                .copied()
                .unwrap_or(0);
            let Some(conn) = self.map.get(&key) else { continue };
            let (direction, domain) = (conn.direction, conn.domain.clone());
            let (verdict, score, reasons) = self.classifier.classify(&ClassifyInput {
                proc_info: &proc_info,
                parent_name: parent_name.as_deref(),
                proto: key.proto,
                direction,
                local_addr: key.local_addr,
                local_port: key.local_port,
                remote_addr: key.remote_addr,
                remote_port: key.remote_port,
                domain: domain.as_deref(),
                wfp_blocked_count: blocked,
            });
            let Some(conn) = self.map.get_mut(&key) else { continue };
            let escalated = verdict == Verdict::Suspicious && conn.verdict != Verdict::Suspicious;
            conn.verdict = verdict;
            conn.score = score;
            conn.reasons = reasons;
            if escalated {
                self.pending_alerts.push(SuspiciousAlert {
                    key: conn.key.clone(),
                    verdict: conn.verdict,
                    process_name: conn.process_name.clone(),
                    process_path: conn.process_path.clone(),
                    signer: conn.signer.clone(),
                    remote: format_alert_remote(conn),
                    reasons: conn.reasons.iter().map(|(r, _)| r.clone()).collect(),
                });
            }
            self.logger.log_connection(conn, "verdict_change");
        }
    }

    pub fn handle_event(&mut self, ev: ConnEvent) {
        if self.paused.load(Ordering::Relaxed)
            && !matches!(
                ev,
                ConnEvent::ProcessStart { .. }
                    | ConnEvent::ProcessStop { .. }
                    | ConnEvent::DnsQuery { .. }
                    | ConnEvent::TrustProcess { .. }
                    | ConnEvent::TrustDestination { .. }
                    | ConnEvent::RemoveTrustProcess { .. }
                    | ConnEvent::RemoveTrustDestination { .. }
                    | ConnEvent::RemoveDefaultPublisher { .. }
                    | ConnEvent::Quarantine { .. }
                    | ConnEvent::ReleaseQuarantine { .. }
                    | ConnEvent::ResetLearnedState
                    | ConnEvent::Clear
                    | ConnEvent::ApplySettings(_)
                    | ConnEvent::LogCapture { .. }
                    | ConnEvent::Flush(_)
            )
        {
            return;
        }

        match ev {
            ConnEvent::Network {
                pid,
                proto,
                is_send,
                is_connect,
                is_accept,
                is_disconnect,
                saddr,
                sport,
                daddr,
                dport,
                size,
                at,
            } => {
                self.events_processed += 1;
                if proto == Proto::Udp {
                    self.rate_tracker.record(EventKind::Udp);
                } else if is_connect {
                    self.rate_tracker.record(EventKind::TcpConnect);
                } else if is_accept {
                    self.rate_tracker.record(EventKind::TcpAccept);
                }

                // Pada TCP (send/recv/connect/accept): saddr:sport = lokal, daddr:dport = remote.
                // Pada UDP send: saddr:sport = lokal, daddr:dport = remote.
                // Pada UDP recv (id=43/59): saddr:sport = remote, daddr:dport = lokal (terbalik!).
                let (local_addr, local_port, remote_addr, remote_port) =
                    if proto == Proto::Udp && !is_send {
                        (daddr, dport, saddr, sport)
                    } else {
                        (saddr, sport, daddr, dport)
                    };

                let key = ConnectionKey {
                    pid,
                    proto,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                };

                let is_local_listening = self.listening_ports.contains(&(proto, local_port));

                if !self.map.contains_key(&key) {
                    let proc_info = self.proc_cache.get_or_resolve(pid);
                    let parent_name = proc_info
                        .parent_pid
                        .map(|ppid| self.proc_cache.get_or_resolve(ppid).name);
                    let domain = self
                        .dns_cache
                        .lookup(remote_addr)
                        .map(|d| d.domain.clone());
                    let signer = format_signer(&proc_info.signature);

                    let direction = if is_connect {
                        Direction::Outbound
                    } else if is_accept || is_local_listening {
                        Direction::Inbound
                    } else if proto == Proto::Udp {
                        if is_send {
                            Direction::Outbound
                        } else {
                            Direction::Inbound
                        }
                    } else if is_local_listening {
                        Direction::Inbound
                    } else {
                        Direction::Outbound
                    };

                    self.classifier
                        .record_connection_time(&proc_info.name, remote_addr, remote_port);
                    let is_new_destination = self.classifier.check_and_mark_destination(
                        &proc_info.name,
                        remote_addr,
                        remote_port,
                        domain.as_deref(),
                        direction,
                    );

                    let (verdict, score, reasons) = self.classifier.classify(&ClassifyInput {
                        proc_info: &proc_info,
                        parent_name: parent_name.as_deref(),
                        proto,
                        direction,
                        local_addr,
                        local_port,
                        remote_addr,
                        remote_port,
                        domain: domain.as_deref(),
                        wfp_blocked_count: 0,
                    });

                    let conn = Connection {
                        key: key.clone(),
                        process_name: proc_info.name,
                        process_path: proc_info.path,
                        parent_name,
                        service_name: proc_info.service_name,
                        signer,
                        domain,
                        direction,
                        source: ConnSource::Etw,
                        bytes_sent: 0,
                        bytes_recv: 0,
                        packets_sent: 0,
                        packets_recv: 0,
                        first_seen_sys: SystemTime::now(),
                        first_seen: at,
                        last_seen: at,
                        closed: false,
                        is_new_destination,
                        verdict,
                        score,
                        reasons,
                    };
                    if matches!(conn.verdict, Verdict::Suspicious | Verdict::Unusual) {
                        self.pending_alerts.push(SuspiciousAlert {
                            key: conn.key.clone(),
                            verdict: conn.verdict,
                            process_name: conn.process_name.clone(),
                            process_path: conn.process_path.clone(),
                            signer: conn.signer.clone(),
                            remote: format_alert_remote(&conn),
                            reasons: conn.reasons.iter().map(|(r, _)| r.clone()).collect(),
                        });
                    }
                    self.logger.log_connection(&conn, "new");
                    self.map.insert(key.clone(), conn);
                }

                let conn = self.map.get_mut(&key).expect("baru saja di-insert");
                if conn.domain.is_none() {
                    if let Some(d) = self.dns_cache.lookup(remote_addr) {
                        conn.domain = Some(d.domain.clone());
                    }
                }

                conn.last_seen = at;
                if is_send {
                    conn.bytes_sent = conn.bytes_sent.saturating_add(size);
                    conn.packets_sent = conn.packets_sent.saturating_add(1);
                    self.byte_tracker.record(&conn.process_name, size, 0);
                } else if !is_connect && !is_accept && !is_disconnect {
                    conn.bytes_recv = conn.bytes_recv.saturating_add(size);
                    conn.packets_recv = conn.packets_recv.saturating_add(1);
                    self.byte_tracker.record(&conn.process_name, 0, size);
                }
                if is_disconnect {
                    conn.closed = true;
                }
            }
            ConnEvent::Snapshot {
                entries,
                is_initial,
            } => {
                self.reconcile_snapshot(entries, is_initial);
            }
            ConnEvent::ProcessStart {
                pid,
                parent_pid,
                image_name,
                at,
            } => {
                self.rate_tracker.record(EventKind::ProcessStart);
                self.proc_cache
                    .on_process_start(pid, parent_pid, &image_name, at);
            }
            ConnEvent::ProcessStop { pid, at } => {
                self.proc_cache.on_process_stop(pid, at);
            }
            ConnEvent::DnsQuery {
                pid,
                query_name,
                query_results,
                at,
            } => {
                self.rate_tracker.record(EventKind::Dns);
                self.dns_cache
                    .record_query(pid, &query_name, &query_results, at);
            }
            ConnEvent::Wfp {
                pid,
                application,
                proto,
                direction,
                saddr,
                sport,
                daddr,
                dport,
                blocked,
                at,
            } => {
                self.handle_wfp_event(
                    pid,
                    &application,
                    proto,
                    direction,
                    saddr,
                    sport,
                    daddr,
                    dport,
                    blocked,
                    at,
                );
            }
            ConnEvent::Quarantine { mut path } => {
                let own = std::env::current_exe().ok();
                let mut list = self.quarantined.clone();
                if let Some(entry) = list.iter().find(|q| q.path.eq_ignore_ascii_case(&path)) {
                    path = entry.path.clone(); // rule names contain the stored spelling
                } else {
                    list.push(crate::quarantine::QuarantineEntry {
                        path: path.clone(),
                        since: chrono::Local::now().format("%Y-%m-%d %H:%M").to_string(),
                    });
                }
                // Listed on disk before any rule exists: a crash in between leaves an entry the
                // user can release, never a block nobody knows about.
                let ready = crate::quarantine::validate(&path, own.as_deref())
                    .and_then(|()| crate::quarantine::save(&self.quarantine_path, &list));
                match ready {
                    Ok(()) => {
                        self.quarantined = list;
                        self.quarantine_worker
                            .get_or_insert_with(crate::quarantine::Worker::spawn)
                            .submit(crate::quarantine::Job::Apply(path));
                    }
                    Err(err) => self.logger.log_capture("quarantine_failed", &format!("{path}: {err:#}")),
                }
                self.whitelist_version = self.whitelist_version.wrapping_add(1);
            }
            ConnEvent::ReleaseQuarantine { path } => {
                // Only paths NetWatch itself quarantined can be released from here.
                if let Some(entry) = self.quarantined.iter().find(|q| q.path.eq_ignore_ascii_case(&path)) {
                    self.quarantine_worker
                        .get_or_insert_with(crate::quarantine::Worker::spawn)
                        // The stored spelling: rule names contain it.
                        .submit(crate::quarantine::Job::Release(entry.path.clone()));
                }
            }
            ConnEvent::TrustProcess { path, signer } => {
                if !self
                    .classifier
                    .whitelist
                    .processes
                    .iter()
                    .any(|p| p.path.eq_ignore_ascii_case(&path) && p.signer.eq_ignore_ascii_case(&signer))
                {
                    self.classifier
                        .whitelist
                        .processes
                        .push(WhitelistedProcess {
                            path: path.clone(),
                            signer: signer.clone(),
                        });
                    let _ = save_whitelist(&self.whitelist_path, &self.classifier.whitelist);
                    self.whitelist_version = self.whitelist_version.wrapping_add(1);
                    self.logger
                        .log_trust_change("trust_process", &format!("{} ({})", path, signer));
                }
                for conn in self.map.values_mut() {
                    if conn
                        .process_path
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&path))
                        && conn.signer.eq_ignore_ascii_case(&signer)
                        && conn.verdict != Verdict::Local
                    {
                        conn.verdict = Verdict::App;
                        conn.score = 0;
                        conn.reasons = vec![(Reason::simple(ReasonKey::WhitelistProcess), 0)];
                        self.logger.log_connection(conn, "verdict_change");
                    }
                }
            }
            ConnEvent::TrustDestination { host, port } => {
                if !self.classifier.whitelist.destinations.iter().any(|d| {
                    d.host.eq_ignore_ascii_case(&host) && d.port == port
                }) {
                    self.classifier
                        .whitelist
                        .destinations
                        .push(WhitelistedDestination {
                            host: host.clone(),
                            port,
                        });
                    let _ = save_whitelist(&self.whitelist_path, &self.classifier.whitelist);
                    self.whitelist_version = self.whitelist_version.wrapping_add(1);
                    self.logger.log_trust_change(
                        "trust_destination",
                        &format!("{}:{:?}", host, port),
                    );
                }
                for conn in self.map.values_mut() {
                    let host_match = conn.key.remote_addr.to_string().eq_ignore_ascii_case(&host)
                        || conn
                            .domain
                            .as_deref()
                            .is_some_and(|dom| dom.eq_ignore_ascii_case(&host));
                    let port_match = port.map_or(true, |p| p == conn.key.remote_port);
                    if host_match && port_match && conn.verdict != Verdict::Local {
                        conn.verdict = Verdict::App;
                        conn.score = 0;
                        conn.reasons = vec![(Reason::simple(ReasonKey::WhitelistDestination), 0)];
                        self.logger.log_connection(conn, "verdict_change");
                    }
                }
            }
            ConnEvent::RemoveTrustProcess { path, signer } => {
                // Validasi keamanan: hanya hapus jika entri benar-benar ada di whitelist saat ini.
                let before = self.classifier.whitelist.processes.len();
                self.classifier.whitelist.processes.retain(|p| {
                    !(p.path.eq_ignore_ascii_case(&path) && p.signer.eq_ignore_ascii_case(&signer))
                });
                if self.classifier.whitelist.processes.len() < before {
                    let _ = save_whitelist(&self.whitelist_path, &self.classifier.whitelist);
                    self.whitelist_version = self.whitelist_version.wrapping_add(1);
                    self.logger.log_trust_change(
                        "remove_trust_process",
                        &format!("Removed {} ({}) from trusted list", path, signer),
                    );
                }
            }
            ConnEvent::RemoveTrustDestination { host, port } => {
                let before = self.classifier.whitelist.destinations.len();
                self.classifier.whitelist.destinations.retain(|d| {
                    !(d.host.eq_ignore_ascii_case(&host) && d.port == port)
                });
                if self.classifier.whitelist.destinations.len() < before {
                    let _ = save_whitelist(&self.whitelist_path, &self.classifier.whitelist);
                    self.whitelist_version = self.whitelist_version.wrapping_add(1);
                    let target = match port {
                        Some(p) => format!("{host}:{p}"),
                        None => host.clone(),
                    };
                    self.logger.log_trust_change(
                        "remove_trust_destination",
                        &format!("Removed {target} from trusted destinations"),
                    );
                }
            }
            ConnEvent::RemoveDefaultPublisher { publisher_id } => {
                // Only persist known built-in publisher IDs so untrusted IPC input cannot grow
                // `whitelist.toml` with arbitrary strings.
                if let Some(pub_entry) = crate::default_trust::find_default_publisher_by_id(&publisher_id) {
                    let already_disabled = self
                        .classifier
                        .whitelist
                        .disabled_default_publishers
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(pub_entry.id));
                    if !already_disabled {
                        self.classifier
                            .whitelist
                            .disabled_default_publishers
                            .push(pub_entry.id.to_string());
                        let _ = save_whitelist(&self.whitelist_path, &self.classifier.whitelist);
                        self.whitelist_version = self.whitelist_version.wrapping_add(1);
                        self.logger.log_trust_change(
                            "remove_default_publisher",
                            &format!("Disabled default trusted publisher {}", pub_entry.id),
                        );
                    }
                }
            }
            ConnEvent::ResetLearnedState => {
                self.classifier.reset_learned_state();
                save_state(&self.state_path, &self.classifier.export_state());
                self.classifier.state_dirty = false;
                self.logger.log_capture(
                    "reset_learned_state",
                    "Learned destinations and process history reset",
                );
            }
            ConnEvent::Clear => {
                self.map.clear();
                self.map.shrink_to(64);
                self.wfp_blocked_counts.clear();
                self.wfp_blocked_counts.shrink_to(32);
            }
            ConnEvent::ApplySettings(settings) => {
                let safe = crate::config::sanitize_settings(settings);
                self.classifier.rules.suspicious_threshold = safe.suspicious_threshold;
                self.classifier.rules.unusual_threshold = safe.unusual_threshold;
                self.classifier.rules.flag_new_destination = safe.flag_new_destination;
                if self.hash_provider != safe.hash_provider || self.vt_api_key != safe.vt_api_key {
                    self.classifier.reset_hash_checks();
                    // Drops queued jobs and late answers of the old provider.
                    self.hash_worker = None;
                }
                self.hash_provider = safe.hash_provider;
                self.vt_api_key = safe.vt_api_key.clone();
                self.classifier.hash_check_enabled = safe.hash_provider != crate::config::HashProvider::Off;
                if !self.classifier.hash_check_enabled {
                    self.hash_worker = None;
                }
                self.classifier.rules.log_retention_days = safe.log_retention_days;
                self.logger.set_retention_days(safe.log_retention_days);

                // Terapkan threshold baru secara langsung ke koneksi yang ada tanpa restart.
                let sus_th = safe.suspicious_threshold;
                let un_th = safe.unusual_threshold;
                for conn in self.map.values_mut() {
                    if matches!(conn.verdict, Verdict::Local | Verdict::WindowsCommon) {
                        continue;
                    }
                    let has_weighted = conn.reasons.iter().any(|(_, w)| *w > 0);
                    if !has_weighted {
                        continue;
                    }
                    let s = conn.score as i32;
                    conn.verdict = if s >= sus_th {
                        Verdict::Suspicious
                    } else if s >= un_th {
                        Verdict::Unusual
                    } else {
                        Verdict::App
                    };
                }
            }
            ConnEvent::Flush(done) => {
                self.logger.flush();
                save_state(&self.state_path, &self.classifier.export_state());
                self.classifier.state_dirty = false;
                let _ = done.send(());
            }
            ConnEvent::LogCapture { event, message } => {
                self.logger.log_capture(&event, &message);
            }
        }

        if self.last_prune.elapsed().as_secs() >= 60 {
            self.proc_cache.prune_exited();
            self.classifier.prune_stale();
            self.byte_tracker.prune_idle();
            self.last_prune = Instant::now();
        }
    }

    /// Forget finished connections. `in_tables` holds every socket Windows still lists: those are
    /// alive however long they stay silent. UDP and ICMP have no close event, so there "finished"
    /// means gone from the tables and idle.
    fn prune_connections(&mut self, now: Instant, in_tables: &HashSet<ConnectionKey>) {
        let idle = |c: &Connection| now.saturating_duration_since(c.last_seen);
        self.map.retain(|k, c| {
            if c.direction == Direction::Listen {
                return in_tables.contains(k) || idle(c) < HISTORY_KEEP;
            }
            (!c.closed && in_tables.contains(k)) || idle(c) < HISTORY_KEEP
        });
        if self.map.len() > MAX_FINISHED {
            let mut finished: Vec<(Instant, ConnectionKey)> = self
                .map
                .iter()
                .filter(|(k, c)| c.closed || !in_tables.contains(*k))
                .map(|(k, c)| (c.last_seen, k.clone()))
                .collect();
            if finished.len() > MAX_FINISHED {
                finished.sort_unstable_by_key(|(seen, _)| *seen);
                for (_, k) in &finished[..finished.len() - MAX_FINISHED] {
                    self.map.remove(k);
                }
            }
        }
        if self.map.capacity() > self.map.len() * 4 + 256 {
            self.map.shrink_to(self.map.len() * 2);
        }
        if !self.wfp_blocked_counts.is_empty() {
            let live: HashSet<(u32, std::net::IpAddr, u16)> = self
                .map
                .keys()
                .map(|k| (k.pid, k.remote_addr, k.remote_port))
                .collect();
            self.wfp_blocked_counts.retain(|k, _| live.contains(k));
        }
    }

    fn reconcile_snapshot(&mut self, entries: Vec<SnapshotEntry>, is_initial: bool) {
        let now = Instant::now();
        let now_sys = SystemTime::now();

        // Update daftar port LISTEN terbaru
        self.listening_ports.clear();
        for e in &entries {
            if e.is_listen {
                self.listening_ports.insert((e.proto, e.local_port));
            }
        }

        // Set kunci aktif dari snapshot untuk menandai koneksi TCP yang sudah tidak ada di tabel sebagai closed
        let mut active_tcp_keys: HashSet<ConnectionKey> = HashSet::new();
        let mut in_tables: HashSet<ConnectionKey> = HashSet::with_capacity(entries.len());
        // TIME_WAIT rows belong to PID 0. When the real owner's connection is already known they are
        // its leftovers, not something capture missed.
        let known: HashSet<(Proto, std::net::IpAddr, u16, std::net::IpAddr, u16)> =
            if entries.iter().any(|e| e.pid == 0) {
                self.map
                    .keys()
                    .filter(|k| k.pid != 0)
                    .map(|k| (k.proto, k.local_addr, k.local_port, k.remote_addr, k.remote_port))
                    .collect()
            } else {
                HashSet::new()
            };

        for e in entries {
            let key = ConnectionKey {
                pid: e.pid,
                proto: e.proto,
                local_addr: e.local_addr,
                local_port: e.local_port,
                remote_addr: e.remote_addr,
                remote_port: e.remote_port,
            };

            if e.pid == 0
                && known.contains(&(e.proto, e.local_addr, e.local_port, e.remote_addr, e.remote_port))
            {
                continue;
            }

            if e.proto == Proto::Tcp && !e.is_listen {
                active_tcp_keys.insert(key.clone());
            }
            in_tables.insert(key.clone());

            if !self.map.contains_key(&key) {
                // Jika snapshot melaporkan socket UDP lokal (0.0.0.0:port), jangan tandai snapshot_only
                // apabila sudah ada koneksi UDP ETW dari PID dan port lokal yang sama.
                if e.proto == Proto::Udp
                    && e.remote_port == 0
                    && self
                        .map
                        .keys()
                        .any(|k| k.proto == Proto::Udp && k.pid == e.pid && k.local_port == e.local_port)
                {
                    continue;
                }
                let direction = if e.is_listen {
                    Direction::Listen
                } else if self.listening_ports.contains(&(e.proto, e.local_port)) {
                    Direction::Inbound
                } else {
                    Direction::Outbound
                };

                let source = if is_initial {
                    ConnSource::SnapshotInitial
                } else {
                    ConnSource::SnapshotOnly
                };

                let proc_info = self.proc_cache.get_or_resolve(e.pid);
                let parent_name = proc_info
                    .parent_pid
                    .map(|ppid| self.proc_cache.get_or_resolve(ppid).name);
                let domain = self
                    .dns_cache
                    .lookup(e.remote_addr)
                    .map(|d| d.domain.clone());
                let signer = format_signer(&proc_info.signature);

                let (verdict, score, reasons) = self.classifier.classify(&ClassifyInput {
                    proc_info: &proc_info,
                    parent_name: parent_name.as_deref(),
                    proto: e.proto,
                    direction,
                    local_addr: e.local_addr,
                    local_port: e.local_port,
                    remote_addr: e.remote_addr,
                    remote_port: e.remote_port,
                    domain: domain.as_deref(),
                    wfp_blocked_count: 0,
                });

                let is_new_destination = if is_initial {
                    false
                } else {
                    self.classifier.check_and_mark_destination(
                        &proc_info.name,
                        e.remote_addr,
                        e.remote_port,
                        domain.as_deref(),
                        direction,
                    )
                };

                let conn = Connection {
                    key: key.clone(),
                    process_name: proc_info.name,
                    process_path: proc_info.path,
                    parent_name,
                    service_name: proc_info.service_name,
                    signer,
                    domain,
                    direction,
                    source,
                    bytes_sent: 0,
                    bytes_recv: 0,
                    packets_sent: 0,
                    packets_recv: 0,
                    first_seen_sys: now_sys,
                    first_seen: now,
                    last_seen: now,
                    closed: false,
                    is_new_destination,
                    verdict,
                    score,
                    reasons,
                };
                if !is_initial && matches!(conn.verdict, Verdict::Suspicious | Verdict::Unusual) {
                    self.pending_alerts.push(SuspiciousAlert {
                        key: conn.key.clone(),
                        verdict: conn.verdict,
                        process_name: conn.process_name.clone(),
                        process_path: conn.process_path.clone(),
                        signer: conn.signer.clone(),
                        remote: format_alert_remote(&conn),
                        reasons: conn.reasons.iter().map(|(r, _)| r.clone()).collect(),
                    });
                }
                self.logger.log_connection(&conn, "new");
                self.map.insert(key, conn);
            }
        }

        // Tandai koneksi TCP aktif yang sudah hilang dari snapshot sebagai closed
        for (k, conn) in &mut self.map {
            if k.proto == Proto::Tcp
                && conn.direction != Direction::Listen
                && !conn.closed
                && !active_tcp_keys.contains(k)
            {
                // Beri jeda 2 detik agar koneksi yang baru saja dibuat tidak salah ditandai closed oleh race snapshot
                if now.duration_since(conn.last_seen).as_secs() >= 2 {
                    conn.closed = true;
                }
            }
        }

        self.prune_connections(now, &in_tables);
    }

    pub fn publish(&mut self, shared: &Arc<RwLock<SharedState>>) {
        let elapsed = self.last_ev_rate_at.elapsed().as_secs_f64();
        if elapsed >= 1.0 {
            let delta = self.events_processed.saturating_sub(self.last_ev_count);
            self.events_per_sec = (delta as f64 / elapsed).round() as u64;
            self.last_ev_count = self.events_processed;
            self.last_ev_rate_at = Instant::now();
        }

        let mut list: Vec<Connection> = self.map.values().cloned().collect();
        // Urutkan: koneksi terbaru di atas
        list.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));

        let snapshot_only_count = list
            .iter()
            .filter(|c| c.source == ConnSource::SnapshotOnly)
            .count();

        if let Ok(mut guard) = shared.write() {
            if guard.events_lost > self.last_observed_lost {
                let delta = guard.events_lost - self.last_observed_lost;
                self.rate_tracker.record_lost(delta);
                self.last_observed_lost = guard.events_lost;
            }
            guard.connections = list;
            guard.events_processed = self.events_processed;
            guard.events_per_sec = self.events_per_sec;
            guard.snapshot_only_count = snapshot_only_count;
            (guard.process_bytes, guard.process_bytes_secs) = self.byte_tracker.snapshot();
            guard.event_rates = self.rate_tracker.snapshot();
            if guard.whitelist_version != self.whitelist_version {
                guard.trusted_processes = self.classifier.whitelist.processes.clone();
                guard.trusted_destinations = self.classifier.whitelist.destinations.clone();
                guard.disabled_default_publishers =
                    self.classifier.whitelist.disabled_default_publishers.clone();
                guard.quarantined = self.quarantined.clone();
                guard.whitelist_version = self.whitelist_version;
            }
            if !self.pending_alerts.is_empty() {
                guard.pending_alerts.append(&mut self.pending_alerts);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_wfp_event(
        &mut self,
        pid: u32,
        application: &str,
        proto: Proto,
        direction: Direction,
        saddr: std::net::IpAddr,
        sport: u16,
        daddr: std::net::IpAddr,
        dport: u16,
        blocked: bool,
        at: Instant,
    ) {
        self.events_processed += 1;
        if blocked {
            self.rate_tracker.record(EventKind::Wfp5157);
        } else {
            self.rate_tracker.record(EventKind::Wfp5156);
        }
        self.proc_cache.seed_path_if_missing(pid, application, at);

        // Pada WFP 5156/5157: SourceAddress/SourcePort selalu lokal untuk Outbound, dan remote untuk Inbound.
        let (local_addr, local_port, remote_addr, remote_port) = match direction {
            Direction::Inbound => (daddr, dport, saddr, sport),
            _ => (saddr, sport, daddr, dport),
        };

        let blocked_count = if blocked {
            let entry = self
                .wfp_blocked_counts
                .entry((pid, remote_addr, remote_port))
                .or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        } else {
            0
        };

        let key = ConnectionKey {
            pid,
            proto,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
        };

        if let Some(conn) = self.map.get_mut(&key) {
            conn.last_seen = at;
            if blocked_count >= 3 {
                let proc_info = self.proc_cache.get_or_resolve(pid);
                let parent_name = proc_info
                    .parent_pid
                    .map(|ppid| self.proc_cache.get_or_resolve(ppid).name);
                let (new_verdict, new_score, new_reasons) = self.classifier.classify(&ClassifyInput {
                    proc_info: &proc_info,
                    parent_name: parent_name.as_deref(),
                    proto,
                    direction: conn.direction,
                    local_addr,
                    local_port,
                    remote_addr,
                    remote_port,
                    domain: conn.domain.as_deref(),
                    wfp_blocked_count: blocked_count,
                });
                if new_verdict != conn.verdict {
                    conn.verdict = new_verdict;
                    conn.score = new_score;
                    conn.reasons = new_reasons;
                    if matches!(conn.verdict, Verdict::Suspicious | Verdict::Unusual) {
                        self.pending_alerts.push(SuspiciousAlert {
                            key: conn.key.clone(),
                            verdict: conn.verdict,
                            process_name: conn.process_name.clone(),
                            process_path: conn.process_path.clone(),
                            signer: conn.signer.clone(),
                            remote: format_alert_remote(&conn),
                            reasons: conn.reasons.iter().map(|(r, _)| r.clone()).collect(),
                        });
                    }
                    self.logger.log_connection(conn, "verdict_change");
                }
            }
            return;
        }

        // Untuk TCP/UDP, ETW adalah sumber utama; WFP melengkapi ICMP/raw socket dan event 5157 (blocked).
        if !blocked && matches!(proto, Proto::Tcp | Proto::Udp) {
            return;
        }

        let proc_info = self.proc_cache.get_or_resolve(pid);
        let parent_name = proc_info
            .parent_pid
            .map(|ppid| self.proc_cache.get_or_resolve(ppid).name);
        let domain = self
            .dns_cache
            .lookup(remote_addr)
            .map(|d| d.domain.clone());
        let signer = format_signer(&proc_info.signature);

        let (verdict, score, mut reasons) = self.classifier.classify(&ClassifyInput {
            proc_info: &proc_info,
            parent_name: parent_name.as_deref(),
            proto,
            direction,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            domain: domain.as_deref(),
            wfp_blocked_count: blocked_count,
        });
        if blocked && blocked_count < 3 {
            reasons.push((Reason::simple(ReasonKey::WfpBlockedOnce), 0));
        }

        let is_new_destination = self.classifier.check_and_mark_destination(
            &proc_info.name,
            remote_addr,
            remote_port,
            domain.as_deref(),
            direction,
        );

        let conn = Connection {
            key: key.clone(),
            process_name: proc_info.name,
            process_path: proc_info.path,
            parent_name,
            service_name: proc_info.service_name,
            signer,
            domain,
            direction,
            source: ConnSource::Etw,
            bytes_sent: 0,
            bytes_recv: 0,
            packets_sent: 0,
            packets_recv: 0,
            first_seen_sys: SystemTime::now(),
            first_seen: at,
            last_seen: at,
            closed: blocked,
            is_new_destination,
            verdict,
            score,
            reasons,
        };
        if matches!(conn.verdict, Verdict::Suspicious | Verdict::Unusual) {
            self.pending_alerts.push(SuspiciousAlert {
                key: conn.key.clone(),
                verdict: conn.verdict,
                process_name: conn.process_name.clone(),
                process_path: conn.process_path.clone(),
                signer: conn.signer.clone(),
                remote: format_alert_remote(&conn),
                reasons: conn.reasons.iter().map(|(r, _)| r.clone()).collect(),
            });
        }
        self.logger.log_connection(&conn, "new");
        self.map.insert(key, conn);
    }
}

fn format_signer(sig: &SignatureStatus) -> String {
    match sig {
        SignatureStatus::Signed(s) => s.clone(),
        SignatureStatus::Unsigned => "UNSIGNED".to_string(),
        SignatureStatus::Unknown => "-".to_string(),
    }
}

/// Loop utama aggregator yang berjalan di thread khusus.
pub fn run_aggregator(
    rx: Receiver<ConnEvent>,
    shared: Arc<RwLock<SharedState>>,
    classifier: Classifier,
    logger: JsonlLogger,
    state_path: PathBuf,
    whitelist_path: PathBuf,
    paused: Arc<AtomicBool>,
) {
    let mut agg = Aggregator::new(classifier, logger, state_path, whitelist_path, paused);
    agg.logger.log_capture("started", "NetWatch capture started");
    let mut last_publish = Instant::now();

    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(ev) => {
                agg.handle_event(ev);
                while let Ok(more) = rx.try_recv() {
                    agg.handle_event(more);
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {}
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                agg.publish(&shared);
                agg.logger.log_capture("stopped", "NetWatch capture stopped");
                agg.logger.flush();
                save_state(&agg.state_path, &agg.classifier.export_state());
                break;
            }
        }

        agg.pump_hash_checks();
        agg.pump_quarantine();
        agg.logger.maybe_flush();

        if agg.classifier.state_dirty && agg.last_state_save.elapsed().as_secs() >= 30 {
            save_state(&agg.state_path, &agg.classifier.export_state());
            agg.classifier.state_dirty = false;
            agg.last_state_save = Instant::now();
        }

        if last_publish.elapsed().as_millis() >= 500 {
            agg.publish(&shared);
            last_publish = Instant::now();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::PersistentState;
    use crate::config::{load_rules, SettingsConfig, WhitelistConfig};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn clear_and_apply_settings_work_even_when_paused() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("netwatch_agg_test_{}", nanos));
        let logs_dir = temp_dir.join("logs");
        std::fs::create_dir_all(&logs_dir).unwrap();

        let rules = load_rules(&temp_dir.join("missing_rules.toml"));
        let classifier = Classifier::new(rules, WhitelistConfig::default(), PersistentState::default());
        let logger = JsonlLogger::new(logs_dir, 30);
        let paused = Arc::new(AtomicBool::new(false));
        let mut agg = Aggregator::new(
            classifier,
            logger,
            temp_dir.join("state.json"),
            temp_dir.join("whitelist.toml"),
            Arc::clone(&paused),
        );

        agg.handle_event(ConnEvent::Network {
            pid: 999999,
            proto: Proto::Tcp,
            is_send: true,
            is_connect: true,
            is_accept: false,
            is_disconnect: false,
            saddr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            sport: 50000,
            daddr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            dport: 443,
            size: 512,
            at: Instant::now(),
        });
        assert_eq!(agg.map.len(), 1);

        // Saat dijeda, Clear dan ApplySettings harus tetap diproses.
        paused.store(true, Ordering::Relaxed);
        let mut new_settings = SettingsConfig::default();
        new_settings.suspicious_threshold = 77;
        new_settings.unusual_threshold = 33;
        new_settings.flag_new_destination = false;
        new_settings.log_retention_days = 14;

        agg.handle_event(ConnEvent::ApplySettings(new_settings));
        assert_eq!(agg.classifier.rules.suspicious_threshold, 77);
        assert_eq!(agg.classifier.rules.unusual_threshold, 33);
        assert!(!agg.classifier.rules.flag_new_destination);
        assert_eq!(agg.classifier.rules.log_retention_days, 14);

        agg.handle_event(ConnEvent::Clear);
        assert!(agg.map.is_empty());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn finished_connections_are_forgotten_but_live_ones_stay() {
        let dir = std::env::temp_dir().join(format!("netwatch_agg_prune_{}", std::process::id()));
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        let mut agg = Aggregator::new(
            Classifier::new(load_rules(&dir.join("none.toml")), WhitelistConfig::default(), PersistentState::default()),
            JsonlLogger::new(dir.join("logs"), 30),
            dir.join("state.json"),
            dir.join("whitelist.toml"),
            Arc::new(AtomicBool::new(false)),
        );
        let local = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let remote = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let net = |sport: u16, is_disconnect: bool| ConnEvent::Network {
            pid: 999_999, proto: Proto::Tcp, is_send: false, is_connect: !is_disconnect, is_accept: false,
            is_disconnect, saddr: local, sport, daddr: remote, dport: 443, size: 0, at: Instant::now(),
        };
        let row = |pid: u32, local_port: u16| SnapshotEntry {
            pid, proto: Proto::Tcp, local_addr: local, local_port, remote_addr: remote, remote_port: 443, is_listen: false, tcp_state: None,
        };

        agg.handle_event(net(1, false)); // stays open and silent
        for p in 2..=(MAX_FINISHED as u16 + 50) {
            agg.handle_event(net(p, false));
            agg.handle_event(net(p, true));
        }
        // The cap applies at the next reconcile; a TIME_WAIT row (PID 0) of a known connection adds nothing.
        let newest = MAX_FINISHED as u16 + 50;
        agg.reconcile_snapshot(vec![row(999_999, 1), row(0, newest)], false);
        assert_eq!(agg.map.len(), MAX_FINISHED + 1);
        assert!(agg.map.keys().all(|k| k.pid != 0));

        // Two hours later only the connection Windows still lists is left.
        let later = Instant::now() + Duration::from_secs(7200);
        let open: HashSet<ConnectionKey> = agg.map.keys().filter(|k| k.local_port == 1).cloned().collect();
        agg.prune_connections(later, &open);
        assert_eq!(agg.map.len(), 1);
        assert!(!agg.map.values().next().unwrap().closed);

        // A row whose owner was never seen is still reported.
        agg.reconcile_snapshot(vec![row(999_999, 1), row(0, 60_000)], false);
        assert!(agg.map.keys().any(|k| k.pid == 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_default_publisher_persists_to_whitelist_toml_and_updates_shared_state() {
        use crate::config::load_whitelist;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("netwatch_agg_u4b_{}", nanos));
        let logs_dir = temp_dir.join("logs");
        std::fs::create_dir_all(&logs_dir).unwrap();
        let wl_path = temp_dir.join("whitelist.toml");

        let rules = load_rules(&temp_dir.join("missing_rules.toml"));
        let wl = load_whitelist(&wl_path);
        let classifier = Classifier::new(rules, wl, PersistentState::default());
        let logger = JsonlLogger::new(logs_dir, 30);
        let paused = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(RwLock::new(SharedState::default()));

        let mut agg = Aggregator::new(
            classifier,
            logger,
            temp_dir.join("state.json"),
            wl_path.clone(),
            paused,
        );

        // Removing a built-in default publisher saves to disk and publishes to SharedState.
        agg.handle_event(ConnEvent::RemoveDefaultPublisher {
            publisher_id: "Google LLC".to_string(),
        });
        // Unknown IDs must be ignored cleanly.
        agg.handle_event(ConnEvent::RemoveDefaultPublisher {
            publisher_id: "Not A Real Default Publisher".to_string(),
        });
        agg.publish(&shared);

        let reloaded = load_whitelist(&wl_path);
        assert_eq!(
            reloaded.disabled_default_publishers,
            vec!["Google LLC".to_string()]
        );
        let guard = shared.read().unwrap();
        assert_eq!(
            guard.disabled_default_publishers,
            vec!["Google LLC".to_string()]
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
