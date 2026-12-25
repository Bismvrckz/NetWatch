use std::fmt;
use std::net::IpAddr;
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::config::{LanguageSetting, SettingsConfig};
use crate::strings::Reason;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
    IcmpV6,
    Other(u8),
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Proto::Tcp => write!(f, "TCP"),
            Proto::Udp => write!(f, "UDP"),
            Proto::Icmp => write!(f, "ICMP"),
            Proto::IcmpV6 => write!(f, "ICMPv6"),
            Proto::Other(p) => write!(f, "P({})", p),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
    Listen,
    Unknown,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Direction::Outbound => write!(f, "OUT"),
            Direction::Inbound => write!(f, "IN"),
            Direction::Listen => write!(f, "LISTEN"),
            Direction::Unknown => write!(f, "?"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnSource {
    Etw,
    SnapshotInitial,
    SnapshotOnly,
}

impl fmt::Display for ConnSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnSource::Etw => write!(f, "etw"),
            ConnSource::SnapshotInitial => write!(f, "snap_init"),
            ConnSource::SnapshotOnly => write!(f, "snapshot_only"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Verdict {
    Suspicious,
    Unusual,
    App,
    WindowsCommon,
    Local,
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Suspicious => write!(f, "SUS"),
            Verdict::Unusual => write!(f, "UNUSUAL"),
            Verdict::App => write!(f, "APP"),
            Verdict::WindowsCommon => write!(f, "WIN"),
            Verdict::Local => write!(f, "LOCAL"),
        }
    }
}

/// Kunci unik untuk menggabungkan event ke satu baris koneksi.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ConnectionKey {
    pub pid: u32,
    pub proto: Proto,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
}

/// Satu entri koneksi dari snapshot tabel Windows (`GetExtendedTcpTable` / `GetExtendedUdpTable`).
#[derive(Debug, Clone)]
pub struct SnapshotEntry {
    pub pid: u32,
    pub proto: Proto,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    pub is_listen: bool,
    pub tcp_state: Option<u32>,
}

/// Event yang dikirim dari thread capture (ETW / Snapshot) ke Aggregator lewat channel.
#[derive(Debug, Clone)]
pub enum ConnEvent {
    Network {
        pid: u32,
        proto: Proto,
        is_send: bool,
        is_connect: bool,
        is_accept: bool,
        is_disconnect: bool,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        size: u64,
        at: Instant,
    },
    Snapshot {
        entries: Vec<SnapshotEntry>,
        is_initial: bool,
    },
    ProcessStart {
        pid: u32,
        parent_pid: Option<u32>,
        image_name: String,
        at: Instant,
    },
    ProcessStop {
        pid: u32,
        at: Instant,
    },
    DnsQuery {
        pid: u32,
        query_name: String,
        query_results: String,
        at: Instant,
    },
    Wfp {
        pid: u32,
        application: String,
        proto: Proto,
        direction: Direction,
        saddr: IpAddr,
        sport: u16,
        daddr: IpAddr,
        dport: u16,
        blocked: bool,
        at: Instant,
    },
    TrustProcess {
        path: String,
        signer: String,
    },
    TrustDestination {
        host: String,
        port: Option<u16>,
    },
    /// Hapus proses dari whitelist (divalidasi terhadap entri yang benar-benar ada di core).
    RemoveTrustProcess {
        path: String,
        signer: String,
    },
    /// Hapus tujuan dari whitelist (divalidasi terhadap entri yang benar-benar ada di core).
    RemoveTrustDestination {
        host: String,
        port: Option<u16>,
    },
    /// Nonaktifkan/hapus satu penerbit tepercaya bawaan (disimpan ke `whitelist.toml`).
    RemoveDefaultPublisher {
        publisher_id: String,
    },
    /// User-initiated quarantine of one exe (see `quarantine.rs`).
    Quarantine {
        path: String,
    },
    ReleaseQuarantine {
        path: String,
    },
    /// Bersihkan state pembelajaran (`seen_processes`, `seen_destinations`, `beacon_history`).
    ResetLearnedState,
    /// Bersihkan daftar koneksi yang tersimpan di memori aggregator.
    Clear,
    /// Terapkan konfigurasi settings terbaru ke classifier & logger tanpa restart.
    ApplySettings(SettingsConfig),
    /// Write log and learned state to disk now, then answer (Windows is shutting down).
    Flush(crossbeam_channel::Sender<()>),
    /// Catat event kesehatan/status sistem (mis. jalur notifikasi toast aktif) ke log capture.
    LogCapture {
        event: String,
        message: String,
    },
}

/// Data koneksi hasil agregasi yang ditampilkan ke user.
#[derive(Debug, Clone)]
pub struct Connection {
    pub key: ConnectionKey,
    pub process_name: String,
    pub process_path: Option<String>,
    pub parent_name: Option<String>,
    pub service_name: Option<String>,
    pub signer: String,
    pub domain: Option<String>,
    pub direction: Direction,
    pub source: ConnSource,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub first_seen_sys: SystemTime,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub closed: bool,
    pub is_new_destination: bool,
    pub verdict: Verdict,
    pub score: u8,
    pub reasons: Vec<(Reason, i32)>,
}

impl Connection {
    /// Gabungkan daftar alasan tanpa bobot menjadi satu string ringkas (bahasa Inggris, untuk log/default).
    pub fn reasons_text(&self) -> String {
        self.reasons_text_lang(LanguageSetting::En)
    }

    /// Gabungkan daftar alasan tanpa bobot dalam bahasa tertentu (`En` / `Id`).
    pub fn reasons_text_lang(&self, lang: LanguageSetting) -> String {
        self.reasons
            .iter()
            .map(|(r, _)| r.format(lang))
            .collect::<Vec<_>>()
            .join("; ")
    }
}
