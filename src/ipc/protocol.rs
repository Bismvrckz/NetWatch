//! Protokol pesan IPC antara proses core dan proses UI.
//!
//! Format bingkai (framing) di atas stream byte:
//! ```text
//! +------------------------+-----------------------------+
//! | length: u32 (LE, 4 B)  | JSON UTF-8 body (length B)  |
//! +------------------------+-----------------------------+
//! ```
//!
//! Kenapa pakai prefix panjang + JSON?
//! - Prefix panjang membuat batas antar-pesan selalu jelas di atas stream byte
//!   (berbeda dengan newline-delimited JSON yang rapuh jika ada newline di data).
//! - JSON (`serde_json`) mudah dibaca saat debugging dan sudah dipakai di logger.
//! - Batas `MAX_FRAME_LEN` (16 MiB) dicek *sebelum* alokasi memori supaya header
//!   korup atau berbahaya tidak bisa memicu OOM / panic.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read, Write};
use std::sync::OnceLock;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::aggregator::{SharedState, SuspiciousAlert};
use crate::config::{LanguageSetting, SettingsConfig, WhitelistedDestination, WhitelistedProcess};
use crate::logger::{LogEntry, LogEventType};
use crate::model::{ConnSource, Connection, ConnectionKey, Direction, Verdict};
use crate::processes::{ProcessSummary, aggregate_processes};
use crate::stats::{EventRateSnapshot, ProcessByteSnapshot};
use crate::strings::{Reason, format_reasons_list};

/// Versi protokol IPC. Core menolak `Hello` jika versi UI berbeda agar struktur
/// pesan tidak salah tafsir saat binary core dan UI tidak sinkron.
///
/// Riwayat versi:
/// - v1: protokol awal (I1)
/// - v2: tambah `CoreToUi::Focus`, `CoreToUi::Shutdown`, dan `UiToCore::SetWfpAudit` (S1)
/// - v3: tambah `SnapshotDto::core_ram_bytes` untuk menampilkan RAM proses core di status bar UI (R4)
/// - v4: tambah `ConnectionDto::parent_name` untuk panel detail Connections & header Processes (V2)
/// - v5: tambah `SnapshotDto::processes` hasil `aggregate_processes` untuk tab Processes (V3)
/// - v6: tambah `CoreToUi::LogResult::truncated` untuk batas 5.000 entri log (V4)
/// - v7: tambah `WhitelistDto`, `CoreToUi::WhitelistChanged`, `UiToCore::RemoveTrust*`, dan `ResetLearnedState` (V5)
/// - v8: ubah `ConnectionDto::reasons` & `AlertDto::reasons` ke struktur `Reason { key, args }` untuk i18n EN/ID (B8)
/// - v9: tambah `CoreToUi::FocusConnection(Option<ConnectionKey>)` untuk buka tab Connections saat klik toast (P1)
/// - v10: tambah `SettingsConfig::open_dashboard_on_start` untuk pengaturan buka dashboard saat mulai (U3a)
/// - v11: tambah `WhitelistDto::disabled_default_publishers` dan `UiToCore::RemoveDefaultPublisher` (U4b)
pub const VERSION: u32 = 11;

/// Ukuran maksimum satu bingkai pesan (16 MiB).
/// Dipakai sebagai pelindung sebelum mengalokasikan buffer pembacaan.
pub const MAX_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Batas awal kapasitas buffer baca per frame (64 KiB) agar frame korup/terpotong
/// yang mengklaim panjang besar (di bawah 16 MiB) tidak langsung mengalokasikan jutaan byte.
const INITIAL_READ_CAP: usize = 64 * 1024;

/// Titik awal default proses untuk `From<&Connection>` bila pemanggil tidak
/// memberikan `core_start: Instant` secara eksplisit.
static PROCESS_EPOCH: OnceLock<Instant> = OnceLock::new();

/// Inisialisasi titik awal (`Instant`) proses core sekali saat startup.
/// Jika tidak pernah dipanggil, `process_epoch()` akan menginisialisasinya saat pertama dipakai.
pub fn init_process_epoch(started_at: Instant) {
    let _ = PROCESS_EPOCH.set(started_at);
}

fn process_epoch() -> Instant {
    *PROCESS_EPOCH.get_or_init(Instant::now)
}

/// Error yang dapat terjadi saat encode/decode atau validasi handshake protokol IPC.
#[derive(Debug)]
pub enum ProtocolError {
    /// Kegagalan I/O pada stream (misalnya pipe terputus atau EOF).
    Io(io::Error),
    /// Gagal serialisasi atau deserialisasi JSON (misalnya JSON rusak).
    Json(serde_json::Error),
    /// Panjang bingkai melebihi `MAX_FRAME_LEN` (ditolak sebelum alokasi).
    FrameTooLarge { len: usize, max: usize },
    /// Bingkai memiliki panjang 0 byte (tidak valid).
    EmptyFrame,
    /// Stream berakhir sebelum seluruh body bingkai selesai dibaca.
    Truncated { expected: usize, actual: usize },
    /// Versi pada pesan `Hello` tidak cocok dengan `VERSION`.
    VersionMismatch { expected: u32, got: u32 },
    /// Pesan pertama dari client bukan `UiToCore::Hello`.
    UnexpectedHandshake,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProtocolError::Io(e) => write!(f, "IPC I/O error: {}", e),
            ProtocolError::Json(e) => write!(f, "IPC JSON error: {}", e),
            ProtocolError::FrameTooLarge { len, max } => {
                write!(f, "IPC frame too large: {} bytes (max {})", len, max)
            }
            ProtocolError::EmptyFrame => write!(f, "IPC frame has zero length"),
            ProtocolError::Truncated { expected, actual } => {
                write!(
                    f,
                    "IPC frame truncated: expected {} bytes, got {}",
                    expected, actual
                )
            }
            ProtocolError::VersionMismatch { expected, got } => {
                write!(
                    f,
                    "IPC protocol version mismatch: expected {}, got {}",
                    expected, got
                )
            }
            ProtocolError::UnexpectedHandshake => {
                write!(f, "IPC expected Hello message as first frame")
            }
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ProtocolError::Io(e) => Some(e),
            ProtocolError::Json(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ProtocolError {
    fn from(err: io::Error) -> Self {
        ProtocolError::Io(err)
    }
}

impl From<serde_json::Error> for ProtocolError {
    fn from(err: serde_json::Error) -> Self {
        ProtocolError::Json(err)
    }
}

/// Representasi serializable dari `Connection` untuk dikirim lewat IPC.
///
/// Kenapa perlu DTO terpisah? `Connection` internal memakai `std::time::Instant`
/// yang merupakan tipe opaque per-proses dan tidak bisa diserialisasi. Di sini
/// `first_seen` dan `last_seen` diubah menjadi milidetik sejak proses core mulai (`u64`),
/// dan `first_seen_sys` menjadi milidetik sejak UNIX epoch (`u64`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionDto {
    pub key: ConnectionKey,
    pub process_name: String,
    pub process_path: Option<String>,
    #[serde(default)]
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
    /// Waktu lokal pertama terlihat sebagai milidetik sejak UNIX_EPOCH (untuk tampilan jam).
    pub first_seen_unix_ms: u64,
    /// Milidetik monotonik sejak `core_start`.
    pub first_seen_ms: u64,
    /// Milidetik monotonik terakhir terlihat sejak `core_start`.
    pub last_seen_ms: u64,
    pub closed: bool,
    pub is_new_destination: bool,
    pub verdict: Verdict,
    pub score: u8,
    pub reasons: Vec<(Reason, i32)>,
}

impl ConnectionDto {
    /// Konversi `&Connection` ke DTO menggunakan titik awal `core_start` tertentu.
    pub fn from_connection(conn: &Connection, core_start: Instant) -> Self {
        let first_seen_unix_ms = conn
            .first_seen_sys
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);

        // Jika `conn.first_seen` sempat dibuat sebelum `core_start` (misalnya di test),
        // kita jaga agar selisih `last_seen - first_seen` tetap akurat alih-alih keduanya jadi 0.
        let (first_seen_ms, last_seen_ms) = if conn.first_seen >= core_start {
            (
                conn.first_seen
                    .saturating_duration_since(core_start)
                    .as_millis() as u64,
                conn.last_seen
                    .saturating_duration_since(core_start)
                    .as_millis() as u64,
            )
        } else {
            (
                0,
                conn.last_seen
                    .saturating_duration_since(conn.first_seen)
                    .as_millis() as u64,
            )
        };

        Self {
            key: conn.key.clone(),
            process_name: conn.process_name.clone(),
            process_path: conn.process_path.clone(),
            parent_name: conn.parent_name.clone(),
            service_name: conn.service_name.clone(),
            signer: conn.signer.clone(),
            domain: conn.domain.clone(),
            direction: conn.direction,
            source: conn.source,
            bytes_sent: conn.bytes_sent,
            bytes_recv: conn.bytes_recv,
            packets_sent: conn.packets_sent,
            packets_recv: conn.packets_recv,
            first_seen_unix_ms,
            first_seen_ms,
            last_seen_ms,
            closed: conn.closed,
            is_new_destination: conn.is_new_destination,
            verdict: conn.verdict,
            score: conn.score,
            reasons: conn.reasons.clone(),
        }
    }

    /// Rekonstruksi kembali ke `Connection` di sisi UI memakai basis waktu lokal UI.
    /// Berguna agar helper yang menerima `&[Connection]` (seperti `aggregate_processes`)
    /// bisa dipakai langsung tanpa duplikasi kode.
    pub fn to_connection(&self, ui_epoch: Instant) -> Connection {
        let first_seen_sys = UNIX_EPOCH + Duration::from_millis(self.first_seen_unix_ms);
        let first_seen = ui_epoch + Duration::from_millis(self.first_seen_ms);
        let last_seen = ui_epoch + Duration::from_millis(self.last_seen_ms);
        Connection {
            key: self.key.clone(),
            process_name: self.process_name.clone(),
            process_path: self.process_path.clone(),
            parent_name: self.parent_name.clone(),
            service_name: self.service_name.clone(),
            signer: self.signer.clone(),
            domain: self.domain.clone(),
            direction: self.direction,
            source: self.source,
            bytes_sent: self.bytes_sent,
            bytes_recv: self.bytes_recv,
            packets_sent: self.packets_sent,
            packets_recv: self.packets_recv,
            first_seen_sys,
            first_seen,
            last_seen,
            closed: self.closed,
            is_new_destination: self.is_new_destination,
            verdict: self.verdict,
            score: self.score,
            reasons: self.reasons.clone(),
        }
    }

    /// Gabungkan alasan tanpa bobot menjadi satu string ringkas (bahasa Inggris).
    pub fn reasons_text(&self) -> String {
        self.reasons_text_lang(LanguageSetting::En)
    }

    /// Gabungkan alasan tanpa bobot dalam bahasa tertentu (`En` / `Id`).
    pub fn reasons_text_lang(&self, lang: LanguageSetting) -> String {
        self.reasons
            .iter()
            .map(|(r, _)| r.format(lang))
            .collect::<Vec<_>>()
            .join("; ")
    }
}

impl From<&Connection> for ConnectionDto {
    fn from(conn: &Connection) -> Self {
        Self::from_connection(conn, process_epoch())
    }
}

/// DTO untuk peringatan koneksi mencurigakan (`SuspiciousAlert`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDto {
    pub process_name: String,
    pub remote: String,
    pub reasons: Vec<Reason>,
}

impl AlertDto {
    pub fn reason_text(&self, lang: LanguageSetting) -> String {
        format_reasons_list(&self.reasons, lang)
    }
}

impl From<&SuspiciousAlert> for AlertDto {
    fn from(alert: &SuspiciousAlert) -> Self {
        Self {
            process_name: alert.process_name.clone(),
            remote: alert.remote.clone(),
            reasons: alert.reasons.clone(),
        }
    }
}

impl From<SuspiciousAlert> for AlertDto {
    fn from(alert: SuspiciousAlert) -> Self {
        Self {
            process_name: alert.process_name,
            remote: alert.remote,
            reasons: alert.reasons,
        }
    }
}

/// Payload snapshot berkala (~1×/detik) yang dikirim dari core ke UI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SnapshotDto {
    pub connections: Vec<ConnectionDto>,
    /// Agregasi per program dari `processes::aggregate_processes` — hanya dihitung di core
    /// ketika UI sedang terhubung (zero overhead saat idle di tray).
    #[serde(default)]
    pub processes: Vec<ProcessSummary>,
    pub event_rates: EventRateSnapshot,
    pub process_bytes: HashMap<String, ProcessByteSnapshot>,
    /// Core clock of `process_bytes` in seconds; lets the UI scroll the ribbon between snapshots.
    #[serde(default)]
    pub process_bytes_secs: f64,
    pub events_processed: u64,
    pub events_per_sec: u64,
    pub events_lost: u32,
    #[serde(default)]
    pub buffers_lost: u32,
    pub snapshot_only_count: usize,
    pub wfp_active: bool,
    pub paused: bool,
    /// Working set RAM proses core dalam byte (ditampilkan di status bar UI agar pemilik
    /// dapat memantau langsung target RAM core ~15 MB).
    #[serde(default)]
    pub core_ram_bytes: u64,
}

impl SnapshotDto {
    /// Buat `SnapshotDto` baru dari `SharedState` milik aggregator.
    pub fn from_shared_state(state: &SharedState, core_start: Instant, paused: bool) -> Self {
        let mut snap = Self::default();
        snap.fill_from_shared_state(state, core_start, paused);
        snap
    }

    /// Isi ulang `SnapshotDto` yang sudah ada dari `SharedState` tanpa alokasi ulang `Vec`
    /// yang tidak perlu, lalu susutkan kapasitas jika daftar koneksi menyusut drastis
    /// (misalnya setelah `Clear`).
    pub fn fill_from_shared_state(&mut self, state: &SharedState, core_start: Instant, paused: bool) {
        self.connections.clear();
        self.connections.reserve(state.connections.len());
        for c in &state.connections {
            self.connections
                .push(ConnectionDto::from_connection(c, core_start));
        }

        // Susutkan buffer koneksi jika kapasitas membengkak jauh di atas kebutuhan saat ini.
        const MIN_KEEP_CAP: usize = 128;
        if self.connections.capacity() > self.connections.len().saturating_mul(4).max(MIN_KEEP_CAP) {
            self.connections
                .shrink_to(self.connections.len().max(MIN_KEEP_CAP));
        }

        // Hanya dijalankan di thread IPC saat sesi UI aktif; core idle tidak memanggil fungsi ini.
        self.processes = aggregate_processes(&state.connections);

        self.event_rates = state.event_rates.clone();
        self.process_bytes = state.process_bytes.clone();
        self.process_bytes_secs = state.process_bytes_secs;
        self.events_processed = state.events_processed;
        self.events_per_sec = state.events_per_sec;
        self.events_lost = state.events_lost;
        self.buffers_lost = state.buffers_lost;
        self.snapshot_only_count = state.snapshot_only_count;
        self.wfp_active = state.wfp_active;
        self.paused = paused;
    }
}

/// Daftar whitelist user (proses & tujuan) serta default publisher yang dinonaktifkan,
/// dikirim core ke UI untuk tab Settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistDto {
    #[serde(default)]
    pub processes: Vec<WhitelistedProcess>,
    #[serde(default)]
    pub destinations: Vec<WhitelistedDestination>,
    #[serde(default)]
    pub disabled_default_publishers: Vec<String>,
    /// Apps the user quarantined (firewall-blocked), newest last.
    #[serde(default)]
    pub quarantined: Vec<crate::quarantine::QuarantineEntry>,
}

/// Pesan yang dikirim dari proses **core** ke proses **UI**.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CoreToUi {
    /// Pembaruan kondisi terkini (~1×/detik).
    Snapshot(SnapshotDto),
    /// Peringatan koneksi mencurigakan baru.
    Alert(AlertDto),
    /// Balasan untuk permintaan `UiToCore::ReadLog`.
    LogResult {
        entries: Vec<LogEntry>,
        /// `true` jika hasil dipotong pada batas `MAX_LOG_RESULTS` (5.000 entri terbaru).
        #[serde(default)]
        truncated: bool,
    },
    /// Pemberitahuan bahwa konfigurasi settings berubah (atau kirim nilai awal saat connect).
    SettingsChanged(SettingsConfig),
    /// Daftar proses/tujuan terpercaya saat ini dari `whitelist.toml`.
    WhitelistChanged(WhitelistDto),
    /// Minta jendela UI tampil di depan (dipakai saat user klik Open di tray / jalankan exe lagi).
    Focus,
    /// Minta jendela UI tampil di depan, pindah ke tab Connections, dan pilih koneksi tertentu (jika ada).
    FocusConnection(Option<ConnectionKey>),
    /// Minta proses UI menutup jendela dan keluar dengan bersih (saat user klik Keluar di tray).
    Shutdown,
}

/// Pesan yang dikirim dari proses **UI** ke proses **core**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiToCore {
    /// Pesan pembuka wajib dari UI untuk mengecek kecocokan versi protokol.
    Hello { version: u32 },
    /// Masukkan proses tertentu ke whitelist berdasarkan path + signer.
    TrustProcess { path: String, signer: String },
    /// Masukkan tujuan (host/IP dan port opsional) ke whitelist.
    TrustDestination { host: String, port: Option<u16> },
    /// Hapus proses dari whitelist (hanya jika benar-benar ada di `whitelist.toml`).
    RemoveTrustProcess { path: String, signer: String },
    /// Hapus tujuan dari whitelist (hanya jika benar-benar ada di `whitelist.toml`).
    RemoveTrustDestination { host: String, port: Option<u16> },
    /// Hapus/nonaktifkan satu default trusted publisher bawaan (persisted di `whitelist.toml`).
    RemoveDefaultPublisher { publisher_id: String },
    /// User asked to quarantine one exe (firewall block both ways + stop it). Validated in core.
    Quarantine { path: String },
    /// Remove a quarantine: delete its firewall rules.
    ReleaseQuarantine { path: String },
    /// Jeda atau lanjutkan pencatatan event baru di aggregator.
    Pause(bool),
    /// Bersihkan daftar koneksi di tampilan/memori core.
    Clear,
    /// Simpan dan terapkan konfigurasi settings baru di core (divalidasi di core).
    SetSettings(SettingsConfig),
    /// Minta core membaca file log JSONL dengan filter tertentu.
    ReadLog {
        days: u32,
        types: Option<Vec<LogEventType>>,
        query: String,
    },
    /// Aktifkan atau nonaktifkan audit WFP (ICMP & raw socket) di core.
    SetWfpAudit(bool),
    /// Reset state pembelajaran (`seen_processes`, `seen_destinations`, `beacon_history`).
    ResetLearnedState,
    /// Penutupan sopan sebelum UI keluar.
    Bye,
}

/// Validasi pesan handshake pertama yang diterima core dari UI.
///
/// Mengembalikan `Ok(())` hanya jika pesan adalah `UiToCore::Hello { version }`
/// dengan `version == VERSION`.
pub fn validate_hello(msg: &UiToCore) -> Result<(), ProtocolError> {
    match msg {
        UiToCore::Hello { version } if *version == VERSION => Ok(()),
        UiToCore::Hello { version } => Err(ProtocolError::VersionMismatch {
            expected: VERSION,
            got: *version,
        }),
        _ => Err(ProtocolError::UnexpectedHandshake),
    }
}

/// Serialisasi pesan ke JSON lalu tulis sebagai bingkai `[u32 LE length][JSON body]`.
///
/// Menulis header + body dalam satu `write_all` agar di atas named pipe tidak
/// terpecah menjadi dua syscall terpisah.
pub fn write_frame<W: Write, M: Serialize>(writer: &mut W, msg: &M) -> Result<(), ProtocolError> {
    let mut buf = Vec::with_capacity(256);
    write_frame_with_buf(writer, msg, &mut buf)
}

/// Sama seperti `write_frame`, tetapi memakai ulang `buf` agar pengiriman berkala
/// (seperti snapshot 1×/detik saat UI terbuka) tidak berulang kali alloc/free.
/// Jika kapasitas buffer membengkak jauh melebihi ukuran frame terakhir, buffer
/// otomatis disusutkan agar tidak menahan RAM berlebihan.
pub fn write_frame_with_buf<W: Write, M: Serialize>(
    writer: &mut W,
    msg: &M,
    buf: &mut Vec<u8>,
) -> Result<(), ProtocolError> {
    buf.clear();
    // Sisakan 4 byte di awal untuk panjang frame, lalu tulis JSON langsung di belakangnya.
    buf.extend_from_slice(&[0u8; 4]);
    serde_json::to_writer(&mut *buf, msg)?;

    let body_len = buf.len() - 4;
    if body_len == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    if body_len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            len: body_len,
            max: MAX_FRAME_LEN,
        });
    }

    let len_bytes = (body_len as u32).to_le_bytes();
    buf[..4].copy_from_slice(&len_bytes);

    writer.write_all(buf)?;
    writer.flush()?;

    // Susutkan buffer scratch jika kapasitas pernah melonjak besar (mis. ribuan koneksi) lalu turun.
    const SHRINK_FLOOR: usize = 64 * 1024;
    if buf.capacity() > buf.len().saturating_mul(4).max(SHRINK_FLOOR) {
        buf.clear();
        buf.shrink_to(SHRINK_FLOOR);
    }
    Ok(())
}

/// Baca satu bingkai `[u32 LE length][JSON body]` dan deserialisasi ke tipe `M`.
///
/// Keamanan & ketahanan:
/// - Mengecek `len > MAX_FRAME_LEN` **sebelum** mengalokasikan memori.
/// - Memakai `reader.by_ref().take(len)` dengan kapasitas awal kecil (`INITIAL_READ_CAP`)
///   sehingga frame korup yang mengklaim ukuran besar tetapi langsung EOF tidak memboroskan RAM.
/// - Tidak pernah panic untuk input yang terpotong, terlalu besar, atau JSON rusak.
pub fn read_frame<R: Read, M: DeserializeOwned>(reader: &mut R) -> Result<M, ProtocolError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;

    if len == 0 {
        return Err(ProtocolError::EmptyFrame);
    }
    if len > MAX_FRAME_LEN {
        return Err(ProtocolError::FrameTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }

    let mut body = Vec::with_capacity(len.min(INITIAL_READ_CAP));
    reader.by_ref().take(len as u64).read_to_end(&mut body)?;

    if body.len() != len {
        return Err(ProtocolError::Truncated {
            expected: len,
            actual: body.len(),
        });
    }

    let msg = serde_json::from_slice(&body)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use crate::config::{DashboardEffects, LanguageSetting, ThemeSetting};
    use crate::model::Proto;
    use crate::stats::{EventKind, EventRateTracker, ProcessByteTracker};

    fn sample_connection(core_start: Instant, idx: u32) -> Connection {
        let proto = if idx % 3 == 0 { Proto::Udp } else { Proto::Tcp };
        let remote_addr = if idx % 10 == 0 {
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, (idx % 250) as u16))
        } else {
            IpAddr::V4(Ipv4Addr::new(
                93,
                184,
                ((idx / 250) % 255) as u8,
                (idx % 255) as u8,
            ))
        };
        Connection {
            key: ConnectionKey {
                pid: 1000 + (idx % 200),
                proto,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
                local_port: 40000 + (idx % 20000) as u16,
                remote_addr,
                remote_port: if idx % 2 == 0 { 443 } else { 80 },
            },
            process_name: format!("app_{}.exe", idx % 50),
            process_path: Some(format!(r"C:\Program Files\Vendor\app_{}.exe", idx % 50)),
            parent_name: Some("explorer.exe".to_string()),
            service_name: if idx % 5 == 0 {
                Some("Dnscache".to_string())
            } else {
                None
            },
            signer: "Microsoft Windows".to_string(),
            domain: Some(format!("api-{}.example.com", idx % 100)),
            direction: Direction::Outbound,
            source: ConnSource::Etw,
            bytes_sent: 1024 * (idx as u64 + 1),
            bytes_recv: 4096 * (idx as u64 + 1),
            packets_sent: 12,
            packets_recv: 24,
            first_seen_sys: UNIX_EPOCH + Duration::from_secs(1_700_000_000 + idx as u64),
            first_seen: core_start + Duration::from_millis(100),
            last_seen: core_start + Duration::from_millis(550),
            closed: idx % 4 == 0,
            is_new_destination: idx % 7 == 0,
            verdict: match idx % 5 {
                0 => Verdict::Suspicious,
                1 => Verdict::Unusual,
                2 => Verdict::App,
                3 => Verdict::WindowsCommon,
                _ => Verdict::Local,
            },
            score: (idx % 101) as u8,
            reasons: vec![
                (Reason::simple(crate::strings::ReasonKey::UnsignedRiskyDir), 30),
                (Reason::with_arg(crate::strings::ReasonKey::UncommonPort, "8443"), 15),
            ],
        }
    }

    fn sample_log_entry() -> LogEntry {
        LogEntry {
            ts: "2026-12-14T10:00:00+07:00".to_string(),
            entry_type: LogEventType::Alert,
            event: "new".to_string(),
            verdict: Some("SUS".to_string()),
            score: Some(85),
            direction: Some("OUT".to_string()),
            proto: Some("TCP".to_string()),
            pid: Some(4242),
            process: Some("powershell.exe".to_string()),
            path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()),
            service: None,
            signer: Some("Microsoft Windows".to_string()),
            local: Some("192.168.1.10:51234".to_string()),
            remote: Some("198.51.100.5:4444".to_string()),
            domain: None,
            source: Some("etw".to_string()),
            reasons: vec!["LOLBin outbound".to_string()],
            message: None,
        }
    }

    #[test]
    fn roundtrip_all_core_to_ui_variants() {
        let start = Instant::now();
        let conn = sample_connection(start, 1);
        let alert_key = conn.key.clone();

        let mut rate_tracker = EventRateTracker::new();
        rate_tracker.record_at(EventKind::TcpConnect, 50);
        rate_tracker.record_at(EventKind::Udp, 150);
        rate_tracker.record_lost_at(0, 2);

        let mut byte_tracker = ProcessByteTracker::new();
        byte_tracker.record_at("chrome.exe", 0, 1234, 5678);

        let snapshot = SnapshotDto {
            connections: vec![ConnectionDto::from_connection(&conn, start)],
            processes: aggregate_processes(&[conn]),
            event_rates: rate_tracker.snapshot_at(900),
            process_bytes: byte_tracker.snapshot_at(0),
            process_bytes_secs: 12.5,
            events_processed: 98765,
            events_per_sec: 120,
            events_lost: 2,
            buffers_lost: 1,
            snapshot_only_count: 3,
            wfp_active: true,
            paused: false,
            core_ram_bytes: 15 * 1024 * 1024,
        };

        let mut settings = SettingsConfig::default();
        settings.language = LanguageSetting::Id;
        settings.theme = ThemeSetting::Dark;
        settings.dashboard_effects = DashboardEffects::Simple;

        let messages = vec![
            CoreToUi::Snapshot(snapshot),
            CoreToUi::Alert(AlertDto::from(&SuspiciousAlert {
                key: alert_key.clone(),
                verdict: Verdict::Suspicious,
                process_name: "curl.exe".to_string(),
                process_path: Some(r"C:\Windows\System32\curl.exe".to_string()),
                signer: "Microsoft Windows".to_string(),
                remote: "198.51.100.9:4444".to_string(),
                reasons: vec![Reason::with_arg(
                    crate::strings::ReasonKey::SuspiciousPort,
                    "4444",
                )],
            })),
            CoreToUi::LogResult {
                entries: vec![sample_log_entry()],
                truncated: true,
            },
            CoreToUi::SettingsChanged(settings),
            CoreToUi::WhitelistChanged(WhitelistDto {
            quarantined: Vec::new(),
                processes: vec![WhitelistedProcess {
                    path: r"C:\Apps\discord.exe".to_string(),
                    signer: "Discord Inc.".to_string(),
                }],
                destinations: vec![WhitelistedDestination {
                    host: "example.com".to_string(),
                    port: Some(443),
                }],
                disabled_default_publishers: vec!["Opera Norway AS".to_string()],
            }),
            CoreToUi::Focus,
            CoreToUi::FocusConnection(Some(alert_key)),
            CoreToUi::FocusConnection(None),
            CoreToUi::Shutdown,
        ];

        // Tulis semua pesan berturut-turut dalam satu stream untuk sekaligus menguji batas antar-frame.
        let mut wire = Vec::new();
        for msg in &messages {
            write_frame(&mut wire, msg).expect("write CoreToUi");
        }

        let mut cursor = Cursor::new(wire);
        for expected in &messages {
            let decoded: CoreToUi = read_frame(&mut cursor).expect("read CoreToUi");
            assert_eq!(&decoded, expected);
        }
        assert_eq!(cursor.position() as usize, cursor.get_ref().len());
    }

    #[test]
    fn roundtrip_all_ui_to_core_variants() {
        let mut settings = SettingsConfig::default();
        settings.suspicious_threshold = 65;
        settings.notifications.quiet_hours_enabled = true;

        let messages = vec![
            UiToCore::Hello { version: VERSION },
            UiToCore::TrustProcess {
                path: r"C:\Tools\mytool.exe".to_string(),
                signer: "My Corp".to_string(),
            },
            UiToCore::TrustDestination {
                host: "api.example.com".to_string(),
                port: Some(443),
            },
            UiToCore::TrustDestination {
                host: "10.0.0.5".to_string(),
                port: None,
            },
            UiToCore::RemoveTrustProcess {
                path: r"C:\Tools\mytool.exe".to_string(),
                signer: "My Corp".to_string(),
            },
            UiToCore::RemoveTrustDestination {
                host: "api.example.com".to_string(),
                port: Some(443),
            },
            UiToCore::RemoveDefaultPublisher {
                publisher_id: "Google LLC".to_string(),
            },
            UiToCore::Pause(true),
            UiToCore::Pause(false),
            UiToCore::Clear,
            UiToCore::SetSettings(settings),
            UiToCore::ReadLog {
                days: 7,
                types: Some(vec![LogEventType::Alert, LogEventType::Capture]),
                query: "powershell".to_string(),
            },
            UiToCore::ReadLog {
                days: 1,
                types: None,
                query: String::new(),
            },
            UiToCore::SetWfpAudit(true),
            UiToCore::SetWfpAudit(false),
            UiToCore::ResetLearnedState,
            UiToCore::Bye,
        ];

        let mut wire = Vec::new();
        for msg in &messages {
            write_frame(&mut wire, msg).expect("write UiToCore");
        }

        let mut cursor = Cursor::new(wire);
        for expected in &messages {
            let decoded: UiToCore = read_frame(&mut cursor).expect("read UiToCore");
            assert_eq!(&decoded, expected);
        }
    }

    #[test]
    fn validate_hello_checks_protocol_version() {
        assert!(validate_hello(&UiToCore::Hello { version: VERSION }).is_ok());

        let err = validate_hello(&UiToCore::Hello {
            version: VERSION + 1,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ProtocolError::VersionMismatch {
                expected,
                got
            } if expected == VERSION && got == VERSION + 1
        ));

        let err2 = validate_hello(&UiToCore::Clear).unwrap_err();
        assert!(matches!(err2, ProtocolError::UnexpectedHandshake));
    }

    #[test]
    fn connection_dto_from_trait_and_conversion() {
        let start = Instant::now();
        let conn = sample_connection(start, 7);

        // Uji konversi eksplisit dengan core_start
        let dto = ConnectionDto::from_connection(&conn, start);
        assert_eq!(dto.first_seen_ms, 100);
        assert_eq!(dto.last_seen_ms, 550);
        assert_eq!(dto.reasons_text(), conn.reasons_text());

        // Uji trait From<&Connection>
        let dto_via_from = ConnectionDto::from(&conn);
        assert_eq!(dto_via_from.key, conn.key);
        assert_eq!(dto_via_from.process_name, conn.process_name);
        assert_eq!(dto_via_from.verdict, conn.verdict);
        assert_eq!(
            dto_via_from.last_seen_ms - dto_via_from.first_seen_ms,
            450
        );

        // Uji konversi balik ke Connection di sisi UI
        let ui_epoch = Instant::now();
        let back = dto.to_connection(ui_epoch);
        assert_eq!(back.key, conn.key);
        assert_eq!(back.score, conn.score);
        assert_eq!(back.last_seen.duration_since(back.first_seen), Duration::from_millis(450));
    }

    #[test]
    fn read_frame_rejects_truncated_frames() {
        // 1. Stream kosong
        let mut empty = Cursor::new(Vec::<u8>::new());
        let res: Result<UiToCore, _> = read_frame(&mut empty);
        assert!(matches!(res, Err(ProtocolError::Io(_))));

        // 2. Header panjang hanya 2 byte (terpotong)
        let mut short_header = Cursor::new(vec![0x10, 0x00]);
        let res: Result<UiToCore, _> = read_frame(&mut short_header);
        assert!(matches!(res, Err(ProtocolError::Io(_))));

        // 3. Header mengklaim 100 byte, tapi body cuma 5 byte
        let mut short_body = Vec::new();
        short_body.extend_from_slice(&100u32.to_le_bytes());
        short_body.extend_from_slice(b"{\"Hi\"");
        let mut cursor = Cursor::new(short_body);
        let res: Result<UiToCore, _> = read_frame(&mut cursor);
        assert!(matches!(
            res,
            Err(ProtocolError::Truncated {
                expected: 100,
                actual: 5
            })
        ));

        // 4. Header mengklaim panjang 0
        let mut zero_len = Cursor::new(0u32.to_le_bytes().to_vec());
        let res: Result<UiToCore, _> = read_frame(&mut zero_len);
        assert!(matches!(res, Err(ProtocolError::EmptyFrame)));
    }

    #[test]
    fn read_frame_rejects_oversized_length_without_allocating() {
        // Panjang tepat 1 byte di atas 16 MiB
        let too_big = (MAX_FRAME_LEN as u32) + 1;
        let mut cursor = Cursor::new(too_big.to_le_bytes().to_vec());
        let res: Result<UiToCore, _> = read_frame(&mut cursor);
        assert!(matches!(
            res,
            Err(ProtocolError::FrameTooLarge { len, max })
                if len == MAX_FRAME_LEN + 1 && max == MAX_FRAME_LEN
        ));

        // u32::MAX (~4 GiB) — jika sempat dialokasikan sebelum dicek, ini akan gagal/OOM
        let mut max_u32 = Cursor::new(u32::MAX.to_le_bytes().to_vec());
        let res: Result<CoreToUi, _> = read_frame(&mut max_u32);
        assert!(matches!(
            res,
            Err(ProtocolError::FrameTooLarge { len, max })
                if len == u32::MAX as usize && max == MAX_FRAME_LEN
        ));
    }

    #[test]
    fn read_frame_rejects_garbage_json() {
        // JSON tidak valid
        let garbage = b"not valid json {{{";
        let mut wire = Vec::new();
        wire.extend_from_slice(&(garbage.len() as u32).to_le_bytes());
        wire.extend_from_slice(garbage);

        let mut cursor = Cursor::new(wire);
        let res: Result<UiToCore, _> = read_frame(&mut cursor);
        assert!(matches!(res, Err(ProtocolError::Json(_))));

        // Byte bukan UTF-8
        let invalid_utf8 = [0xFFu8, 0xFE, 0xFD, 0xFC];
        let mut wire2 = Vec::new();
        wire2.extend_from_slice(&(invalid_utf8.len() as u32).to_le_bytes());
        wire2.extend_from_slice(&invalid_utf8);

        let mut cursor2 = Cursor::new(wire2);
        let res2: Result<CoreToUi, _> = read_frame(&mut cursor2);
        assert!(matches!(res2, Err(ProtocolError::Json(_))));
    }

    #[test]
    fn snapshot_with_5000_connections_serializes_and_reports_size() {
        let start = Instant::now();
        let connections: Vec<ConnectionDto> = (0..5000)
            .map(|i| ConnectionDto::from_connection(&sample_connection(start, i), start))
            .collect();

        let mut rate_tracker = EventRateTracker::new();
        for s in 0..60 {
            rate_tracker.record_at(EventKind::TcpConnect, s * 1000 + 10);
            rate_tracker.record_at(EventKind::Udp, s * 1000 + 20);
        }
        let mut byte_tracker = ProcessByteTracker::new();
        for p in 0..50 {
            byte_tracker.record_at(&format!("app_{}.exe", p), 0, 10_000, 50_000);
        }

        let msg = CoreToUi::Snapshot(SnapshotDto {
            connections,
            processes: Vec::new(),
            event_rates: rate_tracker.snapshot_at(59_500),
            process_bytes: byte_tracker.snapshot_at(0),
            process_bytes_secs: 12.5,
            events_processed: 500_000,
            events_per_sec: 850,
            events_lost: 0,
            buffers_lost: 0,
            snapshot_only_count: 12,
            wfp_active: true,
            paused: false,
            core_ram_bytes: 14_900_000,
        });

        let mut wire = Vec::new();
        write_frame(&mut wire, &msg).expect("5000-connection snapshot should serialize within 16 MiB");

        let total_bytes = wire.len();
        let mb = total_bytes as f64 / (1024.0 * 1024.0);
        println!(
            "[I1 benchmark] 5000-connection Snapshot wire size: {} bytes ({:.2} MiB)",
            total_bytes, mb
        );

        assert!(total_bytes < MAX_FRAME_LEN);

        // Pastikan bisa di-decode kembali dengan jumlah koneksi utuh
        let mut cursor = Cursor::new(wire);
        let decoded: CoreToUi = read_frame(&mut cursor).expect("decode 5000-connection snapshot");
        match decoded {
            CoreToUi::Snapshot(s) => assert_eq!(s.connections.len(), 5000),
            other => panic!("expected Snapshot, got {:?}", other),
        }
    }
}
