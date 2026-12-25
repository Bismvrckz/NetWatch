//! Pengendali IPC di sisi proses **core**.
//!
//! Thread IPC memegang `PipeServer` yang sudah di-bind sejak startup dan **tidur total**
//! (menunggu `IpcControl` di channel) selama tidak ada jendela UI yang terbuka.
//! Saat user membuka UI dari tray (atau menjalankan `netwatch.exe` kedua kalinya):
//! - Jika proses UI sudah hidup & terhubung: kirim `CoreToUi::Focus` (+ `AllowSetForegroundWindow`).
//! - Jika belum: spawn `netwatch.exe --ui`, tunggu koneksi dari PID anak tersebut
//!   lewat `accept_one_timeout(child_pid, 10 detik)`, validasi `Hello`, lalu masuk loop sesi aktif.
//!
//! Saat UI ditutup (`Bye` atau pipe putus), semua buffer snapshot langsung di-drop agar RAM core
//! kembali minimal.

use std::mem::size_of;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

use crate::aggregator::{SharedState, SuspiciousAlert};
use crate::capture::wfp::{
    enable_wfp_audit, revert_wfp_audit, start_wfp_subscription, WfpSubscription,
};
use crate::config::{sanitize_settings, save_settings, SettingsConfig};
use crate::ipc::pipe::{PipeServer, ServerConnection};
use crate::ipc::protocol::{
    validate_hello, AlertDto, CoreToUi, SnapshotDto, UiToCore, WhitelistDto,
};
use crate::logger::{LogEventType, MAX_LOG_RESULTS, read_log_capped};
use crate::model::{ConnEvent, ConnectionKey};

/// Batas waktu menunggu proses UI anak menyambung ke named pipe setelah di-spawn.
const UI_ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// Batas waktu menunggu pesan pembuka `UiToCore::Hello` setelah pipe tersambung.
const UI_HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Interval pengiriman `Snapshot` berkala selama UI terbuka.
const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(1);
/// Interval polling pesan masuk dari UI di dalam sesi aktif.
const SESSION_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Pesan kendali internal dari tray host / shutdown core menuju thread IPC.
#[derive(Debug)]
pub enum IpcControl {
    /// Buka UI baru atau fokuskan UI yang sudah berjalan.
    OpenOrFocusUi,
    /// Buka/fokuskan UI pada tab Connections dan sorot koneksi tertentu (dipakai saat klik toast).
    OpenConnections(Option<ConnectionKey>),
    /// Teruskan peringatan suspicious ke UI jika saat ini sedang terhubung.
    ForwardAlerts(Vec<SuspiciousAlert>),
    /// Hentikan thread IPC dan tutup UI secara bersih jika sedang terbuka.
    Shutdown,
}

/// Pengelola langganan WFP audit yang aman dibagi antara tray host dan thread IPC.
pub struct WfpController {
    sub: Option<WfpSubscription>,
    prev_path: PathBuf,
    tx: Sender<ConnEvent>,
    shared: Arc<RwLock<SharedState>>,
}

impl WfpController {
    pub fn new(
        sub: Option<WfpSubscription>,
        prev_path: PathBuf,
        tx: Sender<ConnEvent>,
        shared: Arc<RwLock<SharedState>>,
    ) -> Self {
        Self {
            sub,
            prev_path,
            tx,
            shared,
        }
    }

    pub fn is_active(&self) -> bool {
        self.sub.is_some()
    }

    /// Aktifkan atau matikan audit WFP serta langganan Security Event Log.
    pub fn set_enabled(&mut self, enable: bool) -> bool {
        if enable {
            if self.sub.is_none() && enable_wfp_audit(&self.prev_path).is_ok() {
                if let Ok(sub) = start_wfp_subscription(self.tx.clone()) {
                    self.sub = Some(sub);
                    if let Ok(mut g) = self.shared.write() {
                        g.wfp_active = true;
                    }
                }
            }
        } else if self.sub.is_some() {
            self.sub.take();
            // Without the saved state the next start asks again instead of turning it back on.
            if revert_wfp_audit(&self.prev_path).is_ok() {
                let _ = std::fs::remove_file(&self.prev_path);
            }
            if let Ok(mut g) = self.shared.write() {
                g.wfp_active = false;
            }
        }
        self.is_active()
    }

    /// Balik status WFP audit (dipakai oleh menu tray).
    pub fn toggle(&mut self) -> bool {
        self.set_enabled(!self.is_active())
    }

    /// Dipanggil saat core keluar: hentikan langganan dan kembalikan audit policy jika sebelumnya diubah.
    pub fn shutdown_revert(&mut self) {
        self.sub.take();
        if let Ok(mut g) = self.shared.write() {
            g.wfp_active = false;
        }
        if self.prev_path.exists() {
            let _ = revert_wfp_audit(&self.prev_path);
        }
    }
}

/// Aksi murni hasil pemetaan pesan `UiToCore`.
/// Dipisah dari eksekusi I/O agar logika pemetaan mudah diuji lewat unit test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreAction {
    TrustProcess {
        path: String,
        signer: String,
    },
    TrustDestination {
        host: String,
        port: Option<u16>,
    },
    RemoveTrustProcess {
        path: String,
        signer: String,
    },
    RemoveTrustDestination {
        host: String,
        port: Option<u16>,
    },
    RemoveDefaultPublisher {
        publisher_id: String,
    },
    Quarantine { path: String },
    ReleaseQuarantine { path: String },
    SetPaused(bool),
    ClearConnections,
    ApplyAndSaveSettings(SettingsConfig),
    ReadLog {
        days: u32,
        types: Option<Vec<LogEventType>>,
        query: String,
    },
    SetWfpAudit(bool),
    ResetLearnedState,
    DisconnectUi,
    IgnoreUnexpectedHello,
}

/// Petakan pesan `UiToCore` yang diterima selama sesi aktif ke `CoreAction`.
pub fn map_ui_command(cmd: UiToCore) -> CoreAction {
    match cmd {
        UiToCore::Hello { .. } => CoreAction::IgnoreUnexpectedHello,
        UiToCore::TrustProcess { path, signer } => CoreAction::TrustProcess { path, signer },
        UiToCore::TrustDestination { host, port } => CoreAction::TrustDestination { host, port },
        UiToCore::RemoveTrustProcess { path, signer } => {
            CoreAction::RemoveTrustProcess { path, signer }
        }
        UiToCore::RemoveTrustDestination { host, port } => {
            CoreAction::RemoveTrustDestination { host, port }
        }
        UiToCore::RemoveDefaultPublisher { publisher_id } => {
            CoreAction::RemoveDefaultPublisher { publisher_id }
        }
        UiToCore::Quarantine { path } => CoreAction::Quarantine { path },
        UiToCore::ReleaseQuarantine { path } => CoreAction::ReleaseQuarantine { path },
        UiToCore::Pause(paused) => CoreAction::SetPaused(paused),
        UiToCore::Clear => CoreAction::ClearConnections,
        UiToCore::SetSettings(settings) => {
            CoreAction::ApplyAndSaveSettings(sanitize_settings(settings))
        }
        UiToCore::ReadLog { days, types, query } => CoreAction::ReadLog { days, types, query },
        UiToCore::SetWfpAudit(enable) => CoreAction::SetWfpAudit(enable),
        UiToCore::ResetLearnedState => CoreAction::ResetLearnedState,
        UiToCore::Bye => CoreAction::DisconnectUi,
    }
}

/// Konteks bersama yang dibutuhkan thread IPC untuk melayani perintah UI dan membangun snapshot.
pub struct IpcThreadContext {
    pub shared: Arc<RwLock<SharedState>>,
    pub tx: Sender<ConnEvent>,
    pub paused: Arc<AtomicBool>,
    pub wfp: Arc<Mutex<WfpController>>,
    pub settings: Arc<RwLock<SettingsConfig>>,
    pub settings_path: PathBuf,
    pub logs_dir: PathBuf,
    pub core_start: Instant,
}

/// Handle untuk mengendalikan dan menutup thread IPC dari proses core.
pub struct IpcRuntime {
    pub ctrl_tx: Sender<IpcControl>,
    join_handle: Option<JoinHandle<()>>,
}

impl IpcRuntime {
    /// Minta thread IPC berhenti (termasuk menutup UI jika terbuka) dan tunggu thread selesai.
    pub fn shutdown(mut self) {
        let _ = self.ctrl_tx.send(IpcControl::Shutdown);
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

/// Jalankan thread IPC yang memiliki `pipe_server` sampai menerima `IpcControl::Shutdown`.
pub fn spawn_ipc_thread(pipe_server: PipeServer, ctx: IpcThreadContext) -> anyhow::Result<IpcRuntime> {
    let (ctrl_tx, ctrl_rx) = unbounded::<IpcControl>();
    let join_handle = thread::Builder::new()
        .name("netwatch-core-ipc".to_string())
        .spawn(move || {
            run_ipc_loop(pipe_server, ctrl_rx, ctx);
        })?;
    Ok(IpcRuntime {
        ctrl_tx,
        join_handle: Some(join_handle),
    })
}

enum SessionOutcome {
    Disconnected,
    ReopenRequested(Option<Option<ConnectionKey>>),
    Shutdown,
}

fn run_ipc_loop(pipe_server: PipeServer, ctrl_rx: Receiver<IpcControl>, ctx: IpcThreadContext) {
    let mut pending_open = false;
    let mut pending_focus_conn: Option<Option<ConnectionKey>> = None;

    loop {
        if !pending_open {
            // Mode idle: tidak ada UI terbuka. Tidur penuh di channel tanpa membangun snapshot.
            match ctrl_rx.recv() {
                Ok(IpcControl::OpenOrFocusUi) => {
                    pending_focus_conn = None;
                }
                Ok(IpcControl::OpenConnections(target)) => {
                    pending_focus_conn = Some(target);
                }
                Ok(IpcControl::ForwardAlerts(_)) => {
                    // Tidak ada UI yang tersambung; balloon tray sudah ditampilkan oleh tray host.
                    continue;
                }
                Ok(IpcControl::Shutdown) | Err(_) => break,
            }
        }
        pending_open = false;

        // Gabungkan klik ganda tray yang sempat mengantre sebelum proses UI selesai muncul.
        let mut shutdown_requested = false;
        while let Ok(queued) = ctrl_rx.try_recv() {
            match queued {
                IpcControl::OpenOrFocusUi | IpcControl::ForwardAlerts(_) => {}
                IpcControl::OpenConnections(target) => {
                    pending_focus_conn = Some(target);
                }
                IpcControl::Shutdown => {
                    shutdown_requested = true;
                    break;
                }
            }
        }
        if shutdown_requested {
            break;
        }

        let Some((mut child, conn)) = spawn_and_accept_ui(&pipe_server) else {
            pending_focus_conn = None;
            continue;
        };

        let outcome = serve_ui_session(
            &mut child,
            conn,
            &ctrl_rx,
            &ctx,
            pending_focus_conn.take(),
        );
        // Semua buffer snapshot & frame lokal di `serve_ui_session` sudah di-drop di titik ini.
        reap_ui_child(&mut child);

        match outcome {
            SessionOutcome::Disconnected => {}
            SessionOutcome::ReopenRequested(focus_conn) => {
                pending_open = true;
                pending_focus_conn = focus_conn;
            }
            SessionOutcome::Shutdown => break,
        }
    }
}

/// Spawn `netwatch.exe --ui`, tunggu koneksi dari PID anak, dan validasi handshake `Hello`.
fn spawn_and_accept_ui(pipe_server: &PipeServer) -> Option<(Child, ServerConnection)> {
    let exe_path = std::env::current_exe().ok()?;
    let mut child = Command::new(exe_path).arg("--ui").spawn().ok()?;
    let child_pid = child.id();
    // Izinkan proses UI anak mengangkat jendelanya ke depan layar (penting saat dibuka
    // otomatis pada peluncuran manual, dari menu tray, maupun dari instance kedua).
    unsafe {
        let _ = AllowSetForegroundWindow(child_pid);
    }

    let conn = match pipe_server.accept_one_timeout(child_pid, UI_ACCEPT_TIMEOUT) {
        Ok(c) => c,
        Err(_) => {
            terminate_and_reap(&mut child);
            return None;
        }
    };

    // Wajib menerima `UiToCore::Hello` dengan versi protokol yang cocok sebelum kirim data.
    match conn.recv_timeout(UI_HELLO_TIMEOUT) {
        Ok(Some(msg)) if validate_hello(&msg).is_ok() => Some((child, conn)),
        _ => {
            drop(conn);
            terminate_and_reap(&mut child);
            None
        }
    }
}

/// Layani satu sesi UI yang aktif hingga UI keluar, putus, atau core shutdown.
fn serve_ui_session(
    child: &mut Child,
    conn: ServerConnection,
    ctrl_rx: &Receiver<IpcControl>,
    ctx: &IpcThreadContext,
    initial_focus_conn: Option<Option<ConnectionKey>>,
) -> SessionOutcome {
    // Buffer dipakai ulang selama sesi aktif dan otomatis dibebaskan begitu fungsi ini keluar.
    let mut snapshot = SnapshotDto::default();
    let mut frame_buf = Vec::with_capacity(4096);
    let mut sent_whitelist_version = 0u64;

    // Kirim settings saat ini + whitelist + snapshot awal agar UI langsung menampilkan data tanpa tunggu 1 detik.
    if let Ok(settings) = ctx.settings.read() {
        if conn
            .send_with_buf(&CoreToUi::SettingsChanged(settings.clone()), &mut frame_buf)
            .is_err()
        {
            return SessionOutcome::Disconnected;
        }
    }
    if maybe_send_whitelist(&conn, ctx, &mut sent_whitelist_version, &mut frame_buf).is_err() {
        return SessionOutcome::Disconnected;
    }
    if send_snapshot(&conn, ctx, &mut snapshot, &mut frame_buf).is_err() {
        return SessionOutcome::Disconnected;
    }
    if let Some(target) = initial_focus_conn {
        unsafe {
            let _ = AllowSetForegroundWindow(child.id());
        }
        if conn
            .send_with_buf(&CoreToUi::FocusConnection(target), &mut frame_buf)
            .is_err()
        {
            return SessionOutcome::Disconnected;
        }
    }

    let mut last_snapshot = Instant::now();
    let mut send_snapshot_now = false;

    loop {
        // 1. Proses semua sinyal kontrol dari tray host / shutdown core.
        while let Ok(ctrl) = ctrl_rx.try_recv() {
            match ctrl {
                IpcControl::OpenOrFocusUi => {
                    if is_child_alive(child) {
                        // Izinkan proses UI mengangkat jendelanya sendiri ke depan layar.
                        unsafe {
                            let _ = AllowSetForegroundWindow(child.id());
                        }
                        if conn.send_with_buf(&CoreToUi::Focus, &mut frame_buf).is_err() {
                            return SessionOutcome::ReopenRequested(None);
                        }
                    } else {
                        return SessionOutcome::ReopenRequested(None);
                    }
                }
                IpcControl::OpenConnections(target) => {
                    if is_child_alive(child) {
                        unsafe {
                            let _ = AllowSetForegroundWindow(child.id());
                        }
                        // Pastikan snapshot terbaru sudah dikirim sebelum UI memilih koneksi.
                        let _ = send_snapshot(&conn, ctx, &mut snapshot, &mut frame_buf);
                        if conn
                            .send_with_buf(&CoreToUi::FocusConnection(target.clone()), &mut frame_buf)
                            .is_err()
                        {
                            return SessionOutcome::ReopenRequested(Some(target));
                        }
                    } else {
                        return SessionOutcome::ReopenRequested(Some(target));
                    }
                }
                IpcControl::ForwardAlerts(alerts) => {
                    for alert in alerts {
                        let msg = CoreToUi::Alert(AlertDto::from(alert));
                        if conn.send_with_buf(&msg, &mut frame_buf).is_err() {
                            return SessionOutcome::Disconnected;
                        }
                    }
                }
                IpcControl::Shutdown => {
                    let _ = conn.send_with_buf(&CoreToUi::Shutdown, &mut frame_buf);
                    // Beri waktu singkat agar UI membaca `Shutdown` dan menutup dirinya dengan bersih
                    // sebelum `conn` di-drop (`DisconnectNamedPipe`).
                    wait_or_kill_child(child, Duration::from_millis(1500));
                    return SessionOutcome::Shutdown;
                }
            }
        }

        // 2. Baca perintah dari UI (non-blocking setelah timeout singkat 50ms).
        match conn.recv_timeout(SESSION_POLL_INTERVAL) {
            Ok(Some(cmd)) => {
                if !handle_ui_command(cmd, &conn, ctx, &mut frame_buf, &mut send_snapshot_now) {
                    return SessionOutcome::Disconnected;
                }
                // Kuras perintah lain yang mungkin sudah antre agar responsif.
                while let Some(res) = conn.try_recv() {
                    match res {
                        Ok(more) => {
                            if !handle_ui_command(
                                more,
                                &conn,
                                ctx,
                                &mut frame_buf,
                                &mut send_snapshot_now,
                            ) {
                                return SessionOutcome::Disconnected;
                            }
                        }
                        Err(_) => return SessionOutcome::Disconnected,
                    }
                }
            }
            Ok(None) => {}
            Err(_) => return SessionOutcome::Disconnected,
        }

        // 3. Kirim snapshot berkala tiap 1 detik (atau segera setelah perintah ubah status).
        if send_snapshot_now || last_snapshot.elapsed() >= SNAPSHOT_INTERVAL {
            send_snapshot_now = false;
            last_snapshot = Instant::now();
            if maybe_send_whitelist(&conn, ctx, &mut sent_whitelist_version, &mut frame_buf).is_err() {
                return SessionOutcome::Disconnected;
            }
            if send_snapshot(&conn, ctx, &mut snapshot, &mut frame_buf).is_err() {
                return SessionOutcome::Disconnected;
            }
        }
    }
}

/// Eksekusi satu perintah UI. Mengembalikan `false` jika sesi harus ditutup (`Bye` atau pipe rusak).
fn handle_ui_command(
    cmd: UiToCore,
    conn: &ServerConnection,
    ctx: &IpcThreadContext,
    frame_buf: &mut Vec<u8>,
    send_snapshot_now: &mut bool,
) -> bool {
    match map_ui_command(cmd) {
        CoreAction::IgnoreUnexpectedHello => true,
        CoreAction::TrustProcess { path, signer } => {
            let _ = ctx.tx.send(ConnEvent::TrustProcess { path, signer });
            true
        }
        CoreAction::TrustDestination { host, port } => {
            let _ = ctx.tx.send(ConnEvent::TrustDestination { host, port });
            true
        }
        CoreAction::RemoveTrustProcess { path, signer } => {
            let _ = ctx.tx.send(ConnEvent::RemoveTrustProcess { path, signer });
            true
        }
        CoreAction::RemoveTrustDestination { host, port } => {
            let _ = ctx.tx.send(ConnEvent::RemoveTrustDestination { host, port });
            true
        }
        CoreAction::RemoveDefaultPublisher { publisher_id } => {
            let _ = ctx.tx.send(ConnEvent::RemoveDefaultPublisher { publisher_id });
            true
        }
        CoreAction::Quarantine { path } => {
            let _ = ctx.tx.send(ConnEvent::Quarantine { path });
            true
        }
        CoreAction::ReleaseQuarantine { path } => {
            let _ = ctx.tx.send(ConnEvent::ReleaseQuarantine { path });
            true
        }
        CoreAction::SetPaused(paused) => {
            ctx.paused.store(paused, Ordering::Relaxed);
            *send_snapshot_now = true;
            true
        }
        CoreAction::ClearConnections => {
            let _ = ctx.tx.send(ConnEvent::Clear);
            true
        }
        CoreAction::ApplyAndSaveSettings(mut new_settings) => {
            let was_autostart = ctx.settings.read().map(|s| s.start_with_windows).unwrap_or(false);
            if was_autostart != new_settings.start_with_windows {
                if let Err(err) = sync_autostart(new_settings.start_with_windows, &ctx.settings_path) {
                    // Report what is really set up, so the switch in Settings never lies.
                    new_settings.start_with_windows = was_autostart;
                    let _ = ctx.tx.send(ConnEvent::LogCapture {
                        event: "autostart_failed".into(),
                        message: format!("{err:#}"),
                    });
                }
            }
            if let Err(err) = save_settings(&ctx.settings_path, &new_settings) {
                let _ = ctx.tx.send(ConnEvent::LogCapture {
                    event: "settings_save_failed".into(),
                    message: format!("{err:#}"),
                });
            }
            if let Ok(mut guard) = ctx.settings.write() {
                *guard = new_settings.clone();
            }
            let _ = ctx.tx.send(ConnEvent::ApplySettings(new_settings.clone()));
            conn.send_with_buf(&CoreToUi::SettingsChanged(new_settings), frame_buf)
                .is_ok()
        }
        CoreAction::ReadLog { days, types, query } => {
            let safe_days = days.clamp(1, 365);
            let (entries, truncated) =
                read_log_capped(&ctx.logs_dir, safe_days, types.as_deref(), &query, MAX_LOG_RESULTS);
            conn.send_with_buf(&CoreToUi::LogResult { entries, truncated }, frame_buf)
                .is_ok()
        }
        CoreAction::SetWfpAudit(enable) => {
            if let Ok(mut wfp) = ctx.wfp.lock() {
                wfp.set_enabled(enable);
            }
            *send_snapshot_now = true;
            true
        }
        CoreAction::ResetLearnedState => {
            let _ = ctx.tx.send(ConnEvent::ResetLearnedState);
            *send_snapshot_now = true;
            true
        }
        CoreAction::DisconnectUi => false,
    }
}

/// Kirim `CoreToUi::WhitelistChanged` jika daftar whitelist berubah sejak terakhir dikirim ke UI.
fn maybe_send_whitelist(
    conn: &ServerConnection,
    ctx: &IpcThreadContext,
    last_sent_version: &mut u64,
    frame_buf: &mut Vec<u8>,
) -> Result<(), ()> {
    let payload = {
        let Ok(guard) = ctx.shared.read() else {
            return Ok(());
        };
        if guard.whitelist_version == *last_sent_version && *last_sent_version != 0 {
            return Ok(());
        }
        *last_sent_version = guard.whitelist_version.max(1);
        WhitelistDto {
            processes: guard.trusted_processes.clone(),
            destinations: guard.trusted_destinations.clone(),
            disabled_default_publishers: guard.disabled_default_publishers.clone(),
            quarantined: guard.quarantined.clone(),
        }
    };
    conn.send_with_buf(&CoreToUi::WhitelistChanged(payload), frame_buf)
        .map_err(|_| ())
}

/// Bangun `SnapshotDto` dari `SharedState` memakai buffer yang dipakai ulang, lalu kirim ke UI.
/// Lock `SharedState` dilepas sebelum I/O pipe agar aggregator tidak pernah tertahan.
fn send_snapshot(
    conn: &ServerConnection,
    ctx: &IpcThreadContext,
    snapshot: &mut SnapshotDto,
    frame_buf: &mut Vec<u8>,
) -> Result<(), ()> {
    let paused = ctx.paused.load(Ordering::Relaxed);
    {
        let Ok(guard) = ctx.shared.read() else {
            return Ok(());
        };
        snapshot.fill_from_shared_state(&guard, ctx.core_start, paused);
    }
    snapshot.core_ram_bytes = current_process_ram_bytes();

    // Pindahkan `SnapshotDto` sementara ke enum `CoreToUi::Snapshot` tanpa clone, lalu ambil balik
    // kapasitas `Vec`-nya setelah pengiriman selesai.
    let owned = std::mem::take(snapshot);
    let msg = CoreToUi::Snapshot(owned);
    let send_res = conn.send_with_buf(&msg, frame_buf);
    if let CoreToUi::Snapshot(returned) = msg {
        *snapshot = returned;
    }

    send_res.map_err(|_| ())
}

fn current_process_ram_bytes() -> u64 {
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    unsafe {
        if GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .is_ok()
        {
            return pmc.WorkingSetSize as u64;
        }
    }
    0
}

fn is_child_alive(child: &mut Child) -> bool {
    matches!(child.try_wait(), Ok(None))
}

fn wait_or_kill_child(child: &mut Child, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => return,
        }
    }
    terminate_and_reap(child);
}

fn reap_ui_child(child: &mut Child) {
    // Jika UI keluar normal (mengirim `Bye` atau ditutup), beri kesempatan singkat agar exit bersih.
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => return,
        }
    }
}

fn terminate_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::{map_ui_command, CoreAction};
    use crate::config::{LanguageSetting, SettingsConfig, ThemeSetting};
    use crate::ipc::protocol::{SnapshotDto, UiToCore, VERSION};
    use crate::aggregator::SharedState;
    use crate::logger::LogEventType;
    use crate::model::{ConnSource, Connection, ConnectionKey, Direction, Proto, Verdict};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant, UNIX_EPOCH};

    #[test]
    fn maps_every_ui_command_to_expected_core_action() {
        assert_eq!(
            map_ui_command(UiToCore::Hello { version: VERSION }),
            CoreAction::IgnoreUnexpectedHello
        );
        assert_eq!(
            map_ui_command(UiToCore::TrustProcess {
                path: r"C:\App\tool.exe".to_string(),
                signer: "Vendor".to_string(),
            }),
            CoreAction::TrustProcess {
                path: r"C:\App\tool.exe".to_string(),
                signer: "Vendor".to_string(),
            }
        );
        assert_eq!(
            map_ui_command(UiToCore::TrustDestination {
                host: "example.com".to_string(),
                port: Some(443),
            }),
            CoreAction::TrustDestination {
                host: "example.com".to_string(),
                port: Some(443),
            }
        );
        assert_eq!(
            map_ui_command(UiToCore::RemoveTrustProcess {
                path: r"C:\App\tool.exe".to_string(),
                signer: "Vendor".to_string(),
            }),
            CoreAction::RemoveTrustProcess {
                path: r"C:\App\tool.exe".to_string(),
                signer: "Vendor".to_string(),
            }
        );
        assert_eq!(
            map_ui_command(UiToCore::RemoveTrustDestination {
                host: "example.com".to_string(),
                port: Some(443),
            }),
            CoreAction::RemoveTrustDestination {
                host: "example.com".to_string(),
                port: Some(443),
            }
        );
        assert_eq!(
            map_ui_command(UiToCore::RemoveDefaultPublisher {
                publisher_id: "Google LLC".to_string(),
            }),
            CoreAction::RemoveDefaultPublisher {
                publisher_id: "Google LLC".to_string(),
            }
        );
        assert_eq!(
            map_ui_command(UiToCore::ResetLearnedState),
            CoreAction::ResetLearnedState
        );
        assert_eq!(map_ui_command(UiToCore::Pause(true)), CoreAction::SetPaused(true));
        assert_eq!(map_ui_command(UiToCore::Clear), CoreAction::ClearConnections);
        assert_eq!(
            map_ui_command(UiToCore::SetWfpAudit(true)),
            CoreAction::SetWfpAudit(true)
        );
        assert_eq!(
            map_ui_command(UiToCore::SetWfpAudit(false)),
            CoreAction::SetWfpAudit(false)
        );
        assert_eq!(map_ui_command(UiToCore::Bye), CoreAction::DisconnectUi);

        let mut settings = SettingsConfig::default();
        settings.language = LanguageSetting::Id;
        settings.theme = ThemeSetting::Dark;
        assert_eq!(
            map_ui_command(UiToCore::SetSettings(settings.clone())),
            CoreAction::ApplyAndSaveSettings(settings)
        );

        assert_eq!(
            map_ui_command(UiToCore::ReadLog {
                days: 7,
                types: Some(vec![LogEventType::Alert]),
                query: "curl".to_string(),
            }),
            CoreAction::ReadLog {
                days: 7,
                types: Some(vec![LogEventType::Alert]),
                query: "curl".to_string(),
            }
        );
    }

    #[test]
    fn snapshot_from_shared_state_copies_fields_and_shrinks_after_clear() {
        let start = Instant::now();
        let mut shared = SharedState::default();
        shared.events_processed = 420;
        shared.events_per_sec = 35;
        shared.events_lost = 2;
        shared.buffers_lost = 1;
        shared.snapshot_only_count = 3;
        shared.wfp_active = true;

        for i in 0..600u32 {
            shared.connections.push(Connection {
                key: ConnectionKey {
                    pid: 1000 + i,
                    proto: Proto::Tcp,
                    local_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    local_port: 50000 + (i as u16),
                    remote_addr: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
                    remote_port: 443,
                },
                process_name: "demo.exe".to_string(),
                process_path: Some(r"C:\demo.exe".to_string()),
                parent_name: None,
                service_name: None,
                signer: "Test".to_string(),
                domain: Some("example.com".to_string()),
                direction: Direction::Outbound,
                source: ConnSource::Etw,
                bytes_sent: 100,
                bytes_recv: 200,
                packets_sent: 1,
                packets_recv: 2,
                first_seen_sys: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                first_seen: start + Duration::from_millis(50),
                last_seen: start + Duration::from_millis(250),
                closed: false,
                is_new_destination: false,
                verdict: Verdict::App,
                score: 10,
                reasons: vec![(crate::strings::Reason::simple(crate::strings::ReasonKey::NormalApp), 0)],
            });
        }

        let mut snap = SnapshotDto::from_shared_state(&shared, start, true);
        assert_eq!(snap.connections.len(), 600);
        assert_eq!(snap.events_processed, 420);
        assert_eq!(snap.events_per_sec, 35);
        assert_eq!(snap.events_lost, 2);
        assert_eq!(snap.buffers_lost, 1);
        assert_eq!(snap.snapshot_only_count, 3);
        assert!(snap.wfp_active);
        assert!(snap.paused);
        assert_eq!(snap.connections[0].first_seen_ms, 50);
        assert_eq!(snap.connections[0].last_seen_ms, 250);

        // Setelah Clear, kapasitas Vec koneksi harus menyusut agar tidak menahan memori berlebih.
        shared.connections.clear();
        snap.fill_from_shared_state(&shared, start, false);
        assert!(snap.connections.is_empty());
        assert!(!snap.paused);
        assert!(snap.connections.capacity() <= 128);
    }

    #[test]
    fn handle_ui_command_executes_actions_over_local_pipe() {
        use super::{handle_ui_command, IpcThreadContext, WfpController};
        use crate::config::load_settings;
        use crate::ipc::pipe::{connect, PipeSecurity, PipeServer};
        use crate::ipc::protocol::CoreToUi;
        use crate::logger::{JsonlLogger, LogEntry};
        use crate::model::ConnEvent;
        use crossbeam_channel::unbounded;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, RwLock};
        use std::thread;
        use std::time::SystemTime;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("netwatch_s1_ipc_test_{}", nanos));
        let logs_dir = temp_dir.join("logs");
        std::fs::create_dir_all(&logs_dir).unwrap();
        let settings_path = temp_dir.join("settings.toml");
        let wfp_prev_path = temp_dir.join("wfp_prev.txt");

        // Tulis satu entry log supaya ReadLog bisa diverifikasi.
        let mut logger = JsonlLogger::new(logs_dir.clone(), 7);
        logger.write_entry(&LogEntry {
            ts: "2026-12-14T10:00:00+07:00".to_string(),
            entry_type: LogEventType::Alert,
            event: "new".to_string(),
            verdict: Some("SUS".to_string()),
            score: Some(80),
            direction: Some("OUT".to_string()),
            proto: Some("TCP".to_string()),
            pid: Some(42),
            process: Some("testproc.exe".to_string()),
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: Some("198.51.100.1:4444".to_string()),
            domain: None,
            source: Some("etw".to_string()),
            reasons: vec!["Suspicious port".to_string()],
            message: None,
        });
        logger.flush();

        let pipe_name = format!(r"\\.\pipe\netwatch-s1-test-{}-{}", std::process::id(), nanos);
        let server = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser).unwrap();
        let my_pid = std::process::id();

        let (tx, rx) = unbounded::<ConnEvent>();
        let shared = Arc::new(RwLock::new(SharedState::default()));
        let paused = Arc::new(AtomicBool::new(false));
        let wfp = Arc::new(Mutex::new(WfpController::new(
            None,
            wfp_prev_path,
            tx.clone(),
            Arc::clone(&shared),
        )));
        let settings = Arc::new(RwLock::new(SettingsConfig::default()));

        let ctx = IpcThreadContext {
            shared: Arc::clone(&shared),
            tx,
            paused: Arc::clone(&paused),
            wfp,
            settings: Arc::clone(&settings),
            settings_path: settings_path.clone(),
            logs_dir: logs_dir.clone(),
            core_start: Instant::now(),
        };

        let server_thread = thread::spawn(move || {
            let conn = server
                .accept_one_timeout(my_pid, Duration::from_secs(3))
                .expect("accept client");
            let mut frame_buf = Vec::new();
            let mut send_snapshot_now = false;
            loop {
                let cmd = conn
                    .recv_timeout(Duration::from_secs(2))
                    .expect("recv cmd")
                    .expect("cmd present");
                if !handle_ui_command(cmd, &conn, &ctx, &mut frame_buf, &mut send_snapshot_now) {
                    break;
                }
            }
            send_snapshot_now
        });

        let client = connect(&pipe_name, Duration::from_secs(2)).expect("connect");

        client
            .send(&UiToCore::TrustProcess {
                path: r"C:\Tools\ok.exe".to_string(),
                signer: "Vendor".to_string(),
            })
            .unwrap();
        client
            .send(&UiToCore::TrustDestination {
                host: "api.example.com".to_string(),
                port: Some(443),
            })
            .unwrap();
        client.send(&UiToCore::Pause(true)).unwrap();
        client.send(&UiToCore::Clear).unwrap();

        let mut new_settings = SettingsConfig::default();
        new_settings.theme = ThemeSetting::Dark;
        new_settings.suspicious_threshold = 70;
        client
            .send(&UiToCore::SetSettings(new_settings.clone()))
            .unwrap();
        let reply1 = client.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        assert_eq!(reply1, CoreToUi::SettingsChanged(new_settings.clone()));

        client
            .send(&UiToCore::ReadLog {
                days: 1,
                types: Some(vec![LogEventType::Alert]),
                query: "testproc".to_string(),
            })
            .unwrap();
        let reply2 = client.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        match reply2 {
            CoreToUi::LogResult { entries, truncated } => {
                assert_eq!(entries.len(), 1);
                assert!(!truncated);
                assert_eq!(entries[0].process.as_deref(), Some("testproc.exe"));
            }
            other => panic!("expected LogResult, got {:?}", other),
        }

        client.send(&UiToCore::Bye).unwrap();
        drop(client);

        let triggered_snapshot = server_thread.join().unwrap();
        assert!(triggered_snapshot, "Pause(true) should trigger immediate snapshot");
        assert!(paused.load(Ordering::Relaxed));
        assert_eq!(load_settings(&settings_path), new_settings);

        let events: Vec<ConnEvent> = rx.try_iter().collect();
        assert_eq!(events.len(), 4);
        assert!(matches!(&events[0], ConnEvent::TrustProcess { path, signer } if path == r"C:\Tools\ok.exe" && signer == "Vendor"));
        assert!(matches!(&events[1], ConnEvent::TrustDestination { host, port } if host == "api.example.com" && *port == Some(443)));
        assert!(matches!(&events[2], ConnEvent::Clear));
        assert!(matches!(&events[3], ConnEvent::ApplySettings(s) if s.suspicious_threshold == 70));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}

/// Register or remove the logon task. Callers log a failure and show the switch as off;
/// monitoring goes on.
pub fn sync_autostart(enable: bool, settings_path: &std::path::Path) -> anyhow::Result<()> {
    let scratch = settings_path.parent().unwrap_or(std::path::Path::new("."));
    let exe = std::env::current_exe()?;
    crate::autostart::set_enabled(enable, &exe, scratch)
}
