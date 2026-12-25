//! Orkestrasi proses **core** (`netwatch.exe` tanpa `--ui`, berjalan elevated).
//!
//! Proses core menjaga RAM tetap kecil (~15 MB): tidak membuat jendela UI utama, tidak memakai
//! ListView, dan tidak pernah menyentuh Direct2D/D3D. Ia menjalankan:
//! - single-instance guard (`Global\NetWatchSingleInstance`),
//! - capture ETW + snapshot rekonsiliasi + WFP audit (opsional),
//! - thread aggregator + logger JSONL,
//! - named pipe server (`PipeServer::bind_production()`),
//! - tray icon + menu + notifikasi balloon melalui `tray_host`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::Result;
use crossbeam_channel::unbounded;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONQUESTION, MB_YESNO};

use crate::aggregator::{run_aggregator, SharedState};
use crate::capture::etw::{query_etw_stats, start_etw};
use crate::capture::snapshot::take_snapshot;
use crate::capture::wfp::{
    enable_wfp_audit, query_wfp_audit_state, start_wfp_subscription, AuditPolState,
};
use crate::classify::Classifier;
use crate::cli::should_open_dashboard_on_start;
use crate::config::{load_rules, load_settings, load_whitelist, AppPaths, SettingsConfig};
use crate::core_ipc::{spawn_ipc_thread, IpcControl, IpcThreadContext, WfpController};
use crate::ipc::pipe::PipeServer;
use crate::ipc::protocol::init_process_epoch;
use crate::logger::{load_state, JsonlLogger};
use crate::model::ConnEvent;
use crate::strings::{StrKey, t};
use crate::tray_host::{
    existing_core_window_present, notify_existing_core_instance, run_tray_host, TrayHostContext,
};
use crate::win_toast::set_process_aumid;

/// Coba ambil single-instance mutex `Global\NetWatchSingleInstance`.
///
/// Mengembalikan:
/// - `Ok(Some(handle))` jika belum ada proses core berjalan (proses ini menjadi core aktif).
/// - `Ok(None)` jika core sudah berjalan; bila bukan `--autostart`, proses ini mengirim pesan
///   terdaftar ke jendela tray core agar dashboard dibuka/difokuskan lalu keluar bersih.
fn try_acquire_single_instance(autostart: bool) -> Result<Option<HANDLE>> {
    match unsafe {
        CreateMutexW(
            None,
            false,
            windows::core::w!("Global\\NetWatchSingleInstance"),
        )
    } {
        Ok(handle) => {
            if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
                if !autostart {
                    notify_existing_core_instance();
                }
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Ok(None);
            }
            Ok(Some(handle))
        }
        Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => {
            // Saat proses core berjalan elevated (High integrity) dan peluncuran kedua dijalankan
            // non-elevated (Medium integrity), `CreateMutexW` pada mutex `Global\` milik core akan
            // gagal dengan `ERROR_ACCESS_DENIED` alih-alih `ERROR_ALREADY_EXISTS`.
            // Cari jendela tray core lalu kirim pesan terdaftar (diizinkan lewat UIPI).
            if autostart {
                if existing_core_window_present() {
                    return Ok(None);
                }
            } else if notify_existing_core_instance() {
                return Ok(None);
            }
            Err(err.into())
        }
        Err(err) => Err(err.into()),
    }
}

fn ask_wfp_audit(settings: &RwLock<SettingsConfig>) -> bool {
    let lang = settings.read().map(|s| s.language).unwrap_or_default();
    let body = HSTRING::from(t(lang, StrKey::WfpDialogBody));
    let title = HSTRING::from(t(lang, StrKey::WfpDialogTitle));
    let answer = unsafe {
        MessageBoxW(
            None,
            PCWSTR(body.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_YESNO | MB_ICONQUESTION,
        )
    };
    answer == IDYES
}

/// Titik masuk utama untuk proses **core** NetWatch.
///
/// Jika `autostart` bernilai `true` (`--autostart`), core selalu mulai diam di tray tanpa
/// membuka jendela dashboard meskipun `settings.open_dashboard_on_start` aktif.
pub fn run_core_process(autostart: bool) -> Result<()> {
    // 1. Single-instance guard memakai named mutex.
    let Some(mutex_handle) = try_acquire_single_instance(autostart)? else {
        return Ok(());
    };

    let core_start = Instant::now();
    init_process_epoch(core_start);

    // Bind explicit AppUserModelID early (pure shell32 call, zero WinRT/Direct2D loaded) so
    // Windows links native WinRT toasts with our HKCU registration without a Start Menu shortcut.
    set_process_aumid();

    // 2. Muat konfigurasi, aturan, whitelist, dan state tersimpan.
    let paths = AppPaths::init()?;
    let settings = load_settings(&paths.settings_path);
    let open_dashboard_on_start = settings.open_dashboard_on_start;
    let mut rules = load_rules(&paths.rules_path);
    rules.suspicious_threshold = settings.suspicious_threshold;
    rules.unusual_threshold = settings.unusual_threshold;
    rules.flag_new_destination = settings.flag_new_destination;
    rules.log_retention_days = settings.log_retention_days;
    let whitelist = load_whitelist(&paths.whitelist_path);
    let state = load_state(&paths.state_path);

    let classifier = Classifier::new(rules.clone(), whitelist, state);
    let logger = JsonlLogger::new(paths.logs_dir.clone(), rules.log_retention_days);

    // 3. Bind named pipe server sekali di awal (DACL hanya SYSTEM + Administrators).
    let pipe_server = PipeServer::bind_production()?;

    // Channel tak-terbatas agar callback ETW tidak pernah memblok.
    let (tx, rx) = unbounded::<ConnEvent>();
    let shared = Arc::new(RwLock::new(SharedState::default()));
    let running = Arc::new(AtomicBool::new(true));
    let paused = Arc::new(AtomicBool::new(false));
    let start_with_windows = settings.start_with_windows;
    let shared_settings = Arc::new(RwLock::new(settings));
    for message in crate::winutil::take_notes() {
        let _ = tx.send(ConnEvent::LogCapture { event: "startup_warning".into(), message });
    }
    if start_with_windows {
        // Re-register every start so the task follows the exe if it was moved or updated.
        let (path, tx, settings) = (paths.settings_path.clone(), tx.clone(), Arc::clone(&shared_settings));
        std::thread::spawn(move || {
            if let Err(err) = crate::core_ipc::sync_autostart(true, &path) {
                if let Ok(mut s) = settings.write() {
                    s.start_with_windows = false;
                    let _ = crate::config::save_settings(&path, &s);
                }
                let _ = tx.send(ConnEvent::LogCapture {
                    event: "autostart_failed".into(),
                    message: format!("{err:#}"),
                });
            }
        });
    }

    // 4. Cek WFP audit (untuk ICMP & raw socket). Kalau belum aktif, tanya user lewat dialog.
    let wfp_prev_path = paths.data_dir.join("wfp_audit_prev.txt");
    let mut audit_state = query_wfp_audit_state();
    if matches!(audit_state, AuditPolState::Disabled | AuditPolState::Partial) {
        // The saved state means the user agreed before. At login never wait for an answer: capture
        // starts without WFP, and it can be turned on from the tray or Settings.
        let agreed = wfp_prev_path.exists() || (!autostart && ask_wfp_audit(&shared_settings));
        if agreed {
            match enable_wfp_audit(&wfp_prev_path) {
                Ok(()) => audit_state = AuditPolState::BothEnabled,
                Err(err) => {
                    let _ = tx.send(ConnEvent::LogCapture {
                        event: "wfp_audit_failed".into(),
                        message: format!("{err:#}"),
                    });
                }
            }
        }
    }

    let wfp_sub = if audit_state == AuditPolState::BothEnabled {
        match start_wfp_subscription(tx.clone()) {
            Ok(sub) => {
                if let Ok(mut g) = shared.write() {
                    g.wfp_active = true;
                }
                Some(sub)
            }
            Err(e) => {
                let _ = tx.send(ConnEvent::LogCapture {
                    event: "wfp_subscribe_failed".into(),
                    message: format!("{e:#}"),
                });
                None
            }
        }
    } else {
        None
    };

    let wfp = Arc::new(Mutex::new(WfpController::new(
        wfp_sub,
        wfp_prev_path,
        tx.clone(),
        Arc::clone(&shared),
    )));

    // 5. Ambil snapshot awal sebelum ETW mulai agar koneksi yang sudah ada ikut tercatat.
    if let Ok(initial) = take_snapshot() {
        let _ = tx.send(ConnEvent::Snapshot {
            entries: initial,
            is_initial: true,
        });
    }

    // 6. Jalankan thread aggregator.
    let shared_agg = Arc::clone(&shared);
    let state_path = paths.state_path.clone();
    let whitelist_path = paths.whitelist_path.clone();
    let paused_agg = Arc::clone(&paused);
    let agg_handle = std::thread::Builder::new()
        .name("aggregator".to_string())
        .spawn(move || {
            run_aggregator(
                rx,
                shared_agg,
                classifier,
                logger,
                state_path,
                whitelist_path,
                paused_agg,
            );
        })?;

    // Hash-check provider and other runtime settings reach the aggregator the same way a UI change does.
    if let Ok(s) = shared_settings.read() {
        let _ = tx.send(ConnEvent::ApplySettings(s.clone()));
    }

    // 7. Jalankan ETW session.
    let trace = start_etw(tx.clone())?;

    // 8. Jalankan thread rekonsiliasi snapshot + query ETW stats tiap 5 detik.
    let tx_snap = tx.clone();
    let shared_stats = Arc::clone(&shared);
    let running_snap = Arc::clone(&running);
    let snap_handle = std::thread::Builder::new()
        .name("reconciler".to_string())
        .spawn(move || {
            while running_snap.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(5));
                if !running_snap.load(Ordering::Relaxed) {
                    break;
                }

                if let Ok(entries) = take_snapshot() {
                    let _ = tx_snap.send(ConnEvent::Snapshot {
                        entries,
                        is_initial: false,
                    });
                }

                if let Ok(stats) = query_etw_stats() {
                    if let Ok(mut guard) = shared_stats.write() {
                        guard.events_lost = stats.events_lost;
                        guard.buffers_lost = stats.buffers_lost;
                    }
                }
            }
        })?;

    // 9. Jalankan thread IPC yang melayani proses UI saat user membuka jendela.
    let ipc_runtime = spawn_ipc_thread(
        pipe_server,
        IpcThreadContext {
            shared: Arc::clone(&shared),
            tx: tx.clone(),
            paused: Arc::clone(&paused),
            wfp: Arc::clone(&wfp),
            settings: Arc::clone(&shared_settings),
            settings_path: paths.settings_path,
            logs_dir: paths.logs_dir.clone(),
            core_start,
        },
    )?;

    // Saat user menjalankan `netwatch.exe` manual (bukan `--autostart`) dan opsi
    // `open_dashboard_on_start` aktif, langsung buka dashboard lewat jalur yang sama dengan "Open" tray.
    if should_open_dashboard_on_start(autostart, open_dashboard_on_start) {
        let _ = ipc_runtime.ctrl_tx.send(IpcControl::OpenOrFocusUi);
    }

    // 10. Jalankan tray host (jendela tersembunyi) di main thread sampai user klik Keluar.
    let tray_res = run_tray_host(TrayHostContext {
        shared: Arc::clone(&shared),
        paused: Arc::clone(&paused),
        wfp: Arc::clone(&wfp),
        settings: Arc::clone(&shared_settings),
        data_dir: paths.data_dir,
        logs_dir: paths.logs_dir,
        ipc_tx: ipc_runtime.ctrl_tx.clone(),
        agg_tx: tx.clone(),
    });

    // 11. Penutupan bersih: tutup UI (jika terbuka), hentikan ETW/capture, simpan state,
    //     dan kembalikan audit policy WFP ke kondisi awal.
    ipc_runtime.shutdown();
    running.store(false, Ordering::Relaxed);
    let _ = trace.stop();
    drop(tx);

    if let Ok(mut wfp_guard) = wfp.lock() {
        wfp_guard.shutdown_revert();
    }
    // WfpController holds a Sender clone; the aggregator only exits once every Sender is gone,
    // so drop it before joining or the join waits forever (tray Exit left the process alive).
    drop(wfp);

    let _ = agg_handle.join();
    let _ = snap_handle.join();

    unsafe {
        let _ = CloseHandle(mutex_handle);
    }

    tray_res
}
