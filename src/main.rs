#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::Result;
use crossbeam_channel::unbounded;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, LPARAM, WPARAM};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, IDYES, MB_ICONQUESTION, MB_YESNO,
};

use netwatch::aggregator::{run_aggregator, SharedState};
use netwatch::capture::etw::{query_etw_stats, start_etw};
use netwatch::capture::snapshot::take_snapshot;
use netwatch::capture::wfp::{
    enable_wfp_audit, query_wfp_audit_state, start_wfp_subscription, AuditPolState,
};
use netwatch::classify::Classifier;
use netwatch::config::{load_rules, load_settings, load_whitelist, AppPaths};
use netwatch::logger::{load_state, JsonlLogger};
use netwatch::model::ConnEvent;
use netwatch::ui::window::{run_gui, UiContext, WINDOW_CLASS_NAME, WM_RESTORE_INSTANCE};

fn main() -> Result<()> {
    // Single-instance guard memakai named mutex
    let mutex_handle = unsafe {
        CreateMutexW(
            None,
            false,
            windows::core::w!("Global\\NetWatchSingleInstance"),
        )?
    };
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        let class_wide: Vec<u16> = WINDOW_CLASS_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        if let Ok(existing) = unsafe { FindWindowW(PCWSTR(class_wide.as_ptr()), None) } {
            if !existing.is_invalid() {
                unsafe {
                    let _ = PostMessageW(Some(existing), WM_RESTORE_INSTANCE, WPARAM(0), LPARAM(0));
                }
            }
        }
        unsafe {
            let _ = CloseHandle(mutex_handle);
        }
        return Ok(());
    }

    let paths = AppPaths::init()?;
    let settings = load_settings(&paths.settings_path);
    let mut rules = load_rules(&paths.rules_path);
    rules.suspicious_threshold = settings.suspicious_threshold;
    rules.unusual_threshold = settings.unusual_threshold;
    rules.flag_new_destination = settings.flag_new_destination;
    rules.log_retention_days = settings.log_retention_days;
    let whitelist = load_whitelist(&paths.whitelist_path);
    let state = load_state(&paths.state_path);

    let classifier = Classifier::new(rules.clone(), whitelist, state);
    let logger = JsonlLogger::new(paths.logs_dir.clone(), rules.log_retention_days);

    // Channel tak-terbatas agar callback ETW tidak pernah memblok.
    let (tx, rx) = unbounded::<ConnEvent>();
    let shared = Arc::new(RwLock::new(SharedState::default()));
    let running = Arc::new(AtomicBool::new(true));
    let paused = Arc::new(AtomicBool::new(false));

    // Cek WFP audit (untuk ICMP & raw socket). Kalau belum aktif, tanya user lewat dialog.
    let wfp_prev_path = paths.data_dir.join("wfp_audit_prev.txt");
    let mut audit_state = query_wfp_audit_state();
    if matches!(audit_state, AuditPolState::Disabled | AuditPolState::Partial) {
        let answer = unsafe {
            MessageBoxW(
                None,
                windows::core::w!(
                    "WFP Audit ('Filtering Platform Connection') belum aktif.\n\n\
                     Aktifkan sekarang agar ICMP (ping) & raw socket ikut terpantau?\n\
                     (Catatan: Security log Windows akan lebih cepat terisi. Bisa dimatikan lagi kapan saja dari menu tray.)"
                ),
                windows::core::w!("NetWatch — Izin WFP Audit"),
                MB_YESNO | MB_ICONQUESTION,
            )
        };
        if answer == IDYES && enable_wfp_audit(&wfp_prev_path).is_ok() {
            audit_state = AuditPolState::BothEnabled;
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
                eprintln!("Gagal subscribe WFP Security log: {}", e);
                None
            }
        }
    } else {
        None
    };

    // 1. Ambil snapshot awal sebelum ETW mulai, supaya koneksi yang sudah ada ikut tercatat.
    if let Ok(initial) = take_snapshot() {
        let _ = tx.send(ConnEvent::Snapshot {
            entries: initial,
            is_initial: true,
        });
    }

    // 2. Jalankan thread aggregator.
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

    // 3. Jalankan ETW session.
    let trace = start_etw(tx.clone())?;

    // 4. Jalankan thread rekonsiliasi snapshot + query ETW stats tiap 5 detik.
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

    // 5. Jalankan GUI Win32 di main thread (blocking sampai user klik Keluar dari tray).
    let ui_ctx = UiContext {
        shared,
        tx: tx.clone(),
        paused,
        logs_dir: paths.logs_dir,
        theme_path: paths.data_dir.join("theme.txt"),
        wfp_prev_path,
        wfp_sub,
        settings_path: paths.settings_path,
    };
    let gui_res = run_gui(ui_ctx);

    running.store(false, Ordering::Relaxed);
    let _ = trace.stop();
    drop(tx);

    let _ = agg_handle.join();
    let _ = snap_handle.join();
    unsafe {
        let _ = CloseHandle(mutex_handle);
    }

    gui_res
}
