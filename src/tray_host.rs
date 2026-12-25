//! Host jendela tersembunyi di proses **core** untuk system tray & single-instance.
//!
//! Kenapa memakai jendela tersembunyi normal (tanpa `WS_VISIBLE`, tidak pernah dipanggil `ShowWindow`)
//! alih-alih `HWND_MESSAGE`?
//! - `FindWindowW` langsung menemukan jendela ini saat `netwatch.exe` dijalankan kedua kalinya
//!   (`FindWindowW` tidak mencari message-only window).
//! - `SetForegroundWindow` sebelum `TrackPopupMenu` bekerja rapi untuk menutup popup menu tray
//!   saat user klik di luar menu.
//! - Tidak membuat ListView, kontrol anak, font, brush, atau objek Direct2D apa pun sehingga
//!   RAM proses core tetap sangat kecil (~15 MB).

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Instant;

use chrono::{Local, Timelike};
use crossbeam_channel::Sender;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW,
    DestroyWindow, DispatchMessageW, FindWindowW, GetMessageW, GetWindowLongPtrW, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetTimer, SetWindowLongPtrW,
    TranslateMessage, ASFW_ANY, CREATESTRUCTW, GWLP_USERDATA, MSG, MSGFLT_ALLOW, SW_SHOW,
    WM_COMMAND, WM_CREATE, WM_DESTROY, WM_ENDSESSION, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};

use crate::aggregator::SharedState;
use crate::config::{LanguageSetting, NotificationSettings, SettingsConfig, ThemeSetting};
use crate::core_ipc::{IpcControl, WfpController};
use crate::model::{ConnEvent, Connection, ConnectionKey, Verdict};
use crate::notify::{NotificationScheduler, NotifyKind, ToastAction, format_toast};
use crate::ui::theme::{self, ThemeMode};
use crate::ui::tray::{
    TrayManager, TrayStatus, IDM_TRAY_EXIT, IDM_TRAY_LOGS, IDM_TRAY_OPEN, IDM_TRAY_PAUSE,
    IDM_TRAY_WFP, NIN_BALLOONUSERCLICK, WM_TRAYICON,
};
use crate::win_toast::{APP_USER_MODEL_ID, ToastBackend, WinToastSender};

/// Nama kelas jendela tersembunyi milik proses core (berbeda dari jendela UI).
pub const CORE_HOST_CLASS_NAME: &str = "NetWatchCoreHost";
/// Nama pesan jendela terdaftar lintas-proses untuk meminta core membuka/memfokuskan dashboard.
///
/// Memakai `RegisterWindowMessageW` (rentang sistem `0xC000..=0xFFFF`, bukan `WM_APP + N`)
/// agar ID pesan dijamin unik secara global di sesi Windows dan tidak bentrok dengan aplikasi lain.
pub const OPEN_DASHBOARD_MSG_NAME: &str = "NetWatch.OpenOrFocusDashboard";

const IDT_TRAY_TICK: usize = 1;

/// Konteks yang dibutuhkan jendela host tray di proses core.
pub struct TrayHostContext {
    pub shared: Arc<RwLock<SharedState>>,
    pub paused: Arc<AtomicBool>,
    pub wfp: Arc<Mutex<WfpController>>,
    pub settings: Arc<RwLock<SettingsConfig>>,
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub ipc_tx: Sender<IpcControl>,
    pub agg_tx: Sender<ConnEvent>,
}

struct TrayHostState {
    ctx: TrayHostContext,
    tray: Option<TrayManager>,
    toast: WinToastSender,
    scheduler: NotificationScheduler,
    last_events_lost: u32,
    last_toast_conn: Option<ConnectionKey>,
    open_msg: u32,
}

/// Daftarkan (atau ambil dari cache) ID pesan Win32 untuk membuka/memfokuskan dashboard.
/// Mengembalikan `0` hanya jika Windows gagal mendaftarkan pesan.
pub fn open_dashboard_message_id() -> u32 {
    static MSG_ID: OnceLock<u32> = OnceLock::new();
    *MSG_ID.get_or_init(|| unsafe {
        RegisterWindowMessageW(w!("NetWatch.OpenOrFocusDashboard"))
    })
}

/// Izinkan pesan terdaftar `msg_id` melewati UIPI (User Interface Privilege Isolation)
/// khusus pada jendela `hwnd`.
///
/// Kenapa perlu? Proses core berjalan elevated (High integrity), sedangkan peluncuran
/// kedua `netwatch.exe` bisa saja berasal dari proses non-elevated (Medium integrity).
/// Secara default UIPI memblokir `PostMessageW` dari integritas lebih rendah ke jendela
/// elevated. Dengan `ChangeWindowMessageFilterEx(..., MSGFLT_ALLOW, None)` pada jendela
/// tray ini, **hanya** satu pesan terdaftar `NetWatch.OpenOrFocusDashboard` yang diizinkan;
/// pesan sensitif lain (`WM_COMMAND`, `WM_CLOSE`, `WM_DESTROY`, dll.) tetap diblokir UIPI.
pub(crate) fn allow_open_dashboard_message(hwnd: HWND, msg_id: u32) -> bool {
    if msg_id == 0 {
        return false;
    }
    unsafe { ChangeWindowMessageFilterEx(hwnd, msg_id, MSGFLT_ALLOW, None).is_ok() }
}

fn find_window_by_class(class_name: &str) -> Option<HWND> {
    let class_wide: Vec<u16> = class_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hwnd = unsafe { FindWindowW(PCWSTR(class_wide.as_ptr()), None) }.ok()?;
    if hwnd.is_invalid() {
        None
    } else {
        Some(hwnd)
    }
}

/// Cek apakah jendela tersembunyi milik proses core saat ini sudah ada di sesi ini.
pub fn existing_core_window_present() -> bool {
    find_window_by_class(CORE_HOST_CLASS_NAME).is_some()
}

fn notify_window_by_class(class_name: &str, msg_id: u32) -> bool {
    if msg_id == 0 {
        return false;
    }
    let Some(existing) = find_window_by_class(class_name) else {
        return false;
    };
    unsafe {
        // Instance baru ini baru saja dijalankan user sehingga memegang izin foreground;
        // serahkan izin itu ke core & proses UI agar jendela UI bisa tampil di depan layar.
        let _ = AllowSetForegroundWindow(ASFW_ANY);
        PostMessageW(Some(existing), msg_id, WPARAM(0), LPARAM(0)).is_ok()
    }
}

/// Kirim pesan terdaftar `NetWatch.OpenOrFocusDashboard` ke proses core yang sudah berjalan
/// agar membuka (atau memfokuskan) dashboard. Mengembalikan `true` bila terkirim.
pub fn notify_existing_core_instance() -> bool {
    notify_window_by_class(CORE_HOST_CLASS_NAME, open_dashboard_message_id())
}

/// Tentukan warna status ikon tray dari daftar koneksi tanpa menyalin seluruh `Vec`.
pub fn compute_tray_status(connections: &[Connection]) -> TrayStatus {
    let mut has_unusual = false;
    for c in connections {
        match c.verdict {
            Verdict::Suspicious => return TrayStatus::Red,
            Verdict::Unusual => has_unusual = true,
            _ => {}
        }
    }
    if has_unusual {
        TrayStatus::Yellow
    } else {
        TrayStatus::Green
    }
}

/// Jalankan message loop tray host di main thread proses core hingga user memilih Keluar.
pub fn run_tray_host(ctx: TrayHostContext) -> anyhow::Result<()> {
    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let class_wide: Vec<u16> = CORE_HOST_CLASS_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let wc = WNDCLASSW {
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: hinstance,
            lpszClassName: PCWSTR(class_wide.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let toast = WinToastSender::new_lazy(
            ctx.data_dir.clone(),
            ctx.ipc_tx.clone(),
            ctx.agg_tx.clone(),
        );
        let state = Box::new(TrayHostState {
            ctx,
            tray: None,
            toast,
            scheduler: NotificationScheduler::new(),
            last_events_lost: 0,
            last_toast_conn: None,
            open_msg: open_dashboard_message_id(),
        });
        let state_ptr = Box::into_raw(state);

        // Jendela top-level tersembunyi (tanpa `WS_VISIBLE`, tidak pernah dipanggil `ShowWindow`).
        let _hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(class_wide.as_ptr()),
            w!("NetWatch Core"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(hinstance),
            Some(state_ptr.cast::<c_void>()),
        )?;

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        drop(Box::from_raw(state_ptr));
    }
    Ok(())
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let state_ptr = cs.lpCreateParams as *mut TrayHostState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };
        let state = unsafe { &mut *state_ptr };
        allow_open_dashboard_message(hwnd, state.open_msg);
        let lang = current_lang(&state.ctx.settings);
        state.tray = Some(TrayManager::new(hwnd, lang));
        unsafe { SetTimer(Some(hwnd), IDT_TRAY_TICK, 1000, None) };
        tick_tray_and_alerts(state);
        return LRESULT(0);
    }

    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayHostState };
    if state_ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *state_ptr };

    match msg {
        WM_TIMER => {
            if wparam.0 == IDT_TRAY_TICK {
                tick_tray_and_alerts(state);
            }
            LRESULT(0)
        }
        m if state.open_msg != 0 && m == state.open_msg => {
            let _ = state.ctx.ipc_tx.send(IpcControl::OpenOrFocusUi);
            LRESULT(0)
        }
        WM_TRAYICON => {
            let event_msg = (lparam.0 & 0xFFFF) as u32;
            match event_msg {
                0x0203 /* WM_LBUTTONDBLCLK */ | 0x0202 /* WM_LBUTTONUP */ => {
                    let _ = state.ctx.ipc_tx.send(IpcControl::OpenOrFocusUi);
                }
                NIN_BALLOONUSERCLICK => {
                    let _ = state
                        .ctx
                        .ipc_tx
                        .send(IpcControl::OpenConnections(state.last_toast_conn.clone()));
                }
                0x0205 /* WM_RBUTTONUP */ => {
                    apply_tray_menu_theme(&state.ctx.settings);
                    let lang = current_lang(&state.ctx.settings);
                    let paused = state.ctx.paused.load(Ordering::Relaxed);
                    let wfp_active = state
                        .ctx
                        .wfp
                        .lock()
                        .map(|w| w.is_active())
                        .unwrap_or(false);
                    if let Some(tray) = &state.tray {
                        tray.show_context_menu(paused, wfp_active, lang);
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as usize;
            match id {
                IDM_TRAY_OPEN => {
                    let _ = state.ctx.ipc_tx.send(IpcControl::OpenOrFocusUi);
                }
                IDM_TRAY_PAUSE => {
                    let prev = state.ctx.paused.load(Ordering::Relaxed);
                    state.ctx.paused.store(!prev, Ordering::Relaxed);
                }
                IDM_TRAY_LOGS => {
                    let path_wide: Vec<u16> = state
                        .ctx
                        .logs_dir
                        .to_string_lossy()
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    unsafe {
                        ShellExecuteW(
                            Some(hwnd),
                            w!("open"),
                            PCWSTR(path_wide.as_ptr()),
                            None,
                            None,
                            SW_SHOW,
                        );
                    }
                }
                IDM_TRAY_WFP => {
                    if let Ok(mut wfp) = state.ctx.wfp.lock() {
                        wfp.toggle();
                    }
                }
                IDM_TRAY_EXIT => unsafe {
                    state.tray.take();
                    let _ = DestroyWindow(hwnd);
                },
                _ => {}
            }
            LRESULT(0)
        }
        WM_ENDSESSION if wparam.0 != 0 => {
            // Windows ends the process right after this returns, so the normal exit path never runs.
            let (done_tx, done_rx) = crossbeam_channel::bounded(1);
            let _ = state.ctx.agg_tx.send(ConnEvent::Flush(done_tx));
            if let Ok(mut wfp) = state.ctx.wfp.lock() {
                wfp.shutdown_revert();
            }
            let _ = done_rx.recv_timeout(std::time::Duration::from_secs(2));
            LRESULT(0)
        }
        WM_DESTROY => {
            state.tray.take();
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Perbarui warna ikon tray, jalankan penjadwal notifikasi toast (quiet hours + rate limit),
/// dan teruskan alert ke thread IPC (hanya dikirim jika UI sedang terhubung).
fn tick_tray_and_alerts(state: &mut TrayHostState) {
    let (status, alerts, events_lost) = {
        let Ok(mut guard) = state.ctx.shared.write() else {
            return;
        };
        let status = compute_tray_status(&guard.connections);
        let alerts = std::mem::take(&mut guard.pending_alerts);
        let events_lost = guard.events_lost;
        (status, alerts, events_lost)
    };

    let (lang, notif_settings) = state
        .ctx
        .settings
        .read()
        .map(|s| (s.language, s.notifications.clone()))
        .unwrap_or_else(|_| (LanguageSetting::En, NotificationSettings::default()));

    let mut candidates = Vec::with_capacity(alerts.len() + 1);
    for alert in &alerts {
        match alert.verdict {
            Verdict::Suspicious => candidates.push(NotifyKind::Suspicious {
                key: alert.key.clone(),
                process_name: alert.process_name.clone(),
                process_path: alert.process_path.clone(),
                signer: alert.signer.clone(),
                remote: alert.remote.clone(),
                reasons: alert.reasons.clone(),
            }),
            Verdict::Unusual => candidates.push(NotifyKind::Unusual {
                key: alert.key.clone(),
                process_name: alert.process_name.clone(),
                process_path: alert.process_path.clone(),
                signer: alert.signer.clone(),
                remote: alert.remote.clone(),
                reasons: alert.reasons.clone(),
            }),
            _ => {}
        }
    }

    if events_lost > state.last_events_lost {
        let delta = events_lost - state.last_events_lost;
        state.last_events_lost = events_lost;
        candidates.push(NotifyKind::EventsLost { delta });
    } else if events_lost < state.last_events_lost {
        // Session reset or counter wrapped; resync baseline.
        state.last_events_lost = events_lost;
    }

    let now_local = Local::now();
    let actions = state.scheduler.schedule(
        candidates,
        Instant::now(),
        now_local.hour() as u8,
        now_local.minute() as u8,
        &notif_settings,
    );

    let time_hhmm = format!("{:02}:{:02}", now_local.hour(), now_local.minute());

    if let Some(tray) = &mut state.tray {
        tray.update_status(status, lang);
        for action in &actions {
            state.last_toast_conn = match action {
                ToastAction::Alert(kind) => kind.connection_key().cloned(),
                ToastAction::Summary { .. } => None,
            };
            // Prefer native WinRT toast (initialized lazily on first alert).
            // Fall back to Win32 tray balloon if unavailable so alerts are never lost.
            match state.toast.show(action, lang, &time_hhmm) {
                Ok(()) => {
                    state
                        .toast
                        .record_backend_once(ToastBackend::NativeWinRt, APP_USER_MODEL_ID);
                }
                Err(err) => {
                    state
                        .toast
                        .record_backend_once(ToastBackend::BalloonFallback, &err);
                    let (title, body, is_warning) = format_toast(action, lang);
                    tray.show_notification(&title, &body, is_warning);
                }
            }
        }
    }

    if !alerts.is_empty() {
        let _ = state.ctx.ipc_tx.send(IpcControl::ForwardAlerts(alerts));
    }
}

fn current_lang(settings: &Arc<RwLock<SettingsConfig>>) -> LanguageSetting {
    settings
        .read()
        .map(|s| s.language)
        .unwrap_or(LanguageSetting::En)
}

fn apply_tray_menu_theme(settings: &Arc<RwLock<SettingsConfig>>) {
    let mode = settings
        .read()
        .map(|s| match s.theme {
            ThemeSetting::System => ThemeMode::System,
            ThemeSetting::Light => ThemeMode::Light,
            ThemeSetting::Dark => ThemeMode::Dark,
        })
        .unwrap_or(ThemeMode::System);
    theme::apply_menu_mode(mode.is_dark());
}

#[cfg(test)]
mod tests {
    use super::{
        allow_open_dashboard_message, compute_tray_status, notify_window_by_class,
        open_dashboard_message_id,
    };
    use crate::model::{ConnSource, Connection, ConnectionKey, Direction, Proto, Verdict};
    use crate::ui::tray::TrayStatus;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Instant, SystemTime};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetWindowLongPtrW,
        PeekMessageW, RegisterClassW, SetWindowLongPtrW, TranslateMessage, UnregisterClassW,
        CREATESTRUCTW, GWLP_USERDATA, MSG, PM_REMOVE, WM_CREATE, WNDCLASSW, WS_OVERLAPPED,
    };

    fn make_conn(verdict: Verdict) -> Connection {
        let now = Instant::now();
        Connection {
            key: ConnectionKey {
                pid: 1,
                proto: Proto::Tcp,
                local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                local_port: 1234,
                remote_addr: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                remote_port: 443,
            },
            process_name: "app.exe".to_string(),
            process_path: None,
            parent_name: None,
            service_name: None,
            signer: "-".to_string(),
            domain: None,
            direction: Direction::Outbound,
            source: ConnSource::Etw,
            bytes_sent: 0,
            bytes_recv: 0,
            packets_sent: 0,
            packets_recv: 0,
            first_seen_sys: SystemTime::now(),
            first_seen: now,
            last_seen: now,
            closed: false,
            is_new_destination: false,
            verdict,
            score: 0,
            reasons: Vec::new(),
        }
    }

    #[test]
    fn compute_tray_status_prioritizes_red_over_yellow_over_green() {
        assert_eq!(compute_tray_status(&[]), TrayStatus::Green);
        assert_eq!(
            compute_tray_status(&[make_conn(Verdict::App), make_conn(Verdict::Local)]),
            TrayStatus::Green
        );
        assert_eq!(
            compute_tray_status(&[make_conn(Verdict::App), make_conn(Verdict::Unusual)]),
            TrayStatus::Yellow
        );
        assert_eq!(
            compute_tray_status(&[
                make_conn(Verdict::Unusual),
                make_conn(Verdict::Suspicious),
                make_conn(Verdict::App),
            ]),
            TrayStatus::Red
        );
    }

    #[test]
    fn open_dashboard_message_id_is_registered_and_stable() {
        let first = open_dashboard_message_id();
        let second = open_dashboard_message_id();
        assert!(
            (0xC000..=0xFFFF).contains(&first),
            "RegisterWindowMessageW must return an ID in 0xC000..=0xFFFF, got 0x{first:X}"
        );
        assert_eq!(first, second);
    }

    struct TestWndState {
        expected_msg: u32,
        hits: AtomicU32,
    }

    unsafe extern "system" fn test_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_CREATE {
            let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
            unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize) };
            return LRESULT(0);
        }
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const TestWndState };
        if !ptr.is_null() {
            let state = unsafe { &*ptr };
            if msg == state.expected_msg {
                state.hits.fetch_add(1, Ordering::SeqCst);
                return LRESULT(0);
            }
        }
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    #[test]
    fn registered_message_filter_and_notify_delivers_to_hidden_window() {
        let msg_id = open_dashboard_message_id();
        let class_name = format!("NetWatchTrayHostTest_{}", std::process::id());
        let class_wide: Vec<u16> = class_name
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let hinstance: HINSTANCE = GetModuleHandleW(None).expect("module handle").into();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(test_wnd_proc),
                hInstance: hinstance,
                lpszClassName: PCWSTR(class_wide.as_ptr()),
                ..Default::default()
            };
            let atom = RegisterClassW(&wc);
            assert_ne!(atom, 0, "RegisterClassW failed for test window");

            let state = Box::new(TestWndState {
                expected_msg: msg_id,
                hits: AtomicU32::new(0),
            });
            let state_ptr = Box::into_raw(state);

            let hwnd = CreateWindowExW(
                Default::default(),
                PCWSTR(class_wide.as_ptr()),
                PCWSTR(class_wide.as_ptr()),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                None,
                None,
                Some(hinstance),
                Some(state_ptr.cast()),
            )
            .expect("CreateWindowExW failed for test window");

            assert!(
                allow_open_dashboard_message(hwnd, msg_id),
                "ChangeWindowMessageFilterEx(MSGFLT_ALLOW) should succeed"
            );
            assert!(
                notify_window_by_class(&class_name, msg_id),
                "FindWindowW + PostMessageW should deliver registered message to hidden window"
            );

            let mut msg = MSG::default();
            for _ in 0..32 {
                if !PeekMessageW(&mut msg, Some(hwnd), 0, 0, PM_REMOVE).as_bool() {
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let hits = (*state_ptr).hits.load(Ordering::SeqCst);
            let _ = DestroyWindow(hwnd);
            let _ = UnregisterClassW(PCWSTR(class_wide.as_ptr()), Some(hinstance));
            drop(Box::from_raw(state_ptr));

            assert_eq!(hits, 1, "hidden test window should receive the registered open message");
        }
    }
}
