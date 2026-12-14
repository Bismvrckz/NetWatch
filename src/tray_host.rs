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
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use chrono::{Local, Timelike};
use crossbeam_channel::Sender;
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    FindWindowW, GetMessageW, GetWindowLongPtrW, PostMessageW, PostQuitMessage, RegisterClassW,
    SetTimer, SetWindowLongPtrW, TranslateMessage, ASFW_ANY, CREATESTRUCTW, GWLP_USERDATA, MSG,
    SW_SHOW, WM_APP, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_TIMER, WNDCLASSW, WS_OVERLAPPED,
};

use crate::aggregator::SharedState;
use crate::config::{LanguageSetting, NotificationSettings, SettingsConfig, ThemeSetting};
use crate::core_ipc::{IpcControl, WfpController};
use crate::model::{Connection, ConnectionKey, Verdict};
use crate::notify::{NotificationScheduler, NotifyKind, ToastAction, format_toast};
use crate::ui::theme::{self, ThemeMode};
use crate::ui::tray::{
    TrayManager, TrayStatus, IDM_TRAY_EXIT, IDM_TRAY_LOGS, IDM_TRAY_OPEN, IDM_TRAY_PAUSE,
    IDM_TRAY_WFP, NIN_BALLOONUSERCLICK, WM_TRAYICON,
};

/// Nama kelas jendela tersembunyi milik proses core (berbeda dari jendela UI).
pub const CORE_HOST_CLASS_NAME: &str = "NetWatchCoreHost";
/// Pesan khusus dari instance kedua `netwatch.exe` untuk meminta core membuka/memfokuskan UI.
pub const WM_RESTORE_INSTANCE: u32 = WM_APP + 2;

const IDT_TRAY_TICK: usize = 1;

/// Konteks yang dibutuhkan jendela host tray di proses core.
pub struct TrayHostContext {
    pub shared: Arc<RwLock<SharedState>>,
    pub paused: Arc<AtomicBool>,
    pub wfp: Arc<Mutex<WfpController>>,
    pub settings: Arc<RwLock<SettingsConfig>>,
    pub logs_dir: PathBuf,
    pub ipc_tx: Sender<IpcControl>,
}

struct TrayHostState {
    ctx: TrayHostContext,
    tray: Option<TrayManager>,
    scheduler: NotificationScheduler,
    last_events_lost: u32,
    last_toast_conn: Option<ConnectionKey>,
}

/// Kirim sinyal `WM_RESTORE_INSTANCE` ke proses core yang sudah berjalan agar membuka/memfokuskan UI.
pub fn notify_existing_core_instance() {
    let class_wide: Vec<u16> = CORE_HOST_CLASS_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    if let Ok(existing) = unsafe { FindWindowW(PCWSTR(class_wide.as_ptr()), None) } {
        if !existing.is_invalid() {
            unsafe {
                // Instance baru ini baru saja dijalankan user sehingga memegang izin foreground;
                // serahkan izin itu ke core & UI agar jendela UI bisa tampil di depan layar.
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                let _ = PostMessageW(Some(existing), WM_RESTORE_INSTANCE, WPARAM(0), LPARAM(0));
            }
        }
    }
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

        let state = Box::new(TrayHostState {
            ctx,
            tray: None,
            scheduler: NotificationScheduler::new(),
            last_events_lost: 0,
            last_toast_conn: None,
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
        WM_RESTORE_INSTANCE => {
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
                remote: alert.remote.clone(),
                reasons: alert.reasons.clone(),
            }),
            Verdict::Unusual => candidates.push(NotifyKind::Unusual {
                key: alert.key.clone(),
                process_name: alert.process_name.clone(),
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

    if let Some(tray) = &mut state.tray {
        tray.update_status(status, lang);
        for action in &actions {
            state.last_toast_conn = match action {
                ToastAction::Alert(kind) => kind.connection_key().cloned(),
                ToastAction::Summary { .. } => None,
            };
            let (title, body, is_warning) = format_toast(action, lang);
            tray.show_notification(&title, &body, is_warning);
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
    use super::compute_tray_status;
    use crate::model::{ConnSource, Connection, ConnectionKey, Direction, Proto, Verdict};
    use crate::ui::tray::TrayStatus;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Instant, SystemTime};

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
}
