use std::collections::HashMap;
use std::mem::size_of;
use std::time::{Duration, Instant};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, POINT};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{LoadIconMetric, LIM_SMALL};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, NOTIFY_ICON_INFOTIP_FLAGS,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos,
    SetForegroundWindow, TrackPopupMenu, HICON, MF_SEPARATOR, MF_STRING, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, WM_APP,
};

use crate::config::LanguageSetting;
use crate::strings::{StrKey, t};

pub const WM_TRAYICON: u32 = WM_APP + 1;

pub const IDM_TRAY_OPEN: usize = 1001;
pub const IDM_TRAY_PAUSE: usize = 1002;
pub const IDM_TRAY_LOGS: usize = 1003;
pub const IDM_TRAY_WFP: usize = 1004;
pub const IDM_TRAY_EXIT: usize = 1005;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatus {
    Green,
    Yellow,
    Red,
}

pub struct TrayManager {
    hwnd: HWND,
    icon_green: HICON,
    icon_yellow: HICON,
    icon_red: HICON,
    current_status: TrayStatus,
    current_lang: LanguageSetting,
    last_notified_by_proc: HashMap<String, Instant>,
}

impl TrayManager {
    pub fn new(hwnd: HWND, lang: LanguageSetting) -> Self {
        let icon_green = load_tray_icon(2);
        let icon_yellow = load_tray_icon(3);
        let icon_red = load_tray_icon(4);

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAYICON,
            hIcon: icon_green,
            ..Default::default()
        };
        copy_wide(&mut nid.szTip, t(lang, StrKey::TrayTipSafe));
        unsafe {
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        }

        Self {
            hwnd,
            icon_green,
            icon_yellow,
            icon_red,
            current_status: TrayStatus::Green,
            current_lang: lang,
            last_notified_by_proc: HashMap::new(),
        }
    }

    pub fn update_status(&mut self, status: TrayStatus, lang: LanguageSetting) {
        if self.current_status == status && self.current_lang == lang {
            return;
        }
        self.current_status = status;
        self.current_lang = lang;

        let (icon, tip) = match status {
            TrayStatus::Green => (self.icon_green, t(lang, StrKey::TrayTipSafe)),
            TrayStatus::Yellow => (self.icon_yellow, t(lang, StrKey::TrayTipUnusual)),
            TrayStatus::Red => (self.icon_red, t(lang, StrKey::TrayTipSuspicious)),
        };

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_ICON | NIF_TIP,
            hIcon: icon,
            ..Default::default()
        };
        copy_wide(&mut nid.szTip, tip);
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    /// Show a tray balloon notification with explicit title, body, and Win32 `NIIF_*` info flags.
    pub fn show_balloon(&self, title: &str, body: &str, info_flags: u32) {
        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_INFO,
            dwInfoFlags: NOTIFY_ICON_INFOTIP_FLAGS(info_flags),
            ..Default::default()
        };
        copy_wide(&mut nid.szInfoTitle, title);
        copy_wide(&mut nid.szInfo, body);

        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    /// Tampilkan notifikasi balloon hanya untuk koneksi Suspicious baru (maks 1 per proses per 5 menit).
    pub fn notify_suspicious(
        &mut self,
        process_name: &str,
        remote: &str,
        reason: &str,
        lang: LanguageSetting,
    ) {
        let now = Instant::now();
        let key = process_name.to_ascii_lowercase();
        if let Some(last) = self.last_notified_by_proc.get(&key) {
            if now.duration_since(*last) < Duration::from_secs(300) {
                return;
            }
        }
        self.last_notified_by_proc.insert(key, now);

        let title = t(lang, StrKey::NotifySuspiciousTitle);
        let msg = format!("{process_name} -> {remote}\n{reason}");
        self.show_balloon(title, &msg, NIIF_WARNING.0);
    }

    pub fn show_context_menu(&self, paused: bool, wfp_active: bool, lang: LanguageSetting) {
        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let open_h = HSTRING::from(t(lang, StrKey::TrayOpen));
            let pause_h = HSTRING::from(t(
                lang,
                if paused {
                    StrKey::TrayResume
                } else {
                    StrKey::TrayPause
                },
            ));
            let logs_h = HSTRING::from(t(lang, StrKey::TrayOpenLogs));
            let wfp_h = HSTRING::from(t(
                lang,
                if wfp_active {
                    StrKey::TrayDisableWfp
                } else {
                    StrKey::TrayEnableWfp
                },
            ));
            let exit_h = HSTRING::from(t(lang, StrKey::TrayExit));

            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_OPEN, PCWSTR(open_h.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_PAUSE, PCWSTR(pause_h.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_LOGS, PCWSTR(logs_h.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_WFP, PCWSTR(wfp_h.as_ptr()));
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_EXIT, PCWSTR(exit_h.as_ptr()));

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(self.hwnd);
            let _ = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, None, self.hwnd, None);
            let _ = DestroyMenu(menu);
        }
    }
}

impl Drop for TrayManager {
    fn drop(&mut self) {
        let nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            let _ = DestroyIcon(self.icon_green);
            let _ = DestroyIcon(self.icon_yellow);
            let _ = DestroyIcon(self.icon_red);
        }
    }
}

fn copy_wide(dst: &mut [u16], text: &str) {
    dst.fill(0);
    for (i, ch) in text.encode_utf16().take(dst.len().saturating_sub(1)).enumerate() {
        dst[i] = ch;
    }
}

/// Ikon tray dari resource exe (assets/netwatch.rc), ukurannya ikut DPI taskbar.
fn load_tray_icon(id: u16) -> HICON {
    unsafe {
        let hinst = GetModuleHandleW(None).ok().map(HINSTANCE::from);
        LoadIconMetric(hinst, PCWSTR(id as usize as *const u16), LIM_SMALL).unwrap_or_default()
    }
}
