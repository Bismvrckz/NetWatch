use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, POINT};
use windows::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject, HBITMAP};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_WARNING, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos,
    SetForegroundWindow, TrackPopupMenu, HICON, ICONINFO, MF_SEPARATOR, MF_STRING, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, WM_APP,
};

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
    last_notified_by_proc: HashMap<String, Instant>,
}

impl TrayManager {
    pub fn new(hwnd: HWND) -> Self {
        let icon_green = create_circle_icon(0x2E, 0xCC, 0x71);
        let icon_yellow = create_circle_icon(0xF1, 0xC4, 0x0F);
        let icon_red = create_circle_icon(0xE7, 0x4C, 0x3C);

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAYICON,
            hIcon: icon_green,
            ..Default::default()
        };
        copy_wide(&mut nid.szTip, "NetWatch - Aman");
        unsafe {
            let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        }

        Self {
            hwnd,
            icon_green,
            icon_yellow,
            icon_red,
            current_status: TrayStatus::Green,
            last_notified_by_proc: HashMap::new(),
        }
    }

    pub fn update_status(&mut self, status: TrayStatus) {
        if self.current_status == status {
            return;
        }
        self.current_status = status;

        let (icon, tip) = match status {
            TrayStatus::Green => (self.icon_green, "NetWatch - Aman"),
            TrayStatus::Yellow => (self.icon_yellow, "NetWatch - Ada koneksi Unusual"),
            TrayStatus::Red => (self.icon_red, "NetWatch - ADA KONEKSI SUSPICIOUS!"),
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

    /// Tampilkan notifikasi balloon hanya untuk koneksi Suspicious baru (maks 1 per proses per 5 menit).
    pub fn notify_suspicious(&mut self, process_name: &str, remote: &str, reason: &str) {
        let now = Instant::now();
        let key = process_name.to_ascii_lowercase();
        if let Some(last) = self.last_notified_by_proc.get(&key) {
            if now.duration_since(*last) < Duration::from_secs(300) {
                return;
            }
        }
        self.last_notified_by_proc.insert(key, now);

        let mut nid = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            uFlags: NIF_INFO,
            dwInfoFlags: NIIF_WARNING,
            ..Default::default()
        };
        copy_wide(&mut nid.szInfoTitle, "NetWatch: Koneksi Mencurigakan");
        let msg = format!("{} -> {}\n{}", process_name, remote, reason);
        copy_wide(&mut nid.szInfo, &msg);

        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    pub fn show_context_menu(&self, paused: bool, wfp_active: bool) {
        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                IDM_TRAY_OPEN,
                windows::core::w!("Buka NetWatch"),
            );
            let pause_label = if paused {
                windows::core::w!("Lanjutkan Pemantauan")
            } else {
                windows::core::w!("Jeda Pemantauan")
            };
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_PAUSE, pause_label);
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                IDM_TRAY_LOGS,
                windows::core::w!("Buka Folder Log"),
            );
            let wfp_label = if wfp_active {
                windows::core::w!("Matikan WFP Audit")
            } else {
                windows::core::w!("Aktifkan WFP Audit")
            };
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_WFP, wfp_label);
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, None);
            let _ = AppendMenuW(menu, MF_STRING, IDM_TRAY_EXIT, windows::core::w!("Keluar"));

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

/// Buat ikon lingkaran 16x16 ARGB secara programatis tanpa file `.ico` eksternal.
fn create_circle_icon(r: u8, g: u8, b: u8) -> HICON {
    let size = 16i32;
    let mut pixels = vec![0u8; (size * size * 4) as usize];
    let center = 7.5f32;
    let radius = 6.5f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - center;
            let dy = y as f32 - center;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = ((y * size + x) * 4) as usize;
            if dist <= radius {
                // BGRA format
                pixels[idx] = b;
                pixels[idx + 1] = g;
                pixels[idx + 2] = r;
                pixels[idx + 3] = 0xFF;
            } else {
                pixels[idx + 3] = 0x00;
            }
        }
    }

    let mask_bytes = vec![0u8; (size * size / 8) as usize];
    unsafe {
        let hbm_color: HBITMAP = CreateBitmap(
            size,
            size,
            1,
            32,
            Some(pixels.as_ptr().cast::<c_void>()),
        );
        let hbm_mask: HBITMAP = CreateBitmap(
            size,
            size,
            1,
            1,
            Some(mask_bytes.as_ptr().cast::<c_void>()),
        );
        let ii = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: hbm_mask,
            hbmColor: hbm_color,
        };
        let icon = CreateIconIndirect(&ii).unwrap_or_default();
        let _ = DeleteObject(hbm_color.into());
        let _ = DeleteObject(hbm_mask.into());
        icon
    }
}
