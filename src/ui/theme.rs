//! Tema terang/gelap untuk jendela Win32.
//! Pilihan user (Sistem/Terang/Gelap) disimpan di `theme.txt` di folder data NetWatch.

use std::path::Path;

use windows::core::{w, BOOL, PCSTR};
use windows::Win32::Foundation::{COLORREF, HWND};
use windows::Win32::Graphics::Dwm::{
    DWM_SYSTEMBACKDROP_TYPE, DWM_WINDOW_CORNER_PREFERENCE, DWMSBT_MAINWINDOW, DWMWCP_ROUND,
    DWMWA_CAPTION_COLOR, DWMWA_SYSTEMBACKDROP_TYPE, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DWMWA_WINDOW_CORNER_PREFERENCE, DwmExtendFrameIntoClientArea, DwmSetWindowAttribute,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::UI::Controls::{MARGINS, SetWindowTheme};

use crate::config::LanguageSetting;
use crate::strings::{StrKey, t};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path).unwrap_or_default().trim() {
            "light" => Self::Light,
            "dark" => Self::Dark,
            _ => Self::System,
        }
    }

    pub fn save(self, path: &Path) {
        let s = match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        };
        let _ = std::fs::write(path, s);
    }

    pub fn next(self) -> Self {
        match self {
            Self::System => Self::Light,
            Self::Light => Self::Dark,
            Self::Dark => Self::System,
        }
    }

    pub fn label(self) -> &'static str {
        self.label_lang(LanguageSetting::En)
    }

    pub fn label_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            Self::System => t(lang, StrKey::ThemeModeSystemLabel),
            Self::Light => t(lang, StrKey::ThemeModeLightLabel),
            Self::Dark => t(lang, StrKey::ThemeModeDarkLabel),
        }
    }

    pub fn is_dark(self) -> bool {
        match self {
            Self::System => system_prefers_dark(),
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

/// Warna untuk satu tema. `row_*` = (teks, latar) per verdict.
pub struct Palette {
    pub bg: COLORREF,
    pub surface: COLORREF,
    pub text: COLORREF,
    pub muted: COLORREF,
    pub row_sus: (COLORREF, COLORREF),
    pub row_unusual: (COLORREF, COLORREF),
    pub row_app: (COLORREF, COLORREF),
    pub row_windows: (COLORREF, COLORREF),
    pub row_local: (COLORREF, COLORREF),
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        // Aligned with `design/mockup/index.html` dark table tints (`.t tr.SUS`, `.UNUSUAL`, etc.).
        let bg = rgb(11, 16, 22);
        let surface = rgb(20, 28, 38);
        Palette {
            bg,
            surface,
            text: rgb(223, 232, 241),
            muted: rgb(138, 154, 171),
            row_sus: (rgb(255, 138, 128), rgb(44, 24, 28)),
            row_unusual: (rgb(255, 198, 102), rgb(42, 34, 20)),
            row_app: (rgb(223, 232, 241), surface),
            row_windows: (rgb(154, 167, 180), surface),
            row_local: (rgb(111, 125, 139), surface),
        }
    } else {
        let surface = rgb(252, 253, 255);
        Palette {
            bg: rgb(236, 241, 247),
            surface,
            text: rgb(20, 32, 46),
            muted: rgb(86, 104, 122),
            row_sus: (rgb(184, 28, 24), rgb(253, 232, 230)),
            row_unusual: (rgb(152, 90, 0), rgb(255, 244, 214)),
            row_app: (rgb(20, 32, 46), surface),
            row_windows: (rgb(92, 108, 124), surface),
            row_local: (rgb(142, 156, 170), surface),
        }
    }
}

/// Baca `AppsUseLightTheme` dari registry; 0 = user pakai mode gelap.
pub fn system_prefers_dark() -> bool {
    let mut value: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut value as *mut u32).cast()),
            Some(&mut size),
        )
    };
    rc.is_ok() && value == 0
}

/// Configure DWM rounded corners (Windows 11) and a 1 px frame extension into the client area
/// so a borderless `WM_NCCALCSIZE` custom title bar retains the native DWM drop shadow.
pub fn apply_custom_window_frame(hwnd: HWND) {
    unsafe {
        let corner: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&corner as *const DWM_WINDOW_CORNER_PREFERENCE).cast(),
            std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
        );

        let margins = MARGINS {
            cxLeftWidth: 0,
            cxRightWidth: 0,
            cyTopHeight: 1,
            cyBottomHeight: 0,
        };
        let _ = DwmExtendFrameIntoClientArea(hwnd, &margins);
    }
}

/// Title bar gelap/terang + Windows 11 Mica backdrop untuk area title bar.
///
/// Jika `DWMWA_SYSTEMBACKDROP_TYPE` (Windows 11 22H2+) berhasil, title bar otomatis memakai
/// efek Mica sesuai mode gelap/terang; jika tidak didukung (misalnya Windows 10), fallback
/// ke warna caption `#0b1016` / `#ecf1f7` agar tetap menyatu dengan kanvas dashboard.
pub fn apply_title_bar(hwnd: HWND, dark: bool) {
    let flag = BOOL::from(dark);
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&flag as *const BOOL).cast(),
            std::mem::size_of::<BOOL>() as u32,
        );

        let backdrop: DWM_SYSTEMBACKDROP_TYPE = DWMSBT_MAINWINDOW;
        let mica_ok = DwmSetWindowAttribute(
            hwnd,
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&backdrop as *const DWM_SYSTEMBACKDROP_TYPE).cast(),
            std::mem::size_of::<DWM_SYSTEMBACKDROP_TYPE>() as u32,
        )
        .is_ok();

        if !mica_ok {
            let caption = if dark { rgb(11, 16, 22) } else { rgb(236, 241, 247) };
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_CAPTION_COLOR,
                (&caption as *const COLORREF).cast(),
                std::mem::size_of::<COLORREF>() as u32,
            );
        }
    }
}

/// Tema visual control: varian `DarkMode_*` bikin tombol, scrollbar, dan header ikut gelap.
pub fn apply_control_theme(hwnd: HWND, dark: bool, dark_class: windows::core::PCWSTR) {
    let class = if dark { dark_class } else { w!("Explorer") };
    unsafe {
        let _ = SetWindowTheme(hwnd, class, None);
    }
}

/// Menu popup (tray & klik kanan) ikut gelap/terang.
// shortcut: pakai ordinal uxtheme yang tidak terdokumentasi (135 SetPreferredAppMode, 136 FlushMenuThemes),
// dipakai luas (Notepad++, Explorer); kalau suatu saat hilang, menu cuma balik ke warna default.
pub fn apply_menu_mode(dark: bool) {
    type SetPreferredAppMode = unsafe extern "system" fn(i32) -> i32;
    type FlushMenuThemes = unsafe extern "system" fn();
    unsafe {
        let Ok(ux) = LoadLibraryExW(w!("uxtheme.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else {
            return;
        };
        if let Some(f) = GetProcAddress(ux, PCSTR(135 as *const u8)) {
            let f: SetPreferredAppMode = std::mem::transmute(f);
            f(if dark { 2 } else { 3 }); // 2 = ForceDark, 3 = ForceLight
        }
        if let Some(f) = GetProcAddress(ux, PCSTR(136 as *const u8)) {
            let f: FlushMenuThemes = std::mem::transmute(f);
            f();
        }
    }
}

pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}
