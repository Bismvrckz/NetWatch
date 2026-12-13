//! Tema terang/gelap untuk jendela Win32.
//! Pilihan user (Sistem/Terang/Gelap) disimpan di `theme.txt` di folder data NetWatch.

use std::path::Path;

use windows::core::{w, BOOL, PCSTR};
use windows::Win32::Foundation::{COLORREF, HWND};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};
use windows::Win32::UI::Controls::SetWindowTheme;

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
        match self {
            Self::System => "Tema: Sistem",
            Self::Light => "Tema: Terang",
            Self::Dark => "Tema: Gelap",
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
        let bg = rgb(32, 32, 32);
        let surface = rgb(25, 25, 25);
        Palette {
            bg,
            surface,
            text: rgb(230, 230, 230),
            muted: rgb(160, 160, 160),
            row_sus: (rgb(255, 138, 128), rgb(66, 28, 28)),
            row_unusual: (rgb(240, 196, 100), rgb(58, 46, 20)),
            row_app: (rgb(230, 230, 230), surface),
            row_windows: (rgb(160, 160, 160), surface),
            row_local: (rgb(115, 115, 115), surface),
        }
    } else {
        let surface = rgb(255, 255, 255);
        Palette {
            bg: rgb(243, 243, 243),
            surface,
            text: rgb(28, 28, 28),
            muted: rgb(96, 96, 96),
            row_sus: (rgb(176, 20, 20), rgb(253, 231, 231)),
            row_unusual: (rgb(138, 84, 0), rgb(255, 245, 214)),
            row_app: (rgb(28, 28, 28), surface),
            row_windows: (rgb(100, 100, 100), surface),
            row_local: (rgb(150, 150, 150), surface),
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

/// Title bar gelap/terang (Windows 10 20H1+ / Windows 11).
pub fn apply_title_bar(hwnd: HWND, dark: bool) {
    let flag = BOOL::from(dark);
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&flag as *const BOOL).cast(),
            std::mem::size_of::<BOOL>() as u32,
        );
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
        let Ok(ux) = LoadLibraryW(w!("uxtheme.dll")) else {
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
