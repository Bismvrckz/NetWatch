//! Small Win32 desktop action helpers used only inside the `--ui` process.
//!
//! Kept in a dedicated module so `window.rs` stays focused on window lifecycle and
//! event dispatch, and so the core process never pulls in shell/dialog/clipboard code.

use std::path::{Path, PathBuf};
use std::process::Command;

use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FORCEFILESYSTEM, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FileSaveDialog, IFileSaveDialog,
    SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    IDYES, MB_ICONWARNING, MB_OK, MB_YESNO, MessageBoxW,
};
use windows::core::{HSTRING, PCWSTR};

/// Standard clipboard format constant `CF_UNICODETEXT = 13`.
const CF_UNICODETEXT: u32 = 13;

/// Copy UTF-8 text into the Windows clipboard as UTF-16 (`CF_UNICODETEXT`).
pub fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            return false;
        }
        let _ = EmptyClipboard();

        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            let _ = CloseClipboard();
            return false;
        };

        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr.cast::<u16>(), wide.len());
        let _ = GlobalUnlock(hmem);

        let ok = SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hmem.0))).is_ok();
        let _ = CloseClipboard();
        ok
    }
}

/// Read `CF_UNICODETEXT` from the clipboard (used to paste an API key without a text box).
pub fn read_clipboard_text(hwnd: HWND) -> Option<String> {
    use windows::Win32::System::DataExchange::GetClipboardData;
    unsafe {
        OpenClipboard(Some(hwnd)).ok()?;
        let text = GetClipboardData(CF_UNICODETEXT).ok().and_then(|h| {
            let hmem = windows::Win32::Foundation::HGLOBAL(h.0);
            let ptr = GlobalLock(hmem).cast::<u16>();
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 4096 && *ptr.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(hmem);
            Some(s)
        });
        let _ = CloseClipboard();
        text
    }
}

/// Reveal `file_path` in Windows Explorer (`explorer.exe /select,<path>`).
///
/// Why validate first? We never pass arbitrary command-line flags or NUL bytes to Explorer.
pub fn open_file_location(file_path: &str) -> bool {
    let trimmed = file_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let path = Path::new(trimmed);
    if path.exists() {
        Command::new(crate::winutil::windows_dir("explorer.exe"))
            .arg(format!("/select,{}", trimmed))
            .spawn()
            .is_ok()
    } else if let Some(parent) = path.parent().filter(|p| p.exists()) {
        Command::new(crate::winutil::windows_dir("explorer.exe")).arg(parent).spawn().is_ok()
    } else {
        false
    }
}

/// Open a directory in Windows Explorer.
pub fn open_folder(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    Command::new(crate::winutil::windows_dir("explorer.exe")).arg(dir).spawn().is_ok()
}

/// Open a text/config file in Notepad (e.g. `rules.toml` from Settings).
pub fn open_in_notepad(file_path: &Path) -> bool {
    if !file_path.exists() {
        return false;
    }
    Command::new(crate::winutil::system32("notepad.exe")).arg(file_path).spawn().is_ok()
}

/// Show a modal OK-only warning owned by `hwnd`.
pub fn show_warning(hwnd: HWND, title: &str, message: &str) {
    let title_h = HSTRING::from(title);
    let msg_h = HSTRING::from(message);
    unsafe {
        MessageBoxW(Some(hwnd), PCWSTR(msg_h.as_ptr()), PCWSTR(title_h.as_ptr()), MB_OK | MB_ICONWARNING);
    }
}

/// Show a modal Yes/No warning confirmation dialog owned by `hwnd`.
pub fn confirm_warning(hwnd: HWND, title: &str, message: &str) -> bool {
    let title_h = HSTRING::from(title);
    let msg_h = HSTRING::from(message);
    unsafe {
        MessageBoxW(
            Some(hwnd),
            PCWSTR(msg_h.as_ptr()),
            PCWSTR(title_h.as_ptr()),
            MB_YESNO | MB_ICONWARNING,
        ) == IDYES
    }
}

/// Open a native Windows Save File dialog via COM `IFileSaveDialog` (no `comdlg32.dll` import).
///
/// Returns `Some(path)` if the user picked a destination, or `None` on cancel/error.
pub fn save_file_dialog(
    hwnd: HWND,
    title: &str,
    default_filename: &str,
    default_ext: &str,
    filter_label: &str,
    filter_spec: &str,
) -> Option<PathBuf> {
    unsafe {
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let should_uninit = hr.is_ok();

        let result = (|| -> windows::core::Result<PathBuf> {
            let dialog: IFileSaveDialog =
                CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
            let title_h = HSTRING::from(title);
            let file_h = HSTRING::from(default_filename);
            let ext_h = HSTRING::from(default_ext);
            let label_h = HSTRING::from(filter_label);
            let spec_h = HSTRING::from(filter_spec);

            let filters = [COMDLG_FILTERSPEC {
                pszName: PCWSTR(label_h.as_ptr()),
                pszSpec: PCWSTR(spec_h.as_ptr()),
            }];
            dialog.SetTitle(PCWSTR(title_h.as_ptr()))?;
            dialog.SetFileTypes(&filters)?;
            dialog.SetFileTypeIndex(1)?;
            dialog.SetDefaultExtension(PCWSTR(ext_h.as_ptr()))?;
            dialog.SetFileName(PCWSTR(file_h.as_ptr()))?;

            let opts = dialog.GetOptions()?;
            dialog.SetOptions(opts | FOS_OVERWRITEPROMPT | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST)?;

            dialog.Show(Some(hwnd))?;
            let item = dialog.GetResult()?;
            let pwstr = item.GetDisplayName(SIGDN_FILESYSPATH)?;
            let path_str = pwstr.to_string().unwrap_or_default();
            CoTaskMemFree(Some(pwstr.0.cast()));
            if path_str.is_empty() {
                return Err(windows::core::Error::empty());
            }
            Ok(PathBuf::from(path_str))
        })();

        if should_uninit {
            CoUninitialize();
        }
        result.ok()
    }
}
