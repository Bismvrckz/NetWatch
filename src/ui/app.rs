//! Titik masuk proses **UI** (`netwatch.exe --ui`).
//!
//! Proses ini hanya bertugas menampilkan jendela dashboard Win32:
//! - Tidak menjalankan capture ETW, snapshot, WFP, aggregator, atau tray icon.
//! - Menyambung ke proses core lewat named pipe produksi (`connect_production`).
//! - Jika proses core tidak berjalan (misal user menjalankan `--ui` manual), tampilkan
//!   pesan "NetWatch core is not running" lalu keluar.
//! - Saat jendela ditutup, proses UI langsung keluar (membebaskan seluruh memori UI/GPU).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONWARNING, MB_OK};

use crate::config::{LanguageSetting, load_settings};
use crate::ipc::pipe::connect_production;
use crate::ipc::protocol::{UiToCore, VERSION};
use crate::strings::{StrKey, t};
use crate::ui::window::run_ui_window;

/// Batas waktu koneksi awal dari UI ke named pipe core.
const CORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Jalankan proses UI: sambung ke core, kirim `Hello`, lalu tampilkan jendela utama.
pub fn run_ui_process() -> Result<()> {
    let conn = match connect_production(CORE_CONNECT_TIMEOUT) {
        Ok(c) => c,
        Err(_) => {
            show_core_not_running_dialog();
            return Ok(());
        }
    };

    if conn.send(&UiToCore::Hello { version: VERSION }).is_err() {
        show_core_not_running_dialog();
        return Ok(());
    }

    run_ui_window(conn)
}

fn saved_language() -> LanguageSetting {
    let program_data =
        std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let path = PathBuf::from(program_data)
        .join("NetWatch")
        .join("settings.toml");
    load_settings(&path).language
}

fn show_core_not_running_dialog() {
    let lang = saved_language();
    let msg = HSTRING::from(t(lang, StrKey::CoreNotRunning));
    let title = HSTRING::from(t(lang, StrKey::AppName));
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(msg.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONWARNING,
        );
    }
}
