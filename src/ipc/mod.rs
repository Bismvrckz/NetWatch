//! Lapisan IPC (Inter-Process Communication) antara proses **core** (capture + tray)
//! dan proses **UI** (`netwatch.exe --ui`).
//!
//! Dipisah jadi dua bagian:
//! - `protocol`: struktur pesan dan framing (Rust murni, mudah dites tanpa Windows API).
//! - `pipe`: transport named pipe Win32 dengan pengamanan DACL, anti-squatting, dan cek PID.

pub mod pipe;
pub mod protocol;
