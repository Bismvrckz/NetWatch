//! Lapisan IPC (Inter-Process Communication) antara proses **core** (capture + tray)
//! dan proses **UI** (`netwatch.exe --ui`).
//!
//! Dipisah jadi dua bagian:
//! - `protocol`: struktur pesan dan framing (Rust murni, mudah dites tanpa Windows API).
//! - `pipe` (ditambahkan di task I2): transport named pipe Win32 dengan pengamanan DACL & cek PID.

pub mod protocol;
