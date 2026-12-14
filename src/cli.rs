//! Parsing argumen baris perintah untuk memilih mode proses (Core vs UI).
//!
//! `netwatch.exe` (tanpa `--ui`) menjalankan proses **core** (capture, tray, pipe server).
//! `netwatch.exe --ui` menjalankan proses **UI** (jendela dashboard yang terhubung lewat pipe).

/// Mode jalannya binary `netwatch.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// Proses latar belakang: capture ETW/snapshot/WFP, aggregator, tray icon, dan named pipe server.
    Core,
    /// Proses antarmuka: jendela Win32 yang membaca snapshot dan mengirim perintah lewat named pipe.
    Ui,
}

/// Tentukan `LaunchMode` dari iterator argumen (elemen indeks 0 adalah path executable dan dilewati).
pub fn parse_launch_mode<I, S>(args: I) -> LaunchMode
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    for arg in args.into_iter().skip(1) {
        if arg.as_ref() == "--ui" {
            return LaunchMode::Ui;
        }
    }
    LaunchMode::Core
}

#[cfg(test)]
mod tests {
    use super::{parse_launch_mode, LaunchMode};

    #[test]
    fn no_args_defaults_to_core() {
        assert_eq!(parse_launch_mode(["netwatch.exe"]), LaunchMode::Core);
        assert_eq!(parse_launch_mode(Vec::<&str>::new()), LaunchMode::Core);
    }

    #[test]
    fn ui_flag_selects_ui_mode() {
        assert_eq!(parse_launch_mode(["netwatch.exe", "--ui"]), LaunchMode::Ui);
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--other", "--ui"]),
            LaunchMode::Ui
        );
    }

    #[test]
    fn unknown_args_stay_in_core_mode() {
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--help", "ui"]),
            LaunchMode::Core
        );
    }
}
