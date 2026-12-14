//! Parsing argumen baris perintah untuk memilih mode proses (Core vs UI).
//!
//! - `netwatch.exe` (tanpa flag) menjalankan proses **core** secara manual (langsung buka dashboard
//!   kecuali `open_dashboard_on_start` dimatikan di Settings).
//! - `netwatch.exe --autostart` menjalankan proses **core** saat login Windows (selalu diam di tray).
//! - `netwatch.exe --ui` menjalankan proses **UI** (jendela dashboard yang terhubung lewat pipe).

/// Mode jalannya binary `netwatch.exe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaunchMode {
    /// Proses latar belakang: capture ETW/snapshot/WFP, aggregator, tray icon, dan named pipe server.
    /// `autostart` bernilai `true` jika dijalankan dengan `--autostart` (tetap diam di tray).
    Core { autostart: bool },
    /// Proses antarmuka: jendela Win32 yang membaca snapshot dan mengirim perintah lewat named pipe.
    Ui,
}

/// Tentukan `LaunchMode` dari iterator argumen (elemen indeks 0 adalah path executable dan dilewati).
pub fn parse_launch_mode<I, S>(args: I) -> LaunchMode
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut autostart = false;
    for arg in args.into_iter().skip(1) {
        match arg.as_ref() {
            "--ui" => return LaunchMode::Ui,
            "--autostart" => autostart = true,
            _ => {}
        }
    }
    LaunchMode::Core { autostart }
}

/// Tentukan apakah proses core harus langsung membuka dashboard saat pertama kali mulai.
///
/// Kenapa dipisah jadi fungsi murni? Supaya aturan prioritas mudah dibaca dan dites:
/// `--autostart` (login Windows) **selalu** tetap diam di tray, apa pun nilai pengaturan
/// `open_dashboard_on_start`.
pub fn should_open_dashboard_on_start(autostart: bool, open_dashboard_on_start: bool) -> bool {
    !autostart && open_dashboard_on_start
}

#[cfg(test)]
mod tests {
    use super::{LaunchMode, parse_launch_mode, should_open_dashboard_on_start};

    #[test]
    fn no_args_defaults_to_core() {
        assert_eq!(
            parse_launch_mode(["netwatch.exe"]),
            LaunchMode::Core { autostart: false }
        );
        assert_eq!(
            parse_launch_mode(Vec::<&str>::new()),
            LaunchMode::Core { autostart: false }
        );
    }

    #[test]
    fn autostart_flag_selects_core_autostart() {
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--autostart"]),
            LaunchMode::Core { autostart: true }
        );
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--other", "--autostart"]),
            LaunchMode::Core { autostart: true }
        );
    }

    #[test]
    fn ui_flag_selects_ui_mode() {
        assert_eq!(parse_launch_mode(["netwatch.exe", "--ui"]), LaunchMode::Ui);
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--other", "--ui"]),
            LaunchMode::Ui
        );
        // `--ui` tetap menang meskipun `--autostart` ikut lewat.
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--autostart", "--ui"]),
            LaunchMode::Ui
        );
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--ui", "--autostart"]),
            LaunchMode::Ui
        );
    }

    #[test]
    fn unknown_args_stay_in_core_mode() {
        assert_eq!(
            parse_launch_mode(["netwatch.exe", "--help", "ui", "autostart"]),
            LaunchMode::Core { autostart: false }
        );
    }

    #[test]
    fn should_open_dashboard_respects_autostart_and_setting() {
        assert!(should_open_dashboard_on_start(false, true));
        assert!(!should_open_dashboard_on_start(false, false));
        assert!(!should_open_dashboard_on_start(true, true));
        assert!(!should_open_dashboard_on_start(true, false));
    }
}
