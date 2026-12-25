//! Centralized UI strings and English / Indonesian translation table (B8).
//!
//! Default language is English (`LanguageSetting::En`). All user-visible text in the UI,
//! tray menu/tooltips/notifications, core dialogs, and classifier reasons routes through
//! [`t`] or [`Reason::format`] so switching the Language setting takes effect live.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::config::LanguageSetting;

/// Macro defining every string key alongside its English (`En`) and Indonesian (`Id`) text
/// in one place so a key can never miss a translation or be left out of [`StrKey::ALL`].
macro_rules! define_strings {
    ($( $variant:ident => ($en:literal, $id:literal) ),* $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum StrKey {
            $( $variant, )*
        }

        impl StrKey {
            /// Every defined string key (used by unit tests to verify 100% EN + ID coverage).
            pub const ALL: &'static [StrKey] = &[
                $( StrKey::$variant, )*
            ];
        }

        /// Look up the localized static string for `(lang, key)`.
        pub const fn t(lang: LanguageSetting, key: StrKey) -> &'static str {
            match lang {
                LanguageSetting::En => match key {
                    $( StrKey::$variant => $en, )*
                },
                LanguageSetting::Id => match key {
                    $( StrKey::$variant => $id, )*
                },
            }
        }
    };
}

define_strings! {
    // ---- App & Core Dialogs ----
    AppName => ("NetWatch", "NetWatch"),
    CoreNotRunning => (
        "NetWatch core is not running.",
        "Proses core NetWatch tidak sedang berjalan."
    ),
    WindowTitleDisconnected => (
        "NetWatch — Disconnected from NetWatch core",
        "NetWatch — Terputus dari core NetWatch"
    ),
    WfpDialogTitle => (
        "NetWatch — WFP Audit Permission",
        "NetWatch — Izin WFP Audit"
    ),
    WfpDialogBody => (
        "WFP Audit ('Filtering Platform Connection') is not enabled yet.\n\n\
         Enable it now so ICMP (ping) & raw sockets are also monitored?\n\
         (Note: Windows Security log will fill faster. You can turn it off anytime from the tray menu.)",
        "WFP Audit ('Filtering Platform Connection') belum aktif.\n\n\
         Aktifkan sekarang agar ICMP (ping) & raw socket ikut terpantau?\n\
         (Catatan: Security log Windows akan lebih cepat terisi. Bisa dimatikan lagi kapan saja dari menu tray.)"
    ),
    ResetLearnedDialogTitle => (
        "NetWatch — Reset learned state",
        "NetWatch — Reset data pembelajaran"
    ),
    ResetLearnedDialogBody => (
        "Reset all learned destinations, seen processes, and beaconing history?\n\n\
         Connections will be treated as new again until re-learned.",
        "Hapus semua tujuan yang pernah dilihat, riwayat proses, dan riwayat beaconing?\n\n\
         Koneksi akan dianggap baru lagi sampai dipelajari ulang."
    ),

    // ---- Tray Tooltips, Menu & Notifications ----
    TrayTipSafe => ("NetWatch — Safe", "NetWatch — Aman"),
    TrayTipUnusual => ("NetWatch — Unusual connection detected", "NetWatch — Ada koneksi tidak biasa"),
    TrayTipSuspicious => ("NetWatch — Suspicious connection detected!", "NetWatch — Ada koneksi mencurigakan!"),
    TrayOpen => ("Open NetWatch", "Buka NetWatch"),
    TrayPause => ("Pause Monitoring", "Jeda Pemantauan"),
    TrayResume => ("Resume Monitoring", "Lanjutkan Pemantauan"),
    TrayOpenLogs => ("Open Log Folder", "Buka Folder Log"),
    TrayEnableWfp => ("Enable WFP Audit", "Aktifkan WFP Audit"),
    TrayDisableWfp => ("Disable WFP Audit", "Matikan WFP Audit"),
    TrayExit => ("Exit", "Keluar"),
    NotifySuspiciousTitle => ("NetWatch: Suspicious Connection", "NetWatch: Koneksi Mencurigakan"),
    NotifyUnusualTitle => ("NetWatch: Unusual Connection", "NetWatch: Koneksi Tidak Biasa"),
    NotifyEventsLostTitle => ("NetWatch: Capture Events Lost", "NetWatch: Event Capture Hilang"),
    NotifyEventsLostBody => (
        "{0} ETW network events were dropped. Some short connections may have been missed.",
        "{0} event jaringan ETW hilang. Beberapa koneksi singkat mungkin tidak tercatat."
    ),
    NotifyMoreAlertsTitle => ("NetWatch: Alert Summary", "NetWatch: Ringkasan Peringatan"),
    NotifyMoreAlertsSingular => ("1 more alert", "1 peringatan lainnya"),
    NotifyMoreAlertsPlural => ("{0} more alerts", "{0} peringatan lainnya"),
    ToastVerdictSuspicious => ("Suspicious", "Mencurigakan"),
    ToastVerdictUnusual => ("Unusual", "Tidak biasa"),
    ToastVerdictEventsLost => ("Events lost", "Event hilang"),
    ToastVerdictSummary => ("Alert summary", "Ringkasan peringatan"),
    ToastBtnOpen => ("Open", "Buka"),
    ToastBtnTrustApp => ("Trust app", "Percayai app"),

    // ---- Window Frame: Tabs & Status Bar ----
    TabOverview => ("Overview", "Ringkasan"),
    TabConnections => ("Connections", "Koneksi"),
    TabProcesses => ("Processes", "Proses"),
    TabLog => ("Log", "Log"),
    TabSettings => ("Settings", "Pengaturan"),
    StatusDisconnected => ("Disconnected from NetWatch core", "Terputus dari core NetWatch"),
    StatusPaused => ("Capture paused", "Pemantauan dijeda"),
    StatusMonitoring => ("Monitoring active", "Pemantauan aktif"),
    StatusEventsLostPrefix => ("Events lost ", "Event hilang "),
    StatusEventsLostWindow => ("{0} (60 s)", "{0} (60 dtk)"),
    StatusWfpPrefix => ("WFP ", "WFP "),
    StatusWfpActive => ("active", "aktif"),
    StatusWfpInactive => ("inactive", "nonaktif"),
    StatusRamPrefix => ("RAM ", "RAM "),
    StatusActiveConnsPrefix => ("Active connections ", "Koneksi aktif "),
    ComingSoon => ("Coming soon", "Segera hadir"),

    // ---- Overview Panels & Charts ----
    OverviewProcesses => ("PROCESSES", "PROSES"),
    OverviewDestinations => ("DESTINATIONS", "TUJUAN"),
    OverviewConnActivity60m => ("CONNECTION ACTIVITY · 60 MIN", "AKTIVITAS KONEKSI · 60 MNT"),
    OverviewEventsPerSec => ("EVENTS PER SECOND", "EVENT PER DETIK"),
    ChartNow => ("now", "kini"),
    ChartRisk => ("RISK", "RISIKO"),
    ChartRiskScore => ("Risk score", "Skor risiko"),
    ChartEventsLost => ("Events lost", "Event hilang"),
    ChartEventsLostCount => ("{0} events lost", "{0} event hilang"),
    ChartEventsLostHeader => ("Events lost: {0} (60 s)", "Event hilang: {0} (60 dtk)"),
    ChartBurstConns => ("{0} · {1} conns", "{0} · {1} koneksi"),
    ChartBurstTag => ("{0} · burst", "{0} · lonjakan"),
    ChartBurstRate => ("burst · {0}/s", "lonjakan · {0}/dtk"),
    MeterSus => ("Sus", "Sus"),
    MeterUnusual => ("Unusual", "Tak biasa"),
    MeterNormal => ("Normal", "Normal"),
    FlowInstances => ("{0} instances", "{0} instans"),
    FlowServices => ("{0} · {1} services", "{0} · {1} layanan"),
    DirInShort => ("in", "masuk"),
    DirOutShort => ("out", "keluar"),
    BeamConnSingular => ("CONN", "KON"),
    BeamConnPlural => ("CONNS", "KON"),
    BeamTitleSus => ("Suspicious connection", "Koneksi mencurigakan"),
    BeamTitleUnusual => ("Unusual connection", "Koneksi tidak biasa"),
    BeamTitleNew => ("New destination", "Tujuan baru"),
    DetailDirection => ("Direction", "Arah"),
    DetailInbound => ("inbound", "masuk"),
    DetailService => ("Service", "Layanan"),
    DetailAttempts => ("Attempts", "Percobaan"),
    DetailSigner => ("Signer", "Penanda tangan"),
    DetailNone => ("none", "tidak ada"),
    DetailFileLocation => ("File location", "Lokasi file"),
    DetailProtocol => ("Protocol", "Protokol"),
    DetailFirstSeen => ("First seen", "Pertama terlihat"),
    DetailSent => ("Sent", "Terkirim"),
    DetailReceived => ("Received", "Diterima"),
    SeriesUdp => ("UDP send/recv", "UDP kirim/terima"),
    SeriesTcpConnect => ("TCP connect", "TCP keluar"),
    SeriesWfp5156 => ("WFP 5156", "WFP 5156"),
    SeriesDns => ("DNS query", "Kueri DNS"),
    SeriesTcpAccept => ("TCP accept", "TCP masuk"),
    SeriesWfp5157 => ("WFP 5157", "WFP 5157"),
    SeriesProcessStart => ("Process start", "Proses mulai"),

    // ---- Shared Tags & Verdict Chips ----
    TagUnsigned => ("unsigned", "tanpa tanda tangan"),
    TagNew => ("new", "baru"),
    TagSystem => ("system", "sistem"),
    TagTrusted => ("trusted", "dipercaya"),
    TagDefault => ("Default", "Bawaan"),
    QuarantineHeading => ("Quarantine", "Karantina"),
    SetHashProvider => ("File reputation check", "Cek reputasi file"),
    HashOff => ("Off", "Mati"),
    SetVtKey => ("VirusTotal API key", "API key VirusTotal"),
    VtKeySet => ("Saved", "Tersimpan"),
    VtKeyMissing => ("Not set", "Belum diisi"),
    VtKeyInvalid => (
        "The clipboard does not hold a VirusTotal API key (64 letters and digits). Copy it from your VirusTotal profile first.",
        "Clipboard tidak berisi API key VirusTotal (64 huruf dan angka). Salin dulu dari profil VirusTotal."
    ),
    BtnPasteKey => ("Paste key", "Tempel key"),
    NoteHashOff => (
        "Optional: check flagged apps against Defender or VirusTotal.",
        "Opsional: cek app yang ditandai ke Defender atau VirusTotal."
    ),
    NoteHashDefender => (
        "Defender scans flagged apps locally. Nothing leaves this PC.",
        "Defender memindai app yang ditandai secara lokal. Tidak ada yang keluar dari PC."
    ),
    NoteHashVt => (
        "Only the SHA-256 hash of flagged apps is sent, never the file. Copy your key, then Paste.",
        "Hanya hash SHA-256 app yang ditandai yang dikirim, bukan file-nya. Salin key, lalu Tempel."
    ),
    BtnRelease => ("Release", "Lepas"),
    QuarantineEmpty => (
        "Nothing quarantined. Right-click a connection to quarantine its app.",
        "Belum ada yang dikarantina. Klik kanan koneksi untuk mengarantina app-nya."
    ),
    CtxQuarantine => ("Quarantine app…", "Karantina app…"),
    CtxReleaseQuarantine => ("Release from quarantine", "Lepas dari karantina"),
    QuarantineConfirmTitle => ("Quarantine this app?", "Karantina app ini?"),
    QuarantineConfirmBody => (
        "{0}\n\nNetWatch will block this app in Windows Firewall (both directions) and stop it if it is running. The file is not deleted or moved. You can release it any time in Settings > Trusted > Quarantine.",
        "{0}\n\nNetWatch akan memblokir app ini di Windows Firewall (masuk dan keluar) dan menghentikannya jika sedang jalan. File tidak dihapus atau dipindah. Bisa dilepas kapan saja di Settings > Trusted > Karantina."
    ),
    QuarantineRefusedSystem => (
        "Windows system files cannot be quarantined: blocking them can cut off the whole network.",
        "File sistem Windows tidak bisa dikarantina: memblokirnya bisa memutus seluruh jaringan."
    ),
    AutostartFailed => (
        "Start with Windows could not be turned on.\n\nIt starts NetWatch as administrator without asking, so NetWatch must be in Program Files, where other programs cannot replace it. Run scripts\\install.ps1, open NetWatch from the Start menu and try again. Details are in the Log tab.",
        "Mulai bersama Windows tidak bisa dinyalakan.\n\nFitur ini menjalankan NetWatch sebagai administrator tanpa bertanya, jadi NetWatch harus ada di Program Files supaya tidak bisa diganti program lain. Jalankan scripts\\install.ps1, buka NetWatch dari menu Start, lalu coba lagi. Detailnya ada di tab Log."
    ),
    ChipAll => ("All", "Semua"),
    ChipSus => ("Sus", "Sus"),
    ChipUnusual => ("Unusual", "Tak biasa"),
    ChipNew => ("New", "Baru"),
    ChipApp => ("App", "Aplikasi"),
    ChipWindows => ("Windows", "Windows"),

    // ---- Connections Tab ----
    ModeLive => ("Live", "Aktif"),
    ModeHistory => ("History", "Riwayat"),
    DirAll => ("All", "Semua"),
    DirIn => ("In", "Masuk"),
    DirOut => ("Out", "Keluar"),
    SearchConnectionsPlaceholder => (
        "Search process, path, IP, domain, port…",
        "Cari proses, path, IP, domain, port…"
    ),
    HideLoopback => ("Hide loopback", "Sembunyikan loopback"),
    ConnTableEmpty => (
        "No connections match the active filters.",
        "Tidak ada koneksi yang cocok dengan filter aktif."
    ),
    RowSingular => ("row", "baris"),
    RowPlural => ("rows", "baris"),
    ConnDetailTitle => ("Connection", "Koneksi"),
    ConnDetailEmpty => (
        "Select a connection to inspect details",
        "Pilih satu koneksi untuk melihat detail"
    ),
    PathUnavailable => ("Path unavailable", "Path tidak tersedia"),
    DetailFrom => ("From", "Dari"),
    DetailRemote => ("Remote", "Remote"),
    DetailDomain => ("Domain", "Domain"),
    DetailLocal => ("Local", "Lokal"),
    DetailPid => ("PID", "PID"),
    DetailParent => ("Parent", "Induk"),
    DetailSentRecv => ("Sent / received", "Kirim / terima"),
    DetailFirstLastSeen => ("First / last seen", "Pertama / terakhir"),
    DetailSeenBy => ("Seen by", "Terdeteksi oleh"),
    SourceSnapshot => ("Snapshot", "Snapshot"),
    SourceSnapshotOnly => ("Snapshot only", "Hanya snapshot"),
    WhyFlaggedScore => ("Why flagged · score {0}", "Alasan ditandai · skor {0}"),
    VerdictHeading => ("Verdict", "Putusan"),
    VerdictNoteWindows => (
        "Known Windows component, signed by Microsoft.",
        "Komponen Windows dikenal, ditandatangani Microsoft."
    ),
    VerdictNoteLocal => (
        "Loopback only, never leaves this PC.",
        "Hanya loopback, tidak pernah keluar dari PC ini."
    ),
    VerdictNoteApp => (
        "Signed application, nothing unusual.",
        "Aplikasi bertanda tangan, tidak ada yang janggal."
    ),
    ActionsHeading => ("Actions", "Aksi"),
    BtnTrustProcess => ("Trust process", "Percayai proses"),
    BtnTrustDestination => ("Trust destination", "Percayai tujuan"),
    BtnOpenFileLocation => ("Open file location", "Buka lokasi file"),
    BtnCopyDetails => ("Copy details", "Salin detail"),
    BtnShowProcess => ("Show process", "Lihat proses"),
    CtxTrustProcess => (
        "Trust this process (path + signer)",
        "Percayai proses ini (path + signer)"
    ),
    CtxTrustDestination => ("Trust this destination", "Percayai tujuan ini"),
    ColTime => ("TIME", "WAKTU"),
    ColVerdict => ("VERDICT", "PUTUSAN"),
    ColDir => ("DIR", "ARAH"),
    ColProto => ("PROTO", "PROTO"),
    ColProcessPid => ("PROCESS (PID)", "PROSES (PID)"),
    ColRemote => ("REMOTE", "REMOTE"),
    ColDomain => ("DOMAIN", "DOMAIN"),
    ColPort => ("PORT", "PORT"),
    ColSentRecv => ("SENT / RECV", "KIRIM / TERIMA"),
    ColPath => ("PATH", "LOKASI"),
    ColReason => ("REASON", "ALASAN"),
    CopyBytesFmt => ("{0} sent / {1} received", "{0} terkirim / {1} diterima"),
    CopyWhyFlagged => ("Why flagged:", "Alasan ditandai:"),

    // ---- Processes Tab ----
    SearchProcessesPlaceholder => ("Filter processes…", "Saring proses…"),
    SortRisk => ("Risk", "Risiko"),
    SortTraffic => ("Traffic", "Trafik"),
    SortName => ("Name", "Nama"),
    ColProcess => ("PROCESS", "PROSES"),
    ColConns => ("CONNS", "KON"),
    ColTraffic => ("TRAFFIC", "TRAFIK"),
    NoMatchingProcesses => ("No matching processes", "Tidak ada proses yang cocok"),
    SelectProcessHint => (
        "Select a process on the left to inspect activity",
        "Pilih proses di sebelah kiri untuk melihat aktivitas"
    ),
    BtnTrust => ("Trust", "Percayai"),
    BtnOpenLocation => ("Open location", "Buka lokasi"),
    ParentTag => ("parent {0}", "induk {0}"),
    NoSignature => ("no signature", "tanpa tanda tangan"),
    TrafficLast60Min => ("Traffic · last 60 min", "Trafik · 60 menit terakhir"),
    LegendReceived => ("received", "diterima"),
    LegendSent => ("sent", "terkirim"),
    TooltipRecvSent => ("-{0}m  ·  recv {1}  ·  sent {2}", "-{0}m  ·  terima {1}  ·  kirim {2}"),
    DestinationsHeading => ("Destinations", "Tujuan"),
    ColDestination => ("DESTINATION", "TUJUAN"),
    ColBytes => ("BYTES", "BYTE"),
    ColLast => ("LAST", "TERAKHIR"),
    NoRemoteDestinations => ("No remote destinations recorded", "Belum ada tujuan remote tercatat"),
    ListeningPortsHeading => ("Listening ports", "Port listen"),
    ColOpenTo => ("OPEN TO", "TERBUKA KE"),
    OpenAllInterfaces => ("⚠ all interfaces", "⚠ semua antarmuka"),
    OpenLocalhostOnly => ("localhost only", "khusus localhost"),
    NotListening => ("Not listening on any port", "Tidak mendengarkan di port mana pun"),

    // ---- Log Tab ----
    LogChipAlerts => ("Alerts", "Peringatan"),
    LogChipNewDest => ("New destinations", "Tujuan baru"),
    LogChipTrust => ("Trust changes", "Perubahan trust"),
    LogChipCapture => ("Capture health", "Kesehatan capture"),
    RangeToday => ("Today", "Hari ini"),
    Range7Days => ("7 days", "7 hari"),
    Range30Days => ("30 days", "30 hari"),
    Range90Days => ("90 days", "90 hari"),
    SearchLogPlaceholder => ("Search log…", "Cari log…"),
    BtnExportCsv => ("Export CSV", "Ekspor CSV"),
    BtnExportJsonl => ("Export JSONL", "Ekspor JSONL"),
    LogCapBanner => (
        "Showing newest {0} entries (cap reached — narrow range or search)",
        "Menampilkan {0} entri terbaru (batas tercapai — persempit rentang atau pencarian)"
    ),
    DayToday => ("Today", "Hari ini"),
    DayYesterday => ("Yesterday", "Kemarin"),
    DayUnknown => ("Unknown date", "Tanggal tak dikenal"),
    LogNothingMatches => ("Nothing matches.", "Tidak ada yang cocok."),
    LogEntryHeading => ("Entry", "Entri"),
    LogDetailEmpty => (
        "Select a log entry to inspect its JSONL record",
        "Pilih entri log untuk melihat data JSONL"
    ),
    LogTypeLabel => ("Type", "Tipe"),
    LogTimeLabel => ("Time", "Waktu"),
    LogProcessLabel => ("Process", "Proses"),
    LogScoreLabel => ("Score", "Skor"),
    LogRawRecord => ("Raw record (JSONL)", "Data mentah (JSONL)"),
    BtnShowInConnections => ("Show in Connections", "Lihat di Koneksi"),
    BtnCopyJson => ("Copy JSON", "Salin JSON"),
    LogFileHeading => ("Log file", "File log"),
    LogFileFooter => (
        r"%ProgramData%\NetWatch\logs · kept {0} days",
        r"%ProgramData%\NetWatch\logs · disimpan {0} hari"
    ),
    LogFirstContactFmt => ("{0} first contact · {1}", "{0} kontak pertama · {1}"),
    LogInboundFmt => ("{0} → {1} inbound", "{0} → {1} masuk"),
    UnknownProcess => ("unknown", "tidak diketahui"),
    ExportCsvDialogTitle => ("Export Log as CSV", "Ekspor Log sebagai CSV"),
    ExportCsvFilter => ("CSV Files (*.csv)", "File CSV (*.csv)"),
    ExportJsonlDialogTitle => ("Export Log as JSONL", "Ekspor Log sebagai JSONL"),
    ExportJsonlFilter => ("JSON Lines (*.jsonl)", "JSON Lines (*.jsonl)"),

    // ---- Settings Tab ----
    SettingsGeneral => ("General", "Umum"),
    SettingsDetection => ("Detection rules", "Aturan deteksi"),
    SettingsTrusted => ("Trusted list", "Daftar tepercaya"),
    SettingsCapture => ("Capture", "Capture"),
    SettingsNotifications => ("Notifications", "Notifikasi"),
    SettingsDataPerf => ("Data & performance", "Data & performa"),
    SettingsAbout => ("About", "Tentang"),
    SetLanguage => ("Language", "Bahasa"),
    SetTheme => ("Theme", "Tema"),
    ThemeSystem => ("System", "Sistem"),
    ThemeLight => ("Light", "Terang"),
    ThemeDark => ("Dark", "Gelap"),
    ThemeModeSystemLabel => ("Theme: System", "Tema: Sistem"),
    ThemeModeLightLabel => ("Theme: Light", "Tema: Terang"),
    ThemeModeDarkLabel => ("Theme: Dark", "Tema: Gelap"),
    SetStartWithWindows => ("Start with Windows", "Mulai bersama Windows"),
    SetOpenDashboardOnStart => ("Open dashboard on start", "Buka dashboard saat mulai"),
    SetCloseBehavior => ("Close button behavior", "Perilaku tombol tutup"),
    SetCloseBehaviorVal => ("Exits UI (frees GPU RAM)", "Tutup UI (bebaskan RAM GPU)"),
    SetSusScore => ("Suspicious from score", "Mencurigakan mulai skor"),
    SetUnusualScore => ("Unusual from score", "Tidak biasa mulai skor"),
    SetFlagNewDest => ("Flag first contact with new destinations", "Tandai kontak pertama ke tujuan baru"),
    BtnEditRules => ("Edit rule weights (rules.toml)", "Ubah bobot aturan (rules.toml)"),
    NoteThresholds => (
        "Thresholds re-classify live. Weights stay in TOML for power users.",
        "Ambang langsung mengklasifikasi ulang. Bobot tetap di file TOML."
    ),
    TrustedNoProcesses => ("No user-trusted processes yet.", "Belum ada proses tepercaya."),
    TrustedNoDestinations => ("No user-trusted destinations yet.", "Belum ada tujuan tepercaya."),
    BtnRemove => ("Remove", "Hapus"),
    NoteTrustMatch => (
        "User entries match path + signer; defaults match signed publisher.",
        "Entri Anda cocokkan path + signer; bawaan cocokkan penerbit bertanda tangan."
    ),
    SetEtwKernel => ("ETW kernel network", "ETW kernel jaringan"),
    SetDnsCache => ("DNS client cache", "Cache DNS client"),
    SetStatusRunning => ("● running", "● berjalan"),
    SetWfpAudit => ("WFP audit (ICMP / raw sockets)", "Audit WFP (ICMP / raw socket)"),
    SetRestoreAudit => ("Restore audit policy on exit", "Kembalikan audit policy saat keluar"),
    SetAlwaysEnabled => ("Always enabled", "Selalu aktif"),
    NoteWfpAudit => (
        "WFP audit changes the Windows audit policy and is reverted on exit.",
        "Audit WFP mengubah audit policy Windows dan dikembalikan saat keluar."
    ),
    SetToastSus => ("Toast on Suspicious", "Notifikasi untuk Mencurigakan"),
    SetToastUnusual => ("Toast on Unusual", "Notifikasi untuk Tidak biasa"),
    SetToastEventsLost => ("Toast when events are lost", "Notifikasi saat event hilang"),
    SetQuietHours => ("Quiet hours", "Jam tenang"),
    SetKeepLog => ("Keep log", "Simpan log"),
    SetDashboardEffects => ("Dashboard effects", "Efek dashboard"),
    EffectsAuto => ("Auto", "Otomatis"),
    EffectsFull => ("Full", "Penuh"),
    EffectsSimple => ("Simple", "Sederhana"),
    SetFreeGpu => ("Free GPU renderer on close", "Bebaskan renderer GPU saat tutup"),
    SetFreeGpuVal => ("Enabled (separate UI process)", "Aktif (proses UI terpisah)"),
    BtnOpenLogFolder => ("Open log folder", "Buka folder log"),
    BtnResetLearned => ("Reset learned state…", "Reset data pembelajaran…"),
    BtnCancel => ("Cancel", "Batal"),
    BtnConfirmReset => ("Reset", "Reset"),
    NoteSimpleEffects => (
        "Simple = no glow (no GPU or Remote Desktop). Auto picks it for you.",
        "Sederhana = tanpa glow (tanpa GPU / Remote Desktop). Otomatis memilihkan untuk Anda."
    ),
    SetVersion => ("Version", "Versi"),
    SetDataSent => ("Data sent anywhere", "Data dikirim ke luar"),
    SetDataSentVal => ("nothing — 100% local", "tidak ada — 100% lokal"),
    SetDataSentVt => ("file hashes to VirusTotal (your choice)", "hash file ke VirusTotal (pilihanmu)"),
    NoteAbout => (
        "Local Windows network monitor. Never blocks on its own (only apps you quarantine), no telemetry.",
        "Pemantau jaringan Windows lokal. Tidak pernah memblokir sendiri (hanya app yang kamu karantina), tanpa telemetri."
    ),

    // ---- Classifier Reasons ----
    ReasonLoopback => ("Loopback", "Loopback"),
    ReasonWhitelistProcess => ("Trusted process (whitelist)", "Proses dipercaya (whitelist)"),
    ReasonWhitelistDestination => ("Trusted destination (whitelist)", "Tujuan dipercaya (whitelist)"),
    ReasonDefaultTrustedPublisher => (
        "Trusted publisher ({0})",
        "Penerbit tepercaya ({0})"
    ),
    ReasonUnsignedRiskyDir => (
        "Unsigned in risky folder",
        "Tidak ditandatangani di folder berisiko"
    ),
    ReasonSystemNameWrongLocation => (
        "System process in wrong folder: {0}",
        "Nama proses sistem di lokasi salah: {0}"
    ),
    ReasonTyposquatSystemName => (
        "Mimics system process: {0}",
        "Nama mirip proses sistem (typosquat): {0}"
    ),
    ReasonLolbinOutbound => (
        "LOLBin outbound ({0})",
        "LOLBin membuat koneksi keluar ({0})"
    ),
    ReasonSuspiciousParentLolbin => (
        "Suspicious parent ({0} -> {1})",
        "Parent mencurigakan ({0} -> {1})"
    ),
    ReasonOpenListenUntrusted => (
        "Open listen ({0}:{1})",
        "Listen terbuka ({0}:{1})"
    ),
    ReasonSuspiciousPort => (
        "Suspicious port ({0})",
        "Port mencurigakan ({0})"
    ),
    ReasonRdpInboundInternet => (
        "Inbound RDP from internet",
        "RDP inbound dari internet"
    ),
    ReasonBeaconing => (
        "Beaconing pattern (regular interval)",
        "Pola beaconing (interval sangat teratur)"
    ),
    ReasonWfpBlockedRepeated => (
        "Blocked by firewall {0}x (WFP 5157)",
        "Diblokir firewall {0}x (WFP 5157)"
    ),
    ReasonWfpBlockedOnce => (
        "Blocked by firewall (WFP 5157)",
        "Diblokir firewall (WFP 5157)"
    ),
    ReasonWindowsCommon => (
        "Windows normal",
        "Windows normal"
    ),
    ReasonRawIpNoDnsHeadless => (
        "Raw IP, no DNS (background)",
        "IP mentah tanpa DNS (proses latar)"
    ),
    ReasonUntrustedVendor => (
        "Untrusted signer ({0})",
        "Signer belum dipercaya ({0})"
    ),
    ReasonUnsignedFile => (
        "Unsigned executable",
        "File tidak ditandatangani"
    ),
    ReasonUncommonPort => (
        "Uncommon port ({0})",
        "Port tujuan tidak umum ({0})"
    ),
    ReasonFirstSeenProcess => (
        "First-seen process",
        "Proses baru pertama kali terlihat"
    ),
    ReasonOpenListenSigned => (
        "Listens on all interfaces ({0}:{1}), signed app",
        "Listen di semua interface ({0}:{1}), app bertanda tangan"
    ),
    ReasonHashMalicious => (
        "Known malware hash ({0})",
        "Hash dikenal sebagai malware ({0})"
    ),
    ReasonHashClean => (
        "Hash checked clean ({0})",
        "Hash dicek bersih ({0})"
    ),
    ReasonNormalApp => (
        "Normal application",
        "Aplikasi normal"
    ),
}

/// Format a localized template containing `{0}`.
pub fn tf1(lang: LanguageSetting, key: StrKey, a0: impl fmt::Display) -> String {
    t(lang, key).replace("{0}", &a0.to_string())
}

/// Format a localized template containing `{0}` and `{1}`.
pub fn tf2(
    lang: LanguageSetting,
    key: StrKey,
    a0: impl fmt::Display,
    a1: impl fmt::Display,
) -> String {
    t(lang, key)
        .replace("{0}", &a0.to_string())
        .replace("{1}", &a1.to_string())
}

/// Format a localized template containing `{0}`, `{1}`, and `{2}`.
pub fn tf3(
    lang: LanguageSetting,
    key: StrKey,
    a0: impl fmt::Display,
    a1: impl fmt::Display,
    a2: impl fmt::Display,
) -> String {
    t(lang, key)
        .replace("{0}", &a0.to_string())
        .replace("{1}", &a1.to_string())
        .replace("{2}", &a2.to_string())
}

/// Machine-readable classifier reason identifier so reasons can be rendered in EN or ID live
/// while JSONL logs always write readable English text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasonKey {
    Loopback,
    WhitelistProcess,
    WhitelistDestination,
    DefaultTrustedPublisher,
    UnsignedRiskyDir,
    SystemNameWrongLocation,
    TyposquatSystemName,
    LolbinOutbound,
    SuspiciousParentLolbin,
    OpenListenUntrusted,
    SuspiciousPort,
    RdpInboundInternet,
    Beaconing,
    WfpBlockedRepeated,
    WfpBlockedOnce,
    WindowsCommon,
    RawIpNoDnsHeadless,
    UntrustedVendor,
    UnsignedFile,
    UncommonPort,
    FirstSeenProcess,
    OpenListenSigned,
    HashMalicious,
    HashClean,
    NormalApp,
    /// Free-text fallback (e.g., offline demo fixtures).
    Custom,
}

impl ReasonKey {
    /// Signals strong enough on their own to justify a Suspicious alert. Weak signals (unknown
    /// vendor, unsigned file, uncommon port, first-seen process, raw IP without DNS) add up fast
    /// for ordinary apps, so without at least one strong signal a high score stays Unusual
    /// (owner: every alert must be really sure, not just "something new").
    pub fn is_strong_signal(self) -> bool {
        matches!(
            self,
            ReasonKey::UnsignedRiskyDir
                | ReasonKey::SystemNameWrongLocation
                | ReasonKey::TyposquatSystemName
                | ReasonKey::LolbinOutbound
                | ReasonKey::SuspiciousParentLolbin
                | ReasonKey::OpenListenUntrusted
                | ReasonKey::SuspiciousPort
                | ReasonKey::RdpInboundInternet
                | ReasonKey::Beaconing
                | ReasonKey::WfpBlockedRepeated
                | ReasonKey::HashMalicious
        )
    }

    pub const ALL_BUILTIN: &'static [ReasonKey] = &[
        ReasonKey::Loopback,
        ReasonKey::WhitelistProcess,
        ReasonKey::WhitelistDestination,
        ReasonKey::DefaultTrustedPublisher,
        ReasonKey::UnsignedRiskyDir,
        ReasonKey::SystemNameWrongLocation,
        ReasonKey::TyposquatSystemName,
        ReasonKey::LolbinOutbound,
        ReasonKey::SuspiciousParentLolbin,
        ReasonKey::OpenListenUntrusted,
        ReasonKey::SuspiciousPort,
        ReasonKey::RdpInboundInternet,
        ReasonKey::Beaconing,
        ReasonKey::WfpBlockedRepeated,
        ReasonKey::WfpBlockedOnce,
        ReasonKey::WindowsCommon,
        ReasonKey::RawIpNoDnsHeadless,
        ReasonKey::UntrustedVendor,
        ReasonKey::UnsignedFile,
        ReasonKey::UncommonPort,
        ReasonKey::FirstSeenProcess,
        ReasonKey::OpenListenSigned,
        ReasonKey::HashMalicious,
        ReasonKey::HashClean,
        ReasonKey::NormalApp,
    ];

    pub const fn str_key(self) -> Option<StrKey> {
        match self {
            ReasonKey::Loopback => Some(StrKey::ReasonLoopback),
            ReasonKey::WhitelistProcess => Some(StrKey::ReasonWhitelistProcess),
            ReasonKey::WhitelistDestination => Some(StrKey::ReasonWhitelistDestination),
            ReasonKey::DefaultTrustedPublisher => Some(StrKey::ReasonDefaultTrustedPublisher),
            ReasonKey::UnsignedRiskyDir => Some(StrKey::ReasonUnsignedRiskyDir),
            ReasonKey::SystemNameWrongLocation => Some(StrKey::ReasonSystemNameWrongLocation),
            ReasonKey::TyposquatSystemName => Some(StrKey::ReasonTyposquatSystemName),
            ReasonKey::LolbinOutbound => Some(StrKey::ReasonLolbinOutbound),
            ReasonKey::SuspiciousParentLolbin => Some(StrKey::ReasonSuspiciousParentLolbin),
            ReasonKey::OpenListenUntrusted => Some(StrKey::ReasonOpenListenUntrusted),
            ReasonKey::SuspiciousPort => Some(StrKey::ReasonSuspiciousPort),
            ReasonKey::RdpInboundInternet => Some(StrKey::ReasonRdpInboundInternet),
            ReasonKey::Beaconing => Some(StrKey::ReasonBeaconing),
            ReasonKey::WfpBlockedRepeated => Some(StrKey::ReasonWfpBlockedRepeated),
            ReasonKey::WfpBlockedOnce => Some(StrKey::ReasonWfpBlockedOnce),
            ReasonKey::WindowsCommon => Some(StrKey::ReasonWindowsCommon),
            ReasonKey::RawIpNoDnsHeadless => Some(StrKey::ReasonRawIpNoDnsHeadless),
            ReasonKey::UntrustedVendor => Some(StrKey::ReasonUntrustedVendor),
            ReasonKey::UnsignedFile => Some(StrKey::ReasonUnsignedFile),
            ReasonKey::UncommonPort => Some(StrKey::ReasonUncommonPort),
            ReasonKey::FirstSeenProcess => Some(StrKey::ReasonFirstSeenProcess),
            ReasonKey::OpenListenSigned => Some(StrKey::ReasonOpenListenSigned),
            ReasonKey::HashMalicious => Some(StrKey::ReasonHashMalicious),
            ReasonKey::HashClean => Some(StrKey::ReasonHashClean),
            ReasonKey::NormalApp => Some(StrKey::ReasonNormalApp),
            ReasonKey::Custom => None,
        }
    }
}

/// Structured classifier reason (`key` + optional interpolation `args`) stored on connections
/// and sent over IPC so the UI and tray can render it in either English or Indonesian.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reason {
    pub key: ReasonKey,
    #[serde(default)]
    pub args: Vec<String>,
}

impl Reason {
    pub const fn simple(key: ReasonKey) -> Self {
        Self {
            key,
            args: Vec::new(),
        }
    }

    pub fn with_arg(key: ReasonKey, arg: impl Into<String>) -> Self {
        Self {
            key,
            args: vec![arg.into()],
        }
    }

    pub fn with_args(key: ReasonKey, args: Vec<String>) -> Self {
        Self { key, args }
    }

    pub fn custom(text: impl Into<String>) -> Self {
        Self {
            key: ReasonKey::Custom,
            args: vec![text.into()],
        }
    }

    /// Render this reason into human-readable text in `lang`.
    pub fn format(&self, lang: LanguageSetting) -> String {
        let Some(sk) = self.key.str_key() else {
            return self.args.first().cloned().unwrap_or_default();
        };
        let mut text = t(lang, sk).to_string();
        for (idx, arg) in self.args.iter().enumerate() {
            let placeholder = format!("{{{idx}}}");
            text = text.replace(&placeholder, arg);
        }
        text
    }

    /// Always render in English (used for JSONL log readability).
    pub fn to_english(&self) -> String {
        self.format(LanguageSetting::En)
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_english())
    }
}

/// Format a slice of reasons into a single `"; "`-separated string in `lang`.
pub fn format_reasons_list(reasons: &[Reason], lang: LanguageSetting) -> String {
    reasons
        .iter()
        .map(|r| r.format(lang))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn every_key_has_non_empty_en_and_id() {
        assert!(!StrKey::ALL.is_empty());
        for &key in StrKey::ALL {
            let en = t(LanguageSetting::En, key);
            let id = t(LanguageSetting::Id, key);
            assert!(!en.trim().is_empty(), "Missing EN text for {:?}", key);
            assert!(!id.trim().is_empty(), "Missing ID text for {:?}", key);
        }
    }

    #[test]
    fn every_reason_key_formats_in_both_languages() {
        for &rk in ReasonKey::ALL_BUILTIN {
            let r = Reason::with_args(rk, vec!["arg0".into(), "arg1".into()]);
            let en = r.format(LanguageSetting::En);
            let id = r.format(LanguageSetting::Id);
            assert!(!en.trim().is_empty(), "Empty EN reason for {:?}", rk);
            assert!(!id.trim().is_empty(), "Empty ID reason for {:?}", rk);
            assert!(
                !en.contains("{0}") && !en.contains("{1}"),
                "Unreplaced placeholder in EN: {en}"
            );
            assert!(
                !id.contains("{0}") && !id.contains("{1}"),
                "Unreplaced placeholder in ID: {id}"
            );
        }
        let custom = Reason::custom("Custom demo reason");
        assert_eq!(custom.format(LanguageSetting::En), "Custom demo reason");
        assert_eq!(custom.format(LanguageSetting::Id), "Custom demo reason");
    }

    /// Extract double-quoted string literals from non-comment Rust lines so Indonesian code
    /// comments remain allowed while hard-coded Indonesian UI text is caught automatically.
    fn extract_code_string_literals(src: &str) -> Vec<(usize, String)> {
        let mut results = Vec::new();
        for (line_idx, raw_line) in src.lines().enumerate() {
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            let chars: Vec<char> = raw_line.chars().collect();
            let mut i = 0;
            while i < chars.len() {
                // Stop scanning at inline `//` comment outside string literals.
                if chars[i] == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
                    break;
                }
                if chars[i] == '"' {
                    let mut lit = String::new();
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == '\\' && i + 1 < chars.len() {
                            lit.push(chars[i]);
                            lit.push(chars[i + 1]);
                            i += 2;
                            continue;
                        }
                        if chars[i] == '"' {
                            i += 1;
                            break;
                        }
                        lit.push(chars[i]);
                        i += 1;
                    }
                    results.push((line_idx + 1, lit));
                } else {
                    i += 1;
                }
            }
        }
        results
    }

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    #[test]
    fn ui_and_core_sources_have_no_leftover_indonesian_ui_words() {
        let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir.join("ui"), &mut files);
        files.push(src_dir.join("tray_host.rs"));
        files.push(src_dir.join("core_app.rs"));
        files.push(src_dir.join("classify.rs"));
        assert!(!files.is_empty(), "expected Rust files in src/ui");

        const FORBIDDEN: &[&str] = &[
            "Jeda",
            "Keluar",
            "Percayai",
            "Buka",
            "Tidak ditandatangani",
            "Koneksi",
            "Aman",
            "Aplikasi normal",
            "Pemantauan",
            "Lanjutkan",
            "Matikan",
            "Aktifkan",
            "Mencurigakan",
            "Tema: Sistem",
            "Tema: Terang",
            "Tema: Gelap",
            "Izin WFP",
        ];

        let mut violations = Vec::new();
        for path in files {
            let content = fs::read_to_string(&path).expect("read source file");
            for (line_no, lit) in extract_code_string_literals(&content) {
                for &word in FORBIDDEN {
                    if lit.contains(word) {
                        violations.push(format!(
                            "{}:{}: literal {:?} contains forbidden Indonesian UI word {:?}",
                            path.display(),
                            line_no,
                            lit,
                            word
                        ));
                    }
                }
            }
        }

        assert!(
            violations.is_empty(),
            "Found leftover Indonesian UI strings:\n{}",
            violations.join("\n")
        );
    }
}
