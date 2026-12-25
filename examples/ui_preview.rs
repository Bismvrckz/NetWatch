//! Offline UI preview for NetWatch (no admin privileges, no elevated core pipe required).
//!
//! Drives the exact same `netwatch::ui::window` frame, Overview layout, Connections tab,
//! and Direct2D backend with realistic demo data matching `design/mockup/index.html`.
//!
//! Usage:
//! - Interactive window:
//!     `cargo run --release --example ui_preview`
//! - Export 1440×900 PNG previews for visual inspection:
//!     `cargo run --release --example ui_preview -- --png design/ui-preview`

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result, anyhow};
use chrono::NaiveDate;
use netwatch::config::{
    LanguageSetting, SettingsConfig, ThemeSetting, WhitelistedDestination, WhitelistedProcess,
};
use netwatch::ipc::protocol::{ConnectionDto, SnapshotDto, UiToCore, WhitelistDto};
use netwatch::logger::{LogEntry, LogEventType};
use netwatch::model::{ConnSource, ConnectionKey, Direction, Proto, Verdict};
use netwatch::processes::aggregate_processes;
use netwatch::stats::{EventKind, EventRateSnapshot, ProcessByteSnapshot, SecondRateStats};
use netwatch::strings::{Reason, ReasonKey};
use netwatch::ui::anim::{
    AnimBank, AnimKey, DUR_TAB_FADE_MS, TAB_FADE_FROM, DUR_TAB_SLIDE_MS,
};
use netwatch::ui::d2d::{D2dRenderer, ScrollingStripParams};
use netwatch::ui::data_source::{UiDataSource, UiEvent};
use netwatch::ui::effects::EffectsMode;
use netwatch::ui::layout::beams::layout_beams;
use netwatch::ui::layout::beams_motion::BeamsInterpolator;
use netwatch::ui::layout::events::{EventRatePoint, EventsInterpolator};
use netwatch::ui::layout::frame::{
    FrameHit, FrameInput, Tab, frame_colors, frame_hit_hover_id, layout_frame,
    layout_frame_animated,
};
use netwatch::ui::overview::{
    build_overview_events_strip_shapes,
    layout_overview_events_overlay_only, layout_overview_split, overview_panels, snapshot_to_beams,
    snapshot_to_events, snapshot_to_flow, snapshot_to_status,
};
use netwatch::ui::panels::ConnectionsFilterState;
use netwatch::ui::shapes::{BlendMode, Point, all_shapes_finite};
use netwatch::ui::tabs::log::LogTabState;
use netwatch::ui::tabs::processes::ProcessesTabState;
use netwatch::ui::tabs::settings::SettingsTabState;
use netwatch::ui::window::{
    DashboardSceneInput, build_dashboard_scene, build_dashboard_scene_animated,
    count_connections_by_verdict, run_ui_window_with_source,
};

const PREVIEW_W: u32 = 1440;
const PREVIEW_H: u32 = 900;
const WIDE_PREVIEW_W: u32 = 2000;
const WIDE_PREVIEW_H: u32 = 1000;
const SMALL_SETTINGS_W: u32 = 1000;
const SMALL_SETTINGS_H: u32 = 620;

/// Deterministic Park-Miller LCG matching `design/mockup/index.html`.
struct MockRng(u64);
impl MockRng {
    fn next(&mut self) -> f64 {
        self.0 = (self.0 * 16_807) % 2_147_483_647;
        self.0 as f64 / 2_147_483_647.0
    }
}

fn burst(s: f64, at: f64, h: f64, w: f64) -> f64 {
    h * (-((s - at).powi(2)) / w).exp()
}

/// Build a rich [`SnapshotDto`] mirroring the sample scenario in `design/mockup/index.html`.
pub fn demo_snapshot() -> SnapshotDto {
    // Fixed reference timestamp so clock labels match the mockup (around 14:02 local / UTC+7).
    // 2026-12-14T14:02:11+07:00 = 2026-12-14T07:02:11Z
    let now_unix_ms: u64 = 1_797_231_731_000;
    let mins_ago = |m: u64| now_unix_ms.saturating_sub(m * 60_000);

    let mut connections = Vec::with_capacity(220);

    // Helper to create a ConnectionDto cleanly.
    #[allow(clippy::too_many_arguments)]
    let mk = |pid: u32,
              proto: Proto,
              local_port: u16,
              remote_ip: Ipv4Addr,
              remote_port: u16,
              proc_name: &str,
              path: &str,
              service: Option<&str>,
              signer: &str,
              domain: Option<&str>,
              dir: Direction,
              sent: u64,
              recv: u64,
              verdict: Verdict,
              score: u8,
              is_new: bool,
              unix_ms: u64,
              reasons: Vec<(Reason, i32)>|
     -> ConnectionDto {
        ConnectionDto {
            key: ConnectionKey {
                pid,
                proto,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                local_port,
                remote_addr: IpAddr::V4(remote_ip),
                remote_port,
            },
            process_name: proc_name.to_string(),
            process_path: Some(path.to_string()),
            parent_name: Some(match proc_name {
                "updater_x.exe" | "powershell.exe" => "cmd.exe ← explorer.exe",
                "svchost.exe" | "MsMpEng.exe" => "services.exe",
                "node.exe" => "Code.exe",
                "postgres.exe" => "pg_ctl.exe",
                _ => "explorer.exe",
            }
            .to_string()),
            service_name: service.map(str::to_string),
            signer: signer.to_string(),
            domain: domain.map(str::to_string),
            direction: dir,
            source: ConnSource::Etw,
            bytes_sent: sent,
            bytes_recv: recv,
            packets_sent: (sent / 512).max(1),
            packets_recv: (recv / 512).max(1),
            first_seen_unix_ms: unix_ms,
            first_seen_ms: 1000,
            last_seen_ms: 2000,
            closed: false,
            is_new_destination: is_new,
            verdict,
            score,
            reasons,
        }
    };

    // 1. Put one representative row of each key verdict/scenario first so the Connections table
    //    immediately shows SUS, UNUSUAL, NEW, WIN, and APP rows (just like `design/mockup/index.html`).
    // Suspicious #1: updater_x.exe -> 203.0.113.77:4444 (48 min ago -> minute ~12)
    connections.push(mk(
        9120,
        Proto::Tcp,
        51344,
        Ipv4Addr::new(203, 0, 113, 77),
        4444,
        "updater_x.exe",
        r"C:\Users\user\AppData\Local\Temp\updater_x.exe",
        None,
        "",
        None,
        Direction::Outbound,
        12_700,
        220,
        Verdict::Suspicious,
        87,
        false,
        mins_ago(48),
        vec![
            (Reason::simple(ReasonKey::UnsignedRiskyDir), 40),
            (Reason::with_arg(ReasonKey::SuspiciousPort, "4444"), 30),
            (Reason::simple(ReasonKey::RawIpNoDnsHeadless), 17),
        ],
    ));

    // Suspicious #2 (lead row): svchost.exe (RemoteRegistry) inbound SMB 445
    connections.push(mk(
        1240,
        Proto::Tcp,
        445,
        Ipv4Addr::new(198, 51, 100, 9),
        445,
        "svchost.exe",
        r"C:\Windows\System32\svchost.exe",
        Some("RemoteRegistry"),
        "Microsoft Windows",
        None,
        Direction::Inbound,
        3_100,
        1_800,
        Verdict::Suspicious,
        72,
        false,
        mins_ago(19),
        vec![
            (Reason::custom("Inbound SMB from public internet"), 50),
            (Reason::custom("Service rarely used (RemoteRegistry)"), 22),
        ],
    ));

    // Unusual #1 (lead row): node.exe -> 198.51.100.200:9999 UDP
    connections.push(mk(
        7732,
        Proto::Udp,
        61022,
        Ipv4Addr::new(198, 51, 100, 200),
        9999,
        "node.exe",
        r"C:\Program Files\nodejs\node.exe",
        None,
        "OpenJS Foundation",
        None,
        Direction::Outbound,
        655_000,
        0,
        Verdict::Unusual,
        35,
        false,
        mins_ago(10),
        vec![
            (Reason::with_arg(ReasonKey::UncommonPort, "9999"), 20),
            (Reason::custom("40 connections in 10 s"), 15),
        ],
    ));

    // Unusual #2 (lead row): powershell.exe -> files.example.net:443
    connections.push(mk(
        6604,
        Proto::Tcp,
        51290,
        Ipv4Addr::new(203, 0, 113, 15),
        443,
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        None,
        "Microsoft Windows",
        Some("files.example.net"),
        Direction::Outbound,
        90_100,
        1_260_000,
        Verdict::Unusual,
        48,
        false,
        mins_ago(33),
        vec![
            (Reason::with_arg(ReasonKey::LolbinOutbound, "powershell.exe"), 30),
            (
                Reason::with_args(
                    ReasonKey::SuspiciousParentLolbin,
                    vec!["cmd.exe".into(), "powershell.exe".into()],
                ),
                18,
            ),
        ],
    ));

    // New destination (lead rows): Code.exe, Discord.exe, steam.exe
    connections.push(mk(
        3920,
        Proto::Tcp,
        51281,
        Ipv4Addr::new(198, 51, 100, 60),
        443,
        "Code.exe",
        r"C:\Users\user\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        None,
        "Microsoft Corporation",
        Some("marketplace.example.org"),
        Direction::Outbound,
        2_100,
        18_400,
        Verdict::App,
        12,
        true,
        mins_ago(54),
        vec![(Reason::custom("First contact with this destination"), 12)],
    ));
    connections.push(mk(
        4488,
        Proto::Udp,
        54000,
        Ipv4Addr::new(198, 51, 100, 81),
        50003,
        "Discord.exe",
        r"C:\Users\user\AppData\Local\Discord\Discord.exe",
        None,
        "Discord Inc.",
        Some("voice-31.example.net"),
        Direction::Outbound,
        40_000,
        410_000,
        Verdict::App,
        20,
        true,
        mins_ago(39),
        vec![(Reason::custom("First contact with this destination"), 20)],
    ));
    connections.push(mk(
        2780,
        Proto::Tcp,
        55100,
        Ipv4Addr::new(198, 51, 100, 92),
        443,
        "steam.exe",
        r"C:\Program Files (x86)\Steam\steam.exe",
        None,
        "Valve Corp.",
        Some("cdn.example.org"),
        Direction::Outbound,
        4_200,
        23_500,
        Verdict::App,
        9,
        true,
        mins_ago(5),
        vec![(Reason::custom("First contact with this destination"), 9)],
    ));

    // Representative WIN & APP rows right below the alerts in Connections table.
    connections.push(mk(
        1250,
        Proto::Icmp,
        0,
        Ipv4Addr::new(192, 168, 1, 1),
        0,
        "svchost.exe",
        r"C:\Windows\System32\svchost.exe",
        Some("NlaSvc"),
        "Microsoft Windows",
        None,
        Direction::Outbound,
        64,
        64,
        Verdict::WindowsCommon,
        0,
        false,
        mins_ago(2),
        vec![(Reason::simple(ReasonKey::WindowsCommon), 0)],
    ));
    connections.push(mk(
        5120,
        Proto::Tcp,
        56000,
        Ipv4Addr::new(203, 0, 113, 40),
        443,
        "firefox.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        None,
        "Mozilla Corporation",
        Some("www.example.com"),
        Direction::Outbound,
        12_000,
        420_000,
        Verdict::App,
        0,
        false,
        mins_ago(6),
        vec![(Reason::simple(ReasonKey::NormalApp), 0)],
    ));
    connections.push(mk(
        7732,
        Proto::Tcp,
        61500,
        Ipv4Addr::new(198, 51, 100, 210),
        443,
        "node.exe",
        r"C:\Program Files\nodejs\node.exe",
        None,
        "OpenJS Foundation",
        Some("registry.example.org"),
        Direction::Outbound,
        4_800,
        92_000,
        Verdict::App,
        0,
        false,
        mins_ago(11),
        vec![],
    ));
    connections.push(mk(
        1220,
        Proto::Tcp,
        53000,
        Ipv4Addr::new(198, 51, 100, 30),
        443,
        "svchost.exe",
        r"C:\Windows\System32\svchost.exe",
        Some("wuauserv"),
        "Microsoft Windows",
        Some("update.example.com"),
        Direction::Outbound,
        4_200,
        180_000,
        Verdict::WindowsCommon,
        0,
        false,
        mins_ago(8),
        vec![],
    ));
    connections.push(mk(
        6020,
        Proto::Tcp,
        58000,
        Ipv4Addr::new(198, 51, 100, 120),
        443,
        "Spotify.exe",
        r"C:\Program Files\Spotify.exe",
        None,
        "Spotify AB",
        Some("audio.example.net"),
        Direction::Outbound,
        8_000,
        640_000,
        Verdict::App,
        0,
        false,
        mins_ago(15),
        vec![],
    ));
    connections.push(mk(
        3300,
        Proto::Tcp,
        58002,
        Ipv4Addr::new(198, 51, 100, 122),
        443,
        "MsMpEng.exe",
        r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe",
        Some("WinDefend"),
        "Microsoft Windows",
        Some("defs.example.com"),
        Direction::Outbound,
        3_200,
        148_000,
        Verdict::WindowsCommon,
        0,
        false,
        mins_ago(16),
        vec![],
    ));
    connections.push(mk(
        5544,
        Proto::Tcp,
        58001,
        Ipv4Addr::new(198, 51, 100, 121),
        443,
        "OneDrive.exe",
        r"C:\Program Files\OneDrive.exe",
        None,
        "Microsoft Corporation",
        Some("sync.example.com"),
        Direction::Outbound,
        18_400,
        74_000,
        Verdict::App,
        0,
        false,
        mins_ago(17),
        vec![],
    ));

    // Remaining burst entries (for beam fibre counts and Overview aggregation):
    // 2. svchost.exe RemoteRegistry remaining 13 attempts (total 14)
    for k in 1..14u16 {
        connections.push(mk(
            1240,
            Proto::Tcp,
            445,
            Ipv4Addr::new(198, 51, 100, 9),
            445,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            Some("RemoteRegistry"),
            "Microsoft Windows",
            None,
            Direction::Inbound,
            220,
            130,
            Verdict::Suspicious,
            72,
            false,
            mins_ago(19) + (k as u64) * 500,
            vec![
                (Reason::custom("Inbound SMB from public internet"), 50),
                (Reason::custom("Service rarely used (RemoteRegistry)"), 22),
            ],
        ));
    }

    // 3. powershell.exe remaining 2 connections (total 3)
    for k in 1..3u16 {
        connections.push(mk(
            6604,
            Proto::Tcp,
            51290 + k,
            Ipv4Addr::new(203, 0, 113, 15),
            443,
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            None,
            "Microsoft Windows",
            Some("files.example.net"),
            Direction::Outbound,
            30_000,
            420_000,
            Verdict::Unusual,
            48,
            false,
            mins_ago(33) + (k as u64) * 1000,
            vec![
                (Reason::with_arg(ReasonKey::LolbinOutbound, "powershell.exe"), 30),
                (
                    Reason::with_args(
                        ReasonKey::SuspiciousParentLolbin,
                        vec!["cmd.exe".into(), "powershell.exe".into()],
                    ),
                    18,
                ),
            ],
        ));
    }

    // 4. node.exe remaining 39 UDP burst connections (total 40)
    for k in 1..40u16 {
        connections.push(mk(
            7732,
            Proto::Udp,
            61000 + k,
            Ipv4Addr::new(198, 51, 100, 200),
            9999,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            None,
            "OpenJS Foundation",
            None,
            Direction::Outbound,
            16_400,
            0,
            Verdict::Unusual,
            35,
            false,
            mins_ago(10) + (k as u64) * 200,
            vec![
                (Reason::with_arg(ReasonKey::UncommonPort, "9999"), 20),
                (Reason::custom("40 connections in 10 s"), 15),
            ],
        ));
    }

    // 5. Remaining new-destination burst connections
    connections.push(mk(
        3920,
        Proto::Tcp,
        51282,
        Ipv4Addr::new(198, 51, 100, 60),
        443,
        "Code.exe",
        r"C:\Users\user\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        None,
        "Microsoft Corporation",
        Some("marketplace.example.org"),
        Direction::Outbound,
        1_050,
        9_200,
        Verdict::App,
        12,
        true,
        mins_ago(54) + 1000,
        vec![(Reason::custom("First contact with this destination"), 12)],
    ));
    for k in 1..6u16 {
        connections.push(mk(
            4488,
            Proto::Udp,
            54000 + k,
            Ipv4Addr::new(198, 51, 100, 81),
            50003,
            "Discord.exe",
            r"C:\Users\user\AppData\Local\Discord\Discord.exe",
            None,
            "Discord Inc.",
            Some("voice-31.example.net"),
            Direction::Outbound,
            40_000,
            410_000,
            Verdict::App,
            20,
            true,
            mins_ago(39) + (k as u64) * 800,
            vec![(Reason::custom("First contact with this destination"), 20)],
        ));
    }
    for k in 1..4u16 {
        connections.push(mk(
            2780,
            Proto::Tcp,
            55100 + k,
            Ipv4Addr::new(198, 51, 100, 92),
            443,
            "steam.exe",
            r"C:\Program Files (x86)\Steam\steam.exe",
            None,
            "Valve Corp.",
            Some("cdn.example.org"),
            Direction::Outbound,
            4_200,
            23_500,
            Verdict::App,
            9,
            true,
            mins_ago(5) + (k as u64) * 700,
            vec![(Reason::custom("First contact with this destination"), 9)],
        ));
    }

    // 6. Normal traffic for svchost.exe (multiple PIDs/services), firefox.exe, powershell.exe, etc.
    //    Totals ~214 active connections matching mockup's status bar!
    for k in 0..40u16 {
        let svc = match k % 9 {
            0..=4 => "Dnscache",
            5 => "wuauserv",
            6 => "W32Time",
            7 => "NlaSvc",
            _ => "BITS",
        };
        connections.push(mk(
            1200 + (k % 12) as u32 * 10,
            Proto::Udp,
            52000 + k,
            Ipv4Addr::new(192, 168, 1, 1),
            53,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            Some(svc),
            "Microsoft Windows",
            None,
            Direction::Outbound,
            240,
            520,
            Verdict::WindowsCommon,
            0,
            false,
            mins_ago(2) + (k as u64) * 200,
            vec![],
        ));
    }
    for k in 0..12u16 {
        connections.push(mk(
            1220,
            Proto::Tcp,
            53000 + k,
            Ipv4Addr::new(198, 51, 100, 30),
            443,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            Some("wuauserv"),
            "Microsoft Windows",
            Some("update.example.com"),
            Direction::Outbound,
            4_200,
            180_000,
            Verdict::WindowsCommon,
            0,
            false,
            mins_ago(8) + (k as u64) * 400,
            vec![],
        ));
    }
    connections.push(mk(
        1250,
        Proto::Udp,
        53123,
        Ipv4Addr::new(198, 51, 100, 44),
        123,
        "svchost.exe",
        r"C:\Windows\System32\svchost.exe",
        Some("W32Time"),
        "Microsoft Windows",
        Some("time.example.com"),
        Direction::Outbound,
        96,
        96,
        Verdict::WindowsCommon,
        0,
        false,
        mins_ago(14),
        vec![],
    ));
    // powershell.exe also touches update.example.com and 192.168.1.1 (matching mockup flow links)
    connections.push(mk(
        6604,
        Proto::Tcp,
        51310,
        Ipv4Addr::new(198, 51, 100, 30),
        443,
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        None,
        "Microsoft Windows",
        Some("update.example.com"),
        Direction::Outbound,
        1_800,
        6_400,
        Verdict::WindowsCommon,
        0,
        false,
        mins_ago(30),
        vec![],
    ));

    // firefox.exe normal browsing connections (31 connections across www.example.com, cdn.example.org, DNS)
    for k in 0..18u16 {
        connections.push(mk(
            5120,
            Proto::Tcp,
            56000 + k,
            Ipv4Addr::new(203, 0, 113, 40 + (k % 5) as u8),
            443,
            "firefox.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            None,
            "Mozilla Corporation",
            Some("www.example.com"),
            Direction::Outbound,
            12_000,
            420_000,
            Verdict::App,
            0,
            false,
            mins_ago(6) + (k as u64) * 300,
            vec![],
        ));
    }
    for k in 0..9u16 {
        connections.push(mk(
            5120,
            Proto::Tcp,
            56100 + k,
            Ipv4Addr::new(198, 51, 100, 92),
            443,
            "firefox.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            None,
            "Mozilla Corporation",
            Some("cdn.example.org"),
            Direction::Outbound,
            3_400,
            240_000,
            Verdict::App,
            0,
            false,
            mins_ago(4) + (k as u64) * 300,
            vec![],
        ));
    }
    for k in 0..4u16 {
        connections.push(mk(
            5120,
            Proto::Udp,
            56200 + k,
            Ipv4Addr::new(192, 168, 1, 1),
            53,
            "firefox.exe",
            r"C:\Program Files\Mozilla Firefox\firefox.exe",
            None,
            "Mozilla Corporation",
            None,
            Direction::Outbound,
            180,
            420,
            Verdict::App,
            0,
            false,
            mins_ago(3) + (k as u64) * 200,
            vec![],
        ));
    }

    // Background normal apps + loopback to reach ~214 active connections.
    for k in 0..50u16 {
        let (proc, pid, path, signer, dom) = match k % 5 {
            0 => (
                "Spotify.exe",
                6020,
                r"C:\Program Files\Spotify.exe",
                "Spotify AB",
                "audio.example.net",
            ),
            1 => (
                "OneDrive.exe",
                5544,
                r"C:\Program Files\OneDrive.exe",
                "Microsoft Corporation",
                "sync.example.com",
            ),
            2 => (
                "MsMpEng.exe",
                3300,
                r"C:\ProgramData\Microsoft\Windows Defender\MsMpEng.exe",
                "Microsoft Windows",
                "defs.example.com",
            ),
            3 => (
                "Discord.exe",
                4488,
                r"C:\Users\user\AppData\Local\Discord\Discord.exe",
                "Discord Inc.",
                "gateway.example.net",
            ),
            _ => (
                "Code.exe",
                3920,
                r"C:\Users\user\AppData\Local\Programs\Microsoft VS Code\Code.exe",
                "Microsoft Corporation",
                "api.example.org",
            ),
        };
        connections.push(mk(
            pid,
            Proto::Tcp,
            58000 + k,
            Ipv4Addr::new(198, 51, 100, 120 + (k % 20) as u8),
            443,
            proc,
            path,
            None,
            signer,
            Some(dom),
            Direction::Outbound,
            8_000,
            64_000,
            if proc == "MsMpEng.exe" {
                Verdict::WindowsCommon
            } else {
                Verdict::App
            },
            0,
            false,
            mins_ago(15) + (k as u64) * 500,
            vec![],
        ));
    }
    for k in 0..9u16 {
        connections.push(mk(
            1720,
            Proto::Tcp,
            59000 + k,
            Ipv4Addr::new(127, 0, 0, 1),
            5432,
            "postgres.exe",
            r"C:\Program Files\PostgreSQL\16\bin\postgres.exe",
            None,
            "PostgreSQL Global Dev.",
            None,
            Direction::Outbound,
            1_200,
            3_600,
            Verdict::Local,
            0,
            false,
            mins_ago(1) + (k as u64) * 100,
            vec![],
        ));
    }

    // Listening sockets matching mockup `#v-procs` (shown in Processes -> Listening ports).
    let listen_specs: [(u32, Proto, IpAddr, u16, &str, &str, &str, Verdict, u8); 9] = [
        (
            9120,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            51800,
            "updater_x.exe",
            r"C:\Users\user\AppData\Local\Temp\updater_x.exe",
            "",
            Verdict::Suspicious,
            87,
        ),
        (
            1240,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            135,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            "Microsoft Windows",
            Verdict::WindowsCommon,
            0,
        ),
        (
            1240,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            445,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            "Microsoft Windows",
            Verdict::WindowsCommon,
            0,
        ),
        (
            1240,
            Proto::Udp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            1900,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            "Microsoft Windows",
            Verdict::WindowsCommon,
            0,
        ),
        (
            1240,
            Proto::Tcp,
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            5357,
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            "Microsoft Windows",
            Verdict::WindowsCommon,
            0,
        ),
        (
            3920,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            52110,
            "Code.exe",
            r"C:\Users\user\AppData\Local\Programs\Microsoft VS Code\Code.exe",
            "Microsoft Corporation",
            Verdict::Local,
            0,
        ),
        (
            7732,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            3000,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            "OpenJS Foundation",
            Verdict::Unusual,
            30,
        ),
        (
            6020,
            Proto::Udp,
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            57621,
            "Spotify.exe",
            r"C:\Program Files\Spotify.exe",
            "Spotify AB",
            Verdict::App,
            0,
        ),
        (
            1720,
            Proto::Tcp,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            5432,
            "postgres.exe",
            r"C:\Program Files\PostgreSQL\16\bin\postgres.exe",
            "PostgreSQL Global Dev.",
            Verdict::Local,
            0,
        ),
    ];
    let mut listen_conns = Vec::with_capacity(listen_specs.len());
    for (pid, proto, local_addr, local_port, proc_name, path, signer, verdict, score) in listen_specs {
        let mut c = mk(
            pid,
            proto,
            local_port,
            Ipv4Addr::UNSPECIFIED,
            0,
            proc_name,
            path,
            None,
            signer,
            None,
            Direction::Listen,
            0,
            0,
            verdict,
            score,
            false,
            mins_ago(55),
            vec![],
        );
        c.key.local_addr = local_addr;
        listen_conns.push(c);
    }

    // Aggregate per-process summaries using the exact backend `aggregate_processes` function.
    let epoch = Instant::now();
    let all_for_agg: Vec<_> = connections
        .iter()
        .chain(listen_conns.iter())
        .map(|dto| dto.to_connection(epoch))
        .collect();
    let processes = aggregate_processes(&all_for_agg);

    // 7. 60-minute process byte history matching mockup's top ribbon strands.
    let strand_defs: [(&str, f64, f64, Option<(f64, f64)>); 10] = [
        ("svchost.exe", 1.3, 30.0, Some((41.0, 22.0))),
        ("firefox.exe", 2.1, 26.0, None),
        ("Discord.exe", 0.7, 22.0, None),
        ("Spotify.exe", 3.0, 18.0, None),
        ("Code.exe", 1.8, 14.0, None),
        ("OneDrive.exe", 2.6, 12.0, None),
        ("steam.exe", 0.4, 10.0, None),
        ("powershell.exe", 5.2, 4.0, Some((27.0, 26.0))),
        ("node.exe", 4.1, 5.0, Some((50.0, 30.0))),
        ("updater_x.exe", 6.0, 2.0, Some((12.0, 18.0))),
    ];
    let mut process_bytes = HashMap::new();
    for (name, seed, amp, spike) in strand_defs {
        let mut minutes = Vec::with_capacity(60);
        let mut total_sent = 0u64;
        let mut total_recv = 0u64;
        for m_idx in 0..60 {
            let m = m_idx as f64;
            let bump = match spike {
                Some((at, h)) => h * (-((m - at).powi(2)) / 6.0).exp(),
                None => 0.0,
            };
            let px_h = amp
                * 1.7
                * (0.55 + 0.45 * (m / 7.0 + seed).sin() * (m / 17.0 + seed * 2.0).sin())
                + bump;
            let total = (px_h.max(0.0) * 9.0 * 1024.0).round() as u64;
            let sent = total / 4;
            let recv = total - sent;
            total_sent += sent;
            total_recv += recv;
            minutes.push((sent, recv));
        }
        process_bytes.insert(
            name.to_ascii_lowercase(),
            ProcessByteSnapshot {
                minutes,
                total_sent,
                total_recv,
            },
        );
    }

    // 8. 60-second event rates matching mockup's "Events per second" glow bundles.
    let mut rng = MockRng(7);
    let specs: [(EventKind, fn(f64, f64) -> f64); 7] = [
        (EventKind::Udp, |s, r| {
            12.0 + r * 5.0 + burst(s, 40.0, 34.0, 3.0)
        }),
        (EventKind::TcpConnect, |s, r| {
            6.0 + r * 4.0 + burst(s, 18.0, 22.0, 2.0) + burst(s, 47.0, 10.0, 1.5)
        }),
        (EventKind::Wfp5156, |s, r| {
            9.0 + r * 4.0 + burst(s, 18.0, 14.0, 2.0) + burst(s, 40.0, 12.0, 3.0)
        }),
        (EventKind::Dns, |s, r| {
            3.0 + r * 3.0 + burst(s, 18.0, 12.0, 1.5)
        }),
        (EventKind::TcpAccept, |s, r| {
            1.0 + r * 2.0 + burst(s, 31.0, 6.0, 1.0)
        }),
        (EventKind::Wfp5157, |s, r| {
            (if r < 0.25 { 1.0 } else { 0.0 }) + burst(s, 47.0, 4.0, 1.2)
        }),
        (EventKind::ProcessStart, |_, r| {
            if r < 0.15 { 2.0 } else { 0.0 }
        }),
    ];
    let mut by_kind = HashMap::new();
    for (kind, f) in specs {
        let rows = (0..60)
            .map(|s| {
                let r1 = rng.next();
                let r2 = rng.next();
                let avg = f(s as f64, r1).round();
                let jit = 1.0 + avg * (0.15 + r2 * 0.35);
                SecondRateStats {
                    total: avg as u64,
                    avg_per_sec: avg,
                    min_per_sec: (avg - jit).max(0.0).round() as u64,
                    max_per_sec: (avg + jit).round() as u64,
                }
            })
            .collect();
        by_kind.insert(kind, rows);
    }
    let mut lost_per_sec = vec![0u32; 60];
    lost_per_sec[47] = 12;

    SnapshotDto {
        connections,
        processes,
        event_rates: EventRateSnapshot {
            by_kind,
            lost_per_sec,
        },
        process_bytes,
        process_bytes_secs: 0.0,
        events_processed: 42_810,
        events_per_sec: 39,
        events_lost: 12,
        buffers_lost: 0,
        snapshot_only_count: 0,
        wfp_active: true,
        paused: false,
        // 14.2 MB matching the mockup status bar!
        core_ram_bytes: (14.2 * 1024.0 * 1024.0) as u64,
    }
}

/// Build realistic demo log entries matching `logs` in `design/mockup/index.html`.
pub fn demo_log_entries() -> Vec<LogEntry> {
    let mk_alert = |ts: &str,
                    verdict: &str,
                    score: u8,
                    dir: &str,
                    proto: &str,
                    pid: u32,
                    proc_name: &str,
                    svc: Option<&str>,
                    local: &str,
                    remote: &str,
                    domain: Option<&str>,
                    reasons: Vec<&str>|
     -> LogEntry {
        LogEntry {
            ts: ts.to_string(),
            entry_type: LogEventType::Alert,
            event: "new".to_string(),
            verdict: Some(verdict.to_string()),
            score: Some(score),
            direction: Some(dir.to_string()),
            proto: Some(proto.to_string()),
            pid: Some(pid),
            process: Some(proc_name.to_string()),
            path: None,
            service: svc.map(str::to_string),
            signer: None,
            local: Some(local.to_string()),
            remote: Some(remote.to_string()),
            domain: domain.map(str::to_string),
            source: Some("etw".to_string()),
            reasons: reasons.into_iter().map(str::to_string).collect(),
            message: None,
        }
    };
    let mk_new = |ts: &str, pid: u32, proc_name: &str, remote: &str, dom: &str| -> LogEntry {
        LogEntry {
            ts: ts.to_string(),
            entry_type: LogEventType::NewDestination,
            event: "new".to_string(),
            verdict: Some("APP".to_string()),
            score: Some(12),
            direction: Some("OUT".to_string()),
            proto: Some("TCP".to_string()),
            pid: Some(pid),
            process: Some(proc_name.to_string()),
            path: None,
            service: None,
            signer: None,
            local: Some("192.168.1.20:51281".to_string()),
            remote: Some(remote.to_string()),
            domain: Some(dom.to_string()),
            source: Some("etw".to_string()),
            reasons: vec!["First contact with this destination".to_string()],
            message: None,
        }
    };
    let mk_msg = |ts: &str, entry_type: LogEventType, event: &str, msg: &str| -> LogEntry {
        LogEntry {
            ts: ts.to_string(),
            entry_type,
            event: event.to_string(),
            verdict: None,
            score: None,
            direction: None,
            proto: None,
            pid: None,
            process: None,
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: None,
            domain: None,
            source: None,
            reasons: Vec::new(),
            message: Some(msg.to_string()),
        }
    };

    vec![
        mk_alert(
            "2026-12-14T14:02:11+07:00",
            "SUS",
            87,
            "OUT",
            "TCP",
            9120,
            "updater_x.exe",
            None,
            "192.168.1.20:51344",
            "203.0.113.77:4444",
            None,
            vec![
                "Unsigned binary in temp folder",
                "Suspicious port 4444",
                "Raw IP, no DNS lookup",
            ],
        ),
        mk_alert(
            "2026-12-14T14:01:58+07:00",
            "SUS",
            72,
            "IN",
            "TCP",
            1240,
            "svchost.exe",
            Some("RemoteRegistry"),
            "192.168.1.20:445",
            "198.51.100.9:445",
            None,
            vec![
                "Inbound SMB from public internet",
                "Service rarely used (RemoteRegistry)",
            ],
        ),
        mk_alert(
            "2026-12-14T14:01:40+07:00",
            "UNUSUAL",
            35,
            "OUT",
            "UDP",
            7732,
            "node.exe",
            None,
            "0.0.0.0:61022",
            "198.51.100.200:9999",
            None,
            vec!["Uncommon port for this app", "40 connections in 10 s"],
        ),
        mk_alert(
            "2026-12-14T14:01:22+07:00",
            "UNUSUAL",
            48,
            "OUT",
            "TCP",
            6604,
            "powershell.exe",
            None,
            "192.168.1.20:51290",
            "203.0.113.15:443",
            Some("files.example.net"),
            vec!["LOLBin making outbound connection", "Parent is cmd.exe"],
        ),
        mk_new(
            "2026-12-14T14:00:58+07:00",
            3920,
            "Code.exe",
            "198.51.100.60:443",
            "marketplace.example.org",
        ),
        mk_msg(
            "2026-12-14T13:59:47+07:00",
            LogEventType::Capture,
            "events_lost",
            "12 events lost · ETW buffer full for 1 s",
        ),
        mk_new(
            "2026-12-14T13:57:13+07:00",
            2780,
            "steam.exe",
            "198.51.100.92:443",
            "cdn.example.org",
        ),
        mk_msg(
            "2026-12-14T12:58:03+07:00",
            LogEventType::TrustChange,
            "trust_process",
            "Discord.exe added to trusted list (by you)",
        ),
        mk_msg(
            "2026-12-14T09:12:40+07:00",
            LogEventType::Capture,
            "started",
            "Capture started · ETW + WFP audit on",
        ),
        mk_alert(
            "2026-12-13T22:41:05+07:00",
            "UNUSUAL",
            42,
            "OUT",
            "TCP",
            5144,
            "rundll32.exe",
            None,
            "192.168.1.20:50122",
            "203.0.113.201:8080",
            None,
            vec!["LOLBin making outbound connection"],
        ),
        mk_new(
            "2026-12-13T18:03:19+07:00",
            5120,
            "firefox.exe",
            "198.51.100.41:443",
            "new-site.example.com",
        ),
        mk_msg(
            "2026-12-13T17:30:00+07:00",
            LogEventType::Capture,
            "wfp_restored",
            "WFP audit policy restored on exit",
        ),
        mk_msg(
            "2026-12-13T09:05:51+07:00",
            LogEventType::Capture,
            "started",
            "Capture started · ETW + WFP audit on",
        ),
    ]
}

/// Demo user whitelist entries matching `#v-settings` in `design/mockup/index.html`.
/// Keeps 2 user-trusted processes so built-in "Default" publisher entries are also immediately
/// visible in `settings.png` alongside the user entries.
pub fn demo_whitelist() -> WhitelistDto {
    WhitelistDto {
        processes: vec![
            WhitelistedProcess {
                path: r"C:\Users\user\AppData\Local\Discord\Discord.exe".into(),
                signer: "Discord Inc.".into(),
            },
            WhitelistedProcess {
                path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                signer: "Valve Corp.".into(),
            },
        ],
        destinations: vec![
            WhitelistedDestination {
                host: "api.example.org".into(),
                port: Some(443),
            },
            WhitelistedDestination {
                host: "update.example.com".into(),
                port: Some(443),
            },
        ],
        disabled_default_publishers: Vec::new(),
        quarantined: vec![netwatch::quarantine::QuarantineEntry {
            path: r"C:\Users\user\AppData\Local\Temp\upd4te.exe".into(),
            since: "2026-12-15 09:12".into(),
        }],
    }
}

/// Offline [`UiDataSource`] that feeds [`demo_snapshot`] into the real UI window without a pipe.
struct DemoDataSource {
    snapshot: SnapshotDto,
    settings: SettingsConfig,
    whitelist: WhitelistDto,
    logs: Vec<LogEntry>,
    sent_initial: bool,
    pending_snapshot: bool,
    pending_whitelist: bool,
    pending_logs: Option<Vec<LogEntry>>,
}

impl DemoDataSource {
    fn new() -> Self {
        let mut settings = SettingsConfig::default();
        settings.theme = ThemeSetting::Dark;
        settings.suspicious_threshold = 60;
        settings.unusual_threshold = 30;
        Self {
            snapshot: demo_snapshot(),
            settings,
            whitelist: demo_whitelist(),
            logs: demo_log_entries(),
            sent_initial: false,
            pending_snapshot: false,
            pending_whitelist: false,
            pending_logs: None,
        }
    }
}

impl UiDataSource for DemoDataSource {
    fn poll(&mut self) -> Vec<UiEvent> {
        let mut out = Vec::new();
        if !self.sent_initial {
            self.sent_initial = true;
            out.push(UiEvent::Snapshot(self.snapshot.clone()));
            out.push(UiEvent::SettingsChanged(self.settings.clone()));
            out.push(UiEvent::WhitelistChanged(self.whitelist.clone()));
        } else {
            if self.pending_snapshot {
                self.pending_snapshot = false;
                out.push(UiEvent::Snapshot(self.snapshot.clone()));
            }
            if self.pending_whitelist {
                self.pending_whitelist = false;
                out.push(UiEvent::WhitelistChanged(self.whitelist.clone()));
            }
        }
        if let Some(entries) = self.pending_logs.take() {
            out.push(UiEvent::LogResult {
                entries,
                truncated: false,
            });
        }
        out
    }

    fn send(&mut self, cmd: UiToCore) -> bool {
        match cmd {
            UiToCore::Pause(p) => {
                self.snapshot.paused = p;
                self.pending_snapshot = true;
            }
            UiToCore::SetSettings(cfg) => {
                self.settings = cfg;
            }
            UiToCore::TrustProcess { path, .. } => {
                for c in &mut self.snapshot.connections {
                    if c.process_path.as_deref() == Some(path.as_str()) {
                        c.verdict = Verdict::App;
                        c.score = 0;
                        c.reasons.clear();
                    }
                }
                let epoch = Instant::now();
                let all: Vec<_> = self
                    .snapshot
                    .connections
                    .iter()
                    .map(|d| d.to_connection(epoch))
                    .collect();
                self.snapshot.processes = aggregate_processes(&all);
                self.pending_snapshot = true;
            }
            UiToCore::TrustDestination { host, .. } => {
                for c in &mut self.snapshot.connections {
                    let h = c
                        .domain
                        .clone()
                        .unwrap_or_else(|| c.key.remote_addr.to_string());
                    if h.eq_ignore_ascii_case(&host) {
                        c.verdict = Verdict::App;
                        c.score = 0;
                        c.reasons.clear();
                    }
                }
                let epoch = Instant::now();
                let all: Vec<_> = self
                    .snapshot
                    .connections
                    .iter()
                    .map(|d| d.to_connection(epoch))
                    .collect();
                self.snapshot.processes = aggregate_processes(&all);
                self.pending_snapshot = true;
            }
            UiToCore::Clear => {
                self.snapshot.connections.clear();
                self.snapshot.processes.clear();
                self.pending_snapshot = true;
            }
            UiToCore::ReadLog { days, .. } => {
                let filtered = if days <= 1 {
                    self.logs
                        .iter()
                        .filter(|e| e.ts.starts_with("2026-12-14"))
                        .cloned()
                        .collect()
                } else {
                    self.logs.clone()
                };
                self.pending_logs = Some(filtered);
            }
            UiToCore::RemoveTrustProcess { path, signer } => {
                self.whitelist.processes.retain(|p| {
                    !(p.path.eq_ignore_ascii_case(&path) && p.signer.eq_ignore_ascii_case(&signer))
                });
                self.pending_whitelist = true;
            }
            UiToCore::RemoveTrustDestination { host, port } => {
                self.whitelist
                    .destinations
                    .retain(|d| !(d.host.eq_ignore_ascii_case(&host) && d.port == port));
                self.pending_whitelist = true;
            }
            UiToCore::RemoveDefaultPublisher { publisher_id } => {
                if !self
                    .whitelist
                    .disabled_default_publishers
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&publisher_id))
                {
                    self.whitelist
                        .disabled_default_publishers
                        .push(publisher_id);
                    self.pending_whitelist = true;
                }
            }
            UiToCore::SetWfpAudit(on) => {
                self.snapshot.wfp_active = on;
                self.pending_snapshot = true;
            }
            UiToCore::ResetLearnedState => {
                for c in &mut self.snapshot.connections {
                    c.is_new_destination = false;
                }
                self.pending_snapshot = true;
            }
            UiToCore::Hello { .. } | UiToCore::Bye | UiToCore::Quarantine { .. } | UiToCore::ReleaseQuarantine { .. } => {}
        }
        true
    }
}

/// Render all preview tabs offscreen to PNG files at 1440×900 (96 DPI).
fn generate_preview_pngs(out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create_dir_all({})", out_dir.display()))?;

    let snap = demo_snapshot();
    let flow = snapshot_to_flow(&snap);
    let beams = snapshot_to_beams(&snap);
    let events = snapshot_to_events(&snap);
    let conn_filter = ConnectionsFilterState::default();
    let procs_state = ProcessesTabState {
        selected_name: Some("updater_x.exe".to_string()),
        ..Default::default()
    };
    let log_state = LogTabState {
        entries: demo_log_entries(),
        truncated: false,
        loaded: true,
        ..Default::default()
    };
    let mut demo_settings = SettingsConfig::default();
    demo_settings.theme = ThemeSetting::Dark;
    demo_settings.suspicious_threshold = 60;
    demo_settings.unusual_threshold = 30;
    let demo_wl = demo_whitelist();
    let settings_state = SettingsTabState::default();
    let demo_today = NaiveDate::from_ymd_opt(2026, 12, 14).expect("valid demo date");
    let counts = count_connections_by_verdict(&snap.connections, false, true);
    let size_dip = (PREVIEW_W as f32, PREVIEW_H as f32);

    let mut renderer = D2dRenderer::new()?;

    // 1. Overview (default dark theme, including a mid-motion snapshot of U2a strand/beam pulses)
    let ov_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&ov_scene.shapes));
    renderer.set_clear_color(frame_colors(true).bg);
    renderer.render_to_png(
        &ov_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("overview.png"),
    )?;

    // 2. Overview with beam hover (aim directly at updater_x.exe SUS beam!)
    let frame = layout_frame(
        &FrameInput {
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Full,
            lang: LanguageSetting::En,
            paused: false,
            maximized: false,
            status: snapshot_to_status(&snap, false),
            hover: None,
        },
        size_dip,
    );
    let panels = overview_panels(frame.content_rect);
    let beams_origin = Point::new(panels.beams_panel.x + 14.0, panels.beams_panel.y + 36.0);
    let beams_size = (
        (panels.beams_panel.w - 28.0).max(40.0),
        (panels.beams_panel.h - 46.0).max(40.0),
    );
    let base_beams = layout_beams(&beams, beams_size, None);
    let target_hit = base_beams
        .beam_hits
        .iter()
        .zip(beams.alerts.iter())
        .find(|(_, a)| a.process.starts_with("updater_x"))
        .map(|(h, _)| h)
        .or_else(|| base_beams.beam_hits.first())
        .ok_or_else(|| anyhow!("demo snapshot produced no alert beams"))?;
    let hover_pt = Point::new(
        beams_origin.x + target_hit.axis_x,
        beams_origin.y + (target_hit.start_y + target_hit.end_y) * 0.5,
    );

    let ov_hover_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: Some(hover_pt),
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&ov_hover_scene.shapes));
    assert!(
        ov_hover_scene.overview_hover.beam.is_some(),
        "beam hover probe should select updater_x.exe beam"
    );
    renderer.render_to_png(
        &ov_hover_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("overview-hover.png"),
    )?;

    // 3. Connections tab (V2 full: toolbar + table + 340 px right detail panel + footer)
    let conn_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Connections,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&conn_scene.shapes));
    renderer.render_to_png(
        &conn_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("connections.png"),
    )?;

    // 3b. Connections tab at 2000×1000 (wide monitor verification: table fills full panel)
    let conn_wide_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Connections,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        (WIDE_PREVIEW_W as f32, WIDE_PREVIEW_H as f32),
    );
    assert!(all_shapes_finite(&conn_wide_scene.shapes));
    renderer.render_to_png(
        &conn_wide_scene.shapes,
        (WIDE_PREVIEW_W, WIDE_PREVIEW_H),
        96.0,
        &out_dir.join("connections-wide.png"),
    )?;

    // 4. Processes tab ("Coming soon" frosted glass panel)
    let proc_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Processes,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&proc_scene.shapes));
    renderer.render_to_png(
        &proc_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("processes.png"),
    )?;

    // 5. Log tab (V4 full: chips + range + search + grouped list + 400px JSONL detail)
    let log_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Log,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&log_scene.shapes));
    renderer.render_to_png(
        &log_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("log.png"),
    )?;

    // 6. Settings tab (V5 + P-polish 2: full-width 2-column grid of 7 frosted glass cards)
    let settings_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Settings,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&settings_scene.shapes));
    renderer.render_to_png(
        &settings_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("settings.png"),
    )?;

    // 6b. Settings tab on a small window (1000x620: 1-column layout + visible thin scrollbar)
    let settings_small_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Settings,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        (SMALL_SETTINGS_W as f32, SMALL_SETTINGS_H as f32),
    );
    assert!(all_shapes_finite(&settings_small_scene.shapes));
    renderer.render_to_png(
        &settings_small_scene.shapes,
        (SMALL_SETTINGS_W, SMALL_SETTINGS_H),
        96.0,
        &out_dir.join("settings-small.png"),
    )?;

    // 7. Light theme Overview (visual verification that light theme is readable)
    let light_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Overview,
            dark_theme: false,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&light_scene.shapes));
    renderer.set_clear_color(frame_colors(false).bg);
    renderer.render_to_png(
        &light_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("overview-light.png"),
    )?;

    // 8. Overview Simple mode (V6: no blur, no additive glow, no background eye, fewer fibres)
    let simple_scene = build_dashboard_scene(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Simple,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: true,
        },
        size_dip,
    );
    assert!(all_shapes_finite(&simple_scene.shapes));
    renderer.set_clear_color(frame_colors(true).bg);
    renderer.render_to_png(
        &simple_scene.shapes,
        (PREVIEW_W, PREVIEW_H),
        96.0,
        &out_dir.join("overview-simple.png"),
    )?;

    println!(
        "Generated 10 UI preview PNGs ({PREVIEW_W}x{PREVIEW_H}, {WIDE_PREVIEW_W}x{WIDE_PREVIEW_H}, {SMALL_SETTINGS_W}x{SMALL_SETTINGS_H}) in {}:",
        out_dir.display()
    );
    println!("  overview.png         ({} shapes)", ov_scene.shapes.len());
    println!(
        "  overview-hover.png   ({} shapes)",
        ov_hover_scene.shapes.len()
    );
    println!("  connections.png      ({} shapes)", conn_scene.shapes.len());
    println!(
        "  connections-wide.png ({} shapes)",
        conn_wide_scene.shapes.len()
    );
    println!("  processes.png        ({} shapes)", proc_scene.shapes.len());
    println!("  log.png              ({} shapes)", log_scene.shapes.len());
    println!(
        "  settings.png         ({} shapes)",
        settings_scene.shapes.len()
    );
    println!(
        "  settings-small.png   ({} shapes)",
        settings_small_scene.shapes.len()
    );
    println!("  overview-light.png   ({} shapes)", light_scene.shapes.len());
    println!(
        "  overview-simple.png  ({} shapes)",
        simple_scene.shapes.len()
    );
    Ok(())
}

fn read_process_cpu_ms() -> Result<(f64, f64)> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )?;
    }
    let to_ms = |ft: FILETIME| -> f64 {
        let raw = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
        raw as f64 / 10_000.0
    };
    Ok((to_ms(user), to_ms(kernel)))
}

/// Measure CPU usage of the full 1440x900 Direct2D dashboard while idle (1 redraw/s),
/// during realistic hover bursts (60 fps for 140 ms then back to idle), and during continuous
/// 60 fps transitions. Uses a temporary non-activating preview window (no admin, no netwatch.exe).
fn run_animation_cpu_bench() -> Result<()> {
    use std::time::Duration;
    use windows::core::w;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE,
        PeekMessageW, RegisterClassW, SW_SHOWNOACTIVATE, ShowWindow, TranslateMessage, WNDCLASSW,
        WS_OVERLAPPEDWINDOW,
    };

    unsafe extern "system" fn bench_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    let snap = demo_snapshot();
    let flow = snapshot_to_flow(&snap);
    let beams = snapshot_to_beams(&snap);
    let events = snapshot_to_events(&snap);
    let conn_filter = ConnectionsFilterState::default();
    let counts = count_connections_by_verdict(&snap.connections, false, false);
    let procs_state = ProcessesTabState::default();
    let log_state = LogTabState::default();
    let demo_wl = demo_whitelist();
    let demo_settings = SettingsConfig::default();
    let settings_state = SettingsTabState::default();
    let demo_today = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
    let size_dip = (PREVIEW_W as f32, PREVIEW_H as f32);

    let hwnd = unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let wc = WNDCLASSW {
            lpfnWndProc: Some(bench_wnd_proc),
            hInstance: hinstance,
            lpszClassName: w!("NetWatchUiPreviewBench"),
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            Default::default(),
            w!("NetWatchUiPreviewBench"),
            w!("NetWatch UI Bench"),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            PREVIEW_W as i32,
            PREVIEW_H as i32,
            None,
            None,
            Some(hinstance),
            None,
        )?;
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        hwnd
    };

    let pump = || unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    };
    pump();

    let mut renderer = D2dRenderer::new()?;
    renderer.set_dpi(96.0);
    renderer.set_clear_color(frame_colors(true).bg);
    renderer.attach(hwnd)?;
    let hw = renderer.is_hardware_accelerated();

    let base_input = |tab: Tab, hover: Option<Point>| DashboardSceneInput {
        snapshot: &snap,
        flow: &flow,
        beams: &beams,
        events: &events,
        active_tab: tab,
        dark_theme: true,
        effects: EffectsMode::Full,
        paused: false,
        maximized: false,
        disconnected: false,
        hover,
        selected_overview_beam: None,
        conn_filter: &conn_filter,
        conn_counts: counts,
        conn_filtered_indices: None,
        selected_conn: snap.connections.first(),
        selected_conn_row_idx: Some(0),
        conn_table_scroll: 0.0,
        conn_detail_scroll: 0.0,
        procs_state: &procs_state,
        log_state: &log_state,
        log_retention_days: 30,
        today: demo_today,
        settings: &demo_settings,
        whitelist: &demo_wl,
        settings_state: &settings_state,
        draw_offscreen_table: false,
    };

    // Warm up D2D caches / blur graph before timing.
    let mut anim = AnimBank::new();
    for _ in 0..5 {
        let sc = build_dashboard_scene_animated(&base_input(Tab::Overview, None), size_dip, Some(&anim));
        renderer.draw(&sc.shapes)?;
        pump();
    }

    // 1. Idle (5 s @ 1 snapshot/sec, zero active animations)
    let idle_dur = Duration::from_secs(5);
    let (u0, k0) = read_process_cpu_ms()?;
    let t0 = Instant::now();
    let mut idle_frames = 0u32;
    let mut next_snap = t0;
    while t0.elapsed() < idle_dur {
        if Instant::now() >= next_snap {
            let sc = build_dashboard_scene_animated(
                &base_input(Tab::Overview, None),
                size_dip,
                Some(&anim),
            );
            renderer.draw(&sc.shapes)?;
            idle_frames += 1;
            next_snap += Duration::from_secs(1);
        }
        pump();
        std::thread::sleep(Duration::from_millis(10));
    }
    let idle_wall = t0.elapsed();
    let (u1, k1) = read_process_cpu_ms()?;
    let idle_cpu_ms = (u1 - u0) + (k1 - k0);
    let idle_pct = idle_cpu_ms / (idle_wall.as_secs_f64() * 1000.0) * 100.0;

    // 2. Tab switching (5 s: 2 tab switches/sec, display-synced via DwmFlush while animating)
    let tab_dur = Duration::from_secs(5);
    let tab_cycle = [Tab::Overview, Tab::Connections, Tab::Processes, Tab::Log, Tab::Settings];
    let (u2, k2) = read_process_cpu_ms()?;
    let t1 = Instant::now();
    let mut tab_frames = 0u32;
    let mut tab_idx = 0usize;
    let mut next_switch = t1;
    let mut last_tick = t1;
    while t1.elapsed() < tab_dur {
        let now = Instant::now();
        if now >= next_switch {
            tab_idx = (tab_idx + 1) % tab_cycle.len();
            anim.restart(AnimKey::TabIndicatorX, 520.0, 632.0, DUR_TAB_SLIDE_MS, false);
            anim.restart(AnimKey::TabIndicatorW, 108.0, 120.0, DUR_TAB_SLIDE_MS, false);
            anim.restart(AnimKey::TabFade, TAB_FADE_FROM, 1.0, DUR_TAB_FADE_MS, false);
            anim.set_active_hover(
                Some(frame_hit_hover_id(FrameHit::Tab(tab_cycle[tab_idx]))),
                false,
            );
            next_switch += Duration::from_millis(500);
            last_tick = now;
        }
        if anim.is_animating() {
            let dt = (now.saturating_duration_since(last_tick).as_secs_f32() * 1000.0)
                .clamp(0.5, 50.0);
            last_tick = now;
            anim.tick(dt);
            let sc = build_dashboard_scene_animated(
                &base_input(tab_cycle[tab_idx], Some(Point::new(560.0, 36.0))),
                size_dip,
                Some(&anim),
            );
            renderer.draw(&sc.shapes)?;
            tab_frames += 1;
            pump();
            unsafe {
                if windows::Win32::Graphics::Dwm::DwmFlush().is_err() {
                    std::thread::sleep(Duration::from_millis(16));
                }
            }
        } else {
            pump();
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let tab_wall = t1.elapsed();
    let (u3, k3) = read_process_cpu_ms()?;
    let tab_cpu_ms = (u3 - u2) + (k3 - k2);
    let tab_pct = tab_cpu_ms / (tab_wall.as_secs_f64() * 1000.0) * 100.0;

    // 3. Overview open in Full effects (5 s: 1 snapshot/s + 30 fps scrolling Events/s via cached base)
    anim.finish_all();
    renderer.clear_base_cache();
    let mut interp = EventsInterpolator::new();
    let mut cur_events = events.clone();
    interp.push_snapshot(cur_events.clone(), false);
    let mut beams_interp = BeamsInterpolator::default();
    beams_interp.push_snapshot(beams.clone(), false);
    let mut base_gen = 1u64;
    let mut cached_content_rect = layout_frame(
        &FrameInput {
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Full,
            lang: LanguageSetting::En,
            paused: false,
            maximized: false,
            status: snapshot_to_status(&snap, false),
            hover: None,
        },
        size_dip,
    )
    .content_rect;

    let spikes = std::env::args().any(|a| a == "--spikes");
    let ov_dur = Duration::from_secs(5);
    let (u4, k4) = read_process_cpu_ms()?;
    let t2 = Instant::now();
    let mut ov_frames = 0u32;
    let mut next_ev_snap = t2;
    let mut last_ov_tick = t2;
    let mut tick_idx = 0u32;
    // Same cadence the live UI uses on a 170 Hz screen: every 3rd vblank (~56.7 fps).
    let interval = Duration::from_micros(17_647);
    while t2.elapsed() < ov_dur {
        let now = Instant::now();
        if now >= next_ev_snap {
            // Shift event_rates by 1 second to mimic live 1 Hz snapshots from core.
            tick_idx += 1;
            for (si, s) in cur_events.series.iter_mut().enumerate() {
                if s.points.len() >= 2 {
                    s.points.remove(0);
                    let base = if s.bundle_procs > 0 { 12.0 } else { 3.0 };
                    // `--spikes`: every second a higher peak, so the chart's Y axis keeps rescaling.
                    let base = if spikes { base + 60.0 + tick_idx as f32 * 20.0 } else { base };
                    let avg = base + ((tick_idx as f32 * 0.7 + si as f32).sin() * 0.5 + 0.5) * 14.0;
                    let spread = 1.0 + avg * 0.25;
                    s.points.push(EventRatePoint {
                        avg,
                        min: (avg - spread).max(0.0),
                        max: avg + spread,
                    });
                }
            }
            interp.push_snapshot(cur_events.clone(), false);
            let mut next_beams = beams.clone();
            next_beams.clock.now_min += f64::from(tick_idx) / 60.0;
            for s in &mut next_beams.strands {
                if let Some(v) = s.bytes_per_min.last_mut() {
                    *v += tick_idx as f32 * 40_000.0;
                }
            }
            beams_interp.push_snapshot(next_beams, false);
            base_gen += 1;
            next_ev_snap += Duration::from_secs(1);
        }

        let dt_ms = (now.saturating_duration_since(last_ov_tick).as_secs_f32() * 1000.0)
            .clamp(0.5, 64.0);
        last_ov_tick = now;
        interp.tick(dt_ms, false);
        beams_interp.tick(dt_ms);

        let (ev_data, ev_anim, legend_vals) = interp.sample_for_strip();
        let legend_opt = (!legend_vals.is_empty()).then_some(legend_vals.as_slice());
        let base_key = base_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let strip_key = interp.strip_key() ^ 2;

        if renderer.has_cached_base(base_key) {
            let ev_strip = layout_overview_events_overlay_only(
                beams_interp.data(),
                &ev_data,
                cached_content_rect,
                None,
                None,
                true,
                EffectsMode::Full,
                LanguageSetting::En,
                ev_anim,
                legend_opt,
                1.0,
            );
            let strip_param = ev_strip.strip_layout.map(|sl| ScrollingStripParams {
                strip_key,
                clip_rect: sl.clip_rect,
                strip_size_dip: sl.strip_size,
                draw_origin: sl.draw_origin,
                blend: BlendMode::Additive,
                build_strip: || {
                    build_overview_events_strip_shapes(
                        &ev_data,
                        ev_strip.events_inner,
                        true,
                        EffectsMode::Full,
                        LanguageSetting::En,
                        ev_anim,
                    )
                },
            });
            renderer.draw_overview_cached(
                base_key,
                Vec::new,
                strip_param,
                &ev_strip.overlay_shapes,
            )?;
        } else {
            let mut fr = layout_frame_animated(
                &FrameInput {
                    active_tab: Tab::Overview,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: LanguageSetting::En,
                    paused: false,
                    maximized: false,
                    status: snapshot_to_status(&snap, false),
                    hover: None,
                },
                size_dip,
                Some(&anim),
            );
            cached_content_rect = fr.content_rect;
            let (ov, ev_strip) = layout_overview_split(
                &flow,
                beams_interp.data(),
                &ev_data,
                fr.content_rect,
                fr.eye_rect,
                size_dip,
                None,
                None,
                true,
                EffectsMode::Full,
                LanguageSetting::En,
                ev_anim,
                legend_opt,
                1.0,
            );
            let mut base_shapes = std::mem::take(&mut fr.shapes);
            base_shapes.extend(ov.shapes);
            let strip_param = ev_strip.strip_layout.map(|sl| ScrollingStripParams {
                strip_key,
                clip_rect: sl.clip_rect,
                strip_size_dip: sl.strip_size,
                draw_origin: sl.draw_origin,
                blend: BlendMode::Additive,
                build_strip: || {
                    build_overview_events_strip_shapes(
                        &ev_data,
                        ev_strip.events_inner,
                        true,
                        EffectsMode::Full,
                        LanguageSetting::En,
                        ev_anim,
                    )
                },
            });
            renderer.draw_overview_cached(
                base_key,
                || base_shapes,
                strip_param,
                &ev_strip.overlay_shapes,
            )?;
        }
        ov_frames += 1;
        pump();
        let spent = now.elapsed();
        if spent < interval {
            std::thread::sleep(interval - spent);
        }
    }
    let ov_wall = t2.elapsed();
    let (u5, k5) = read_process_cpu_ms()?;
    let ov_cpu_ms = (u5 - u4) + (k5 - k4);
    let ov_pct = ov_cpu_ms / (ov_wall.as_secs_f64() * 1000.0) * 100.0;

    drop(renderer);
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    pump();

    println!("=== NetWatch U2b Dashboard Animation CPU Bench ({PREVIEW_W}x{PREVIEW_H}, hw_d2d={hw}) ===");
    println!(
        "{:<38} | {:>6} | {:>6} | {:>9} | {:>7}",
        "Scenario", "Frames", "Wall", "CPU ms", "CPU %"
    );
    println!("{}", "-".repeat(78));
    println!(
        "{:<38} | {:>6} | {:>5.2}s | {:>9.1} | {:>6.2}%",
        "Idle (1 snapshot/s, 0 anims)",
        idle_frames,
        idle_wall.as_secs_f64(),
        idle_cpu_ms,
        idle_pct
    );
    println!(
        "{:<38} | {:>6} | {:>5.2}s | {:>9.1} | {:>6.2}%",
        "Tab switching (2/s, DwmFlush)",
        tab_frames,
        tab_wall.as_secs_f64(),
        tab_cpu_ms,
        tab_pct
    );
    println!(
        "{:<38} | {:>6} | {:>5.2}s | {:>9.1} | {:>6.2}%",
        "Overview Full (57fps Events+Strands)",
        ov_frames,
        ov_wall.as_secs_f64(),
        ov_cpu_ms,
        ov_pct
    );
    Ok(())
}

/// Measure per-frame resize cost (`D2dRenderer::resize` + scene build + `D2dRenderer::draw`)
/// across all 5 tabs while stepping the window smoothly between 1440x900 and 960x600.
fn run_resize_bench() -> Result<()> {
    use windows::core::w;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE,
        PeekMessageW, RegisterClassW, SW_SHOWNOACTIVATE, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER,
        SetWindowPos, ShowWindow, TranslateMessage, WNDCLASSW, WS_OVERLAPPEDWINDOW,
    };

    unsafe extern "system" fn bench_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    let snap = demo_snapshot();
    let flow = snapshot_to_flow(&snap);
    let beams = snapshot_to_beams(&snap);
    let events = snapshot_to_events(&snap);
    let conn_filter = ConnectionsFilterState::default();
    let counts = count_connections_by_verdict(&snap.connections, false, false);
    let procs_state = ProcessesTabState::default();
    let log_state = LogTabState::default();
    let demo_wl = demo_whitelist();
    let demo_settings = SettingsConfig::default();
    let settings_state = SettingsTabState::default();
    let demo_today = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();

    let hwnd = unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let wc = WNDCLASSW {
            lpfnWndProc: Some(bench_wnd_proc),
            hInstance: hinstance,
            lpszClassName: w!("NetWatchUiResizeBench"),
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            Default::default(),
            w!("NetWatchUiResizeBench"),
            w!("NetWatch Resize Bench"),
            WS_OVERLAPPEDWINDOW,
            0,
            0,
            PREVIEW_W as i32,
            PREVIEW_H as i32,
            None,
            None,
            Some(hinstance),
            None,
        )?;
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        hwnd
    };

    let pump = || unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    };
    pump();

    let mut renderer = D2dRenderer::new()?;
    renderer.set_dpi(96.0);
    renderer.set_clear_color(frame_colors(true).bg);
    renderer.attach(hwnd)?;
    let hw = renderer.is_hardware_accelerated();
    let anim = AnimBank::new();

    // Warm up once before timing.
    let warm = build_dashboard_scene_animated(
        &DashboardSceneInput {
            snapshot: &snap,
            flow: &flow,
            beams: &beams,
            events: &events,
            active_tab: Tab::Overview,
            dark_theme: true,
            effects: EffectsMode::Full,
            paused: false,
            maximized: false,
            disconnected: false,
            hover: None,
            selected_overview_beam: None,
            conn_filter: &conn_filter,
            conn_counts: counts,
            conn_filtered_indices: None,
            selected_conn: snap.connections.first(),
            selected_conn_row_idx: Some(0),
            conn_table_scroll: 0.0,
            conn_detail_scroll: 0.0,
            procs_state: &procs_state,
            log_state: &log_state,
            log_retention_days: 30,
            today: demo_today,
            settings: &demo_settings,
            whitelist: &demo_wl,
            settings_state: &settings_state,
            draw_offscreen_table: false,
        },
        (PREVIEW_W as f32, PREVIEW_H as f32),
        Some(&anim),
    );
    renderer.draw(&warm.shapes)?;
    pump();

    // 40 smooth resize steps: 1440x900 -> 960x600 -> 1440x900
    let steps: Vec<(u32, u32)> = (0..40)
        .map(|i| {
            let t = if i < 20 {
                i as f32 / 19.0
            } else {
                (39 - i) as f32 / 19.0
            };
            let w = (1440.0 - 480.0 * t).round() as u32;
            let h = (900.0 - 300.0 * t).round() as u32;
            (w, h)
        })
        .collect();

    println!("=== NetWatch Resize Frame Time Bench (40 steps 1440x900 <-> 960x600, hw_d2d={hw}) ===");
    println!(
        "{:<13} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9} | {:>9}",
        "Tab", "Resize ms", "Layout ms", "Draw ms", "Total avg", "Total p95", "CPU ms"
    );
    println!("{}", "-".repeat(82));

    let tabs = [
        ("Overview", Tab::Overview),
        ("Connections", Tab::Connections),
        ("Processes", Tab::Processes),
        ("Log", Tab::Log),
        ("Settings", Tab::Settings),
    ];

    for (name, tab) in tabs {
        let mut resize_ms = Vec::with_capacity(steps.len());
        let mut layout_ms = Vec::with_capacity(steps.len());
        let mut draw_ms = Vec::with_capacity(steps.len());
        let mut total_ms = Vec::with_capacity(steps.len());

        let (u0, k0) = read_process_cpu_ms()?;
        for &(w, h) in &steps {
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    w as i32,
                    h as i32,
                    SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            pump();

            let t0 = Instant::now();
            renderer.resize(w, h)?;
            let t1 = Instant::now();
            let size_dip = renderer
                .target_size_dip()
                .unwrap_or((w as f32, h as f32));
            let sc = build_dashboard_scene_animated(
                &DashboardSceneInput {
                    snapshot: &snap,
                    flow: &flow,
                    beams: &beams,
                    events: &events,
                    active_tab: tab,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    paused: false,
                    maximized: false,
                    disconnected: false,
                    hover: None,
                    selected_overview_beam: None,
                    conn_filter: &conn_filter,
                    conn_counts: counts,
                    conn_filtered_indices: None,
                    selected_conn: snap.connections.first(),
                    selected_conn_row_idx: Some(0),
                    conn_table_scroll: 0.0,
                    conn_detail_scroll: 0.0,
                    procs_state: &procs_state,
                    log_state: &log_state,
                    log_retention_days: 30,
                    today: demo_today,
                    settings: &demo_settings,
                    whitelist: &demo_wl,
                    settings_state: &settings_state,
                    draw_offscreen_table: false,
                },
                size_dip,
                Some(&anim),
            );
            let t2 = Instant::now();
            renderer.draw(&sc.shapes)?;
            let t3 = Instant::now();

            resize_ms.push((t1 - t0).as_secs_f64() * 1000.0);
            layout_ms.push((t2 - t1).as_secs_f64() * 1000.0);
            draw_ms.push((t3 - t2).as_secs_f64() * 1000.0);
            total_ms.push((t3 - t0).as_secs_f64() * 1000.0);
        }
        let (u1, k1) = read_process_cpu_ms()?;
        let cpu_ms = (u1 - u0) + (k1 - k0);

        let avg = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
        let mut sorted = total_ms.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let p95 = sorted[((sorted.len() * 95) / 100).min(sorted.len() - 1)];

        println!(
            "{:<13} | {:>8.2}ms | {:>8.2}ms | {:>8.2}ms | {:>8.2}ms | {:>8.2}ms | {:>8.1}ms",
            name,
            avg(&resize_ms),
            avg(&layout_ms),
            avg(&draw_ms),
            avg(&total_ms),
            p95,
            cpu_ms,
        );
    }

    drop(renderer);
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    pump();
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--bench-resize") {
        return run_resize_bench();
    }
    if args.iter().any(|a| a == "--bench") {
        return run_animation_cpu_bench();
    }
    if let Some(pos) = args.iter().position(|a| a == "--png") {
        let dir = args
            .get(pos + 1)
            .map(String::as_str)
            .unwrap_or("design/ui-preview");
        return generate_preview_pngs(Path::new(dir));
    }

    run_ui_window_with_source(Box::new(DemoDataSource::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_all_five_ui_preview_pngs() {
        let tmp = std::env::temp_dir().join("netwatch_ui_preview_test");
        let _ = fs::remove_dir_all(&tmp);
        generate_preview_pngs(&tmp).expect("generate_preview_pngs");
        for (name, expected_size) in [
            ("overview.png", (PREVIEW_W, PREVIEW_H)),
            ("overview-hover.png", (PREVIEW_W, PREVIEW_H)),
            ("connections.png", (PREVIEW_W, PREVIEW_H)),
            ("connections-wide.png", (WIDE_PREVIEW_W, WIDE_PREVIEW_H)),
            ("processes.png", (PREVIEW_W, PREVIEW_H)),
            ("log.png", (PREVIEW_W, PREVIEW_H)),
            ("settings.png", (PREVIEW_W, PREVIEW_H)),
            ("settings-small.png", (SMALL_SETTINGS_W, SMALL_SETTINGS_H)),
            ("overview-light.png", (PREVIEW_W, PREVIEW_H)),
            ("overview-simple.png", (PREVIEW_W, PREVIEW_H)),
        ] {
            let bytes = fs::read(tmp.join(name)).expect("PNG should exist");
            assert!(bytes.len() > 500, "{name} unexpectedly small");
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{name} invalid PNG header");
            let png_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let png_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            assert_eq!((png_w, png_h), expected_size);
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
