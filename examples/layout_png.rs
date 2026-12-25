//! Visual preview generator: renders all 4 portable chart layouts + a beams hover state
//! to PNG files in `design/layout-preview/` using `netwatch::ui::d2d::render_png` and the
//! exact same sample data as `examples/layout_svg.rs` (from `design/mockup/index.html`).
//!
//! Run without admin/UAC:
//!   cargo run --release --example layout_png
//!
//! Outputs:
//!   - `design/layout-preview/events.png` (820×210)
//!   - `design/layout-preview/beams.png` (526×756)
//!   - `design/layout-preview/beams-hover.png` (526×756, hovering `updater_x.exe` SUS beam + glass card)
//!   - `design/layout-preview/flow.png` (820×600)
//!   - `design/layout-preview/proc_traffic.png` (960×160)

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use netwatch::ui::d2d::render_png;
use netwatch::ui::layout::beams::{
    AlertBeam, BeamVerdict, BeamsData, ProcessStrand, layout_beam_hover_card, layout_beams,
};
use netwatch::ui::layout::events::{
    ChartMark, EventRatePoint, EventSeries, EventsData, layout_events,
};
use netwatch::ui::layout::flow::{
    FlowData, FlowDestination, FlowMeter, FlowProcess, FlowSeverity, layout_flow,
};
use netwatch::ui::layout::proc_traffic::{ProcTrafficData, layout_proc_traffic};
use netwatch::ui::shapes::{
    BlendMode, Brush, Color, GradientStop, Point, Shape, Stroke, all_shapes_finite,
};

// ============================================================================
// 1. Panel backdrop matching `examples/layout_svg.rs`
// ============================================================================

/// Prepend the subtle dark radial-gradient rounded panel card used in `layout_svg.rs`
/// so PNG previews can be compared side-by-side against the SVGs and `design/mockup/index.html`.
fn with_panel_backdrop(w: f32, h: f32, inner: Vec<Shape>) -> Vec<Shape> {
    let mut shapes = Vec::with_capacity(inner.len() + 2);
    shapes.push(Shape::RoundRect {
        x: 0.0,
        y: 0.0,
        w,
        h,
        radius: 12.0,
        fill: Some(Brush::RadialGradient {
            center: Point::new(w * 0.5, h * 0.35),
            radius: w.max(h) * 0.75,
            stops: vec![
                GradientStop::new(0.0, Color::rgb8(23, 36, 52)), // #172434
                GradientStop::new(1.0, Color::rgb8(11, 16, 22)), // #0b1016
            ],
        }),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.extend(inner);
    // Draw the crisp 1 px outer glass rim last so strokes near edges stay tidy.
    shapes.push(Shape::RoundRect {
        x: 0.5,
        y: 0.5,
        w: w - 1.0,
        h: h - 1.0,
        radius: 12.0,
        fill: None,
        stroke: Some(Stroke::solid(Color::rgba8(160, 190, 220, 0.14), 1.0)),
        blend: BlendMode::Normal,
    });
    shapes
}

// ============================================================================
// 2. Mockup sample data (identical to `examples/layout_svg.rs`)
// ============================================================================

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

fn mockup_events_data() -> EventsData {
    let mut rng = MockRng(7);
    let specs: [(&str, (u8, u8, u8), usize, fn(f64, f64) -> f64); 7] = [
        ("UDP send/recv", (92, 200, 255), 6, |s, r| {
            12.0 + r * 5.0 + burst(s, 40.0, 34.0, 3.0)
        }),
        ("TCP connect", (127, 211, 255), 5, |s, r| {
            6.0 + r * 4.0 + burst(s, 18.0, 22.0, 2.0) + burst(s, 47.0, 10.0, 1.5)
        }),
        ("WFP 5156", (61, 155, 224), 4, |s, r| {
            9.0 + r * 4.0 + burst(s, 18.0, 14.0, 2.0) + burst(s, 40.0, 12.0, 3.0)
        }),
        ("DNS query", (169, 227, 255), 0, |s, r| {
            3.0 + r * 3.0 + burst(s, 18.0, 12.0, 1.5)
        }),
        ("TCP accept", (47, 127, 214), 0, |s, r| {
            1.0 + r * 2.0 + burst(s, 31.0, 6.0, 1.0)
        }),
        ("WFP 5157", (88, 146, 202), 0, |s, r| {
            (if r < 0.25 { 1.0 } else { 0.0 }) + burst(s, 47.0, 4.0, 1.2)
        }),
        ("Process start", (111, 182, 232), 0, |_, r| {
            if r < 0.15 { 2.0 } else { 0.0 }
        }),
    ];

    let series = specs
        .iter()
        .map(|&(name, (r, g, b), bundle_procs, f)| {
            let points = (0..60)
                .map(|s| {
                    let r1 = rng.next();
                    let r2 = rng.next();
                    let avg = f(s as f64, r1).round() as f32;
                    let jit = 1.0 + avg * (0.15 + (r2 as f32) * 0.35);
                    EventRatePoint {
                        avg,
                        min: (avg - jit).max(0.0),
                        max: avg + jit,
                    }
                })
                .collect();
            EventSeries {
                name: name.to_string(),
                color: Color::rgb8(r, g, b),
                bundle_procs,
                points,
            }
        })
        .collect();

    let mut lost_per_sec = vec![0u32; 60];
    lost_per_sec[47] = 12;

    let marks = vec![
        ChartMark {
            sec_index: 18,
            label: "firefox.exe · burst".into(),
            color: Color::rgb8(127, 211, 255),
        },
        ChartMark {
            sec_index: 40,
            label: "node.exe · 40 conns".into(),
            color: Color::rgb8(255, 181, 71),
        },
        ChartMark {
            sec_index: 47,
            label: "12 events lost".into(),
            color: Color::rgb8(255, 77, 61),
        },
    ];

    EventsData {
        series,
        lost_per_sec,
        marks,
        title: Some("EVENTS PER SECOND".into()),
        status_text: Some("WFP active   ·   RAM 14.2 MB   ·   214 conns".into()),
    }
}

fn mockup_beams_data() -> BeamsData {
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

    let strands = strand_defs
        .iter()
        .map(|&(name, seed, amp, spike)| {
            let bytes_per_min = (0..=60)
                .map(|m_idx| {
                    let m = m_idx as f64;
                    let bump = match spike {
                        Some((at, h)) => h * (-((m - at).powi(2)) / 6.0).exp(),
                        None => 0.0,
                    };
                    let px_height = amp
                        * 1.7
                        * (0.55 + 0.45 * (m / 7.0 + seed).sin() * (m / 17.0 + seed * 2.0).sin())
                        + bump;
                    (px_height.max(0.0) * 9.0 * 1024.0) as f32
                })
                .collect();
            ProcessStrand {
                process: name.to_string(),
                bytes_per_min,
                has_alert: spike.is_some(),
            }
        })
        .collect();

    let alerts = vec![
        AlertBeam {
            id: 1,
            minute: 6.0,
            verdict: BeamVerdict::New,
            process: "Code.exe".into(),
            conns: 2,
            risk: 12,
            dest: "marketplace.example.org".into(),
            port: 443,
            time_label: "13:08:40".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "Microsoft Corporation".into()),
                ("First seen".into(), "now".into()),
                ("Received".into(), "18 KB".into()),
            ],
        },
        AlertBeam {
            id: 2,
            minute: 12.0,
            verdict: BeamVerdict::Sus,
            process: "updater_x.exe".into(),
            conns: 1,
            risk: 87,
            dest: "203.0.113.77".into(),
            port: 4444,
            time_label: "13:14:11".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "none".into()),
                ("File location".into(), "%TEMP%".into()),
                ("Sent (1 min)".into(), "12.4 KB".into()),
            ],
        },
        AlertBeam {
            id: 3,
            minute: 21.0,
            verdict: BeamVerdict::New,
            process: "Discord.exe".into(),
            conns: 6,
            risk: 20,
            dest: "voice-31.example.net".into(),
            port: 50003,
            time_label: "13:23:02".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "Discord Inc.".into()),
                ("Protocol".into(), "UDP".into()),
                ("Received".into(), "2.4 MB".into()),
            ],
        },
        AlertBeam {
            id: 4,
            minute: 27.0,
            verdict: BeamVerdict::Unusual,
            process: "powershell.exe".into(),
            conns: 3,
            risk: 48,
            dest: "files.example.net".into(),
            port: 443,
            time_label: "13:29:22".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "Microsoft Windows".into()),
                ("Parent".into(), "cmd.exe".into()),
                ("Received".into(), "1.2 MB".into()),
            ],
        },
        AlertBeam {
            id: 5,
            minute: 41.0,
            verdict: BeamVerdict::Sus,
            process: "svchost.exe · RemoteRegistry".into(),
            conns: 14,
            risk: 72,
            dest: "198.51.100.9".into(),
            port: 445,
            time_label: "13:43:58".into(),
            inbound: true,
            details: vec![
                ("Direction".into(), "inbound".into()),
                ("Service".into(), "RemoteRegistry".into()),
                ("Attempts".into(), "14".into()),
            ],
        },
        AlertBeam {
            id: 6,
            minute: 50.0,
            verdict: BeamVerdict::Unusual,
            process: "node.exe".into(),
            conns: 40,
            risk: 35,
            dest: "198.51.100.200".into(),
            port: 9999,
            time_label: "13:52:40".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "OpenJS Foundation".into()),
                ("Protocol".into(), "UDP".into()),
                ("Sent".into(), "640 KB".into()),
            ],
        },
        AlertBeam {
            id: 7,
            minute: 55.0,
            verdict: BeamVerdict::New,
            process: "steam.exe".into(),
            conns: 4,
            risk: 9,
            dest: "cdn.example.org".into(),
            port: 443,
            time_label: "13:57:13".into(),
            inbound: false,
            details: vec![
                ("Signer".into(), "Valve Corp.".into()),
                ("First seen".into(), "now".into()),
                ("Received".into(), "92 KB".into()),
            ],
        },
    ];

    BeamsData { strands, alerts, ..Default::default() }
}

fn mockup_flow_data() -> FlowData {
    let red = Color::rgb8(255, 77, 61);
    let amber = Color::rgb8(255, 181, 71);
    let blue = Color::rgb8(92, 200, 255);

    let processes = vec![
        FlowProcess {
            id: 1,
            name: "updater_x.exe".into(),
            pid_label: "PID 9120".into(),
            subtitle: "unsigned · %TEMP%".into(),
            accent: red,
            meters: vec![
                FlowMeter { count: 1, label: "Sus".into(), color: red, fill_ratio: 0.90 },
                FlowMeter { count: 0, label: "Unusual".into(), color: amber, fill_ratio: 0.0 },
                FlowMeter { count: 0, label: "Normal".into(), color: blue, fill_ratio: 0.0 },
            ],
        },
        FlowProcess {
            id: 2,
            name: "powershell.exe".into(),
            pid_label: "PID 6604".into(),
            subtitle: "Microsoft Windows".into(),
            accent: amber,
            meters: vec![
                FlowMeter { count: 0, label: "Sus".into(), color: red, fill_ratio: 0.0 },
                FlowMeter { count: 1, label: "Unusual".into(), color: amber, fill_ratio: 0.50 },
                FlowMeter { count: 1, label: "Normal".into(), color: blue, fill_ratio: 0.50 },
            ],
        },
        FlowProcess {
            id: 3,
            name: "svchost.exe".into(),
            pid_label: "PID 12 instances".into(),
            subtitle: "Microsoft Windows · 9 services".into(),
            accent: blue,
            meters: vec![
                FlowMeter { count: 1, label: "Sus".into(), color: red, fill_ratio: 0.08 },
                FlowMeter { count: 0, label: "Unusual".into(), color: amber, fill_ratio: 0.0 },
                FlowMeter { count: 58, label: "Normal".into(), color: blue, fill_ratio: 0.92 },
            ],
        },
        FlowProcess {
            id: 4,
            name: "firefox.exe".into(),
            pid_label: "PID 5120".into(),
            subtitle: "Mozilla Corporation".into(),
            accent: blue,
            meters: vec![
                FlowMeter { count: 0, label: "Sus".into(), color: red, fill_ratio: 0.0 },
                FlowMeter { count: 0, label: "Unusual".into(), color: amber, fill_ratio: 0.0 },
                FlowMeter { count: 31, label: "Normal".into(), color: blue, fill_ratio: 1.0 },
            ],
        },
    ];

    let destinations = vec![
        FlowDestination {
            id: 10,
            label: "203.0.113.77".into(),
            subtitle: "TCP 4444 · out".into(),
            badge: "SUS".into(),
            severity: FlowSeverity::Sus,
            from_processes: vec![0],
        },
        FlowDestination {
            id: 11,
            label: "198.51.100.9".into(),
            subtitle: "TCP 445 · in".into(),
            badge: "SUS".into(),
            severity: FlowSeverity::Sus,
            from_processes: vec![2],
        },
        FlowDestination {
            id: 12,
            label: "files.example.net".into(),
            subtitle: "TCP 443 · out".into(),
            badge: "UNUSUAL".into(),
            severity: FlowSeverity::Unusual,
            from_processes: vec![1],
        },
        FlowDestination {
            id: 13,
            label: "update.example.com".into(),
            subtitle: "TCP 443 · wuauserv".into(),
            badge: "12".into(),
            severity: FlowSeverity::Normal,
            from_processes: vec![2, 1],
        },
        FlowDestination {
            id: 14,
            label: "192.168.1.1".into(),
            subtitle: "UDP 53 · Dnscache".into(),
            badge: "40".into(),
            severity: FlowSeverity::Normal,
            from_processes: vec![2, 3, 1],
        },
        FlowDestination {
            id: 15,
            label: "www.example.com".into(),
            subtitle: "TCP 443".into(),
            badge: "18".into(),
            severity: FlowSeverity::Normal,
            from_processes: vec![3],
        },
        FlowDestination {
            id: 16,
            label: "cdn.example.org".into(),
            subtitle: "TCP 443".into(),
            badge: "9".into(),
            severity: FlowSeverity::Normal,
            from_processes: vec![3],
        },
        FlowDestination {
            id: 17,
            label: "time.example.com".into(),
            subtitle: "UDP 123 · W32Time".into(),
            badge: "1".into(),
            severity: FlowSeverity::Normal,
            from_processes: vec![2],
        },
    ];

    FlowData {
        processes,
        destinations,
    }
}

fn mockup_proc_traffic_data() -> ProcTrafficData {
    let name = "updater_x.exe";
    let mut rng = MockRng((name.len() * 7) as u64);
    let mut minutes = Vec::with_capacity(60);
    for m in 0..60 {
        let mf = m as f64;
        let phase = rng.0 as f64;
        let b = 0.3 + 0.5 * (mf / 9.0 + phase).sin().abs() + rng.next() * 0.2;
        let sp = (-((mf - 48.0).powi(2)) / 4.0).exp() * 1.4;
        let recv_bytes = ((b + sp * 0.4) * 512.0 * 1024.0).round() as u64;
        let sent_bytes = ((b * 0.35 + sp) * 512.0 * 1024.0).round() as u64;
        minutes.push((sent_bytes, recv_bytes));
    }
    ProcTrafficData {
        process_name: name.to_string(),
        minutes,
    }
}

/// Build the hovered beams scene (hovering `updater_x.exe` SUS alert #2 + glass hover card).
fn build_beams_hover_shapes(bm_data: &BeamsData, size: (f32, f32)) -> Result<Vec<Shape>> {
    let base = layout_beams(bm_data, size, None);
    let target = base
        .beam_hits
        .iter()
        .find(|h| h.id == 2)
        .ok_or_else(|| anyhow!("alert id=2 (updater_x.exe) not found"))?;
    let probe = Point::new(target.axis_x, (target.start_y + target.end_y) * 0.5);

    let mut hovered = layout_beams(bm_data, size, Some(probe));
    let card = hovered
        .hover_card
        .as_ref()
        .ok_or_else(|| anyhow!("hover probe did not produce a BeamHoverCard"))?;
    hovered.shapes.extend(layout_beam_hover_card(card));
    Ok(hovered.shapes)
}

fn generate_all(out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create_dir_all({})", out_dir.display()))?;

    let ev_shapes = with_panel_backdrop(
        820.0,
        210.0,
        layout_events(&mockup_events_data(), (820.0, 210.0), None).shapes,
    );
    assert!(all_shapes_finite(&ev_shapes));
    render_png(&ev_shapes, (820, 210), 96.0, &out_dir.join("events.png"))?;

    let bm_data = mockup_beams_data();
    let bm_shapes = with_panel_backdrop(
        526.0,
        756.0,
        layout_beams(&bm_data, (526.0, 756.0), None).shapes,
    );
    assert!(all_shapes_finite(&bm_shapes));
    render_png(&bm_shapes, (526, 756), 96.0, &out_dir.join("beams.png"))?;

    let bm_hover_shapes = with_panel_backdrop(
        526.0,
        756.0,
        build_beams_hover_shapes(&bm_data, (526.0, 756.0))?,
    );
    assert!(all_shapes_finite(&bm_hover_shapes));
    render_png(
        &bm_hover_shapes,
        (526, 756),
        96.0,
        &out_dir.join("beams-hover.png"),
    )?;

    let fl_shapes = with_panel_backdrop(
        820.0,
        600.0,
        layout_flow(&mockup_flow_data(), (820.0, 600.0), None).shapes,
    );
    assert!(all_shapes_finite(&fl_shapes));
    render_png(&fl_shapes, (820, 600), 96.0, &out_dir.join("flow.png"))?;

    let pt_shapes = with_panel_backdrop(
        960.0,
        160.0,
        layout_proc_traffic(&mockup_proc_traffic_data(), (960.0, 160.0), None).shapes,
    );
    assert!(all_shapes_finite(&pt_shapes));
    render_png(
        &pt_shapes,
        (960, 160),
        96.0,
        &out_dir.join("proc_traffic.png"),
    )?;

    println!(
        "Generated 5 Direct2D PNG previews in {}:",
        out_dir.display()
    );
    println!("  events.png        ({} shapes, 820x210)", ev_shapes.len());
    println!("  beams.png         ({} shapes, 526x756)", bm_shapes.len());
    println!(
        "  beams-hover.png   ({} shapes, 526x756)",
        bm_hover_shapes.len()
    );
    println!("  flow.png          ({} shapes, 820x600)", fl_shapes.len());
    println!("  proc_traffic.png  ({} shapes, 960x160)", pt_shapes.len());
    Ok(())
}

fn main() -> Result<()> {
    let out_dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "design/layout-preview".to_string());
    generate_all(Path::new(&out_dir))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_renders_all_five_previews() {
        let tmp = std::env::temp_dir().join("netwatch_layout_png_test");
        let _ = fs::remove_dir_all(&tmp);
        generate_all(&tmp).expect("generate_all PNGs");
        for name in [
            "events.png",
            "beams.png",
            "beams-hover.png",
            "flow.png",
            "proc_traffic.png",
        ] {
            let bytes = fs::read(tmp.join(name)).expect("PNG should exist");
            assert!(bytes.len() > 200, "{name} unexpectedly small");
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n", "{name} invalid PNG header");
        }
        let _ = fs::remove_dir_all(&tmp);
    }
}
