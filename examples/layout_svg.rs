//! Visual preview generator: renders all 4 portable chart layouts to SVG files in
//! `design/layout-preview/` using sample data copied from `design/mockup/index.html`.
//!
//! Run without admin/UAC:
//!   cargo run --release --example layout_svg
//!
//! Then open the generated SVGs in any browser to compare side-by-side with
//! `design/mockup/index.html`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use netwatch::ui::layout::beams::{
    AlertBeam, BeamVerdict, BeamsData, ProcessStrand, layout_beams,
};
use netwatch::ui::layout::events::{
    ChartMark, EventRatePoint, EventSeries, EventsData, layout_events,
};
use netwatch::ui::layout::flow::{
    FlowData, FlowDestination, FlowMeter, FlowProcess, FlowSeverity, layout_flow,
};
use netwatch::ui::layout::proc_traffic::{ProcTrafficData, layout_proc_traffic};
use netwatch::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, PathSegment, Shape, Stroke, TextAlign,
    all_shapes_finite,
};

// ============================================================================
// 1. Minimal portable Shape -> SVG renderer (no external crates)
// ============================================================================

struct SvgBuilder {
    defs: String,
    body: String,
    grad_cache: HashMap<String, String>,
    next_id: usize,
}

impl SvgBuilder {
    fn new() -> Self {
        Self {
            defs: String::new(),
            body: String::new(),
            grad_cache: HashMap::new(),
            next_id: 1,
        }
    }

    fn alloc_id(&mut self, prefix: &str) -> String {
        let id = format!("{prefix}{}", self.next_id);
        self.next_id += 1;
        id
    }

    fn intern_gradient(&mut self, prefix: &str, key: String, build_markup: impl FnOnce(&str) -> String) -> String {
        if let Some(existing) = self.grad_cache.get(&key) {
            return format!("url(#{existing})");
        }
        let id = self.alloc_id(prefix);
        self.defs.push_str(&build_markup(&id));
        self.grad_cache.insert(key, id.clone());
        format!("url(#{id})")
    }

    fn color_rgb(c: Color) -> String {
        let r = (c.r.clamp(0.0, 1.0) * 255.0).round() as u8;
        let g = (c.g.clamp(0.0, 1.0) * 255.0).round() as u8;
        let b = (c.b.clamp(0.0, 1.0) * 255.0).round() as u8;
        format!("rgb({r},{g},{b})")
    }

    fn color_rgba(c: Color) -> String {
        let r = (c.r.clamp(0.0, 1.0) * 255.0).round() as u8;
        let g = (c.g.clamp(0.0, 1.0) * 255.0).round() as u8;
        let b = (c.b.clamp(0.0, 1.0) * 255.0).round() as u8;
        format!("rgba({r},{g},{b},{:.3})", c.a.clamp(0.0, 1.0))
    }

    fn register_brush(&mut self, brush: &Brush) -> String {
        match brush {
            Brush::Solid(c) => Self::color_rgba(*c),
            Brush::LinearGradient { start, end, stops } => {
                let mut stops_xml = String::new();
                for st in stops {
                    let _ = writeln!(
                        stops_xml,
                        r#"    <stop offset="{:.1}%" stop-color="{}" stop-opacity="{:.3}"/>"#,
                        st.offset.clamp(0.0, 1.0) * 100.0,
                        Self::color_rgb(st.color),
                        st.color.a.clamp(0.0, 1.0)
                    );
                }
                let coords = format!(
                    r#"gradientUnits="userSpaceOnUse" x1="{:.2}" y1="{:.2}" x2="{:.2}" y2="{:.2}""#,
                    start.x, start.y, end.x, end.y
                );
                let key = format!("L|{coords}|{stops_xml}");
                self.intern_gradient("lg", key, |id| {
                    format!("  <linearGradient id=\"{id}\" {coords}>\n{stops_xml}  </linearGradient>\n")
                })
            }
            Brush::RadialGradient {
                center,
                radius,
                stops,
            } => {
                let mut stops_xml = String::new();
                for st in stops {
                    let _ = writeln!(
                        stops_xml,
                        r#"    <stop offset="{:.1}%" stop-color="{}" stop-opacity="{:.3}"/>"#,
                        st.offset.clamp(0.0, 1.0) * 100.0,
                        Self::color_rgb(st.color),
                        st.color.a.clamp(0.0, 1.0)
                    );
                }
                let coords = format!(
                    r#"gradientUnits="userSpaceOnUse" cx="{:.2}" cy="{:.2}" r="{:.2}""#,
                    center.x, center.y, radius
                );
                let key = format!("R|{coords}|{stops_xml}");
                self.intern_gradient("rg", key, |id| {
                    format!("  <radialGradient id=\"{id}\" {coords}>\n{stops_xml}  </radialGradient>\n")
                })
            }
        }
    }

    fn blend_attr(blend: BlendMode) -> &'static str {
        match blend {
            BlendMode::Normal => "",
            BlendMode::Additive => r#" class="add""#,
        }
    }

    fn dash_attr(dash: DashKind) -> &'static str {
        match dash {
            DashKind::Solid => "",
            DashKind::Grid => r#" stroke-dasharray="4 6""#,
            DashKind::Mark => r#" stroke-dasharray="2 3""#,
        }
    }

    fn escape_xml(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&apos;"),
                _ => out.push(ch),
            }
        }
        out
    }

    fn push_halo_if_needed(&mut self, element_prefix: &str, stroke: &Stroke, blend: BlendMode) {
        if !stroke.glow_halo {
            return;
        }
        let Brush::Solid(c) = stroke.brush else {
            return;
        };
        let b = Self::blend_attr(blend);
        for (halo_w, halo_a) in [(10.0_f32, 0.055_f32), (5.5, 0.11), (2.8, 0.20)] {
            let col = Self::color_rgba(c.with_alpha(halo_a));
            let _ = writeln!(
                self.body,
                r#"  <{element_prefix} fill="none" stroke="{col}" stroke-width="{halo_w:.2}" stroke-linecap="round" stroke-linejoin="round"{b}/>"#
            );
        }
    }

    fn push_shape(&mut self, shape: &Shape) {
        match shape {
            Shape::Line {
                from,
                to,
                color,
                width,
                dash,
                blend,
            } => {
                let col = Self::color_rgba(*color);
                let d = Self::dash_attr(*dash);
                let b = Self::blend_attr(*blend);
                let _ = writeln!(
                    self.body,
                    r#"  <line x1="{:.2}" y1="{:.2}" x2="{:.2}" y2="{:.2}" stroke="{col}" stroke-width="{width:.2}" stroke-linecap="round"{d}{b}/>"#,
                    from.x, from.y, to.x, to.y
                );
            }
            Shape::Polyline {
                points,
                stroke,
                blend,
            } => {
                if points.len() < 2 {
                    return;
                }
                let mut pts_str = String::with_capacity(points.len() * 14);
                for (i, p) in points.iter().enumerate() {
                    if i > 0 {
                        pts_str.push(' ');
                    }
                    let _ = write!(pts_str, "{:.2},{:.2}", p.x, p.y);
                }
                let prefix = format!(r#"polyline points="{pts_str}""#);
                self.push_halo_if_needed(&prefix, stroke, *blend);

                let paint = self.register_brush(&stroke.brush);
                let d = Self::dash_attr(stroke.dash);
                let b = Self::blend_attr(*blend);
                let _ = writeln!(
                    self.body,
                    r#"  <polyline points="{pts_str}" fill="none" stroke="{paint}" stroke-width="{:.2}" stroke-linecap="round" stroke-linejoin="round"{d}{b}/>"#,
                    stroke.width
                );
            }
            Shape::Path {
                start,
                segments,
                closed,
                fill,
                stroke,
                blend,
            } => {
                let mut d_str = format!("M {:.2} {:.2}", start.x, start.y);
                for seg in segments {
                    match seg {
                        PathSegment::LineTo(p) => {
                            let _ = write!(d_str, " L {:.2} {:.2}", p.x, p.y);
                        }
                        PathSegment::CubicTo { c1, c2, end } => {
                            let _ = write!(
                                d_str,
                                " C {:.2} {:.2}, {:.2} {:.2}, {:.2} {:.2}",
                                c1.x, c1.y, c2.x, c2.y, end.x, end.y
                            );
                        }
                    }
                }
                if *closed {
                    d_str.push_str(" Z");
                }

                if let Some(st) = stroke {
                    let prefix = format!(r#"path d="{d_str}""#);
                    self.push_halo_if_needed(&prefix, st, *blend);
                }

                let fill_paint = fill
                    .as_ref()
                    .map(|br| self.register_brush(br))
                    .unwrap_or_else(|| "none".to_string());
                let (stroke_paint, stroke_w, dash) = match stroke {
                    Some(st) => (
                        self.register_brush(&st.brush),
                        st.width,
                        Self::dash_attr(st.dash),
                    ),
                    None => ("none".to_string(), 0.0, ""),
                };
                let b = Self::blend_attr(*blend);
                let _ = writeln!(
                    self.body,
                    r#"  <path d="{d_str}" fill="{fill_paint}" stroke="{stroke_paint}" stroke-width="{stroke_w:.2}" stroke-linecap="round" stroke-linejoin="round"{dash}{b}/>"#
                );
            }
            Shape::Rect {
                x,
                y,
                w,
                h,
                fill,
                stroke,
                blend,
            } => {
                self.push_rect_like(*x, *y, *w, *h, 0.0, fill, stroke, *blend);
            }
            Shape::RoundRect {
                x,
                y,
                w,
                h,
                radius,
                fill,
                stroke,
                blend,
            } => {
                self.push_rect_like(*x, *y, *w, *h, *radius, fill, stroke, *blend);
            }
            Shape::Circle {
                center,
                radius,
                fill,
                stroke,
                blend,
            } => {
                let fill_paint = fill
                    .as_ref()
                    .map(|br| self.register_brush(br))
                    .unwrap_or_else(|| "none".to_string());
                let (stroke_paint, stroke_w) = match stroke {
                    Some(st) => (self.register_brush(&st.brush), st.width),
                    None => ("none".to_string(), 0.0),
                };
                let b = Self::blend_attr(*blend);
                let _ = writeln!(
                    self.body,
                    r#"  <circle cx="{:.2}" cy="{:.2}" r="{:.2}" fill="{fill_paint}" stroke="{stroke_paint}" stroke-width="{stroke_w:.2}"{b}/>"#,
                    center.x, center.y, radius
                );
            }
            Shape::Text {
                pos,
                text,
                size,
                weight,
                color,
                align,
            } => {
                let anchor = match align {
                    TextAlign::Left => "start",
                    TextAlign::Center => "middle",
                    TextAlign::Right => "end",
                };
                let w_num = match weight {
                    FontWeight::Light => 300,
                    FontWeight::Normal => 400,
                    FontWeight::SemiBold => 600,
                    FontWeight::Bold => 700,
                };
                let fill = Self::color_rgba(*color);
                let escaped = Self::escape_xml(text);
                let _ = writeln!(
                    self.body,
                    r#"  <text x="{:.2}" y="{:.2}" font-size="{:.1}" font-weight="{w_num}" fill="{fill}" text-anchor="{anchor}">{escaped}</text>"#,
                    pos.x, pos.y, size
                );
            }
            Shape::Image { .. } | Shape::PushClipRoundRect { .. } | Shape::PopClip => {
                // Embedded bitmap/blur/clip layers are used by the Direct2D window frame,
                // not the standalone SVG chart previews.
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_rect_like(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: &Option<Brush>,
        stroke: &Option<Stroke>,
        blend: BlendMode,
    ) {
        if let Some(st) = stroke {
            let r_attr = if radius > 0.0 {
                format!(r#" rx="{radius:.2}" ry="{radius:.2}""#)
            } else {
                String::new()
            };
            let prefix = format!(
                r#"rect x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{h:.2}"{r_attr}"#
            );
            self.push_halo_if_needed(&prefix, st, blend);
        }

        let fill_paint = fill
            .as_ref()
            .map(|br| self.register_brush(br))
            .unwrap_or_else(|| "none".to_string());
        let (stroke_paint, stroke_w, dash) = match stroke {
            Some(st) => (
                self.register_brush(&st.brush),
                st.width,
                Self::dash_attr(st.dash),
            ),
            None => ("none".to_string(), 0.0, ""),
        };
        let r_attr = if radius > 0.0 {
            format!(r#" rx="{radius:.2}" ry="{radius:.2}""#)
        } else {
            String::new()
        };
        let b = Self::blend_attr(blend);
        let _ = writeln!(
            self.body,
            r#"  <rect x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{h:.2}"{r_attr} fill="{fill_paint}" stroke="{stroke_paint}" stroke-width="{stroke_w:.2}"{dash}{b}/>"#
        );
    }

    fn finish(self, width: f32, height: f32) -> String {
        format!(
            concat!(
                r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">"#,
                "\n",
                r#"  <style>"#,
                "\n",
                r#"    text {{ font-family: "Segoe UI", system-ui, sans-serif; }}"#,
                "\n",
                r#"    .add {{ mix-blend-mode: screen; mix-blend-mode: plus-lighter; }}"#,
                "\n",
                r#"  </style>"#,
                "\n",
                r#"  <defs>"#,
                "\n",
                r#"    <radialGradient id="bg-glow" cx="50%" cy="35%" r="75%">"#,
                "\n",
                r##"      <stop offset="0%" stop-color="#172434"/>"##,
                "\n",
                r##"      <stop offset="100%" stop-color="#0b1016"/>"##,
                "\n",
                r#"    </radialGradient>"#,
                "\n",
                "{defs}",
                r#"  </defs>"#,
                "\n",
                r#"  <rect width="{w}" height="{h}" rx="12" fill="url(#bg-glow)"/>"#,
                "\n",
                r#"  <rect x="0.5" y="0.5" width="{bw}" height="{bh}" rx="12" fill="none" stroke="rgba(160,190,220,0.14)"/>"#,
                "\n",
                r#"  <g style="isolation: isolate;">"#,
                "\n",
                "{body}",
                r#"  </g>"#,
                "\n",
                r#"</svg>"#,
                "\n"
            ),
            w = width as u32,
            h = height as u32,
            bw = width - 1.0,
            bh = height - 1.0,
            defs = self.defs,
            body = self.body,
        )
    }
}

fn render_svg(width: f32, height: f32, shapes: &[Shape]) -> String {
    let mut builder = SvgBuilder::new();
    for s in shapes {
        builder.push_shape(s);
    }
    builder.finish(width, height)
}

// ============================================================================
// 2. Mockup sample data (copied from `design/mockup/index.html`)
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
    // Same 10 process strands + spike bumps as `design/mockup/index.html` lines 263–288.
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
                    // Same relative height above baseline as mockup JS, scaled to bytes/min.
                    let px_height =
                        amp * 1.7 * (0.55 + 0.45 * (m / 7.0 + seed).sin() * (m / 17.0 + seed * 2.0).sin())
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
    // Mirrors `drawProcChart` for "updater_x.exe" (spike at minute 48).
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

fn generate_all(out_dir: &Path) -> Result<()> {
    fs::create_dir_all(out_dir)
        .with_context(|| format!("create_dir_all({})", out_dir.display()))?;

    let ev_data = mockup_events_data();
    let ev = layout_events(&ev_data, (820.0, 210.0), None);
    assert!(all_shapes_finite(&ev.shapes));
    fs::write(
        out_dir.join("events.svg"),
        render_svg(820.0, 210.0, &ev.shapes),
    )?;

    let bm_data = mockup_beams_data();
    let bm = layout_beams(&bm_data, (526.0, 756.0), None);
    assert!(all_shapes_finite(&bm.shapes));
    fs::write(
        out_dir.join("beams.svg"),
        render_svg(526.0, 756.0, &bm.shapes),
    )?;

    let fl_data = mockup_flow_data();
    let fl = layout_flow(&fl_data, (820.0, 600.0), None);
    assert!(all_shapes_finite(&fl.shapes));
    fs::write(
        out_dir.join("flow.svg"),
        render_svg(820.0, 600.0, &fl.shapes),
    )?;

    let pt_data = mockup_proc_traffic_data();
    let pt = layout_proc_traffic(&pt_data, (960.0, 160.0), None);
    assert!(all_shapes_finite(&pt.shapes));
    fs::write(
        out_dir.join("proc_traffic.svg"),
        render_svg(960.0, 160.0, &pt.shapes),
    )?;

    println!(
        "Generated 4 SVG previews in {}: events.svg ({} shapes), beams.svg ({} shapes), flow.svg ({} shapes), proc_traffic.svg ({} shapes)",
        out_dir.display(),
        ev.shapes.len(),
        bm.shapes.len(),
        fl.shapes.len(),
        pt.shapes.len(),
    );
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
    fn renders_all_four_mockup_svgs_without_nan() {
        let ev = layout_events(&mockup_events_data(), (820.0, 210.0), None);
        let bm = layout_beams(&mockup_beams_data(), (526.0, 756.0), None);
        let fl = layout_flow(&mockup_flow_data(), (820.0, 600.0), None);
        let pt = layout_proc_traffic(&mockup_proc_traffic_data(), (960.0, 160.0), None);

        for (name, shapes, w, h) in [
            ("events", &ev.shapes, 820.0, 210.0),
            ("beams", &bm.shapes, 526.0, 756.0),
            ("flow", &fl.shapes, 820.0, 600.0),
            ("proc_traffic", &pt.shapes, 960.0, 160.0),
        ] {
            assert!(all_shapes_finite(shapes), "{name} emitted non-finite shape");
            let svg = render_svg(w, h, shapes);
            assert!(svg.starts_with("<svg "), "{name} invalid svg header");
            assert!(svg.contains("</svg>"), "{name} missing svg close tag");
            assert!(!svg.contains("NaN"), "{name} svg contains NaN");
        }
    }
}
