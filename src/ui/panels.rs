//! Pure layouts for the Connections (V2-light) tab chrome and stub tabs (Processes, Log, Settings).
//!
//! Live `--ui` places the native Win32 virtual ListView inside `ConnectionsLayout::table_rect`
//! for crisp, fast scrolling over thousands of connections. For headless PNG previews (`--png`),
//! [`push_connections_table_preview`] renders the same dark-themed table rows via `Vec<Shape>`
//! because WIC offscreen targets do not capture Win32 child HWND controls.

use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local};

use crate::ipc::protocol::ConnectionDto;
use crate::model::Verdict;
use crate::ui::layout::frame::{frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
};

/// Verdict filter chip selectable in the Connections tab toolbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerdictFilter {
    All,
    Suspicious,
    Unusual,
    Windows,
    App,
}

impl VerdictFilter {
    pub const ALL_CHIPS: [VerdictFilter; 5] = [
        VerdictFilter::All,
        VerdictFilter::Suspicious,
        VerdictFilter::Unusual,
        VerdictFilter::Windows,
        VerdictFilter::App,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            VerdictFilter::All => "All",
            VerdictFilter::Suspicious => "SUS",
            VerdictFilter::Unusual => "UNUSUAL",
            VerdictFilter::Windows => "WIN",
            VerdictFilter::App => "APP",
        }
    }
}

/// Interactive buttons drawn in the Connections tab toolbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionsHit {
    Filter(VerdictFilter),
    ToggleHistory,
    ToggleLoopback,
}

/// Pure input for the Connections tab chrome.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionsChromeInput {
    pub active_filter: VerdictFilter,
    pub counts: [usize; 5],
    pub history_mode: bool,
    pub hide_loopback: bool,
    pub dark_theme: bool,
    pub hover: Option<Point>,
}

/// Computed Connections tab chrome: frosted panels, toolbar hit targets, and the exact
/// rectangle where the Win32 ListView child window is positioned.
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionsChromeLayout {
    pub shapes: Vec<Shape>,
    pub table_panel_rect: Rect,
    /// Inner rectangle inside `table_panel_rect` where the Win32 ListView child window sits.
    pub listview_rect: Rect,
    pub hit_targets: Vec<(ConnectionsHit, Rect)>,
    pub hovered: Option<ConnectionsHit>,
}

pub fn layout_connections_chrome(
    input: &ConnectionsChromeInput,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> ConnectionsChromeLayout {
    let c = frame_colors(input.dark_theme);
    let toolbar_h = 34.0;
    let gap = 12.0;
    let table_panel_rect = Rect::new(
        content_rect.x,
        content_rect.y + toolbar_h + gap,
        content_rect.w,
        (content_rect.h - toolbar_h - gap).max(60.0),
    );
    // Keep a neat 10 DIP margin inside the rounded glass border so the native ListView corners
    // sit cleanly inside the frosted panel frame.
    let listview_rect = Rect::new(
        table_panel_rect.x + 10.0,
        table_panel_rect.y + 10.0,
        (table_panel_rect.w - 20.0).max(40.0),
        (table_panel_rect.h - 20.0).max(40.0),
    );

    let mut hit_targets = Vec::with_capacity(7);
    let mut x = content_rect.x;
    let y = content_rect.y + 2.0;
    let chip_h = 30.0;

    for (idx, &filter) in VerdictFilter::ALL_CHIPS.iter().enumerate() {
        let txt = format!("{}  {}", filter.label(), input.counts[idx]);
        let w = (txt.len() as f32 * 6.8 + 24.0).clamp(64.0, 128.0);
        hit_targets.push((ConnectionsHit::Filter(filter), Rect::new(x, y, w, chip_h)));
        x += w + 6.0;
    }

    x += 10.0;
    let mode_w = 104.0;
    hit_targets.push((ConnectionsHit::ToggleHistory, Rect::new(x, y, mode_w, chip_h)));
    x += mode_w + 8.0;

    let loop_w = 114.0;
    hit_targets.push((ConnectionsHit::ToggleLoopback, Rect::new(x, y, loop_w, chip_h)));

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| {
            hit_targets
                .iter()
                .find(|(_, r)| r.contains(pt))
                .map(|(h, _)| *h)
        });

    let mut shapes = Vec::with_capacity(48);

    // Draw filter chips & toggle pills.
    for &(hit, r) in &hit_targets {
        let is_hover = hovered == Some(hit);
        match hit {
            ConnectionsHit::Filter(f) => {
                let idx = VerdictFilter::ALL_CHIPS
                    .iter()
                    .position(|&x| x == f)
                    .unwrap_or(0);
                let is_on = input.active_filter == f;
                let fill = if is_on {
                    c.glass_hi
                } else if is_hover {
                    c.glass_hover
                } else {
                    c.glass
                };
                let border = if is_on {
                    c.blue.with_alpha(0.45)
                } else {
                    c.border
                };
                shapes.push(Shape::RoundRect {
                    x: r.x,
                    y: r.y,
                    w: r.w,
                    h: r.h,
                    radius: 15.0,
                    fill: Some(Brush::Solid(fill)),
                    stroke: Some(Stroke::solid(border, 1.0)),
                    blend: BlendMode::Normal,
                });
                let count_col = match f {
                    VerdictFilter::Suspicious => c.red,
                    VerdictFilter::Unusual => c.amber,
                    _ => c.text,
                };
                let base_y = r.y + r.h * 0.5 + 4.0;
                shapes.push(Shape::Text {
                    pos: Point::new(r.x + 12.0, base_y),
                    text: f.label().to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: if is_on { c.text } else { c.muted },
                    align: TextAlign::Left,
                });
                shapes.push(Shape::Text {
                    pos: Point::new(r.x + r.w - 12.0, base_y),
                    text: input.counts[idx].to_string(),
                    size: 11.0,
                    weight: FontWeight::SemiBold,
                    color: count_col,
                    align: TextAlign::Right,
                });
            }
            ConnectionsHit::ToggleHistory => {
                let fill = if is_hover { c.glass_hover } else { c.glass };
                shapes.push(Shape::RoundRect {
                    x: r.x,
                    y: r.y,
                    w: r.w,
                    h: r.h,
                    radius: 9.0,
                    fill: Some(Brush::Solid(fill)),
                    stroke: Some(Stroke::solid(c.border, 1.0)),
                    blend: BlendMode::Normal,
                });
                let label = if input.history_mode {
                    "Mode: History"
                } else {
                    "Mode: Live"
                };
                shapes.push(Shape::Text {
                    pos: Point::new(r.x + r.w * 0.5, r.y + r.h * 0.5 + 4.0),
                    text: label.to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: c.text,
                    align: TextAlign::Center,
                });
            }
            ConnectionsHit::ToggleLoopback => {
                let fill = if input.hide_loopback {
                    c.glass_hi
                } else if is_hover {
                    c.glass_hover
                } else {
                    c.glass
                };
                let border = if input.hide_loopback {
                    c.blue.with_alpha(0.42)
                } else {
                    c.border
                };
                shapes.push(Shape::RoundRect {
                    x: r.x,
                    y: r.y,
                    w: r.w,
                    h: r.h,
                    radius: 15.0,
                    fill: Some(Brush::Solid(fill)),
                    stroke: Some(Stroke::solid(border, 1.0)),
                    blend: BlendMode::Normal,
                });
                shapes.push(Shape::Text {
                    pos: Point::new(r.x + r.w * 0.5, r.y + r.h * 0.5 + 4.0),
                    text: "Hide loopback".to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: if input.hide_loopback { c.text } else { c.muted },
                    align: TextAlign::Center,
                });
            }
        }
    }

    // Right hint for context menu actions.
    shapes.push(Shape::Text {
        pos: Point::new(content_rect.x + content_rect.w, y + chip_h * 0.5 + 4.0),
        text: "Right-click a row to trust process or destination".to_string(),
        size: 10.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Right,
    });

    // Frosted glass table container panel.
    push_glass_panel(
        &mut shapes,
        table_panel_rect,
        14.0,
        eye_rect,
        window_size,
        input.dark_theme,
    );

    ConnectionsChromeLayout {
        shapes,
        table_panel_rect,
        listview_rect,
        hit_targets,
        hovered,
    }
}

pub fn hit_test_connections(
    layout: &ConnectionsChromeLayout,
    point: Point,
) -> Option<ConnectionsHit> {
    if !point.is_finite() {
        return None;
    }
    layout
        .hit_targets
        .iter()
        .find(|(_, r)| r.contains(point))
        .map(|(hit, _)| *hit)
}

/// Offscreen D2D preview renderer for the Connections table (used by `ui_preview --png` where
/// the native Win32 ListView child window is not captured by WIC).
pub fn push_connections_table_preview(
    shapes: &mut Vec<Shape>,
    table_rect: Rect,
    connections: &[ConnectionDto],
    dark_theme: bool,
) {
    if table_rect.w < 120.0 || table_rect.h < 60.0 {
        return;
    }
    let c = frame_colors(dark_theme);
    let cols: [(&str, f32); 9] = [
        ("TIME", 74.0),
        ("VERDICT", 82.0),
        ("DIR", 48.0),
        ("PROTO", 56.0),
        ("PROCESS", 190.0),
        ("REMOTE", 220.0),
        ("PORT", 60.0),
        ("SENT / RECV", 140.0),
        ("SIGNER / REASON", 320.0),
    ];

    let header_h = 30.0;
    let row_h = 28.0;

    shapes.push(Shape::PushClipRoundRect {
        rect: table_rect,
        radius: 8.0,
    });

    // Header bar.
    shapes.push(Shape::Rect {
        x: table_rect.x,
        y: table_rect.y,
        w: table_rect.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(20, 28, 38, 0.94)
        } else {
            Color::rgba8(236, 242, 248, 0.95)
        })),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Line {
        from: Point::new(table_rect.x, table_rect.y + header_h),
        to: Point::new(table_rect.x + table_rect.w, table_rect.y + header_h),
        color: c.border,
        width: 1.0,
        dash: crate::ui::shapes::DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let mut cx = table_rect.x + 12.0;
    for (title, col_w) in cols {
        shapes.push(Shape::Text {
            pos: Point::new(cx, table_rect.y + 19.0),
            text: title.to_string(),
            size: 10.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        cx += col_w;
    }

    let max_rows = ((table_rect.h - header_h) / row_h).floor().max(0.0) as usize;
    for (idx, conn) in connections.iter().take(max_rows).enumerate() {
        let ry = table_rect.y + header_h + (idx as f32) * row_h;

        let (row_bg, accent_bar, fg) = match conn.verdict {
            Verdict::Suspicious => (
                Some(if dark_theme {
                    Color::rgba8(255, 77, 61, 0.09)
                } else {
                    Color::rgba8(255, 77, 61, 0.12)
                }),
                Some(c.red),
                c.text,
            ),
            Verdict::Unusual => (
                Some(if dark_theme {
                    Color::rgba8(255, 181, 71, 0.06)
                } else {
                    Color::rgba8(255, 181, 71, 0.12)
                }),
                Some(c.amber),
                c.text,
            ),
            _ if conn.is_new_destination => (None, Some(c.blue), c.text),
            Verdict::App => (None, None, c.text),
            Verdict::WindowsCommon => (None, None, c.muted),
            Verdict::Local => (None, None, c.muted.with_alpha(0.75)),
        };

        if let Some(bg) = row_bg {
            shapes.push(Shape::Rect {
                x: table_rect.x,
                y: ry,
                w: table_rect.w,
                h: row_h,
                fill: Some(Brush::Solid(bg)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        if let Some(bar) = accent_bar {
            shapes.push(Shape::Rect {
                x: table_rect.x,
                y: ry,
                w: 3.0,
                h: row_h,
                fill: Some(Brush::Solid(bar)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(table_rect.x, ry + row_h),
            to: Point::new(table_rect.x + table_rect.w, ry + row_h),
            color: c.border.mul_alpha(0.5),
            width: 1.0,
            dash: crate::ui::shapes::DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + 18.0;
        let sys = UNIX_EPOCH + Duration::from_millis(conn.first_seen_unix_ms);
        let dt: DateTime<Local> = sys.into();
        let time_str = dt.format("%H:%M:%S").to_string();
        let verdict_str = if conn.verdict == Verdict::App && conn.is_new_destination {
            "NEW".to_string()
        } else {
            conn.verdict.to_string()
        };
        let remote_str = conn
            .domain
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| conn.key.remote_addr.to_string());
        let proc_str = format!("{} ({})", conn.process_name, conn.key.pid);
        let bytes_str = format!(
            "{} / {}",
            fmt_bytes_short_ui(conn.bytes_sent),
            fmt_bytes_short_ui(conn.bytes_recv)
        );
        let reason_or_signer = {
            let r = conn.reasons_text();
            if r.is_empty() {
                conn.signer.clone()
            } else {
                r
            }
        };

        let values = [
            time_str,
            verdict_str,
            conn.direction.to_string(),
            conn.key.proto.to_string(),
            proc_str,
            remote_str,
            conn.key.remote_port.to_string(),
            bytes_str,
            reason_or_signer,
        ];

        let mut tx = table_rect.x + 12.0;
        for (i, ((_, col_w), val)) in cols.iter().zip(values.iter()).enumerate() {
            if i == 1 {
                // Verdict pill badge.
                let (pill_bg, pill_fg) = match conn.verdict {
                    Verdict::Suspicious => (c.red.with_alpha(0.16), c.red),
                    Verdict::Unusual => (c.amber.with_alpha(0.16), c.amber),
                    _ if conn.is_new_destination => (c.blue.with_alpha(0.16), c.blue),
                    _ => (c.border.mul_alpha(0.6), fg),
                };
                let pw = (val.len() as f32 * 6.4 + 12.0).clamp(32.0, 68.0);
                shapes.push(Shape::RoundRect {
                    x: tx,
                    y: ry + 5.0,
                    w: pw,
                    h: 18.0,
                    radius: 4.0,
                    fill: Some(Brush::Solid(pill_bg)),
                    stroke: None,
                    blend: BlendMode::Normal,
                });
                shapes.push(Shape::Text {
                    pos: Point::new(tx + pw * 0.5, base_y - 0.5),
                    text: val.clone(),
                    size: 9.5,
                    weight: FontWeight::Bold,
                    color: pill_fg,
                    align: TextAlign::Center,
                });
            } else {
                shapes.push(Shape::Text {
                    pos: Point::new(tx, base_y),
                    text: val.clone(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: if i == 0 { c.muted } else { fg },
                    align: TextAlign::Left,
                });
            }
            tx += *col_w;
        }
    }

    shapes.push(Shape::PopClip);
}

fn fmt_bytes_short_ui(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let f = b as f64;
    if f >= MB {
        format!("{:.1} MB", f / MB)
    } else if f >= KB {
        format!("{:.1} KB", f / KB)
    } else {
        format!("{b} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    #[test]
    fn connections_chrome_hit_tests_filters_and_exposes_listview_rect() {
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Connections,
                dark_theme: true,
                paused: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1440.0, 900.0),
        );
        let chrome = layout_connections_chrome(
            &ConnectionsChromeInput {
                active_filter: VerdictFilter::All,
                counts: [76, 2, 2, 24, 42],
                history_mode: true,
                hide_loopback: true,
                dark_theme: true,
                hover: None,
            },
            frame.content_rect,
            frame.eye_rect,
            (1440.0, 900.0),
        );
        assert!(all_shapes_finite(&chrome.shapes));
        assert!(chrome.listview_rect.w > 1000.0);
        assert!(chrome.listview_rect.h > 600.0);

        for &(hit, rect) in &chrome.hit_targets {
            assert_eq!(hit_test_connections(&chrome, rect.center()), Some(hit));
        }
    }
}
