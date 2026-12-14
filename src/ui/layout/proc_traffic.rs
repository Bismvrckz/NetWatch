//! Processes tab chart: "Traffic · last 60 min" (received blue / sent orange).
//!
//! Ported from `drawProcChart` in `design/mockup/index.html` (lines 586–604):
//! - Horizontal dashed grid at 0%, 50%, 100% of `max * 1.1`.
//! - X-axis labels `-60m`, `-30m`, `now`.
//! - Received (`#5cc8ff`) and sent (`#ffb27a`) series, each with a vertical linear-gradient
//!   area fill (`0.32 -> 0.0` alpha) under a glowing 1.3 px line.

use crate::config::LanguageSetting;
use crate::stats::ProcessByteSnapshot;
use crate::strings::{StrKey, t};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::{format_bytes_short, sanitize_f32};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, PathSegment, Point, Rect, Shape,
    Stroke, TextAlign,
};

/// Plain-Rust input for [`layout_proc_traffic`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProcTrafficData {
    pub process_name: String,
    /// `(sent_bytes, recv_bytes)` per minute, oldest → newest (typically 60 entries).
    pub minutes: Vec<(u64, u64)>,
}

impl ProcTrafficData {
    /// Convert a backend [`ProcessByteSnapshot`] into plain chart data.
    pub fn from_snapshot(process_name: impl Into<String>, snapshot: &ProcessByteSnapshot) -> Self {
        Self {
            process_name: process_name.into(),
            minutes: snapshot.minutes.clone(),
        }
    }
}

/// Hover readout for the minute nearest to the pointer.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcTrafficHover {
    pub minute_index: usize,
    pub minutes_ago: usize,
    pub sent_bytes: u64,
    pub recv_bytes: u64,
    pub cursor_x: f32,
    pub recv_point: Point,
    pub sent_point: Point,
}

/// Output of [`layout_proc_traffic`]: portable shapes + plot bounds and hover readout.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcTrafficLayout {
    pub shapes: Vec<Shape>,
    pub plot_rect: Rect,
    pub hovered: Option<ProcTrafficHover>,
}

const MUTED_TEXT: Color = Color::rgb8(138, 154, 171); // #8a9aab
const GRID_COLOR: Color = Color::rgba8(160, 190, 220, 0.08);
const RECV_BLUE: Color = Color::rgb8(92, 200, 255); // #5cc8ff
const SENT_ORANGE: Color = Color::rgb8(255, 178, 122); // #ffb27a

/// Compute shapes and hover readout for the 60-minute per-process traffic chart.
pub fn layout_proc_traffic(
    data: &ProcTrafficData,
    size: (f32, f32),
    hover: Option<Point>,
) -> ProcTrafficLayout {
    layout_proc_traffic_with_effects(data, size, hover, EffectsMode::Full)
}

/// Same as [`layout_proc_traffic`], disabling stroke glow halo in [`EffectsMode::Simple`].
pub fn layout_proc_traffic_with_effects(
    data: &ProcTrafficData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
) -> ProcTrafficLayout {
    layout_proc_traffic_with_options(data, size, hover, effects, LanguageSetting::En)
}

/// Full-options variant of [`layout_proc_traffic`] taking [`EffectsMode`] and [`LanguageSetting`].
pub fn layout_proc_traffic_with_options(
    data: &ProcTrafficData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> ProcTrafficLayout {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    if w < 64.0 || h < 44.0 {
        return ProcTrafficLayout {
            shapes: Vec::new(),
            plot_rect: Rect::new(0.0, 0.0, 0.0, 0.0),
            hovered: None,
        };
    }

    let x0 = if w >= 240.0 { 44.0 } else { 32.0 };
    let x1 = w - 10.0;
    let y0 = 10.0;
    let y1 = h - 22.0;

    if x1 - x0 < 12.0 || y1 - y0 < 12.0 {
        return ProcTrafficLayout {
            shapes: Vec::new(),
            plot_rect: Rect::new(0.0, 0.0, 0.0, 0.0),
            hovered: None,
        };
    }

    let plot_rect = Rect::new(x0, y0, x1 - x0, y1 - y0);

    let peak_bytes = data
        .minutes
        .iter()
        .map(|&(sent, recv)| sent.max(recv))
        .max()
        .unwrap_or(0);
    // Keep a non-zero ceiling so an idle (all-zero) chart still renders clean axes at baseline.
    let max_val = if peak_bytes == 0 {
        1024.0_f32
    } else {
        (peak_bytes as f32) * 1.1
    };

    let n = data.minutes.len();
    let denom = (n.saturating_sub(1)).max(1) as f32;
    let x_at = |i: usize| -> f32 { x0 + (i as f32 / denom) * (x1 - x0) };
    let y_at = |v: f32| -> f32 {
        let clamped = sanitize_f32(v).clamp(0.0, max_val);
        y1 - (clamped / max_val) * (y1 - y0)
    };

    let mut shapes = Vec::with_capacity(24);

    // Horizontal dashed grid at 0%, 50%, 100% (matches JS line 597) + compact byte labels.
    for &frac in &[0.0_f32, 0.5, 1.0] {
        let val = max_val * frac;
        let y = y_at(val);
        shapes.push(Shape::Line {
            from: Point::new(x0, y),
            to: Point::new(x1, y),
            color: GRID_COLOR,
            width: 1.0,
            dash: DashKind::Grid,
            blend: BlendMode::Normal,
        });
        let label_bytes = if peak_bytes == 0 && frac > 0.0 {
            (1024.0 * frac).round() as u64
        } else {
            val.round().max(0.0) as u64
        };
        shapes.push(Shape::Text {
            pos: Point::new(x0 - 5.0, y + 3.0),
            text: format_bytes_short(label_bytes),
            size: 8.5,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Right,
        });
    }

    // X-axis labels (-60m, -30m, now).
    let now_label = t(lang, StrKey::ChartNow);
    for &(frac, label) in &[(0.0_f32, "-60m"), (0.5, "-30m"), (1.0, now_label)] {
        let x = x0 + frac * (x1 - x0);
        shapes.push(Shape::Text {
            pos: Point::new(x, h - 6.0),
            text: label.to_string(),
            size: 9.0,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Center,
        });
    }

    // Draw received first, then sent on top (exact order of JS line 599).
    if n >= 2 {
        let recv_pts: Vec<Point> = data
            .minutes
            .iter()
            .enumerate()
            .map(|(i, &(_, recv))| Point::new(x_at(i), y_at(recv as f32)))
            .collect();
        let sent_pts: Vec<Point> = data
            .minutes
            .iter()
            .enumerate()
            .map(|(i, &(sent, _))| Point::new(x_at(i), y_at(sent as f32)))
            .collect();

        push_area_and_line(&mut shapes, &recv_pts, RECV_BLUE, y0, y1, effects);
        push_area_and_line(&mut shapes, &sent_pts, SENT_ORANGE, y0, y1, effects);
    }

    // Hover crosshair + highlight dots.
    let hovered = compute_hover(data, plot_rect, hover, &x_at, &y_at);
    if let Some(info) = &hovered {
        shapes.push(Shape::Line {
            from: Point::new(info.cursor_x, y0),
            to: Point::new(info.cursor_x, y1),
            color: Color::rgba8(160, 190, 220, 0.35),
            width: 1.0,
            dash: DashKind::Mark,
            blend: BlendMode::Normal,
        });
        for (pt, col) in [(info.recv_point, RECV_BLUE), (info.sent_point, SENT_ORANGE)] {
            shapes.push(Shape::Circle {
                center: pt,
                radius: 3.5,
                fill: Some(Brush::Solid(col)),
                stroke: Some(Stroke::solid(Color::rgb8(11, 17, 24), 1.2)),
                blend: BlendMode::Normal,
            });
        }
    }

    ProcTrafficLayout {
        shapes,
        plot_rect,
        hovered,
    }
}

fn push_area_and_line(
    shapes: &mut Vec<Shape>,
    pts: &[Point],
    color: Color,
    y0: f32,
    y1: f32,
    effects: EffectsMode,
) {
    if pts.len() < 2 {
        return;
    }
    let first_x = pts[0].x;
    let last_x = pts[pts.len() - 1].x;

    // Closed filled area from baseline y1 up along the curve and back down to y1.
    let mut area_segments = Vec::with_capacity(pts.len() + 1);
    for &p in pts {
        area_segments.push(PathSegment::LineTo(p));
    }
    area_segments.push(PathSegment::LineTo(Point::new(last_x, y1)));

    let grad = Brush::LinearGradient {
        start: Point::new(0.0, y0),
        end: Point::new(0.0, y1),
        stops: vec![
            GradientStop::new(0.0, color.with_alpha(0.32)),
            GradientStop::new(1.0, color.with_alpha(0.0)),
        ],
    };

    shapes.push(Shape::Path {
        start: Point::new(first_x, y1),
        segments: area_segments,
        closed: true,
        fill: Some(grad),
        stroke: None,
        blend: BlendMode::Normal,
    });

    // Crisp line along the data points (glowing halo in Full mode, solid in Simple mode).
    shapes.push(Shape::Polyline {
        points: pts.to_vec(),
        stroke: if effects.is_simple() {
            Stroke::solid(color, 1.3)
        } else {
            Stroke::glow(color, 1.3)
        },
        blend: BlendMode::Normal,
    });
}

fn compute_hover(
    data: &ProcTrafficData,
    plot_rect: Rect,
    hover: Option<Point>,
    x_at: &impl Fn(usize) -> f32,
    y_at: &impl Fn(f32) -> f32,
) -> Option<ProcTrafficHover> {
    let p = hover.filter(|pt| pt.is_finite())?;
    if data.minutes.is_empty() || !plot_rect.contains(p) {
        return None;
    }
    let last = data.minutes.len().saturating_sub(1);
    let frac = ((p.x - plot_rect.x) / plot_rect.w).clamp(0.0, 1.0);
    let idx = (frac * last as f32).round() as usize;
    let (sent_bytes, recv_bytes) = data.minutes[idx];
    let cx = x_at(idx);

    Some(ProcTrafficHover {
        minute_index: idx,
        minutes_ago: last.saturating_sub(idx),
        sent_bytes,
        recv_bytes,
        cursor_x: cx,
        recv_point: Point::new(cx, y_at(recv_bytes as f32)),
        sent_point: Point::new(cx, y_at(sent_bytes as f32)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::all_shapes_finite;

    fn sample_proc_data() -> ProcTrafficData {
        let minutes = (0..60)
            .map(|m| {
                let sent = if m == 48 { 820_000 } else { 40_000 + (m as u64) * 500 };
                let recv = if m == 48 { 410_000 } else { 120_000 + ((m * 17) as u64 % 60_000) };
                (sent, recv)
            })
            .collect();
        ProcTrafficData {
            process_name: "updater_x.exe".into(),
            minutes,
        }
    }

    #[test]
    fn emits_two_gradient_areas_and_two_glowing_polylines() {
        let data = sample_proc_data();
        let out = layout_proc_traffic(&data, (960.0, 140.0), None);
        assert!(all_shapes_finite(&out.shapes));

        let areas = out
            .shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Path {
                        closed: true,
                        fill: Some(Brush::LinearGradient { .. }),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(areas, 2);

        let lines = out
            .shapes
            .iter()
            .filter(|s| matches!(s, Shape::Polyline { .. }))
            .count();
        assert_eq!(lines, 2);
    }

    #[test]
    fn hover_returns_minute_bytes_and_markers() {
        let data = sample_proc_data();
        let base = layout_proc_traffic(&data, (960.0, 140.0), None);
        // Aim at minute 48/59
        let target_x = base.plot_rect.x + (48.0 / 59.0) * base.plot_rect.w;
        let out = layout_proc_traffic(&data, (960.0, 140.0), Some(Point::new(target_x, 60.0)));
        let info = out.hovered.expect("hover inside plot should match");
        assert_eq!(info.minute_index, 48);
        assert_eq!(info.sent_bytes, 820_000);
        assert_eq!(info.recv_bytes, 410_000);
        assert!(all_shapes_finite(&out.shapes));
    }

    #[test]
    fn empty_zero_and_tiny_sizes_do_not_panic() {
        let empty = ProcTrafficData::default();
        let out = layout_proc_traffic(&empty, (960.0, 140.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert!(out.shapes.len() <= 12, "empty chart should emit only grid & axis labels");

        let all_zero = ProcTrafficData {
            process_name: "idle.exe".into(),
            minutes: vec![(0, 0); 60],
        };
        let zero_out = layout_proc_traffic(&all_zero, (960.0, 140.0), None);
        assert!(all_shapes_finite(&zero_out.shapes));

        for sz in [(0.0, 0.0), (20.0, 20.0), (50.0, 30.0), (-10.0, 140.0)] {
            let tiny = layout_proc_traffic(&sample_proc_data(), sz, Some(Point::new(5.0, 5.0)));
            assert!(all_shapes_finite(&tiny.shapes));
            assert!(tiny.shapes.is_empty());
        }
    }
}
