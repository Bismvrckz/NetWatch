//! Overview left panel: "Processes → Destinations" flow diagram.
//!
//! Ported from `design/mockup/index.html` (CSS lines 31–47, HTML lines 130–134, JS lines 208–248):
//! - Left column: process cards with diagonal accent hatch and 3 connection-verdict meters.
//! - Right column: destination cards with icon box, host/port subtitle, and verdict/count pill.
//! - Middle: cubic Bezier links connecting each process card to its destinations (1 glowing line
//!   for SUS/UNUSUAL, 4 soft strands for normal traffic).

use crate::config::LanguageSetting;
use crate::strings::{StrKey, t};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::sanitize_f32;
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, PathSegment, Point, Rect, Shape, Stroke,
    TextAlign,
};
use crate::ui::tabs::truncate_text_to_width;

/// Severity styling for destination cards and connecting links.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowSeverity {
    Sus,
    Unusual,
    Normal,
}

impl FlowSeverity {
    pub fn link_color(self) -> Color {
        match self {
            FlowSeverity::Sus => Color::rgb8(255, 77, 61),
            FlowSeverity::Unusual => Color::rgb8(255, 181, 71),
            FlowSeverity::Normal => Color::rgb8(159, 216, 255), // #9fd8ff
        }
    }
}

/// One horizontal verdict bar inside a process card (e.g. `1 | Sus | ████`).
#[derive(Debug, Clone, PartialEq)]
pub struct FlowMeter {
    pub count: u32,
    pub label: String,
    pub color: Color,
    /// Fill fraction `0.0..=1.0`.
    pub fill_ratio: f32,
}

/// Process card displayed in the left column of the Overview flow panel.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowProcess {
    pub id: u64,
    pub name: String,
    pub pid_label: String,
    pub subtitle: String,
    pub accent: Color,
    pub meters: Vec<FlowMeter>,
}

impl FlowProcess {
    /// Build a process card with the standard 3 verdict meters (`Sus`, `Unusual`, `Normal`).
    pub fn from_counts(
        id: u64,
        name: impl Into<String>,
        pid_label: impl Into<String>,
        subtitle: impl Into<String>,
        sus: u32,
        unusual: u32,
        normal: u32,
    ) -> Self {
        Self::from_counts_lang(
            id,
            name,
            pid_label,
            subtitle,
            sus,
            unusual,
            normal,
            LanguageSetting::En,
        )
    }

    /// Localized variant of [`Self::from_counts`].
    #[allow(clippy::too_many_arguments)]
    pub fn from_counts_lang(
        id: u64,
        name: impl Into<String>,
        pid_label: impl Into<String>,
        subtitle: impl Into<String>,
        sus: u32,
        unusual: u32,
        normal: u32,
        lang: LanguageSetting,
    ) -> Self {
        let total = (sus + unusual + normal).max(1) as f32;
        let ratio = |n: u32| -> f32 {
            if n == 0 {
                0.0
            } else {
                (n as f32 / total).clamp(0.08, 1.0)
            }
        };
        let accent = if sus > 0 {
            Color::rgb8(255, 77, 61)
        } else if unusual > 0 {
            Color::rgb8(255, 181, 71)
        } else {
            Color::rgb8(92, 200, 255)
        };
        Self {
            id,
            name: name.into(),
            pid_label: pid_label.into(),
            subtitle: subtitle.into(),
            accent,
            meters: vec![
                FlowMeter {
                    count: sus,
                    label: t(lang, StrKey::MeterSus).into(),
                    color: Color::rgb8(255, 77, 61),
                    fill_ratio: ratio(sus),
                },
                FlowMeter {
                    count: unusual,
                    label: t(lang, StrKey::MeterUnusual).into(),
                    color: Color::rgb8(255, 181, 71),
                    fill_ratio: ratio(unusual),
                },
                FlowMeter {
                    count: normal,
                    label: t(lang, StrKey::MeterNormal).into(),
                    color: Color::rgb8(92, 200, 255),
                    fill_ratio: ratio(normal),
                },
            ],
        }
    }
}

/// Destination card displayed in the right column of the Overview flow panel.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowDestination {
    pub id: u64,
    pub label: String,
    pub subtitle: String,
    /// Pill text on the right edge (e.g. `"SUS"`, `"UNUSUAL"`, `"40"`).
    pub badge: String,
    pub severity: FlowSeverity,
    /// Indices into [`FlowData::processes`] that connect to this destination.
    pub from_processes: Vec<usize>,
}

/// Plain-Rust input for [`layout_flow`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FlowData {
    pub processes: Vec<FlowProcess>,
    pub destinations: Vec<FlowDestination>,
}

/// Which card (if any) the pointer is currently hovering over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowHover {
    Process(u64),
    Destination(u64),
}

/// Output of [`layout_flow`]: portable shapes + card hit rectangles and hover state.
#[derive(Debug, Clone, PartialEq)]
pub struct FlowLayout {
    pub shapes: Vec<Shape>,
    pub process_hits: Vec<(u64, Rect)>,
    pub dest_hits: Vec<(u64, Rect)>,
    pub hovered: Option<FlowHover>,
}

const CARD_BG: Color = Color::rgba8(60, 72, 86, 0.55);
const LINE_BORDER: Color = Color::rgba8(160, 190, 220, 0.14);
const HOVER_BORDER: Color = Color::rgba8(92, 200, 255, 0.65);
const TEXT_MAIN: Color = Color::rgb8(223, 232, 241); // #dfe8f1
const TEXT_MUTED: Color = Color::rgb8(138, 154, 171); // #8a9aab
const RED: Color = Color::rgb8(255, 77, 61);
const AMBER: Color = Color::rgb8(255, 181, 71);
const BLUE: Color = Color::rgb8(92, 200, 255);

/// Compute shapes and hit-test rects for the Overview "Processes → Destinations" flow panel.
pub fn layout_flow(data: &FlowData, size: (f32, f32), hover: Option<Point>) -> FlowLayout {
    layout_flow_with_effects(data, size, hover, EffectsMode::Full)
}

/// Same as [`layout_flow`], applying [`EffectsMode`] (1 strand per normal link and no glow in `Simple`).
pub fn layout_flow_with_effects(
    data: &FlowData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
) -> FlowLayout {
    layout_flow_with_options(data, size, hover, effects, LanguageSetting::En)
}

/// Full-options variant of [`layout_flow`] taking [`EffectsMode`] and [`LanguageSetting`].
pub fn layout_flow_with_options(
    data: &FlowData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> FlowLayout {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    if w < 120.0 || h < 80.0 {
        return FlowLayout {
            shapes: Vec::new(),
            process_hits: Vec::new(),
            dest_hits: Vec::new(),
            hovered: None,
        };
    }

    // Column geometry matching mockup at 820x600 (left=30, w=250; dst left=520, w=230),
    // scaling gracefully when the window is narrower.
    let margin_left = 30.0_f32.min(w * 0.05);
    let proc_w = 250.0_f32.min(w * 0.34).max(110.0);
    let dst_w = 230.0_f32.min(w * 0.32).max(110.0);
    let right_margin = if w >= 800.0 { 70.0 } else { margin_left };
    let dst_x = (w - dst_w - right_margin).max(margin_left + proc_w + 32.0);
    let header_y = 22.0;
    let top_y = 40.0;
    let avail_h = (h - top_y - 12.0).max(40.0);

    let (process_hits, proc_anchors) =
        compute_process_rects(&data.processes, margin_left, top_y, proc_w, avail_h);
    let (dest_hits, dst_anchors) =
        compute_dest_rects(&data.destinations, dst_x, top_y, dst_w, avail_h);

    let hovered = detect_hover(hover, &process_hits, &dest_hits);

    let mut shapes = Vec::with_capacity(180);

    // Column headers.
    shapes.push(Shape::Text {
        pos: Point::new(margin_left, header_y),
        text: t(lang, StrKey::OverviewProcesses).to_string(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: TEXT_MUTED,
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(dst_x, header_y),
        text: t(lang, StrKey::OverviewDestinations).to_string(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: TEXT_MUTED,
        align: TextAlign::Left,
    });

    // Draw curved links first so card borders sit crisply above link endpoints.
    push_links(&mut shapes, data, &proc_anchors, &dst_anchors, hovered, effects);

    for (proc, (_, rect)) in data.processes.iter().zip(process_hits.iter()) {
        let is_hot = hovered == Some(FlowHover::Process(proc.id));
        push_process_card(&mut shapes, proc, *rect, is_hot);
    }

    for (dst, (_, rect)) in data.destinations.iter().zip(dest_hits.iter()) {
        let is_hot = hovered == Some(FlowHover::Destination(dst.id));
        push_dest_card(&mut shapes, dst, *rect, is_hot, effects);
    }

    FlowLayout {
        shapes,
        process_hits,
        dest_hits,
        hovered,
    }
}

fn compute_process_rects(
    procs: &[FlowProcess],
    x: f32,
    top_y: f32,
    w: f32,
    avail_h: f32,
) -> (Vec<(u64, Rect)>, Vec<Point>) {
    let n = procs.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let default_step = 136.0_f32;
    let default_h = 112.0_f32;
    let needed = (n.saturating_sub(1) as f32) * default_step + default_h;
    let (card_h, step) = if needed <= avail_h || n == 1 {
        (default_h.min(avail_h), default_step)
    } else {
        let step = (avail_h / n as f32).max(52.0);
        ((step - 10.0).clamp(42.0, default_h), step)
    };

    let mut hits = Vec::with_capacity(n);
    let mut anchors = Vec::with_capacity(n);
    for (i, p) in procs.iter().enumerate() {
        let y = top_y + (i as f32) * step;
        let rect = Rect::new(x, y, w, card_h);
        hits.push((p.id, rect));
        anchors.push(Point::new(x + w, y + card_h * 0.5));
    }
    (hits, anchors)
}

fn compute_dest_rects(
    dsts: &[FlowDestination],
    x: f32,
    top_y: f32,
    w: f32,
    avail_h: f32,
) -> (Vec<(u64, Rect)>, Vec<Point>) {
    let n = dsts.len();
    if n == 0 {
        return (Vec::new(), Vec::new());
    }
    let default_step = 68.0_f32;
    let default_h = 44.0_f32;
    let needed = (n.saturating_sub(1) as f32) * default_step + default_h;
    let (card_h, step) = if needed <= avail_h || n == 1 {
        (default_h.min(avail_h), default_step)
    } else {
        let step = (avail_h / n as f32).max(32.0);
        ((step - 8.0).clamp(26.0, default_h), step)
    };

    let mut hits = Vec::with_capacity(n);
    let mut anchors = Vec::with_capacity(n);
    for (j, d) in dsts.iter().enumerate() {
        let y = top_y + (j as f32) * step;
        let rect = Rect::new(x, y, w, card_h);
        hits.push((d.id, rect));
        anchors.push(Point::new(x, y + card_h * 0.5));
    }
    (hits, anchors)
}

fn detect_hover(
    hover: Option<Point>,
    proc_hits: &[(u64, Rect)],
    dest_hits: &[(u64, Rect)],
) -> Option<FlowHover> {
    let p = hover.filter(|pt| pt.is_finite())?;
    for &(id, rect) in proc_hits {
        if rect.contains(p) {
            return Some(FlowHover::Process(id));
        }
    }
    for &(id, rect) in dest_hits {
        if rect.contains(p) {
            return Some(FlowHover::Destination(id));
        }
    }
    None
}

fn push_links(
    shapes: &mut Vec<Shape>,
    data: &FlowData,
    proc_anchors: &[Point],
    dst_anchors: &[Point],
    hovered: Option<FlowHover>,
    effects: EffectsMode,
) {
    let simple = effects.is_simple();
    for (j, dst) in data.destinations.iter().enumerate() {
        let Some(&p2) = dst_anchors.get(j) else {
            continue;
        };
        let is_alert = dst.severity != FlowSeverity::Normal;
        let base_col = dst.severity.link_color();
        let strand_count = if is_alert || simple { 1usize } else { 4usize };

        for &proc_idx in &dst.from_processes {
            let (Some(&p1), Some(proc)) = (proc_anchors.get(proc_idx), data.processes.get(proc_idx))
            else {
                continue;
            };

            let connected_to_hover = match hovered {
                None => true,
                Some(FlowHover::Process(pid)) => proc.id == pid,
                Some(FlowHover::Destination(did)) => dst.id == did,
            };
            let dim = if connected_to_hover { 1.0 } else { 0.22 };
            let base_alpha = if is_alert { 0.90 } else { 0.28 };
            let alpha = if hovered.is_some() && connected_to_hover && !is_alert {
                0.55
            } else {
                base_alpha * dim
            };

            // Horizontal control handle length (~130 px when columns are 240 px apart, matching JS).
            let dx = ((p2.x - p1.x) * 0.54).max(24.0);
            for k in 0..strand_count {
                let offset = if strand_count == 1 {
                    0.0
                } else {
                    (k as f32 - 1.5) * 3.0
                };
                let start = Point::new(p1.x, p1.y + offset);
                let c1 = Point::new(p1.x + dx, p1.y + offset);
                let c2 = Point::new(p2.x - dx, p2.y + offset);
                let end = Point::new(p2.x, p2.y + offset);

                let stroke = Stroke {
                    brush: Brush::Solid(base_col.with_alpha(alpha)),
                    width: if is_alert { 1.6 } else { 1.0 },
                    dash: DashKind::Solid,
                    glow_halo: is_alert && connected_to_hover && !simple,
                };
                shapes.push(Shape::Path {
                    start,
                    segments: vec![PathSegment::CubicTo { c1, c2, end }],
                    closed: false,
                    fill: None,
                    stroke: Some(stroke),
                    blend: BlendMode::Normal,
                });
            }
        }
    }
}

fn push_process_card(shapes: &mut Vec<Shape>, proc: &FlowProcess, r: Rect, is_hot: bool) {
    let border = if is_hot { HOVER_BORDER } else { LINE_BORDER };
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 10.0,
        fill: Some(Brush::Solid(CARD_BG)),
        stroke: Some(Stroke::solid(border, if is_hot { 1.4 } else { 1.0 })),
        blend: BlendMode::Normal,
    });

    // Title + diagonal hatch badge (46x9 px on top-right, mimicking CSS repeating-linear-gradient).
    let hatch_x = r.x + r.w - 58.0;
    let hatch_y = r.y + 12.0;
    let show_hatch = hatch_x > r.x + 90.0;
    let title_max_w = if show_hatch {
        (hatch_x - (r.x + 12.0) - 8.0).max(40.0)
    } else {
        (r.w - 24.0).max(40.0)
    };
    shapes.push(Shape::Text {
        pos: Point::new(r.x + 12.0, r.y + 21.0),
        text: truncate_text_to_width(&proc.name, title_max_w, 12.0, FontWeight::SemiBold),
        size: 12.0,
        weight: FontWeight::SemiBold,
        color: TEXT_MAIN,
        align: TextAlign::Left,
    });

    if show_hatch {
        for i in 0..7 {
            let x = hatch_x + (i as f32) * 6.5;
            shapes.push(Shape::Line {
                from: Point::new(x + 3.0, hatch_y),
                to: Point::new(x, hatch_y + 9.0),
                color: proc.accent.with_alpha(0.85),
                width: 2.2,
                dash: DashKind::Solid,
                blend: BlendMode::Normal,
            });
        }
    }

    let sub_text = format!("{} · {}", proc.pid_label, proc.subtitle);
    shapes.push(Shape::Text {
        pos: Point::new(r.x + 12.0, r.y + 35.0),
        text: truncate_text_to_width(&sub_text, (r.w - 24.0).max(40.0), 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: TEXT_MUTED,
        align: TextAlign::Left,
    });

    // 3 meter rows inside the card.
    let meter_x = r.x + 12.0;
    let meter_w = (r.w - 24.0).max(40.0);
    let bar_w = 70.0_f32.min(meter_w * 0.36);
    let row_h = 18.0;
    let row_gap = 3.0;
    let start_y = r.y + 43.0;

    for (idx, m) in proc.meters.iter().take(3).enumerate() {
        let my = start_y + (idx as f32) * (row_h + row_gap);
        if my + row_h > r.y + r.h - 4.0 {
            break;
        }
        shapes.push(Shape::RoundRect {
            x: meter_x,
            y: my,
            w: meter_w,
            h: row_h,
            radius: 6.0,
            fill: Some(Brush::Solid(Color::rgba8(0, 0, 0, 0.22))),
            stroke: None,
            blend: BlendMode::Normal,
        });

        let baseline = my + 12.5;
        shapes.push(Shape::Text {
            pos: Point::new(meter_x + 7.0, baseline),
            text: m.count.to_string(),
            size: 11.0,
            weight: FontWeight::SemiBold,
            color: TEXT_MAIN,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(meter_x + 42.0, baseline),
            text: m.label.clone(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: TEXT_MUTED,
            align: TextAlign::Left,
        });

        // Track + filled progress bar on the right of each meter row.
        let bx = meter_x + meter_w - bar_w - 7.0;
        let by = my + (row_h - 3.0) * 0.5;
        shapes.push(Shape::RoundRect {
            x: bx,
            y: by,
            w: bar_w,
            h: 3.0,
            radius: 1.5,
            fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.12))),
            stroke: None,
            blend: BlendMode::Normal,
        });
        let frac = sanitize_f32(m.fill_ratio).clamp(0.0, 1.0);
        if frac > 0.0 {
            let fill_w = (bar_w * frac).max(3.0);
            shapes.push(Shape::RoundRect {
                x: bx,
                y: by,
                w: fill_w,
                h: 3.0,
                radius: 1.5,
                fill: Some(Brush::Solid(m.color)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
    }
}

fn push_dest_card(
    shapes: &mut Vec<Shape>,
    dst: &FlowDestination,
    r: Rect,
    is_hot: bool,
    effects: EffectsMode,
) {
    let is_sus = dst.severity == FlowSeverity::Sus;
    let is_un = dst.severity == FlowSeverity::Unusual;

    // Subtle red outer glow on suspicious destination cards (Full mode only).
    if is_sus && !effects.is_simple() {
        shapes.push(Shape::RoundRect {
            x: r.x - 1.5,
            y: r.y - 1.5,
            w: r.w + 3.0,
            h: r.h + 3.0,
            radius: 10.5,
            fill: None,
            stroke: Some(Stroke::glow(RED.with_alpha(0.30), 2.0)),
            blend: BlendMode::Normal,
        });
    }

    let border = if is_hot {
        HOVER_BORDER
    } else if is_sus {
        RED.with_alpha(0.55)
    } else {
        LINE_BORDER
    };

    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 9.0,
        fill: Some(Brush::Solid(CARD_BG)),
        stroke: Some(Stroke::solid(border, if is_hot { 1.4 } else { 1.0 })),
        blend: BlendMode::Normal,
    });

    // Left icon box (22x22) + simple vector symbol (warning dot/ring instead of emoji font dependency).
    let ico_x = r.x + 10.0;
    let ico_y = r.y + (r.h - 22.0) * 0.5;
    shapes.push(Shape::RoundRect {
        x: ico_x,
        y: ico_y,
        w: 22.0,
        h: 22.0,
        radius: 6.0,
        fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.06))),
        stroke: None,
        blend: BlendMode::Normal,
    });
    let ico_center = Point::new(ico_x + 11.0, ico_y + 11.0);
    let ico_col = if is_sus {
        RED
    } else if is_un {
        AMBER
    } else {
        BLUE
    };
    shapes.push(Shape::Circle {
        center: ico_center,
        radius: 5.0,
        fill: None,
        stroke: Some(Stroke::solid(ico_col, 1.2)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Circle {
        center: ico_center,
        radius: 2.0,
        fill: Some(Brush::Solid(ico_col)),
        stroke: None,
        blend: BlendMode::Normal,
    });

    // Right verdict/count pill.
    let pill_w = ((dst.badge.len() as f32) * 6.2 + 14.0).clamp(26.0, 62.0);
    let pill_h = 18.0_f32.min((r.h - 4.0).max(12.0));
    let pill_x = r.x + r.w - pill_w - 10.0;
    let pill_y = r.y + (r.h - pill_h) * 0.5;

    // Destination host + protocol/port subtitle (truncated to never collide with right pill,
    // and switching to compact baseline on short cards at 960x600 so text never spills out).
    let text_x = ico_x + 30.0;
    let text_max_w = (pill_x - text_x - 6.0).max(24.0);
    if r.h >= 36.0 {
        shapes.push(Shape::Text {
            pos: Point::new(text_x, r.y + 19.0),
            text: truncate_text_to_width(&dst.label, text_max_w, 11.5, FontWeight::SemiBold),
            size: 11.5,
            weight: FontWeight::SemiBold,
            color: TEXT_MAIN,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(text_x, r.y + 33.0),
            text: truncate_text_to_width(&dst.subtitle, text_max_w, 9.5, FontWeight::Normal),
            size: 9.5,
            weight: FontWeight::Normal,
            color: TEXT_MUTED,
            align: TextAlign::Left,
        });
    } else {
        shapes.push(Shape::Text {
            pos: Point::new(text_x, r.y + r.h * 0.5 + 4.0),
            text: truncate_text_to_width(&dst.label, text_max_w, 11.0, FontWeight::SemiBold),
            size: 11.0,
            weight: FontWeight::SemiBold,
            color: TEXT_MAIN,
            align: TextAlign::Left,
        });
    }

    let (pill_border, pill_text_col) = if is_sus {
        (RED.with_alpha(0.5), RED)
    } else if is_un {
        (AMBER.with_alpha(0.45), AMBER)
    } else {
        (LINE_BORDER, TEXT_MAIN)
    };
    shapes.push(Shape::RoundRect {
        x: pill_x,
        y: pill_y,
        w: pill_w,
        h: pill_h,
        radius: pill_h * 0.5,
        fill: Some(Brush::Solid(Color::rgba8(0, 0, 0, 0.35))),
        stroke: Some(Stroke::solid(pill_border, 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(pill_x + pill_w * 0.5, pill_y + pill_h * 0.5 + 3.5),
        text: dst.badge.clone(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: pill_text_col,
        align: TextAlign::Center,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::all_shapes_finite;

    fn sample_flow_data() -> FlowData {
        FlowData {
            processes: vec![
                FlowProcess::from_counts(1, "updater_x.exe", "PID 9120", "unsigned · %TEMP%", 1, 0, 0),
                FlowProcess::from_counts(2, "firefox.exe", "PID 5120", "Mozilla Corporation", 0, 0, 31),
            ],
            destinations: vec![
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
                    label: "www.example.com".into(),
                    subtitle: "TCP 443".into(),
                    badge: "18".into(),
                    severity: FlowSeverity::Normal,
                    from_processes: vec![1],
                },
            ],
        }
    }

    #[test]
    fn emits_card_rects_and_expected_link_curve_counts() {
        let data = sample_flow_data();
        let out = layout_flow(&data, (820.0, 600.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert_eq!(out.process_hits.len(), 2);
        assert_eq!(out.dest_hits.len(), 2);

        // 1 curve for SUS destination + 4 curves for Normal destination = 5 paths.
        let link_paths = out
            .shapes
            .iter()
            .filter(|s| matches!(s, Shape::Path { .. }))
            .count();
        assert_eq!(link_paths, 5);
    }

    #[test]
    fn hover_inside_cards_identifies_process_or_destination() {
        let data = sample_flow_data();
        let base = layout_flow(&data, (820.0, 600.0), None);

        let p_center = base.process_hits[0].1.center();
        let hovered_proc = layout_flow(&data, (820.0, 600.0), Some(p_center));
        assert_eq!(hovered_proc.hovered, Some(FlowHover::Process(1)));
        assert!(all_shapes_finite(&hovered_proc.shapes));

        let d_center = base.dest_hits[1].1.center();
        let hovered_dst = layout_flow(&data, (820.0, 600.0), Some(d_center));
        assert_eq!(hovered_dst.hovered, Some(FlowHover::Destination(11)));
        assert!(all_shapes_finite(&hovered_dst.shapes));
    }

    #[test]
    fn empty_data_and_tiny_sizes_do_not_panic() {
        let empty = FlowData::default();
        let out = layout_flow(&empty, (820.0, 600.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert_eq!(out.shapes.len(), 2, "empty flow should emit only column headers");

        for sz in [(0.0, 0.0), (50.0, 40.0), (-20.0, 300.0)] {
            let tiny = layout_flow(&sample_flow_data(), sz, Some(Point::new(10.0, 10.0)));
            assert!(all_shapes_finite(&tiny.shapes));
            assert!(tiny.shapes.is_empty());
        }
    }
}
