//! Overview bottom chart: "Events per second" glow bundles (Version B).
//!
//! Ported from `design/mockup/index.html` (lines 375–444) and `examples/d2d_proto.rs`.
//! Only the 3 busiest event types (UDP, TCP connect, WFP 5156) fan into additive glow
//! bundles across each second's `[min..max]` 100 ms bucket spread; the quieter types
//! stay single thin lines so the lower range never tangles.

use crate::config::LanguageSetting;
use crate::stats::{EventKind, EventRateSnapshot};
use crate::strings::{StrKey, t, tf1};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::sanitize_f32;
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, Point, Rect, Shape, Stroke,
    TextAlign, catmull_rom_to_path,
};

/// One second of rate statistics for a single event type (derived from 10 × 100 ms buckets).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct EventRatePoint {
    pub avg: f32,
    pub min: f32,
    pub max: f32,
}

/// One event-type time series (oldest → newest, typically 60 seconds).
#[derive(Debug, Clone, PartialEq)]
pub struct EventSeries {
    pub name: String,
    pub color: Color,
    /// Number of logical process lanes for a glow bundle (`0` = single thin line).
    pub bundle_procs: usize,
    pub points: Vec<EventRatePoint>,
}

/// Marker displayed along the top of the chart (process burst or events-lost spike).
#[derive(Debug, Clone, PartialEq)]
pub struct ChartMark {
    pub sec_index: usize,
    pub label: String,
    pub color: Color,
}

/// Plain-Rust input for [`layout_events`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct EventsData {
    pub series: Vec<EventSeries>,
    /// ETW events lost per second (oldest → newest, up to 60 entries).
    pub lost_per_sec: Vec<u32>,
    pub marks: Vec<ChartMark>,
    /// Optional header title (e.g. `"EVENTS PER SECOND"`). Leave `None` if drawn by the outer panel.
    pub title: Option<String>,
    /// Optional right-aligned caption in the header row.
    pub status_text: Option<String>,
}

/// Visual configuration for each [`EventKind`] (Version B: 3 glow bundles + 4 thin lines).
#[derive(Debug, Clone, Copy)]
pub struct SeriesSpec {
    pub kind: EventKind,
    pub name: &'static str,
    pub rgb: (u8, u8, u8),
    pub bundle_procs: usize,
}

/// Series order & palette matching `design/mockup/index.html` plus `WFP 5157`.
pub const SERIES_SPECS: [SeriesSpec; EventKind::COUNT] = [
    SeriesSpec {
        kind: EventKind::Udp,
        name: "UDP send/recv",
        rgb: (92, 200, 255),
        bundle_procs: 6,
    },
    SeriesSpec {
        kind: EventKind::TcpConnect,
        name: "TCP connect",
        rgb: (127, 211, 255),
        bundle_procs: 5,
    },
    SeriesSpec {
        kind: EventKind::Wfp5156,
        name: "WFP 5156",
        rgb: (61, 155, 224),
        bundle_procs: 4,
    },
    SeriesSpec {
        kind: EventKind::Dns,
        name: "DNS query",
        rgb: (169, 227, 255),
        bundle_procs: 0,
    },
    SeriesSpec {
        kind: EventKind::TcpAccept,
        name: "TCP accept",
        rgb: (47, 127, 214),
        bundle_procs: 0,
    },
    SeriesSpec {
        kind: EventKind::Wfp5157,
        name: "WFP 5157",
        rgb: (88, 146, 202),
        bundle_procs: 0,
    },
    SeriesSpec {
        kind: EventKind::ProcessStart,
        name: "Process start",
        rgb: (111, 182, 232),
        bundle_procs: 0,
    },
];

impl EventsData {
    /// Convert a backend [`EventRateSnapshot`] into plain chart data using Version B defaults.
    pub fn from_snapshot(snapshot: &EventRateSnapshot, marks: Vec<ChartMark>) -> Self {
        Self::from_snapshot_lang(snapshot, marks, LanguageSetting::En)
    }

    /// Localized variant of [`Self::from_snapshot`].
    pub fn from_snapshot_lang(
        snapshot: &EventRateSnapshot,
        marks: Vec<ChartMark>,
        lang: LanguageSetting,
    ) -> Self {
        let series = SERIES_SPECS
            .iter()
            .map(|spec| {
                let (r, g, b) = spec.rgb;
                let points = snapshot
                    .by_kind
                    .get(&spec.kind)
                    .map(|rows| {
                        rows.iter()
                            .map(|row| EventRatePoint {
                                avg: row.avg_per_sec as f32,
                                min: row.min_per_sec as f32,
                                max: row.max_per_sec as f32,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let name = match spec.kind {
                    EventKind::Udp => t(lang, StrKey::SeriesUdp),
                    EventKind::TcpConnect => t(lang, StrKey::SeriesTcpConnect),
                    EventKind::Wfp5156 => t(lang, StrKey::SeriesWfp5156),
                    EventKind::Dns => t(lang, StrKey::SeriesDns),
                    EventKind::TcpAccept => t(lang, StrKey::SeriesTcpAccept),
                    EventKind::Wfp5157 => t(lang, StrKey::SeriesWfp5157),
                    EventKind::ProcessStart => t(lang, StrKey::SeriesProcessStart),
                };
                EventSeries {
                    name: name.to_string(),
                    color: Color::rgb8(r, g, b),
                    bundle_procs: spec.bundle_procs,
                    points,
                }
            })
            .collect();

        Self {
            series,
            lost_per_sec: snapshot.lost_per_sec.clone(),
            marks,
            title: None,
            status_text: None,
        }
    }
}

/// Readout data for the hover tooltip when the pointer is over the plot area.
#[derive(Debug, Clone, PartialEq)]
pub struct EventsHoverInfo {
    pub sec_index: usize,
    pub seconds_ago: usize,
    pub cursor_x: f32,
    pub values: Vec<(String, f32)>,
    pub lost: u32,
}

/// Output of [`layout_events`]: portable shapes + hit-test geometry and hover readout.
#[derive(Debug, Clone, PartialEq)]
pub struct EventsLayout {
    pub shapes: Vec<Shape>,
    pub plot_rect: Rect,
    pub hovered: Option<EventsHoverInfo>,
}

const MUTED_TEXT: Color = Color::rgb8(138, 154, 171); // #8a9aab
const BRIGHT_TEXT: Color = Color::rgb8(223, 232, 241); // #dfe8f1
const MARK_TEXT: Color = Color::rgb8(201, 214, 226); // #c9d6e2
const GRID_COLOR: Color = Color::rgba8(160, 190, 220, 0.09);
const LOST_RED: Color = Color::rgb8(255, 77, 61);

/// Internal geometry derived from canvas dimensions.
struct ChartFrame {
    w: f32,
    pad_x: f32,
    header_h: f32,
    x0: f32,
    x1: f32,
    y0: f32,
    y1: f32,
    show_legend: bool,
    max_rate: f32,
    sec_count: usize,
}

impl ChartFrame {
    fn ex(&self, sec: usize) -> f32 {
        let denom = (self.sec_count.saturating_sub(1)).max(1) as f32;
        let clamped = sec.min(self.sec_count.saturating_sub(1)) as f32;
        self.x0 + (clamped / denom) * (self.x1 - self.x0)
    }

    fn ey(&self, val: f32) -> f32 {
        let clamped = sanitize_f32(val).clamp(0.0, self.max_rate);
        self.y1 - (clamped / self.max_rate) * (self.y1 - self.y0)
    }

    fn plot_rect(&self) -> Rect {
        Rect::new(self.x0, self.y0, self.x1 - self.x0, self.y1 - self.y0)
    }
}

/// Compute shapes and hover readout for the "Events per second" glow-bundle chart.
pub fn layout_events(data: &EventsData, size: (f32, f32), hover: Option<Point>) -> EventsLayout {
    layout_events_with_effects(data, size, hover, EffectsMode::Full)
}

/// Same as [`layout_events`], applying [`EffectsMode`] (fewer fibres, no glow halo, no additive blend in `Simple`).
pub fn layout_events_with_effects(
    data: &EventsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
) -> EventsLayout {
    layout_events_with_options(data, size, hover, effects, LanguageSetting::En)
}

/// Full-options variant of [`layout_events`] taking [`EffectsMode`] and [`LanguageSetting`].
pub fn layout_events_with_options(
    data: &EventsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> EventsLayout {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    if w < 24.0 || h < 24.0 {
        return EventsLayout {
            shapes: Vec::new(),
            plot_rect: Rect::new(0.0, 0.0, 0.0, 0.0),
            hovered: None,
        };
    }

    let Some(frame) = compute_frame(data, w, h) else {
        return EventsLayout {
            shapes: Vec::new(),
            plot_rect: Rect::new(0.0, 0.0, 0.0, 0.0),
            hovered: None,
        };
    };

    let mut shapes = Vec::with_capacity(220);

    push_header(&mut shapes, data, &frame, lang);
    push_axes(&mut shapes, &frame, lang);
    push_lost_bands(&mut shapes, &data.lost_per_sec, &frame);
    push_series(&mut shapes, &data.series, &frame, effects);
    push_marks(&mut shapes, &data.marks, &frame);
    if frame.show_legend {
        push_legend(&mut shapes, &data.series, &frame);
    }

    let hovered = compute_hover(data, &frame, hover);
    if let Some(info) = &hovered {
        shapes.push(Shape::Line {
            from: Point::new(info.cursor_x, frame.y0),
            to: Point::new(info.cursor_x, frame.y1),
            color: Color::rgba8(160, 190, 220, 0.35),
            width: 1.0,
            dash: DashKind::Mark,
            blend: BlendMode::Normal,
        });
    }

    EventsLayout {
        shapes,
        plot_rect: frame.plot_rect(),
        hovered,
    }
}

fn compute_frame(data: &EventsData, w: f32, h: f32) -> Option<ChartFrame> {
    let has_header = data.title.is_some() || data.status_text.is_some();
    let pad_x = if w >= 360.0 { 16.0 } else { 8.0 };
    let header_h = if has_header { 26.0 } else { 4.0 };
    let show_legend = w >= 340.0 && !data.series.is_empty();
    let legend_w = if show_legend {
        172.0_f32.min(w * 0.28)
    } else {
        0.0
    };

    let x0 = pad_x + 26.0;
    let right_gutter = if show_legend { legend_w + 14.0 } else { 8.0 };
    let x1 = w - pad_x - right_gutter;
    let marks_space = if data.marks.is_empty() { 14.0 } else { 32.0 };
    let y0 = header_h + marks_space;
    let y1 = h - 20.0;

    if x1 - x0 < 12.0 || y1 - y0 < 12.0 {
        return None;
    }

    let peak_observed = data
        .series
        .iter()
        .flat_map(|s| s.points.iter())
        .map(|p| sanitize_f32(p.avg))
        .fold(0.0_f32, f32::max);
    let max_rate = if peak_observed <= 60.0 {
        60.0
    } else {
        ((peak_observed / 20.0).ceil() * 20.0).max(60.0)
    };

    let sec_count = data
        .series
        .iter()
        .map(|s| s.points.len())
        .chain(std::iter::once(data.lost_per_sec.len()))
        .max()
        .unwrap_or(0)
        .max(60);

    Some(ChartFrame {
        w,
        pad_x,
        header_h,
        x0,
        x1,
        y0,
        y1,
        show_legend,
        max_rate,
        sec_count,
    })
}

fn push_header(
    shapes: &mut Vec<Shape>,
    data: &EventsData,
    f: &ChartFrame,
    lang: LanguageSetting,
) {
    if let Some(title) = &data.title {
        shapes.push(Shape::Text {
            pos: Point::new(f.pad_x, 18.0),
            text: title.clone(),
            size: 10.0,
            weight: FontWeight::SemiBold,
            color: MUTED_TEXT,
            align: TextAlign::Left,
        });
    }
    if let Some(status) = &data.status_text {
        let total_lost: u32 = data.lost_per_sec.iter().copied().sum();
        let right = f.w - f.pad_x;
        shapes.push(Shape::Text {
            pos: Point::new(right, 18.0),
            text: status.clone(),
            size: 10.0,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Right,
        });
        if f.w >= 540.0 {
            shapes.push(Shape::Text {
                pos: Point::new(right - 260.0, 18.0),
                text: tf1(lang, StrKey::ChartEventsLostHeader, total_lost),
                size: 10.0,
                weight: FontWeight::Normal,
                color: if total_lost > 0 {
                    Color::rgb8(255, 102, 88)
                } else {
                    MUTED_TEXT
                },
                align: TextAlign::Right,
            });
        }
    }
}

fn push_axes(shapes: &mut Vec<Shape>, f: &ChartFrame, lang: LanguageSetting) {
    // Horizontal dashed Y-grid lines + labels.
    let step = (f.max_rate / 3.0).round().max(20.0);
    let mut tick = 0.0_f32;
    while tick <= f.max_rate + 0.01 {
        let y = f.ey(tick);
        shapes.push(Shape::Line {
            from: Point::new(f.x0, y),
            to: Point::new(f.x1, y),
            color: GRID_COLOR,
            width: 1.0,
            dash: DashKind::Grid,
            blend: BlendMode::Normal,
        });
        shapes.push(Shape::Text {
            pos: Point::new(f.x0 - 6.0, y + 3.0),
            text: format!("{}", tick.round() as u32),
            size: 9.0,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Right,
        });
        tick += step;
    }

    // X-axis time labels (-59s, -44s, -29s, -14s, now).
    let last = f.sec_count.saturating_sub(1);
    let ticks = [0usize, last / 4, last / 2, (last * 3) / 4, last];
    for &sec in &ticks {
        let x = f.ex(sec);
        let label = if sec == last {
            t(lang, StrKey::ChartNow).to_string()
        } else {
            format!("-{}s", last - sec)
        };
        shapes.push(Shape::Text {
            pos: Point::new(x, f.y1 + 14.0),
            text: label,
            size: 9.0,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Center,
        });
    }
}

fn push_lost_bands(shapes: &mut Vec<Shape>, lost_per_sec: &[u32], f: &ChartFrame) {
    for (sec, &count) in lost_per_sec.iter().enumerate() {
        if count == 0 || sec >= f.sec_count {
            continue;
        }
        let x = f.ex(sec);
        shapes.push(Shape::Rect {
            x: x - 6.0,
            y: f.y0,
            w: 12.0,
            h: f.y1 - f.y0,
            fill: Some(Brush::Solid(LOST_RED.with_alpha(0.16))),
            stroke: None,
            blend: BlendMode::Normal,
        });
        shapes.push(Shape::Line {
            from: Point::new(x, f.y0),
            to: Point::new(x, f.y1),
            color: LOST_RED.with_alpha(0.72),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });
    }
}

fn push_series(
    shapes: &mut Vec<Shape>,
    series: &[EventSeries],
    f: &ChartFrame,
    effects: EffectsMode,
) {
    let simple = effects.is_simple();
    let blend = if simple {
        BlendMode::Normal
    } else {
        BlendMode::Additive
    };

    // Draw thin lines first, then glow bundles on top (matters if a backend falls back to Normal).
    let order = series
        .iter()
        .enumerate()
        .filter(|(_, s)| s.bundle_procs == 0)
        .chain(
            series
                .iter()
                .enumerate()
                .filter(|(_, s)| s.bundle_procs > 0),
        );

    for (spec_idx, s) in order {
        if s.points.len() < 2 {
            continue;
        }
        let is_bundle = s.bundle_procs > 0;

        if is_bundle {
            // In Simple mode draw just 2 light spread lines instead of 16..24 additive fibres.
            let fiber_count = if simple { 2 } else { s.bundle_procs * 4 };
            let denom = (fiber_count - 1).max(1) as f32;
            for p in 0..fiber_count {
                let lane = p as f32 / denom - 0.5;
                let phase = p as f32 * 0.9 + spec_idx as f32;
                let pts: Vec<Point> = s
                    .points
                    .iter()
                    .enumerate()
                    .map(|(sec, d)| {
                        let avg = sanitize_f32(d.avg).max(0.0);
                        let min_v = sanitize_f32(d.min).max(0.0);
                        let max_v = sanitize_f32(d.max).max(min_v);
                        let raw_half = (max_v - min_v) * 0.5;
                        let half_span = raw_half.clamp(1.0 + avg * 0.14, 2.0 + avg * 0.34);
                        let wave = (sec as f32 / 4.0 + phase).sin() * 0.35;
                        let val = avg + (lane * 2.0 + wave) * half_span;
                        Point::new(f.ex(sec), f.ey(val))
                    })
                    .collect();

                if let Some((start, segments)) = catmull_rom_to_path(&pts, f.y0, f.y1) {
                    let alpha = if simple {
                        0.22
                    } else {
                        0.075 + if p % 4 == 0 { 0.06 } else { 0.0 }
                    };
                    shapes.push(Shape::Path {
                        start,
                        segments,
                        closed: false,
                        fill: None,
                        stroke: Some(Stroke::solid(s.color.with_alpha(alpha), 0.85)),
                        blend,
                    });
                }
            }
        }

        // Crisp average curve on top of the bundle (or sole thin curve for quiet types).
        let avg_pts: Vec<Point> = s
            .points
            .iter()
            .enumerate()
            .map(|(sec, d)| Point::new(f.ex(sec), f.ey(d.avg)))
            .collect();

        if let Some((start, segments)) = catmull_rom_to_path(&avg_pts, f.y0, f.y1) {
            let alpha = if simple {
                if is_bundle { 0.86 } else { 0.55 }
            } else if is_bundle {
                0.68
            } else {
                0.36
            };
            let stroke = Stroke {
                brush: Brush::Solid(s.color.with_alpha(alpha)),
                width: if is_bundle { 1.35 } else { 0.95 },
                dash: DashKind::Solid,
                glow_halo: is_bundle && !simple,
            };
            shapes.push(Shape::Path {
                start,
                segments,
                closed: false,
                fill: None,
                stroke: Some(stroke),
                blend,
            });
        }

        // Radial peak flare when the series spikes to >= 20/s (Full mode only).
        if !simple {
            if let Some((peak_sec, peak_row)) = s
                .points
                .iter()
                .enumerate()
                .max_by(|a, b| sanitize_f32(a.1.avg).total_cmp(&sanitize_f32(b.1.avg)))
            {
                let peak_avg = sanitize_f32(peak_row.avg);
                if peak_avg >= 20.0 {
                    let center = Point::new(f.ex(peak_sec), f.ey(peak_avg));
                    let radius = 24.0;
                    shapes.push(Shape::Circle {
                        center,
                        radius,
                        fill: Some(Brush::RadialGradient {
                            center,
                            radius,
                            stops: vec![
                                GradientStop::new(0.0, Color::rgba8(220, 245, 255, 0.48)),
                                GradientStop::new(0.45, Color::rgba8(92, 200, 255, 0.16)),
                                GradientStop::new(1.0, Color::rgba8(92, 200, 255, 0.0)),
                            ],
                        }),
                        stroke: None,
                        blend: BlendMode::Additive,
                    });
                }
            }
        }
    }
}

fn push_marks(shapes: &mut Vec<Shape>, marks: &[ChartMark], f: &ChartFrame) {
    for (i, mark) in marks.iter().enumerate() {
        if mark.sec_index >= f.sec_count {
            continue;
        }
        let x = f.ex(mark.sec_index);
        let y = f.header_h + 11.0 + (i % 2) as f32 * 13.0;

        // Nested marker square (outer stroke + inner solid dot), mockup line 430.
        shapes.push(Shape::Rect {
            x: x - 4.0,
            y: y - 4.0,
            w: 8.0,
            h: 8.0,
            fill: None,
            stroke: Some(Stroke::solid(mark.color, 1.1)),
            blend: BlendMode::Normal,
        });
        shapes.push(Shape::Rect {
            x: x - 2.0,
            y: y - 2.0,
            w: 4.0,
            h: 4.0,
            fill: Some(Brush::Solid(mark.color)),
            stroke: None,
            blend: BlendMode::Normal,
        });

        let near_right = x + 115.0 > f.x1;
        let (tx, align) = if near_right {
            (x - 8.0, TextAlign::Right)
        } else {
            (x + 8.0, TextAlign::Left)
        };
        shapes.push(Shape::Text {
            pos: Point::new(tx, y + 3.5),
            text: mark.label.clone(),
            size: 10.0,
            weight: FontWeight::Normal,
            color: MARK_TEXT,
            align,
        });

        shapes.push(Shape::Line {
            from: Point::new(x, y + 5.0),
            to: Point::new(x, f.y1),
            color: Color::rgba8(160, 190, 220, 0.22),
            width: 1.0,
            dash: DashKind::Mark,
            blend: BlendMode::Normal,
        });
    }
}

fn push_legend(shapes: &mut Vec<Shape>, series: &[EventSeries], f: &ChartFrame) {
    let legend_x = f.x1 + 18.0;
    let right = f.w - f.pad_x;
    let row_step = ((f.y1 - f.y0 - 4.0) / (series.len().max(1) as f32)).clamp(15.0, 22.0);

    for (k, s) in series.iter().enumerate() {
        let baseline_y = f.y0 + 10.0 + (k as f32) * row_step;
        let is_bundle = s.bundle_procs > 0;
        let current_val = s
            .points
            .last()
            .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
            .unwrap_or(0);

        shapes.push(Shape::Line {
            from: Point::new(legend_x, baseline_y - 3.5),
            to: Point::new(legend_x + 10.0, baseline_y - 3.5),
            color: s.color.with_alpha(if is_bundle { 0.95 } else { 0.55 }),
            width: if is_bundle { 2.2 } else { 1.1 },
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        shapes.push(Shape::Text {
            pos: Point::new(legend_x + 15.0, baseline_y),
            text: s.name.clone(),
            size: 10.0,
            weight: FontWeight::Normal,
            color: s.color.with_alpha(if is_bundle { 1.0 } else { 0.80 }),
            align: TextAlign::Left,
        });

        shapes.push(Shape::Text {
            pos: Point::new(right, baseline_y),
            text: format!("{current_val}/s"),
            size: 10.0,
            weight: FontWeight::Normal,
            color: BRIGHT_TEXT,
            align: TextAlign::Right,
        });
    }
}

fn compute_hover(
    data: &EventsData,
    f: &ChartFrame,
    hover: Option<Point>,
) -> Option<EventsHoverInfo> {
    let p = hover?;
    if !p.is_finite() || !f.plot_rect().contains(p) {
        return None;
    }
    let last = f.sec_count.saturating_sub(1);
    let frac = ((p.x - f.x0) / (f.x1 - f.x0)).clamp(0.0, 1.0);
    let sec_index = (frac * last as f32).round() as usize;
    let values = data
        .series
        .iter()
        .map(|s| {
            let v = s
                .points
                .get(sec_index)
                .map(|pt| sanitize_f32(pt.avg))
                .unwrap_or(0.0);
            (s.name.clone(), v)
        })
        .collect();
    let lost = data.lost_per_sec.get(sec_index).copied().unwrap_or(0);

    Some(EventsHoverInfo {
        sec_index,
        seconds_ago: last.saturating_sub(sec_index),
        cursor_x: f.ex(sec_index),
        values,
        lost,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::all_shapes_finite;

    fn sample_events_data() -> EventsData {
        let make_pts = |base: f32, burst_at: usize, burst_h: f32| -> Vec<EventRatePoint> {
            (0..60)
                .map(|s| {
                    let dist = s as f32 - burst_at as f32;
                    let avg = base + burst_h * (-dist * dist / 3.0).exp();
                    let spread = 1.0 + avg * 0.25;
                    EventRatePoint {
                        avg,
                        min: (avg - spread).max(0.0),
                        max: avg + spread,
                    }
                })
                .collect()
        };

        let mut lost = vec![0u32; 60];
        lost[47] = 12;

        EventsData {
            series: vec![
                EventSeries {
                    name: "UDP send/recv".into(),
                    color: Color::rgb8(92, 200, 255),
                    bundle_procs: 6,
                    points: make_pts(14.0, 40, 34.0),
                },
                EventSeries {
                    name: "TCP connect".into(),
                    color: Color::rgb8(127, 211, 255),
                    bundle_procs: 5,
                    points: make_pts(8.0, 18, 22.0),
                },
                EventSeries {
                    name: "WFP 5156".into(),
                    color: Color::rgb8(61, 155, 224),
                    bundle_procs: 4,
                    points: make_pts(10.0, 18, 14.0),
                },
                EventSeries {
                    name: "DNS query".into(),
                    color: Color::rgb8(169, 227, 255),
                    bundle_procs: 0,
                    points: make_pts(4.0, 18, 12.0),
                },
            ],
            lost_per_sec: lost,
            marks: vec![ChartMark {
                sec_index: 47,
                label: "12 events lost".into(),
                color: LOST_RED,
            }],
            title: None,
            status_text: None,
        }
    }

    #[test]
    fn version_b_fiber_and_halo_counts() {
        let data = sample_events_data();
        let out = layout_events(&data, (900.0, 260.0), None);
        assert!(all_shapes_finite(&out.shapes));

        let path_count = out
            .shapes
            .iter()
            .filter(|s| matches!(s, Shape::Path { .. }))
            .count();
        // 3 bundles: (6 + 5 + 4) * 4 = 60 fibers + 4 avg curves = 64 paths
        assert_eq!(path_count, 60 + 4);

        let halo_count = out
            .shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Path {
                        stroke: Some(Stroke {
                            glow_halo: true,
                            ..
                        }),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(halo_count, 3);
    }

    #[test]
    fn hover_returns_hovered_second_and_values() {
        let data = sample_events_data();
        let base = layout_events(&data, (780.0, 160.0), None);
        // Aim at right edge of plot (sec 59 = "now")
        let p = Point::new(
            base.plot_rect.x + base.plot_rect.w - 0.5,
            base.plot_rect.y + 20.0,
        );
        let out = layout_events(&data, (780.0, 160.0), Some(p));
        let info = out.hovered.expect("hover inside plot should match");
        assert_eq!(info.sec_index, 59);
        assert_eq!(info.seconds_ago, 0);
        assert_eq!(info.values.len(), 4);
        assert!(all_shapes_finite(&out.shapes));
    }

    #[test]
    fn empty_data_and_tiny_sizes_do_not_panic() {
        let empty = EventsData::default();
        let out = layout_events(&empty, (780.0, 160.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert!(out.shapes.len() < 30, "empty data should emit only axes");

        for sz in [(0.0, 0.0), (1.0, 1.0), (40.0, 20.0), (-10.0, 100.0)] {
            let tiny = layout_events(&sample_events_data(), sz, Some(Point::new(5.0, 5.0)));
            assert!(all_shapes_finite(&tiny.shapes));
        }
    }
}
