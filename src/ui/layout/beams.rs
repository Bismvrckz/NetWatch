//! Overview right panel: "Connection activity · 60 min" alert beams + process ribbon.
//!
//! Ported from `design/mockup/index.html` (`#act` canvas, lines 250–372):
//! - Top ribbon: one glowing strand per process (height = bytes/min over 60 min).
//! - Left risk ruler: 0 (top) to 100 (bottom).
//! - Alert beams: leave the matching process strand at the alert's minute, fan out with
//!   `round(10 + min(conns, 40) * 1.3)` curved fibres, and converge onto `(x, risk_y(score))`
//!   with a glowing tip and 3-line label.
//! - Hover: hovering a beam highlights it, dims other beams, and fills `hover_card` data;
//!   hovering the top ribbon highlights the nearest process strand.

use crate::config::LanguageSetting;
use crate::strings::{StrKey, t};
use crate::ui::anim::lerp_color;
use crate::ui::effects::EffectsMode;
use crate::ui::layout::{Lcg, sanitize_f32};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, PathSegment, Point, Rect, Shape,
    Stroke, TextAlign, catmull_rom_to_path,
};
use crate::ui::tabs::measure_text_w;

/// Horizontal hit-test radius around a beam's vertical axis (in DIP).
/// Narrow enough to disambiguate clustered alerts, wide enough for effortless hovering.
pub const BEAM_HIT_RADIUS_X: f32 = 14.0;

/// Alert category determining beam color and hover card title.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeamVerdict {
    Sus,
    Unusual,
    New,
}

impl BeamVerdict {
    pub fn color(self) -> Color {
        match self {
            BeamVerdict::Sus => Color::rgb8(255, 77, 61),
            BeamVerdict::Unusual => Color::rgb8(255, 181, 71),
            BeamVerdict::New => Color::rgb8(127, 211, 255),
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            BeamVerdict::Sus => "SUS",
            BeamVerdict::Unusual => "UNUSUAL",
            BeamVerdict::New => "NEW",
        }
    }

    pub fn card_title(self) -> &'static str {
        self.card_title_lang(LanguageSetting::En)
    }

    pub fn card_title_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            BeamVerdict::Sus => t(lang, StrKey::BeamTitleSus),
            BeamVerdict::Unusual => t(lang, StrKey::BeamTitleUnusual),
            BeamVerdict::New => t(lang, StrKey::BeamTitleNew),
        }
    }
}

/// One process strand in the top 60-minute ribbon.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessStrand {
    pub process: String,
    /// Bytes transferred per minute (sent + recv), oldest → newest (typically 60 slots).
    pub bytes_per_min: Vec<u64>,
    /// True if this process triggered an alert in the window (drawn brighter when idle).
    pub has_alert: bool,
}

/// One alert beam descending from the ribbon to its risk score.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertBeam {
    /// Stable identifier used to seed fibre wobble so beams never flicker between frames.
    pub id: u64,
    /// Position along the 60-minute window (`0.0` = `-60m`, `60.0` = `now`).
    pub minute: f32,
    pub verdict: BeamVerdict,
    /// Display name, e.g. `"updater_x.exe"` or `"svchost.exe · RemoteRegistry"`.
    pub process: String,
    pub conns: u32,
    /// Risk score `0..=100` mapped directly onto the left risk ruler.
    pub risk: u8,
    pub dest: String,
    pub port: u16,
    pub time_label: String,
    pub inbound: bool,
    /// Extra key-value rows shown in the hover card (e.g. `("Signer", "none")`).
    pub details: Vec<(String, String)>,
}

/// Plain-Rust input for [`layout_beams`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BeamsData {
    pub strands: Vec<ProcessStrand>,
    pub alerts: Vec<AlertBeam>,
}

/// Hit-test geometry recorded for each beam (useful for debugging and unit tests).
#[derive(Debug, Clone, PartialEq)]
pub struct BeamHit {
    pub id: u64,
    pub axis_x: f32,
    pub start_y: f32,
    pub end_y: f32,
    pub rect: Rect,
    pub fibre_count: usize,
}

/// Data needed to draw or populate the floating alert card when hovering a beam.
#[derive(Debug, Clone, PartialEq)]
pub struct BeamHoverCard {
    pub alert_id: u64,
    pub verdict: BeamVerdict,
    pub title: String,
    pub subtitle: String,
    pub endpoint_label: String,
    pub endpoint_value: String,
    pub rows: Vec<(String, String)>,
    pub risk: u8,
    pub high_risk: bool,
    pub card_rect: Rect,
}

/// Tooltip data when hovering one of the process strands in the top ribbon.
#[derive(Debug, Clone, PartialEq)]
pub struct StrandHoverInfo {
    pub process: String,
    pub kb_per_min: u64,
    pub minutes_ago: u32,
    pub anchor: Point,
}

/// Output of [`layout_beams`]: portable shapes + hit-test info and hover payloads.
#[derive(Debug, Clone, PartialEq)]
pub struct BeamsLayout {
    pub shapes: Vec<Shape>,
    pub ruler_top_y: f32,
    pub ruler_bottom_y: f32,
    pub beam_hits: Vec<BeamHit>,
    pub hovered_beam: Option<u64>,
    pub hover_card: Option<BeamHoverCard>,
    pub hovered_strand: Option<StrandHoverInfo>,
    /// Index of the highlighted process strand in the top ribbon (either directly hovered in
    /// the ribbon OR matched as the source process of the currently hovered/selected beam).
    pub highlighted_strand_idx: Option<usize>,
}

const MUTED_TEXT: Color = Color::rgb8(138, 154, 171); // #8a9aab
const BRIGHT_TEXT: Color = Color::rgb8(232, 238, 244); // #e8eef4
const TIME_BLUE: Color = Color::rgb8(92, 200, 255); // #5cc8ff
const RIBBON_BLUE: Color = Color::rgb8(127, 211, 255);

/// Fibre count formula from the mockup: `round(10 + min(conns, 40) * 1.3)`.
/// Capping `conns` at 40 keeps huge bursts visually readable without saturating GPU fill.
pub fn beam_fibre_count(conns: u32) -> usize {
    beam_fibre_count_for_mode(conns, EffectsMode::Full)
}

/// Fibre count adjusted for [`EffectsMode`]: `Simple` uses far fewer fibres (3..=6) to keep
/// software rasterization (WARP) and Remote Desktop frames crisp and fast.
pub fn beam_fibre_count_for_mode(conns: u32, effects: EffectsMode) -> usize {
    if effects.is_simple() {
        let extra = (conns.min(30) / 10) as usize;
        3 + extra
    } else {
        let capped = conns.min(40) as f32;
        (10.0 + capped * 1.3).round() as usize
    }
}

/// Internal geometry matching `design/mockup/index.html` line 261 when `size = (526, 756)`.
struct BeamsFrame {
    w: f32,
    h: f32,
    x0: f32,
    x1: f32,
    ry: f32,
    rt: f32,
    rb: f32,
    ribbon_top: f32,
    ribbon_base: f32,
    max_bytes: f32,
}

impl BeamsFrame {
    fn new(data: &BeamsData, w: f32, h: f32) -> Option<Self> {
        if w < 80.0 || h < 120.0 {
            return None;
        }
        let x0 = 64.0_f32.min(w * 0.22);
        let x1 = w - 70.0_f32.min(w * 0.18);
        let ry = 120.0_f32.min(h * 0.25);
        let rt = ry + 40.0_f32.min(h * 0.08);
        let rb = h - 30.0;

        if x1 - x0 < 16.0 || rb - rt < 16.0 {
            return None;
        }

        let max_bytes = data
            .strands
            .iter()
            .flat_map(|s| s.bytes_per_min.iter().copied())
            .max()
            .unwrap_or(0)
            .max(1024) as f32;

        Some(Self {
            w,
            h,
            x0,
            x1,
            ry,
            rt,
            rb,
            ribbon_top: 24.0_f32.min(ry * 0.25),
            ribbon_base: (ry - 10.0).max(26.0),
            max_bytes,
        })
    }

    fn x_at(&self, minute: f32) -> f32 {
        let m = sanitize_f32(minute).clamp(0.0, 60.0);
        self.x0 + (m / 60.0) * (self.x1 - self.x0)
    }

    fn risk_y(&self, score: f32) -> f32 {
        let s = sanitize_f32(score).clamp(0.0, 100.0);
        self.rt + (s / 100.0) * (self.rb - self.rt)
    }

    /// Sample a process strand's bytes/min smoothly at continuous minute `m` (`0.0..=60.0`),
    /// applying a gentle 3-tap smoothing kernel so noisy 1-minute spikes flow as organic curves.
    fn sample_bytes(&self, strand: &ProcessStrand, m: f32) -> f32 {
        let len = strand.bytes_per_min.len();
        if len == 0 {
            return 0.0;
        }
        if len == 1 {
            return strand.bytes_per_min[0] as f32;
        }
        let smoothed_at = |idx: usize| -> f32 {
            let prev = strand.bytes_per_min[idx.saturating_sub(1)] as f32;
            let cur = strand.bytes_per_min[idx] as f32;
            let next = strand.bytes_per_min[(idx + 1).min(len - 1)] as f32;
            prev * 0.22 + cur * 0.56 + next * 0.22
        };
        let pos = (m.clamp(0.0, 60.0) / 60.0) * (len - 1) as f32;
        let lo = (pos.floor() as usize).min(len - 1);
        let hi = (lo + 1).min(len - 1);
        let frac = pos - lo as f32;
        let a = smoothed_at(lo);
        let b = smoothed_at(hi);
        a + (b - a) * frac
    }

    /// Y-coordinate of a process strand at minute `m`. Higher bytes/min rises upward.
    fn strand_y(&self, strand: &ProcessStrand, m: f32) -> f32 {
        let bytes = self.sample_bytes(strand, m);
        let span = (self.ribbon_base - self.ribbon_top).max(1.0);
        let height = (bytes / self.max_bytes).clamp(0.0, 1.0) * span;
        self.ribbon_base - height
    }

    /// Find the index of the source process strand in the ribbon for `alert` (case-insensitive,
    /// stripping any `" · ServiceName"` suffix from `alert.process`).
    fn match_strand_idx(&self, strands: &[ProcessStrand], alert: &AlertBeam) -> Option<usize> {
        let base_proc = alert.process.split(" · ").next().unwrap_or(&alert.process);
        strands
            .iter()
            .position(|s| {
                s.process.eq_ignore_ascii_case(base_proc)
                    || alert
                        .process
                        .to_ascii_lowercase()
                        .starts_with(&s.process.to_ascii_lowercase())
            })
            .or_else(|| (!strands.is_empty()).then_some(0))
    }

    /// Find the starting Y on the ribbon for an alert (matching its process strand if present).
    fn alert_start_y(&self, strands: &[ProcessStrand], alert: &AlertBeam) -> (Option<usize>, f32) {
        match self.match_strand_idx(strands, alert) {
            Some(idx) => (Some(idx), self.strand_y(&strands[idx], alert.minute)),
            None => (None, (self.ribbon_base - 18.0).max(self.ribbon_top)),
        }
    }
}

/// Precomputed per-alert geometry shared between hit-testing, drawing, and travelling pulses.
struct ComputedBeam<'a> {
    alert: &'a AlertBeam,
    source_strand_idx: Option<usize>,
    x: f32,
    y0: f32,
    y_end: f32,
    fibre_count: usize,
    half_width: f32,
}

/// Evaluate a cubic Bezier curve `p0 -> (c1, c2) -> p3` at parameter `t` in `0.0..=1.0`.
pub(crate) fn eval_cubic(p0: Point, c1: Point, c2: Point, p3: Point, t: f32) -> Point {
    let t = t.clamp(0.0, 1.0);
    let u = 1.0 - t;
    let u2 = u * u;
    let t2 = t * t;
    let b0 = u2 * u;
    let b1 = 3.0 * u2 * t;
    let b2 = 3.0 * u * t2;
    let b3 = t2 * t;
    Point::new(
        b0 * p0.x + b1 * c1.x + b2 * c2.x + b3 * p3.x,
        b0 * p0.y + b1 * c1.y + b2 * c2.y + b3 * p3.y,
    )
}

/// Gentle organic S-curve spine connecting a beam's strand anchor `(x, y0)` to its risk dot `(x, y_end)`.
fn beam_spine_points(b: &ComputedBeam<'_>) -> (Point, Point, Point, Point) {
    let h_span = (b.y_end - b.y0).max(1.0);
    let sway = (((b.alert.id % 17) as f32 / 16.0) - 0.5) * 14.0;
    let p0 = Point::new(b.x, b.y0);
    let c1 = Point::new(b.x + sway, b.y0 + h_span * 0.36);
    let c2 = Point::new(b.x - sway * 0.55, b.y_end - h_span * 0.30);
    let p3 = Point::new(b.x, b.y_end);
    (p0, c1, c2, p3)
}

/// Compute normalized traffic weight (`0.0..=1.0`) for each process strand so busier strands
/// render slightly fuller while quiet strands stay delicate.
pub(crate) fn strand_traffic_weights(strands: &[ProcessStrand]) -> Vec<f32> {
    let totals: Vec<u64> = strands
        .iter()
        .map(|s| {
            s.bytes_per_min
                .iter()
                .copied()
                .fold(0u64, u64::saturating_add)
        })
        .collect();
    let max_total = totals.iter().copied().max().unwrap_or(0).max(1) as f32;
    totals
        .into_iter()
        .map(|tot| (tot as f32 / max_total).sqrt().clamp(0.0, 1.0))
        .collect()
}

/// Compute shapes, beam hit boxes, and hover state for the "Connection activity · 60 min" panel.
pub fn layout_beams(data: &BeamsData, size: (f32, f32), hover: Option<Point>) -> BeamsLayout {
    layout_beams_with_effects(data, size, hover, EffectsMode::Full)
}

/// Same as [`layout_beams`], applying [`EffectsMode`] (fewer fibres and no additive glow in `Simple`).
pub fn layout_beams_with_effects(
    data: &BeamsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
) -> BeamsLayout {
    layout_beams_with_options(data, size, hover, effects, LanguageSetting::En)
}

/// Full-options variant of [`layout_beams`] taking [`EffectsMode`] and [`LanguageSetting`].
pub fn layout_beams_with_options(
    data: &BeamsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> BeamsLayout {
    layout_beams_with_selection(data, size, hover, None, effects, lang)
}

/// Full-options variant of [`layout_beams`] that also displays the label for a pinned `selected_beam`.
pub fn layout_beams_with_selection(
    data: &BeamsData,
    size: (f32, f32),
    hover: Option<Point>,
    selected_beam: Option<u64>,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> BeamsLayout {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    let Some(frame) = BeamsFrame::new(data, w, h) else {
        return BeamsLayout {
            shapes: Vec::new(),
            ruler_top_y: 0.0,
            ruler_bottom_y: 0.0,
            beam_hits: Vec::new(),
            hovered_beam: None,
            hover_card: None,
            hovered_strand: None,
            highlighted_strand_idx: None,
        };
    };

    let computed: Vec<ComputedBeam<'_>> = data
        .alerts
        .iter()
        .map(|alert| {
            let x = frame.x_at(alert.minute);
            let (source_strand_idx, y0) = frame.alert_start_y(&data.strands, alert);
            let y_end = frame.risk_y(alert.risk as f32);
            let fibre_count = beam_fibre_count_for_mode(alert.conns, effects);
            let half_width = 6.0 + (alert.conns.min(40) as f32) * 1.6;
            ComputedBeam {
                alert,
                source_strand_idx,
                x,
                y0,
                y_end,
                fibre_count,
                half_width,
            }
        })
        .collect();

    let beam_hits: Vec<BeamHit> = computed
        .iter()
        .map(|b| {
            let top = (b.y0 - 10.0).min(b.y_end);
            let bottom = (b.y_end + 20.0).max(top + 1.0);
            BeamHit {
                id: b.alert.id,
                axis_x: b.x,
                start_y: b.y0,
                end_y: b.y_end,
                rect: Rect::new(
                    b.x - BEAM_HIT_RADIUS_X,
                    top,
                    BEAM_HIT_RADIUS_X * 2.0,
                    bottom - top,
                ),
                fibre_count: b.fibre_count,
            }
        })
        .collect();

    // Resolve hover first so ribbon dimming & beam dimming are baked into the emitted shapes.
    let (hovered_strand_idx, hovered_strand, hovered_beam, hover_card) =
        resolve_hover(data, &computed, &beam_hits, &frame, hover, lang);

    let active_focus = hovered_beam.or(selected_beam);
    // Hovering or selecting an alert beam also highlights its source process strand in the ribbon.
    let focused_beam_ref = active_focus.and_then(|id| computed.iter().find(|b| b.alert.id == id));
    let highlighted_strand_idx = hovered_strand_idx
        .or_else(|| focused_beam_ref.and_then(|b| b.source_strand_idx));
    let highlight_tint = if hovered_strand_idx.is_some() {
        None
    } else {
        focused_beam_ref.map(|b| b.alert.verdict.color())
    };

    let mut shapes = Vec::with_capacity(288);
    push_time_axis(&mut shapes, &frame, lang);
    push_risk_ruler(&mut shapes, &frame, lang);
    push_ribbon(
        &mut shapes,
        &data.strands,
        highlighted_strand_idx,
        highlight_tint,
        &frame,
        effects,
    );
    push_beams(&mut shapes, &computed, active_focus, effects);
    push_beam_labels(&mut shapes, &computed, hovered_beam, selected_beam, &frame, lang);

    BeamsLayout {
        shapes,
        ruler_top_y: frame.rt,
        ruler_bottom_y: frame.rb,
        beam_hits,
        hovered_beam,
        hover_card,
        hovered_strand,
        highlighted_strand_idx,
    }
}

/// Emit subtle travelling light pulses along the top process strands and down each alert beam
/// (U2a ambient motion). Returns an empty list in `EffectsMode::Simple` so Simple stays static.
///
/// Designed as a tiny pure-circle overlay (~15-22 radial circles, zero paths/text) drawn on top
/// of the cached static Overview base at the U2b ambient cadence (< 0.1% single-core CPU).
pub fn layout_beams_pulses(
    data: &BeamsData,
    size: (f32, f32),
    hovered_beam: Option<u64>,
    selected_beam: Option<u64>,
    phase_secs: f32,
    effects: EffectsMode,
) -> Vec<Shape> {
    if effects.is_simple() || !phase_secs.is_finite() {
        return Vec::new();
    }
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    let Some(frame) = BeamsFrame::new(data, w, h) else {
        return Vec::new();
    };

    let active_focus = hovered_beam.or(selected_beam);
    let mut shapes = Vec::with_capacity(28);

    // 1. Slow cyan shimmer beads gliding along up to 5 prominent process strands.
    let weights = strand_traffic_weights(&data.strands);
    let strand_limit = data.strands.len().min(5);
    for (k, strand) in data.strands.iter().take(strand_limit).enumerate() {
        let period = 8.5 + (k as f32) * 1.4;
        let u = ((phase_secs / period) + (k as f32) * 0.23).rem_euclid(1.0);
        let m = u * 60.0;
        let x = frame.x_at(m);
        let y = frame.strand_y(strand, m).clamp(18.0, (frame.ry + 4.0).max(18.0));
        // Fade gently at both ends of the 60m ribbon so pulses never pop in/out.
        let edge_fade = (u / 0.10).min(1.0).min(((1.0 - u) / 0.10).min(1.0));
        let weight = weights.get(k).copied().unwrap_or(0.5);
        let dim = if active_focus.is_some() { 0.45 } else { 1.0 };
        let alpha = (0.34 + 0.22 * weight) * edge_fade * dim;
        if alpha <= 0.01 {
            continue;
        }
        let radius = 7.5 + 3.5 * weight;
        let center = Point::new(x, y);
        shapes.push(Shape::Circle {
            center,
            radius,
            fill: Some(Brush::RadialGradient {
                center,
                radius,
                stops: vec![
                    GradientStop::new(0.0, Color::rgba8(225, 248, 255, alpha)),
                    GradientStop::new(0.42, RIBBON_BLUE.with_alpha(alpha * 0.45)),
                    GradientStop::new(1.0, RIBBON_BLUE.with_alpha(0.0)),
                ],
            }),
            stroke: None,
            blend: BlendMode::Additive,
        });
    }

    // 2. Verdict-tinted light pulses travelling down each alert beam's curved spine from the
    //    strand anchor node `(x, y0)` to the risk dot `(x, y_end)`.
    for (idx, alert) in data.alerts.iter().enumerate() {
        let x = frame.x_at(alert.minute);
        let (source_strand_idx, y0) = frame.alert_start_y(&data.strands, alert);
        let y_end = frame.risk_y(alert.risk as f32);
        let comp = ComputedBeam {
            alert,
            source_strand_idx,
            x,
            y0,
            y_end,
            fibre_count: 1,
            half_width: 6.0,
        };
        let (p0, c1, c2, p3) = beam_spine_points(&comp);
        let period = 2.8 + ((idx % 4) as f32) * 0.45;
        let u = ((phase_secs / period) + (alert.id % 100) as f32 * 0.01).rem_euclid(1.0);
        // Smooth ease along the beam with soft fade at top/bottom tips.
        let edge_fade = (u / 0.12).min(1.0).min(((1.0 - u) / 0.12).min(1.0));
        let is_hot = active_focus == Some(alert.id);
        let dim = match active_focus {
            Some(id) if id != alert.id => 0.25,
            Some(_) => 1.20,
            None => 1.0,
        };
        let col = alert.verdict.color();
        let center = eval_cubic(p0, c1, c2, p3, u);
        let radius = if is_hot { 10.0 } else { 7.5 };
        let core_a = (0.72 * edge_fade * dim).clamp(0.0, 0.95);
        if core_a <= 0.01 {
            continue;
        }
        shapes.push(Shape::Circle {
            center,
            radius,
            fill: Some(Brush::RadialGradient {
                center,
                radius,
                stops: vec![
                    GradientStop::new(0.0, Color::rgba8(255, 255, 255, core_a)),
                    GradientStop::new(0.32, col.with_alpha((0.60 * edge_fade * dim).clamp(0.0, 0.85))),
                    GradientStop::new(1.0, col.with_alpha(0.0)),
                ],
            }),
            stroke: None,
            blend: BlendMode::Additive,
        });
    }

    shapes
}

/// Pure hit-test: find the beam whose axis X is nearest to `point.x` within `max_dx` DIP,
/// provided `point.y` falls within that beam's vertical span (`start_y - 10 ..= end_y + 20`).
/// Ties on identical X break in favor of the beam whose endpoint (`end_y`) is closest to `point.y`.
pub fn hit_test_beam(beam_hits: &[BeamHit], point: Point, max_dx: f32) -> Option<u64> {
    if !point.is_finite() || !max_dx.is_finite() || max_dx <= 0.0 {
        return None;
    }
    let mut best: Option<(u64, f32, f32)> = None;
    for hit in beam_hits {
        if point.y < hit.start_y - 10.0 || point.y > hit.end_y + 20.0 {
            continue;
        }
        let dx = (point.x - hit.axis_x).abs();
        if dx > max_dx {
            continue;
        }
        let dy = (point.y - hit.end_y).abs();
        let is_better = match best {
            None => true,
            Some((_, best_dx, best_dy)) => {
                dx < best_dx - 0.01 || ((dx - best_dx).abs() <= 0.01 && dy < best_dy)
            }
        };
        if is_better {
            best = Some((hit.id, dx, dy));
        }
    }
    best.map(|(id, _, _)| id)
}

fn resolve_hover(
    data: &BeamsData,
    computed: &[ComputedBeam<'_>],
    beam_hits: &[BeamHit],
    f: &BeamsFrame,
    hover: Option<Point>,
    lang: LanguageSetting,
) -> (
    Option<usize>,
    Option<StrandHoverInfo>,
    Option<u64>,
    Option<BeamHoverCard>,
) {
    let Some(p) = hover.filter(|pt| pt.is_finite()) else {
        return (None, None, None, None);
    };

    // 1. Check top ribbon hover first (matches JS lines 346–355).
    if p.y < f.ry + 8.0 && p.x >= f.x0 && p.x <= f.x1 {
        let m = (((p.x - f.x0) / (f.x1 - f.x0)) * 60.0).clamp(0.0, 60.0);
        let mut best: Option<(usize, f32)> = None;
        for (idx, strand) in data.strands.iter().enumerate() {
            let dist = (f.strand_y(strand, m) - p.y).abs();
            if dist < 8.0 && best.is_none_or(|(_, d)| dist < d) {
                best = Some((idx, dist));
            }
        }
        if let Some((idx, _)) = best {
            let strand = &data.strands[idx];
            let kb_per_min = (f.sample_bytes(strand, m) / 1024.0).round() as u64;
            let info = StrandHoverInfo {
                process: strand.process.clone(),
                kb_per_min,
                minutes_ago: (60.0 - m).round().max(0.0) as u32,
                anchor: p,
            };
            return (Some(idx), Some(info), None, None);
        }
        return (None, None, None, None);
    }

    // 2. Otherwise find the nearest beam by axis X within `BEAM_HIT_RADIUS_X`.
    let Some(hit_id) = hit_test_beam(beam_hits, p, BEAM_HIT_RADIUS_X) else {
        return (None, None, None, None);
    };
    let Some(beam) = computed.iter().find(|b| b.alert.id == hit_id) else {
        return (None, None, None, None);
    };

    let card = build_hover_card(beam, f, lang);
    (None, None, Some(beam.alert.id), Some(card))
}

fn beam_meta_line(a: &AlertBeam, lang: LanguageSetting) -> String {
    let short_proc = a.process.split(' ').next().unwrap_or(&a.process);
    let unit = if a.conns == 1 {
        t(lang, StrKey::BeamConnSingular)
    } else {
        t(lang, StrKey::BeamConnPlural)
    };
    format!("{} · :{} · {} {}", short_proc, a.port, a.conns, unit).to_uppercase()
}

/// Exact bounding box of a beam's backed 3-line endpoint label (clamped inside the panel)
/// so the hover card never overlaps it.
fn beam_label_bounds(beam: &ComputedBeam<'_>, f: &BeamsFrame, lang: LanguageSetting) -> Rect {
    let a = beam.alert;
    let meta = beam_meta_line(a, lang);
    let w_dest = measure_text_w(&a.dest, 11.0, FontWeight::SemiBold);
    let w_meta = measure_text_w(&meta, 8.5, FontWeight::Normal);
    let w_time = measure_text_w(&a.time_label, 8.5, FontWeight::Normal);
    let text_w = w_dest.max(w_meta).max(w_time);
    let pad_x = 9.0;
    let box_w = (text_w + pad_x * 2.0).clamp(96.0, (f.w - 12.0).max(96.0));
    let box_h = 46.0;

    let place_left = beam.x > f.w * 0.55;
    let raw_x = if place_left {
        beam.x - 14.0 - box_w
    } else {
        beam.x + 14.0
    };
    let min_x = 4.0_f32;
    let max_x = (f.w - box_w - 4.0).max(min_x);
    let lx = raw_x.clamp(min_x, max_x);

    let min_y = (f.rt - 14.0).max(20.0);
    let max_y = (f.h - box_h - 4.0).max(min_y);
    let ly = (beam.y_end - box_h * 0.5).clamp(min_y, max_y);
    Rect::new(lx, ly, box_w, box_h)
}

fn rects_overlap_area(a: Rect, b: Rect) -> f32 {
    let x_overlap = (a.x + a.w).min(b.x + b.w) - a.x.max(b.x);
    let y_overlap = (a.y + a.h).min(b.y + b.h) - a.y.max(b.y);
    if x_overlap > 0.0 && y_overlap > 0.0 {
        x_overlap * y_overlap
    } else {
        0.0
    }
}

fn build_hover_card(beam: &ComputedBeam<'_>, f: &BeamsFrame, lang: LanguageSetting) -> BeamHoverCard {
    let a = beam.alert;
    let card_w = 262.0_f32.min((f.w - 16.0).max(160.0));
    let card_h = 132.0 + (a.details.len() as f32) * 24.0;

    let min_x = 8.0_f32;
    let max_x = (f.w - card_w - 8.0).max(min_x);
    let min_y = 36.0_f32;
    let max_y = (f.h - card_h - 10.0).max(min_y);

    let label_rect = beam_label_bounds(beam, f, lang);
    let tip_rect = Rect::new(beam.x - 14.0, beam.y_end - 14.0, 28.0, 28.0);
    let gap = 12.0;

    // Candidate positions in preference order: right & up first, then up, right of label,
    // left & up, right & down, left & down. Every candidate is clamped strictly inside the panel.
    let candidates = [
        // 1. Right of beam, above label (preferred right/up)
        (beam.x + 20.0, label_rect.y - card_h - gap),
        // 2. Right of beam's label, slightly up
        (
            label_rect.x + label_rect.w + gap,
            beam.y_end - card_h * 0.65,
        ),
        // 3. Left of beam, above label
        (beam.x - card_w - 20.0, label_rect.y - card_h - gap),
        // 4. Directly above label (aligned right-ish if beam is left, left-ish if beam is right)
        (
            if beam.x > f.w * 0.55 {
                beam.x - card_w - 16.0
            } else {
                beam.x + 16.0
            },
            label_rect.y - card_h - gap,
        ),
        // 5. Left of label, slightly up
        (label_rect.x - card_w - gap, beam.y_end - card_h * 0.65),
        // 6. Right of beam, below label (for beams near the very top of the risk ruler)
        (beam.x + 20.0, label_rect.y + label_rect.h + gap),
        // 7. Left of beam, below label
        (beam.x - card_w - 20.0, label_rect.y + label_rect.h + gap),
    ];

    let mut chosen = Rect::new(
        (beam.x + 20.0).clamp(min_x, max_x),
        (label_rect.y - card_h - gap).clamp(min_y, max_y),
        card_w,
        card_h,
    );
    let mut best_penalty = f32::INFINITY;

    for (raw_x, raw_y) in candidates {
        let cand = Rect::new(
            raw_x.clamp(min_x, max_x),
            raw_y.clamp(min_y, max_y),
            card_w,
            card_h,
        );
        let label_overlap = rects_overlap_area(cand, label_rect);
        let tip_overlap = rects_overlap_area(cand, tip_rect);
        let penalty = label_overlap * 10.0 + tip_overlap * 4.0;
        if penalty == 0.0 {
            chosen = cand;
            break;
        }
        if penalty < best_penalty {
            best_penalty = penalty;
            chosen = cand;
        }
    }

    BeamHoverCard {
        alert_id: a.id,
        verdict: a.verdict,
        title: a.verdict.card_title_lang(lang).to_string(),
        subtitle: format!("{} · {}", a.process, a.time_label),
        endpoint_label: if a.inbound {
            t(lang, StrKey::DetailFrom)
        } else {
            t(lang, StrKey::DetailRemote)
        }
        .to_string(),
        endpoint_value: format!("{}:{}", a.dest, a.port),
        rows: a.details.clone(),
        risk: a.risk,
        high_risk: a.risk >= 60,
        card_rect: chosen,
    }
}

fn push_time_axis(shapes: &mut Vec<Shape>, f: &BeamsFrame, lang: LanguageSetting) {
    let now_label = t(lang, StrKey::ChartNow);
    for &(minute, label) in &[
        (0.0_f32, "-60m"),
        (15.0, "-45m"),
        (30.0, "-30m"),
        (45.0, "-15m"),
        (60.0, now_label),
    ] {
        let x = f.x_at(minute);
        shapes.push(Shape::Text {
            pos: Point::new(x, 10.0),
            text: label.to_string(),
            size: 9.0,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align: TextAlign::Center,
        });
        shapes.push(Shape::Line {
            from: Point::new(x, 18.0),
            to: Point::new(x, f.ry + 6.0),
            color: Color::rgba8(160, 190, 220, 0.06),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });
    }
}

fn push_risk_ruler(shapes: &mut Vec<Shape>, f: &BeamsFrame, lang: LanguageSetting) {
    let ruler_x = 30.0_f32.min(f.x0 * 0.5);
    shapes.push(Shape::Line {
        from: Point::new(ruler_x, f.rt),
        to: Point::new(ruler_x, f.rb),
        color: Color::rgba8(160, 190, 220, 0.35),
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    // Ticks every 2.5 score points (0, 2.5, 5, ..., 100) — exact port of JS line 308.
    for step in 0..=40u32 {
        let score = step as f32 * 2.5;
        let y = f.risk_y(score);
        let big = step % 10 == 0; // 0, 25, 50, 75, 100
        let mid = step % 2 == 0; // multiples of 5
        let tick_len = if big {
            10.0
        } else if mid {
            6.0
        } else {
            3.0
        };
        let alpha = if big { 0.5 } else { 0.2 };

        shapes.push(Shape::Line {
            from: Point::new(ruler_x, y),
            to: Point::new(ruler_x + tick_len, y),
            color: Color::rgba8(160, 190, 220, alpha),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        if big {
            shapes.push(Shape::Text {
                pos: Point::new(4.0, y + 3.0),
                text: format!("{}", score.round() as u32),
                size: 9.0,
                weight: FontWeight::Normal,
                color: MUTED_TEXT,
                align: TextAlign::Left,
            });
        }
    }

    shapes.push(Shape::Text {
        pos: Point::new(6.0, f.rt - 14.0),
        text: t(lang, StrKey::ChartRisk).to_string(),
        size: 8.0,
        weight: FontWeight::Normal,
        color: MUTED_TEXT,
        align: TextAlign::Left,
    });
}

fn push_ribbon(
    shapes: &mut Vec<Shape>,
    strands: &[ProcessStrand],
    highlighted_idx: Option<usize>,
    highlight_tint: Option<Color>,
    f: &BeamsFrame,
    effects: EffectsMode,
) {
    let simple = effects.is_simple();
    // Smooth Catmull-Rom control points along the 60-minute window (37 samples -> silky waves).
    let steps: usize = if simple { 30 } else { 36 };
    let sub_strands = if simple { 1 } else { 3 };
    let blend = if simple {
        BlendMode::Normal
    } else {
        BlendMode::Additive
    };
    let weights = strand_traffic_weights(strands);
    let min_y = 18.0_f32;
    let max_y = (f.ry + 4.0).max(18.0);

    // Subtle hue variation across strands so overlapping waves read with depth like the mockup.
    const STRAND_PALETTE: [Color; 4] = [
        Color::rgb8(138, 222, 255), // luminous ice-cyan
        Color::rgb8(92, 200, 255),  // primary NetWatch blue
        Color::rgb8(116, 208, 248), // soft sky
        Color::rgb8(72, 174, 236),  // deeper azure
    ];

    for (k, strand) in strands.iter().enumerate() {
        let is_highlighted = highlighted_idx == Some(k);
        let weight = weights.get(k).copied().unwrap_or(0.35);
        let base_col = STRAND_PALETTE[k % STRAND_PALETTE.len()];
        let col = if is_highlighted {
            match highlight_tint {
                Some(tint) => lerp_color(Color::rgb8(210, 242, 255), tint, 0.45),
                None => Color::rgb8(190, 238, 255),
            }
        } else {
            base_col
        };

        let core_alpha = if simple {
            match highlighted_idx {
                Some(_) if is_highlighted => 0.92,
                Some(_) => 0.14,
                None if strand.has_alert => 0.46 + 0.18 * weight,
                None => 0.22 + 0.14 * weight,
            }
        } else {
            match highlighted_idx {
                Some(_) if is_highlighted => 0.88,
                Some(_) => 0.055,
                None if strand.has_alert => 0.28 + 0.16 * weight,
                None => 0.11 + 0.11 * weight,
            }
        };
        // Subtle thickness scaled by traffic (0.85..2.0 DIP; thicker + glowing when highlighted).
        let core_w = 0.85 + weight * 1.15 + if is_highlighted { 0.65 } else { 0.0 };

        for d in 0..sub_strands {
            let is_core = simple || d == 1;
            let mut pts = Vec::with_capacity(steps + 1);
            for step in 0..=steps {
                let m = (step as f32 / steps as f32) * 60.0;
                let spread_amp = 1.6 + weight * 2.2;
                let offset = if is_core {
                    0.0
                } else {
                    (d as f32 - 1.0) * spread_amp * (m / 5.5 + k as f32 * 0.9).sin()
                };
                let y = (f.strand_y(strand, m) + offset).clamp(min_y, max_y);
                pts.push(Point::new(f.x_at(m), y));
            }
            let alpha = if is_core {
                core_alpha
            } else {
                core_alpha * 0.48
            };
            let width = if is_core { core_w } else { (core_w * 0.62).max(0.65) };
            let glow = is_core && !simple && (is_highlighted || (strand.has_alert && highlighted_idx.is_none()));

            if let Some((start, segments)) = catmull_rom_to_path(&pts, min_y, max_y) {
                shapes.push(Shape::Path {
                    start,
                    segments,
                    closed: false,
                    fill: None,
                    stroke: Some(Stroke {
                        brush: Brush::Solid(col.with_alpha(alpha.clamp(0.0, 1.0))),
                        width,
                        dash: DashKind::Solid,
                        glow_halo: glow,
                    }),
                    blend,
                });
            }
        }
    }
}

fn push_beams(
    shapes: &mut Vec<Shape>,
    computed: &[ComputedBeam<'_>],
    hovered_beam: Option<u64>,
    effects: EffectsMode,
) {
    let simple = effects.is_simple();
    let blend = if simple {
        BlendMode::Normal
    } else {
        BlendMode::Additive
    };

    for b in computed {
        let col = b.alert.verdict.color();
        let is_hot = hovered_beam == Some(b.alert.id);
        let dim = match hovered_beam {
            Some(id) if id != b.alert.id => 0.30,
            _ => 1.0,
        };
        let h_span = (b.y_end - b.y0).max(1.0);
        let (spine_p0, spine_c1, spine_c2, spine_p3) = beam_spine_points(b);

        // 1. Fanned burst fibres originating tightly from the source strand anchor `(b.x, b.y0)`
        //    (never fading to invisible at the top) and converging onto the risk dot `(b.x, b.y_end)`.
        let mut rng = Lcg::new(b.alert.id);
        let denom = (b.fibre_count.saturating_sub(1)).max(1) as f32;

        for k in 0..b.fibre_count {
            let frac = k as f32 / denom;
            let fan = (frac - 0.5) * 2.0 * b.half_width;
            let sx = b.x + fan * 0.14 + (rng.next_f32() - 0.5) * 2.5;
            let sy = b.y0 + (rng.next_f32() - 0.5) * 3.0;
            let wobble = (rng.next_f32() - 0.5) * 8.0;

            let c1 = Point::new(
                spine_c1.x + fan * 0.78 + wobble,
                sy + h_span * 0.42,
            );
            let c2 = Point::new(
                spine_c2.x + fan * 0.24,
                b.y_end - h_span * 0.22,
            );
            let end = Point::new(b.x, b.y_end);

            let (top_a, mid_a, end_a, stroke_w) = if simple {
                (0.28 * dim, 0.26 * dim, 0.74 * dim, 0.95)
            } else if is_hot {
                (0.24 * dim, 0.14 * dim, 0.62 * dim, 0.9)
            } else {
                (0.15 * dim, 0.085 * dim, 0.50 * dim, 0.8)
            };
            let grad = Brush::LinearGradient {
                start: Point::new(b.x, b.y0),
                end: Point::new(b.x, b.y_end),
                stops: vec![
                    GradientStop::new(0.0, col.with_alpha(top_a)),
                    GradientStop::new(0.45, col.with_alpha(mid_a)),
                    GradientStop::new(1.0, col.with_alpha(end_a)),
                ],
            };

            shapes.push(Shape::Path {
                start: Point::new(sx, sy),
                segments: vec![PathSegment::CubicTo { c1, c2, end }],
                closed: false,
                fill: None,
                stroke: Some(Stroke::with_brush(grad, stroke_w)),
                blend,
            });
        }

        // 2. Luminous central spine curve so the eye effortlessly traces the beam directly from
        //    its glowing node on the process strand down to the risk score dot.
        let (spine_top_a, spine_mid_a, spine_end_a, spine_w) = if simple {
            (0.68 * dim, 0.62 * dim, 0.92 * dim, if is_hot { 2.0 } else { 1.4 })
        } else if is_hot {
            (0.88 * dim, 0.70 * dim, 0.96 * dim, 1.85)
        } else {
            (0.54 * dim, 0.36 * dim, 0.82 * dim, 1.3)
        };
        if !simple && is_hot {
            // Soft outer highlight ribbon along the hovered beam's spine.
            shapes.push(Shape::Path {
                start: spine_p0,
                segments: vec![PathSegment::CubicTo {
                    c1: spine_c1,
                    c2: spine_c2,
                    end: spine_p3,
                }],
                closed: false,
                fill: None,
                stroke: Some(Stroke::solid(col.with_alpha(0.16), 5.0)),
                blend,
            });
        }
        let spine_grad = Brush::LinearGradient {
            start: spine_p0,
            end: spine_p3,
            stops: vec![
                GradientStop::new(0.0, col.with_alpha(spine_top_a)),
                GradientStop::new(0.50, col.with_alpha(spine_mid_a)),
                GradientStop::new(1.0, col.with_alpha(spine_end_a)),
            ],
        };
        shapes.push(Shape::Path {
            start: spine_p0,
            segments: vec![PathSegment::CubicTo {
                c1: spine_c1,
                c2: spine_c2,
                end: spine_p3,
            }],
            closed: false,
            fill: None,
            stroke: Some(Stroke::with_brush(spine_grad, spine_w)),
            blend,
        });

        // 3. Glowing source anchor node sitting right on the process strand at `(b.x, b.y0)`.
        let anchor = spine_p0;
        if simple {
            shapes.push(Shape::Circle {
                center: anchor,
                radius: if is_hot { 4.2 } else { 3.2 },
                fill: Some(Brush::Solid(col.with_alpha(0.95 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Circle {
                center: anchor,
                radius: 1.4,
                fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.92 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
        } else {
            let halo_r = if is_hot { 11.5 } else { 8.0 };
            shapes.push(Shape::Circle {
                center: anchor,
                radius: halo_r,
                fill: Some(Brush::RadialGradient {
                    center: anchor,
                    radius: halo_r,
                    stops: vec![
                        GradientStop::new(0.0, Color::rgba8(255, 255, 255, 0.82 * dim)),
                        GradientStop::new(0.32, col.with_alpha(0.62 * dim)),
                        GradientStop::new(1.0, col.with_alpha(0.0)),
                    ],
                }),
                stroke: None,
                blend: BlendMode::Additive,
            });
            shapes.push(Shape::Circle {
                center: anchor,
                radius: if is_hot { 3.4 } else { 2.5 },
                fill: Some(Brush::Solid(col.with_alpha(0.95 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Circle {
                center: anchor,
                radius: if is_hot { 1.5 } else { 1.1 },
                fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.95 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }

        // 4. Endpoint risk dot: additive radial flare in Full mode, crisp flat dot in Simple mode.
        let center = Point::new(b.x, b.y_end);
        if simple {
            shapes.push(Shape::Circle {
                center,
                radius: 4.5,
                fill: Some(Brush::Solid(col.with_alpha(0.92 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Circle {
                center,
                radius: 1.8,
                fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.90 * dim))),
                stroke: None,
                blend: BlendMode::Normal,
            });
        } else {
            let radius = 16.0;
            shapes.push(Shape::Circle {
                center,
                radius,
                fill: Some(Brush::RadialGradient {
                    center,
                    radius,
                    stops: vec![
                        GradientStop::new(0.0, Color::rgba8(255, 255, 255, 0.9 * dim)),
                        GradientStop::new(0.25, col.with_alpha(0.6 * dim)),
                        GradientStop::new(1.0, col.with_alpha(0.0)),
                    ],
                }),
                stroke: None,
                blend: BlendMode::Additive,
            });
        }
    }
}

/// Emit beam labels ONLY for the hovered and/or selected beam (owner decision U1d).
///
/// By default (no hover, no selection), no labels are drawn under the beams so clustered alerts
/// never overlap into unreadable text. When a beam is hovered or selected, its 3-line label
/// (destination, process/port/conns, time) is drawn on top with a dark translucent backing card.
fn push_beam_labels(
    shapes: &mut Vec<Shape>,
    computed: &[ComputedBeam<'_>],
    hovered_beam: Option<u64>,
    selected_beam: Option<u64>,
    f: &BeamsFrame,
    lang: LanguageSetting,
) {
    // Draw selected beam first, then hovered beam on top (deduplicated if same ID).
    let mut ids_to_draw = Vec::with_capacity(2);
    if let Some(sel) = selected_beam {
        if Some(sel) != hovered_beam {
            ids_to_draw.push(sel);
        }
    }
    if let Some(hov) = hovered_beam {
        ids_to_draw.push(hov);
    }

    for target_id in ids_to_draw {
        let Some(b) = computed.iter().find(|b| b.alert.id == target_id) else {
            continue;
        };
        let a = b.alert;
        let col = a.verdict.color();

        // Verdict tag at the top of the ribbon for the active beam (SUS / UNUSUAL).
        if a.verdict != BeamVerdict::New {
            shapes.push(Shape::Text {
                pos: Point::new(b.x, 30.0),
                text: a.verdict.tag().to_string(),
                size: 9.0,
                weight: FontWeight::SemiBold,
                color: col,
                align: TextAlign::Center,
            });
        }

        let box_rect = beam_label_bounds(b, f, lang);
        let place_left = b.x > f.w * 0.55;
        let pad_x = 9.0;
        let tx = if place_left {
            box_rect.x + box_rect.w - pad_x
        } else {
            box_rect.x + pad_x
        };
        let align = if place_left {
            TextAlign::Right
        } else {
            TextAlign::Left
        };

        // Small dark translucent backing behind the label so it stays crisp over dense beams.
        // Using luminance ~0.11 (`rgb(22,30,40)`) ensures `remap_shapes_for_light_theme` remaps
        // it cleanly to frosted white in light mode.
        shapes.push(Shape::RoundRect {
            x: box_rect.x,
            y: box_rect.y,
            w: box_rect.w,
            h: box_rect.h,
            radius: 7.0,
            fill: Some(Brush::Solid(Color::rgba8(22, 30, 40, 0.92))),
            stroke: Some(Stroke::solid(col.with_alpha(0.45), 1.0)),
            blend: BlendMode::Normal,
        });

        let meta = beam_meta_line(a, lang);
        shapes.push(Shape::Text {
            pos: Point::new(tx, box_rect.y + 16.0),
            text: a.dest.clone(),
            size: 11.0,
            weight: FontWeight::SemiBold,
            color: BRIGHT_TEXT,
            align,
        });
        shapes.push(Shape::Text {
            pos: Point::new(tx, box_rect.y + 28.0),
            text: meta,
            size: 8.5,
            weight: FontWeight::Normal,
            color: MUTED_TEXT,
            align,
        });
        shapes.push(Shape::Text {
            pos: Point::new(tx, box_rect.y + 39.5),
            text: a.time_label.clone(),
            size: 8.5,
            weight: FontWeight::Normal,
            color: TIME_BLUE,
            align,
        });
    }
}

/// Convert a [`BeamHoverCard`] into portable glass-card [`Shape`] primitives.
///
/// Mirrors the floating `.alert` hover card in `design/mockup/index.html` (dark translucent
/// rounded panel, thin verdict-tinted border, gradient divider under the endpoint row,
/// key-value detail rows, and a highlighted Risk score pill when `card.high_risk` is true).
pub fn layout_beam_hover_card(card: &BeamHoverCard) -> Vec<Shape> {
    layout_beam_hover_card_lang(card, LanguageSetting::En)
}

/// Localized variant of [`layout_beam_hover_card`].
pub fn layout_beam_hover_card_lang(card: &BeamHoverCard, lang: LanguageSetting) -> Vec<Shape> {
    let r = card.card_rect;
    if !r.is_finite() || r.w < 80.0 || r.h < 80.0 {
        return Vec::new();
    }

    let mut shapes = Vec::with_capacity(16 + card.rows.len() * 3);

    // Soft drop shadow underneath the floating glass card.
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y + 6.0,
        w: r.w,
        h: r.h,
        radius: 12.0,
        fill: Some(Brush::Solid(Color::rgba8(0, 0, 0, 0.36))),
        stroke: None,
        blend: BlendMode::Normal,
    });

    // Dark translucent frosted card surface + thin border tinted for SUS/UNUSUAL alerts.
    let border_col = match card.verdict {
        BeamVerdict::Sus => Color::rgba8(255, 77, 61, 0.42),
        BeamVerdict::Unusual => Color::rgba8(255, 181, 71, 0.35),
        BeamVerdict::New => Color::rgba8(160, 190, 220, 0.22),
    };
    let card_fill = Brush::LinearGradient {
        start: Point::new(r.x, r.y),
        end: Point::new(r.x, r.y + r.h),
        stops: vec![
            GradientStop::new(0.0, Color::rgba8(44, 54, 66, 0.86)),
            GradientStop::new(1.0, Color::rgba8(24, 32, 42, 0.90)),
        ],
    };
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 12.0,
        fill: Some(card_fill),
        stroke: Some(Stroke::solid(border_col, 1.0)),
        blend: BlendMode::Normal,
    });

    // Subtle top edge glass specular highlight.
    shapes.push(Shape::Line {
        from: Point::new(r.x + 12.0, r.y + 1.0),
        to: Point::new(r.x + r.w - 12.0, r.y + 1.0),
        color: Color::rgba8(255, 255, 255, 0.10),
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let lx = r.x + 16.0;
    let rx = r.x + r.w - 16.0;
    let label_col = Color::rgb8(154, 167, 180); // #9aa7b4

    // Title row + external-arrow glyph on the right.
    shapes.push(Shape::Text {
        pos: Point::new(lx, r.y + 26.0),
        text: card.title.clone(),
        size: 12.5,
        weight: FontWeight::SemiBold,
        color: BRIGHT_TEXT,
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(rx, r.y + 26.0),
        text: "\u{2197}".to_string(),
        size: 13.0,
        weight: FontWeight::Normal,
        color: MUTED_TEXT,
        align: TextAlign::Right,
    });

    // Process + timestamp subtitle.
    shapes.push(Shape::Text {
        pos: Point::new(lx, r.y + 44.0),
        text: card.subtitle.clone(),
        size: 10.5,
        weight: FontWeight::Normal,
        color: MUTED_TEXT,
        align: TextAlign::Left,
    });

    // Primary endpoint row (Remote / From) + warm horizontal gradient underline.
    shapes.push(Shape::Text {
        pos: Point::new(lx, r.y + 68.0),
        text: card.endpoint_label.clone(),
        size: 11.0,
        weight: FontWeight::Normal,
        color: label_col,
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(rx, r.y + 68.0),
        text: card.endpoint_value.clone(),
        size: 11.0,
        weight: FontWeight::Normal,
        color: BRIGHT_TEXT,
        align: TextAlign::Right,
    });

    let (u_start, u_mid) = match card.verdict {
        BeamVerdict::Sus => (Color::rgb8(255, 90, 60), Color::rgb8(255, 178, 122)),
        BeamVerdict::Unusual => (Color::rgb8(255, 181, 71), Color::rgb8(255, 214, 145)),
        BeamVerdict::New => (Color::rgb8(92, 200, 255), Color::rgb8(169, 227, 255)),
    };
    shapes.push(Shape::Rect {
        x: lx,
        y: r.y + 77.0,
        w: (rx - lx).max(1.0),
        h: 1.0,
        fill: Some(Brush::LinearGradient {
            start: Point::new(lx, r.y + 77.0),
            end: Point::new(rx, r.y + 77.0),
            stops: vec![
                GradientStop::new(0.0, u_start),
                GradientStop::new(0.45, u_mid),
                GradientStop::new(1.0, Color::rgba8(255, 255, 255, 0.22)),
            ],
        }),
        stroke: None,
        blend: BlendMode::Normal,
    });

    // Detail key-value rows.
    for (idx, (key, val)) in card.rows.iter().enumerate() {
        let baseline_y = r.y + 98.0 + (idx as f32) * 24.0;
        shapes.push(Shape::Text {
            pos: Point::new(lx, baseline_y),
            text: key.clone(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: label_col,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(rx, baseline_y),
            text: val.clone(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: BRIGHT_TEXT,
            align: TextAlign::Right,
        });
        if idx + 1 < card.rows.len() {
            shapes.push(Shape::Line {
                from: Point::new(lx, baseline_y + 8.0),
                to: Point::new(rx, baseline_y + 8.0),
                color: Color::rgba8(160, 190, 220, 0.07),
                width: 1.0,
                dash: DashKind::Solid,
                blend: BlendMode::Normal,
            });
        }
    }

    // Bottom Risk score row (with red translucent highlight pill when `high_risk` is true).
    let box_y = r.y + 90.0 + (card.rows.len() as f32) * 24.0;
    let box_h = 28.0;
    if card.high_risk {
        shapes.push(Shape::RoundRect {
            x: r.x + 8.0,
            y: box_y,
            w: (r.w - 16.0).max(1.0),
            h: box_h,
            radius: 6.0,
            fill: Some(Brush::LinearGradient {
                start: Point::new(r.x + 8.0, box_y),
                end: Point::new(r.x + r.w - 8.0, box_y),
                stops: vec![
                    GradientStop::new(0.0, Color::rgba8(255, 77, 61, 0.34)),
                    GradientStop::new(1.0, Color::rgba8(255, 77, 61, 0.06)),
                ],
            }),
            stroke: None,
            blend: BlendMode::Normal,
        });
    }

    let risk_baseline = box_y + 18.0;
    shapes.push(Shape::Text {
        pos: Point::new(lx, risk_baseline),
        text: t(lang, StrKey::ChartRiskScore).to_string(),
        size: 11.5,
        weight: FontWeight::Normal,
        color: if card.high_risk {
            Color::rgb8(255, 210, 204) // #ffd2cc
        } else {
            label_col
        },
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(rx, risk_baseline),
        text: card.risk.to_string(),
        size: 11.5,
        weight: FontWeight::SemiBold,
        color: if card.high_risk {
            Color::rgb8(255, 106, 90) // #ff6a5a
        } else {
            BRIGHT_TEXT
        },
        align: TextAlign::Right,
    });

    shapes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::all_shapes_finite;

    fn sample_beams_data() -> BeamsData {
        let strands = vec![
            ProcessStrand {
                process: "updater_x.exe".into(),
                bytes_per_min: (0..60).map(|m| if m == 12 { 120_000 } else { 8_000 }).collect(),
                has_alert: true,
            },
            ProcessStrand {
                process: "node.exe".into(),
                bytes_per_min: (0..60).map(|m| if m == 50 { 240_000 } else { 20_000 }).collect(),
                has_alert: true,
            },
        ];
        let alerts = vec![
            AlertBeam {
                id: 101,
                minute: 12.0,
                verdict: BeamVerdict::Sus,
                process: "updater_x.exe".into(),
                conns: 1,
                risk: 87,
                dest: "203.0.113.77".into(),
                port: 4444,
                time_label: "13:14:11".into(),
                inbound: false,
                details: vec![("Signer".into(), "none".into())],
            },
            AlertBeam {
                id: 102,
                minute: 50.0,
                verdict: BeamVerdict::Unusual,
                process: "node.exe".into(),
                conns: 40,
                risk: 35,
                dest: "198.51.100.200".into(),
                port: 9999,
                time_label: "13:52:40".into(),
                inbound: false,
                details: vec![("Protocol".into(), "UDP".into())],
            },
        ];
        BeamsData { strands, alerts }
    }

    #[test]
    fn fibre_count_is_function_of_conns_and_caps_at_40() {
        assert_eq!(beam_fibre_count(0), 10);
        assert_eq!(beam_fibre_count(1), 11);
        assert_eq!(beam_fibre_count(14), 28);
        assert_eq!(beam_fibre_count(40), 62);
        assert_eq!(beam_fibre_count(200), 62);

        let data = sample_beams_data();
        let out = layout_beams(&data, (526.0, 756.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert_eq!(out.beam_hits[0].fibre_count, beam_fibre_count(1));
        assert_eq!(out.beam_hits[1].fibre_count, beam_fibre_count(40));

        // Beam curves (fibres + 1 luminous spine per alert) use LinearGradient strokes.
        let beam_curve_count = out
            .shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Path {
                        stroke: Some(Stroke {
                            brush: Brush::LinearGradient { .. },
                            ..
                        }),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(beam_curve_count, beam_fibre_count(1) + beam_fibre_count(40) + 2);
    }

    #[test]
    fn beam_end_position_matches_risk_ruler() {
        let data = BeamsData {
            strands: Vec::new(),
            alerts: vec![
                AlertBeam {
                    id: 1,
                    minute: 10.0,
                    verdict: BeamVerdict::New,
                    process: "a.exe".into(),
                    conns: 1,
                    risk: 0,
                    dest: "a.example".into(),
                    port: 443,
                    time_label: "13:00:00".into(),
                    inbound: false,
                    details: Vec::new(),
                },
                AlertBeam {
                    id: 2,
                    minute: 30.0,
                    verdict: BeamVerdict::Unusual,
                    process: "b.exe".into(),
                    conns: 2,
                    risk: 50,
                    dest: "b.example".into(),
                    port: 443,
                    time_label: "13:30:00".into(),
                    inbound: false,
                    details: Vec::new(),
                },
                AlertBeam {
                    id: 3,
                    minute: 50.0,
                    verdict: BeamVerdict::Sus,
                    process: "c.exe".into(),
                    conns: 3,
                    risk: 100,
                    dest: "c.example".into(),
                    port: 4444,
                    time_label: "13:50:00".into(),
                    inbound: false,
                    details: Vec::new(),
                },
            ],
        };
        let out = layout_beams(&data, (526.0, 756.0), None);
        assert!(all_shapes_finite(&out.shapes));

        let mid = (out.ruler_top_y + out.ruler_bottom_y) * 0.5;
        assert!((out.beam_hits[0].end_y - out.ruler_top_y).abs() < 0.01);
        assert!((out.beam_hits[1].end_y - mid).abs() < 0.01);
        assert!((out.beam_hits[2].end_y - out.ruler_bottom_y).abs() < 0.01);
        assert!(out.beam_hits[0].end_y < out.beam_hits[1].end_y);
        assert!(out.beam_hits[1].end_y < out.beam_hits[2].end_y);
    }

    #[test]
    fn hover_inside_beam_selects_it_dims_others_and_populates_card() {
        let data = sample_beams_data();
        let base = layout_beams(&data, (526.0, 756.0), None);
        let target = &base.beam_hits[0];
        let probe = Point::new(target.axis_x + 5.0, (target.start_y + target.end_y) * 0.5);

        let hovered = layout_beams(&data, (526.0, 756.0), Some(probe));
        assert!(all_shapes_finite(&hovered.shapes));
        assert_eq!(hovered.hovered_beam, Some(101));

        let card = hovered.hover_card.expect("hover card must be populated");
        assert_eq!(card.alert_id, 101);
        assert_eq!(card.risk, 87);
        assert!(card.high_risk);
        assert_eq!(card.endpoint_value, "203.0.113.77:4444");

        let card_shapes = layout_beam_hover_card(&card);
        assert!(all_shapes_finite(&card_shapes));
        assert!(card_shapes.iter().any(|s| matches!(
            s,
            Shape::Text { text, .. } if text == "Suspicious connection"
        )));

        // Verify the non-hovered beam's endpoint glow got dimmed (center alpha < 0.5),
        // AND hovering beam 0 highlights its source process strand in the top ribbon.
        assert_eq!(hovered.highlighted_strand_idx, Some(0));
        let endpoint_glows: Vec<f32> = hovered
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Circle {
                    radius,
                    fill: Some(Brush::RadialGradient { stops, .. }),
                    ..
                } if *radius >= 15.0 => stops.first().map(|st| st.color.a),
                _ => None,
            })
            .collect();
        assert_eq!(endpoint_glows.len(), 2);
        assert!(endpoint_glows[0] > 0.8, "hovered beam should stay bright");
        assert!(endpoint_glows[1] < 0.4, "other beam should be dimmed");
    }

    #[test]
    fn hover_card_never_covers_hovered_beam_label_and_clamps_inside_panel() {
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
        let data = BeamsData {
            strands: Vec::new(),
            alerts,
        };
        let (w, h) = (526.0, 756.0);
        let frame = BeamsFrame::new(&data, w, h).expect("frame");
        let base = layout_beams(&data, (w, h), None);

        for (hit, alert) in base.beam_hits.iter().zip(data.alerts.iter()) {
            let probe = Point::new(hit.axis_x, (hit.start_y + hit.end_y) * 0.5);
            let hovered = layout_beams(&data, (w, h), Some(probe));
            let card = hovered.hover_card.expect("card present");
            let r = card.card_rect;

            // Clamped strictly inside panel bounds.
            assert!(r.x >= 0.0 && r.x + r.w <= w, "card x out of panel for id={}", alert.id);
            assert!(r.y >= 0.0 && r.y + r.h <= h, "card y out of panel for id={}", alert.id);

            // Zero overlap with the hovered beam's label bounding box.
            let computed = ComputedBeam {
                alert,
                source_strand_idx: None,
                x: hit.axis_x,
                y0: hit.start_y,
                y_end: hit.end_y,
                fibre_count: hit.fibre_count,
                half_width: 10.0,
            };
            let label = beam_label_bounds(&computed, &frame, LanguageSetting::En);
            assert_eq!(
                rects_overlap_area(r, label),
                0.0,
                "hover card {:?} overlaps label {:?} for alert id={}",
                r,
                label,
                alert.id
            );
        }
    }

    #[test]
    fn hover_inside_ribbon_selects_process_strand() {
        let data = sample_beams_data();
        let base = layout_beams(&data, (526.0, 756.0), None);
        // Probe directly on the first beam's start point (which lies on updater_x.exe's strand).
        let target = &base.beam_hits[0];
        let hovered = layout_beams(
            &data,
            (526.0, 756.0),
            Some(Point::new(target.axis_x, target.start_y)),
        );
        assert!(all_shapes_finite(&hovered.shapes));
        let strand = hovered.hovered_strand.expect("ribbon hover should match strand");
        assert_eq!(strand.process, "updater_x.exe");
        assert!(hovered.hovered_beam.is_none());
    }

    #[test]
    fn layout_is_deterministic_across_calls() {
        let data = sample_beams_data();
        let first = layout_beams(&data, (526.0, 756.0), None);
        let second = layout_beams(&data, (526.0, 756.0), None);
        assert_eq!(first.shapes, second.shapes);
    }

    #[test]
    fn default_view_hides_beam_labels_and_hover_or_selection_shows_backed_label() {
        let data = sample_beams_data();
        let base = layout_beams(&data, (526.0, 756.0), None);
        assert!(all_shapes_finite(&base.shapes));

        // No destination/time beam labels are emitted when nothing is hovered or selected.
        let has_dest_1 = base
            .shapes
            .iter()
            .any(|s| matches!(s, Shape::Text { text, .. } if text == "203.0.113.77"));
        let has_dest_2 = base
            .shapes
            .iter()
            .any(|s| matches!(s, Shape::Text { text, .. } if text == "198.51.100.200"));
        assert!(!has_dest_1, "default view must not draw beam 1 label");
        assert!(!has_dest_2, "default view must not draw beam 2 label");

        // Hovering beam 1 draws ONLY beam 1's label plus a dark backing RoundRect.
        let hit0 = &base.beam_hits[0];
        let probe = Point::new(hit0.axis_x + 4.0, (hit0.start_y + hit0.end_y) * 0.5);
        let hovered = layout_beams(&data, (526.0, 756.0), Some(probe));
        assert!(
            hovered
                .shapes
                .iter()
                .any(|s| matches!(s, Shape::Text { text, .. } if text == "203.0.113.77"))
        );
        assert!(
            !hovered
                .shapes
                .iter()
                .any(|s| matches!(s, Shape::Text { text, .. } if text == "198.51.100.200"))
        );
        assert!(
            hovered
                .shapes
                .iter()
                .any(|s| matches!(s, Shape::RoundRect { fill: Some(Brush::Solid(_)), .. })),
            "hovered beam label should have a dark backing RoundRect"
        );

        // Selecting beam 2 keeps beam 2's label visible even without hover.
        let selected = layout_beams_with_selection(
            &data,
            (526.0, 756.0),
            None,
            Some(102),
            EffectsMode::Full,
            LanguageSetting::En,
        );
        assert!(
            !selected
                .shapes
                .iter()
                .any(|s| matches!(s, Shape::Text { text, .. } if text == "203.0.113.77"))
        );
        assert!(
            selected
                .shapes
                .iter()
                .any(|s| matches!(s, Shape::Text { text, .. } if text == "198.51.100.200"))
        );
    }

    #[test]
    fn hit_test_beam_picks_nearest_x_within_radius_and_checks_vertical_span() {
        let hits = vec![
            BeamHit {
                id: 1,
                axis_x: 100.0,
                start_y: 80.0,
                end_y: 300.0,
                rect: Rect::new(86.0, 70.0, 28.0, 250.0),
                fibre_count: 11,
            },
            BeamHit {
                id: 2,
                axis_x: 112.0,
                start_y: 80.0,
                end_y: 420.0,
                rect: Rect::new(98.0, 70.0, 28.0, 370.0),
                fibre_count: 20,
            },
        ];

        // Closer to beam 1 (dx=4 vs dx=8).
        assert_eq!(hit_test_beam(&hits, Point::new(104.0, 200.0), 14.0), Some(1));
        // Closer to beam 2 (dx=3 vs dx=9).
        assert_eq!(hit_test_beam(&hits, Point::new(109.0, 200.0), 14.0), Some(2));
        // Below beam 1's end_y+20 (320) -> only beam 2 matches.
        assert_eq!(hit_test_beam(&hits, Point::new(104.0, 360.0), 14.0), Some(2));
        // Outside horizontal radius -> None.
        assert_eq!(hit_test_beam(&hits, Point::new(140.0, 200.0), 14.0), None);
        // Above start_y - 10 -> None.
        assert_eq!(hit_test_beam(&hits, Point::new(100.0, 40.0), 14.0), None);
        // Non-finite point -> None.
        assert_eq!(hit_test_beam(&hits, Point::new(f32::NAN, 200.0), 14.0), None);
    }

    #[test]
    fn empty_data_and_tiny_sizes_do_not_panic() {
        let empty = BeamsData::default();
        let out = layout_beams(&empty, (526.0, 756.0), None);
        assert!(all_shapes_finite(&out.shapes));
        assert!(out.beam_hits.is_empty());
        assert!(out.hovered_beam.is_none());

        for sz in [(0.0, 0.0), (10.0, 10.0), (60.0, 80.0), (-5.0, 400.0)] {
            let tiny = layout_beams(&sample_beams_data(), sz, Some(Point::new(5.0, 5.0)));
            assert!(all_shapes_finite(&tiny.shapes));
            assert!(tiny.shapes.is_empty());
        }
    }

    #[test]
    fn beams_connect_visibly_to_strand_anchor_nodes_and_never_fade_to_zero_at_top() {
        let data = sample_beams_data();
        let out = layout_beams(&data, (526.0, 756.0), None);
        assert!(all_shapes_finite(&out.shapes));

        // Every beam must have a visible glowing anchor node right at `(axis_x, start_y)`.
        for hit in &out.beam_hits {
            let has_anchor = out.shapes.iter().any(|s| match s {
                Shape::Circle { center, radius, .. } => {
                    (center.x - hit.axis_x).abs() < 0.5
                        && (center.y - hit.start_y).abs() < 0.5
                        && *radius >= 2.0
                }
                _ => false,
            });
            assert!(has_anchor, "missing strand anchor node for beam {}", hit.id);
        }

        // No beam linear gradient should fade to alpha 0.0 at its top (offset 0.0).
        for shape in &out.shapes {
            if let Shape::Path {
                stroke:
                    Some(Stroke {
                        brush: Brush::LinearGradient { stops, .. },
                        ..
                    }),
                ..
            } = shape
            {
                let top_alpha = stops.first().map(|s| s.color.a).unwrap_or(0.0);
                assert!(
                    top_alpha >= 0.08,
                    "beam top stop should stay visibly connected to strand, got {top_alpha}"
                );
            }
        }
    }

    #[test]
    fn traffic_weights_scale_strands_and_pulses_move_only_in_full_mode() {
        let data = sample_beams_data();
        let weights = strand_traffic_weights(&data.strands);
        assert_eq!(weights.len(), 2);
        assert!(
            weights[1] > weights[0],
            "higher-traffic node.exe strand should weigh more than updater_x.exe"
        );

        // Simple mode emits zero ambient pulses.
        assert!(layout_beams_pulses(
            &data,
            (526.0, 756.0),
            None,
            None,
            1.5,
            EffectsMode::Simple
        )
        .is_empty());

        // Full mode emits finite moving pulses whose positions advance with `phase_secs`.
        let p_a = layout_beams_pulses(&data, (526.0, 756.0), None, None, 0.6, EffectsMode::Full);
        let p_b = layout_beams_pulses(&data, (526.0, 756.0), None, None, 1.4, EffectsMode::Full);
        assert!(!p_a.is_empty());
        assert!(all_shapes_finite(&p_a));
        assert!(all_shapes_finite(&p_b));
        assert_ne!(p_a, p_b, "ambient strand/beam pulses should travel over time");
    }
}
