//! Overview bottom chart: "Events per second" glow bundles (Version B).
//!
//! Ported from `design/mockup/index.html` (lines 375–444) and `examples/d2d_proto.rs`.
//! Only the 3 busiest event types (UDP, TCP connect, WFP 5156) fan into additive glow
//! bundles across each second's `[min..max]` 100 ms bucket spread; the quieter types
//! stay single thin lines so the lower range never tangles.

use std::collections::VecDeque;

use crate::config::LanguageSetting;
use crate::stats::{EventKind, EventRateSnapshot};
use crate::strings::{StrKey, t, tf1};
use crate::ui::anim::{ease_out_cubic, lerp};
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

/// Animation parameters passed to [`layout_events_animated`] for continuous time-axis scrolling
/// and smooth incoming-value easing (U2b).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct EventsAnimParams {
    /// Sub-second horizontal scroll fraction in `0.0..=1.0`.
    pub scroll_frac: f32,
    /// Continuous phase offset (seconds) so bundle sine waves travel smoothly with the curve.
    pub wave_phase: f32,
    /// Optional smoothly-eased Y-axis upper bound (`None` = compute directly from data).
    pub max_rate_override: Option<f32>,
    /// True when series points include an extra leading sample (`N + 1` points) for seamless
    /// conveyor-belt scrolling across snapshot boundaries.
    pub has_leading_sample: bool,
}

/// Pure-Rust continuous-scroll and value-easing state for the Overview "Events per second" chart.
///
/// Why a small queue: snapshots arrive about once a second but with jitter (core timer + 100 ms
/// IPC poll). Scrolling straight from "last" to "newest" made the chart stop when a snapshot was
/// late and jump when it was early (owner: "jalan, berenti, jalan lagi"). Instead the chart plays
/// back ~1 snapshot behind: the pair (`prev` -> `curr`) glides one column, and when it finishes the
/// next queued snapshot is taken with the leftover fraction carried over, so motion never resets.
/// Playback speed is nudged at most ±15% (slowly, via a filtered buffer depth) to keep about one
/// snapshot buffered, which is invisible but absorbs arrival jitter.
/// In `EffectsMode::Simple` or with Windows animations off, pass `instant = true` to keep step updates.
#[derive(Debug, Clone, Default)]
pub struct EventsInterpolator {
    prev: Option<EventsData>,
    curr: EventsData,
    /// Snapshots received but not yet scrolled in (oldest first).
    queue: VecDeque<EventsData>,
    /// Scroll progress of the current pair, `0.0..=1.0` (1.0 = settled / waiting).
    frac: f32,
    /// Kept as `frac * interval_sec` so the sampling helpers below stay unchanged.
    elapsed_sec: f32,
    interval_sec: f32,
    since_push_sec: f32,
    depth_filt: f32,
    scroll_epoch: f32,
    display_max_rate: f32,
    snapshot_gen: u64,
    initialized: bool,
}

/// Columns of buffered data playback tries to keep ahead (queued + unfinished part of the pair).
const TARGET_BUFFER_COLS: f32 = 1.5;
/// More than this many queued snapshots means we fell far behind: skip ahead (one visible jump).
const MAX_QUEUE: usize = 3;

impl EventsInterpolator {
    pub fn new() -> Self {
        Self {
            prev: None,
            curr: EventsData::default(),
            queue: VecDeque::new(),
            frac: 1.0,
            elapsed_sec: 1.0,
            interval_sec: 1.0,
            since_push_sec: 0.0,
            depth_filt: TARGET_BUFFER_COLS,
            scroll_epoch: 0.0,
            display_max_rate: 60.0,
            snapshot_gen: 1,
            initialized: false,
        }
    }

    /// Feed a new 1-second snapshot into the interpolator.
    pub fn push_snapshot(&mut self, next: EventsData, instant: bool) {
        if !self.initialized || instant {
            self.snapshot_gen = self.snapshot_gen.wrapping_add(1);
            self.display_max_rate = compute_target_max_rate(&next);
            self.prev = None;
            self.queue.clear();
            self.curr = next;
            self.frac = 1.0;
            self.elapsed_sec = self.interval_sec;
            self.since_push_sec = 0.0;
            self.initialized = true;
            return;
        }

        if self.since_push_sec > 0.25 {
            self.interval_sec = (self.interval_sec * 0.8
                + self.since_push_sec.clamp(0.5, 2.0) * 0.2)
                .clamp(0.5, 2.0);
        }
        self.since_push_sec = 0.0;
        self.queue.push_back(next);
        while self.queue.len() > MAX_QUEUE {
            self.advance_pair();
            self.frac = 0.0;
        }
    }

    /// Move to the next queued snapshot: `curr` becomes `prev`, the queue head becomes `curr`.
    fn advance_pair(&mut self) {
        if let Some(next) = self.queue.pop_front() {
            self.snapshot_gen = self.snapshot_gen.wrapping_add(1);
            self.scroll_epoch += 1.0;
            let previous = std::mem::replace(&mut self.curr, next);
            self.prev = Some(previous);
        }
    }

    /// Snap immediately to the latest snapshot (called when switching to Simple/instant mode).
    pub fn finish(&mut self) {
        if let Some(last) = self.queue.drain(..).last() {
            self.curr = last;
            self.snapshot_gen = self.snapshot_gen.wrapping_add(1);
        }
        self.prev = None;
        self.frac = 1.0;
        self.elapsed_sec = self.interval_sec;
        self.display_max_rate = compute_target_max_rate(&self.curr);
    }

    /// Advance the continuous scroll clock by `dt_ms` milliseconds.
    /// Returns `true` if the visual state changed and should be redrawn.
    pub fn tick(&mut self, dt_ms: f32, paused: bool) -> bool {
        if !self.initialized || paused || !dt_ms.is_finite() || dt_ms <= 0.0 {
            return false;
        }
        let dt_sec = (dt_ms / 1000.0).min(1.0);
        self.since_push_sec += dt_sec;
        let prev_frac = self.frac;
        let prev_gen = self.snapshot_gen;

        // Start only once one snapshot is buffered beyond the first pair, so the very first
        // glide already has a cushion against a late snapshot.
        let can_start = self.prev.is_some() || self.queue.len() >= 2;
        if can_start {
            let depth = self.queue.len() as f32 + (1.0 - self.frac);
            let a = 1.0 - (-dt_sec / 3.0).exp();
            self.depth_filt += (depth - self.depth_filt) * a;
            let k = (1.0 + 0.25 * (self.depth_filt - TARGET_BUFFER_COLS)).clamp(0.85, 1.15);
            self.frac += dt_sec / self.interval_sec.max(0.1) * k;
            while self.frac >= 1.0 {
                if self.queue.is_empty() {
                    self.frac = 1.0; // starved: hold until the next snapshot arrives
                    break;
                }
                self.advance_pair();
                self.frac -= 1.0;
            }
        }
        self.elapsed_sec = self.frac * self.interval_sec;

        let target_max = compute_target_max_rate(&self.curr);
        let prev_max = self.display_max_rate;
        let alpha = 1.0 - (-dt_sec * 7.0).exp();
        self.display_max_rate += (target_max - self.display_max_rate) * alpha;
        if (self.display_max_rate - target_max).abs() < 0.05 {
            self.display_max_rate = target_max;
        }

        (self.frac - prev_frac).abs() > 1e-5
            || self.snapshot_gen != prev_gen
            || (self.display_max_rate - prev_max).abs() > 1e-4
    }

    /// `true` while the chart has data to scroll; the UI keeps a steady frame cadence then.
    pub fn is_scrolling(&self) -> bool {
        self.initialized && (self.prev.is_some() || !self.queue.is_empty())
    }

    /// Quantized Y-axis upper bound (in tenths): the cached curve strip is redrawn when it changes.
    fn display_max_rate_key(&self) -> u32 {
        (self.display_max_rate.max(60.0) * 10.0).round() as u32
    }

    /// Stable cache key for the 1-second GPU-cached Events/s curve strip.
    pub fn strip_key(&self) -> u64 {
        (self.snapshot_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            ^ ((self.display_max_rate_key() as u64) << 16)
    }

    /// Lightweight live animation parameters + eased legend values (zero `Vec<EventRatePoint>`
    /// cloning) for 25 fps ambient frames when the 1-second GPU curve strip is already cached.
    pub fn sample_overlay_params(&self) -> (EventsAnimParams, Vec<u64>) {
        let Some(prev) = &self.prev else {
            let legend_vals = self
                .curr
                .series
                .iter()
                .map(|s| {
                    s.points
                        .last()
                        .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
                        .unwrap_or(0)
                })
                .collect();
            return (
                EventsAnimParams {
                    scroll_frac: 0.0,
                    wave_phase: self.scroll_epoch,
                    max_rate_override: self.initialized.then_some(self.display_max_rate),
                    has_leading_sample: false,
                },
                legend_vals,
            );
        };

        let scroll_frac = (self.elapsed_sec / self.interval_sec.max(0.1)).clamp(0.0, 1.0);
        let tip_t = ease_out_cubic(scroll_frac);
        let can_conveyor = !self.curr.series.is_empty()
            && self.curr.series.len() == prev.series.len()
            && self
                .curr
                .series
                .iter()
                .zip(prev.series.iter())
                .all(|(c, p)| c.points.len() >= 2 && c.points.len() == p.points.len());

        let legend_vals = if can_conveyor {
            self.curr
                .series
                .iter()
                .zip(prev.series.iter())
                .map(|(c, p)| {
                    let n = c.points.len();
                    let prev_last = sanitize_f32(p.points[n - 1].avg).max(0.0);
                    let curr_last = sanitize_f32(c.points[n - 1].avg).max(0.0);
                    lerp(prev_last, curr_last, tip_t).round() as u64
                })
                .collect()
        } else {
            self.curr
                .series
                .iter()
                .map(|s| {
                    s.points
                        .last()
                        .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
                        .unwrap_or(0)
                })
                .collect()
        };

        (
            EventsAnimParams {
                scroll_frac: if can_conveyor { scroll_frac } else { 0.0 },
                wave_phase: if can_conveyor {
                    self.scroll_epoch - 1.0
                } else {
                    self.scroll_epoch
                },
                max_rate_override: Some(self.display_max_rate),
                has_leading_sample: can_conveyor,
            },
            legend_vals,
        )
    }

    /// Reference to the current snapshot data (avoids cloning on GPU-strip cache hits).
    pub fn current(&self) -> &EventsData {
        &self.curr
    }

    /// Build the snapshot-static 61-point dataset used to rasterize the GPU curve strip ONCE per
    /// second, paired with the live `scroll_frac` and eased right-hand legend values.
    pub fn sample_for_strip(&self) -> (EventsData, EventsAnimParams, Vec<u64>) {
        let Some(prev) = &self.prev else {
            let legend_vals = self
                .curr
                .series
                .iter()
                .map(|s| {
                    s.points
                        .last()
                        .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
                        .unwrap_or(0)
                })
                .collect();
            return (
                self.curr.clone(),
                EventsAnimParams {
                    scroll_frac: 0.0,
                    wave_phase: self.scroll_epoch,
                    max_rate_override: self.initialized.then_some(self.display_max_rate),
                    has_leading_sample: false,
                },
                legend_vals,
            );
        };

        let scroll_frac = (self.elapsed_sec / self.interval_sec.max(0.1)).clamp(0.0, 1.0);
        let tip_t = ease_out_cubic(scroll_frac);
        let can_conveyor = !self.curr.series.is_empty()
            && self.curr.series.len() == prev.series.len()
            && self
                .curr
                .series
                .iter()
                .zip(prev.series.iter())
                .all(|(c, p)| c.points.len() >= 2 && c.points.len() == p.points.len());

        if !can_conveyor {
            let legend_vals = self
                .curr
                .series
                .iter()
                .map(|s| {
                    s.points
                        .last()
                        .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
                        .unwrap_or(0)
                })
                .collect();
            return (
                self.curr.clone(),
                EventsAnimParams {
                    scroll_frac: 0.0,
                    wave_phase: self.scroll_epoch,
                    max_rate_override: Some(self.display_max_rate),
                    has_leading_sample: false,
                },
                legend_vals,
            );
        }

        let mut legend_vals = Vec::with_capacity(self.curr.series.len());
        let series = self
            .curr
            .series
            .iter()
            .zip(prev.series.iter())
            .map(|(c, p)| {
                let n = c.points.len();
                let prev_last = sanitize_f32(p.points[n - 1].avg).max(0.0);
                let curr_last = sanitize_f32(c.points[n - 1].avg).max(0.0);
                legend_vals.push(lerp(prev_last, curr_last, tip_t).round() as u64);

                let mut pts = Vec::with_capacity(n + 1);
                pts.push(p.points[0]);
                pts.extend_from_slice(&c.points);
                EventSeries {
                    name: c.name.clone(),
                    color: c.color,
                    bundle_procs: c.bundle_procs,
                    points: pts,
                }
            })
            .collect();

        let mut lost_per_sec = Vec::with_capacity(self.curr.lost_per_sec.len() + 1);
        lost_per_sec.push(prev.lost_per_sec.first().copied().unwrap_or(0));
        lost_per_sec.extend_from_slice(&self.curr.lost_per_sec);

        let marks = self
            .curr
            .marks
            .iter()
            .map(|m| ChartMark {
                sec_index: m.sec_index + 1,
                label: m.label.clone(),
                color: m.color,
            })
            .collect();

        (
            EventsData {
                series,
                lost_per_sec,
                marks,
                title: self.curr.title.clone(),
                status_text: self.curr.status_text.clone(),
            },
            EventsAnimParams {
                scroll_frac,
                wave_phase: self.scroll_epoch - 1.0,
                max_rate_override: Some(self.display_max_rate),
                has_leading_sample: true,
            },
            legend_vals,
        )
    }

    /// Build the interpolated [`EventsData`] and [`EventsAnimParams`] for the current frame.
    pub fn sample(&self) -> (EventsData, EventsAnimParams) {
        let Some(prev) = &self.prev else {
            return (
                self.curr.clone(),
                EventsAnimParams {
                    scroll_frac: 0.0,
                    wave_phase: self.scroll_epoch,
                    max_rate_override: self.initialized.then_some(self.display_max_rate),
                    has_leading_sample: false,
                },
            );
        };

        let scroll_frac = (self.elapsed_sec / self.interval_sec.max(0.1)).clamp(0.0, 1.0);
        // Ease any bucket revisions quickly (~280 ms) while the newest incoming tip eases across
        // the full second as it glides in from the right edge.
        let revise_t = ease_out_cubic((scroll_frac * 3.5).clamp(0.0, 1.0));
        let tip_t = ease_out_cubic(scroll_frac);

        let mut can_conveyor = !self.curr.series.is_empty()
            && self.curr.series.len() == prev.series.len();
        if can_conveyor {
            for (c, p) in self.curr.series.iter().zip(prev.series.iter()) {
                if c.points.len() < 2 || c.points.len() != p.points.len() {
                    can_conveyor = false;
                    break;
                }
            }
        }

        if !can_conveyor {
            return (
                self.curr.clone(),
                EventsAnimParams {
                    scroll_frac: 0.0,
                    wave_phase: self.scroll_epoch,
                    max_rate_override: Some(self.display_max_rate),
                    has_leading_sample: false,
                },
            );
        }

        let lerp_pt = |a: EventRatePoint, b: EventRatePoint, t: f32| EventRatePoint {
            avg: lerp(a.avg, b.avg, t),
            min: lerp(a.min, b.min, t),
            max: lerp(a.max, b.max, t),
        };

        let series = self
            .curr
            .series
            .iter()
            .zip(prev.series.iter())
            .map(|(c, p)| {
                let n = c.points.len();
                let mut pts = Vec::with_capacity(n + 1);
                // Slot 0: outgoing oldest sample sliding off the left edge.
                pts.push(p.points[0]);
                // Slots 1..n: previous[k] eased to current[k - 1] (zero jump at t=0, exact curr at t=1).
                for k in 1..n {
                    pts.push(lerp_pt(p.points[k], c.points[k - 1], revise_t));
                }
                // Slot n: brand-new incoming sample entering from the right edge.
                pts.push(lerp_pt(p.points[n - 1], c.points[n - 1], tip_t));
                EventSeries {
                    name: c.name.clone(),
                    color: c.color,
                    bundle_procs: c.bundle_procs,
                    points: pts,
                }
            })
            .collect();

        // Prepend the outgoing lost_per_sec[0] so red lost-event bands glide seamlessly with curves.
        let mut lost_per_sec = Vec::with_capacity(self.curr.lost_per_sec.len() + 1);
        lost_per_sec.push(prev.lost_per_sec.first().copied().unwrap_or(0));
        lost_per_sec.extend_from_slice(&self.curr.lost_per_sec);

        // Shift marks by +1 to match the leading sample slot so they glide smoothly left too.
        let marks = self
            .curr
            .marks
            .iter()
            .map(|m| ChartMark {
                sec_index: m.sec_index + 1,
                label: m.label.clone(),
                color: m.color,
            })
            .collect();

        (
            EventsData {
                series,
                lost_per_sec,
                marks,
                title: self.curr.title.clone(),
                status_text: self.curr.status_text.clone(),
            },
            EventsAnimParams {
                scroll_frac,
                // Subtract 1 because index k in the 61-point buffer corresponds to old index k-1.
                wave_phase: self.scroll_epoch - 1.0,
                max_rate_override: Some(self.display_max_rate),
                has_leading_sample: true,
            },
        )
    }
}

fn compute_target_max_rate(data: &EventsData) -> f32 {
    let peak_observed = data
        .series
        .iter()
        .flat_map(|s| s.points.iter())
        .map(|p| sanitize_f32(p.avg))
        .fold(0.0_f32, f32::max);
    if peak_observed <= 60.0 {
        60.0
    } else {
        ((peak_observed / 20.0).ceil() * 20.0).max(60.0)
    }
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
    /// Number of visible time-axis slots (`sec_count - 1` normally, `sec_count - 2` with a leading sample).
    axis_span: usize,
    scroll_frac: f32,
    wave_phase: f32,
    has_leading_sample: bool,
}

impl ChartFrame {
    /// Static X position for axis ticks (`0..=axis_span`).
    fn axis_x(&self, slot: usize) -> f32 {
        let denom = self.axis_span.max(1) as f32;
        let clamped = slot.min(self.axis_span) as f32;
        self.x0 + (clamped / denom) * (self.x1 - self.x0)
    }

    /// Animated X position for data sample index `sec` (glides left by `scroll_frac` columns).
    fn ex(&self, sec: usize) -> f32 {
        let denom = self.axis_span.max(1) as f32;
        let shifted = sec as f32 - self.scroll_frac;
        self.x0 + (shifted / denom) * (self.x1 - self.x0)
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
    layout_events_animated(data, size, hover, effects, lang, EventsAnimParams::default())
}

/// Animated variant of [`layout_events_with_options`] applying continuous sub-second time-axis
/// scrolling and smoothly-eased Y scaling from `anim`.
pub fn layout_events_animated(
    data: &EventsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
    anim: EventsAnimParams,
) -> EventsLayout {
    let (mut static_shapes, dynamic_shapes, plot_rect, hovered) =
        layout_events_split(data, size, hover, effects, lang, anim);
    static_shapes.extend(dynamic_shapes);
    EventsLayout {
        shapes: static_shapes,
        plot_rect,
        hovered,
    }
}

/// Geometry of the GPU-cached horizontally scrolling Events/s curve strip (in local panel DIPs).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct EventsStripLayout {
    pub clip_rect: Rect,
    pub strip_size: (f32, f32),
    pub draw_origin: Point,
}

/// Compute the static axes, GPU strip geometry, optional strip shapes (only when `build_strip` is
/// `true`), and ultra-lightweight overlay shapes (lost bands, marks, legend, crosshair — zero
/// Bezier paths) for the Events/s panel.
#[allow(clippy::too_many_arguments)]
pub fn layout_events_strip_parts(
    data: &EventsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
    anim: EventsAnimParams,
    legend_override: Option<&[u64]>,
    build_strip: bool,
) -> (
    Vec<Shape>,
    Option<EventsStripLayout>,
    Vec<Shape>,
    Vec<Shape>,
    Option<EventsHoverInfo>,
) {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    if w < 24.0 || h < 24.0 {
        return (Vec::new(), None, Vec::new(), Vec::new(), None);
    }

    let Some(frame) = compute_frame(data, w, h, anim) else {
        return (Vec::new(), None, Vec::new(), Vec::new(), None);
    };

    let mut static_shapes = Vec::with_capacity(48);
    push_header(&mut static_shapes, data, &frame, lang);
    push_x_axis(&mut static_shapes, &frame, lang);

    // Compute strip bounds with vertical headroom for 24 DIP peak radial flares.
    let top_pad = 24.0_f32.min(frame.y0);
    let clip_y = frame.y0 - top_pad;
    let clip_h = (frame.y1 - clip_y + 4.0).max(4.0);
    let col_w = (frame.x1 - frame.x0) / frame.axis_span.max(1) as f32;
    let strip_w = (frame.x1 - frame.x0) + if frame.has_leading_sample { col_w + 4.0 } else { 4.0 };
    let strip_layout = EventsStripLayout {
        clip_rect: Rect::new(frame.x0, clip_y, frame.x1 - frame.x0, clip_h),
        strip_size: (strip_w, clip_h),
        draw_origin: Point::new(frame.x0 - frame.scroll_frac * col_w, clip_y),
    };

    let mut strip_shapes = Vec::new();
    if build_strip {
        // Rasterize the 61-point curves at `scroll_frac = 0.0` in strip-local coordinates so the
        // GPU can translate the cached bitmap smoothly across the entire 1-second interval.
        let strip_frame = ChartFrame {
            scroll_frac: 0.0,
            ..frame
        };
        strip_shapes.reserve(128);
        push_series(&mut strip_shapes, &data.series, &strip_frame, effects);
        crate::ui::shapes::translate_shapes(&mut strip_shapes, -frame.x0, -clip_y);
    }

    let mut overlay_shapes = Vec::with_capacity(48);
    // Not in the cached backdrop: while the scale eases to a new peak, the whole Overview would be
    // redrawn on every frame.
    push_y_axis(&mut overlay_shapes, &frame);
    let need_lost_clip = !data.lost_per_sec.is_empty() && data.lost_per_sec.iter().any(|&n| n > 0);
    if need_lost_clip {
        overlay_shapes.push(Shape::PushClipRoundRect {
            rect: Rect::new(frame.x0, frame.y0, frame.x1 - frame.x0, frame.y1 - frame.y0),
            radius: 0.0,
        });
        push_lost_bands(&mut overlay_shapes, &data.lost_per_sec, &frame);
        overlay_shapes.push(Shape::PopClip);
    }
    push_marks(&mut overlay_shapes, &data.marks, &frame);
    if frame.show_legend {
        push_legend_with_values(&mut overlay_shapes, &data.series, &frame, legend_override);
    }

    let hovered = compute_hover(data, &frame, hover);
    if let Some(info) = &hovered {
        overlay_shapes.push(Shape::Line {
            from: Point::new(info.cursor_x, frame.y0),
            to: Point::new(info.cursor_x, frame.y1),
            color: Color::rgba8(160, 190, 220, 0.35),
            width: 1.0,
            dash: DashKind::Mark,
            blend: BlendMode::Normal,
        });
    }

    (
        static_shapes,
        Some(strip_layout),
        strip_shapes,
        overlay_shapes,
        hovered,
    )
}

/// Split Events/s shapes into `(static_axes_shapes, dynamic_data_shapes, plot_rect, hovered)` so
/// the Overview ambient loop can cache the static frame + grid once and redraw only the moving
/// curves/marks/legend at 30 fps while keeping UI CPU under 3%.
pub fn layout_events_split(
    data: &EventsData,
    size: (f32, f32),
    hover: Option<Point>,
    effects: EffectsMode,
    lang: LanguageSetting,
    anim: EventsAnimParams,
) -> (Vec<Shape>, Vec<Shape>, Rect, Option<EventsHoverInfo>) {
    let (w, h) = (sanitize_f32(size.0), sanitize_f32(size.1));
    if w < 24.0 || h < 24.0 {
        return (Vec::new(), Vec::new(), Rect::new(0.0, 0.0, 0.0, 0.0), None);
    }

    let Some(frame) = compute_frame(data, w, h, anim) else {
        return (Vec::new(), Vec::new(), Rect::new(0.0, 0.0, 0.0, 0.0), None);
    };

    let mut static_shapes = Vec::with_capacity(48);
    push_header(&mut static_shapes, data, &frame, lang);
    push_axes(&mut static_shapes, &frame, lang);

    let mut dyn_shapes = Vec::with_capacity(180);
    let need_plot_clip = frame.has_leading_sample || frame.scroll_frac > 0.001;
    if need_plot_clip {
        dyn_shapes.push(Shape::PushClipRoundRect {
            rect: Rect::new(frame.x0, frame.y0 - 4.0, frame.x1 - frame.x0, frame.y1 - frame.y0 + 8.0),
            radius: 0.0,
        });
    }
    push_lost_bands(&mut dyn_shapes, &data.lost_per_sec, &frame);
    push_series(&mut dyn_shapes, &data.series, &frame, effects);
    if need_plot_clip {
        dyn_shapes.push(Shape::PopClip);
    }
    push_marks(&mut dyn_shapes, &data.marks, &frame);
    if frame.show_legend {
        push_legend(&mut dyn_shapes, &data.series, &frame);
    }

    let hovered = compute_hover(data, &frame, hover);
    if let Some(info) = &hovered {
        dyn_shapes.push(Shape::Line {
            from: Point::new(info.cursor_x, frame.y0),
            to: Point::new(info.cursor_x, frame.y1),
            color: Color::rgba8(160, 190, 220, 0.35),
            width: 1.0,
            dash: DashKind::Mark,
            blend: BlendMode::Normal,
        });
    }

    (static_shapes, dyn_shapes, frame.plot_rect(), hovered)
}

fn compute_frame(data: &EventsData, w: f32, h: f32, anim: EventsAnimParams) -> Option<ChartFrame> {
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

    let max_rate = anim
        .max_rate_override
        .filter(|v| v.is_finite() && *v >= 60.0)
        .unwrap_or_else(|| compute_target_max_rate(data));

    let min_secs = if anim.has_leading_sample { 61 } else { 60 };
    let sec_count = data
        .series
        .iter()
        .map(|s| s.points.len())
        .chain(std::iter::once(data.lost_per_sec.len()))
        .max()
        .unwrap_or(0)
        .max(min_secs);
    let axis_span = if anim.has_leading_sample {
        sec_count.saturating_sub(2).max(1)
    } else {
        sec_count.saturating_sub(1).max(1)
    };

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
        axis_span,
        scroll_frac: sanitize_f32(anim.scroll_frac).clamp(0.0, 1.0),
        wave_phase: sanitize_f32(anim.wave_phase),
        has_leading_sample: anim.has_leading_sample,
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
    push_y_axis(shapes, f);
    push_x_axis(shapes, f, lang);
}

fn push_y_axis(shapes: &mut Vec<Shape>, f: &ChartFrame) {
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
}

fn push_x_axis(shapes: &mut Vec<Shape>, f: &ChartFrame, lang: LanguageSetting) {
    // X-axis time labels (-59s, -44s, -29s, -14s, now).
    let last = f.axis_span;
    let ticks = [0usize, last / 4, last / 2, (last * 3) / 4, last];
    for &sec in &ticks {
        let x = f.axis_x(sec);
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
                        let wave = ((sec as f32 + f.wave_phase) / 4.0 + phase).sin() * 0.35;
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
        if x < f.x0 - 2.0 || x > f.x1 + 2.0 {
            continue;
        }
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
    push_legend_with_values(shapes, series, f, None);
}

fn push_legend_with_values(
    shapes: &mut Vec<Shape>,
    series: &[EventSeries],
    f: &ChartFrame,
    override_vals: Option<&[u64]>,
) {
    let legend_x = f.x1 + 18.0;
    let right = f.w - f.pad_x;
    let row_step = ((f.y1 - f.y0 - 4.0) / (series.len().max(1) as f32)).clamp(15.0, 22.0);

    for (k, s) in series.iter().enumerate() {
        let baseline_y = f.y0 + 10.0 + (k as f32) * row_step;
        let is_bundle = s.bundle_procs > 0;
        let current_val = override_vals
            .and_then(|vals| vals.get(k).copied())
            .unwrap_or_else(|| {
                s.points
                    .last()
                    .map(|d| sanitize_f32(d.avg).max(0.0).round() as u64)
                    .unwrap_or(0)
            });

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
    let last_slot = f.axis_span;
    let frac = ((p.x - f.x0) / (f.x1 - f.x0)).clamp(0.0, 1.0);
    let slot = (frac * last_slot as f32).round() as usize;
    let data_idx = if f.has_leading_sample {
        (slot + 1).min(f.sec_count.saturating_sub(1))
    } else {
        slot
    };
    let values = data
        .series
        .iter()
        .map(|s| {
            let v = s
                .points
                .get(data_idx)
                .map(|pt| sanitize_f32(pt.avg))
                .unwrap_or(0.0);
            (s.name.clone(), v)
        })
        .collect();
    let lost = data.lost_per_sec.get(data_idx).copied().unwrap_or(0);

    Some(EventsHoverInfo {
        sec_index: slot,
        seconds_ago: last_slot.saturating_sub(slot),
        cursor_x: f.axis_x(slot),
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

    #[test]
    fn events_interpolator_scrolls_continuously_and_respects_instant_mode() {
        let snap1 = sample_events_data();
        let mut snap2 = snap1.clone();
        for s in &mut snap2.series {
            s.points.remove(0);
            s.points.push(EventRatePoint {
                avg: 48.0,
                min: 38.0,
                max: 58.0,
            });
        }

        // Smooth mode: pushing second snapshot starts a 0..1 continuous scroll with 61 points.
        let mut interp = EventsInterpolator::new();
        interp.push_snapshot(snap1.clone(), false);
        assert!(!interp.is_scrolling());

        // One snapshot alone is not enough to start: playback waits for a one-snapshot cushion.
        interp.push_snapshot(snap2.clone(), false);
        assert!(interp.is_scrolling());
        interp.tick(100.0, false);
        let (_, p_wait) = interp.sample();
        assert!(!p_wait.has_leading_sample);

        let mut snap3 = snap2.clone();
        for s in &mut snap3.series {
            s.points.remove(0);
            s.points.push(EventRatePoint { avg: 30.0, min: 20.0, max: 40.0 });
        }
        interp.push_snapshot(snap3.clone(), false);
        // Tiny tick: takes the first pair (snap1 -> snap2) with ~0 progress.
        interp.tick(0.5, false);

        let (d0, p0) = interp.sample();
        assert!(p0.has_leading_sample);
        assert!(p0.scroll_frac < 0.01);
        assert_eq!(d0.series[0].points.len(), 61);
        // At t=0.0, slot 0..59 matches snap1[0..59] (zero jump on arrival).
        assert!((d0.series[0].points[0].avg - snap1.series[0].points[0].avg).abs() < 1e-3);
        assert!((d0.series[0].points[59].avg - snap1.series[0].points[59].avg).abs() < 1e-3);

        // Halfway through the second: scrolled left 0.5 columns, finite shapes emitted.
        assert!(interp.tick(500.0, false));
        let (d_mid, p_mid) = interp.sample();
        assert!((p_mid.scroll_frac - 0.5).abs() < 0.02);
        let out_mid = layout_events_animated(
            &d_mid,
            (780.0, 160.0),
            None,
            EffectsMode::Full,
            LanguageSetting::En,
            p_mid,
        );
        assert!(all_shapes_finite(&out_mid.shapes));

        // Past the end of the pair: motion carries straight into the queued pair (snap2 -> snap3)
        // instead of stopping, with the leftover fraction kept (no reset to 0).
        interp.tick(600.0, false);
        let (d1, p1) = interp.sample();
        assert!(p1.scroll_frac > 0.02 && p1.scroll_frac < 0.25, "carried frac {}", p1.scroll_frac);
        assert!((d1.series[0].points[59].avg - 48.0).abs() < 1.0);

        // Starved (no new snapshot): holds at the end of the pair, never runs past the data.
        interp.tick(250.0, false);
        interp.tick(250.0, false);
        interp.tick(250.0, false);
        interp.tick(250.0, false);
        let (d_end, p_end) = interp.sample();
        assert!((p_end.scroll_frac - 1.0).abs() < 1e-3);
        assert!((d_end.series[0].points[60].avg - 30.0).abs() < 1e-3);

        // Instant / Simple mode snaps immediately without scrolling.
        let mut step_interp = EventsInterpolator::new();
        step_interp.push_snapshot(snap1, true);
        step_interp.push_snapshot(snap2, true);
        assert!(!step_interp.is_scrolling());
        let (_, p_step) = step_interp.sample();
        assert!(!p_step.has_leading_sample);
        assert_eq!(p_step.scroll_frac, 0.0);
    }
}
