//! Pure Rust chart layout modules (data -> `Vec<Shape>` + hit-test info).
//!
//! Nothing in this directory imports Win32 or Direct2D types, so every chart can be
//! unit-tested without a GPU or display and rendered by any 2D backend.

pub mod beams;
pub mod beams_motion;
pub mod events;
pub mod flow;
pub mod frame;
pub mod proc_traffic;

/// Small deterministic PRNG (Park-Miller LCG, same multiplier as the HTML mockup).
///
/// Why not `rand`? Layouts must be 100% reproducible per alert ID so curved fibres
/// never flicker between frames, and a tiny self-contained LCG keeps the math clear.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Lcg {
    state: u64,
}

impl Lcg {
    /// Create a seeded generator. Zero or multiples of the modulus are avoided so
    /// the sequence never gets stuck at 0.
    pub(crate) fn new(seed: u64) -> Self {
        const MODULUS: u64 = 2_147_483_647;
        // Mix bits lightly so consecutive IDs (1, 2, 3...) get distinct wobble patterns.
        let mixed = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 16);
        let s = (mixed % (MODULUS - 1)) + 1;
        Self { state: s }
    }

    /// Next uniform float in `(0.0, 1.0)`.
    pub(crate) fn next_f32(&mut self) -> f32 {
        const MODULUS: u64 = 2_147_483_647;
        self.state = (self.state * 16_807) % MODULUS;
        (self.state as f64 / MODULUS as f64) as f32
    }
}

/// Replace NaN/Inf with `0.0` so malformed input can never leak into shape geometry.
#[inline]
pub(crate) fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}

/// Map a sample's wall-clock age (`age_secs = now_secs - sample_time_secs`) onto a horizontal
/// time axis `[x0, x1]` covering `window_secs` seconds.
///
/// - `age_secs == 0.0` ("now") maps to `x1` (right edge).
/// - `age_secs == window_secs` (oldest edge) maps to `x0` (left edge).
/// - Ages outside `[0, window_secs]` extrapolate linearly (never clamped) so incoming points at
///   the right edge and outgoing points at the left edge glide at a strictly constant velocity
///   under the plot clip rect.
#[inline]
pub fn time_age_to_x(age_secs: f64, window_secs: f64, x0: f32, x1: f32) -> f32 {
    if !age_secs.is_finite() || !window_secs.is_finite() || window_secs <= 0.0 {
        return sanitize_f32(x1);
    }
    let span = sanitize_f32(x1) - sanitize_f32(x0);
    let frac = 1.0 - (age_secs / window_secs);
    sanitize_f32(x0) + (frac as f32) * span
}

/// Convenience wrapper computing `x = f(now_secs - sample_time_secs)` for wall-clock scrolling.
#[inline]
pub fn sample_time_to_x(
    now_secs: f64,
    sample_time_secs: f64,
    window_secs: f64,
    x0: f32,
    x1: f32,
) -> f32 {
    if !now_secs.is_finite() || !sample_time_secs.is_finite() {
        return sanitize_f32(x1);
    }
    time_age_to_x(now_secs - sample_time_secs, window_secs, x0, x1)
}

/// Format byte counts compactly for chart axis labels (`"0"`, `"640 KB"`, `"1.2 MB"`).
pub(crate) fn format_bytes_short(bytes: u64) -> String {
    if bytes == 0 {
        return "0".to_string();
    }
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::{Point, all_shapes_finite};

    #[test]
    fn sample_time_to_x_maps_endpoints_and_moves_at_constant_wall_clock_velocity() {
        let x0 = 40.0_f32;
        let x1 = 630.0_f32;
        let window = 59.0_f64; // 10.0 DIP per second

        // age = 0 -> right edge (now); age = window -> left edge (-59s)
        assert!((sample_time_to_x(100.0, 100.0, window, x0, x1) - x1).abs() < 1e-4);
        assert!((sample_time_to_x(100.0, 41.0, window, x0, x1) - x0).abs() < 1e-4);

        // Constant velocity: every 0.25 s shifts X left by exactly 2.5 DIP (no easing, no clamping).
        let sample_t = 95.0;
        let mut prev_x = sample_time_to_x(94.5, sample_t, window, x0, x1);
        assert!(prev_x > x1, "future/buffered sample starts off right edge");
        for step in 1..=20 {
            let now = 94.5 + step as f64 * 0.25;
            let x = sample_time_to_x(now, sample_t, window, x0, x1);
            let dx = x - prev_x;
            assert!(
                (dx - (-2.5)).abs() < 1e-3,
                "expected constant dx=-2.5 at step {step}, got {dx}"
            );
            prev_x = x;
        }

        // Works for 60-minute (3600 s) window as well.
        let x_now = time_age_to_x(0.0, 3600.0, 64.0, 456.0);
        let x_half = time_age_to_x(1800.0, 3600.0, 64.0, 456.0);
        let x_old = time_age_to_x(3600.0, 3600.0, 64.0, 456.0);
        assert!((x_now - 456.0).abs() < 1e-4);
        assert!((x_half - 260.0).abs() < 1e-4);
        assert!((x_old - 64.0).abs() < 1e-4);

        // Non-finite / zero window falls back safely to finite x1.
        assert!(time_age_to_x(f64::NAN, 60.0, x0, x1).is_finite());
        assert!(time_age_to_x(5.0, 0.0, x0, x1).is_finite());
    }

    #[test]
    fn layouts_never_emit_nan_or_inf_even_with_non_finite_inputs() {
        let bad_hover = Some(Point::new(f32::NAN, f32::INFINITY));

        let ev = events::layout_events(
            &events::EventsData {
                series: vec![events::EventSeries {
                    name: "bad".into(),
                    color: crate::ui::shapes::Color::rgb8(92, 200, 255),
                    bundle_procs: 2,
                    points: vec![
                        events::EventRatePoint {
                            avg: f32::NAN,
                            min: f32::NEG_INFINITY,
                            max: f32::INFINITY,
                        };
                        10
                    ],
                }],
                ..Default::default()
            },
            (600.0, 200.0),
            bad_hover,
        );
        assert!(all_shapes_finite(&ev.shapes));

        let bm = beams::layout_beams(
            &beams::BeamsData {
                strands: Vec::new(),
                alerts: vec![beams::AlertBeam {
                    id: 7,
                    minute: f32::NAN,
                    verdict: beams::BeamVerdict::Sus,
                    process: "x.exe".into(),
                    conns: 5,
                    risk: 80,
                    dest: "1.2.3.4".into(),
                    port: 4444,
                    time_label: "12:00:00".into(),
                    inbound: false,
                    details: Vec::new(),
                }],
                ..Default::default()
            },
            (526.0, 756.0),
            bad_hover,
        );
        assert!(all_shapes_finite(&bm.shapes));

        let fl = flow::layout_flow(&flow::FlowData::default(), (f32::NAN, f32::INFINITY), bad_hover);
        assert!(all_shapes_finite(&fl.shapes));

        let pt = proc_traffic::layout_proc_traffic(
            &proc_traffic::ProcTrafficData {
                process_name: "x.exe".into(),
                minutes: vec![(100, 200); 60],
            },
            (960.0, 140.0),
            bad_hover,
        );
        assert!(all_shapes_finite(&pt.shapes));
    }
}
