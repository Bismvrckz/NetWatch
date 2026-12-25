//! Continuous motion for the "Connection activity" ribbon (same idea as `EventsInterpolator`).
//!
//! Snapshots arrive about once a second. Drawing them directly made strands jump: the newest
//! minute grew in steps, the whole ribbon hopped one column at every minute change, and the Y
//! scale snapped. Here the snapshot is only a *target*: the time axis runs on a local clock that
//! never resets, and bytes, scale and beam positions ease toward the target every frame.

use super::beams::{BeamsData, ribbon_max};

/// 60 visible minutes, plus old ones that must slide out past the left edge before being dropped.
const MAX_SLOTS: usize = 63;
/// Easing time constant for values (seconds): spreads each 1 s snapshot step over the next second.
const EASE_SEC: f32 = 0.6;
/// If the local clock is off by more than this (sleep, hidden window), jump instead of easing.
const SNAP_MINUTES: f64 = 0.1;

#[derive(Debug, Clone, Default)]
pub struct BeamsInterpolator {
    shown: BeamsData,
    target: BeamsData,
    initialized: bool,
}

impl BeamsInterpolator {
    /// What to draw this frame.
    pub fn data(&self) -> &BeamsData {
        &self.shown
    }

    /// Jump straight to the latest snapshot.
    pub fn finish(&mut self) {
        self.shown = self.target.clone();
    }

    pub fn push_snapshot(&mut self, mut next: BeamsData, instant: bool) {
        next.scale_max = Some(ribbon_max(&next.strands));
        self.target = next;
        let next = &self.target;

        let new_minutes = next.clock.last_min - self.shown.clock.last_min;
        let clock_off = (next.clock.now_min - self.shown.clock.now_min).abs();
        if !self.initialized || instant || clock_off > SNAP_MINUTES || !(0.0..=1.0).contains(&new_minutes)
        {
            self.initialized = true;
            self.finish();
            return;
        }

        // Keep every strand at its index, because colour and wave phase depend on it. A strand
        // that left the top list gives its place to a newcomer.
        let old = std::mem::take(&mut self.shown.strands);
        let mut newcomers = next
            .strands
            .iter()
            .filter(|t| !old.iter().any(|s| s.process == t.process))
            .collect::<Vec<_>>()
            .into_iter();
        let mut strands = Vec::with_capacity(next.strands.len());
        for mut s in old {
            if let Some(t) = next.strands.iter().find(|t| t.process == s.process) {
                if new_minutes > 0.0 {
                    s.bytes_per_min.push(0.0);
                    let extra = s.bytes_per_min.len().saturating_sub(MAX_SLOTS);
                    s.bytes_per_min.drain(..extra);
                }
                s.has_alert = t.has_alert;
                strands.push(s);
            } else if let Some(t) = newcomers.next() {
                strands.push(t.clone());
            }
        }
        strands.extend(newcomers.cloned());

        let mut alerts = next.alerts.clone();
        for a in &mut alerts {
            if let Some(prev) = self.shown.alerts.iter().find(|p| p.id == a.id) {
                a.minute = prev.minute;
            }
        }
        self.shown.strands = strands;
        self.shown.alerts = alerts;
        self.shown.clock.last_min = next.clock.last_min;
    }

    /// Advance by one frame.
    pub fn tick(&mut self, dt_ms: f32) {
        if !self.initialized || !dt_ms.is_finite() || dt_ms <= 0.0 {
            return;
        }
        // Follow the core clock at 0.5x..1.5x speed: arrival jitter never stops or reverses time.
        let dt_min = f64::from(dt_ms) / 60_000.0;
        self.target.clock.now_min += dt_min;
        let behind = self.target.clock.now_min - (self.shown.clock.now_min + dt_min);
        self.shown.clock.now_min += dt_min + (behind * 0.05).clamp(-0.5 * dt_min, 0.5 * dt_min);

        let a = 1.0 - (-dt_ms / 1000.0 / EASE_SEC).exp();
        for s in &mut self.shown.strands {
            let Some(t) = self.target.strands.iter().find(|t| t.process == s.process) else {
                continue;
            };
            // Both end at the same minute, but `s` may hold extra old minutes at the front.
            for (v, &to) in s.bytes_per_min.iter_mut().rev().zip(t.bytes_per_min.iter().rev()) {
                *v = ease_log(*v, to, a);
            }
        }
        if let (Some(v), Some(to)) = (self.shown.scale_max.as_mut(), self.target.scale_max) {
            *v = ease_log(*v, to, a);
        }
        for (s, t) in self.shown.alerts.iter_mut().zip(&self.target.alerts) {
            s.minute += (t.minute - s.minute) * a;
        }
    }
}

/// Ease on the ribbon's log scale, so the on-screen height moves evenly.
fn ease_log(from: f32, to: f32, a: f32) -> f32 {
    if from == to {
        return to;
    }
    let (f, t) = (from.max(0.0).ln_1p(), to.max(0.0).ln_1p());
    if (t - f).abs() < 1e-3 {
        return to;
    }
    (f + (t - f) * a).exp_m1()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::layout::beams::{ProcessStrand, RibbonClock, layout_beams};
    use crate::ui::shapes::{PathSegment, Shape};

    /// Core-side view at `secs`: 40 KB/s with a burst, bucketed per minute like `stats.rs`.
    fn snapshot_at(secs: f64) -> BeamsData {
        let last = (secs / 60.0).floor();
        let bytes_at = |minute: f64| -> f32 {
            let elapsed = (secs - minute * 60.0).clamp(0.0, 60.0) as f32;
            let rate = if minute as i64 % 7 == 3 { 400_000.0 } else { 40_000.0 };
            elapsed * rate
        };
        BeamsData {
            strands: vec![ProcessStrand {
                process: "a.exe".into(),
                bytes_per_min: (0..60).map(|i| bytes_at(last - 59.0 + i as f64)).collect(),
                has_alert: false,
            }],
            clock: RibbonClock { now_min: secs / 60.0, last_min: last },
            ..Default::default()
        }
    }

    /// Height of the drawn core strand at fixed x positions.
    fn sampled_ys(data: &BeamsData) -> Vec<f32> {
        let shapes = layout_beams(data, (526.0, 756.0), None).shapes;
        let paths: Vec<_> = shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Path { start, segments, .. } => Some((start, segments)),
                _ => None,
            })
            .collect();
        let (start, segments) = paths[1];
        let mut pts = vec![*start];
        for seg in segments {
            if let PathSegment::CubicTo { end, .. } = seg {
                pts.push(*end);
            }
        }
        (0..=390)
            .map(|dx| {
                let x = (64.0 + dx as f32).min(pts[pts.len() - 1].x);
                let i = pts.partition_point(|p| p.x < x).clamp(1, pts.len() - 1);
                let (a, b) = (pts[i - 1], pts[i]);
                a.y + (b.y - a.y) * ((x - a.x) / (b.x - a.x).max(1e-4)).clamp(0.0, 1.0)
            })
            .collect()
    }

    #[test]
    fn ribbon_never_jumps_across_minute_changes_with_late_snapshots() {
        let start = 70.0 * 60.0 + 50.0;
        let mut interp = BeamsInterpolator::default();
        interp.push_snapshot(snapshot_at(start), false);
        let (dt, mut t, mut next_push) = (1.0 / 60.0, start, start + 1.0);
        let mut prev = sampled_ys(interp.data());
        let mut prev_now = interp.data().clock.now_min;
        let mut n = 0;
        while t < start + 140.0 {
            t += dt;
            if t >= next_push {
                interp.push_snapshot(snapshot_at(t), false);
                n += 1;
                next_push += [0.85, 1.3, 1.0, 0.9][n % 4]; // uneven arrival, like the real app
            }
            interp.tick(dt as f32 * 1000.0);
            let now = interp.data().clock.now_min;
            assert!(now > prev_now, "time must never stop or go back");
            prev_now = now;
            let ys = sampled_ys(interp.data());
            let jump = ys.iter().zip(&prev).map(|(a, b)| (a - b).abs()).fold(0.0, f32::max);
            assert!(jump < 1.0, "strand jumped {jump} DIP in one frame at t={}", t - start);
            prev = ys;
        }
        assert!((interp.data().clock.now_min - t / 60.0).abs() < 0.02);
    }

    #[test]
    fn strands_keep_their_index_and_newcomer_takes_the_free_place() {
        let strand = |name: &str| ProcessStrand {
            process: name.into(),
            bytes_per_min: vec![1000.0; 60],
            has_alert: false,
        };
        let data = |names: &[&str]| BeamsData {
            strands: names.iter().map(|n| strand(n)).collect(),
            ..Default::default()
        };
        let mut interp = BeamsInterpolator::default();
        interp.push_snapshot(data(&["a", "b", "c"]), false);
        interp.push_snapshot(data(&["d", "c", "a"]), false);
        let names: Vec<_> = interp.data().strands.iter().map(|s| s.process.as_str()).collect();
        assert_eq!(names, ["a", "d", "c"]);
    }
}
