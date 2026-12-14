//! Lightweight pure-Rust eased animation helper for NetWatch UI transitions (U1e).
//!
//! Zero Win32/Direct2D dependencies so interpolation, easing, and completion detection are
//! 100% unit-testable. The window loop only runs a 60 fps tick timer while [`AnimBank::is_animating`]
//! is `true`, dropping immediately back to idle (0% animation CPU) once all tweens settle.

use std::collections::HashMap;

use crate::ui::shapes::Color;

/// Short ease-out durations (120–220 ms) tuned to feel responsive like `design/mockup/index.html`.
pub const DUR_HOVER_MS: f32 = 140.0;
pub const DUR_TAB_SLIDE_MS: f32 = 200.0;
pub const DUR_TAB_FADE_MS: f32 = 160.0;
pub const DUR_TOGGLE_MS: f32 = 160.0;
pub const DUR_SEGMENT_MS: f32 = 180.0;
pub const DUR_DETAIL_FADE_MS: f32 = 150.0;
pub const DUR_MODAL_MS: f32 = 160.0;
pub const DUR_BEAM_CARD_MS: f32 = 160.0;

/// Ambient frame interval (ms) for continuous Overview motion (scrolling Events/s chart &
/// U2a subtle strand/beam pulses). 40 ms (25 fps) keeps motion fluid while holding single-core
/// Overview CPU comfortably under 3%.
pub const AMBIENT_OVERVIEW_INTERVAL_MS: u32 = 40;

/// Frame pacing mode chosen by the UI message loop on every iteration.
///
/// Pure Rust so pacing rules (idle `GetMessage`, vsync-locked `DwmFlush`, or capped ambient
/// cadence) are 100% unit-testable without a display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePacing {
    /// Nothing is animating: sleep in blocking `GetMessageW` (~0% CPU, zero anim timer).
    Idle,
    /// One or more short interactive transitions (tab switch, hover, toggle, modal appear) are
    /// active: render every frame synchronized to the display compositor (`DwmFlush`).
    DisplaySync,
    /// Only continuous ambient Overview motion is active: cap frame rate to `interval_ms` so
    /// Overview stays visually fluid while keeping single-core CPU under 3%.
    AmbientCapped { interval_ms: u32 },
}

/// Decide how the Win32 message loop should wait and schedule the next frame.
pub fn choose_frame_pacing(
    window_visible: bool,
    animations_instant: bool,
    has_active_tweens: bool,
    has_ambient_overview_motion: bool,
    ambient_interval_ms: u32,
) -> FramePacing {
    if !window_visible || animations_instant {
        return FramePacing::Idle;
    }
    if has_active_tweens {
        return FramePacing::DisplaySync;
    }
    if has_ambient_overview_motion {
        return FramePacing::AmbientCapped {
            interval_ms: ambient_interval_ms.max(16),
        };
    }
    FramePacing::Idle
}

/// Stable segmented-control animation IDs shared between layouts and `window.rs`.
pub const SEG_CONN_MODE: u32 = 1;
pub const SEG_CONN_DIR: u32 = 2;
pub const SEG_PROCS_SORT: u32 = 3;
pub const SEG_LOG_RANGE: u32 = 4;
pub const SEG_SET_LANG: u32 = 5;
pub const SEG_SET_THEME: u32 = 6;
pub const SEG_SET_TRUSTED: u32 = 7;
pub const SEG_SET_KEEP_LOG: u32 = 8;
pub const SEG_SET_EFFECTS: u32 = 9;

/// Stable toggle-switch animation IDs shared between Settings layout and `window.rs`.
pub const TOGGLE_START_WITH_WINDOWS: u32 = 1;
pub const TOGGLE_FLAG_NEW_DEST: u32 = 2;
pub const TOGGLE_WFP_AUDIT: u32 = 3;
pub const TOGGLE_NOTIFY_SUS: u32 = 4;
pub const TOGGLE_NOTIFY_UNUSUAL: u32 = 5;
pub const TOGGLE_NOTIFY_LOST: u32 = 6;
pub const TOGGLE_QUIET_HOURS: u32 = 7;
pub const TOGGLE_OPEN_DASHBOARD_ON_START: u32 = 8;

/// Cubic ease-out curve (`1 - (1 - t)^3`), clamped to `[0, 1]`.
/// Starts fast for crisp responsiveness and settles smoothly without overshoot.
#[inline]
pub fn ease_out_cubic(t: f32) -> f32 {
    if !t.is_finite() {
        return 1.0;
    }
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

/// Linear interpolation between `a` and `b` at factor `t` clamped to `[0, 1]`.
#[inline]
pub fn lerp(a: f32, b: f32, t: f32) -> f32 {
    let t = if t.is_finite() { t.clamp(0.0, 1.0) } else { 1.0 };
    a + (b - a) * t
}

/// Channel-wise RGBA color interpolation between `a` and `b` at factor `t` in `[0, 1]`.
#[inline]
pub fn lerp_color(a: Color, b: Color, t: f32) -> Color {
    Color {
        r: lerp(a.r, b.r, t),
        g: lerp(a.g, b.g, t),
        b: lerp(a.b, b.b, t),
        a: lerp(a.a, b.a, t),
    }
}

/// A single eased scalar transition from `from` to `to` over `duration_ms` milliseconds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tween {
    pub from: f32,
    pub to: f32,
    pub elapsed_ms: f32,
    pub duration_ms: f32,
}

impl Tween {
    /// Create a settled tween already resting at `value`.
    pub const fn settled(value: f32) -> Self {
        Self {
            from: value,
            to: value,
            elapsed_ms: 0.0,
            duration_ms: 0.0,
        }
    }

    /// Create an active transition from `from` to `to`. If `instant` or `duration_ms <= 0`,
    /// snaps straight to `to`.
    pub fn new(from: f32, to: f32, duration_ms: f32, instant: bool) -> Self {
        if instant || !duration_ms.is_finite() || duration_ms <= 0.0 || (to - from).abs() <= 1e-4 {
            Self::settled(to)
        } else {
            Self {
                from,
                to,
                elapsed_ms: 0.0,
                duration_ms,
            }
        }
    }

    /// Current eased value in `[min(from, to), max(from, to)]`.
    pub fn value(&self) -> f32 {
        if self.is_finished() {
            return self.to;
        }
        let progress = (self.elapsed_ms / self.duration_ms).clamp(0.0, 1.0);
        lerp(self.from, self.to, ease_out_cubic(progress))
    }

    /// Returns `true` when the transition has reached `to` and needs no more frames.
    pub fn is_finished(&self) -> bool {
        self.duration_ms <= 0.0
            || self.elapsed_ms >= self.duration_ms
            || (self.to - self.from).abs() <= 1e-4
    }

    /// Retarget the tween smoothly from its current interpolated position toward `target`.
    /// Returns `true` if the target changed.
    pub fn set_target(&mut self, target: f32, duration_ms: f32, instant: bool) -> bool {
        if !target.is_finite() || (self.to - target).abs() <= 1e-4 {
            return false;
        }
        let cur = self.value();
        *self = Self::new(cur, target, duration_ms, instant);
        true
    }

    /// Advance the tween by `dt_ms` milliseconds. Returns `true` if the value changed.
    pub fn tick(&mut self, dt_ms: f32) -> bool {
        if self.is_finished() {
            return false;
        }
        if !dt_ms.is_finite() || dt_ms <= 0.0 {
            return false;
        }
        self.elapsed_ms += dt_ms;
        if self.elapsed_ms >= self.duration_ms {
            self.from = self.to;
            self.elapsed_ms = self.duration_ms;
            self.duration_ms = 0.0;
        }
        true
    }

    /// Snap immediately to the target value.
    pub fn finish(&mut self) {
        self.from = self.to;
        self.elapsed_ms = 0.0;
        self.duration_ms = 0.0;
    }
}

/// Identifiers for every animated property across the dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnimKey {
    /// Active tab pill left edge (DIP) sliding horizontally across the top bar.
    TabIndicatorX,
    /// Active tab pill width (DIP) resizing smoothly between tabs of different widths.
    TabIndicatorW,
    /// Incoming tab content fade opacity (`0.0 -> 1.0`) when switching tabs.
    TabFade,
    /// Detail panel content fade opacity (`0.0 -> 1.0`) when selection changes.
    DetailFade,
    /// Confirmation modal appear progress (`0.0 -> 1.0`) driving fade + slide-up.
    ModalAppear,
    /// Overview floating alert card appear progress (`0.0 -> 1.0`) driving fade + slide-up.
    BeamCardAppear,
    /// Hover highlight intensity (`0.0..=1.0`) keyed by a stable 64-bit control/row ID.
    Hover(u64),
    /// Toggle switch knob progress (`0.0` = off, `1.0` = on).
    Toggle(u32),
    /// Segmented control selection position (`0.0..=N-1`).
    Segmented(u32),
}

/// Stable 64-bit hover key builder combining a domain tag and item index/code.
#[inline]
pub const fn hover_id(domain: u32, item: u32) -> u64 {
    ((domain as u64) << 32) | (item as u64)
}

/// Hover ID domains so buttons, tabs, chips, and rows never collide in [`AnimBank`].
pub const HOVER_DOMAIN_FRAME: u32 = 1;
pub const HOVER_DOMAIN_CONN: u32 = 2;
pub const HOVER_DOMAIN_CONN_ROW: u32 = 3;
pub const HOVER_DOMAIN_PROCS: u32 = 4;
pub const HOVER_DOMAIN_PROCS_ROW: u32 = 5;
pub const HOVER_DOMAIN_LOG: u32 = 6;
pub const HOVER_DOMAIN_LOG_ROW: u32 = 7;
pub const HOVER_DOMAIN_SETTINGS: u32 = 8;
pub const HOVER_DOMAIN_MODAL: u32 = 9;

/// Collection of active and settled UI transitions.
///
/// Only holds entries for controls that have been interacted with; settled `Hover` entries
/// that fade back to `0.0` are pruned automatically so memory stays tiny and constant.
#[derive(Debug, Clone, Default)]
pub struct AnimBank {
    tweens: HashMap<AnimKey, Tween>,
}

impl AnimBank {
    pub fn new() -> Self {
        Self {
            tweens: HashMap::new(),
        }
    }

    /// Smoothly retarget `key` from its current value (or `initial` on first sight) to `target`.
    /// When `key` has never been seen before, it initializes settled at `initial` first, then
    /// animates if `target != initial` (or snaps immediately if `instant == true`).
    pub fn animate_to(
        &mut self,
        key: AnimKey,
        initial: f32,
        target: f32,
        duration_ms: f32,
        instant: bool,
    ) -> bool {
        match self.tweens.get_mut(&key) {
            Some(tw) => tw.set_target(target, duration_ms, instant),
            None => {
                let tw = Tween::new(initial, target, duration_ms, instant);
                let changed = !tw.is_finished() || (target - initial).abs() > 1e-4;
                self.tweens.insert(key, tw);
                changed
            }
        }
    }

    /// Force-start a transition from `from` to `to` (used for fade-ins on tab/selection change).
    pub fn restart(&mut self, key: AnimKey, from: f32, to: f32, duration_ms: f32, instant: bool) {
        self.tweens
            .insert(key, Tween::new(from, to, duration_ms, instant));
    }

    /// Drive hover transitions for a single currently-hovered ID: fades `active_hover` to `1.0`
    /// and smoothly fades any previously hovered IDs back to `0.0`.
    pub fn set_active_hover(&mut self, active_hover: Option<u64>, instant: bool) -> bool {
        let mut changed = false;
        let existing_keys: Vec<u64> = self
            .tweens
            .keys()
            .filter_map(|k| match *k {
                AnimKey::Hover(id) => Some(id),
                _ => None,
            })
            .collect();

        for id in existing_keys {
            if Some(id) != active_hover {
                if let Some(tw) = self.tweens.get_mut(&AnimKey::Hover(id)) {
                    if tw.set_target(0.0, DUR_HOVER_MS, instant) {
                        changed = true;
                    }
                }
            }
        }

        if let Some(id) = active_hover {
            if self.animate_to(AnimKey::Hover(id), 0.0, 1.0, DUR_HOVER_MS, instant) {
                changed = true;
            }
        }

        if instant {
            self.prune_settled_hovers();
        }
        changed
    }

    /// Read the current eased value of `key`, or `fallback` if never animated.
    pub fn get(&self, key: AnimKey, fallback: f32) -> f32 {
        self.tweens
            .get(&key)
            .map_or(fallback, Tween::value)
    }

    /// Convenience accessor for hover highlight intensity (`0.0..=1.0`).
    pub fn hover_t(&self, id: u64, fallback_hovered: bool) -> f32 {
        match self.tweens.get(&AnimKey::Hover(id)) {
            Some(tw) => tw.value().clamp(0.0, 1.0),
            None => if fallback_hovered { 1.0 } else { 0.0 },
        }
    }

    /// Convenience accessor for a toggle knob's eased position (`0.0..=1.0`).
    pub fn toggle_t(&self, toggle_id: u32, on: bool) -> f32 {
        let fallback = if on { 1.0 } else { 0.0 };
        self.get(AnimKey::Toggle(toggle_id), fallback).clamp(0.0, 1.0)
    }

    /// Convenience accessor for a segmented control's eased selection index.
    pub fn segment_pos(&self, seg_id: u32, active_idx: usize) -> f32 {
        self.get(AnimKey::Segmented(seg_id), active_idx as f32)
            .max(0.0)
    }

    /// Current tab-switch fade opacity (`0.0..=1.0`).
    pub fn tab_fade(&self) -> f32 {
        self.get(AnimKey::TabFade, 1.0).clamp(0.0, 1.0)
    }

    /// Current detail-panel fade opacity (`0.0..=1.0`).
    pub fn detail_fade(&self) -> f32 {
        self.get(AnimKey::DetailFade, 1.0).clamp(0.0, 1.0)
    }

    /// Current confirmation modal appear progress (`0.0..=1.0`).
    pub fn modal_appear(&self) -> f32 {
        self.get(AnimKey::ModalAppear, 1.0).clamp(0.0, 1.0)
    }

    /// Current Overview beam hover card appear progress (`0.0..=1.0`).
    pub fn beam_card_appear(&self) -> f32 {
        self.get(AnimKey::BeamCardAppear, 1.0).clamp(0.0, 1.0)
    }

    /// Current sliding tab pill `(x, w)` ONLY while actively animating between tabs.
    /// Returning `None` once settled lets `layout_frame` follow window resize immediately
    /// without lagging a frame behind the previous window width.
    pub fn tab_indicator(&self) -> Option<(f32, f32)> {
        let tx = self.tweens.get(&AnimKey::TabIndicatorX)?;
        let tw = self.tweens.get(&AnimKey::TabIndicatorW)?;
        if tx.is_finished() && tw.is_finished() {
            return None;
        }
        let x = tx.value();
        let w = tw.value();
        if x.is_finite() && w.is_finite() && w > 0.0 {
            Some((x, w))
        } else {
            None
        }
    }

    /// Drop any in-flight tab-pill slide (called on `WM_SIZE` / `WM_DPICHANGED` so the
    /// active tab indicator snaps cleanly to the resized top bar).
    pub fn clear_tab_indicator(&mut self) {
        self.tweens.remove(&AnimKey::TabIndicatorX);
        self.tweens.remove(&AnimKey::TabIndicatorW);
    }

    /// Advance every active tween by `dt_ms` milliseconds. Returns `true` if any value changed.
    pub fn tick(&mut self, dt_ms: f32) -> bool {
        let mut any_changed = false;
        for tw in self.tweens.values_mut() {
            if tw.tick(dt_ms) {
                any_changed = true;
            }
        }
        self.prune_settled_hovers();
        any_changed
    }

    /// Returns `true` while at least one transition still needs animation frames.
    pub fn is_animating(&self) -> bool {
        self.tweens.values().any(|tw| !tw.is_finished())
    }

    /// Snap all active transitions immediately to their targets (e.g. when Simple mode or
    /// Windows "Animation effects" turns off).
    pub fn finish_all(&mut self) {
        for tw in self.tweens.values_mut() {
            tw.finish();
        }
        self.prune_settled_hovers();
    }

    fn prune_settled_hovers(&mut self) {
        self.tweens.retain(|k, tw| {
            if matches!(k, AnimKey::Hover(_)) {
                !(tw.is_finished() && tw.to <= 1e-4)
            } else {
                true
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ease_out_cubic_is_monotonic_bounded_and_fast_out() {
        assert_eq!(ease_out_cubic(0.0), 0.0);
        assert_eq!(ease_out_cubic(1.0), 1.0);
        assert_eq!(ease_out_cubic(-1.0), 0.0);
        assert_eq!(ease_out_cubic(2.0), 1.0);

        let mid = ease_out_cubic(0.5);
        assert!(mid > 0.85 && mid < 0.90, "cubic ease-out at t=0.5 should be 0.875, got {mid}");

        let mut prev = 0.0_f32;
        for i in 1..=20 {
            let v = ease_out_cubic(i as f32 / 20.0);
            assert!(v >= prev && v <= 1.0);
            prev = v;
        }
    }

    #[test]
    fn tween_interpolates_retargets_and_detects_finish() {
        let mut tw = Tween::new(0.0, 100.0, 200.0, false);
        assert!(!tw.is_finished());
        assert_eq!(tw.value(), 0.0);

        assert!(tw.tick(100.0));
        let half = tw.value();
        assert!((half - 87.5).abs() < 0.01, "expected 87.5, got {half}");
        assert!(!tw.is_finished());

        // Retarget mid-flight starts smoothly from current value (87.5) without snapping.
        assert!(tw.set_target(0.0, 200.0, false));
        assert!((tw.value() - 87.5).abs() < 0.01);

        assert!(tw.tick(200.0));
        assert!(tw.is_finished());
        assert_eq!(tw.value(), 0.0);
        // Further ticks return false once settled.
        assert!(!tw.tick(16.0));
    }

    #[test]
    fn instant_mode_and_finish_all_settle_immediately() {
        let tw = Tween::new(0.0, 1.0, 180.0, true);
        assert!(tw.is_finished());
        assert_eq!(tw.value(), 1.0);

        let mut bank = AnimBank::new();
        bank.animate_to(AnimKey::Toggle(TOGGLE_WFP_AUDIT), 0.0, 1.0, DUR_TOGGLE_MS, false);
        assert!(bank.is_animating());
        bank.finish_all();
        assert!(!bank.is_animating());
        assert_eq!(bank.toggle_t(TOGGLE_WFP_AUDIT, true), 1.0);
    }

    #[test]
    fn anim_bank_hover_fades_and_prunes_settled_entries() {
        let mut bank = AnimBank::new();
        let a = hover_id(HOVER_DOMAIN_FRAME, 1);
        let b = hover_id(HOVER_DOMAIN_FRAME, 2);

        bank.set_active_hover(Some(a), false);
        assert!(bank.is_animating());
        bank.tick(70.0);
        assert!(bank.hover_t(a, false) > 0.5);

        // Move hover to B -> A fades out while B fades in.
        bank.set_active_hover(Some(b), false);
        bank.tick(DUR_HOVER_MS + 10.0);
        assert!(!bank.is_animating());
        assert_eq!(bank.hover_t(a, false), 0.0);
        assert_eq!(bank.hover_t(b, false), 1.0);
        // Settled 0.0 hover entry for A should have been pruned.
        assert!(!bank.tweens.contains_key(&AnimKey::Hover(a)));

        // Leave all -> B fades out and prunes.
        bank.set_active_hover(None, false);
        bank.tick(DUR_HOVER_MS + 10.0);
        assert!(!bank.is_animating());
        assert!(!bank.tweens.contains_key(&AnimKey::Hover(b)));
    }

    #[test]
    fn lerp_color_blends_channels_cleanly() {
        let a = Color::rgba8(0, 100, 200, 0.2);
        let b = Color::rgba8(100, 200, 0, 0.8);
        let mid = lerp_color(a, b, 0.5);
        assert!((mid.r - 50.0 / 255.0).abs() < 1e-4);
        assert!((mid.g - 150.0 / 255.0).abs() < 1e-4);
        assert!((mid.b - 100.0 / 255.0).abs() < 1e-4);
        assert!((mid.a - 0.5).abs() < 1e-4);
    }

    #[test]
    fn tab_indicator_returns_some_only_while_animating_and_clears_on_resize() {
        let mut bank = AnimBank::new();
        assert!(bank.tab_indicator().is_none());

        bank.animate_to(AnimKey::TabIndicatorX, 100.0, 220.0, DUR_TAB_SLIDE_MS, false);
        bank.animate_to(AnimKey::TabIndicatorW, 108.0, 120.0, DUR_TAB_SLIDE_MS, false);
        assert!(bank.tab_indicator().is_some());

        // Settling finishes the slide -> returns None so resize tracks live tab_rects directly.
        bank.tick(DUR_TAB_SLIDE_MS + 10.0);
        assert!(bank.tab_indicator().is_none());

        // Mid-flight clear (e.g. window resized while tab was sliding) snaps immediately.
        bank.animate_to(AnimKey::TabIndicatorX, 220.0, 340.0, DUR_TAB_SLIDE_MS, false);
        bank.animate_to(AnimKey::TabIndicatorW, 120.0, 108.0, DUR_TAB_SLIDE_MS, false);
        assert!(bank.tab_indicator().is_some());
        bank.clear_tab_indicator();
        assert!(bank.tab_indicator().is_none());
    }

    #[test]
    fn choose_frame_pacing_respects_visibility_instant_mode_tweens_and_ambient() {
        // Hidden window or Simple/SPI-off mode always stays fully idle.
        assert_eq!(
            choose_frame_pacing(false, false, true, true, 33),
            FramePacing::Idle
        );
        assert_eq!(
            choose_frame_pacing(true, true, true, true, 33),
            FramePacing::Idle
        );
        // Visible + Full + nothing animating -> idle GetMessage.
        assert_eq!(
            choose_frame_pacing(true, false, false, false, 33),
            FramePacing::Idle
        );
        // Active interactive tween overrides ambient cap for vsync-locked smoothness.
        assert_eq!(
            choose_frame_pacing(true, false, true, true, 33),
            FramePacing::DisplaySync
        );
        // Only continuous Overview motion -> capped ambient interval.
        assert_eq!(
            choose_frame_pacing(true, false, false, true, 33),
            FramePacing::AmbientCapped { interval_ms: 33 }
        );
    }

    #[test]
    fn modal_and_beam_card_appear_ease_from_zero_to_one_over_160ms() {
        let mut bank = AnimBank::new();
        bank.restart(AnimKey::ModalAppear, 0.0, 1.0, DUR_MODAL_MS, false);
        bank.restart(AnimKey::BeamCardAppear, 0.0, 1.0, DUR_BEAM_CARD_MS, false);
        assert_eq!(bank.modal_appear(), 0.0);
        assert_eq!(bank.beam_card_appear(), 0.0);
        assert!(bank.is_animating());

        bank.tick(80.0);
        assert!(bank.modal_appear() > 0.80 && bank.modal_appear() < 0.95);
        assert!(bank.beam_card_appear() > 0.80 && bank.beam_card_appear() < 0.95);

        bank.tick(90.0);
        assert_eq!(bank.modal_appear(), 1.0);
        assert_eq!(bank.beam_card_appear(), 1.0);
        assert!(!bank.is_animating());
    }
}
