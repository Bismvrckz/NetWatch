//! Pure Rust layout & hit-testing for the NetWatch dashboard window frame (R4).
//!
//! Mirrors `design/mockup/index.html`:
//! - Dark ambient radial-gradient backdrop (`#0b1016`) + large blue-tinted background eye
//!   (`eye-bg.png`), with a readable light-theme alternative.
//! - Top bar (44 DIP): eye logo + **NET** bold / **WATCH** light wordmark, centered glass tab
//!   pill (`Overview · Connections · Processes · Log`) with glowing green active indicator, and
//!   right-side vector icon buttons (Pause/Resume, Theme, Settings ⚙).
//! - Frosted glass panel helper (`push_glass_panel`): clips a `CLSID_D2D1GaussianBlur`-blurred
//!   background eye inside each rounded panel so panels look genuinely frosted over the eye.
//! - Bottom status bar fed from snapshots (`Events lost N (60 s) · WFP active · RAM x MB · Active connections N`).
//!
//! Zero Win32/Direct2D imports so every layout and hit-test rule can be unit-tested cleanly.

use std::f32::consts::TAU;

use crate::config::LanguageSetting;
use crate::strings::{StrKey, t, tf1};
use crate::ui::anim::{AnimBank, HOVER_DOMAIN_FRAME, HOVER_DOMAIN_MODAL, hover_id, lerp_color};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::sanitize_f32;
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, ImageAsset, PathSegment, Point,
    Rect, Shape, Stroke, TextAlign, multiply_shapes_alpha, translate_shapes,
};

/// Top-level views selectable from the top bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Tab {
    Overview,
    Connections,
    Processes,
    Log,
    Settings,
}

impl Tab {
    /// The 4 tabs shown inside the centered tab pill (Settings lives on the right gear icon).
    pub const PILL_TABS: [Tab; 4] = [
        Tab::Overview,
        Tab::Connections,
        Tab::Processes,
        Tab::Log,
    ];

    pub const fn label(self) -> &'static str {
        self.label_lang(LanguageSetting::En)
    }

    pub const fn label_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            Tab::Overview => t(lang, StrKey::TabOverview),
            Tab::Connections => t(lang, StrKey::TabConnections),
            Tab::Processes => t(lang, StrKey::TabProcesses),
            Tab::Log => t(lang, StrKey::TabLog),
            Tab::Settings => t(lang, StrKey::TabSettings),
        }
    }
}

/// Interactive controls inside the window frame chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameHit {
    Tab(Tab),
    Pause,
    Theme,
    Settings,
    WinMinimize,
    WinMaximize,
    WinClose,
}

/// Non-client hit-test classification for `WM_NCHITTEST` (pure Rust, unit-testable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NcHitZone {
    Client,
    Caption,
    MaxButton,
    Left,
    Right,
    Top,
    Bottom,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
}

/// Width of the invisible resize border around the custom window frame (in DIP).
pub const RESIZE_BORDER_DIP: f32 = 6.0;

/// Snapshot metrics shown in the bottom status bar.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatusBarData {
    pub events_lost_60s: u32,
    pub wfp_active: bool,
    /// Core process RAM in megabytes (`None` before the first snapshot arrives).
    pub core_ram_mb: Option<f64>,
    pub active_connections: usize,
    pub paused: bool,
    pub disconnected: bool,
}

/// Plain-Rust inputs to [`layout_frame`].
#[derive(Debug, Clone, PartialEq)]
pub struct FrameInput {
    pub active_tab: Tab,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub lang: LanguageSetting,
    pub paused: bool,
    pub maximized: bool,
    pub status: StatusBarData,
    pub hover: Option<Point>,
}

/// Stable hover animation ID for any [`FrameHit`] control.
pub const fn frame_hit_hover_id(hit: FrameHit) -> u64 {
    let code = match hit {
        FrameHit::Tab(Tab::Overview) => 1,
        FrameHit::Tab(Tab::Connections) => 2,
        FrameHit::Tab(Tab::Processes) => 3,
        FrameHit::Tab(Tab::Log) => 4,
        FrameHit::Tab(Tab::Settings) => 5,
        FrameHit::Pause => 10,
        FrameHit::Theme => 11,
        FrameHit::Settings => 12,
        FrameHit::WinMinimize => 20,
        FrameHit::WinMaximize => 21,
        FrameHit::WinClose => 22,
    };
    hover_id(HOVER_DOMAIN_FRAME, code)
}

/// Output of [`layout_frame`]: chrome shapes, content rect, background-eye rect, and hit boxes.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameLayout {
    pub shapes: Vec<Shape>,
    /// Area below the top bar and above the status bar where the active tab places its panels.
    pub content_rect: Rect,
    /// Placement of the ambient background eye in window DIP coordinates (passed to [`push_glass_panel`]).
    pub eye_rect: Rect,
    /// Bounds of the custom title bar strip (empty regions act as `HTCAPTION` for dragging).
    pub title_bar_rect: Rect,
    /// Bounds of the 4 centered pill tabs (used to target the sliding active-tab indicator).
    pub tab_rects: Vec<(Tab, Rect)>,
    /// Bounds of `[Minimize, Maximize/Restore, Close]` window caption buttons.
    pub caption_buttons: [Rect; 3],
    pub hit_targets: Vec<(FrameHit, Rect)>,
    pub hovered: Option<FrameHit>,
}

/// Color palette for the window frame chrome (dark = exact mockup colors; light = clean readable).
#[derive(Debug, Clone, Copy)]
pub struct FrameColors {
    pub bg: Color,
    pub glass: Color,
    pub glass_hi: Color,
    pub glass_hover: Color,
    pub border: Color,
    pub text: Color,
    pub text_light_wordmark: Color,
    pub muted: Color,
    pub blue: Color,
    pub red: Color,
    pub amber: Color,
    pub green: Color,
}

pub fn frame_colors(dark_theme: bool) -> FrameColors {
    if dark_theme {
        FrameColors {
            bg: Color::rgb8(11, 16, 22),                  // #0b1016
            glass: Color::rgba8(30, 40, 52, 0.50),        // rgba(30,40,52,.5)
            glass_hi: Color::rgba8(60, 72, 86, 0.55),     // rgba(60,72,86,.55)
            glass_hover: Color::rgba8(52, 64, 78, 0.45),
            border: Color::rgba8(160, 190, 220, 0.14),    // rgba(160,190,220,.14)
            text: Color::rgb8(223, 232, 241),             // #dfe8f1
            text_light_wordmark: Color::rgb8(201, 214, 226), // #c9d6e2
            muted: Color::rgb8(138, 154, 171),            // #8a9aab
            blue: Color::rgb8(92, 200, 255),              // #5cc8ff
            red: Color::rgb8(255, 77, 61),                // #ff4d3d
            amber: Color::rgb8(255, 181, 71),             // #ffb547
            green: Color::rgb8(79, 209, 161),             // #4fd1a1
        }
    } else {
        FrameColors {
            bg: Color::rgb8(236, 241, 247),
            glass: Color::rgba8(255, 255, 255, 0.72),
            glass_hi: Color::rgba8(255, 255, 255, 0.94),
            glass_hover: Color::rgba8(232, 240, 248, 0.85),
            border: Color::rgba8(30, 52, 76, 0.16),
            text: Color::rgb8(20, 32, 46),
            text_light_wordmark: Color::rgb8(74, 92, 112),
            muted: Color::rgb8(86, 104, 122),
            blue: Color::rgb8(24, 118, 200),
            red: Color::rgb8(208, 42, 32),
            amber: Color::rgb8(186, 110, 0),
            green: Color::rgb8(24, 152, 108),
        }
    }
}

/// Gaussian blur standard deviation (DIP) for the background eye behind frosted glass panels.
/// In Direct2D, `sigma ≈ 15 DIP` closely matches CSS `backdrop-filter: blur(22px)`.
pub const GLASS_BLUR_SIGMA: f32 = 15.0;

/// Compute window chrome shapes, content rect, and hit-test rects for `size` (in DIP).
pub fn layout_frame(input: &FrameInput, size: (f32, f32)) -> FrameLayout {
    layout_frame_animated(input, size, None)
}

/// Animated variant of [`layout_frame`] driving eased hover highlights and the sliding active-tab
/// indicator from `anim` (when `None`, renders settled resting states).
pub fn layout_frame_animated(
    input: &FrameInput,
    size: (f32, f32),
    anim: Option<&AnimBank>,
) -> FrameLayout {
    let w = sanitize_f32(size.0).max(0.0);
    let h = sanitize_f32(size.1).max(0.0);
    if w < 160.0 || h < 120.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return FrameLayout {
            shapes: Vec::new(),
            content_rect: zero,
            eye_rect: zero,
            title_bar_rect: zero,
            tab_rects: Vec::new(),
            caption_buttons: [zero; 3],
            hit_targets: Vec::new(),
            hovered: None,
        };
    }

    let c = frame_colors(input.dark_theme);
    let pad_x = if w >= 900.0 { 22.0 } else { 14.0 };
    let pad_top = if h >= 600.0 { 16.0 } else { 10.0 };
    let top_h = 44.0;
    let top_gap = 14.0;
    let status_h = 24.0;
    let pad_bottom = 8.0;

    // Background eye: centered at (50%, 52%), sized proportionally to the mockup (1150px at 1440px).
    let eye_size = (w * (1150.0 / 1440.0)).clamp(420.0, 1200.0);
    let eye_rect = Rect::new(
        w * 0.50 - eye_size * 0.5,
        h * 0.52 - eye_size * 0.5,
        eye_size,
        eye_size,
    );

    let content_y = pad_top + top_h + top_gap;
    let content_h = (h - content_y - status_h - pad_bottom - 6.0).max(40.0);
    let content_rect = Rect::new(pad_x, content_y, (w - pad_x * 2.0).max(40.0), content_h);
    let title_bar_rect = Rect::new(0.0, 0.0, w, content_y);

    // Precompute hit targets so hover highlighting can be baked straight into the shapes.
    let (pill_rect, tab_rects, icon_rects, divider_x, caption_buttons) =
        compute_top_bar_rects(w, pad_x, pad_top, top_h);
    let mut hit_targets = Vec::with_capacity(10);
    for (tab, rect) in &tab_rects {
        hit_targets.push((FrameHit::Tab(*tab), *rect));
    }
    hit_targets.push((FrameHit::Pause, icon_rects[0]));
    hit_targets.push((FrameHit::Theme, icon_rects[1]));
    hit_targets.push((FrameHit::Settings, icon_rects[2]));
    hit_targets.push((FrameHit::WinMinimize, caption_buttons[0]));
    hit_targets.push((FrameHit::WinMaximize, caption_buttons[1]));
    hit_targets.push((FrameHit::WinClose, caption_buttons[2]));

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| {
            hit_targets
                .iter()
                .find(|(_, r)| r.contains(pt))
                .map(|(hit, _)| *hit)
        });

    let mut shapes = Vec::with_capacity(160);

    // 1. Ambient window backdrop + unblurred glowing eye behind everything (skipped in Simple mode).
    push_backdrop(&mut shapes, w, h, input.dark_theme, input.effects);
    if !input.effects.is_simple() {
        push_eye_background(&mut shapes, eye_rect, input.dark_theme, 0.0);
    }

    // 2. Top bar (acts as the custom window title bar): logo, tab pill, app buttons, caption controls.
    push_brand(&mut shapes, pad_x, pad_top, top_h, input.dark_theme, input.effects, &c);
    push_tab_pill(
        &mut shapes,
        pill_rect,
        &tab_rects,
        input.active_tab,
        hovered,
        anim,
        eye_rect,
        (w, h),
        input.dark_theme,
        input.effects,
        input.lang,
        &c,
    );
    push_icon_buttons(
        &mut shapes,
        &icon_rects,
        input,
        hovered,
        anim,
        eye_rect,
        (w, h),
        &c,
    );
    push_caption_buttons(
        &mut shapes,
        divider_x,
        pad_top,
        top_h,
        &caption_buttons,
        input.maximized,
        hovered,
        anim,
        input.dark_theme,
        &c,
    );

    // 3. Bottom status bar.
    let status_y = h - pad_bottom - status_h;
    push_status_bar(
        &mut shapes,
        Rect::new(pad_x, status_y, (w - pad_x * 2.0).max(40.0), status_h),
        &input.status,
        input.lang,
        &c,
    );

    FrameLayout {
        shapes,
        content_rect,
        eye_rect,
        title_bar_rect,
        tab_rects,
        caption_buttons,
        hit_targets,
        hovered,
    }
}

/// Pure hit-test against a previously computed [`FrameLayout`].
pub fn hit_test_frame(layout: &FrameLayout, point: Point) -> Option<FrameHit> {
    if !point.is_finite() {
        return None;
    }
    layout
        .hit_targets
        .iter()
        .find(|(_, r)| r.contains(point))
        .map(|(hit, _)| *hit)
}

/// Classify a client-relative point (in DIP) for `WM_NCHITTEST` on the custom borderless frame.
///
/// - When not maximized, the outer `resize_border` (~6 DIP) returns edge/corner resize zones.
/// - Hovering our Maximize/Restore button returns [`NcHitZone::MaxButton`] (`HTMAXBUTTON`) so
///   Windows 11 Snap Layouts still appear automatically.
/// - Other top-bar controls (tabs, Pause/Theme/Settings, Minimize, Close) return `Client` so
///   normal clicks and hover states work.
/// - Empty areas of the top bar (including logo/wordmark and gaps around the tab pill) return
///   [`NcHitZone::Caption`] (`HTCAPTION`) for window drag, Aero Snap, and double-click maximize.
pub fn classify_nc_hit(
    layout: &FrameLayout,
    client_size: (f32, f32),
    point: Point,
    maximized: bool,
    resize_border: f32,
) -> NcHitZone {
    let (w, h) = client_size;
    if !point.is_finite() || !w.is_finite() || !h.is_finite() || w <= 0.0 || h <= 0.0 {
        return NcHitZone::Client;
    }

    if !maximized && resize_border > 0.0 {
        let b = resize_border.min(w * 0.25).min(h * 0.25);
        let left = point.x < b;
        let right = point.x >= w - b;
        let top = point.y < b;
        let bottom = point.y >= h - b;
        match (left, right, top, bottom) {
            (true, _, true, _) => return NcHitZone::TopLeft,
            (_, true, true, _) => return NcHitZone::TopRight,
            (true, _, _, true) => return NcHitZone::BottomLeft,
            (_, true, _, true) => return NcHitZone::BottomRight,
            (true, _, _, _) => return NcHitZone::Left,
            (_, true, _, _) => return NcHitZone::Right,
            (_, _, true, _) => return NcHitZone::Top,
            (_, _, _, true) => return NcHitZone::Bottom,
            _ => {}
        }
    }

    if let Some(hit) = hit_test_frame(layout, point) {
        return match hit {
            FrameHit::WinMaximize => NcHitZone::MaxButton,
            _ => NcHitZone::Client,
        };
    }

    if layout.title_bar_rect.contains(point) {
        NcHitZone::Caption
    } else {
        NcHitZone::Client
    }
}

/// Draw a frosted glass rounded panel (matching CSS `.panel { backdrop-filter: blur(22px) }`):
/// in [`EffectsMode::Full`], clips a `CLSID_D2D1GaussianBlur`-processed background eye inside the
/// panel, overlays the translucent glass tint, and finishes with a crisp 1 px border and subtle top
/// edge highlight. In [`EffectsMode::Simple`], draws a clean flat surface with no blur or eye bitmap.
#[allow(clippy::too_many_arguments)]
pub fn push_glass_panel(
    shapes: &mut Vec<Shape>,
    panel: Rect,
    radius: f32,
    eye_rect: Rect,
    window_size: (f32, f32),
    dark_theme: bool,
    effects: EffectsMode,
) {
    if panel.w <= 0.0 || panel.h <= 0.0 {
        return;
    }
    let c = frame_colors(dark_theme);

    if effects.is_simple() {
        let flat_surface = if dark_theme {
            Color::rgb8(21, 29, 39) // #151d27: crisp solid dark surface without backdrop blur
        } else {
            Color::rgb8(249, 251, 254)
        };
        shapes.push(Shape::RoundRect {
            x: panel.x,
            y: panel.y,
            w: panel.w,
            h: panel.h,
            radius,
            fill: Some(Brush::Solid(flat_surface)),
            stroke: Some(Stroke::solid(c.border, 1.0)),
            blend: BlendMode::Normal,
        });
        return;
    }

    let (w, h) = window_size;

    // Clip to the rounded panel so the blurred eye never bleeds outside panel edges.
    shapes.push(Shape::PushClipRoundRect {
        rect: panel,
        radius,
    });
    // Repaint the smooth backdrop gradients inside the panel clip so the unblurred eye underneath
    // does not double-expose behind the Gaussian-blurred eye.
    push_backdrop(shapes, w, h, dark_theme, effects);
    push_eye_background(shapes, eye_rect, dark_theme, GLASS_BLUR_SIGMA);
    shapes.push(Shape::PopClip);

    // Translucent frosted tint + crisp 1 px rim.
    shapes.push(Shape::RoundRect {
        x: panel.x,
        y: panel.y,
        w: panel.w,
        h: panel.h,
        radius,
        fill: Some(Brush::Solid(c.glass)),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });

    // Subtle specular highlight along the top glass rim.
    if panel.w > radius * 2.0 + 8.0 {
        shapes.push(Shape::Line {
            from: Point::new(panel.x + radius, panel.y + 1.0),
            to: Point::new(panel.x + panel.w - radius, panel.y + 1.0),
            color: if dark_theme {
                Color::rgba8(255, 255, 255, 0.06)
            } else {
                Color::rgba8(255, 255, 255, 0.70)
            },
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });
    }
}

/// Interactive buttons inside an in-window confirmation modal dialog (U2b).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfirmModalHit {
    Cancel,
    Confirm,
    Backdrop,
}

/// Stable hover animation ID for a modal dialog button.
pub const fn modal_hit_hover_id(hit: ConfirmModalHit) -> Option<u64> {
    match hit {
        ConfirmModalHit::Cancel => Some(hover_id(HOVER_DOMAIN_MODAL, 1)),
        ConfirmModalHit::Confirm => Some(hover_id(HOVER_DOMAIN_MODAL, 2)),
        ConfirmModalHit::Backdrop => None,
    }
}

/// Inputs to [`layout_confirm_modal`].
#[derive(Debug, Clone)]
pub struct ConfirmModalInput<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub cancel_label: &'a str,
    pub confirm_label: &'a str,
    pub destructive: bool,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub hover: Option<Point>,
    /// Eased appear progress (`0.0..=1.0`, ~160 ms ease-out; `1.0` in Simple/instant mode).
    pub appear_t: f32,
}

/// Output of [`layout_confirm_modal`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConfirmModalLayout {
    pub shapes: Vec<Shape>,
    pub card_rect: Rect,
    pub cancel_rect: Rect,
    pub confirm_rect: Rect,
    pub hovered: Option<ConfirmModalHit>,
}

/// Lay out a centered frosted-glass confirmation modal dialog with eased fade + subtle slide-up.
pub fn layout_confirm_modal(
    input: &ConfirmModalInput<'_>,
    window_size: (f32, f32),
    eye_rect: Rect,
    anim: Option<&AnimBank>,
) -> ConfirmModalLayout {
    let w = sanitize_f32(window_size.0).max(0.0);
    let h = sanitize_f32(window_size.1).max(0.0);
    let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
    if w < 240.0 || h < 180.0 {
        return ConfirmModalLayout {
            shapes: Vec::new(),
            card_rect: zero,
            cancel_rect: zero,
            confirm_rect: zero,
            hovered: None,
        };
    }

    let t_appear = sanitize_f32(input.appear_t).clamp(0.0, 1.0);
    let slide_y = (1.0 - t_appear) * 10.0;
    let c = frame_colors(input.dark_theme);

    let card_w = 430.0_f32.min(w - 48.0).max(240.0);
    // Split body into short wrapped lines (~54 chars per line) so English and Indonesian copy fit cleanly.
    let mut lines: Vec<String> = Vec::new();
    for para in input.body.split('\n') {
        let trimmed = para.trim();
        if trimmed.is_empty() {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            continue;
        }
        let max_chars = ((card_w - 48.0) / 6.6).floor().max(26.0) as usize;
        let mut cur = String::new();
        for word in trimmed.split_whitespace() {
            if !cur.is_empty() && cur.len() + 1 + word.len() > max_chars {
                lines.push(std::mem::take(&mut cur));
            }
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
        if !cur.is_empty() {
            lines.push(cur);
        }
    }
    let body_h = (lines.len() as f32 * 18.0).max(36.0);
    let card_h = (118.0 + body_h).min(h - 48.0);
    let card_rect = Rect::new(
        (w - card_w) * 0.5,
        (h - card_h) * 0.5,
        card_w,
        card_h,
    );

    let btn_h = 32.0;
    let btn_y = card_rect.y + card_rect.h - 18.0 - btn_h;
    let confirm_w = 96.0;
    let cancel_w = 92.0;
    let confirm_rect = Rect::new(
        card_rect.x + card_rect.w - 20.0 - confirm_w,
        btn_y,
        confirm_w,
        btn_h,
    );
    let cancel_rect = Rect::new(confirm_rect.x - 10.0 - cancel_w, btn_y, cancel_w, btn_h);

    let hovered = input.hover.filter(|p| p.is_finite()).map(|p| {
        if confirm_rect.contains(p) {
            ConfirmModalHit::Confirm
        } else if cancel_rect.contains(p) {
            ConfirmModalHit::Cancel
        } else if card_rect.contains(p) {
            ConfirmModalHit::Backdrop // inside card, non-button: don't dismiss on click
        } else {
            ConfirmModalHit::Backdrop
        }
    });
    // Only return Backdrop when pointer is outside the card; None when over idle card body.
    let hovered = match (hovered, input.hover) {
        (Some(ConfirmModalHit::Cancel), _) => Some(ConfirmModalHit::Cancel),
        (Some(ConfirmModalHit::Confirm), _) => Some(ConfirmModalHit::Confirm),
        (_, Some(p)) if p.is_finite() && !card_rect.contains(p) => Some(ConfirmModalHit::Backdrop),
        _ => None,
    };

    let mut shapes = Vec::with_capacity(32);

    // Dimmed backdrop scrim fading smoothly in.
    let scrim_alpha = if input.dark_theme { 0.56 } else { 0.34 } * t_appear;
    shapes.push(Shape::Rect {
        x: 0.0,
        y: 0.0,
        w,
        h,
        fill: Some(Brush::Solid(Color::rgba8(5, 8, 12, scrim_alpha))),
        stroke: None,
        blend: BlendMode::Normal,
    });

    // Modal card shapes built into a temporary slice so we can apply slide-up + fade cleanly.
    let mut card_shapes = Vec::with_capacity(28);
    card_shapes.push(Shape::RoundRect {
        x: card_rect.x,
        y: card_rect.y + 8.0,
        w: card_rect.w,
        h: card_rect.h,
        radius: 14.0,
        fill: Some(Brush::Solid(Color::rgba8(0, 0, 0, 0.42))),
        stroke: None,
        blend: BlendMode::Normal,
    });
    push_glass_panel(
        &mut card_shapes,
        card_rect,
        14.0,
        eye_rect,
        (w, h),
        input.dark_theme,
        input.effects,
    );
    let surface_overlay = if input.dark_theme {
        Color::rgba8(18, 25, 34, 0.78)
    } else {
        Color::rgba8(255, 255, 255, 0.88)
    };
    let accent_border = if input.destructive {
        c.red.with_alpha(0.45)
    } else {
        c.border
    };
    card_shapes.push(Shape::RoundRect {
        x: card_rect.x,
        y: card_rect.y,
        w: card_rect.w,
        h: card_rect.h,
        radius: 14.0,
        fill: Some(Brush::Solid(surface_overlay)),
        stroke: Some(Stroke::solid(accent_border, 1.0)),
        blend: BlendMode::Normal,
    });

    // Title + accent divider.
    card_shapes.push(Shape::Text {
        pos: Point::new(card_rect.x + 22.0, card_rect.y + 32.0),
        text: input.title.to_string(),
        size: 14.0,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Left,
    });
    card_shapes.push(Shape::Line {
        from: Point::new(card_rect.x + 22.0, card_rect.y + 44.0),
        to: Point::new(card_rect.x + card_rect.w - 22.0, card_rect.y + 44.0),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    // Body lines.
    for (idx, line) in lines.iter().enumerate() {
        if line.is_empty() {
            continue;
        }
        card_shapes.push(Shape::Text {
            pos: Point::new(card_rect.x + 22.0, card_rect.y + 66.0 + idx as f32 * 18.0),
            text: line.clone(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    // Cancel button.
    let cancel_hov = hovered == Some(ConfirmModalHit::Cancel);
    let cancel_ht = anim.map_or(if cancel_hov { 1.0 } else { 0.0 }, |a| {
        modal_hit_hover_id(ConfirmModalHit::Cancel)
            .map_or(0.0, |id| a.hover_t(id, cancel_hov))
    });
    card_shapes.push(Shape::RoundRect {
        x: cancel_rect.x,
        y: cancel_rect.y,
        w: cancel_rect.w,
        h: cancel_rect.h,
        radius: 8.0,
        fill: Some(Brush::Solid(lerp_color(c.glass, c.glass_hi, cancel_ht))),
        stroke: Some(Stroke::solid(lerp_color(c.border, c.blue.with_alpha(0.45), cancel_ht), 1.0)),
        blend: BlendMode::Normal,
    });
    card_shapes.push(Shape::Text {
        pos: Point::new(cancel_rect.x + cancel_rect.w * 0.5, cancel_rect.y + 20.0),
        text: input.cancel_label.to_string(),
        size: 11.5,
        weight: FontWeight::Normal,
        color: c.text,
        align: TextAlign::Center,
    });

    // Confirm button.
    let confirm_hov = hovered == Some(ConfirmModalHit::Confirm);
    let confirm_ht = anim.map_or(if confirm_hov { 1.0 } else { 0.0 }, |a| {
        modal_hit_hover_id(ConfirmModalHit::Confirm)
            .map_or(0.0, |id| a.hover_t(id, confirm_hov))
    });
    let base_fill = if input.destructive {
        c.red.with_alpha(0.24)
    } else {
        c.blue.with_alpha(0.22)
    };
    let hover_fill = if input.destructive {
        c.red.with_alpha(0.42)
    } else {
        c.blue.with_alpha(0.38)
    };
    let base_border = if input.destructive {
        c.red.with_alpha(0.55)
    } else {
        c.blue.with_alpha(0.50)
    };
    card_shapes.push(Shape::RoundRect {
        x: confirm_rect.x,
        y: confirm_rect.y,
        w: confirm_rect.w,
        h: confirm_rect.h,
        radius: 8.0,
        fill: Some(Brush::Solid(lerp_color(base_fill, hover_fill, confirm_ht))),
        stroke: Some(Stroke::solid(base_border, 1.0)),
        blend: BlendMode::Normal,
    });
    card_shapes.push(Shape::Text {
        pos: Point::new(confirm_rect.x + confirm_rect.w * 0.5, confirm_rect.y + 20.0),
        text: input.confirm_label.to_string(),
        size: 11.5,
        weight: FontWeight::SemiBold,
        color: if input.destructive && input.dark_theme {
            Color::rgb8(255, 210, 204)
        } else {
            c.text
        },
        align: TextAlign::Center,
    });

    if slide_y.abs() > 0.01 {
        translate_shapes(&mut card_shapes, 0.0, slide_y);
    }
    if t_appear < 0.999 {
        multiply_shapes_alpha(&mut card_shapes, t_appear);
    }
    shapes.extend(card_shapes);

    ConfirmModalLayout {
        shapes,
        card_rect,
        cancel_rect,
        confirm_rect,
        hovered,
    }
}

/// Pure hit-test against a previously computed [`ConfirmModalLayout`].
pub fn hit_test_confirm_modal(layout: &ConfirmModalLayout, point: Point) -> Option<ConfirmModalHit> {
    if !point.is_finite() {
        return None;
    }
    if layout.confirm_rect.contains(point) {
        Some(ConfirmModalHit::Confirm)
    } else if layout.cancel_rect.contains(point) {
        Some(ConfirmModalHit::Cancel)
    } else if !layout.card_rect.contains(point) {
        Some(ConfirmModalHit::Backdrop)
    } else {
        None
    }
}

/// Render an empty frosted glass panel with a centered `"Coming soon"` label for stub tabs
/// (Processes, Log, Settings).
pub fn layout_placeholder_tab(
    title: &str,
    subtitle: &str,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    dark_theme: bool,
) -> Vec<Shape> {
    let mut shapes = Vec::with_capacity(20);
    if content_rect.w < 40.0 || content_rect.h < 40.0 {
        return shapes;
    }
    let c = frame_colors(dark_theme);
    push_glass_panel(
        shapes.as_mut(),
        content_rect,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        EffectsMode::Full,
    );

    shapes.push(Shape::Text {
        pos: Point::new(content_rect.x + 18.0, content_rect.y + 26.0),
        text: title.to_uppercase(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });

    let center = content_rect.center();
    shapes.push(Shape::Text {
        pos: Point::new(center.x, center.y - 4.0),
        text: t(LanguageSetting::En, StrKey::ComingSoon).to_string(),
        size: 20.0,
        weight: FontWeight::Light,
        color: c.text,
        align: TextAlign::Center,
    });
    if !subtitle.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(center.x, center.y + 20.0),
            text: subtitle.to_string(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Center,
        });
    }
    shapes
}

// ============================================================================
// Internal top-bar, backdrop, icon, and status-bar builders
// ============================================================================

fn push_backdrop(
    shapes: &mut Vec<Shape>,
    w: f32,
    h: f32,
    dark_theme: bool,
    effects: EffectsMode,
) {
    let c = frame_colors(dark_theme);
    shapes.push(Shape::Rect {
        x: 0.0,
        y: 0.0,
        w,
        h,
        fill: Some(Brush::Solid(c.bg)),
        stroke: None,
        blend: BlendMode::Normal,
    });

    if effects.is_simple() {
        return;
    }

    // Two ambient radial glows matching CSS `.app` background in `design/mockup/index.html`.
    let glow1_center = Point::new(w * 0.48, h * 0.42);
    let glow1_r = (w.max(h) * 0.44).max(260.0);
    let glow1_col = if dark_theme {
        Color::rgba8(92, 200, 255, 0.22)
    } else {
        Color::rgba8(92, 200, 255, 0.14)
    };
    shapes.push(Shape::Circle {
        center: glow1_center,
        radius: glow1_r,
        fill: Some(Brush::RadialGradient {
            center: glow1_center,
            radius: glow1_r,
            stops: vec![
                GradientStop::new(0.0, glow1_col),
                GradientStop::new(0.70, glow1_col.with_alpha(0.0)),
                GradientStop::new(1.0, glow1_col.with_alpha(0.0)),
            ],
        }),
        stroke: None,
        blend: BlendMode::Normal,
    });

    let glow2_center = Point::new(w * 0.70, 0.0);
    let glow2_r = (w.max(h) * 0.62).max(340.0);
    let glow2_col = if dark_theme {
        Color::rgba8(47, 127, 214, 0.18)
    } else {
        Color::rgba8(47, 127, 214, 0.10)
    };
    shapes.push(Shape::Circle {
        center: glow2_center,
        radius: glow2_r,
        fill: Some(Brush::RadialGradient {
            center: glow2_center,
            radius: glow2_r,
            stops: vec![
                GradientStop::new(0.0, glow2_col),
                GradientStop::new(0.70, glow2_col.with_alpha(0.0)),
                GradientStop::new(1.0, glow2_col.with_alpha(0.0)),
            ],
        }),
        stroke: None,
        blend: BlendMode::Normal,
    });
}

fn push_eye_background(shapes: &mut Vec<Shape>, eye_rect: Rect, dark_theme: bool, blur_sigma: f32) {
    // Soft blue aura mimicking CSS `drop-shadow(0 0 40px rgba(92,200,255,.6))` on `.bgeye`.
    if dark_theme {
        let center = eye_rect.center();
        let aura_r = eye_rect.w * 0.34;
        shapes.push(Shape::Circle {
            center,
            radius: aura_r,
            fill: Some(Brush::RadialGradient {
                center,
                radius: aura_r,
                stops: vec![
                    GradientStop::new(0.0, Color::rgba8(92, 200, 255, 0.18)),
                    GradientStop::new(0.55, Color::rgba8(47, 127, 214, 0.07)),
                    GradientStop::new(1.0, Color::rgba8(47, 127, 214, 0.0)),
                ],
            }),
            stroke: None,
            blend: BlendMode::Normal,
        });
    }

    shapes.push(Shape::Image {
        asset: ImageAsset::EyeBg,
        rect: eye_rect,
        opacity: if dark_theme { 0.55 } else { 0.14 },
        dark_theme,
        blur_sigma,
    });
}

fn compute_top_bar_rects(
    w: f32,
    pad_x: f32,
    pad_top: f32,
    top_h: f32,
) -> (Rect, Vec<(Tab, Rect)>, [Rect; 3], f32, [Rect; 3]) {
    // Far-right window caption controls: Minimize / Maximize-Restore / Close (3 × 34×34, 4px gap).
    let cap_size = 34.0;
    let cap_gap = 4.0;
    let cap_y = pad_top + (top_h - cap_size) * 0.5;
    let right_edge = w - pad_x;
    let r_close = Rect::new(right_edge - cap_size, cap_y, cap_size, cap_size);
    let r_max = Rect::new(r_close.x - cap_gap - cap_size, cap_y, cap_size, cap_size);
    let r_min = Rect::new(r_max.x - cap_gap - cap_size, cap_y, cap_size, cap_size);

    // Subtle vertical divider separating app buttons (Pause/Theme/Settings) from window controls.
    let divider_x = r_min.x - 10.0;

    // App icon buttons: 3 × 38×38 with 8px gap, immediately left of the divider.
    let ic_size = 38.0;
    let ic_gap = 8.0;
    let ic_y = pad_top + (top_h - ic_size) * 0.5;
    let r_settings = Rect::new(divider_x - 10.0 - ic_size, ic_y, ic_size, ic_size);
    let r_theme = Rect::new(r_settings.x - ic_gap - ic_size, ic_y, ic_size, ic_size);
    let r_pause = Rect::new(r_theme.x - ic_gap - ic_size, ic_y, ic_size, ic_size);

    // Centered tab pill: widths match the mockup's `padding: 8px 22px` + active green dot room.
    let base_widths: [f32; 4] = [108.0, 120.0, 108.0, 74.0];
    let tab_gap = 4.0;
    let pill_pad = 4.0;
    let raw_total: f32 =
        base_widths.iter().sum::<f32>() + tab_gap * 3.0 + pill_pad * 2.0;

    // Ensure the pill never collides with the brand on the left or icons on the right on narrow windows.
    let left_limit = pad_x + 150.0;
    let right_limit = (r_pause.x - 12.0).max(left_limit + 120.0);
    let max_pill_w = (right_limit - left_limit).max(120.0);
    let scale = (max_pill_w / raw_total).min(1.0);
    let pill_w = raw_total * scale;
    let pill_h = 38.0;
    let pill_x = ((w - pill_w) * 0.5).clamp(left_limit, (right_limit - pill_w).max(left_limit));
    let pill_y = pad_top + (top_h - pill_h) * 0.5;
    let pill_rect = Rect::new(pill_x, pill_y, pill_w, pill_h);

    let mut cur_x = pill_x + pill_pad * scale;
    let inner_h = pill_h - pill_pad * 2.0;
    let inner_y = pill_y + pill_pad;
    let mut tab_rects = Vec::with_capacity(4);
    for (idx, &tab) in Tab::PILL_TABS.iter().enumerate() {
        let tw = base_widths[idx] * scale;
        tab_rects.push((tab, Rect::new(cur_x, inner_y, tw, inner_h)));
        cur_x += tw + tab_gap * scale;
    }

    (
        pill_rect,
        tab_rects,
        [r_pause, r_theme, r_settings],
        divider_x,
        [r_min, r_max, r_close],
    )
}

#[allow(clippy::too_many_arguments)]
fn push_brand(
    shapes: &mut Vec<Shape>,
    pad_x: f32,
    pad_top: f32,
    top_h: f32,
    dark_theme: bool,
    effects: EffectsMode,
    c: &FrameColors,
) {
    let logo_size = 28.0;
    let logo_x = pad_x;
    let logo_y = pad_top + (top_h - logo_size) * 0.5;

    // Subtle cyan glow behind the eye logo in dark mode (matches CSS `drop-shadow(0 0 6px rgba(92,200,255,.6))`).
    if dark_theme && !effects.is_simple() {
        let lc = Point::new(logo_x + logo_size * 0.5, logo_y + logo_size * 0.5);
        shapes.push(Shape::Circle {
            center: lc,
            radius: 17.0,
            fill: Some(Brush::RadialGradient {
                center: lc,
                radius: 17.0,
                stops: vec![
                    GradientStop::new(0.0, Color::rgba8(92, 200, 255, 0.32)),
                    GradientStop::new(1.0, Color::rgba8(92, 200, 255, 0.0)),
                ],
            }),
            stroke: None,
            blend: BlendMode::Additive,
        });
    }

    shapes.push(Shape::Image {
        asset: ImageAsset::Logo,
        rect: Rect::new(logo_x, logo_y, logo_size, logo_size),
        opacity: 1.0,
        dark_theme,
        blur_sigma: 0.0,
    });

    // Wordmark: **NET** bold + **WATCH** light with 1.2 px letter-spacing (mockup line 17-18).
    let baseline = pad_top + top_h * 0.5 + 5.5;
    let mut cursor_x = logo_x + logo_size + 10.0;
    let tracking = 1.4;

    let net_glyphs: [(&str, f32); 3] = [("N", 11.2), ("E", 8.2), ("T", 8.8)];
    for (ch, adv) in net_glyphs {
        shapes.push(Shape::Text {
            pos: Point::new(cursor_x + adv * 0.5, baseline),
            text: ch.to_string(),
            size: 15.0,
            weight: FontWeight::Bold,
            color: c.text,
            align: TextAlign::Center,
        });
        cursor_x += adv + tracking;
    }

    let watch_glyphs: [(&str, f32); 5] = [
        ("W", 13.4),
        ("A", 9.6),
        ("T", 8.0),
        ("C", 9.4),
        ("H", 10.4),
    ];
    for (ch, adv) in watch_glyphs {
        shapes.push(Shape::Text {
            pos: Point::new(cursor_x + adv * 0.5, baseline),
            text: ch.to_string(),
            size: 15.0,
            weight: FontWeight::Light,
            color: c.text_light_wordmark,
            align: TextAlign::Center,
        });
        cursor_x += adv + tracking;
    }
}

#[allow(clippy::too_many_arguments)]
fn push_tab_pill(
    shapes: &mut Vec<Shape>,
    pill_rect: Rect,
    tab_rects: &[(Tab, Rect)],
    active_tab: Tab,
    hovered: Option<FrameHit>,
    anim: Option<&AnimBank>,
    eye_rect: Rect,
    window_size: (f32, f32),
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    // Frosted pill container (flat in Simple mode).
    push_glass_panel(shapes, pill_rect, 10.0, eye_rect, window_size, dark_theme, effects);

    // 1. Eased hover highlights on non-active tabs.
    for &(tab, r) in tab_rects {
        let is_active = tab == active_tab;
        if is_active {
            continue;
        }
        let is_hover = hovered == Some(FrameHit::Tab(tab));
        let ht = anim.map_or(if is_hover { 1.0 } else { 0.0 }, |a| {
            a.hover_t(frame_hit_hover_id(FrameHit::Tab(tab)), is_hover)
        });
        if ht > 0.01 {
            shapes.push(Shape::RoundRect {
                x: r.x,
                y: r.y,
                w: r.w,
                h: r.h,
                radius: 7.0,
                fill: Some(Brush::Solid(c.glass_hover.mul_alpha(ht))),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
    }

    // 2. Sliding active tab pill + glowing green dot (tracks `AnimKey::TabIndicatorX/W`).
    if let Some((_, active_r)) = tab_rects.iter().find(|&&(t, _)| t == active_tab) {
        let (ind_x, ind_w) = anim
            .and_then(|a| a.tab_indicator())
            .filter(|&(x, w)| x >= pill_rect.x - 4.0 && x + w <= pill_rect.x + pill_rect.w + 4.0)
            .unwrap_or((active_r.x, active_r.w));

        shapes.push(Shape::RoundRect {
            x: ind_x,
            y: active_r.y,
            w: ind_w,
            h: active_r.h,
            radius: 7.0,
            fill: Some(Brush::Solid(c.glass_hi)),
            stroke: Some(Stroke::solid(c.border, 1.0)),
            blend: BlendMode::Normal,
        });

        // Glowing green 6×6 dot sliding along with the active tab pill.
        let dot_center = Point::new(ind_x + 15.0, active_r.y + active_r.h * 0.5);
        if !effects.is_simple() {
            shapes.push(Shape::Circle {
                center: dot_center,
                radius: 7.5,
                fill: Some(Brush::RadialGradient {
                    center: dot_center,
                    radius: 7.5,
                    stops: vec![
                        GradientStop::new(0.0, c.green.with_alpha(0.65)),
                        GradientStop::new(1.0, c.green.with_alpha(0.0)),
                    ],
                }),
                stroke: None,
                blend: if dark_theme {
                    BlendMode::Additive
                } else {
                    BlendMode::Normal
                },
            });
        }
        shapes.push(Shape::Circle {
            center: dot_center,
            radius: 3.0,
            fill: Some(Brush::Solid(c.green)),
            stroke: None,
            blend: BlendMode::Normal,
        });
    }

    // 3. Tab labels on top of the sliding indicator.
    for &(tab, r) in tab_rects {
        let is_active = tab == active_tab;
        let is_hover = hovered == Some(FrameHit::Tab(tab));
        let ht = anim.map_or(if is_hover { 1.0 } else { 0.0 }, |a| {
            a.hover_t(frame_hit_hover_id(FrameHit::Tab(tab)), is_hover)
        });
        let label_x = if is_active {
            r.x + r.w * 0.5 + 5.0
        } else {
            r.x + r.w * 0.5
        };
        let col = if is_active {
            c.text
        } else {
            lerp_color(c.muted, c.text, ht)
        };
        shapes.push(Shape::Text {
            pos: Point::new(label_x, r.y + r.h * 0.5 + 4.2),
            text: tab.label_lang(lang).to_string(),
            size: 12.0,
            weight: if is_active {
                FontWeight::SemiBold
            } else {
                FontWeight::Normal
            },
            color: col,
            align: TextAlign::Center,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn push_icon_buttons(
    shapes: &mut Vec<Shape>,
    rects: &[Rect; 3],
    input: &FrameInput,
    hovered: Option<FrameHit>,
    anim: Option<&AnimBank>,
    eye_rect: Rect,
    window_size: (f32, f32),
    c: &FrameColors,
) {
    let items = [
        (FrameHit::Pause, rects[0], input.paused),
        (FrameHit::Theme, rects[1], false),
        (FrameHit::Settings, rects[2], input.active_tab == Tab::Settings),
    ];

    for (hit, r, is_on) in items {
        let is_hover = hovered == Some(hit);
        let ht = anim.map_or(if is_hover { 1.0 } else { 0.0 }, |a| {
            a.hover_t(frame_hit_hover_id(hit), is_hover)
        });
        push_glass_panel(shapes, r, 9.0, eye_rect, window_size, input.dark_theme, input.effects);
        if is_on || ht > 0.01 {
            let fill = if is_on {
                lerp_color(c.glass_hi, c.glass_hover, ht * 0.35)
            } else {
                c.glass_hover.mul_alpha(ht)
            };
            let border = if is_on && hit == FrameHit::Pause {
                c.amber.with_alpha(0.55)
            } else if is_on {
                c.blue.with_alpha(0.45)
            } else {
                lerp_color(c.border, c.blue.with_alpha(0.35), ht)
            };
            shapes.push(Shape::RoundRect {
                x: r.x,
                y: r.y,
                w: r.w,
                h: r.h,
                radius: 9.0,
                fill: Some(Brush::Solid(fill)),
                stroke: Some(Stroke::solid(border, 1.0)),
                blend: BlendMode::Normal,
            });
        }

        let icon_col = if is_on && hit == FrameHit::Pause {
            c.amber
        } else if is_on {
            c.text
        } else {
            lerp_color(c.muted, c.text, ht)
        };
        let ctr = r.center();

        match hit {
            FrameHit::Pause => {
                if input.paused {
                    // Play triangle when paused.
                    shapes.push(Shape::Path {
                        start: Point::new(ctr.x - 4.0, ctr.y - 6.0),
                        segments: vec![
                            PathSegment::LineTo(Point::new(ctr.x + 6.0, ctr.y)),
                            PathSegment::LineTo(Point::new(ctr.x - 4.0, ctr.y + 6.0)),
                        ],
                        closed: true,
                        fill: Some(Brush::Solid(icon_col)),
                        stroke: None,
                        blend: BlendMode::Normal,
                    });
                } else {
                    // Crisp two-bar pause glyph.
                    for dx in [-4.5_f32, 1.5_f32] {
                        shapes.push(Shape::RoundRect {
                            x: ctr.x + dx,
                            y: ctr.y - 6.0,
                            w: 3.0,
                            h: 12.0,
                            radius: 1.0,
                            fill: Some(Brush::Solid(icon_col)),
                            stroke: None,
                            blend: BlendMode::Normal,
                        });
                    }
                }
            }
            FrameHit::Theme => {
                if input.dark_theme {
                    // Crescent moon vector glyph (matches ☾ in mockup).
                    let mut pts = Vec::with_capacity(18);
                    // Outer arc (~230 deg) + inner bite arc.
                    for i in 0..=10 {
                        let a = 0.55 + (i as f32 / 10.0) * 4.2;
                        pts.push(Point::new(ctr.x + a.cos() * 6.5, ctr.y + a.sin() * 6.5));
                    }
                    for i in (0..=8).rev() {
                        let a = 1.05 + (i as f32 / 8.0) * 3.2;
                        pts.push(Point::new(
                            ctr.x + 2.8 + a.cos() * 5.2,
                            ctr.y - 1.2 + a.sin() * 5.2,
                        ));
                    }
                    if let Some((&first, rest)) = pts.split_first() {
                        shapes.push(Shape::Path {
                            start: first,
                            segments: rest.iter().copied().map(PathSegment::LineTo).collect(),
                            closed: true,
                            fill: Some(Brush::Solid(icon_col)),
                            stroke: None,
                            blend: BlendMode::Normal,
                        });
                    }
                } else {
                    // Crisp sun glyph in light mode.
                    shapes.push(Shape::Circle {
                        center: ctr,
                        radius: 4.0,
                        fill: None,
                        stroke: Some(Stroke::solid(icon_col, 1.5)),
                        blend: BlendMode::Normal,
                    });
                    for i in 0..8 {
                        let a = (i as f32 / 8.0) * TAU;
                        shapes.push(Shape::Line {
                            from: Point::new(ctr.x + a.cos() * 6.2, ctr.y + a.sin() * 6.2),
                            to: Point::new(ctr.x + a.cos() * 8.2, ctr.y + a.sin() * 8.2),
                            color: icon_col,
                            width: 1.4,
                            dash: DashKind::Solid,
                            blend: BlendMode::Normal,
                        });
                    }
                }
            }
            FrameHit::Settings => {
                // Crisp 8-tooth gear glyph (matches ⚙ in mockup).
                shapes.push(Shape::Circle {
                    center: ctr,
                    radius: 4.6,
                    fill: None,
                    stroke: Some(Stroke::solid(icon_col, 1.6)),
                    blend: BlendMode::Normal,
                });
                shapes.push(Shape::Circle {
                    center: ctr,
                    radius: 1.6,
                    fill: Some(Brush::Solid(icon_col)),
                    stroke: None,
                    blend: BlendMode::Normal,
                });
                for i in 0..8 {
                    let a = (i as f32 / 8.0) * TAU;
                    shapes.push(Shape::Line {
                        from: Point::new(ctr.x + a.cos() * 5.6, ctr.y + a.sin() * 5.6),
                        to: Point::new(ctr.x + a.cos() * 7.6, ctr.y + a.sin() * 7.6),
                        color: icon_col,
                        width: 2.0,
                        dash: DashKind::Solid,
                        blend: BlendMode::Normal,
                    });
                }
            }
            FrameHit::Tab(_)
            | FrameHit::WinMinimize
            | FrameHit::WinMaximize
            | FrameHit::WinClose => {}
        }
    }
}

/// Draw the custom Minimize / Maximize-Restore / Close buttons at the top right, styled to
/// match the app theme (Close turns crisp Windows red on hover in both dark and light themes).
#[allow(clippy::too_many_arguments)]
fn push_caption_buttons(
    shapes: &mut Vec<Shape>,
    divider_x: f32,
    pad_top: f32,
    top_h: f32,
    rects: &[Rect; 3],
    maximized: bool,
    hovered: Option<FrameHit>,
    anim: Option<&AnimBank>,
    dark_theme: bool,
    c: &FrameColors,
) {
    // Subtle vertical divider between app controls and window controls.
    let div_y0 = pad_top + (top_h - 20.0) * 0.5;
    shapes.push(Shape::Line {
        from: Point::new(divider_x, div_y0),
        to: Point::new(divider_x, div_y0 + 20.0),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let items = [
        (FrameHit::WinMinimize, rects[0]),
        (FrameHit::WinMaximize, rects[1]),
        (FrameHit::WinClose, rects[2]),
    ];

    let rest_fill = if dark_theme {
        Color::rgba8(30, 40, 52, 0.28)
    } else {
        Color::rgba8(255, 255, 255, 0.45)
    };
    let rest_border = c.border.mul_alpha(0.75);

    for (hit, r) in items {
        let is_hover = hovered == Some(hit);
        let is_close = hit == FrameHit::WinClose;
        let ht = anim.map_or(if is_hover { 1.0 } else { 0.0 }, |a| {
            a.hover_t(frame_hit_hover_id(hit), is_hover)
        });

        let (target_fill, target_border) = if is_close {
            (Color::rgb8(232, 47, 56), Color::rgba8(255, 110, 116, 0.55))
        } else {
            (c.glass_hover, c.border)
        };
        let fill = lerp_color(rest_fill, target_fill, ht);
        let border = lerp_color(rest_border, target_border, ht);
        shapes.push(Shape::RoundRect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: r.h,
            radius: 8.0,
            fill: Some(Brush::Solid(fill)),
            stroke: Some(Stroke::solid(border, 1.0)),
            blend: BlendMode::Normal,
        });

        let target_glyph = if is_close {
            Color::rgb8(255, 255, 255)
        } else {
            c.text
        };
        let glyph_col = lerp_color(c.muted, target_glyph, ht);
        let ctr = r.center();

        match hit {
            FrameHit::WinMinimize => {
                shapes.push(Shape::Line {
                    from: Point::new(ctr.x - 5.0, ctr.y + 0.5),
                    to: Point::new(ctr.x + 5.0, ctr.y + 0.5),
                    color: glyph_col,
                    width: 1.3,
                    dash: DashKind::Solid,
                    blend: BlendMode::Normal,
                });
            }
            FrameHit::WinMaximize => {
                if maximized {
                    // Restore glyph: front 8×8 square + offset back corner.
                    let fx = ctr.x - 5.0;
                    let fy = ctr.y - 3.0;
                    shapes.push(Shape::RoundRect {
                        x: fx,
                        y: fy,
                        w: 8.0,
                        h: 8.0,
                        radius: 1.2,
                        fill: None,
                        stroke: Some(Stroke::solid(glyph_col, 1.2)),
                        blend: BlendMode::Normal,
                    });
                    shapes.push(Shape::Path {
                        start: Point::new(fx + 2.2, fy - 2.2),
                        segments: vec![
                            PathSegment::LineTo(Point::new(fx + 10.2, fy - 2.2)),
                            PathSegment::LineTo(Point::new(fx + 10.2, fy + 5.8)),
                        ],
                        closed: false,
                        fill: None,
                        stroke: Some(Stroke::solid(glyph_col, 1.2)),
                        blend: BlendMode::Normal,
                    });
                } else {
                    shapes.push(Shape::RoundRect {
                        x: ctr.x - 5.0,
                        y: ctr.y - 5.0,
                        w: 10.0,
                        h: 10.0,
                        radius: 1.5,
                        fill: None,
                        stroke: Some(Stroke::solid(glyph_col, 1.25)),
                        blend: BlendMode::Normal,
                    });
                }
            }
            FrameHit::WinClose => {
                let d = 4.6;
                shapes.push(Shape::Line {
                    from: Point::new(ctr.x - d, ctr.y - d),
                    to: Point::new(ctr.x + d, ctr.y + d),
                    color: glyph_col,
                    width: 1.35,
                    dash: DashKind::Solid,
                    blend: BlendMode::Normal,
                });
                shapes.push(Shape::Line {
                    from: Point::new(ctr.x + d, ctr.y - d),
                    to: Point::new(ctr.x - d, ctr.y + d),
                    color: glyph_col,
                    width: 1.35,
                    dash: DashKind::Solid,
                    blend: BlendMode::Normal,
                });
            }
            _ => {}
        }
    }
}

fn push_status_bar(
    shapes: &mut Vec<Shape>,
    rect: Rect,
    status: &StatusBarData,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let y = rect.y + rect.h * 0.5 + 4.0;

    // Left badge: live status / paused / disconnected.
    let (dot_col, state_label) = if status.disconnected {
        (c.red, t(lang, StrKey::StatusDisconnected))
    } else if status.paused {
        (c.amber, t(lang, StrKey::StatusPaused))
    } else {
        (c.green, t(lang, StrKey::StatusMonitoring))
    };

    let dot_center = Point::new(rect.x + 6.0, rect.y + rect.h * 0.5);
    shapes.push(Shape::Circle {
        center: dot_center,
        radius: 3.2,
        fill: Some(Brush::Solid(dot_col)),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(rect.x + 15.0, y),
        text: state_label.to_string(),
        size: 11.0,
        weight: FontWeight::Normal,
        color: if status.disconnected {
            c.red
        } else if status.paused {
            c.amber
        } else {
            c.muted
        },
        align: TextAlign::Left,
    });

    // Right metrics strip:
    // "Events lost N (60 s) · WFP active · RAM x.x MB · Active connections N"
    let ram_val = match status.core_ram_mb {
        Some(mb) if mb > 0.0 => format!("{mb:.1} MB"),
        _ => "--".to_string(),
    };
    let wfp_val = if status.wfp_active {
        t(lang, StrKey::StatusWfpActive)
    } else {
        t(lang, StrKey::StatusWfpInactive)
    };
    let segments: Vec<(&str, String, Color)> = vec![
        (
            t(lang, StrKey::StatusEventsLostPrefix),
            tf1(lang, StrKey::StatusEventsLostWindow, status.events_lost_60s),
            if status.events_lost_60s > 0 {
                c.red
            } else {
                c.text
            },
        ),
        (
            t(lang, StrKey::StatusWfpPrefix),
            wfp_val.to_string(),
            if status.wfp_active { c.green } else { c.amber },
        ),
        (t(lang, StrKey::StatusRamPrefix), ram_val, c.text),
        (
            t(lang, StrKey::StatusActiveConnsPrefix),
            status.active_connections.to_string(),
            c.text,
        ),
    ];

    // Lay out right-aligned segments cleanly from right to left so values can carry distinct colors.
    let mut cursor_right = rect.x + rect.w;
    for (idx, (prefix, val, val_col)) in segments.iter().enumerate().rev() {
        let val_w = estimate_text_w(val, 11.0, true);
        let pre_w = estimate_text_w(prefix, 11.0, false);

        shapes.push(Shape::Text {
            pos: Point::new(cursor_right, y),
            text: val.clone(),
            size: 11.0,
            weight: FontWeight::SemiBold,
            color: *val_col,
            align: TextAlign::Right,
        });
        cursor_right -= val_w + 4.0;

        shapes.push(Shape::Text {
            pos: Point::new(cursor_right, y),
            text: (*prefix).to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Right,
        });
        cursor_right -= pre_w;

        if idx > 0 {
            cursor_right -= 10.0;
            shapes.push(Shape::Text {
                pos: Point::new(cursor_right, y),
                text: "·".to_string(),
                size: 11.0,
                weight: FontWeight::Normal,
                color: c.muted.with_alpha(0.65),
                align: TextAlign::Center,
            });
            cursor_right -= 10.0;
        }
    }
}

fn estimate_text_w(s: &str, size: f32, semibold: bool) -> f32 {
    let avg_ch = size * if semibold { 0.59 } else { 0.55 };
    s.chars()
        .map(|ch| match ch {
            ' ' | '.' | ':' | 'i' | 'l' | 'I' | '!' | '·' | '(' | ')' => avg_ch * 0.55,
            'M' | 'W' => avg_ch * 1.40,
            'A'..='Z' => avg_ch * 1.15,
            _ => avg_ch,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::all_shapes_finite;

    fn sample_input(tab: Tab, dark: bool) -> FrameInput {
        FrameInput {
            active_tab: tab,
            dark_theme: dark,
            effects: EffectsMode::Full,
            lang: LanguageSetting::En,
            paused: false,
            maximized: false,
            status: StatusBarData {
                events_lost_60s: 12,
                wfp_active: true,
                core_ram_mb: Some(14.2),
                active_connections: 214,
                paused: false,
                disconnected: false,
            },
            hover: None,
        }
    }

    #[test]
    fn frame_hit_tests_all_tabs_and_icon_buttons() {
        let layout = layout_frame(&sample_input(Tab::Overview, true), (1440.0, 900.0));
        assert!(all_shapes_finite(&layout.shapes));
        assert_eq!(layout.hit_targets.len(), 10);

        // Every hit target's center must hit back to itself.
        for &(expected_hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_frame(&layout, rect.center()), Some(expected_hit));
        }
        // Clicking inside content area must not hit any top-bar control.
        assert_eq!(hit_test_frame(&layout, layout.content_rect.center()), None);

        // Verify WM_NCHITTEST classification: resize borders, HTMAXBUTTON, HTCAPTION, HTCLIENT.
        assert_eq!(
            classify_nc_hit(&layout, (1440.0, 900.0), Point::new(2.0, 2.0), false, RESIZE_BORDER_DIP),
            NcHitZone::TopLeft
        );
        assert_eq!(
            classify_nc_hit(&layout, (1440.0, 900.0), Point::new(700.0, 2.0), false, RESIZE_BORDER_DIP),
            NcHitZone::Top
        );
        // Maximized windows disable outer resize borders.
        assert_eq!(
            classify_nc_hit(&layout, (1440.0, 900.0), Point::new(2.0, 2.0), true, RESIZE_BORDER_DIP),
            NcHitZone::Caption
        );
        // Maximize button reports HTMAXBUTTON so Windows 11 Snap Layouts appear.
        assert_eq!(
            classify_nc_hit(
                &layout,
                (1440.0, 900.0),
                layout.caption_buttons[1].center(),
                false,
                RESIZE_BORDER_DIP
            ),
            NcHitZone::MaxButton
        );
        // Empty title bar space between brand and tab pill reports HTCAPTION.
        assert_eq!(
            classify_nc_hit(&layout, (1440.0, 900.0), Point::new(300.0, 34.0), false, RESIZE_BORDER_DIP),
            NcHitZone::Caption
        );
        // Content area and interactive buttons report HTCLIENT.
        assert_eq!(
            classify_nc_hit(&layout, (1440.0, 900.0), layout.content_rect.center(), false, RESIZE_BORDER_DIP),
            NcHitZone::Client
        );
        assert_eq!(
            classify_nc_hit(
                &layout,
                (1440.0, 900.0),
                layout.caption_buttons[2].center(),
                false,
                RESIZE_BORDER_DIP
            ),
            NcHitZone::Client
        );
    }

    #[test]
    fn frame_supports_all_tabs_dark_and_light_and_small_sizes() {
        for tab in [
            Tab::Overview,
            Tab::Connections,
            Tab::Processes,
            Tab::Log,
            Tab::Settings,
        ] {
            for dark in [true, false] {
                let layout = layout_frame(&sample_input(tab, dark), (1440.0, 900.0));
                assert!(all_shapes_finite(&layout.shapes));
                assert!(layout.content_rect.w > 1000.0);
                assert!(layout.content_rect.h > 700.0);
            }
        }

        // Tiny / degenerate sizes must never panic or emit NaN.
        for sz in [(0.0, 0.0), (100.0, 80.0), (640.0, 400.0), (f32::NAN, 900.0)] {
            let layout = layout_frame(&sample_input(Tab::Overview, true), sz);
            assert!(all_shapes_finite(&layout.shapes));
        }
    }

    #[test]
    fn status_bar_renders_core_ram_and_metrics() {
        let layout = layout_frame(&sample_input(Tab::Overview, true), (1440.0, 900.0));
        let texts: Vec<&str> = layout
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Text { text, .. } => Some(text.as_str()),
                _ => None,
            })
            .collect();
        assert!(texts.contains(&"14.2 MB"));
        assert!(texts.contains(&"12 (60 s)"));
        assert!(texts.contains(&"active"));
        assert!(texts.contains(&"214"));
    }

    #[test]
    fn placeholder_tab_emits_frosted_glass_and_coming_soon() {
        let frame = layout_frame(&sample_input(Tab::Processes, true), (1440.0, 900.0));
        let shapes = layout_placeholder_tab(
            "Processes",
            "Per-process traffic & listening ports",
            frame.content_rect,
            frame.eye_rect,
            (1440.0, 900.0),
            true,
        );
        assert!(all_shapes_finite(&shapes));
        assert!(shapes.iter().any(|s| matches!(
            s,
            Shape::Text { text, .. } if text == "Coming soon"
        )));
        assert!(shapes.iter().any(|s| matches!(
            s,
            Shape::Image {
                asset: ImageAsset::EyeBg,
                blur_sigma,
                ..
            } if *blur_sigma > 0.0
        )));
    }

    #[test]
    fn simple_effects_omits_eye_bitmap_blur_and_additive_glow() {
        let mut input = sample_input(Tab::Overview, true);
        input.effects = EffectsMode::Simple;
        let layout = layout_frame(&input, (1440.0, 900.0));
        assert!(all_shapes_finite(&layout.shapes));

        let mut shapes = layout.shapes.clone();
        push_glass_panel(
            &mut shapes,
            layout.content_rect,
            14.0,
            layout.eye_rect,
            (1440.0, 900.0),
            true,
            EffectsMode::Simple,
        );

        assert!(!shapes.iter().any(|s| matches!(
            s,
            Shape::Image {
                asset: ImageAsset::EyeBg,
                ..
            }
        )));
        assert!(!shapes.iter().any(|s| matches!(
            s,
            Shape::Image { blur_sigma, .. } if *blur_sigma > 0.0
        )));
        assert!(!shapes.iter().any(|s| matches!(
            s,
            Shape::Circle { blend: BlendMode::Additive, .. }
                | Shape::Path { blend: BlendMode::Additive, .. }
                | Shape::Polyline { blend: BlendMode::Additive, .. }
        )));
    }

    #[test]
    fn confirm_modal_fades_slides_and_hit_tests_buttons_and_backdrop() {
        let frame = layout_frame(&sample_input(Tab::Settings, true), (1440.0, 900.0));
        let half = layout_confirm_modal(
            &ConfirmModalInput {
                title: "Reset learned state",
                body: "Reset all learned destinations?\n\nExisting whitelist stays untouched.",
                cancel_label: "Cancel",
                confirm_label: "Reset",
                destructive: true,
                dark_theme: true,
                effects: EffectsMode::Full,
                hover: None,
                appear_t: 0.5,
            },
            (1440.0, 900.0),
            frame.eye_rect,
            None,
        );
        assert!(all_shapes_finite(&half.shapes));
        assert_eq!(
            hit_test_confirm_modal(&half, half.cancel_rect.center()),
            Some(ConfirmModalHit::Cancel)
        );
        assert_eq!(
            hit_test_confirm_modal(&half, half.confirm_rect.center()),
            Some(ConfirmModalHit::Confirm)
        );
        assert_eq!(
            hit_test_confirm_modal(&half, Point::new(10.0, 10.0)),
            Some(ConfirmModalHit::Backdrop)
        );
    }
}
