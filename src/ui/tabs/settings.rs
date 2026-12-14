//! Settings tab (V5 + P-polish 2): full-width 2-column frosted glass settings grid.
//!
//! All 7 sections fit cleanly on a 1440×900 screen without a left navigation sidebar.
//! When the window is short (or the Trusted list grows), the panel area scrolls smoothly
//! via the mouse wheel with a translucent scrollbar indicator.
//!
//! Pure Rust layout, slider value math, and hit testing so every control is unit-testable
//! without Win32 or admin privileges.

use crate::config::{DashboardEffects, HashProvider, LanguageSetting, SettingsConfig, ThemeSetting};
use crate::default_trust::active_default_publishers;
use crate::ipc::protocol::WhitelistDto;
use crate::strings::{StrKey, t};
use crate::ui::anim::{
    AnimBank, HOVER_DOMAIN_SETTINGS, SEG_SET_EFFECTS, SEG_SET_HASH, SEG_SET_KEEP_LOG, SEG_SET_LANG,
    SEG_SET_THEME, SEG_SET_TRUSTED, TOGGLE_FLAG_NEW_DEST, TOGGLE_NOTIFY_LOST,
    TOGGLE_NOTIFY_SUS, TOGGLE_NOTIFY_UNUSUAL, TOGGLE_OPEN_DASHBOARD_ON_START,
    TOGGLE_QUIET_HOURS, TOGGLE_START_WITH_WINDOWS, TOGGLE_WFP_AUDIT, hover_id,
};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
};
use crate::ui::tabs::{
    approx_text_w, push_button_anim, push_kv_row, push_scrollbar, push_section_header,
    push_segmented_control_anim, push_slider, push_toggle_switch_anim, truncate_text_to_width,
};

/// Viewport width threshold (DIP) below which Settings switches from 2 columns to 1 column.
/// Matches a ~1100 DIP window width (`1100 - 2*22 = 1056 DIP` content width).
pub const SETTINGS_SINGLE_COL_VIEWPORT_W: f32 = 1056.0;

/// Active sub-tab inside the Trusted List card (`Processes / Destinations`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TrustedSubTab {
    #[default]
    Processes,
    Destinations,
    Quarantine,
}

pub fn hash_provider_idx(p: HashProvider) -> usize {
    match p {
        HashProvider::Off => 0,
        HashProvider::Defender => 1,
        HashProvider::VirusTotal => 2,
    }
}

/// Position of a Trusted List sub-tab in its segmented control.
pub fn trusted_tab_index(tab: TrustedSubTab) -> usize {
    match tab {
        TrustedSubTab::Processes => 0,
        TrustedSubTab::Destinations => 1,
        TrustedSubTab::Quarantine => 2,
    }
}

/// Which threshold slider is currently being dragged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SliderKind {
    Suspicious,
    Unusual,
}

/// Interactive controls inside the Settings tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsHit {
    Language(LanguageSetting),
    Theme(ThemeSetting),
    ToggleStartWithWindows,
    ToggleOpenDashboardOnStart,
    Slider(SliderKind),
    ToggleFlagNewDest,
    EditRulesToml,
    TrustedTab(TrustedSubTab),
    RemoveTrustedProcess(usize),
    RemoveDefaultPublisher(usize),
    RemoveTrustedDestination(usize),
    ReleaseQuarantine(usize),
    TrustedScrollbar,
    ToggleWfpAudit,
    ToggleNotifySuspicious,
    ToggleNotifyUnusual,
    ToggleNotifyEventsLost,
    ToggleQuietHours,
    CycleQuietStart,
    CycleQuietEnd,
    KeepLogDays(u64),
    Effects(DashboardEffects),
    OpenLogFolder,
    HashProvider(HashProvider),
    PasteVtKey,
    ResetLearnedState,
    Scrollbar,
}

/// Persistent UI state for the Settings tab.
#[derive(Debug, Clone, Default)]
pub struct SettingsTabState {
    pub trusted_tab: TrustedSubTab,
    pub trusted_scroll: f32,
    pub body_scroll: f32,
    pub dragging_slider: Option<SliderKind>,
}

/// Inputs to [`layout_settings_tab`].
pub struct SettingsLayoutInput<'a> {
    pub settings: &'a SettingsConfig,
    pub whitelist: &'a WhitelistDto,
    pub wfp_active: bool,
    pub state: &'a SettingsTabState,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub hover: Option<Point>,
}

/// Output of [`layout_settings_tab`].
#[derive(Debug, Clone)]
pub struct SettingsLayout {
    pub shapes: Vec<Shape>,
    /// Full scrollable viewport hosting the settings card grid.
    pub body_viewport_rect: Rect,
    /// Bounding rectangles of the 7 section cards (General, Detection, Trusted, Capture,
    /// Notifications, Data & performance, About) in viewport coordinates.
    pub card_rects: [Rect; 7],
    pub hit_targets: Vec<(SettingsHit, Rect)>,
    pub hovered: Option<SettingsHit>,
    pub body_max_scroll: f32,
    /// Scrollbar track rect when settings content overflows vertically (for drag scrolling).
    pub body_scrollbar_track: Option<Rect>,
    /// Inner scrollable list viewport inside the Trusted List card (for wheel routing).
    pub trusted_list_rect: Rect,
    pub trusted_max_scroll: f32,
    pub trusted_scrollbar_track: Option<Rect>,
    /// `true` when narrow viewport (< 1100 DIP window) switched the grid into a single column.
    pub is_single_column: bool,
    pub sus_slider_rect: Rect,
    pub unusual_slider_rect: Rect,
}

/// Convert a pointer X coordinate along `track` into a clamped integer slider value in `min..=max`.
pub fn slider_value_from_x(track: Rect, x: f32, min: i32, max: i32) -> i32 {
    if track.w <= 0.0 || max <= min {
        return min;
    }
    let frac = ((x - track.x) / track.w).clamp(0.0, 1.0);
    let raw = min as f32 + frac * (max - min) as f32;
    (raw.round() as i32).clamp(min, max)
}

/// Extract just the filename from a Windows path for concise display in the Trusted list.
pub fn display_filename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Map a [`SettingsHit`] to a stable hover animation ID in [`AnimBank`].
pub fn settings_hit_hover_id(hit: SettingsHit) -> Option<u64> {
    let code = match hit {
        SettingsHit::Language(LanguageSetting::En) => 1,
        SettingsHit::Language(LanguageSetting::Id) => 2,
        SettingsHit::Theme(ThemeSetting::System) => 3,
        SettingsHit::Theme(ThemeSetting::Light) => 4,
        SettingsHit::Theme(ThemeSetting::Dark) => 5,
        SettingsHit::ToggleStartWithWindows => 6,
        SettingsHit::Slider(SliderKind::Suspicious) => 7,
        SettingsHit::Slider(SliderKind::Unusual) => 8,
        SettingsHit::ToggleFlagNewDest => 9,
        SettingsHit::EditRulesToml => 10,
        SettingsHit::TrustedTab(TrustedSubTab::Processes) => 11,
        SettingsHit::TrustedTab(TrustedSubTab::Destinations) => 12,
        SettingsHit::TrustedTab(TrustedSubTab::Quarantine) => 29,
        SettingsHit::ToggleWfpAudit => 13,
        SettingsHit::ToggleNotifySuspicious => 14,
        SettingsHit::ToggleNotifyUnusual => 15,
        SettingsHit::ToggleNotifyEventsLost => 16,
        SettingsHit::ToggleQuietHours => 17,
        SettingsHit::CycleQuietStart => 18,
        SettingsHit::CycleQuietEnd => 19,
        SettingsHit::KeepLogDays(7) => 20,
        SettingsHit::KeepLogDays(30) => 21,
        SettingsHit::KeepLogDays(_) => 22,
        SettingsHit::Effects(DashboardEffects::Auto) => 23,
        SettingsHit::Effects(DashboardEffects::Full) => 24,
        SettingsHit::Effects(DashboardEffects::Simple) => 25,
        SettingsHit::OpenLogFolder => 26,
        SettingsHit::ResetLearnedState => 27,
        SettingsHit::ToggleOpenDashboardOnStart => 28,
        SettingsHit::HashProvider(HashProvider::Off) => 30,
        SettingsHit::HashProvider(HashProvider::Defender) => 31,
        SettingsHit::HashProvider(HashProvider::VirusTotal) => 32,
        SettingsHit::PasteVtKey => 33,
        SettingsHit::RemoveTrustedProcess(i) => 100 + (i as u32),
        SettingsHit::RemoveDefaultPublisher(i) => 300 + (i as u32),
        SettingsHit::RemoveTrustedDestination(i) => 200 + (i as u32),
        SettingsHit::ReleaseQuarantine(i) => 500 + (i as u32),
        SettingsHit::Scrollbar | SettingsHit::TrustedScrollbar => return None,
    };
    Some(hover_id(HOVER_DOMAIN_SETTINGS, code))
}

#[inline]
fn settings_hover_t(anim: Option<&AnimBank>, hit: SettingsHit, fallback_hov: bool) -> f32 {
    match (anim, settings_hit_hover_id(hit)) {
        (Some(a), Some(id)) => a.hover_t(id, fallback_hov),
        _ => if fallback_hov { 1.0 } else { 0.0 },
    }
}

/// Lay out the full Settings tab as a full-width 2-column frosted glass grid with even gutters
/// and aligned row heights (scrolls vertically when the window is shorter than all 4 card rows).
pub fn layout_settings_tab(
    input: &SettingsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> SettingsLayout {
    layout_settings_tab_animated(input, content_rect, eye_rect, window_size, None)
}

/// Animated variant of [`layout_settings_tab`] driving sliding toggle knobs, sliding segmented
/// controls, and eased hover highlights from `anim`.
pub fn layout_settings_tab_animated(
    input: &SettingsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    anim: Option<&AnimBank>,
) -> SettingsLayout {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return SettingsLayout {
            shapes: Vec::new(),
            body_viewport_rect: zero,
            card_rects: [zero; 7],
            hit_targets: Vec::new(),
            hovered: None,
            body_max_scroll: 0.0,
            body_scrollbar_track: None,
            trusted_list_rect: zero,
            trusted_max_scroll: 0.0,
            trusted_scrollbar_track: None,
            is_single_column: false,
            sus_slider_rect: zero,
            unusual_slider_rect: zero,
        };
    }
    let c = frame_colors(input.dark_theme);
    let gap = 14.0;
    let body_viewport_rect = content_rect;
    let is_single_column = body_viewport_rect.w < SETTINGS_SINGLE_COL_VIEWPORT_W;

    // Individual card heights (Trusted list uses an inner scrollable 4-row viewport so all
    // 17+ default publishers and unlimited user entries stay reachable without pushing cards off 1440×900).
    let general_h = 206.0_f32;
    let detection_h = 192.0_f32;
    let trusted_h = 222.0_f32;
    let capture_h = 222.0_f32;
    let notif_h = 200.0_f32;
    let data_h = 200.0_f32;
    let about_h = 114.0_f32;

    let (total_body_h, raw_card_layout): (f32, [(usize, f32, f32); 7]) = if is_single_column {
        let heights = [
            general_h,
            detection_h,
            trusted_h,
            capture_h,
            notif_h,
            data_h,
            about_h,
        ];
        let mut y = 0.0_f32;
        let mut arr = [(0usize, 0.0_f32, 0.0_f32); 7];
        for (i, &ch) in heights.iter().enumerate() {
            arr[i] = (0, y, ch);
            y += ch + gap;
        }
        ((y - gap).max(0.0), arr)
    } else {
        let row0_h = general_h.max(detection_h);
        let row1_h = trusted_h.max(capture_h);
        let row2_h = notif_h.max(data_h);
        let row3_h = about_h;

        let r0_y = 0.0_f32;
        let r1_y = r0_y + row0_h + gap;
        let r2_y = r1_y + row1_h + gap;
        let r3_y = r2_y + row2_h + gap;
        let total = r3_y + row3_h;
        (
            total,
            [
                (0, r0_y, row0_h),
                (1, r0_y, row0_h),
                (0, r1_y, row1_h),
                (1, r1_y, row1_h),
                (0, r2_y, row2_h),
                (1, r2_y, row2_h),
                (0, r3_y, row3_h),
            ],
        )
    };

    let body_max_scroll = (total_body_h - body_viewport_rect.h).max(0.0);
    // Add 4 DIP of bottom clearance when scrollable so the bottom rim of the last card never clips.
    let body_max_scroll = if body_max_scroll > 0.5 {
        body_max_scroll + 4.0
    } else {
        0.0
    };
    let scroll = if input.state.body_scroll.is_finite() {
        input.state.body_scroll.clamp(0.0, body_max_scroll)
    } else {
        0.0
    };

    // Reserve 12 DIP on the right for the thin scrollbar whenever vertical scrolling is needed.
    let scrollbar_reserve = if body_max_scroll > 0.5 { 12.0 } else { 0.0 };
    let grid_w = (body_viewport_rect.w - scrollbar_reserve).max(160.0);
    let col_w = if is_single_column {
        grid_w
    } else {
        ((grid_w - gap) * 0.5).max(180.0)
    };
    let col0_x = body_viewport_rect.x;
    let col1_x = body_viewport_rect.x + col_w + gap;

    let mut card_rects = [Rect::new(0.0, 0.0, 0.0, 0.0); 7];
    for (i, &(col, ry, ch)) in raw_card_layout.iter().enumerate() {
        let cx = if col == 0 { col0_x } else { col1_x };
        card_rects[i] = Rect::new(cx, body_viewport_rect.y + ry - scroll, col_w, ch);
    }

    let mut shapes = Vec::with_capacity(320);
    let mut hit_targets: Vec<(SettingsHit, Rect)> = Vec::with_capacity(32);

    shapes.push(Shape::PushClipRoundRect {
        rect: body_viewport_rect,
        radius: 14.0,
    });

    for rect in card_rects {
        if rect.y + rect.h >= body_viewport_rect.y
            && rect.y <= body_viewport_rect.y + body_viewport_rect.h
        {
            push_glass_panel(
                &mut shapes,
                rect,
                14.0,
                eye_rect,
                window_size,
                input.dark_theme,
                input.effects,
            );
        }
    }

    let vp = body_viewport_rect;
    let body_hover = input.hover.filter(|pt| vp.contains(*pt));
    let lang = input.settings.language;

    // Card 0: General
    push_card_general(
        &mut shapes,
        &mut hit_targets,
        card_rects[0],
        vp,
        input.settings,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 1: Detection rules
    let (sus_slider_rect, unusual_slider_rect) = push_card_detection(
        &mut shapes,
        &mut hit_targets,
        card_rects[1],
        vp,
        input.settings,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 2: Trusted list
    let (trusted_list_rect, trusted_max_scroll, trusted_scrollbar_track) = push_card_trusted(
        &mut shapes,
        &mut hit_targets,
        card_rects[2],
        vp,
        input.whitelist,
        input.state.trusted_tab,
        input.state.trusted_scroll,
        input.dark_theme,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 3: Capture
    push_card_capture(
        &mut shapes,
        &mut hit_targets,
        card_rects[3],
        vp,
        input.wfp_active,
        input.settings,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 4: Notifications
    push_card_notifications(
        &mut shapes,
        &mut hit_targets,
        card_rects[4],
        vp,
        input.settings,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 5: Data & performance
    push_card_data_perf(
        &mut shapes,
        &mut hit_targets,
        card_rects[5],
        vp,
        input.settings,
        body_hover,
        anim,
        lang,
        &c,
    );

    // Card 6: About
    push_card_about(&mut shapes, card_rects[6], input.settings.hash_provider, lang, &c);

    let body_scrollbar_track = if body_max_scroll > 0.5 && body_viewport_rect.h > 16.0 {
        let track = Rect::new(
            body_viewport_rect.x + body_viewport_rect.w - 6.0,
            body_viewport_rect.y + 4.0,
            6.0,
            (body_viewport_rect.h - 8.0).max(8.0),
        );
        push_scrollbar(
            &mut shapes,
            track,
            scroll,
            body_max_scroll,
            body_viewport_rect.h,
            input.dark_theme,
        );
        let hit_track = Rect::new(track.x - 4.0, track.y, track.w + 6.0, track.h);
        hit_targets.push((SettingsHit::Scrollbar, hit_track));
        Some(track)
    } else {
        None
    };

    shapes.push(Shape::PopClip);

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    SettingsLayout {
        shapes,
        body_viewport_rect,
        card_rects,
        hit_targets,
        hovered,
        body_max_scroll,
        body_scrollbar_track,
        trusted_list_rect,
        trusted_max_scroll,
        trusted_scrollbar_track,
        is_single_column,
        sus_slider_rect,
        unusual_slider_rect,
    }
}

fn push_card_row_label_and_divider(
    shapes: &mut Vec<Shape>,
    x: f32,
    y: f32,
    w: f32,
    row_h: f32,
    label: &str,
    c: &FrameColors,
) {
    shapes.push(Shape::Text {
        pos: Point::new(x, y + row_h * 0.5 + 4.0),
        text: label.to_string(),
        size: 11.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
    shapes.push(Shape::Line {
        from: Point::new(x, y + row_h),
        to: Point::new(x + w, y + row_h),
        color: c.border.mul_alpha(0.55),
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });
}

fn visible_in_vp(r: Rect, vp: Rect) -> bool {
    r.y + r.h > vp.y && r.y < vp.y + vp.h
}

/// Helper to detect which segment inside a segmented control is hovered and read its eased hover_t.
fn seg_hover_state(
    outer: Rect,
    widths: &[f32],
    hits: &[SettingsHit],
    hover: Option<Point>,
    anim: Option<&AnimBank>,
) -> (Option<usize>, f32) {
    let mut x = outer.x + 3.0;
    let inner_y = outer.y + 3.0;
    let inner_h = (outer.h - 6.0).max(12.0);
    for (i, (&w, &hit)) in widths.iter().zip(hits.iter()).enumerate() {
        let r = Rect::new(x, inner_y, w, inner_h);
        if hover.is_some_and(|pt| r.contains(pt)) {
            return (Some(i), settings_hover_t(anim, hit, true));
        }
        x += w;
    }
    (None, 0.0)
}

#[allow(clippy::too_many_arguments)]
fn push_card_general(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    settings: &SettingsConfig,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsGeneral), c);

    let mut y = card.y + 34.0;
    let row_h = 32.0;

    // 1. Language: English / Bahasa Indonesia (keep native language names always)
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetLanguage), c);
    let lang_widths = [58.0_f32, 110.0];
    let lang_w = lang_widths.iter().sum::<f32>() + 6.0;
    let lang_outer = Rect::new(x + w - lang_w, y + 2.5, lang_w, 27.0);
    let lang_active = usize::from(settings.language == LanguageSetting::Id);
    let lang_hits = [
        SettingsHit::Language(LanguageSetting::En),
        SettingsHit::Language(LanguageSetting::Id),
    ];
    let (lang_hov, lang_ht) = seg_hover_state(lang_outer, &lang_widths, &lang_hits, hover, anim);
    let lang_pos = anim.map_or(lang_active as f32, |a| a.segment_pos(SEG_SET_LANG, lang_active));
    let lang_rects = push_segmented_control_anim(
        shapes,
        lang_outer,
        &["English", "Bahasa Indonesia"],
        &lang_widths,
        lang_active,
        lang_pos,
        lang_hov,
        lang_ht,
        c,
    );
    if visible_in_vp(lang_outer, vp) {
        hit_targets.push((lang_hits[0], lang_rects[0]));
        hit_targets.push((lang_hits[1], lang_rects[1]));
    }
    y += row_h;

    // 2. Theme: System / Light / Dark
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetTheme), c);
    let theme_labels = [
        t(lang, StrKey::ThemeSystem),
        t(lang, StrKey::ThemeLight),
        t(lang, StrKey::ThemeDark),
    ];
    let theme_widths = [
        (approx_text_w(theme_labels[0], 11.0) + 18.0).max(56.0),
        (approx_text_w(theme_labels[1], 11.0) + 18.0).max(46.0),
        (approx_text_w(theme_labels[2], 11.0) + 18.0).max(44.0),
    ];
    let theme_w = theme_widths.iter().sum::<f32>() + 6.0;
    let theme_outer = Rect::new(x + w - theme_w, y + 2.5, theme_w, 27.0);
    let theme_active = match settings.theme {
        ThemeSetting::System => 0,
        ThemeSetting::Light => 1,
        ThemeSetting::Dark => 2,
    };
    let theme_hits = [
        SettingsHit::Theme(ThemeSetting::System),
        SettingsHit::Theme(ThemeSetting::Light),
        SettingsHit::Theme(ThemeSetting::Dark),
    ];
    let (theme_hov, theme_ht) = seg_hover_state(theme_outer, &theme_widths, &theme_hits, hover, anim);
    let theme_pos = anim.map_or(theme_active as f32, |a| a.segment_pos(SEG_SET_THEME, theme_active));
    let theme_rects = push_segmented_control_anim(
        shapes,
        theme_outer,
        &theme_labels,
        &theme_widths,
        theme_active,
        theme_pos,
        theme_hov,
        theme_ht,
        c,
    );
    if visible_in_vp(theme_outer, vp) {
        hit_targets.push((theme_hits[0], theme_rects[0]));
        hit_targets.push((theme_hits[1], theme_rects[1]));
        hit_targets.push((theme_hits[2], theme_rects[2]));
    }
    y += row_h;

    // 3. Start with Windows (store only, default OFF)
    push_card_row_label_and_divider(
        shapes,
        x,
        y,
        w,
        row_h,
        t(lang, StrKey::SetStartWithWindows),
        c,
    );
    let sw_r = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    let sw_on_t = anim.map_or(if settings.start_with_windows { 1.0 } else { 0.0 }, |a| {
        a.toggle_t(TOGGLE_START_WITH_WINDOWS, settings.start_with_windows)
    });
    let sw_ht = settings_hover_t(
        anim,
        SettingsHit::ToggleStartWithWindows,
        hover.is_some_and(|pt| sw_r.contains(pt)),
    );
    push_toggle_switch_anim(shapes, sw_r, sw_on_t, sw_ht, c);
    if visible_in_vp(sw_r, vp) {
        hit_targets.push((SettingsHit::ToggleStartWithWindows, sw_r));
    }
    y += row_h;

    // 4. Open dashboard on start (manual launch opens UI; `--autostart` always stays in tray)
    push_card_row_label_and_divider(
        shapes,
        x,
        y,
        w,
        row_h,
        t(lang, StrKey::SetOpenDashboardOnStart),
        c,
    );
    let od_r = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    let od_on_t = anim.map_or(if settings.open_dashboard_on_start { 1.0 } else { 0.0 }, |a| {
        a.toggle_t(TOGGLE_OPEN_DASHBOARD_ON_START, settings.open_dashboard_on_start)
    });
    let od_ht = settings_hover_t(
        anim,
        SettingsHit::ToggleOpenDashboardOnStart,
        hover.is_some_and(|pt| od_r.contains(pt)),
    );
    push_toggle_switch_anim(shapes, od_r, od_on_t, od_ht, c);
    if visible_in_vp(od_r, vp) {
        hit_targets.push((SettingsHit::ToggleOpenDashboardOnStart, od_r));
    }
    y += row_h;

    // 5. Close button behavior (info only — Option C exits UI to free GPU RAM)
    push_kv_row(
        shapes,
        x,
        y + 4.0,
        w,
        t(lang, StrKey::SetCloseBehavior),
        t(lang, StrKey::SetCloseBehaviorVal),
        c.text,
        c,
    );
}

#[allow(clippy::too_many_arguments)]
fn push_card_detection(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    settings: &SettingsConfig,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) -> (Rect, Rect) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsDetection), c);

    let mut y = card.y + 34.0;
    let row_h = 31.0;
    let slider_w = (w * 0.36).clamp(90.0, 170.0);

    // 1. Suspicious from score
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetSusScore), c);
    let sus_track = Rect::new(x + w - slider_w - 32.0, y + 5.5, slider_w, 20.0);
    push_slider(
        shapes,
        sus_track,
        settings.suspicious_threshold,
        1,
        100,
        hover.is_some_and(|pt| sus_track.contains(pt)),
        c,
    );
    shapes.push(Shape::Text {
        pos: Point::new(x + w, y + row_h * 0.5 + 4.0),
        text: settings.suspicious_threshold.to_string(),
        size: 11.5,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Right,
    });
    if visible_in_vp(sus_track, vp) {
        hit_targets.push((SettingsHit::Slider(SliderKind::Suspicious), sus_track));
    }
    y += row_h;

    // 2. Unusual from score
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetUnusualScore), c);
    let un_track = Rect::new(x + w - slider_w - 32.0, y + 5.5, slider_w, 20.0);
    push_slider(
        shapes,
        un_track,
        settings.unusual_threshold,
        1,
        100,
        hover.is_some_and(|pt| un_track.contains(pt)),
        c,
    );
    shapes.push(Shape::Text {
        pos: Point::new(x + w, y + row_h * 0.5 + 4.0),
        text: settings.unusual_threshold.to_string(),
        size: 11.5,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Right,
    });
    if visible_in_vp(un_track, vp) {
        hit_targets.push((SettingsHit::Slider(SliderKind::Unusual), un_track));
    }
    y += row_h;

    // 3. Flag first contact with new destinations
    push_card_row_label_and_divider(
        shapes,
        x,
        y,
        w,
        row_h,
        t(lang, StrKey::SetFlagNewDest),
        c,
    );
    let flag_sw = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    let flag_on_t = anim.map_or(if settings.flag_new_destination { 1.0 } else { 0.0 }, |a| {
        a.toggle_t(TOGGLE_FLAG_NEW_DEST, settings.flag_new_destination)
    });
    let flag_ht = settings_hover_t(
        anim,
        SettingsHit::ToggleFlagNewDest,
        hover.is_some_and(|pt| flag_sw.contains(pt)),
    );
    push_toggle_switch_anim(shapes, flag_sw, flag_on_t, flag_ht, c);
    if visible_in_vp(flag_sw, vp) {
        hit_targets.push((SettingsHit::ToggleFlagNewDest, flag_sw));
    }
    y += row_h + 10.0;

    // 4. Edit rules.toml button + note
    let edit_lbl = t(lang, StrKey::BtnEditRules);
    let edit_w = (approx_text_w(edit_lbl, 11.0) + 24.0).clamp(178.0_f32.min(w), w);
    let edit_r = Rect::new(x, y, edit_w, 26.0);
    let edit_ht = settings_hover_t(
        anim,
        SettingsHit::EditRulesToml,
        hover.is_some_and(|pt| edit_r.contains(pt)),
    );
    push_button_anim(shapes, edit_r, edit_lbl, false, edit_ht, false, c);
    if visible_in_vp(edit_r, vp) {
        hit_targets.push((SettingsHit::EditRulesToml, edit_r));
    }
    shapes.push(Shape::Text {
        pos: Point::new(x, y + 41.0),
        text: truncate_text_to_width(t(lang, StrKey::NoteThresholds), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    (sus_track, un_track)
}

#[allow(clippy::too_many_arguments)]
fn push_card_trusted(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    whitelist: &WhitelistDto,
    tab: TrustedSubTab,
    raw_scroll: f32,
    dark_theme: bool,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) -> (Rect, f32, Option<Rect>) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsTrusted), c);

    let active_defaults = active_default_publishers(&whitelist.disabled_default_publishers);
    let total_proc_items = whitelist.processes.len() + active_defaults.len();

    let mut y = card.y + 34.0;
    let p_lbl = format!("{}  {}", t(lang, StrKey::TabProcesses), total_proc_items);
    let d_lbl = format!(
        "{}  {}",
        t(lang, StrKey::DestinationsHeading),
        whitelist.destinations.len()
    );
    let pw = (approx_text_w(&p_lbl, 11.0) + 18.0).max(84.0);
    let dw = (approx_text_w(&d_lbl, 11.0) + 18.0).max(96.0);
    let q_lbl = format!("{}  {}", t(lang, StrKey::QuarantineHeading), whitelist.quarantined.len());
    let qw = (approx_text_w(&q_lbl, 11.0) + 18.0).max(96.0);
    let seg_outer = Rect::new(x, y, pw + dw + qw + 8.0, 27.0);
    let seg_active = trusted_tab_index(tab);
    let seg_hits = [
        SettingsHit::TrustedTab(TrustedSubTab::Processes),
        SettingsHit::TrustedTab(TrustedSubTab::Destinations),
        SettingsHit::TrustedTab(TrustedSubTab::Quarantine),
    ];
    let (seg_hov, seg_ht) = seg_hover_state(seg_outer, &[pw, dw, qw], &seg_hits, hover, anim);
    let seg_pos = anim.map_or(seg_active as f32, |a| a.segment_pos(SEG_SET_TRUSTED, seg_active));
    let seg_rects = push_segmented_control_anim(
        shapes,
        seg_outer,
        &[p_lbl.as_str(), d_lbl.as_str(), q_lbl.as_str()],
        &[pw, dw, qw],
        seg_active,
        seg_pos,
        seg_hov,
        seg_ht,
        c,
    );
    if visible_in_vp(seg_outer, vp) {
        hit_targets.push((seg_hits[0], seg_rects[0]));
        hit_targets.push((seg_hits[1], seg_rects[1]));
        hit_targets.push((seg_hits[2], seg_rects[2]));
    }
    y += 32.0;

    let row_h = 28.0;
    let list_h = (card.y + card.h - 26.0 - y).max(row_h);
    let list_rect = Rect::new(x, y, w, list_h);
    let total_rows = match tab {
        TrustedSubTab::Processes => total_proc_items,
        TrustedSubTab::Destinations => whitelist.destinations.len(),
        TrustedSubTab::Quarantine => whitelist.quarantined.len(),
    };
    let total_h = (total_rows as f32) * row_h;
    let trusted_max_scroll = (total_h - list_h).max(0.0);
    let scroll = if raw_scroll.is_finite() {
        raw_scroll.clamp(0.0, trusted_max_scroll)
    } else {
        0.0
    };
    let sb_reserve = if trusted_max_scroll > 0.5 { 10.0 } else { 0.0 };
    let row_w = (w - sb_reserve).max(100.0);

    let rem_lbl = t(lang, StrKey::BtnRemove);
    let rem_w = (approx_text_w(rem_lbl, 11.0) + 18.0).max(60.0);
    let def_tag_lbl = t(lang, StrKey::TagDefault);
    let def_tag_w = (approx_text_w(def_tag_lbl, 9.5) + 12.0).max(46.0);
    let list_hover = hover.filter(|pt| list_rect.contains(*pt));

    // Clip rows strictly to the inner list area so scrolling never bleeds over the header or note.
    shapes.push(Shape::PushClipRoundRect {
        rect: list_rect,
        radius: 0.0,
    });

    match tab {
        TrustedSubTab::Processes => {
            if total_proc_items == 0 {
                shapes.push(Shape::Text {
                    pos: Point::new(x, y + 18.0),
                    text: t(lang, StrKey::TrustedNoProcesses).to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: c.muted,
                    align: TextAlign::Left,
                });
            } else {
                let user_len = whitelist.processes.len();
                let max_user_w = (row_w - rem_w - 12.0).max(40.0);
                let max_default_w = (row_w - rem_w - def_tag_w - 20.0).max(40.0);

                for idx in 0..total_proc_items {
                    let ry = y + (idx as f32) * row_h - scroll;
                    if ry + row_h < list_rect.y || ry > list_rect.y + list_rect.h {
                        continue;
                    }
                    let row_rect = Rect::new(x, ry, row_w, row_h);
                    let btn_r = Rect::new(x + row_w - rem_w, ry + 2.5, rem_w, 23.0);

                    if idx < user_len {
                        let item = &whitelist.processes[idx];
                        let name = display_filename(&item.path);
                        let label = if item.signer.is_empty() {
                            format!("{name} · {}", t(lang, StrKey::TagUnsigned))
                        } else {
                            format!("{name} · {}", item.signer)
                        };
                        push_card_row_label_and_divider(
                            shapes,
                            x,
                            ry,
                            row_w,
                            row_h,
                            &truncate_text_to_width(&label, max_user_w, 11.5, FontWeight::Normal),
                            c,
                        );
                        let hit = SettingsHit::RemoveTrustedProcess(idx);
                        let ht = settings_hover_t(
                            anim,
                            hit,
                            list_hover.is_some_and(|pt| btn_r.contains(pt)),
                        );
                        push_button_anim(shapes, btn_r, rem_lbl, false, ht, false, c);
                        if visible_in_vp(row_rect, list_rect) && visible_in_vp(btn_r, vp) {
                            hit_targets.push((hit, btn_r));
                        }
                    } else {
                        let def_idx = idx - user_len;
                        let pub_entry = active_defaults[def_idx];
                        let label = format!("{} · {}", pub_entry.id, pub_entry.examples);
                        push_card_row_label_and_divider(
                            shapes,
                            x,
                            ry,
                            row_w,
                            row_h,
                            &truncate_text_to_width(&label, max_default_w, 11.5, FontWeight::Normal),
                            c,
                        );
                        // Crisp "Default" / "Bawaan" pill badge beside the Remove button.
                        let pill_r = Rect::new(btn_r.x - 8.0 - def_tag_w, ry + 5.0, def_tag_w, 18.0);
                        let (pill_fill, pill_border) = if dark_theme {
                            (Color::rgba8(92, 200, 255, 0.13), Color::rgba8(92, 200, 255, 0.34))
                        } else {
                            (Color::rgba8(24, 118, 200, 0.10), Color::rgba8(24, 118, 200, 0.30))
                        };
                        shapes.push(Shape::RoundRect {
                            x: pill_r.x,
                            y: pill_r.y,
                            w: pill_r.w,
                            h: pill_r.h,
                            radius: 5.0,
                            fill: Some(Brush::Solid(pill_fill)),
                            stroke: Some(Stroke::solid(pill_border, 1.0)),
                            blend: BlendMode::Normal,
                        });
                        shapes.push(Shape::Text {
                            pos: Point::new(pill_r.x + pill_r.w * 0.5, pill_r.y + 12.5),
                            text: def_tag_lbl.to_string(),
                            size: 9.5,
                            weight: FontWeight::SemiBold,
                            color: c.blue,
                            align: TextAlign::Center,
                        });

                        let hit = SettingsHit::RemoveDefaultPublisher(def_idx);
                        let ht = settings_hover_t(
                            anim,
                            hit,
                            list_hover.is_some_and(|pt| btn_r.contains(pt)),
                        );
                        push_button_anim(shapes, btn_r, rem_lbl, false, ht, false, c);
                        if visible_in_vp(row_rect, list_rect) && visible_in_vp(btn_r, vp) {
                            hit_targets.push((hit, btn_r));
                        }
                    }
                }
            }
        }
        TrustedSubTab::Destinations => {
            if whitelist.destinations.is_empty() {
                shapes.push(Shape::Text {
                    pos: Point::new(x, y + 18.0),
                    text: t(lang, StrKey::TrustedNoDestinations).to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: c.muted,
                    align: TextAlign::Left,
                });
            } else {
                let max_dest_w = (row_w - rem_w - 12.0).max(40.0);
                for (i, item) in whitelist.destinations.iter().enumerate() {
                    let ry = y + (i as f32) * row_h - scroll;
                    if ry + row_h < list_rect.y || ry > list_rect.y + list_rect.h {
                        continue;
                    }
                    let label = match item.port {
                        Some(p) => format!("{}:{p}", item.host),
                        None => item.host.clone(),
                    };
                    push_card_row_label_and_divider(
                        shapes,
                        x,
                        ry,
                        row_w,
                        row_h,
                        &truncate_text_to_width(&label, max_dest_w, 11.5, FontWeight::Normal),
                        c,
                    );
                    let row_rect = Rect::new(x, ry, row_w, row_h);
                    let btn_r = Rect::new(x + row_w - rem_w, ry + 2.5, rem_w, 23.0);
                    let hit = SettingsHit::RemoveTrustedDestination(i);
                    let ht = settings_hover_t(
                        anim,
                        hit,
                        list_hover.is_some_and(|pt| btn_r.contains(pt)),
                    );
                    push_button_anim(shapes, btn_r, rem_lbl, false, ht, false, c);
                    if visible_in_vp(row_rect, list_rect) && visible_in_vp(btn_r, vp) {
                        hit_targets.push((hit, btn_r));
                    }
                }
            }
        }
        TrustedSubTab::Quarantine => {
            if whitelist.quarantined.is_empty() {
                shapes.push(Shape::Text {
                    pos: Point::new(x, y + 18.0),
                    text: truncate_text_to_width(t(lang, StrKey::QuarantineEmpty), row_w, 11.0, FontWeight::Normal),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: c.muted,
                    align: TextAlign::Left,
                });
            } else {
                let rel_lbl = t(lang, StrKey::BtnRelease);
                let rel_w = (approx_text_w(rel_lbl, 11.0) + 18.0).max(60.0);
                let max_q_w = (row_w - rel_w - 12.0).max(40.0);
                for (i, item) in whitelist.quarantined.iter().enumerate() {
                    let ry = y + (i as f32) * row_h - scroll;
                    if ry + row_h < list_rect.y || ry > list_rect.y + list_rect.h {
                        continue;
                    }
                    let label = format!("{} · {}", display_filename(&item.path), item.since);
                    push_card_row_label_and_divider(
                        shapes,
                        x,
                        ry,
                        row_w,
                        row_h,
                        &truncate_text_to_width(&label, max_q_w, 11.5, FontWeight::Normal),
                        c,
                    );
                    let row_rect = Rect::new(x, ry, row_w, row_h);
                    let btn_r = Rect::new(x + row_w - rel_w, ry + 2.5, rel_w, 23.0);
                    let hit = SettingsHit::ReleaseQuarantine(i);
                    let ht = settings_hover_t(anim, hit, list_hover.is_some_and(|pt| btn_r.contains(pt)));
                    push_button_anim(shapes, btn_r, rel_lbl, false, ht, false, c);
                    if visible_in_vp(row_rect, list_rect) && visible_in_vp(btn_r, vp) {
                        hit_targets.push((hit, btn_r));
                    }
                }
            }
        }
    }

    shapes.push(Shape::PopClip);

    let trusted_scrollbar_track = if trusted_max_scroll > 0.5 && list_rect.h > 16.0 {
        let track = Rect::new(
            list_rect.x + list_rect.w - 5.0,
            list_rect.y + 2.0,
            5.0,
            (list_rect.h - 4.0).max(8.0),
        );
        push_scrollbar(
            shapes,
            track,
            scroll,
            trusted_max_scroll,
            list_rect.h,
            dark_theme,
        );
        if visible_in_vp(track, vp) {
            let hit_track = Rect::new(track.x - 4.0, track.y, track.w + 6.0, track.h);
            hit_targets.push((SettingsHit::TrustedScrollbar, hit_track));
        }
        Some(track)
    } else {
        None
    };

    shapes.push(Shape::Text {
        pos: Point::new(x, card.y + card.h - 12.0),
        text: truncate_text_to_width(t(lang, StrKey::NoteTrustMatch), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    (list_rect, trusted_max_scroll, trusted_scrollbar_track)
}

#[allow(clippy::too_many_arguments)]
fn push_card_capture(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    wfp_active: bool,
    settings: &SettingsConfig,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsCapture), c);

    let mut y = card.y + 34.0;
    let running_lbl = t(lang, StrKey::SetStatusRunning);
    let sources = format!("{} + {}", t(lang, StrKey::SetEtwKernel), t(lang, StrKey::SetDnsCache));
    y = push_kv_row(shapes, x, y, w, &sources, running_lbl, c.green, c);

    let row_h = 32.0;
    push_card_row_label_and_divider(
        shapes,
        x,
        y,
        w,
        row_h,
        t(lang, StrKey::SetWfpAudit),
        c,
    );
    let sw_r = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    let wfp_on_t = anim.map_or(if wfp_active { 1.0 } else { 0.0 }, |a| {
        a.toggle_t(TOGGLE_WFP_AUDIT, wfp_active)
    });
    let wfp_ht = settings_hover_t(
        anim,
        SettingsHit::ToggleWfpAudit,
        hover.is_some_and(|pt| sw_r.contains(pt)),
    );
    push_toggle_switch_anim(shapes, sw_r, wfp_on_t, wfp_ht, c);
    if visible_in_vp(sw_r, vp) {
        hit_targets.push((SettingsHit::ToggleWfpAudit, sw_r));
    }
    y += row_h;


    // File reputation: Off / Defender / VirusTotal (+ API key from the clipboard).
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetHashProvider), c);
    let hp_labels = [
        t(lang, StrKey::HashOff),
        "Defender",
        "VirusTotal",
    ];
    let hp_widths = [
        (approx_text_w(hp_labels[0], 11.0) + 16.0).max(42.0),
        (approx_text_w(hp_labels[1], 11.0) + 16.0).max(60.0),
        (approx_text_w(hp_labels[2], 11.0) + 16.0).max(64.0),
    ];
    let hp_w = hp_widths.iter().sum::<f32>() + 6.0;
    let hp_outer = Rect::new(x + w - hp_w, y + 3.0, hp_w, 27.0);
    let hp_active = hash_provider_idx(settings.hash_provider);
    let hp_hits = [
        SettingsHit::HashProvider(HashProvider::Off),
        SettingsHit::HashProvider(HashProvider::Defender),
        SettingsHit::HashProvider(HashProvider::VirusTotal),
    ];
    let (hp_hov, hp_ht) = seg_hover_state(hp_outer, &hp_widths, &hp_hits, hover, anim);
    let hp_pos = anim.map_or(hp_active as f32, |a| a.segment_pos(SEG_SET_HASH, hp_active));
    let hp_rects = push_segmented_control_anim(
        shapes, hp_outer, &hp_labels, &hp_widths, hp_active, hp_pos, hp_hov, hp_ht, c,
    );
    if visible_in_vp(hp_outer, vp) {
        for i in 0..3 {
            hit_targets.push((hp_hits[i], hp_rects[i]));
        }
    }
    y += row_h;

    if settings.hash_provider == HashProvider::VirusTotal {
        let key_set = !settings.vt_api_key.trim().is_empty();
        let status = if key_set { t(lang, StrKey::VtKeySet) } else { t(lang, StrKey::VtKeyMissing) };
        push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetVtKey), c);
        let btn_lbl = t(lang, StrKey::BtnPasteKey);
        let btn_w = (approx_text_w(btn_lbl, 11.0) + 18.0).max(70.0);
        let btn_r = Rect::new(x + w - btn_w, y + 4.5, btn_w, 23.0);
        shapes.push(Shape::Text {
            pos: Point::new(btn_r.x - 10.0, y + 20.5),
            text: status.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: if key_set { c.green } else { c.amber },
            align: TextAlign::Right,
        });
        let ht = settings_hover_t(anim, SettingsHit::PasteVtKey, hover.is_some_and(|pt| btn_r.contains(pt)));
        push_button_anim(shapes, btn_r, btn_lbl, false, ht, false, c);
        if visible_in_vp(btn_r, vp) {
            hit_targets.push((SettingsHit::PasteVtKey, btn_r));
        }
        y += row_h;
    }
    let hash_note = match settings.hash_provider {
        HashProvider::Off => StrKey::NoteHashOff,
        HashProvider::Defender => StrKey::NoteHashDefender,
        HashProvider::VirusTotal => StrKey::NoteHashVt,
    };
    shapes.push(Shape::Text {
        pos: Point::new(x, y + 16.0),
        text: truncate_text_to_width(t(lang, hash_note), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
    y += 22.0;

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 18.0),
        text: truncate_text_to_width(t(lang, StrKey::NoteWfpAudit), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
}

#[allow(clippy::too_many_arguments)]
fn push_card_notifications(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    settings: &SettingsConfig,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsNotifications), c);

    let mut y = card.y + 34.0;
    let row_h = 34.0;
    let n = &settings.notifications;

    let toggles = [
        (
            t(lang, StrKey::SetToastSus),
            n.notify_suspicious,
            SettingsHit::ToggleNotifySuspicious,
            TOGGLE_NOTIFY_SUS,
        ),
        (
            t(lang, StrKey::SetToastUnusual),
            n.notify_unusual,
            SettingsHit::ToggleNotifyUnusual,
            TOGGLE_NOTIFY_UNUSUAL,
        ),
        (
            t(lang, StrKey::SetToastEventsLost),
            n.notify_events_lost,
            SettingsHit::ToggleNotifyEventsLost,
            TOGGLE_NOTIFY_LOST,
        ),
    ];
    for (label, on, hit, toggle_id) in toggles {
        push_card_row_label_and_divider(shapes, x, y, w, row_h, label, c);
        let sw_r = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
        let on_t = anim.map_or(if on { 1.0 } else { 0.0 }, |a| a.toggle_t(toggle_id, on));
        let ht = settings_hover_t(anim, hit, hover.is_some_and(|pt| sw_r.contains(pt)));
        push_toggle_switch_anim(shapes, sw_r, on_t, ht, c);
        if visible_in_vp(sw_r, vp) {
            hit_targets.push((hit, sw_r));
        }
        y += row_h;
    }

    // Quiet hours: toggle + clickable start & end hour buttons (`23:00` – `07:00`)
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetQuietHours), c);
    let q_sw = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    let q_on_t = anim.map_or(if n.quiet_hours_enabled { 1.0 } else { 0.0 }, |a| {
        a.toggle_t(TOGGLE_QUIET_HOURS, n.quiet_hours_enabled)
    });
    let q_ht = settings_hover_t(
        anim,
        SettingsHit::ToggleQuietHours,
        hover.is_some_and(|pt| q_sw.contains(pt)),
    );
    push_toggle_switch_anim(shapes, q_sw, q_on_t, q_ht, c);
    if visible_in_vp(q_sw, vp) {
        hit_targets.push((SettingsHit::ToggleQuietHours, q_sw));
    }

    let end_r = Rect::new(q_sw.x - 10.0 - 52.0, y + 5.0, 52.0, 24.0);
    let start_r = Rect::new(end_r.x - 18.0 - 52.0, y + 5.0, 52.0, 24.0);
    let start_lbl = format!("{:02}:00", n.quiet_start_hour);
    let end_lbl = format!("{:02}:00", n.quiet_end_hour);
    let start_ht = settings_hover_t(
        anim,
        SettingsHit::CycleQuietStart,
        hover.is_some_and(|pt| start_r.contains(pt)),
    );
    push_button_anim(shapes, start_r, &start_lbl, false, start_ht, false, c);
    shapes.push(Shape::Text {
        pos: Point::new(start_r.x + start_r.w + 9.0, y + row_h * 0.5 + 4.0),
        text: "–".to_string(),
        size: 11.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Center,
    });
    let end_ht = settings_hover_t(
        anim,
        SettingsHit::CycleQuietEnd,
        hover.is_some_and(|pt| end_r.contains(pt)),
    );
    push_button_anim(shapes, end_r, &end_lbl, false, end_ht, false, c);
    if visible_in_vp(start_r, vp) {
        hit_targets.push((SettingsHit::CycleQuietStart, start_r));
        hit_targets.push((SettingsHit::CycleQuietEnd, end_r));
    }
}

#[allow(clippy::too_many_arguments)]
fn push_card_data_perf(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    settings: &SettingsConfig,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsDataPerf), c);

    let mut y = card.y + 34.0;
    let row_h = 33.0;

    // 1. Keep log: 7 days / 30 days / 90 days
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetKeepLog), c);
    let keep_labels = [
        t(lang, StrKey::Range7Days),
        t(lang, StrKey::Range30Days),
        t(lang, StrKey::Range90Days),
    ];
    let keep_widths = [
        (approx_text_w(keep_labels[0], 11.0) + 16.0).max(50.0),
        (approx_text_w(keep_labels[1], 11.0) + 16.0).max(56.0),
        (approx_text_w(keep_labels[2], 11.0) + 16.0).max(56.0),
    ];
    let keep_w = keep_widths.iter().sum::<f32>() + 6.0;
    let keep_outer = Rect::new(x + w - keep_w, y + 3.0, keep_w, 27.0);
    let keep_active = if settings.log_retention_days <= 7 {
        0
    } else if settings.log_retention_days <= 30 {
        1
    } else {
        2
    };
    let keep_hits = [
        SettingsHit::KeepLogDays(7),
        SettingsHit::KeepLogDays(30),
        SettingsHit::KeepLogDays(90),
    ];
    let (keep_hov, keep_ht) = seg_hover_state(keep_outer, &keep_widths, &keep_hits, hover, anim);
    let keep_pos = anim.map_or(keep_active as f32, |a| a.segment_pos(SEG_SET_KEEP_LOG, keep_active));
    let keep_rects = push_segmented_control_anim(
        shapes,
        keep_outer,
        &keep_labels,
        &keep_widths,
        keep_active,
        keep_pos,
        keep_hov,
        keep_ht,
        c,
    );
    if visible_in_vp(keep_outer, vp) {
        hit_targets.push((keep_hits[0], keep_rects[0]));
        hit_targets.push((keep_hits[1], keep_rects[1]));
        hit_targets.push((keep_hits[2], keep_rects[2]));
    }
    y += row_h;

    // 2. Dashboard effects: Auto / Full / Simple
    push_card_row_label_and_divider(
        shapes,
        x,
        y,
        w,
        row_h,
        t(lang, StrKey::SetDashboardEffects),
        c,
    );
    let eff_labels = [
        t(lang, StrKey::EffectsAuto),
        t(lang, StrKey::EffectsFull),
        t(lang, StrKey::EffectsSimple),
    ];
    let eff_widths = [
        (approx_text_w(eff_labels[0], 11.0) + 16.0).max(46.0),
        (approx_text_w(eff_labels[1], 11.0) + 16.0).max(42.0),
        (approx_text_w(eff_labels[2], 11.0) + 16.0).max(54.0),
    ];
    let eff_w = eff_widths.iter().sum::<f32>() + 6.0;
    let eff_outer = Rect::new(x + w - eff_w, y + 3.0, eff_w, 27.0);
    let eff_active = match settings.dashboard_effects {
        DashboardEffects::Auto => 0,
        DashboardEffects::Full => 1,
        DashboardEffects::Simple => 2,
    };
    let eff_hits = [
        SettingsHit::Effects(DashboardEffects::Auto),
        SettingsHit::Effects(DashboardEffects::Full),
        SettingsHit::Effects(DashboardEffects::Simple),
    ];
    let (eff_hov, eff_ht) = seg_hover_state(eff_outer, &eff_widths, &eff_hits, hover, anim);
    let eff_pos = anim.map_or(eff_active as f32, |a| a.segment_pos(SEG_SET_EFFECTS, eff_active));
    let eff_rects = push_segmented_control_anim(
        shapes,
        eff_outer,
        &eff_labels,
        &eff_widths,
        eff_active,
        eff_pos,
        eff_hov,
        eff_ht,
        c,
    );
    if visible_in_vp(eff_outer, vp) {
        hit_targets.push((eff_hits[0], eff_rects[0]));
        hit_targets.push((eff_hits[1], eff_rects[1]));
        hit_targets.push((eff_hits[2], eff_rects[2]));
    }
    y += row_h;

    // 3. Renderer memory note row
    y = push_kv_row(
        shapes,
        x,
        y + 2.0,
        w,
        t(lang, StrKey::SetFreeGpu),
        t(lang, StrKey::SetFreeGpuVal),
        c.green,
        c,
    );
    y += 10.0;

    // 4. Buttons: Open log folder + Reset learned state…
    let open_lbl = t(lang, StrKey::BtnOpenLogFolder);
    let reset_lbl = t(lang, StrKey::BtnResetLearned);
    let open_w = (approx_text_w(open_lbl, 11.0) + 24.0).max(114.0);
    let reset_w = (approx_text_w(reset_lbl, 11.0) + 24.0).max(136.0);
    let open_r = Rect::new(x, y, open_w, 26.0);
    let reset_r = Rect::new(open_r.x + open_r.w + 8.0, y, reset_w, 26.0);
    let open_ht = settings_hover_t(
        anim,
        SettingsHit::OpenLogFolder,
        hover.is_some_and(|pt| open_r.contains(pt)),
    );
    let reset_ht = settings_hover_t(
        anim,
        SettingsHit::ResetLearnedState,
        hover.is_some_and(|pt| reset_r.contains(pt)),
    );
    push_button_anim(shapes, open_r, open_lbl, false, open_ht, false, c);
    push_button_anim(shapes, reset_r, reset_lbl, false, reset_ht, false, c);
    if visible_in_vp(open_r, vp) {
        hit_targets.push((SettingsHit::OpenLogFolder, open_r));
        hit_targets.push((SettingsHit::ResetLearnedState, reset_r));
    }

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 40.0),
        text: truncate_text_to_width(t(lang, StrKey::NoteSimpleEffects), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
}

fn push_card_about(
    shapes: &mut Vec<Shape>,
    card: Rect,
    hash_provider: HashProvider,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsAbout), c);

    let mut y = card.y + 34.0;
    y = push_kv_row(
        shapes,
        x,
        y,
        w,
        t(lang, StrKey::SetVersion),
        env!("CARGO_PKG_VERSION"),
        c.text,
        c,
    );
    y = push_kv_row(
        shapes,
        x,
        y,
        w,
        t(lang, StrKey::SetDataSent),
        if hash_provider == HashProvider::VirusTotal {
            t(lang, StrKey::SetDataSentVt)
        } else {
            t(lang, StrKey::SetDataSentVal)
        },
        c.green,
        c,
    );

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 18.0),
        text: truncate_text_to_width(t(lang, StrKey::NoteAbout), w, 10.0, FontWeight::Normal),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
}

/// Pure hit-test against a computed [`SettingsLayout`].
pub fn hit_test_settings(layout: &SettingsLayout, point: Point) -> Option<SettingsHit> {
    if !point.is_finite() {
        return None;
    }
    layout
        .hit_targets
        .iter()
        .find(|(_, r)| r.contains(point))
        .map(|(h, _)| *h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{WhitelistedDestination, WhitelistedProcess};
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    #[test]
    fn slider_value_from_x_maps_and_clamps_bounds() {
        let track = Rect::new(100.0, 20.0, 200.0, 16.0);
        assert_eq!(slider_value_from_x(track, 50.0, 1, 100), 1);
        assert_eq!(slider_value_from_x(track, 100.0, 1, 100), 1);
        assert_eq!(slider_value_from_x(track, 200.0, 1, 100), 51);
        assert_eq!(slider_value_from_x(track, 300.0, 1, 100), 100);
        assert_eq!(slider_value_from_x(track, 400.0, 1, 100), 100);
    }

    #[test]
    fn layout_settings_uses_full_width_two_column_grid_and_scrolls_when_short() {
        let settings = SettingsConfig::default();
        let whitelist = WhitelistDto {
            quarantined: Vec::new(),
            processes: vec![
                WhitelistedProcess {
                    path: r"C:\Apps\Discord.exe".into(),
                    signer: "Discord Inc.".into(),
                },
                WhitelistedProcess {
                    path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                    signer: "Valve Corp.".into(),
                },
                WhitelistedProcess {
                    path: r"C:\Apps\Spotify.exe".into(),
                    signer: "Spotify AB".into(),
                },
            ],
            destinations: vec![WhitelistedDestination {
                host: "api.example.org".into(),
                port: Some(443),
            }],
            disabled_default_publishers: Vec::new(),
        };
        let state = SettingsTabState::default();
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Settings,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1440.0, 900.0),
        );
        let layout = layout_settings_tab(
            &SettingsLayoutInput {
                settings: &settings,
                whitelist: &whitelist,
                wfp_active: true,
                state: &state,
                dark_theme: true,
                effects: EffectsMode::Full,
                hover: None,
            },
            frame.content_rect,
            frame.eye_rect,
            (1440.0, 900.0),
        );

        assert!(all_shapes_finite(&layout.shapes));
        // Full width (no left nav): viewport matches `content_rect` and 2 columns fill it evenly.
        assert_eq!(layout.body_viewport_rect, frame.content_rect);
        let cards = layout.card_rects;
        assert!((cards[0].x - frame.content_rect.x).abs() < 0.1);
        // The right card may give up a few DIP to the body scrollbar when the cards overflow.
        let right_gap = (frame.content_rect.x + frame.content_rect.w) - (cards[1].x + cards[1].w);
        assert!((-0.5..=16.0).contains(&right_gap), "right gap {right_gap}");
        assert!((cards[0].w - cards[1].w).abs() < 0.1);

        // Even 14 px gutters and aligned row heights on all paired rows.
        assert!((cards[1].x - (cards[0].x + cards[0].w) - 14.0).abs() < 0.1);
        assert_eq!(cards[0].y, cards[1].y);
        assert_eq!(cards[0].h, cards[1].h);
        assert_eq!(cards[2].y, cards[3].y);
        assert_eq!(cards[2].h, cards[3].h);
        assert_eq!(cards[4].y, cards[5].y);
        assert_eq!(cards[4].h, cards[5].h);
        assert!((cards[2].y - (cards[0].y + cards[0].h) - 14.0).abs() < 0.1);
        assert!((cards[4].y - (cards[2].y + cards[2].h) - 14.0).abs() < 0.1);
        assert!((cards[6].y - (cards[4].y + cards[4].h) - 14.0).abs() < 0.1);

        // All 7 cards fit cleanly on a 1440×900 screen without clipping.
        assert_eq!(layout.body_max_scroll, 0.0);
        assert!(cards[6].y + cards[6].h <= frame.content_rect.y + frame.content_rect.h);

        assert!(layout.sus_slider_rect.w >= 90.0);
        assert!(layout.unusual_slider_rect.w >= 90.0);

        assert!(
            layout
                .hit_targets
                .iter()
                .any(|(h, _)| *h == SettingsHit::ToggleOpenDashboardOnStart),
            "General card must expose ToggleOpenDashboardOnStart hit target"
        );
        // With 3 user entries + 17 default publishers, row 4 is a Default publisher with badge + Remove button.
        assert!(
            layout
                .hit_targets
                .iter()
                .any(|(h, _)| *h == SettingsHit::RemoveDefaultPublisher(0)),
            "Trusted list must expose RemoveDefaultPublisher hit target for built-in defaults"
        );
        assert!(
            layout.shapes.iter().any(|s| matches!(s, Shape::Text { text, .. } if text == "Default")),
            "Trusted list must tag built-in default entries with 'Default'"
        );
        assert!(layout.trusted_max_scroll > 0.0);
        assert!(layout.trusted_scrollbar_track.is_some());
        for &(hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_settings(&layout, rect.center()), Some(hit));
        }

        // On a short window (1280×600), scrolling activates cleanly and cards never overlap.
        let short_frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Settings,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1280.0, 600.0),
        );
        let short_layout = layout_settings_tab(
            &SettingsLayoutInput {
                settings: &settings,
                whitelist: &whitelist,
                wfp_active: true,
                state: &state,
                dark_theme: true,
                effects: EffectsMode::Full,
                hover: None,
            },
            short_frame.content_rect,
            short_frame.eye_rect,
            (1280.0, 600.0),
        );
        assert!(all_shapes_finite(&short_layout.shapes));
        assert!(!short_layout.is_single_column, "1280px wide should stay 2-column");
        assert!(short_layout.body_max_scroll > 100.0);
        assert!(short_layout.body_scrollbar_track.is_some());
        assert!(short_layout.card_rects[2].y >= short_layout.card_rects[0].y + short_layout.card_rects[0].h);
        assert_eq!(display_filename(r"C:\Program Files\Discord\Discord.exe"), "Discord.exe");

        // At ~1450x680 (owner report), content exceeds viewport -> scrollbar appears cleanly.
        let laptop_frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Settings,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1450.0, 680.0),
        );
        let laptop_layout = layout_settings_tab(
            &SettingsLayoutInput {
                settings: &settings,
                whitelist: &whitelist,
                wfp_active: true,
                state: &state,
                dark_theme: true,
                effects: EffectsMode::Full,
                hover: None,
            },
            laptop_frame.content_rect,
            laptop_frame.eye_rect,
            (1450.0, 680.0),
        );
        assert!(all_shapes_finite(&laptop_layout.shapes));
        assert!(!laptop_layout.is_single_column);
        assert!(laptop_layout.body_max_scroll > 100.0);
        assert!(laptop_layout.body_scrollbar_track.is_some());

        // Below 1100 DIP width (1000x620), Settings switches to a single full-width column + scrollbar.
        let small_frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Settings,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1000.0, 620.0),
        );
        let small_layout = layout_settings_tab(
            &SettingsLayoutInput {
                settings: &settings,
                whitelist: &whitelist,
                wfp_active: true,
                state: &state,
                dark_theme: true,
                effects: EffectsMode::Full,
                hover: None,
            },
            small_frame.content_rect,
            small_frame.eye_rect,
            (1000.0, 620.0),
        );
        assert!(all_shapes_finite(&small_layout.shapes));
        assert!(small_layout.is_single_column, "1000x620 should switch to 1-column layout");
        assert!(small_layout.body_max_scroll > 400.0);
        assert!(small_layout.body_scrollbar_track.is_some());
        for i in 1..7 {
            assert_eq!(small_layout.card_rects[i].x, small_layout.card_rects[0].x);
            assert!(
                small_layout.card_rects[i].y
                    >= small_layout.card_rects[i - 1].y + small_layout.card_rects[i - 1].h + 13.5,
                "single-column cards {i} and {} must stack without overlap",
                i - 1
            );
        }
    }
}
