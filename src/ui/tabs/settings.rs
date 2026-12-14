//! Settings tab (V5): left navigation + 2-column frosted glass settings cards matching
//! `#v-settings` in `design/mockup/index.html`.
//!
//! Pure Rust layout, slider value math, and hit testing so every control is unit-testable
//! without Win32 or admin privileges.

use crate::config::{DashboardEffects, LanguageSetting, SettingsConfig, ThemeSetting};
use crate::ipc::protocol::WhitelistDto;
use crate::strings::{StrKey, t};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::shapes::{BlendMode, DashKind, FontWeight, Point, Rect, Shape, TextAlign};
use crate::ui::tabs::{
    approx_text_w, push_button, push_kv_row, push_section_header, push_segmented_control,
    push_slider, push_toggle_switch, truncate_text,
};

/// The 7 settings sections shown in the left nav and 2-column card grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SettingsSection {
    #[default]
    General = 0,
    DetectionRules = 1,
    TrustedList = 2,
    Capture = 3,
    Notifications = 4,
    DataPerformance = 5,
    About = 6,
}

impl SettingsSection {
    pub const ALL: [SettingsSection; 7] = [
        SettingsSection::General,
        SettingsSection::DetectionRules,
        SettingsSection::TrustedList,
        SettingsSection::Capture,
        SettingsSection::Notifications,
        SettingsSection::DataPerformance,
        SettingsSection::About,
    ];

    pub const fn label(self) -> &'static str {
        self.label_lang(LanguageSetting::En)
    }

    pub const fn label_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            SettingsSection::General => t(lang, StrKey::SettingsGeneral),
            SettingsSection::DetectionRules => t(lang, StrKey::SettingsDetection),
            SettingsSection::TrustedList => t(lang, StrKey::SettingsTrusted),
            SettingsSection::Capture => t(lang, StrKey::SettingsCapture),
            SettingsSection::Notifications => t(lang, StrKey::SettingsNotifications),
            SettingsSection::DataPerformance => t(lang, StrKey::SettingsDataPerf),
            SettingsSection::About => t(lang, StrKey::SettingsAbout),
        }
    }
}

/// Active sub-tab inside the Trusted List card (`Processes / Destinations`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TrustedSubTab {
    #[default]
    Processes,
    Destinations,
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
    Nav(SettingsSection),
    Language(LanguageSetting),
    Theme(ThemeSetting),
    ToggleStartWithWindows,
    Slider(SliderKind),
    ToggleFlagNewDest,
    EditRulesToml,
    TrustedTab(TrustedSubTab),
    RemoveTrustedProcess(usize),
    RemoveTrustedDestination(usize),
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
    ResetLearnedState,
}

/// Persistent UI state for the Settings tab.
#[derive(Debug, Clone, Default)]
pub struct SettingsTabState {
    pub active_section: SettingsSection,
    pub trusted_tab: TrustedSubTab,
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
    pub nav_panel_rect: Rect,
    pub body_viewport_rect: Rect,
    pub hit_targets: Vec<(SettingsHit, Rect)>,
    pub hovered: Option<SettingsHit>,
    pub body_max_scroll: f32,
    pub section_scroll_offsets: [f32; 7],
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

/// Lay out the full Settings tab matching `#v-settings` in `design/mockup/index.html`.
pub fn layout_settings_tab(
    input: &SettingsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> SettingsLayout {
    let c = frame_colors(input.dark_theme);
    let gap = 14.0;
    let nav_w = if content_rect.w >= 860.0 {
        220.0
    } else {
        (content_rect.w * 0.25).clamp(150.0, 220.0)
    };
    let nav_panel_rect = Rect::new(content_rect.x, content_rect.y, nav_w, content_rect.h);
    let body_viewport_rect = Rect::new(
        content_rect.x + nav_w + gap,
        content_rect.y,
        (content_rect.w - nav_w - gap).max(240.0),
        content_rect.h,
    );

    let mut shapes = Vec::with_capacity(320);
    let mut hit_targets: Vec<(SettingsHit, Rect)> = Vec::with_capacity(40);

    // ------------------------------------------------------------------------
    // 1. Left navigation glass panel
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        nav_panel_rect,
        14.0,
        eye_rect,
        window_size,
        input.dark_theme,
        input.effects,
    );
    let lang = input.settings.language;
    push_section_header(
        &mut shapes,
        nav_panel_rect.x + 18.0,
        nav_panel_rect.y + 26.0,
        t(lang, StrKey::TabSettings),
        &c,
    );
    let mut ny = nav_panel_rect.y + 38.0;
    let nav_item_h = 34.0;
    for sec in SettingsSection::ALL {
        let nr = Rect::new(nav_panel_rect.x + 10.0, ny, nav_panel_rect.w - 20.0, nav_item_h);
        let is_on = input.state.active_section == sec;
        let is_hov = input.hover.is_some_and(|pt| nr.contains(pt));
        if is_on || is_hov {
            shapes.push(Shape::RoundRect {
                x: nr.x,
                y: nr.y,
                w: nr.w,
                h: nr.h,
                radius: 8.0,
                fill: Some(crate::ui::shapes::Brush::Solid(if is_on {
                    c.glass_hi
                } else {
                    c.glass_hover
                })),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Text {
            pos: Point::new(nr.x + 12.0, nr.y + nav_item_h * 0.5 + 4.0),
            text: sec.label_lang(lang).to_string(),
            size: 12.0,
            weight: if is_on {
                FontWeight::SemiBold
            } else {
                FontWeight::Normal
            },
            color: if is_on || is_hov { c.text } else { c.muted },
            align: TextAlign::Left,
        });
        hit_targets.push((SettingsHit::Nav(sec), nr));
        ny += nav_item_h + 2.0;
    }

    // ------------------------------------------------------------------------
    // 2. Right 2-column scrollable grid of 7 frosted glass cards
    // ------------------------------------------------------------------------
    let col_w = ((body_viewport_rect.w - gap) * 0.5).max(180.0);
    let col0_x = body_viewport_rect.x;
    let col1_x = body_viewport_rect.x + col_w + gap;

    // Row 0: General (left) | Detection rules (right)
    let row0_h = 198.0;
    // Row 1: Trusted list (left) | Capture (right)
    let trusted_rows = match input.state.trusted_tab {
        TrustedSubTab::Processes => input.whitelist.processes.len(),
        TrustedSubTab::Destinations => input.whitelist.destinations.len(),
    };
    let row1_h = (132.0 + (trusted_rows.clamp(1, 6) as f32) * 32.0).max(206.0);
    // Row 2: Notifications (left) | Data & performance (right)
    let row2_h = 210.0;
    // Row 3: About (left)
    let row3_h = 122.0;

    let r0_y = 0.0_f32;
    let r1_y = r0_y + row0_h + gap;
    let r2_y = r1_y + row1_h + gap;
    let r3_y = r2_y + row2_h + gap;
    let total_body_h = r3_y + row3_h + 8.0;

    let body_max_scroll = (total_body_h - body_viewport_rect.h).max(0.0);
    let scroll = input.state.body_scroll.clamp(0.0, body_max_scroll);

    let section_scroll_offsets = [
        0.0,
        0.0,
        r1_y.min(body_max_scroll),
        r1_y.min(body_max_scroll),
        r2_y.min(body_max_scroll),
        r2_y.min(body_max_scroll),
        r3_y.min(body_max_scroll),
    ];

    let card_rects = [
        Rect::new(col0_x, body_viewport_rect.y + r0_y - scroll, col_w, row0_h),
        Rect::new(col1_x, body_viewport_rect.y + r0_y - scroll, col_w, row0_h),
        Rect::new(col0_x, body_viewport_rect.y + r1_y - scroll, col_w, row1_h),
        Rect::new(col1_x, body_viewport_rect.y + r1_y - scroll, col_w, row1_h),
        Rect::new(col0_x, body_viewport_rect.y + r2_y - scroll, col_w, row2_h),
        Rect::new(col1_x, body_viewport_rect.y + r2_y - scroll, col_w, row2_h),
        Rect::new(col0_x, body_viewport_rect.y + r3_y - scroll, col_w, row3_h),
    ];

    shapes.push(Shape::PushClipRoundRect {
        rect: body_viewport_rect,
        radius: 14.0,
    });

    for rect in card_rects {
        if rect.y + rect.h >= body_viewport_rect.y && rect.y <= body_viewport_rect.y + body_viewport_rect.h {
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

    // Card 0: General
    push_card_general(
        &mut shapes,
        &mut hit_targets,
        card_rects[0],
        vp,
        input.settings,
        body_hover,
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
        &c,
    );

    // Card 2: Trusted list
    push_card_trusted(
        &mut shapes,
        &mut hit_targets,
        card_rects[2],
        vp,
        input.whitelist,
        input.state.trusted_tab,
        body_hover,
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
        body_hover,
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
        &c,
    );

    // Card 6: About
    push_card_about(&mut shapes, card_rects[6], lang, &c);

    shapes.push(Shape::PopClip);

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    SettingsLayout {
        shapes,
        nav_panel_rect,
        body_viewport_rect,
        hit_targets,
        hovered,
        body_max_scroll,
        section_scroll_offsets,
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

#[allow(clippy::too_many_arguments)]
fn push_card_general(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    settings: &SettingsConfig,
    hover: Option<Point>,
    c: &FrameColors,
) {
    let lang = settings.language;
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsGeneral), c);

    let mut y = card.y + 34.0;
    let row_h = 34.0;

    // 1. Language: English / Bahasa Indonesia (always shown in their native names)
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetLanguage), c);
    let lang_widths = [58.0_f32, 110.0];
    let lang_w = lang_widths.iter().sum::<f32>() + 6.0;
    let lang_outer = Rect::new(x + w - lang_w, y + 3.0, lang_w, 27.0);
    let lang_active = usize::from(settings.language == LanguageSetting::Id);
    let lang_rects = push_segmented_control(
        shapes,
        lang_outer,
        &["English", "Bahasa Indonesia"],
        &lang_widths,
        lang_active,
        None,
        c,
    );
    if visible_in_vp(lang_outer, vp) {
        hit_targets.push((SettingsHit::Language(LanguageSetting::En), lang_rects[0]));
        hit_targets.push((SettingsHit::Language(LanguageSetting::Id), lang_rects[1]));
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
        (approx_text_w(theme_labels[0], 11.0) + 16.0).max(56.0),
        (approx_text_w(theme_labels[1], 11.0) + 16.0).max(46.0),
        (approx_text_w(theme_labels[2], 11.0) + 16.0).max(44.0),
    ];
    let theme_w = theme_widths.iter().sum::<f32>() + 6.0;
    let theme_outer = Rect::new(x + w - theme_w, y + 3.0, theme_w, 27.0);
    let theme_active = match settings.theme {
        ThemeSetting::System => 0,
        ThemeSetting::Light => 1,
        ThemeSetting::Dark => 2,
    };
    let theme_rects = push_segmented_control(
        shapes,
        theme_outer,
        &theme_labels,
        &theme_widths,
        theme_active,
        None,
        c,
    );
    if visible_in_vp(theme_outer, vp) {
        hit_targets.push((SettingsHit::Theme(ThemeSetting::System), theme_rects[0]));
        hit_targets.push((SettingsHit::Theme(ThemeSetting::Light), theme_rects[1]));
        hit_targets.push((SettingsHit::Theme(ThemeSetting::Dark), theme_rects[2]));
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
    push_toggle_switch(
        shapes,
        sw_r,
        settings.start_with_windows,
        hover.is_some_and(|pt| sw_r.contains(pt)),
        c,
    );
    if visible_in_vp(sw_r, vp) {
        hit_targets.push((SettingsHit::ToggleStartWithWindows, sw_r));
    }
    y += row_h;

    // 4. Close button behavior (info only — Option C exits UI to free GPU RAM)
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
    c: &FrameColors,
) -> (Rect, Rect) {
    let lang = settings.language;
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsDetection), c);

    let mut y = card.y + 34.0;
    let row_h = 32.0;
    let slider_w = (w * 0.36).clamp(90.0, 150.0);

    // 1. Suspicious from score
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetSusScore), c);
    let sus_track = Rect::new(x + w - slider_w - 32.0, y + 6.0, slider_w, 20.0);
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
    let un_track = Rect::new(x + w - slider_w - 32.0, y + 6.0, slider_w, 20.0);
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
    push_toggle_switch(
        shapes,
        flag_sw,
        settings.flag_new_destination,
        hover.is_some_and(|pt| flag_sw.contains(pt)),
        c,
    );
    if visible_in_vp(flag_sw, vp) {
        hit_targets.push((SettingsHit::ToggleFlagNewDest, flag_sw));
    }
    y += row_h + 10.0;

    // 4. Edit rules.toml button + note
    let edit_lbl = t(lang, StrKey::BtnEditRules);
    let edit_w = (approx_text_w(edit_lbl, 11.0) + 22.0).clamp(178.0, w);
    let edit_r = Rect::new(x, y, edit_w, 26.0);
    push_button(
        shapes,
        edit_r,
        edit_lbl,
        false,
        hover.is_some_and(|pt| edit_r.contains(pt)),
        false,
        c,
    );
    if visible_in_vp(edit_r, vp) {
        hit_targets.push((SettingsHit::EditRulesToml, edit_r));
    }
    shapes.push(Shape::Text {
        pos: Point::new(x, y + 42.0),
        text: t(lang, StrKey::NoteThresholds).to_string(),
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
    hover: Option<Point>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsTrusted), c);

    let mut y = card.y + 34.0;
    let p_lbl = format!("{}  {}", t(lang, StrKey::TabProcesses), whitelist.processes.len());
    let d_lbl = format!(
        "{}  {}",
        t(lang, StrKey::DestinationsHeading),
        whitelist.destinations.len()
    );
    let pw = (approx_text_w(&p_lbl, 11.0) + 18.0).max(84.0);
    let dw = (approx_text_w(&d_lbl, 11.0) + 18.0).max(96.0);
    let seg_outer = Rect::new(x, y, pw + dw + 6.0, 28.0);
    let seg_rects = push_segmented_control(
        shapes,
        seg_outer,
        &[p_lbl.as_str(), d_lbl.as_str()],
        &[pw, dw],
        usize::from(tab == TrustedSubTab::Destinations),
        None,
        c,
    );
    if visible_in_vp(seg_outer, vp) {
        hit_targets.push((SettingsHit::TrustedTab(TrustedSubTab::Processes), seg_rects[0]));
        hit_targets.push((
            SettingsHit::TrustedTab(TrustedSubTab::Destinations),
            seg_rects[1],
        ));
    }
    y += 34.0;

    let row_h = 32.0;
    let rem_lbl = t(lang, StrKey::BtnRemove);
    let rem_w = (approx_text_w(rem_lbl, 11.0) + 20.0).max(64.0);
    let max_label_ch = ((w - rem_w - 14.0) / 6.0).max(14.0) as usize;

    match tab {
        TrustedSubTab::Processes => {
            if whitelist.processes.is_empty() {
                shapes.push(Shape::Text {
                    pos: Point::new(x, y + 18.0),
                    text: t(lang, StrKey::TrustedNoProcesses).to_string(),
                    size: 11.0,
                    weight: FontWeight::Normal,
                    color: c.muted,
                    align: TextAlign::Left,
                });
                y += row_h;
            } else {
                for (i, item) in whitelist.processes.iter().take(6).enumerate() {
                    let name = display_filename(&item.path);
                    let label = if item.signer.is_empty() {
                        format!("{name} · {}", t(lang, StrKey::TagUnsigned))
                    } else {
                        format!("{name} · {}", item.signer)
                    };
                    push_card_row_label_and_divider(
                        shapes,
                        x,
                        y,
                        w,
                        row_h,
                        &truncate_text(&label, max_label_ch),
                        c,
                    );
                    let btn_r = Rect::new(x + w - rem_w, y + 4.0, rem_w, 24.0);
                    push_button(
                        shapes,
                        btn_r,
                        rem_lbl,
                        false,
                        hover.is_some_and(|pt| btn_r.contains(pt)),
                        false,
                        c,
                    );
                    if visible_in_vp(btn_r, vp) {
                        hit_targets.push((SettingsHit::RemoveTrustedProcess(i), btn_r));
                    }
                    y += row_h;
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
                y += row_h;
            } else {
                for (i, item) in whitelist.destinations.iter().take(6).enumerate() {
                    let label = match item.port {
                        Some(p) => format!("{}:{p}", item.host),
                        None => item.host.clone(),
                    };
                    push_card_row_label_and_divider(
                        shapes,
                        x,
                        y,
                        w,
                        row_h,
                        &truncate_text(&label, max_label_ch),
                        c,
                    );
                    let btn_r = Rect::new(x + w - rem_w, y + 4.0, rem_w, 24.0);
                    push_button(
                        shapes,
                        btn_r,
                        rem_lbl,
                        false,
                        hover.is_some_and(|pt| btn_r.contains(pt)),
                        false,
                        c,
                    );
                    if visible_in_vp(btn_r, vp) {
                        hit_targets.push((SettingsHit::RemoveTrustedDestination(i), btn_r));
                    }
                    y += row_h;
                }
            }
        }
    }

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 16.0),
        text: t(lang, StrKey::NoteTrustMatch).to_string(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
}

#[allow(clippy::too_many_arguments)]
fn push_card_capture(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(SettingsHit, Rect)>,
    card: Rect,
    vp: Rect,
    wfp_active: bool,
    hover: Option<Point>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsCapture), c);

    let mut y = card.y + 34.0;
    let running = t(lang, StrKey::SetStatusRunning);
    y = push_kv_row(shapes, x, y, w, t(lang, StrKey::SetEtwKernel), running, c.green, c);
    y = push_kv_row(shapes, x, y, w, t(lang, StrKey::SetDnsCache), running, c.green, c);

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
    push_toggle_switch(
        shapes,
        sw_r,
        wfp_active,
        hover.is_some_and(|pt| sw_r.contains(pt)),
        c,
    );
    if visible_in_vp(sw_r, vp) {
        hit_targets.push((SettingsHit::ToggleWfpAudit, sw_r));
    }
    y += row_h;

    y = push_kv_row(
        shapes,
        x,
        y + 2.0,
        w,
        t(lang, StrKey::SetRestoreAudit),
        t(lang, StrKey::SetAlwaysEnabled),
        c.green,
        c,
    );

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 18.0),
        text: t(lang, StrKey::NoteWfpAudit).to_string(),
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
    c: &FrameColors,
) {
    let lang = settings.language;
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsNotifications), c);

    let mut y = card.y + 34.0;
    let row_h = 34.0;
    let n = &settings.notifications;

    let toggles = [
        (t(lang, StrKey::SetToastSus), n.notify_suspicious, SettingsHit::ToggleNotifySuspicious),
        (t(lang, StrKey::SetToastUnusual), n.notify_unusual, SettingsHit::ToggleNotifyUnusual),
        (
            t(lang, StrKey::SetToastEventsLost),
            n.notify_events_lost,
            SettingsHit::ToggleNotifyEventsLost,
        ),
    ];
    for (label, on, hit) in toggles {
        push_card_row_label_and_divider(shapes, x, y, w, row_h, label, c);
        let sw_r = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
        push_toggle_switch(shapes, sw_r, on, hover.is_some_and(|pt| sw_r.contains(pt)), c);
        if visible_in_vp(sw_r, vp) {
            hit_targets.push((hit, sw_r));
        }
        y += row_h;
    }

    // Quiet hours: toggle + clickable start & end hour buttons (`23:00` – `07:00`)
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetQuietHours), c);
    let q_sw = Rect::new(x + w - 34.0, y + (row_h - 19.0) * 0.5, 34.0, 19.0);
    push_toggle_switch(
        shapes,
        q_sw,
        n.quiet_hours_enabled,
        hover.is_some_and(|pt| q_sw.contains(pt)),
        c,
    );
    if visible_in_vp(q_sw, vp) {
        hit_targets.push((SettingsHit::ToggleQuietHours, q_sw));
    }

    let end_r = Rect::new(q_sw.x - 10.0 - 52.0, y + 5.0, 52.0, 24.0);
    let start_r = Rect::new(end_r.x - 18.0 - 52.0, y + 5.0, 52.0, 24.0);
    let start_lbl = format!("{:02}:00", n.quiet_start_hour);
    let end_lbl = format!("{:02}:00", n.quiet_end_hour);
    push_button(
        shapes,
        start_r,
        &start_lbl,
        false,
        hover.is_some_and(|pt| start_r.contains(pt)),
        false,
        c,
    );
    shapes.push(Shape::Text {
        pos: Point::new(start_r.x + start_r.w + 9.0, y + row_h * 0.5 + 4.0),
        text: "–".to_string(),
        size: 11.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Center,
    });
    push_button(
        shapes,
        end_r,
        &end_lbl,
        false,
        hover.is_some_and(|pt| end_r.contains(pt)),
        false,
        c,
    );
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
    c: &FrameColors,
) {
    let lang = settings.language;
    let x = card.x + 18.0;
    let w = (card.w - 36.0).max(120.0);
    push_section_header(shapes, x, card.y + 24.0, t(lang, StrKey::SettingsDataPerf), c);

    let mut y = card.y + 34.0;
    let row_h = 34.0;

    // 1. Keep log: 7 days / 30 days / 90 days
    push_card_row_label_and_divider(shapes, x, y, w, row_h, t(lang, StrKey::SetKeepLog), c);
    let keep_labels = [
        t(lang, StrKey::Range7Days),
        t(lang, StrKey::Range30Days),
        t(lang, StrKey::Range90Days),
    ];
    let keep_widths = [
        (approx_text_w(keep_labels[0], 11.0) + 14.0).max(50.0),
        (approx_text_w(keep_labels[1], 11.0) + 14.0).max(56.0),
        (approx_text_w(keep_labels[2], 11.0) + 14.0).max(56.0),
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
    let keep_rects = push_segmented_control(
        shapes,
        keep_outer,
        &keep_labels,
        &keep_widths,
        keep_active,
        None,
        c,
    );
    if visible_in_vp(keep_outer, vp) {
        hit_targets.push((SettingsHit::KeepLogDays(7), keep_rects[0]));
        hit_targets.push((SettingsHit::KeepLogDays(30), keep_rects[1]));
        hit_targets.push((SettingsHit::KeepLogDays(90), keep_rects[2]));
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
        (approx_text_w(eff_labels[0], 11.0) + 14.0).max(46.0),
        (approx_text_w(eff_labels[1], 11.0) + 14.0).max(42.0),
        (approx_text_w(eff_labels[2], 11.0) + 14.0).max(54.0),
    ];
    let eff_w = eff_widths.iter().sum::<f32>() + 6.0;
    let eff_outer = Rect::new(x + w - eff_w, y + 3.0, eff_w, 27.0);
    let eff_active = match settings.dashboard_effects {
        DashboardEffects::Auto => 0,
        DashboardEffects::Full => 1,
        DashboardEffects::Simple => 2,
    };
    let eff_rects = push_segmented_control(
        shapes,
        eff_outer,
        &eff_labels,
        &eff_widths,
        eff_active,
        None,
        c,
    );
    if visible_in_vp(eff_outer, vp) {
        hit_targets.push((SettingsHit::Effects(DashboardEffects::Auto), eff_rects[0]));
        hit_targets.push((SettingsHit::Effects(DashboardEffects::Full), eff_rects[1]));
        hit_targets.push((SettingsHit::Effects(DashboardEffects::Simple), eff_rects[2]));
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
    let open_w = (approx_text_w(open_lbl, 11.0) + 22.0).max(114.0);
    let reset_w = (approx_text_w(reset_lbl, 11.0) + 22.0).max(136.0);
    let open_r = Rect::new(x, y, open_w, 26.0);
    let reset_r = Rect::new(open_r.x + open_r.w + 8.0, y, reset_w, 26.0);
    push_button(
        shapes,
        open_r,
        open_lbl,
        false,
        hover.is_some_and(|pt| open_r.contains(pt)),
        false,
        c,
    );
    push_button(
        shapes,
        reset_r,
        reset_lbl,
        false,
        hover.is_some_and(|pt| reset_r.contains(pt)),
        false,
        c,
    );
    if visible_in_vp(open_r, vp) {
        hit_targets.push((SettingsHit::OpenLogFolder, open_r));
        hit_targets.push((SettingsHit::ResetLearnedState, reset_r));
    }

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 42.0),
        text: t(lang, StrKey::NoteSimpleEffects).to_string(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
}

fn push_card_about(shapes: &mut Vec<Shape>, card: Rect, lang: LanguageSetting, c: &FrameColors) {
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
        t(lang, StrKey::SetDataSentVal),
        c.green,
        c,
    );

    shapes.push(Shape::Text {
        pos: Point::new(x, y + 18.0),
        text: t(lang, StrKey::NoteAbout).to_string(),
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
    fn layout_settings_renders_all_seven_sections_and_hit_tests() {
        let settings = SettingsConfig::default();
        let whitelist = WhitelistDto {
            processes: vec![
                WhitelistedProcess {
                    path: r"C:\Apps\Discord.exe".into(),
                    signer: "Discord Inc.".into(),
                },
                WhitelistedProcess {
                    path: r"C:\Program Files (x86)\Steam\steam.exe".into(),
                    signer: "Valve Corp.".into(),
                },
            ],
            destinations: vec![WhitelistedDestination {
                host: "api.example.org".into(),
                port: Some(443),
            }],
        };
        let state = SettingsTabState::default();
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Settings,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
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
        assert!((layout.nav_panel_rect.w - 220.0).abs() < 0.5);
        assert!(layout.sus_slider_rect.w >= 90.0);
        assert!(layout.unusual_slider_rect.w >= 90.0);

        for &(hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_settings(&layout, rect.center()), Some(hit));
        }
        assert_eq!(display_filename(r"C:\Program Files\Discord\Discord.exe"), "Discord.exe");
    }
}
