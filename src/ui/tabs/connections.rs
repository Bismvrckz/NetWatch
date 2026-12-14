//! Connections tab (V2): pure filtering, counting, toolbar & 340 px detail panel layout.
//!
//! Mirrors `#v-conns` in `design/mockup/index.html`:
//! - Toolbar: verdict chips (`All`, `Sus`, `Unusual`, `New`, `App`, `Windows`) with counts,
//!   `Live / History` segmented toggle, `All / In / Out` direction segmented toggle,
//!   search box (native dark Edit control in live `--ui`), and `Hide loopback` chip.
//! - Main split (`1fr` + `340 px` right detail panel): left hosts the native virtual ListView
//!   (`LVS_OWNERDATA`) for smooth scrolling across thousands of rows; right shows full process/
//!   connection details, **"Why flagged"** weighted score bars, and action buttons.
//! - Footer: `"N rows"`.

use crate::config::LanguageSetting;
use crate::ipc::protocol::ConnectionDto;
use crate::model::{ConnSource, Direction, Proto, Verdict};
use crate::strings::{Reason, StrKey, t, tf1, tf2};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, Point, Rect, Shape, TextAlign,
};
use crate::ui::tabs::{
    approx_text_w, derive_process_tags_lang, fmt_bytes_short, fmt_unix_hms, push_button, push_chip,
    push_kv_row, push_search_box_frame, push_section_header, push_segmented_control, push_tag_pill,
    push_verdict_pill, truncate_text,
};

/// Verdict filter chip selectable in the Connections tab toolbar (matches mockup order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum VerdictFilter {
    #[default]
    All,
    Suspicious,
    Unusual,
    New,
    App,
    Windows,
}

impl VerdictFilter {
    pub const ALL_CHIPS: [VerdictFilter; 6] = [
        VerdictFilter::All,
        VerdictFilter::Suspicious,
        VerdictFilter::Unusual,
        VerdictFilter::New,
        VerdictFilter::App,
        VerdictFilter::Windows,
    ];

    pub const fn label(self) -> &'static str {
        self.label_lang(LanguageSetting::En)
    }

    pub const fn label_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            VerdictFilter::All => t(lang, StrKey::ChipAll),
            VerdictFilter::Suspicious => t(lang, StrKey::ChipSus),
            VerdictFilter::Unusual => t(lang, StrKey::ChipUnusual),
            VerdictFilter::New => t(lang, StrKey::ChipNew),
            VerdictFilter::App => t(lang, StrKey::ChipApp),
            VerdictFilter::Windows => t(lang, StrKey::ChipWindows),
        }
    }
}

/// Direction filter in the Connections tab toolbar (`All / In / Out`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DirectionFilter {
    #[default]
    All,
    Inbound,
    Outbound,
}

/// Complete pure filter state for the Connections tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionsFilterState {
    pub verdict: VerdictFilter,
    pub history_mode: bool,
    pub direction: DirectionFilter,
    pub hide_loopback: bool,
    pub query: String,
}

impl Default for ConnectionsFilterState {
    fn default() -> Self {
        Self {
            verdict: VerdictFilter::All,
            history_mode: false, // Live by default (matching mockup `Live` active)
            direction: DirectionFilter::All,
            hide_loopback: true,
            query: String::new(),
        }
    }
}

/// Interactive targets inside the Connections tab (toolbar + right detail panel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionsHit {
    Filter(VerdictFilter),
    ModeLive,
    ModeHistory,
    DirAll,
    DirIn,
    DirOut,
    ToggleLoopback,
    TrustProcess,
    TrustDestination,
    OpenFileLocation,
    CopyDetails,
    ShowProcess,
}

/// Inputs to [`layout_connections_tab`].
#[derive(Debug, Clone)]
pub struct ConnectionsLayoutInput<'a> {
    pub filter: &'a ConnectionsFilterState,
    pub counts: [usize; 6],
    pub total_filtered_rows: usize,
    pub selected: Option<&'a ConnectionDto>,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub lang: LanguageSetting,
    pub hover: Option<Point>,
    pub detail_scroll: f32,
    /// When `true` (offscreen PNG export), renders the search box placeholder/query text with D2D.
    pub draw_search_text: bool,
}

/// Output of [`layout_connections_tab`].
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionsLayout {
    pub shapes: Vec<Shape>,
    pub table_panel_rect: Rect,
    /// Exact rectangle where the native Win32 virtual ListView is placed.
    pub listview_rect: Rect,
    /// Exact rectangle where the native dark Win32 Edit search control is placed.
    pub search_rect: Rect,
    pub detail_panel_rect: Rect,
    pub hit_targets: Vec<(ConnectionsHit, Rect)>,
    pub hovered: Option<ConnectionsHit>,
    pub detail_max_scroll: f32,
}

/// Count connections per verdict chip `[All, Sus, Unusual, New, App, Windows]`.
///
/// Respects `history_mode` (when `false`, closed connections are excluded) and `hide_loopback`
/// so chip counts always stay consistent with what the user can view.
pub fn count_verdicts(
    conns: &[ConnectionDto],
    history_mode: bool,
    hide_loopback: bool,
) -> [usize; 6] {
    let mut counts = [0usize; 6];
    for c in conns {
        if !history_mode && c.closed {
            continue;
        }
        if hide_loopback && c.verdict == Verdict::Local {
            continue;
        }
        counts[0] += 1;
        match c.verdict {
            Verdict::Suspicious => counts[1] += 1,
            Verdict::Unusual => counts[2] += 1,
            Verdict::App if c.is_new_destination => counts[3] += 1,
            Verdict::App => counts[4] += 1,
            Verdict::WindowsCommon => counts[5] += 1,
            Verdict::Local => {}
        }
        // If a Suspicious/Unusual connection is also a new destination, reflect it in New count too.
        if c.is_new_destination && c.verdict != Verdict::App {
            counts[3] += 1;
        }
    }
    counts
}

/// Return indices of connections matching every active filter criterion.
pub fn filter_connection_indices(
    conns: &[ConnectionDto],
    filter: &ConnectionsFilterState,
) -> Vec<usize> {
    let q = filter.query.trim().to_ascii_lowercase();
    let mut out = Vec::with_capacity(conns.len());
    for (idx, c) in conns.iter().enumerate() {
        if !matches_filter(c, filter, &q) {
            continue;
        }
        out.push(idx);
    }
    out
}

/// Pure predicate testing whether a single connection matches `filter` and lowercased `q`.
pub fn matches_filter(
    c: &ConnectionDto,
    filter: &ConnectionsFilterState,
    q_lower: &str,
) -> bool {
    if !filter.history_mode && c.closed {
        return false;
    }
    if filter.hide_loopback && c.verdict == Verdict::Local {
        return false;
    }
    match filter.verdict {
        VerdictFilter::All => {}
        VerdictFilter::Suspicious => {
            if c.verdict != Verdict::Suspicious {
                return false;
            }
        }
        VerdictFilter::Unusual => {
            if c.verdict != Verdict::Unusual {
                return false;
            }
        }
        VerdictFilter::New => {
            if !c.is_new_destination {
                return false;
            }
        }
        VerdictFilter::App => {
            if c.verdict != Verdict::App || c.is_new_destination {
                return false;
            }
        }
        VerdictFilter::Windows => {
            if c.verdict != Verdict::WindowsCommon {
                return false;
            }
        }
    }
    match filter.direction {
        DirectionFilter::All => {}
        DirectionFilter::Inbound => {
            if c.direction != Direction::Inbound {
                return false;
            }
        }
        DirectionFilter::Outbound => {
            if c.direction != Direction::Outbound {
                return false;
            }
        }
    }
    if !q_lower.is_empty() && !connection_matches_query(c, q_lower) {
        return false;
    }
    true
}

fn connection_matches_query(c: &ConnectionDto, q_lower: &str) -> bool {
    if c.process_name.to_ascii_lowercase().contains(q_lower) {
        return true;
    }
    if c.process_path
        .as_deref()
        .is_some_and(|p| p.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if c.service_name
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if c.domain
        .as_deref()
        .is_some_and(|d| d.to_ascii_lowercase().contains(q_lower))
    {
        return true;
    }
    if c.signer.to_ascii_lowercase().contains(q_lower) {
        return true;
    }
    if c.key.remote_addr.to_string().to_ascii_lowercase().contains(q_lower) {
        return true;
    }
    if c.key.local_addr.to_string().to_ascii_lowercase().contains(q_lower) {
        return true;
    }
    if c.key.remote_port.to_string().contains(q_lower)
        || c.key.local_port.to_string().contains(q_lower)
        || c.key.pid.to_string().contains(q_lower)
    {
        return true;
    }
    c.reasons.iter().any(|(r, _)| {
        r.format(LanguageSetting::En)
            .to_ascii_lowercase()
            .contains(q_lower)
            || r.format(LanguageSetting::Id)
                .to_ascii_lowercase()
                .contains(q_lower)
    })
}

/// Format a human-readable data-source label matching the mockup (`ETW + DNS`, `ETW`, `Snapshot`).
pub fn format_data_source(conn: &ConnectionDto) -> String {
    format_data_source_lang(conn, LanguageSetting::En)
}

/// Localized variant of [`format_data_source`].
pub fn format_data_source_lang(conn: &ConnectionDto, lang: LanguageSetting) -> String {
    let base = match conn.source {
        ConnSource::Etw => "ETW",
        ConnSource::SnapshotInitial => t(lang, StrKey::SourceSnapshot),
        ConnSource::SnapshotOnly => t(lang, StrKey::SourceSnapshotOnly),
    };
    if conn.domain.as_deref().is_some_and(|d| !d.is_empty()) && conn.source == ConnSource::Etw {
        format!("{base} + DNS")
    } else if matches!(conn.key.proto, Proto::Icmp | Proto::IcmpV6) {
        "WFP 5156".to_string()
    } else {
        base.to_string()
    }
}

/// Compute approximate `last_seen` wall-clock UNIX milliseconds from `first_seen_unix_ms` and
/// the monotonic elapsed delta (`last_seen_ms - first_seen_ms`).
pub fn last_seen_unix_ms(conn: &ConnectionDto) -> u64 {
    let delta = conn.last_seen_ms.saturating_sub(conn.first_seen_ms);
    conn.first_seen_unix_ms.saturating_add(delta)
}

/// Build plain-text connection details for the `"Copy details"` button (English).
pub fn format_connection_details(conn: &ConnectionDto) -> String {
    format_connection_details_lang(conn, LanguageSetting::En)
}

/// Localized variant of [`format_connection_details`].
pub fn format_connection_details_lang(conn: &ConnectionDto, lang: LanguageSetting) -> String {
    let mut out = String::with_capacity(384);
    let verdict = if conn.verdict == Verdict::App && conn.is_new_destination {
        "NEW".to_string()
    } else {
        conn.verdict.to_string()
    };
    out.push_str(&format!(
        "{}: {} (PID {})\n",
        t(lang, StrKey::LogProcessLabel),
        conn.process_name,
        conn.key.pid
    ));
    if let Some(path) = &conn.process_path {
        out.push_str(&format!("Path: {path}\n"));
    }
    if let Some(svc) = &conn.service_name {
        out.push_str(&format!("{}: {svc}\n", t(lang, StrKey::DetailService)));
    }
    if let Some(parent) = &conn.parent_name {
        out.push_str(&format!("{}: {parent}\n", t(lang, StrKey::DetailParent)));
    }
    let signer = if conn.signer.is_empty() || conn.signer == "-" {
        t(lang, StrKey::DetailNone)
    } else {
        conn.signer.as_str()
    };
    out.push_str(&format!("{}: {signer}\n", t(lang, StrKey::DetailSigner)));
    out.push_str(&format!(
        "{}: {} ({} {})\n",
        t(lang, StrKey::VerdictHeading),
        verdict,
        t(lang, StrKey::LogScoreLabel).to_lowercase(),
        conn.score
    ));
    out.push_str(&format!(
        "{} / {}: {} {}\n",
        t(lang, StrKey::DetailDirection),
        t(lang, StrKey::ColProto),
        conn.direction,
        conn.key.proto
    ));
    out.push_str(&format!(
        "{}: {}:{}\n",
        t(lang, StrKey::DetailLocal),
        conn.key.local_addr,
        conn.key.local_port
    ));
    if conn.key.remote_port > 0 {
        out.push_str(&format!(
            "{}: {}:{}\n",
            t(lang, StrKey::DetailRemote),
            conn.key.remote_addr,
            conn.key.remote_port
        ));
    } else {
        out.push_str(&format!(
            "{}: {}\n",
            t(lang, StrKey::DetailRemote),
            conn.key.remote_addr
        ));
    }
    if let Some(dom) = conn.domain.as_deref().filter(|d| !d.is_empty()) {
        out.push_str(&format!("{}: {dom}\n", t(lang, StrKey::DetailDomain)));
    }
    out.push_str(&format!(
        "{}: {}\n",
        t(lang, StrKey::DetailSentRecv),
        tf2(
            lang,
            StrKey::CopyBytesFmt,
            fmt_bytes_short(conn.bytes_sent),
            fmt_bytes_short(conn.bytes_recv)
        )
    ));
    out.push_str(&format!(
        "{}: {} / {}\n",
        t(lang, StrKey::DetailFirstLastSeen),
        fmt_unix_hms(conn.first_seen_unix_ms),
        fmt_unix_hms(last_seen_unix_ms(conn))
    ));
    out.push_str(&format!(
        "{}: {}\n",
        t(lang, StrKey::DetailSeenBy),
        format_data_source_lang(conn, lang)
    ));
    if !conn.reasons.is_empty() {
        out.push_str(t(lang, StrKey::CopyWhyFlagged));
        out.push('\n');
        for (reason, weight) in &conn.reasons {
            out.push_str(&format!("  - {} (+{weight})\n", reason.format(lang)));
        }
    }
    out
}

/// Lay out the full Connections tab (toolbar + table glass frame + 340 px detail panel + footer).
pub fn layout_connections_tab(
    input: &ConnectionsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> ConnectionsLayout {
    let c = frame_colors(input.dark_theme);
    let toolbar_h = 32.0;
    let toolbar_gap = 12.0;
    let footer_h = 20.0;
    let footer_gap = 6.0;
    let split_gap = 14.0;

    // 340 DIP right detail panel matching `grid-template-columns: 1fr 340px; gap: 14px`.
    let detail_w = if content_rect.w >= 860.0 {
        340.0
    } else {
        (content_rect.w * 0.36).clamp(240.0, 340.0)
    };
    let table_w = (content_rect.w - detail_w - split_gap).max(200.0);
    let main_y = content_rect.y + toolbar_h + toolbar_gap;
    let main_h = (content_rect.h - toolbar_h - toolbar_gap - footer_h - footer_gap).max(80.0);

    let table_panel_rect = Rect::new(content_rect.x, main_y, table_w, main_h);
    let listview_rect = Rect::new(
        table_panel_rect.x + 8.0,
        table_panel_rect.y + 8.0,
        (table_panel_rect.w - 16.0).max(40.0),
        (table_panel_rect.h - 16.0).max(40.0),
    );
    let detail_panel_rect = Rect::new(
        table_panel_rect.x + table_w + split_gap,
        main_y,
        detail_w,
        main_h,
    );

    let mut hit_targets = Vec::with_capacity(20);
    let mut shapes = Vec::with_capacity(140);

    // ------------------------------------------------------------------------
    // 1. Toolbar: verdict chips | Live/History | All/In/Out | Search | Hide loopback
    // ------------------------------------------------------------------------
    let lang = input.lang;
    let ty = content_rect.y;
    let mut x = content_rect.x;

    // Verdict chips
    let mut chip_rects = Vec::with_capacity(6);
    for (idx, &vf) in VerdictFilter::ALL_CHIPS.iter().enumerate() {
        let label = vf.label_lang(lang);
        let cnt_str = input.counts[idx].to_string();
        let w = (approx_text_w(label, 11.0) + approx_text_w(&cnt_str, 11.0) + 30.0)
            .clamp(56.0, 128.0);
        let r = Rect::new(x, ty, w, toolbar_h);
        chip_rects.push((vf, idx, r));
        hit_targets.push((ConnectionsHit::Filter(vf), r));
        x += w + 6.0;
    }

    x += 4.0;
    // Live / History segmented control
    let mode_labels = [t(lang, StrKey::ModeLive), t(lang, StrKey::ModeHistory)];
    let mode_seg_widths = [
        (approx_text_w(mode_labels[0], 11.0) + 18.0).max(44.0),
        (approx_text_w(mode_labels[1], 11.0) + 18.0).max(56.0),
    ];
    let mode_outer = Rect::new(x, ty, mode_seg_widths.iter().sum::<f32>() + 6.0, toolbar_h);
    let mode_seg_r0 = Rect::new(mode_outer.x + 3.0, ty + 3.0, mode_seg_widths[0], toolbar_h - 6.0);
    let mode_seg_r1 = Rect::new(
        mode_seg_r0.x + mode_seg_r0.w,
        ty + 3.0,
        mode_seg_widths[1],
        toolbar_h - 6.0,
    );
    hit_targets.push((ConnectionsHit::ModeLive, mode_seg_r0));
    hit_targets.push((ConnectionsHit::ModeHistory, mode_seg_r1));
    x += mode_outer.w + 8.0;

    // All / In / Out segmented control
    let dir_labels = [
        t(lang, StrKey::DirAll),
        t(lang, StrKey::DirIn),
        t(lang, StrKey::DirOut),
    ];
    let dir_seg_widths = [
        (approx_text_w(dir_labels[0], 11.0) + 16.0).max(34.0),
        (approx_text_w(dir_labels[1], 11.0) + 16.0).max(30.0),
        (approx_text_w(dir_labels[2], 11.0) + 16.0).max(38.0),
    ];
    let dir_outer = Rect::new(x, ty, dir_seg_widths.iter().sum::<f32>() + 6.0, toolbar_h);
    let dir_r0 = Rect::new(dir_outer.x + 3.0, ty + 3.0, dir_seg_widths[0], toolbar_h - 6.0);
    let dir_r1 = Rect::new(dir_r0.x + dir_r0.w, ty + 3.0, dir_seg_widths[1], toolbar_h - 6.0);
    let dir_r2 = Rect::new(dir_r1.x + dir_r1.w, ty + 3.0, dir_seg_widths[2], toolbar_h - 6.0);
    hit_targets.push((ConnectionsHit::DirAll, dir_r0));
    hit_targets.push((ConnectionsHit::DirIn, dir_r1));
    hit_targets.push((ConnectionsHit::DirOut, dir_r2));
    x += dir_outer.w + 8.0;

    // Right-anchored "Hide loopback" chip; search box fills the space in between.
    let loop_label = t(lang, StrKey::HideLoopback);
    let loop_w = (approx_text_w(loop_label, 11.0) + 24.0).clamp(104.0, 152.0);
    let loop_rect = Rect::new(
        (content_rect.x + content_rect.w - loop_w).max(x + 80.0),
        ty,
        loop_w,
        toolbar_h,
    );
    hit_targets.push((ConnectionsHit::ToggleLoopback, loop_rect));

    let search_w = (loop_rect.x - 8.0 - x).max(60.0);
    let search_rect = Rect::new(x, ty, search_w, toolbar_h);

    // Pre-check hover for toolbar elements.
    let hovered_toolbar = input
        .hover
        .filter(|p| p.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    // Render toolbar chips.
    for (vf, idx, r) in chip_rects {
        let count_col = match vf {
            VerdictFilter::Suspicious => c.red,
            VerdictFilter::Unusual => c.amber,
            VerdictFilter::New => c.blue,
            _ => c.text,
        };
        push_chip(
            &mut shapes,
            r,
            vf.label_lang(lang),
            None,
            Some((input.counts[idx], count_col)),
            input.filter.verdict == vf,
            hovered_toolbar == Some(ConnectionsHit::Filter(vf)),
            &c,
        );
    }

    let mode_hovered = match hovered_toolbar {
        Some(ConnectionsHit::ModeLive) => Some(0),
        Some(ConnectionsHit::ModeHistory) => Some(1),
        _ => None,
    };
    push_segmented_control(
        &mut shapes,
        mode_outer,
        &mode_labels,
        &mode_seg_widths,
        usize::from(input.filter.history_mode),
        mode_hovered,
        &c,
    );

    let dir_active = match input.filter.direction {
        DirectionFilter::All => 0,
        DirectionFilter::Inbound => 1,
        DirectionFilter::Outbound => 2,
    };
    let dir_hovered = match hovered_toolbar {
        Some(ConnectionsHit::DirAll) => Some(0),
        Some(ConnectionsHit::DirIn) => Some(1),
        Some(ConnectionsHit::DirOut) => Some(2),
        _ => None,
    };
    push_segmented_control(
        &mut shapes,
        dir_outer,
        &dir_labels,
        &dir_seg_widths,
        dir_active,
        dir_hovered,
        &c,
    );

    push_search_box_frame(
        &mut shapes,
        search_rect,
        &input.filter.query,
        t(lang, StrKey::SearchConnectionsPlaceholder),
        input.draw_search_text,
        input.dark_theme,
        &c,
    );

    push_chip(
        &mut shapes,
        loop_rect,
        loop_label,
        None,
        None,
        input.filter.hide_loopback,
        hovered_toolbar == Some(ConnectionsHit::ToggleLoopback),
        &c,
    );

    // ------------------------------------------------------------------------
    // 2. Frosted glass panels (left table container + right 340 px detail panel)
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        table_panel_rect,
        14.0,
        eye_rect,
        window_size,
        input.dark_theme,
        input.effects,
    );
    push_glass_panel(
        &mut shapes,
        detail_panel_rect,
        14.0,
        eye_rect,
        window_size,
        input.dark_theme,
        input.effects,
    );

    // ------------------------------------------------------------------------
    // 3. Right detail panel content
    // ------------------------------------------------------------------------
    let detail_max_scroll = push_detail_panel(
        &mut shapes,
        &mut hit_targets,
        detail_panel_rect,
        input.selected,
        input.detail_scroll,
        input.hover,
        input.dark_theme,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 4. Footer: "N rows"
    // ------------------------------------------------------------------------
    let foot_y = table_panel_rect.y + table_panel_rect.h + footer_gap + 13.0;
    let count_str = input.total_filtered_rows.to_string();
    shapes.push(Shape::Text {
        pos: Point::new(content_rect.x + 2.0, foot_y),
        text: count_str.clone(),
        size: 11.0,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Left,
    });
    let suffix = if input.total_filtered_rows == 1 {
        t(lang, StrKey::RowSingular)
    } else {
        t(lang, StrKey::RowPlural)
    };
    shapes.push(Shape::Text {
        pos: Point::new(content_rect.x + 6.0 + approx_text_w(&count_str, 11.0), foot_y),
        text: suffix.to_string(),
        size: 11.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    let hovered = input
        .hover
        .filter(|p| p.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    ConnectionsLayout {
        shapes,
        table_panel_rect,
        listview_rect,
        search_rect,
        detail_panel_rect,
        hit_targets,
        hovered,
        detail_max_scroll,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_detail_panel(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(ConnectionsHit, Rect)>,
    panel: Rect,
    selected: Option<&ConnectionDto>,
    scroll_y: f32,
    hover: Option<Point>,
    dark_theme: bool,
    lang: LanguageSetting,
    c: &FrameColors,
) -> f32 {
    let pad_x = 18.0;
    let inner_x = panel.x + pad_x;
    let inner_w = (panel.w - pad_x * 2.0).max(80.0);

    shapes.push(Shape::PushClipRoundRect {
        rect: panel,
        radius: 14.0,
    });

    let Some(conn) = selected else {
        push_section_header(shapes, inner_x, panel.y + 26.0, t(lang, StrKey::ConnDetailTitle), c);
        shapes.push(Shape::Text {
            pos: Point::new(panel.x + panel.w * 0.5, panel.y + panel.h * 0.45),
            text: t(lang, StrKey::ConnDetailEmpty).to_string(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Center,
        });
        shapes.push(Shape::PopClip);
        return 0.0;
    };

    let scroll = scroll_y.max(0.0);
    let mut y = panel.y + 18.0 - scroll;

    // Section title matching mockup line 542
    let title = match conn.verdict {
        Verdict::Suspicious => t(lang, StrKey::BeamTitleSus),
        Verdict::Unusual => t(lang, StrKey::BeamTitleUnusual),
        _ if conn.is_new_destination => t(lang, StrKey::BeamTitleNew),
        _ => t(lang, StrKey::ConnDetailTitle),
    };
    push_section_header(shapes, inner_x, y + 8.0, title, c);
    y += 18.0;

    // Big process name
    let max_name_chars = (inner_w / 9.2).max(10.0) as usize;
    shapes.push(Shape::Text {
        pos: Point::new(inner_x, y + 18.0),
        text: truncate_text(&conn.process_name, max_name_chars),
        size: 17.0,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Left,
    });
    y += 26.0;

    // Full path (wrap up to 2 lines cleanly so long AppData paths remain readable)
    let path_str = conn
        .process_path
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or(t(lang, StrKey::PathUnavailable));
    let max_path_chars = (inner_w / 5.8).max(16.0) as usize;
    for line in wrap_two_lines(path_str, max_path_chars) {
        shapes.push(Shape::Text {
            pos: Point::new(inner_x, y + 11.0),
            text: line,
            size: 10.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        y += 14.0;
    }

    // Tags row (unsigned / LOLBin / new / system)
    let tags = derive_process_tags_lang(
        &conn.process_name,
        conn.process_path.as_deref(),
        &conn.signer,
        conn.is_new_destination,
        false,
        lang,
    );
    if !tags.is_empty() {
        y += 6.0;
        let mut tx = inner_x;
        for tag in &tags {
            let tw = push_tag_pill(shapes, tx, y, tag, c);
            tx += tw + 5.0;
            if tx > inner_x + inner_w - 40.0 {
                break;
            }
        }
        y += 24.0;
    } else {
        y += 6.0;
    }

    // Key-value metadata rows
    let remote_label = if conn.direction == Direction::Inbound {
        t(lang, StrKey::DetailFrom)
    } else {
        t(lang, StrKey::DetailRemote)
    };
    let remote_val = if conn.key.remote_port > 0 {
        format!("{}:{}", conn.key.remote_addr, conn.key.remote_port)
    } else {
        conn.key.remote_addr.to_string()
    };
    y = push_kv_row(shapes, inner_x, y, inner_w, remote_label, &remote_val, c.text, c);

    if let Some(dom) = conn.domain.as_deref().filter(|d| !d.is_empty()) {
        y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailDomain), dom, c.text, c);
    }

    let local_val = if conn.key.local_port > 0 {
        format!("{}:{}", conn.key.local_addr, conn.key.local_port)
    } else {
        conn.key.local_addr.to_string()
    };
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailLocal), &local_val, c.text, c);

    let proto_val = format!("{} · {}", conn.key.proto, conn.direction);
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailProtocol), &proto_val, c.text, c);

    let pid_val = match conn.service_name.as_deref().filter(|s| !s.is_empty()) {
        Some(svc) => format!("{} · {}", conn.key.pid, svc),
        None => conn.key.pid.to_string(),
    };
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailPid), &pid_val, c.text, c);

    let has_signer = !conn.signer.is_empty() && conn.signer != "-";
    y = push_kv_row(
        shapes,
        inner_x,
        y,
        inner_w,
        t(lang, StrKey::DetailSigner),
        if has_signer { &conn.signer } else { t(lang, StrKey::DetailNone) },
        if has_signer { c.text } else { c.red },
        c,
    );

    let parent_val = conn
        .parent_name
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or("—");
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailParent), parent_val, c.text, c);

    let bytes_val = format!(
        "{} / {}",
        fmt_bytes_short(conn.bytes_sent),
        fmt_bytes_short(conn.bytes_recv)
    );
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailSentRecv), &bytes_val, c.text, c);

    let seen_times = format!(
        "{} · {}",
        fmt_unix_hms(conn.first_seen_unix_ms),
        fmt_unix_hms(last_seen_unix_ms(conn))
    );
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailFirstLastSeen), &seen_times, c.text, c);

    let src_val = format_data_source_lang(conn, lang);
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailSeenBy), &src_val, c.text, c);

    // ------------------------------------------------------------------------
    // "Why flagged · score N" section with weighted gradient bars
    // ------------------------------------------------------------------------
    y += 16.0;
    let weighted_reasons: Vec<&(Reason, i32)> = conn
        .reasons
        .iter()
        .filter(|(_, w)| *w != 0)
        .collect();
    if !weighted_reasons.is_empty() {
        push_section_header(
            shapes,
            inner_x,
            y + 8.0,
            &tf1(lang, StrKey::WhyFlaggedScore, conn.score),
            c,
        );
        y += 16.0;

        let weight_col_w = 34.0;
        let label_w = (inner_w * 0.56).clamp(115.0, 175.0);
        let bar_x = inner_x + label_w + 8.0;
        let bar_w = (inner_w - label_w - weight_col_w - 14.0).max(28.0);
        let max_reason_chars = (label_w / 5.9).max(12.0) as usize;

        for (reason, weight) in weighted_reasons {
            let reason_str = reason.format(lang);
            let row_y = y + 13.0;
            shapes.push(Shape::Text {
                pos: Point::new(inner_x, row_y),
                text: truncate_text(&reason_str, max_reason_chars),
                size: 10.5,
                weight: FontWeight::Normal,
                color: if dark_theme {
                    Color::rgb8(201, 214, 226)
                } else {
                    c.text
                },
                align: TextAlign::Left,
            });

            // Bar track
            let track_y = y + 8.0;
            shapes.push(Shape::RoundRect {
                x: bar_x,
                y: track_y,
                w: bar_w,
                h: 4.0,
                radius: 2.0,
                fill: Some(Brush::Solid(if dark_theme {
                    Color::rgba8(255, 255, 255, 0.08)
                } else {
                    Color::rgba8(20, 40, 60, 0.12)
                })),
                stroke: None,
                blend: BlendMode::Normal,
            });

            // Gradient fill proportional to weight (matches mockup `--w: ${w * 2}%`)
            let frac = ((*weight).max(0) as f32 * 2.0 / 100.0).clamp(0.06, 1.0);
            let fill_w = (bar_w * frac).max(3.0);
            let bar_brush = Brush::LinearGradient {
                start: Point::new(bar_x, track_y),
                end: Point::new(bar_x + fill_w, track_y),
                stops: vec![
                    GradientStop::new(0.0, c.red),
                    GradientStop::new(1.0, Color::rgb8(255, 178, 122)),
                ],
            };
            shapes.push(Shape::RoundRect {
                x: bar_x,
                y: track_y,
                w: fill_w,
                h: 4.0,
                radius: 2.0,
                fill: Some(bar_brush),
                stroke: None,
                blend: BlendMode::Normal,
            });

            let sign = if *weight >= 0 { "+" } else { "" };
            shapes.push(Shape::Text {
                pos: Point::new(inner_x + inner_w, row_y),
                text: format!("{sign}{weight}"),
                size: 10.5,
                weight: FontWeight::SemiBold,
                color: if dark_theme {
                    Color::rgb8(255, 138, 125)
                } else {
                    c.red
                },
                align: TextAlign::Right,
            });
            y += 22.0;
        }
    } else {
        push_section_header(shapes, inner_x, y + 8.0, t(lang, StrKey::VerdictHeading), c);
        y += 18.0;
        let note = match conn.verdict {
            Verdict::WindowsCommon => t(lang, StrKey::VerdictNoteWindows),
            Verdict::Local => t(lang, StrKey::VerdictNoteLocal),
            _ => t(lang, StrKey::VerdictNoteApp),
        };
        shapes.push(Shape::Text {
            pos: Point::new(inner_x, y + 10.0),
            text: note.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        y += 20.0;
    }

    // ------------------------------------------------------------------------
    // Actions buttons (wrapped flexbox-style rows)
    // ------------------------------------------------------------------------
    y += 14.0;
    push_section_header(shapes, inner_x, y + 8.0, t(lang, StrKey::ActionsHeading), c);
    y += 16.0;

    let has_path = conn.process_path.as_deref().is_some_and(|p| !p.is_empty());
    let buttons: [(ConnectionsHit, &str, bool, bool); 5] = [
        (ConnectionsHit::TrustProcess, t(lang, StrKey::BtnTrustProcess), true, !has_path),
        (ConnectionsHit::TrustDestination, t(lang, StrKey::BtnTrustDestination), false, false),
        (ConnectionsHit::OpenFileLocation, t(lang, StrKey::BtnOpenFileLocation), false, !has_path),
        (ConnectionsHit::CopyDetails, t(lang, StrKey::BtnCopyDetails), false, false),
        (ConnectionsHit::ShowProcess, t(lang, StrKey::BtnShowProcess), false, false),
    ];

    let btn_h = 28.0;
    let btn_gap = 6.0;
    let mut bx = inner_x;
    for (hit, label, primary, disabled) in buttons {
        let bw = (approx_text_w(label, 11.0) + 22.0).max(70.0);
        if bx + bw > inner_x + inner_w + 1.0 && bx > inner_x {
            bx = inner_x;
            y += btn_h + btn_gap;
        }
        let br = Rect::new(bx, y, bw, btn_h);
        let visible_in_panel = br.y + br.h > panel.y && br.y < panel.y + panel.h;
        let is_hov = !disabled && visible_in_panel && hover.is_some_and(|pt| br.contains(pt));
        push_button(shapes, br, label, primary, is_hov, disabled, c);
        if !disabled && visible_in_panel {
            hit_targets.push((hit, br));
        }
        bx += bw + btn_gap;
    }
    y += btn_h + 16.0;

    shapes.push(Shape::PopClip);

    let total_content_h = (y + scroll) - panel.y;
    (total_content_h - panel.h).max(0.0)
}

fn wrap_two_lines(text: &str, max_chars: usize) -> Vec<String> {
    if text.chars().count() <= max_chars {
        return vec![text.to_string()];
    }
    let chars: Vec<char> = text.chars().collect();
    let split_at = chars[..max_chars]
        .iter()
        .rposition(|&ch| ch == '\\' || ch == '/')
        .map(|i| i + 1)
        .filter(|&i| i >= max_chars / 3)
        .unwrap_or(max_chars);
    let first: String = chars[..split_at].iter().collect();
    let rest: String = chars[split_at..].iter().collect();
    vec![first, truncate_text(&rest, max_chars)]
}

/// Pure hit-test against a computed [`ConnectionsLayout`].
pub fn hit_test_connections(layout: &ConnectionsLayout, point: Point) -> Option<ConnectionsHit> {
    if !point.is_finite() {
        return None;
    }
    layout
        .hit_targets
        .iter()
        .find(|(_, r)| r.contains(point))
        .map(|(hit, _)| *hit)
}

/// Offscreen D2D preview renderer for the Connections table (used by `ui_preview --png` where
/// the native Win32 virtual ListView child window is not captured by WIC).
pub fn push_connections_table_preview(
    shapes: &mut Vec<Shape>,
    table_rect: Rect,
    connections: &[&ConnectionDto],
    selected_idx: Option<usize>,
    dark_theme: bool,
) {
    push_connections_table_preview_lang(
        shapes,
        table_rect,
        connections,
        selected_idx,
        dark_theme,
        LanguageSetting::En,
    );
}

/// Localized variant of [`push_connections_table_preview`].
pub fn push_connections_table_preview_lang(
    shapes: &mut Vec<Shape>,
    table_rect: Rect,
    connections: &[&ConnectionDto],
    selected_idx: Option<usize>,
    dark_theme: bool,
    lang: LanguageSetting,
) {
    if table_rect.w < 120.0 || table_rect.h < 60.0 {
        return;
    }
    let c = frame_colors(dark_theme);
    let cols: [(String, f32); 10] = [
        (t(lang, StrKey::ColTime).to_uppercase(), 66.0),
        (t(lang, StrKey::ColVerdict).to_uppercase(), 74.0),
        (t(lang, StrKey::ColDir).to_uppercase(), 42.0),
        (t(lang, StrKey::ColProto).to_uppercase(), 48.0),
        (t(lang, StrKey::ColProcessPid).to_uppercase(), 168.0),
        (t(lang, StrKey::ColRemote).to_uppercase(), 118.0),
        (t(lang, StrKey::ColDomain).to_uppercase(), 142.0),
        (t(lang, StrKey::ColPort).to_uppercase(), 48.0),
        (t(lang, StrKey::ColSentRecv).to_uppercase(), 112.0),
        (t(lang, StrKey::ColSignerReason).to_string(), 220.0),
    ];

    let header_h = 30.0;
    let row_h = 28.0;

    shapes.push(Shape::PushClipRoundRect {
        rect: table_rect,
        radius: 8.0,
    });

    // Header bar
    shapes.push(Shape::Rect {
        x: table_rect.x,
        y: table_rect.y,
        w: table_rect.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(20, 28, 38, 0.94)
        } else {
            Color::rgba8(236, 242, 248, 0.95)
        })),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Line {
        from: Point::new(table_rect.x, table_rect.y + header_h),
        to: Point::new(table_rect.x + table_rect.w, table_rect.y + header_h),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let mut cx = table_rect.x + 10.0;
    for (title, col_w) in &cols {
        shapes.push(Shape::Text {
            pos: Point::new(cx, table_rect.y + 19.0),
            text: title.clone(),
            size: 9.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        cx += *col_w;
    }

    let max_rows = ((table_rect.h - header_h) / row_h).floor().max(0.0) as usize;
    for (idx, conn) in connections.iter().take(max_rows).enumerate() {
        let ry = table_rect.y + header_h + (idx as f32) * row_h;
        let is_sel = selected_idx == Some(idx);

        let (mut row_bg, accent_bar, fg) = match conn.verdict {
            Verdict::Suspicious => (
                Some(if dark_theme {
                    Color::rgba8(255, 77, 61, 0.08)
                } else {
                    Color::rgba8(255, 77, 61, 0.12)
                }),
                Some(c.red),
                c.text,
            ),
            Verdict::Unusual => (
                Some(if dark_theme {
                    Color::rgba8(255, 181, 71, 0.06)
                } else {
                    Color::rgba8(255, 181, 71, 0.12)
                }),
                Some(c.amber),
                c.text,
            ),
            _ if conn.is_new_destination => (None, Some(c.blue), c.text),
            Verdict::App => (None, None, c.text),
            Verdict::WindowsCommon => (None, None, c.muted),
            Verdict::Local => (None, None, c.muted.with_alpha(0.72)),
        };

        if is_sel {
            row_bg = Some(c.blue.with_alpha(if dark_theme { 0.12 } else { 0.16 }));
        }

        if let Some(bg) = row_bg {
            shapes.push(Shape::Rect {
                x: table_rect.x,
                y: ry,
                w: table_rect.w,
                h: row_h,
                fill: Some(Brush::Solid(bg)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        if let Some(bar) = accent_bar {
            shapes.push(Shape::Rect {
                x: table_rect.x,
                y: ry,
                w: 3.0,
                h: row_h,
                fill: Some(Brush::Solid(bar)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(table_rect.x, ry + row_h),
            to: Point::new(table_rect.x + table_rect.w, ry + row_h),
            color: c.border.mul_alpha(0.45),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + 18.0;
        let time_str = fmt_unix_hms(conn.first_seen_unix_ms);
        let proc_str = match conn.service_name.as_deref().filter(|s| !s.is_empty()) {
            Some(svc) => format!("{} ({}) · {}", conn.process_name, conn.key.pid, svc),
            None => format!("{} ({})", conn.process_name, conn.key.pid),
        };
        let dom_str = conn
            .domain
            .as_deref()
            .filter(|d| !d.is_empty())
            .unwrap_or("—")
            .to_string();
        let port_str = if conn.key.remote_port > 0 {
            conn.key.remote_port.to_string()
        } else {
            "—".to_string()
        };
        let bytes_str = format!(
            "{} / {}",
            fmt_bytes_short(conn.bytes_sent),
            fmt_bytes_short(conn.bytes_recv)
        );
        let reason_or_signer = {
            let r = conn.reasons_text_lang(lang);
            if !r.is_empty() {
                r
            } else if !conn.signer.is_empty() {
                conn.signer.clone()
            } else {
                t(lang, StrKey::DetailNone).to_string()
            }
        };

        let values = [
            time_str,
            String::new(), // verdict pill drawn specially
            conn.direction.to_string(),
            conn.key.proto.to_string(),
            proc_str,
            conn.key.remote_addr.to_string(),
            dom_str,
            port_str,
            bytes_str,
            reason_or_signer,
        ];

        let mut tx = table_rect.x + 10.0;
        for (i, ((_, col_w), val)) in cols.iter().zip(values.iter()).enumerate() {
            if i == 1 {
                push_verdict_pill(shapes, tx, ry + 5.0, conn.verdict, conn.is_new_destination, &c);
            } else {
                let max_ch = ((*col_w - 8.0) / 5.9).max(4.0) as usize;
                let text_col = if i == 0 || (i == 6 && val == "—") || i == 9 {
                    c.muted
                } else {
                    fg
                };
                shapes.push(Shape::Text {
                    pos: Point::new(tx, base_y),
                    text: truncate_text(val, max_ch),
                    size: 10.5,
                    weight: FontWeight::Normal,
                    color: text_col,
                    align: TextAlign::Left,
                });
            }
            tx += *col_w;
        }
    }

    shapes.push(Shape::PopClip);
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::model::ConnectionKey;
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    fn mk_conn(
        proc_name: &str,
        dir: Direction,
        verdict: Verdict,
        is_new: bool,
        closed: bool,
        domain: Option<&str>,
        port: u16,
        score: u8,
        reasons: Vec<(&str, i32)>,
    ) -> ConnectionDto {
        ConnectionDto {
            key: ConnectionKey {
                pid: 4200,
                proto: Proto::Tcp,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                local_port: 51234,
                remote_addr: IpAddr::V4(if verdict == Verdict::Local {
                    Ipv4Addr::LOCALHOST
                } else {
                    Ipv4Addr::new(203, 0, 113, 77)
                }),
                remote_port: port,
            },
            process_name: proc_name.to_string(),
            process_path: Some(format!(r"C:\Temp\{proc_name}")),
            parent_name: Some("cmd.exe".to_string()),
            service_name: None,
            signer: if verdict == Verdict::Suspicious {
                String::new()
            } else {
                "Vendor Inc.".to_string()
            },
            domain: domain.map(str::to_string),
            direction: dir,
            source: ConnSource::Etw,
            bytes_sent: 12_700,
            bytes_recv: 220,
            packets_sent: 10,
            packets_recv: 2,
            first_seen_unix_ms: 1_797_231_731_000,
            first_seen_ms: 1000,
            last_seen_ms: 6000,
            closed,
            is_new_destination: is_new,
            verdict,
            score,
            reasons: reasons
                .into_iter()
                .map(|(r, w)| (Reason::custom(r), w))
                .collect(),
        }
    }

    #[test]
    fn filtering_respects_verdict_direction_history_loopback_and_search() {
        let conns = vec![
            mk_conn(
                "updater_x.exe",
                Direction::Outbound,
                Verdict::Suspicious,
                false,
                false,
                None,
                4444,
                87,
                vec![("Unsigned binary", 40), ("Suspicious port 4444", 30)],
            ),
            mk_conn(
                "svchost.exe",
                Direction::Inbound,
                Verdict::Suspicious,
                false,
                true,
                None,
                445,
                72,
                vec![("Inbound SMB", 50)],
            ),
            mk_conn(
                "Code.exe",
                Direction::Outbound,
                Verdict::App,
                true,
                false,
                Some("marketplace.example.org"),
                443,
                12,
                vec![("First contact", 12)],
            ),
            mk_conn(
                "postgres.exe",
                Direction::Outbound,
                Verdict::Local,
                false,
                false,
                None,
                5432,
                0,
                vec![],
            ),
            mk_conn(
                "firefox.exe",
                Direction::Outbound,
                Verdict::App,
                false,
                false,
                Some("www.example.com"),
                443,
                0,
                vec![],
            ),
        ];

        // Live mode + hide loopback: excludes closed svchost (idx 1) and local postgres (idx 3)
        let counts_live = count_verdicts(&conns, false, true);
        assert_eq!(counts_live, [3, 1, 0, 1, 1, 0]);

        // History mode + show loopback: includes all 5
        let counts_all = count_verdicts(&conns, true, false);
        assert_eq!(counts_all, [5, 2, 0, 1, 1, 0]);

        // Filter by New destination
        let f_new = ConnectionsFilterState {
            verdict: VerdictFilter::New,
            history_mode: true,
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_new), vec![2]);

        // Filter by Inbound + history
        let f_in = ConnectionsFilterState {
            direction: DirectionFilter::Inbound,
            history_mode: true,
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_in), vec![1]);

        // Search by port or domain (case-insensitive)
        let f_q = ConnectionsFilterState {
            history_mode: true,
            query: "MARKETPLACE".to_string(),
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_q), vec![2]);

        let f_port = ConnectionsFilterState {
            history_mode: true,
            query: "4444".to_string(),
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_port), vec![0]);
    }

    #[test]
    fn detail_panel_layout_has_340px_width_and_all_hit_targets() {
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Connections,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                status: StatusBarData::default(),
                hover: None,
            },
            (1440.0, 900.0),
        );
        let sel = mk_conn(
            "updater_x.exe",
            Direction::Outbound,
            Verdict::Suspicious,
            false,
            false,
            None,
            4444,
            87,
            vec![
                ("Unsigned binary in temp folder", 40),
                ("Suspicious port 4444", 30),
                ("Raw IP, no DNS lookup", 17),
            ],
        );
        let filter = ConnectionsFilterState::default();
        let layout = layout_connections_tab(
            &ConnectionsLayoutInput {
                filter: &filter,
                counts: [76, 2, 2, 3, 42, 27],
                total_filtered_rows: 76,
                selected: Some(&sel),
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                hover: None,
                detail_scroll: 0.0,
                draw_search_text: true,
            },
            frame.content_rect,
            frame.eye_rect,
            (1440.0, 900.0),
        );
        assert!(all_shapes_finite(&layout.shapes));
        assert!((layout.detail_panel_rect.w - 340.0).abs() < 0.5);
        assert!(layout.search_rect.w > 120.0);
        assert!(layout.listview_rect.w > 800.0);

        // Every toolbar control & detail action button must hit-test cleanly at its center.
        for &(hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_connections(&layout, rect.center()), Some(hit));
        }

        let details = format_connection_details(&sel);
        assert!(details.contains("updater_x.exe"));
        assert!(details.contains("203.0.113.77:4444"));
        assert!(details.contains("Unsigned binary in temp folder (+40)"));
        assert!(details.contains("Parent: cmd.exe"));
    }
}
