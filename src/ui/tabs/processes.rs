//! Processes tab (V3): pure sorting, filtering, identity header, 60-min traffic chart,
//! destinations table, and listening ports table matching `#v-procs` in `design/mockup/index.html`.

use std::collections::HashMap;

use crate::config::LanguageSetting;
use crate::model::Verdict;
use crate::processes::{DestinationSummary, ListeningPortInfo, ProcessSummary};
use crate::stats::ProcessByteSnapshot;
use crate::strings::{StrKey, t, tf1, tf3};
use crate::ui::anim::{
    AnimBank, HOVER_DOMAIN_PROCS, HOVER_DOMAIN_PROCS_ROW, SEG_PROCS_SORT, hover_id, lerp_color,
};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::layout::proc_traffic::{
    ProcTrafficData, ProcTrafficHover, layout_proc_traffic_with_options,
};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
    multiply_shapes_alpha, remap_shapes_for_light_theme, translate_shapes,
};
use crate::ui::tabs::{
    BadgeTag, TagTone, approx_text_w, derive_process_tags_lang, fmt_bytes_short, fmt_unix_hms,
    push_button_anim, push_scrollbar, push_search_box_frame, push_section_header,
    push_segmented_control_anim, push_tag_pill, push_verdict_pill, truncate_text,
};

/// Sort mode for the left process list (`Risk / Traffic / Name`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ProcessSort {
    #[default]
    Risk,
    Traffic,
    Name,
}

/// Interactive hit targets inside the Processes tab.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ProcessesHit {
    Sort(ProcessSort),
    SelectProcess(String),
    TrustProcess,
    OpenLocation,
}

/// Persistent UI state for the Processes tab.
#[derive(Debug, Clone, Default)]
pub struct ProcessesTabState {
    pub query: String,
    pub sort: ProcessSort,
    pub selected_name: Option<String>,
    pub list_scroll: f32,
    pub dest_scroll: f32,
    pub listen_scroll: f32,
}

/// Inputs to [`layout_processes_tab`].
pub struct ProcessesLayoutInput<'a> {
    pub processes: &'a [ProcessSummary],
    pub process_bytes: &'a HashMap<String, ProcessByteSnapshot>,
    pub state: &'a ProcessesTabState,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub lang: LanguageSetting,
    pub hover: Option<Point>,
    /// When `true` (offscreen PNG export), draws the search box placeholder/query text.
    pub draw_search_text: bool,
}

/// Output of [`layout_processes_tab`].
#[derive(Debug, Clone)]
pub struct ProcessesLayout {
    pub shapes: Vec<Shape>,
    pub search_rect: Rect,
    pub list_panel_rect: Rect,
    pub dest_panel_rect: Rect,
    pub listen_panel_rect: Rect,
    pub chart_rect: Rect,
    pub hit_targets: Vec<(ProcessesHit, Rect)>,
    pub hovered: Option<ProcessesHit>,
    pub chart_hover_minute: Option<usize>,
    pub list_max_scroll: f32,
    pub dest_max_scroll: f32,
    pub listen_max_scroll: f32,
    pub effective_selected: Option<String>,
}

/// Verdict severity ranking matching mockup (`SUS > UNUSUAL > NEW > APP > WIN > LOCAL`).
pub fn process_risk_rank(p: &ProcessSummary) -> u8 {
    match p.worst_verdict {
        Verdict::Suspicious => 5,
        Verdict::Unusual => 4,
        Verdict::App if p.has_new_destination => 3,
        Verdict::App => 2,
        Verdict::WindowsCommon => 1,
        Verdict::Local => 0,
    }
}

/// Filter `processes` by case-insensitive substring on name/path/signer and sort by `sort`.
pub fn filter_and_sort_processes<'a>(
    processes: &'a [ProcessSummary],
    query: &str,
    sort: ProcessSort,
) -> Vec<&'a ProcessSummary> {
    let q = query.trim().to_ascii_lowercase();
    let mut list: Vec<&ProcessSummary> = processes
        .iter()
        .filter(|p| {
            if q.is_empty() {
                return true;
            }
            p.name.to_ascii_lowercase().contains(&q)
                || p.path
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || p.signer.to_ascii_lowercase().contains(&q)
        })
        .collect();

    list.sort_by(|a, b| {
        let a_traffic = a.bytes_sent.saturating_add(a.bytes_recv);
        let b_traffic = b.bytes_sent.saturating_add(b.bytes_recv);
        match sort {
            ProcessSort::Risk => process_risk_rank(b)
                .cmp(&process_risk_rank(a))
                .then_with(|| b.max_score.cmp(&a.max_score))
                .then_with(|| b_traffic.cmp(&a_traffic))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())),
            ProcessSort::Traffic => b_traffic
                .cmp(&a_traffic)
                .then_with(|| b.total_connections.cmp(&a.total_connections))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())),
            ProcessSort::Name => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| b_traffic.cmp(&a_traffic)),
        }
    });
    list
}

/// Deterministic 32-bit FNV-1a hash (case-insensitive) for stable process row hover IDs.
fn fnv1a_lower(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in s.bytes() {
        h ^= b.to_ascii_lowercase() as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Map a [`ProcessesHit`] to a stable hover animation ID in [`AnimBank`].
pub fn procs_hit_hover_id(hit: &ProcessesHit) -> u64 {
    match hit {
        ProcessesHit::Sort(ProcessSort::Risk) => hover_id(HOVER_DOMAIN_PROCS, 1),
        ProcessesHit::Sort(ProcessSort::Traffic) => hover_id(HOVER_DOMAIN_PROCS, 2),
        ProcessesHit::Sort(ProcessSort::Name) => hover_id(HOVER_DOMAIN_PROCS, 3),
        ProcessesHit::TrustProcess => hover_id(HOVER_DOMAIN_PROCS, 10),
        ProcessesHit::OpenLocation => hover_id(HOVER_DOMAIN_PROCS, 11),
        ProcessesHit::SelectProcess(name) => hover_id(HOVER_DOMAIN_PROCS_ROW, fnv1a_lower(name)),
    }
}

#[inline]
fn procs_hover_t(anim: Option<&AnimBank>, hit: &ProcessesHit, fallback_hov: bool) -> f32 {
    match anim {
        Some(a) => a.hover_t(procs_hit_hover_id(hit), fallback_hov),
        None => if fallback_hov { 1.0 } else { 0.0 },
    }
}

/// Lay out the full Processes tab matching `#v-procs` in `design/mockup/index.html`.
pub fn layout_processes_tab(
    input: &ProcessesLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> ProcessesLayout {
    layout_processes_tab_animated(input, content_rect, eye_rect, window_size, None)
}

/// Animated variant of [`layout_processes_tab`] driving eased hover highlights, sliding sort
/// segmented pill, and right-side detail fade-in from `anim`.
pub fn layout_processes_tab_animated(
    input: &ProcessesLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    anim: Option<&AnimBank>,
) -> ProcessesLayout {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return ProcessesLayout {
            shapes: Vec::new(),
            search_rect: zero,
            list_panel_rect: zero,
            dest_panel_rect: zero,
            listen_panel_rect: zero,
            chart_rect: zero,
            hit_targets: Vec::new(),
            hovered: None,
            chart_hover_minute: None,
            list_max_scroll: 0.0,
            dest_max_scroll: 0.0,
            listen_max_scroll: 0.0,
            effective_selected: None,
        };
    }
    let c = frame_colors(input.dark_theme);
    let gap = 14.0;
    let left_w = if content_rect.w >= 1040.0 {
        380.0
    } else {
        (content_rect.w * 0.35).clamp(260.0, 380.0)
    };
    let right_x = content_rect.x + left_w + gap;
    let right_w = (content_rect.w - left_w - gap).max(200.0);

    let list_panel_rect = Rect::new(content_rect.x, content_rect.y, left_w, content_rect.h);

    let head_h = 114.0;
    let chart_h = 190.0_f32.min((content_rect.h - head_h - gap * 2.0) * 0.42).max(120.0);
    let bottom_y = content_rect.y + head_h + gap + chart_h + gap;
    let bottom_h = (content_rect.y + content_rect.h - bottom_y).max(100.0);

    let head_panel = Rect::new(right_x, content_rect.y, right_w, head_h);
    let chart_panel = Rect::new(right_x, content_rect.y + head_h + gap, right_w, chart_h);

    // Bottom split: `grid-template-columns: 1.4fr 1fr; gap: 14px`
    let dest_w = ((right_w - gap) * (1.4 / 2.4)).max(120.0);
    let listen_w = (right_w - gap - dest_w).max(100.0);
    let dest_panel_rect = Rect::new(right_x, bottom_y, dest_w, bottom_h);
    let listen_panel_rect = Rect::new(right_x + dest_w + gap, bottom_y, listen_w, bottom_h);

    let filtered = filter_and_sort_processes(input.processes, &input.state.query, input.state.sort);
    let selected_proc = input
        .state
        .selected_name
        .as_deref()
        .and_then(|name| {
            filtered
                .iter()
                .copied()
                .find(|p| p.name.eq_ignore_ascii_case(name))
                .or_else(|| {
                    input
                        .processes
                        .iter()
                        .find(|p| p.name.eq_ignore_ascii_case(name))
                })
        })
        .or_else(|| filtered.first().copied());
    let effective_selected = selected_proc.map(|p| p.name.clone());

    let mut shapes = Vec::with_capacity(280);
    let mut hit_targets: Vec<(ProcessesHit, Rect)> = Vec::with_capacity(48);

    // Glass backgrounds for all 5 panels.
    for panel in [
        list_panel_rect,
        head_panel,
        chart_panel,
        dest_panel_rect,
        listen_panel_rect,
    ] {
        push_glass_panel(
            &mut shapes,
            panel,
            14.0,
            eye_rect,
            window_size,
            input.dark_theme,
            input.effects,
        );
    }

    let lang = input.lang;

    // ------------------------------------------------------------------------
    // 1. Left panel: filter box + sort segmented control + process table
    // ------------------------------------------------------------------------
    let (search_rect, list_max_scroll) = push_left_process_list(
        &mut shapes,
        &mut hit_targets,
        list_panel_rect,
        &filtered,
        input.processes,
        effective_selected.as_deref(),
        input.state,
        input.hover,
        anim,
        input.draw_search_text,
        input.dark_theme,
        lang,
        &c,
    );

    let detail_content_start = shapes.len();

    // ------------------------------------------------------------------------
    // 2. Right top: Identity header
    // ------------------------------------------------------------------------
    push_identity_header(
        &mut shapes,
        &mut hit_targets,
        head_panel,
        selected_proc,
        input.hover,
        anim,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 3. Right middle: Traffic · last 60 min (`layout::proc_traffic`)
    // ------------------------------------------------------------------------
    let (chart_rect, chart_hover_minute) = push_traffic_chart_panel(
        &mut shapes,
        chart_panel,
        selected_proc,
        input.process_bytes,
        input.hover,
        input.dark_theme,
        input.effects,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 4. Right bottom-left: Destinations table
    // ------------------------------------------------------------------------
    let dest_max_scroll = push_destinations_table(
        &mut shapes,
        dest_panel_rect,
        selected_proc.map(|p| p.destination_details.as_slice()).unwrap_or(&[]),
        input.state.dest_scroll,
        input.dark_theme,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 5. Right bottom-right: Listening ports table
    // ------------------------------------------------------------------------
    let is_unsigned = selected_proc.is_some_and(|p| {
        p.signer.is_empty() || p.signer == "-" || p.signer.eq_ignore_ascii_case("unsigned")
    });
    let listen_max_scroll = push_listening_table(
        &mut shapes,
        listen_panel_rect,
        selected_proc.map(|p| p.listening_ports.as_slice()).unwrap_or(&[]),
        is_unsigned,
        input.state.listen_scroll,
        input.dark_theme,
        lang,
        &c,
    );

    if let Some(a) = anim {
        let fade = a.detail_fade();
        if fade < 0.999 {
            multiply_shapes_alpha(&mut shapes[detail_content_start..], fade);
        }
    }

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| {
            hit_targets
                .iter()
                .find(|(_, r)| r.contains(pt))
                .map(|(h, _)| h.clone())
        });

    ProcessesLayout {
        shapes,
        search_rect,
        list_panel_rect,
        dest_panel_rect,
        listen_panel_rect,
        chart_rect,
        hit_targets,
        hovered,
        chart_hover_minute,
        list_max_scroll,
        dest_max_scroll,
        listen_max_scroll,
        effective_selected,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_left_process_list(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(ProcessesHit, Rect)>,
    panel: Rect,
    filtered: &[&ProcessSummary],
    all_processes: &[ProcessSummary],
    selected_name: Option<&str>,
    state: &ProcessesTabState,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    draw_search_text: bool,
    dark_theme: bool,
    lang: LanguageSetting,
    c: &FrameColors,
) -> (Rect, f32) {
    let pad = 14.0;
    let toolbar_y = panel.y + pad;
    let toolbar_h = 32.0;

    let sort_labels = [
        t(lang, StrKey::SortRisk),
        t(lang, StrKey::SortTraffic),
        t(lang, StrKey::SortName),
    ];
    let sort_widths = [
        (approx_text_w(sort_labels[0], 11.0) + 14.0).max(40.0),
        (approx_text_w(sort_labels[1], 11.0) + 14.0).max(48.0),
        (approx_text_w(sort_labels[2], 11.0) + 14.0).max(44.0),
    ];
    let sort_w = sort_widths.iter().sum::<f32>() + 6.0;
    let sort_outer = Rect::new(panel.x + panel.w - pad - sort_w, toolbar_y, sort_w, toolbar_h);
    let search_rect = Rect::new(
        panel.x + pad,
        toolbar_y,
        (sort_outer.x - 8.0 - (panel.x + pad)).max(60.0),
        toolbar_h,
    );

    push_search_box_frame(
        shapes,
        search_rect,
        &state.query,
        t(lang, StrKey::SearchProcessesPlaceholder),
        draw_search_text,
        dark_theme,
        c,
    );

    let sort_active = match state.sort {
        ProcessSort::Risk => 0,
        ProcessSort::Traffic => 1,
        ProcessSort::Name => 2,
    };
    let sort_hits = [
        ProcessesHit::Sort(ProcessSort::Risk),
        ProcessesHit::Sort(ProcessSort::Traffic),
        ProcessesHit::Sort(ProcessSort::Name),
    ];
    let mut seg_hovered = None;
    let mut sx = sort_outer.x + 3.0;
    for (i, &sw) in sort_widths.iter().enumerate() {
        let sr = Rect::new(sx, sort_outer.y + 3.0, sw, toolbar_h - 6.0);
        if hover.is_some_and(|pt| sr.contains(pt)) {
            seg_hovered = Some(i);
        }
        hit_targets.push((sort_hits[i].clone(), sr));
        sx += sw;
    }
    let seg_ht = seg_hovered.map_or(0.0, |i| procs_hover_t(anim, &sort_hits[i], true));
    let sort_pos = anim.map_or(sort_active as f32, |a| a.segment_pos(SEG_PROCS_SORT, sort_active));
    push_segmented_control_anim(
        shapes,
        sort_outer,
        &sort_labels,
        &sort_widths,
        sort_active,
        sort_pos,
        seg_hovered,
        seg_ht,
        c,
    );

    // Table below toolbar
    let table_top = toolbar_y + toolbar_h + 10.0;
    let table_rect = Rect::new(
        panel.x + 2.0,
        table_top,
        (panel.w - 4.0).max(40.0),
        (panel.y + panel.h - table_top - 4.0).max(40.0),
    );
    let header_h = 28.0;
    let row_h = 31.0;

    shapes.push(Shape::PushClipRoundRect {
        rect: table_rect,
        radius: 10.0,
    });

    // Header bar
    shapes.push(Shape::Rect {
        x: table_rect.x,
        y: table_rect.y,
        w: table_rect.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(22, 30, 40, 0.96)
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

    let col_proc_x = table_rect.x + 12.0;
    let bar_max_w = if table_rect.w >= 340.0 { 84.0_f32 } else { 58.0_f32 };
    let col_verdict_x = table_rect.x + table_rect.w - 72.0;
    let col_traffic_x = col_verdict_x - (bar_max_w + 16.0);
    let col_conns_x = col_traffic_x - 42.0;

    for (x, title) in [
        (col_proc_x, t(lang, StrKey::ColProcess).to_string()),
        (col_conns_x, t(lang, StrKey::ColConns).to_string()),
        (col_traffic_x, t(lang, StrKey::ColTraffic).to_string()),
        (col_verdict_x, t(lang, StrKey::ColVerdict).to_uppercase()),
    ] {
        shapes.push(Shape::Text {
            pos: Point::new(x, table_rect.y + 18.0),
            text: title,
            size: 9.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    let body_top = table_rect.y + header_h;
    let body_h = (table_rect.h - header_h).max(20.0);
    let max_traffic = all_processes
        .iter()
        .map(|p| p.bytes_sent.saturating_add(p.bytes_recv))
        .max()
        .unwrap_or(1)
        .max(1);

    let scroll = state.list_scroll.max(0.0);
    let total_content_h = filtered.len() as f32 * row_h;
    let max_scroll = (total_content_h - body_h).max(0.0);
    let scroll = scroll.min(max_scroll);

    // Clip rows strictly under the sticky header.
    let rows_clip = Rect::new(table_rect.x, body_top, table_rect.w, body_h);
    shapes.push(Shape::PushClipRoundRect {
        rect: rows_clip,
        radius: 0.0,
    });

    let max_name_chars = ((col_conns_x - col_proc_x - 8.0) / 6.2).max(8.0) as usize;

    for (idx, proc) in filtered.iter().enumerate() {
        let ry = body_top + idx as f32 * row_h - scroll;
        if ry + row_h < body_top || ry > body_top + body_h {
            continue;
        }
        let row_rect = Rect::new(table_rect.x, ry, table_rect.w, row_h);
        let is_sel = selected_name.is_some_and(|n| n.eq_ignore_ascii_case(&proc.name));
        let is_hov = hover.is_some_and(|pt| rows_clip.contains(pt) && row_rect.contains(pt));

        let (mut bg, accent) = match proc.worst_verdict {
            Verdict::Suspicious => (
                Some(Color::rgba8(255, 77, 61, if dark_theme { 0.07 } else { 0.11 })),
                Some(c.red),
            ),
            Verdict::Unusual => (
                Some(Color::rgba8(255, 181, 71, if dark_theme { 0.05 } else { 0.11 })),
                Some(c.amber),
            ),
            Verdict::App if proc.has_new_destination => (None, Some(c.blue)),
            _ => (None, None),
        };
        let row_hit = ProcessesHit::SelectProcess(proc.name.clone());
        let row_ht = procs_hover_t(anim, &row_hit, is_hov);
        if is_sel {
            bg = Some(c.blue.with_alpha(if dark_theme { 0.11 } else { 0.15 }));
        } else if row_ht > 0.01 {
            let hov_col = Color::rgba8(255, 255, 255, if dark_theme { 0.04 } else { 0.28 });
            let rest = bg.unwrap_or(hov_col.with_alpha(0.0));
            bg = Some(lerp_color(rest, hov_col, row_ht));
        }

        if let Some(col) = bg {
            shapes.push(Shape::Rect {
                x: row_rect.x,
                y: row_rect.y,
                w: row_rect.w,
                h: row_rect.h,
                fill: Some(Brush::Solid(col)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        if let Some(bar) = accent {
            shapes.push(Shape::Rect {
                x: row_rect.x,
                y: row_rect.y,
                w: 3.0,
                h: row_rect.h,
                fill: Some(Brush::Solid(bar)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(row_rect.x, ry + row_h),
            to: Point::new(row_rect.x + row_rect.w, ry + row_h),
            color: c.border.mul_alpha(0.45),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + 19.5;
        let text_col = match proc.worst_verdict {
            Verdict::WindowsCommon => c.muted,
            Verdict::Local => c.muted.mul_alpha(0.75),
            _ => c.text,
        };
        shapes.push(Shape::Text {
            pos: Point::new(col_proc_x, base_y),
            text: truncate_text(&proc.name, max_name_chars),
            size: 11.0,
            weight: if is_sel {
                FontWeight::SemiBold
            } else {
                FontWeight::Normal
            },
            color: text_col,
            align: TextAlign::Left,
        });

        shapes.push(Shape::Text {
            pos: Point::new(col_conns_x, base_y),
            text: proc.total_connections.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: text_col,
            align: TextAlign::Left,
        });

        // Glowing blue traffic bar (matches mockup lines 571)
        let traffic = proc.bytes_sent.saturating_add(proc.bytes_recv);
        let fill_w = ((traffic as f64 / max_traffic as f64) as f32 * bar_max_w).clamp(3.0, bar_max_w);
        let track_y = ry + row_h * 0.5 - 2.0;
        shapes.push(Shape::RoundRect {
            x: col_traffic_x,
            y: track_y,
            w: bar_max_w,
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
        shapes.push(Shape::RoundRect {
            x: col_traffic_x,
            y: track_y,
            w: fill_w,
            h: 4.0,
            radius: 2.0,
            fill: Some(Brush::Solid(c.blue)),
            stroke: None,
            blend: BlendMode::Normal,
        });

        push_verdict_pill(
            shapes,
            col_verdict_x,
            ry + 6.5,
            proc.worst_verdict,
            proc.has_new_destination,
            c,
        );

        let vis_top = ry.max(body_top);
        let vis_bot = (ry + row_h).min(body_top + body_h);
        if vis_bot > vis_top {
            hit_targets.push((
                ProcessesHit::SelectProcess(proc.name.clone()),
                Rect::new(row_rect.x, vis_top, row_rect.w, vis_bot - vis_top),
            ));
        }
    }

    if filtered.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(table_rect.x + table_rect.w * 0.5, body_top + 40.0),
            text: t(lang, StrKey::NoMatchingProcesses).to_string(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Center,
        });
    }

    if max_scroll > 0.5 && body_h > 20.0 {
        let track = Rect::new(
            table_rect.x + table_rect.w - 7.0,
            body_top + 4.0,
            5.0,
            (body_h - 8.0).max(8.0),
        );
        push_scrollbar(shapes, track, scroll, max_scroll, body_h, dark_theme);
    }

    shapes.push(Shape::PopClip);
    shapes.push(Shape::PopClip);

    (search_rect, max_scroll)
}

#[allow(clippy::too_many_arguments)]
fn push_identity_header(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(ProcessesHit, Rect)>,
    panel: Rect,
    selected: Option<&ProcessSummary>,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    lang: LanguageSetting,
    c: &FrameColors,
) {
    shapes.push(Shape::PushClipRoundRect {
        rect: panel,
        radius: 14.0,
    });

    let Some(proc) = selected else {
        shapes.push(Shape::Text {
            pos: Point::new(panel.x + panel.w * 0.5, panel.y + panel.h * 0.5 + 4.0),
            text: t(lang, StrKey::SelectProcessHint).to_string(),
            size: 12.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Center,
        });
        shapes.push(Shape::PopClip);
        return;
    };

    let pad_x = 18.0;
    let icon_size = 48.0;
    let icon_x = panel.x + pad_x;
    let icon_y = panel.y + (panel.h - icon_size) * 0.5;

    // 48×48 rounded icon badge with uppercase initial
    shapes.push(Shape::RoundRect {
        x: icon_x,
        y: icon_y,
        w: icon_size,
        h: icon_size,
        radius: 12.0,
        fill: Some(Brush::Solid(c.glass_hi)),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });
    let initial = proc
        .name
        .chars()
        .next()
        .map(|ch| ch.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string());
    shapes.push(Shape::Text {
        pos: Point::new(icon_x + icon_size * 0.5, icon_y + icon_size * 0.5 + 7.5),
        text: initial,
        size: 20.0,
        weight: FontWeight::SemiBold,
        color: c.blue,
        align: TextAlign::Center,
    });

    // Right action buttons: `Trust` (primary) and `Open location`
    let has_path = proc.path.as_deref().is_some_and(|p| !p.is_empty());
    let btn_h = 28.0;
    let btn_y = panel.y + (panel.h - btn_h) * 0.5;
    let open_lbl = t(lang, StrKey::BtnOpenLocation);
    let trust_lbl = t(lang, StrKey::BtnTrust);
    let open_w = (approx_text_w(open_lbl, 11.0) + 22.0).max(104.0);
    let trust_w = (approx_text_w(trust_lbl, 11.0) + 22.0).max(64.0);
    let open_rect = Rect::new(panel.x + panel.w - pad_x - open_w, btn_y, open_w, btn_h);
    let trust_rect = Rect::new(open_rect.x - 8.0 - trust_w, btn_y, trust_w, btn_h);

    let trust_hov = has_path && hover.is_some_and(|pt| trust_rect.contains(pt));
    let open_hov = has_path && hover.is_some_and(|pt| open_rect.contains(pt));
    let trust_ht = if has_path {
        procs_hover_t(anim, &ProcessesHit::TrustProcess, trust_hov)
    } else {
        0.0
    };
    let open_ht = if has_path {
        procs_hover_t(anim, &ProcessesHit::OpenLocation, open_hov)
    } else {
        0.0
    };
    push_button_anim(shapes, trust_rect, trust_lbl, true, trust_ht, !has_path, c);
    push_button_anim(shapes, open_rect, open_lbl, false, open_ht, !has_path, c);
    if has_path {
        hit_targets.push((ProcessesHit::TrustProcess, trust_rect));
        hit_targets.push((ProcessesHit::OpenLocation, open_rect));
    }

    // Middle text block
    let text_x = icon_x + icon_size + 14.0;
    let text_max_w = (trust_rect.x - 14.0 - text_x).max(120.0);

    // Name + verdict badge pill
    let max_name_ch = ((text_max_w - 76.0) / 9.2).max(10.0) as usize;
    let name_disp = truncate_text(&proc.name, max_name_ch);
    let name_y = panel.y + 34.0;
    shapes.push(Shape::Text {
        pos: Point::new(text_x, name_y),
        text: name_disp.clone(),
        size: 17.0,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Left,
    });
    let pill_x = text_x + approx_text_w(&name_disp, 17.0) + 12.0;
    push_verdict_pill(
        shapes,
        pill_x,
        name_y - 14.0,
        proc.worst_verdict,
        proc.has_new_destination,
        c,
    );

    // Full path
    let path_str = proc
        .path
        .as_deref()
        .filter(|p| !p.is_empty())
        .unwrap_or(t(lang, StrKey::PathUnavailable));
    let max_path_ch = (text_max_w / 6.0).max(16.0) as usize;
    shapes.push(Shape::Text {
        pos: Point::new(text_x, panel.y + 54.0),
        text: truncate_text(path_str, max_path_ch),
        size: 11.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    // Tags row: unsigned/LOLBin/new/system + PID + parent + signer
    let mut tags = derive_process_tags_lang(
        &proc.name,
        proc.path.as_deref(),
        &proc.signer,
        proc.has_new_destination,
        false,
        lang,
    );
    let pid_text = if proc.pids.len() > 1 {
        tf1(lang, StrKey::FlowInstances, proc.pids.len())
    } else {
        format!("PID {}", proc.pids.first().copied().unwrap_or(0))
    };
    tags.push(BadgeTag::new(pid_text, TagTone::Muted));
    if let Some(parent) = proc.parent_name.as_deref().filter(|s| !s.is_empty()) {
        tags.push(BadgeTag::new(
            tf1(lang, StrKey::ParentTag, parent),
            TagTone::Muted,
        ));
    }
    let has_signer = !proc.signer.is_empty() && proc.signer != "-";
    tags.push(BadgeTag::new(
        if has_signer {
            proc.signer.clone()
        } else {
            t(lang, StrKey::NoSignature).to_string()
        },
        if has_signer {
            TagTone::Muted
        } else {
            TagTone::Red
        },
    ));

    let tag_y = panel.y + 70.0;
    let mut tx = text_x;
    let limit_x = text_x + text_max_w;
    for tag in &tags {
        let est_w = approx_text_w(&tag.text, 10.0) + 14.0;
        if tx + est_w > limit_x && tx > text_x {
            break;
        }
        let w = push_tag_pill(shapes, tx, tag_y, tag, c);
        tx += w + 5.0;
    }

    shapes.push(Shape::PopClip);
}

#[allow(clippy::too_many_arguments)]
fn push_traffic_chart_panel(
    shapes: &mut Vec<Shape>,
    panel: Rect,
    selected: Option<&ProcessSummary>,
    process_bytes: &HashMap<String, ProcessByteSnapshot>,
    hover: Option<Point>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    c: &FrameColors,
) -> (Rect, Option<usize>) {
    let pad_x = 18.0;
    let hdr = t(lang, StrKey::TrafficLast60Min);
    push_section_header(shapes, panel.x + pad_x, panel.y + 24.0, hdr, c);

    // Inline legend: `━ received   ━ sent`
    let legend_x = panel.x + pad_x + approx_text_w(hdr, 10.0).max(130.0) + 22.0;
    let legend_y = panel.y + 20.5;
    shapes.push(Shape::Line {
        from: Point::new(legend_x, legend_y),
        to: Point::new(legend_x + 10.0, legend_y),
        color: c.blue,
        width: 2.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });
    let recv_lbl = t(lang, StrKey::LegendReceived);
    shapes.push(Shape::Text {
        pos: Point::new(legend_x + 14.0, panel.y + 24.0),
        text: recv_lbl.to_string(),
        size: 10.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    let sent_x = legend_x + 24.0 + approx_text_w(recv_lbl, 10.5).max(46.0);
    shapes.push(Shape::Line {
        from: Point::new(sent_x, legend_y),
        to: Point::new(sent_x + 10.0, legend_y),
        color: Color::rgb8(255, 178, 122),
        width: 2.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(sent_x + 14.0, panel.y + 24.0),
        text: t(lang, StrKey::LegendSent).to_string(),
        size: 10.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });

    let chart_rect = Rect::new(
        panel.x + 12.0,
        panel.y + 34.0,
        (panel.w - 24.0).max(40.0),
        (panel.h - 42.0).max(40.0),
    );

    let data = selected
        .and_then(|p| {
            let key = p.name.to_ascii_lowercase();
            process_bytes
                .get(&key)
                .or_else(|| process_bytes.get(&p.name))
                .map(|snap| ProcTrafficData::from_snapshot(&p.name, snap))
        })
        .unwrap_or_default();

    let local_hover = hover.and_then(|pt| {
        if chart_rect.contains(pt) {
            Some(Point::new(pt.x - chart_rect.x, pt.y - chart_rect.y))
        } else {
            None
        }
    });

    let mut chart_layout = layout_proc_traffic_with_options(
        &data,
        (chart_rect.w, chart_rect.h),
        local_hover,
        effects,
        lang,
    );
    if let Some(info) = &chart_layout.hovered {
        push_traffic_tooltip(
            &mut chart_layout.shapes,
            info,
            (chart_rect.w, chart_rect.h),
            lang,
        );
    }
    if !dark_theme {
        remap_shapes_for_light_theme(&mut chart_layout.shapes);
    }
    translate_shapes(&mut chart_layout.shapes, chart_rect.x, chart_rect.y);
    shapes.extend(chart_layout.shapes);

    let hovered_min = chart_layout.hovered.map(|h| h.minute_index);
    (chart_rect, hovered_min)
}

fn push_traffic_tooltip(
    shapes: &mut Vec<Shape>,
    info: &ProcTrafficHover,
    size: (f32, f32),
    lang: LanguageSetting,
) {
    let label = tf3(
        lang,
        StrKey::TooltipRecvSent,
        info.minutes_ago,
        fmt_bytes_short(info.recv_bytes),
        fmt_bytes_short(info.sent_bytes),
    );
    let tw = (approx_text_w(&label, 10.5) + 18.0).clamp(150.0, 260.0);
    let th = 24.0;
    let tx = if info.cursor_x + 12.0 + tw <= size.0 - 4.0 {
        info.cursor_x + 12.0
    } else {
        (info.cursor_x - tw - 12.0).max(4.0)
    };
    let ty = 6.0;
    shapes.push(Shape::RoundRect {
        x: tx,
        y: ty,
        w: tw,
        h: th,
        radius: 6.0,
        fill: Some(Brush::Solid(Color::rgba8(14, 20, 28, 0.94))),
        stroke: Some(Stroke::solid(Color::rgba8(160, 190, 220, 0.24), 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(tx + 9.0, ty + 15.5),
        text: label,
        size: 10.5,
        weight: FontWeight::Normal,
        color: Color::rgb8(223, 232, 241),
        align: TextAlign::Left,
    });
}

fn push_destinations_table(
    shapes: &mut Vec<Shape>,
    panel: Rect,
    dests: &[DestinationSummary],
    scroll_y: f32,
    dark_theme: bool,
    lang: LanguageSetting,
    c: &FrameColors,
) -> f32 {
    shapes.push(Shape::PushClipRoundRect {
        rect: panel,
        radius: 14.0,
    });
    push_section_header(shapes, panel.x + 16.0, panel.y + 24.0, t(lang, StrKey::DestinationsHeading), c);

    let table_y = panel.y + 34.0;
    let header_h = 26.0;
    let row_h = 28.0;

    shapes.push(Shape::Rect {
        x: panel.x,
        y: table_y,
        w: panel.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(22, 30, 40, 0.94)
        } else {
            Color::rgba8(236, 242, 248, 0.95)
        })),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Line {
        from: Point::new(panel.x, table_y + header_h),
        to: Point::new(panel.x + panel.w, table_y + header_h),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let c0 = panel.x + 16.0;
    let c3 = panel.x + panel.w - 64.0;
    let c2 = c3 - 80.0;
    let c1 = c2 - 52.0;

    for (x, title) in [
        (c0, t(lang, StrKey::ColDestination)),
        (c1, t(lang, StrKey::ColConns)),
        (c2, t(lang, StrKey::ColBytes)),
        (c3, t(lang, StrKey::ColLast)),
    ] {
        shapes.push(Shape::Text {
            pos: Point::new(x, table_y + 17.0),
            text: title.to_string(),
            size: 9.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    let body_top = table_y + header_h;
    let body_h = (panel.y + panel.h - body_top).max(20.0);
    let max_scroll = (dests.len() as f32 * row_h - body_h).max(0.0);
    let scroll = if scroll_y.is_finite() {
        scroll_y.clamp(0.0, max_scroll)
    } else {
        0.0
    };

    shapes.push(Shape::PushClipRoundRect {
        rect: Rect::new(panel.x, body_top, panel.w, body_h),
        radius: 0.0,
    });

    let max_dest_ch = ((c1 - c0 - 10.0) / 6.0).max(10.0) as usize;

    for (idx, d) in dests.iter().enumerate() {
        let ry = body_top + idx as f32 * row_h - scroll;
        if ry + row_h < body_top || ry > body_top + body_h {
            continue;
        }
        let (bg, accent) = match d.worst_verdict {
            Verdict::Suspicious => (
                Some(Color::rgba8(255, 77, 61, if dark_theme { 0.07 } else { 0.11 })),
                Some(c.red),
            ),
            Verdict::Unusual => (
                Some(Color::rgba8(255, 181, 71, if dark_theme { 0.05 } else { 0.11 })),
                Some(c.amber),
            ),
            _ if d.is_new => (None, Some(c.blue)),
            _ => (None, None),
        };
        if let Some(col) = bg {
            shapes.push(Shape::Rect {
                x: panel.x,
                y: ry,
                w: panel.w,
                h: row_h,
                fill: Some(Brush::Solid(col)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        if let Some(bar) = accent {
            shapes.push(Shape::Rect {
                x: panel.x,
                y: ry,
                w: 3.0,
                h: row_h,
                fill: Some(Brush::Solid(bar)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(panel.x, ry + row_h),
            to: Point::new(panel.x + panel.w, ry + row_h),
            color: c.border.mul_alpha(0.45),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + 18.0;
        let total_b = d.bytes_sent.saturating_add(d.bytes_recv);
        shapes.push(Shape::Text {
            pos: Point::new(c0, base_y),
            text: truncate_text(&d.label, max_dest_ch),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.text,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(c1, base_y),
            text: d.count.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.text,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(c2, base_y),
            text: fmt_bytes_short(total_b),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.text,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(c3, base_y),
            text: fmt_unix_hms(d.last_seen_unix_ms),
            size: 10.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    if dests.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(panel.x + 16.0, body_top + 24.0),
            text: t(lang, StrKey::NoRemoteDestinations).to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    if max_scroll > 0.5 && body_h > 20.0 {
        let track = Rect::new(
            panel.x + panel.w - 8.0,
            body_top + 4.0,
            5.0,
            (body_h - 8.0).max(8.0),
        );
        push_scrollbar(shapes, track, scroll, max_scroll, body_h, dark_theme);
    }

    shapes.push(Shape::PopClip);
    shapes.push(Shape::PopClip);
    max_scroll
}

#[allow(clippy::too_many_arguments)]
fn push_listening_table(
    shapes: &mut Vec<Shape>,
    panel: Rect,
    ports: &[ListeningPortInfo],
    process_unsigned: bool,
    scroll_y: f32,
    dark_theme: bool,
    lang: LanguageSetting,
    c: &FrameColors,
) -> f32 {
    shapes.push(Shape::PushClipRoundRect {
        rect: panel,
        radius: 14.0,
    });
    push_section_header(shapes, panel.x + 16.0, panel.y + 24.0, t(lang, StrKey::ListeningPortsHeading), c);

    let table_y = panel.y + 34.0;
    let header_h = 26.0;
    let row_h = 28.0;

    shapes.push(Shape::Rect {
        x: panel.x,
        y: table_y,
        w: panel.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(22, 30, 40, 0.94)
        } else {
            Color::rgba8(236, 242, 248, 0.95)
        })),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Line {
        from: Point::new(panel.x, table_y + header_h),
        to: Point::new(panel.x + panel.w, table_y + header_h),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let c0 = panel.x + 16.0;
    let c2 = panel.x + panel.w - 106.0;
    let c1 = c2 - 44.0;

    for (x, title) in [
        (c0, t(lang, StrKey::DetailLocal).to_uppercase()),
        (c1, t(lang, StrKey::ColProto).to_uppercase()),
        (c2, t(lang, StrKey::ColOpenTo).to_string()),
    ] {
        shapes.push(Shape::Text {
            pos: Point::new(x, table_y + 17.0),
            text: title,
            size: 9.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    let body_top = table_y + header_h;
    let body_h = (panel.y + panel.h - body_top).max(20.0);
    let max_scroll = (ports.len() as f32 * row_h - body_h).max(0.0);
    let scroll = if scroll_y.is_finite() {
        scroll_y.clamp(0.0, max_scroll)
    } else {
        0.0
    };

    shapes.push(Shape::PushClipRoundRect {
        rect: Rect::new(panel.x, body_top, panel.w, body_h),
        radius: 0.0,
    });

    let max_local_ch = ((c1 - c0 - 8.0) / 6.0).max(10.0) as usize;

    for (idx, lp) in ports.iter().enumerate() {
        let ry = body_top + idx as f32 * row_h - scroll;
        if ry + row_h < body_top || ry > body_top + body_h {
            continue;
        }
        let risky_open = lp.all_interfaces && process_unsigned;
        if risky_open {
            shapes.push(Shape::Rect {
                x: panel.x,
                y: ry,
                w: panel.w,
                h: row_h,
                fill: Some(Brush::Solid(Color::rgba8(
                    255,
                    77,
                    61,
                    if dark_theme { 0.08 } else { 0.12 },
                ))),
                stroke: None,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Rect {
                x: panel.x,
                y: ry,
                w: 3.0,
                h: row_h,
                fill: Some(Brush::Solid(c.red)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(panel.x, ry + row_h),
            to: Point::new(panel.x + panel.w, ry + row_h),
            color: c.border.mul_alpha(0.45),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + 18.0;
        let local_str = match lp.local_addr {
            std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", lp.port),
            std::net::IpAddr::V4(v4) => format!("{v4}:{}", lp.port),
        };
        shapes.push(Shape::Text {
            pos: Point::new(c0, base_y),
            text: truncate_text(&local_str, max_local_ch),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.text,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(c1, base_y),
            text: lp.proto.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.text,
            align: TextAlign::Left,
        });
        let (open_text, open_col) = if lp.all_interfaces {
            (t(lang, StrKey::OpenAllInterfaces), c.amber)
        } else {
            (t(lang, StrKey::OpenLocalhostOnly), c.muted)
        };
        shapes.push(Shape::Text {
            pos: Point::new(c2, base_y),
            text: open_text.to_string(),
            size: 11.0,
            weight: if lp.all_interfaces {
                FontWeight::SemiBold
            } else {
                FontWeight::Normal
            },
            color: open_col,
            align: TextAlign::Left,
        });
    }

    if ports.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(panel.x + 16.0, body_top + 24.0),
            text: t(lang, StrKey::NotListening).to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    if max_scroll > 0.5 && body_h > 20.0 {
        let track = Rect::new(
            panel.x + panel.w - 8.0,
            body_top + 4.0,
            5.0,
            (body_h - 8.0).max(8.0),
        );
        push_scrollbar(shapes, track, scroll, max_scroll, body_h, dark_theme);
    }

    shapes.push(Shape::PopClip);
    shapes.push(Shape::PopClip);
    max_scroll
}

/// Pure hit-test against a computed [`ProcessesLayout`].
pub fn hit_test_processes(layout: &ProcessesLayout, point: Point) -> Option<ProcessesHit> {
    if !point.is_finite() {
        return None;
    }
    layout
        .hit_targets
        .iter()
        .find(|(_, r)| r.contains(point))
        .map(|(h, _)| h.clone())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::model::Proto;
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    fn sample_procs() -> Vec<ProcessSummary> {
        vec![
            ProcessSummary {
                name: "updater_x.exe".into(),
                path: Some(r"C:\Users\user\AppData\Local\Temp\updater_x.exe".into()),
                parent_name: Some("cmd.exe".into()),
                signer: String::new(),
                pids: vec![9120],
                active_connections: 1,
                total_connections: 2,
                bytes_sent: 12_700,
                bytes_recv: 220,
                worst_verdict: Verdict::Suspicious,
                max_score: 87,
                has_new_destination: false,
                destinations: vec!["203.0.113.77:4444".into()],
                destination_details: vec![DestinationSummary {
                    label: "203.0.113.77:4444".into(),
                    count: 1,
                    bytes_sent: 12_700,
                    bytes_recv: 220,
                    worst_verdict: Verdict::Suspicious,
                    is_new: false,
                    last_seen_unix_ms: 1_797_231_731_000,
                }],
                listening_ports: vec![ListeningPortInfo {
                    proto: Proto::Tcp,
                    local_addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    port: 51800,
                    all_interfaces: true,
                }],
            },
            ProcessSummary {
                name: "firefox.exe".into(),
                path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe".into()),
                parent_name: Some("explorer.exe".into()),
                signer: "Mozilla Corporation".into(),
                pids: vec![5120],
                active_connections: 31,
                total_connections: 31,
                bytes_sent: 500_000,
                bytes_recv: 12_000_000,
                worst_verdict: Verdict::App,
                max_score: 0,
                has_new_destination: false,
                destinations: vec!["www.example.com:443".into()],
                destination_details: vec![],
                listening_ports: vec![],
            },
            ProcessSummary {
                name: "Code.exe".into(),
                path: Some(r"C:\Users\user\AppData\Local\Programs\VSCode\Code.exe".into()),
                parent_name: Some("explorer.exe".into()),
                signer: "Microsoft Corporation".into(),
                pids: vec![3920],
                active_connections: 4,
                total_connections: 4,
                bytes_sent: 80_000,
                bytes_recv: 300_000,
                worst_verdict: Verdict::App,
                max_score: 12,
                has_new_destination: true,
                destinations: vec![],
                destination_details: vec![],
                listening_ports: vec![ListeningPortInfo {
                    proto: Proto::Tcp,
                    local_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    port: 52110,
                    all_interfaces: false,
                }],
            },
        ]
    }

    #[test]
    fn sort_and_filter_processes_work_for_risk_traffic_and_name() {
        let procs = sample_procs();

        let by_risk = filter_and_sort_processes(&procs, "", ProcessSort::Risk);
        assert_eq!(
            by_risk.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            vec!["updater_x.exe", "Code.exe", "firefox.exe"]
        );

        let by_traffic = filter_and_sort_processes(&procs, "", ProcessSort::Traffic);
        assert_eq!(
            by_traffic.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            vec!["firefox.exe", "Code.exe", "updater_x.exe"]
        );

        let by_name = filter_and_sort_processes(&procs, "", ProcessSort::Name);
        assert_eq!(
            by_name.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
            vec!["Code.exe", "firefox.exe", "updater_x.exe"]
        );

        let filtered = filter_and_sort_processes(&procs, "mozilla", ProcessSort::Risk);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "firefox.exe");
    }

    #[test]
    fn layout_processes_emits_finite_shapes_and_hit_tests_cleanly() {
        let procs = sample_procs();
        let mut bytes_map = HashMap::new();
        bytes_map.insert(
            "updater_x.exe".into(),
            ProcessByteSnapshot {
                minutes: vec![(10_000, 20_000); 60],
                total_sent: 600_000,
                total_recv: 1_200_000,
            },
        );
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Processes,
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
        let state = ProcessesTabState::default();
        let layout = layout_processes_tab(
            &ProcessesLayoutInput {
                processes: &procs,
                process_bytes: &bytes_map,
                state: &state,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                hover: None,
                draw_search_text: true,
            },
            frame.content_rect,
            frame.eye_rect,
            (1440.0, 900.0),
        );

        assert!(all_shapes_finite(&layout.shapes));
        assert_eq!(layout.effective_selected.as_deref(), Some("updater_x.exe"));
        assert!((layout.list_panel_rect.w - 380.0).abs() < 0.5);
        for (hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_processes(&layout, rect.center()), Some(hit.clone()));
        }
    }
}
