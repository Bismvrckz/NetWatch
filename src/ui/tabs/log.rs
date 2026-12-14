//! Log tab (V4): type chips, Today/7d/30d range, search, grouped list, detail + raw JSONL,
//! "Show in Connections", and CSV/JSONL export matching `#v-log` in `design/mockup/index.html`.
//!
//! Pure Rust layout, grouping, filtering, and CSV formula-injection neutralization so all logic
//! is thoroughly unit-testable without admin privileges or a GUI.

use chrono::{DateTime, Local, NaiveDate};

use crate::config::LanguageSetting;
use crate::logger::{LogEntry, LogEventType, MAX_LOG_RESULTS};
use crate::strings::{StrKey, t, tf1, tf2};
use crate::ui::anim::{
    AnimBank, HOVER_DOMAIN_LOG, HOVER_DOMAIN_LOG_ROW, SEG_LOG_RANGE, hover_id,
};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
    multiply_shapes_alpha,
};
use crate::ui::tabs::{
    approx_text_w, push_button_anim, push_chip_anim, push_kv_row, push_scrollbar,
    push_search_box_frame, push_section_header, push_segmented_control_anim, truncate_text,
};

/// Log time-range selector (`Today / 7 days / 30 days`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum LogRange {
    #[default]
    Today,
    Days7,
    Days30,
}

impl LogRange {
    pub const fn days(self) -> u32 {
        match self {
            LogRange::Today => 1,
            LogRange::Days7 => 7,
            LogRange::Days30 => 30,
        }
    }
}

/// The 4 user-facing log filter chips matching `#v-log` in `design/mockup/index.html`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogTypeChip {
    Alert,
    NewDestination,
    TrustChange,
    Capture,
}

impl LogTypeChip {
    pub const ALL: [LogTypeChip; 4] = [
        LogTypeChip::Alert,
        LogTypeChip::NewDestination,
        LogTypeChip::TrustChange,
        LogTypeChip::Capture,
    ];

    pub const fn label(self) -> &'static str {
        self.label_lang(LanguageSetting::En)
    }

    pub const fn label_lang(self, lang: LanguageSetting) -> &'static str {
        match self {
            LogTypeChip::Alert => t(lang, StrKey::LogChipAlerts),
            LogTypeChip::NewDestination => t(lang, StrKey::LogChipNewDest),
            LogTypeChip::TrustChange => t(lang, StrKey::LogChipTrust),
            LogTypeChip::Capture => t(lang, StrKey::LogChipCapture),
        }
    }

    pub const fn event_type(self) -> LogEventType {
        match self {
            LogTypeChip::Alert => LogEventType::Alert,
            LogTypeChip::NewDestination => LogEventType::NewDestination,
            LogTypeChip::TrustChange => LogEventType::TrustChange,
            LogTypeChip::Capture => LogEventType::Capture,
        }
    }

    pub fn from_event_type(et: LogEventType) -> Option<Self> {
        match et {
            LogEventType::Alert => Some(LogTypeChip::Alert),
            LogEventType::NewDestination => Some(LogTypeChip::NewDestination),
            LogEventType::TrustChange => Some(LogTypeChip::TrustChange),
            LogEventType::Capture => Some(LogTypeChip::Capture),
            LogEventType::Connection => None,
        }
    }
}

/// Interactive targets inside the Log tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogHit {
    ToggleType(LogTypeChip),
    Range(LogRange),
    ExportCsv,
    ExportJsonl,
    SelectRow(usize),
    ShowInConnections,
    CopyJson,
}

/// Persistent UI state for the Log tab.
#[derive(Debug, Clone)]
pub struct LogTabState {
    pub entries: Vec<LogEntry>,
    pub truncated: bool,
    pub loaded: bool,
    /// Enabled flags matching `LogTypeChip::ALL` (`[Alert, NewDestination, TrustChange, Capture]`).
    pub enabled_types: [bool; 4],
    pub range: LogRange,
    pub query: String,
    pub selected_idx: Option<usize>,
    pub list_scroll: f32,
    pub detail_scroll: f32,
}

impl Default for LogTabState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            truncated: false,
            loaded: false,
            enabled_types: [true, true, true, true],
            range: LogRange::Today,
            query: String::new(),
            selected_idx: Some(0),
            list_scroll: 0.0,
            detail_scroll: 0.0,
        }
    }
}

impl LogTabState {
    pub fn is_type_enabled(&self, chip: LogTypeChip) -> bool {
        let idx = LogTypeChip::ALL
            .iter()
            .position(|&c| c == chip)
            .unwrap_or(0);
        self.enabled_types[idx]
    }

    pub fn toggle_type(&mut self, chip: LogTypeChip) {
        if let Some(idx) = LogTypeChip::ALL.iter().position(|&c| c == chip) {
            self.enabled_types[idx] = !self.enabled_types[idx];
        }
    }

    /// Return the `LogEventType` filter vector to send in `UiToCore::ReadLog`.
    /// Always requests all 4 Log-tab event types so type chip counts remain accurate locally.
    pub fn core_request_types() -> Vec<LogEventType> {
        vec![
            LogEventType::Alert,
            LogEventType::NewDestination,
            LogEventType::TrustChange,
            LogEventType::Capture,
        ]
    }
}

/// Inputs to [`layout_log_tab`].
pub struct LogLayoutInput<'a> {
    pub state: &'a LogTabState,
    pub retention_days: u64,
    pub today: NaiveDate,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub lang: LanguageSetting,
    pub hover: Option<Point>,
    pub draw_search_text: bool,
}

/// Output of [`layout_log_tab`].
#[derive(Debug, Clone)]
pub struct LogLayout {
    pub shapes: Vec<Shape>,
    pub search_rect: Rect,
    pub list_panel_rect: Rect,
    pub detail_panel_rect: Rect,
    pub hit_targets: Vec<(LogHit, Rect)>,
    pub hovered: Option<LogHit>,
    pub list_max_scroll: f32,
    pub detail_max_scroll: f32,
    /// Indices into `state.entries` matching current type chips + search query.
    pub visible_indices: Vec<usize>,
    /// Index into `state.entries` currently shown in the detail panel.
    pub effective_selected: Option<usize>,
}

/// A display row in the grouped log list (either a day header or a clickable log entry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupedLogItem {
    DayHeader(String),
    Entry { entry_idx: usize },
}

/// Count loaded log entries per chip `[Alerts, New destinations, Trust changes, Capture health]`.
pub fn count_log_types(entries: &[LogEntry]) -> [usize; 4] {
    let mut counts = [0usize; 4];
    for e in entries {
        match e.entry_type {
            LogEventType::Alert => counts[0] += 1,
            LogEventType::NewDestination => counts[1] += 1,
            LogEventType::TrustChange => counts[2] += 1,
            LogEventType::Capture => counts[3] += 1,
            LogEventType::Connection => {}
        }
    }
    counts
}

/// Filter `entries` locally by enabled type chips and case-insensitive substring query.
pub fn filter_log_indices(
    entries: &[LogEntry],
    enabled_types: [bool; 4],
    query: &str,
) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    let mut out = Vec::with_capacity(entries.len());
    for (idx, e) in entries.iter().enumerate() {
        let Some(chip) = LogTypeChip::from_event_type(e.entry_type) else {
            continue;
        };
        let chip_idx = LogTypeChip::ALL.iter().position(|&c| c == chip).unwrap_or(0);
        if !enabled_types[chip_idx] {
            continue;
        }
        if !q.is_empty() && !log_entry_matches_query(e, &q) {
            continue;
        }
        out.push(idx);
    }
    out
}

fn log_entry_matches_query(e: &LogEntry, q_lower: &str) -> bool {
    let summary = format_log_summary(e).to_ascii_lowercase();
    if summary.contains(q_lower) {
        return true;
    }
    let fields = [
        e.event.as_str(),
        e.verdict.as_deref().unwrap_or(""),
        e.process.as_deref().unwrap_or(""),
        e.remote.as_deref().unwrap_or(""),
        e.domain.as_deref().unwrap_or(""),
        e.signer.as_deref().unwrap_or(""),
        e.message.as_deref().unwrap_or(""),
    ];
    fields.iter().any(|f| f.to_ascii_lowercase().contains(q_lower))
        || e.reasons
            .iter()
            .any(|r| r.to_ascii_lowercase().contains(q_lower))
}

/// Parse the date portion (`YYYY-MM-DD`) from an RFC 3339 timestamp string.
pub fn parse_entry_date(ts: &str) -> Option<NaiveDate> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return Some(dt.with_timezone(&Local).date_naive());
    }
    ts.get(..10)
        .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
}

/// Extract `HH:MM:SS` from an RFC 3339 timestamp string.
pub fn format_entry_hms(ts: &str) -> String {
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return dt.with_timezone(&Local).format("%H:%M:%S").to_string();
    }
    if ts.len() >= 19 && ts.as_bytes().get(10) == Some(&b'T') {
        return ts[11..19].to_string();
    }
    ts.to_string()
}

/// Format day group header (`Today`, `Yesterday`, or `YYYY-MM-DD`).
pub fn day_group_label(entry_date: Option<NaiveDate>, today: NaiveDate) -> String {
    day_group_label_lang(entry_date, today, LanguageSetting::En)
}

/// Localized variant of [`day_group_label`].
pub fn day_group_label_lang(
    entry_date: Option<NaiveDate>,
    today: NaiveDate,
    lang: LanguageSetting,
) -> String {
    let Some(d) = entry_date else {
        return t(lang, StrKey::DayUnknown).to_string();
    };
    let diff = (today - d).num_days();
    if diff == 0 {
        t(lang, StrKey::DayToday).to_string()
    } else if diff == 1 {
        t(lang, StrKey::DayYesterday).to_string()
    } else {
        d.format("%Y-%m-%d").to_string()
    }
}

/// Group filtered entry indices under `Today` / `Yesterday` / `YYYY-MM-DD` headers.
pub fn group_log_entries_by_day(
    entries: &[LogEntry],
    indices: &[usize],
    today: NaiveDate,
) -> Vec<GroupedLogItem> {
    group_log_entries_by_day_lang(entries, indices, today, LanguageSetting::En)
}

/// Localized variant of [`group_log_entries_by_day`].
pub fn group_log_entries_by_day_lang(
    entries: &[LogEntry],
    indices: &[usize],
    today: NaiveDate,
    lang: LanguageSetting,
) -> Vec<GroupedLogItem> {
    let mut out = Vec::with_capacity(indices.len() + 4);
    let mut current_day = String::new();
    for &idx in indices {
        let Some(e) = entries.get(idx) else {
            continue;
        };
        let label = day_group_label_lang(parse_entry_date(&e.ts), today, lang);
        if label != current_day {
            current_day = label.clone();
            out.push(GroupedLogItem::DayHeader(label));
        }
        out.push(GroupedLogItem::Entry { entry_idx: idx });
    }
    out
}

/// Return the short colored row tag (`SUS`, `UNUSUAL`, `NEW`, `TRUST`, `CAPTURE`) and summary text.
pub fn format_log_row_parts(e: &LogEntry) -> (&'static str, String) {
    format_log_row_parts_lang(e, LanguageSetting::En)
}

/// Localized variant of [`format_log_row_parts`].
pub fn format_log_row_parts_lang(e: &LogEntry, lang: LanguageSetting) -> (&'static str, String) {
    let tag = match e.entry_type {
        LogEventType::Alert => match e.verdict.as_deref() {
            Some("UNUSUAL") => "UNUSUAL",
            _ => "SUS",
        },
        LogEventType::NewDestination => "NEW",
        LogEventType::TrustChange => "TRUST",
        LogEventType::Capture => "CAPTURE",
        LogEventType::Connection => "CONN",
    };
    (tag, format_log_summary_lang(e, lang))
}

/// Build a concise single-line description for a log entry matching mockup rows.
pub fn format_log_summary(e: &LogEntry) -> String {
    format_log_summary_lang(e, LanguageSetting::En)
}

/// Localized variant of [`format_log_summary`].
pub fn format_log_summary_lang(e: &LogEntry, lang: LanguageSetting) -> String {
    if let Some(msg) = e.message.as_deref().filter(|m| !m.is_empty()) {
        return msg.to_string();
    }
    let proc_name = e.process.as_deref().unwrap_or(t(lang, StrKey::UnknownProcess));
    let target = e
        .domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .or(e.remote.as_deref())
        .unwrap_or("?");
    match e.entry_type {
        LogEventType::NewDestination => tf2(lang, StrKey::LogFirstContactFmt, proc_name, target),
        LogEventType::Alert => {
            if e.direction.as_deref() == Some("IN") {
                let svc_part = e
                    .service
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default();
                let target_proc = format!("{proc_name}{svc_part}");
                tf2(lang, StrKey::LogInboundFmt, target, target_proc)
            } else {
                let proto_suffix = e
                    .proto
                    .as_deref()
                    .filter(|p| *p != "TCP")
                    .map(|p| format!(" {p}"))
                    .unwrap_or_default();
                format!("{proc_name} → {target}{proto_suffix}")
            }
        }
        _ => format!("{proc_name} · {}", e.event),
    }
}

/// Escape a single CSV cell per RFC 4180 **and** neutralize spreadsheet formula injection
/// (OWASP: cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'`).
pub fn escape_csv_cell(raw: &str) -> String {
    let first = raw.chars().next();
    let needs_formula_guard = matches!(first, Some('=' | '+' | '-' | '@' | '\t' | '\r'));
    let safe = if needs_formula_guard {
        format!("'{raw}")
    } else {
        raw.to_string()
    };

    if safe.contains(',') || safe.contains('"') || safe.contains('\n') || safe.contains('\r') {
        let escaped = safe.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        safe
    }
}

/// Export `entries` to RFC 4180 CSV with formula-injection protection on every cell.
pub fn export_logs_to_csv(entries: &[&LogEntry]) -> String {
    let mut out = String::from(
        "timestamp,type,event,verdict,score,direction,proto,pid,process,remote,domain,signer,reasons,message\n",
    );
    for e in entries {
        let entry_type = match e.entry_type {
            LogEventType::Connection => "connection",
            LogEventType::Alert => "alert",
            LogEventType::NewDestination => "new_destination",
            LogEventType::TrustChange => "trust_change",
            LogEventType::Capture => "capture",
        };
        let score_s = e.score.map(|s| s.to_string()).unwrap_or_default();
        let pid_s = e.pid.map(|p| p.to_string()).unwrap_or_default();
        let reasons_s = e.reasons.join("; ");
        let cells = [
            e.ts.as_str(),
            entry_type,
            e.event.as_str(),
            e.verdict.as_deref().unwrap_or(""),
            score_s.as_str(),
            e.direction.as_deref().unwrap_or(""),
            e.proto.as_deref().unwrap_or(""),
            pid_s.as_str(),
            e.process.as_deref().unwrap_or(""),
            e.remote.as_deref().unwrap_or(""),
            e.domain.as_deref().unwrap_or(""),
            e.signer.as_deref().unwrap_or(""),
            reasons_s.as_str(),
            e.message.as_deref().unwrap_or(""),
        ];
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&escape_csv_cell(cell));
        }
        out.push('\n');
    }
    out
}

/// Export `entries` to newline-delimited JSONL (one compact JSON record per line).
pub fn export_logs_to_jsonl(entries: &[&LogEntry]) -> String {
    let mut out = String::with_capacity(entries.len() * 160);
    for e in entries {
        if let Ok(line) = serde_json::to_string(e) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Map a [`LogHit`] to a stable hover animation ID in [`AnimBank`].
pub fn log_hit_hover_id(hit: LogHit) -> u64 {
    match hit {
        LogHit::ToggleType(LogTypeChip::Alert) => hover_id(HOVER_DOMAIN_LOG, 1),
        LogHit::ToggleType(LogTypeChip::NewDestination) => hover_id(HOVER_DOMAIN_LOG, 2),
        LogHit::ToggleType(LogTypeChip::TrustChange) => hover_id(HOVER_DOMAIN_LOG, 3),
        LogHit::ToggleType(LogTypeChip::Capture) => hover_id(HOVER_DOMAIN_LOG, 4),
        LogHit::Range(LogRange::Today) => hover_id(HOVER_DOMAIN_LOG, 10),
        LogHit::Range(LogRange::Days7) => hover_id(HOVER_DOMAIN_LOG, 11),
        LogHit::Range(LogRange::Days30) => hover_id(HOVER_DOMAIN_LOG, 12),
        LogHit::ExportCsv => hover_id(HOVER_DOMAIN_LOG, 20),
        LogHit::ExportJsonl => hover_id(HOVER_DOMAIN_LOG, 21),
        LogHit::ShowInConnections => hover_id(HOVER_DOMAIN_LOG, 22),
        LogHit::CopyJson => hover_id(HOVER_DOMAIN_LOG, 23),
        LogHit::SelectRow(idx) => hover_id(HOVER_DOMAIN_LOG_ROW, idx as u32),
    }
}

#[inline]
fn log_hover_t(anim: Option<&AnimBank>, hit: LogHit, fallback_hov: bool) -> f32 {
    match anim {
        Some(a) => a.hover_t(log_hit_hover_id(hit), fallback_hov),
        None => if fallback_hov { 1.0 } else { 0.0 },
    }
}

/// Lay out the full Log tab matching `#v-log` in `design/mockup/index.html`.
pub fn layout_log_tab(
    input: &LogLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> LogLayout {
    layout_log_tab_animated(input, content_rect, eye_rect, window_size, None)
}

/// Animated variant of [`layout_log_tab`] driving eased hover highlights, sliding range control,
/// and detail-panel fade-in from `anim`.
pub fn layout_log_tab_animated(
    input: &LogLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    anim: Option<&AnimBank>,
) -> LogLayout {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return LogLayout {
            shapes: Vec::new(),
            search_rect: zero,
            list_panel_rect: zero,
            detail_panel_rect: zero,
            hit_targets: Vec::new(),
            hovered: None,
            list_max_scroll: 0.0,
            detail_max_scroll: 0.0,
            visible_indices: Vec::new(),
            effective_selected: None,
        };
    }
    let c = frame_colors(input.dark_theme);
    let toolbar_h = 32.0;
    let toolbar_gap = 12.0;
    let split_gap = 14.0;

    let counts = count_log_types(&input.state.entries);
    let visible_indices = filter_log_indices(
        &input.state.entries,
        input.state.enabled_types,
        &input.state.query,
    );
    let effective_selected = input
        .state
        .selected_idx
        .filter(|idx| visible_indices.contains(idx))
        .or_else(|| visible_indices.first().copied());

    let mut shapes = Vec::with_capacity(220);
    let mut hit_targets: Vec<(LogHit, Rect)> = Vec::with_capacity(64);

    // ------------------------------------------------------------------------
    // 1. Toolbar: type chips | Today/7d/30d | Search | Export CSV | Export JSONL
    //    Wraps Search + Export buttons onto a second row on narrow windows so nothing overlaps.
    // ------------------------------------------------------------------------
    let lang = input.lang;
    let ty = content_rect.y;
    let mut x = content_rect.x;

    let mut chip_specs = Vec::with_capacity(4);
    for (idx, &chip) in LogTypeChip::ALL.iter().enumerate() {
        let label = chip.label_lang(lang);
        let cnt_str = counts[idx].to_string();
        let w = (approx_text_w(label, 11.0) + approx_text_w(&cnt_str, 11.0) + 40.0)
            .clamp(78.0, 175.0);
        let r = Rect::new(x, ty, w, toolbar_h);
        chip_specs.push((chip, idx, r));
        hit_targets.push((LogHit::ToggleType(chip), r));
        x += w + 6.0;
    }

    x += 4.0;
    let range_labels = [
        t(lang, StrKey::RangeToday),
        t(lang, StrKey::Range7Days),
        t(lang, StrKey::Range30Days),
    ];
    let range_widths = [
        (approx_text_w(range_labels[0], 11.0) + 16.0).max(50.0),
        (approx_text_w(range_labels[1], 11.0) + 16.0).max(52.0),
        (approx_text_w(range_labels[2], 11.0) + 16.0).max(58.0),
    ];
    let range_outer = Rect::new(x, ty, range_widths.iter().sum::<f32>() + 6.0, toolbar_h);
    let range_opts = [LogRange::Today, LogRange::Days7, LogRange::Days30];
    let mut rx = range_outer.x + 3.0;
    let mut range_hovered = None;
    for (i, (&rng, &rw)) in range_opts.iter().zip(range_widths.iter()).enumerate() {
        let sr = Rect::new(rx, ty + 3.0, rw, toolbar_h - 6.0);
        if input.hover.is_some_and(|pt| sr.contains(pt)) {
            range_hovered = Some(i);
        }
        hit_targets.push((LogHit::Range(rng), sr));
        rx += rw;
    }
    x += range_outer.w + 8.0;

    // Right-anchored export buttons
    let csv_lbl = t(lang, StrKey::BtnExportCsv);
    let jsonl_lbl = t(lang, StrKey::BtnExportJsonl);
    let jsonl_w = (approx_text_w(jsonl_lbl, 11.0) + 22.0).max(94.0);
    let csv_w = (approx_text_w(csv_lbl, 11.0) + 22.0).max(84.0);
    let right_edge = content_rect.x + content_rect.w;
    let single_row_search_w = (right_edge - jsonl_w - 8.0 - csv_w) - 8.0 - x;
    let wrap_toolbar = single_row_search_w < 130.0;
    let (search_rect, csv_rect, jsonl_rect, total_toolbar_h) = if wrap_toolbar {
        let row2_y = ty + toolbar_h + 8.0;
        let jr = Rect::new(right_edge - jsonl_w, row2_y, jsonl_w, toolbar_h);
        let cr = Rect::new(jr.x - 8.0 - csv_w, row2_y, csv_w, toolbar_h);
        let sw = (cr.x - 8.0 - content_rect.x).max(70.0);
        (
            Rect::new(content_rect.x, row2_y, sw, toolbar_h),
            cr,
            jr,
            toolbar_h * 2.0 + 8.0,
        )
    } else {
        let jr = Rect::new(right_edge - jsonl_w, ty, jsonl_w, toolbar_h);
        let cr = Rect::new(jr.x - 8.0 - csv_w, ty, csv_w, toolbar_h);
        let sw = single_row_search_w.max(70.0);
        (Rect::new(x, ty, sw, toolbar_h), cr, jr, toolbar_h)
    };
    hit_targets.push((LogHit::ExportCsv, csv_rect));
    hit_targets.push((LogHit::ExportJsonl, jsonl_rect));

    // 400 DIP right detail panel matching `grid-template-columns: 1fr 400px; gap: 14px`.
    let detail_w = if content_rect.w >= 1020.0 {
        400.0
    } else {
        (content_rect.w * 0.38).clamp(260.0, 400.0)
    };
    let list_w = (content_rect.w - detail_w - split_gap).max(200.0);
    let main_y = content_rect.y + total_toolbar_h + toolbar_gap;
    let main_h = (content_rect.h - total_toolbar_h - toolbar_gap).max(100.0);

    let list_panel_rect = Rect::new(content_rect.x, main_y, list_w, main_h);
    let detail_panel_rect = Rect::new(content_rect.x + list_w + split_gap, main_y, detail_w, main_h);

    let hovered_toolbar = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    for (chip, idx, r) in chip_specs {
        let dot_col = chip_color(chip, &c);
        let hit = LogHit::ToggleType(chip);
        let ht = log_hover_t(anim, hit, hovered_toolbar == Some(hit));
        push_chip_anim(
            &mut shapes,
            r,
            chip.label_lang(lang),
            Some(dot_col),
            Some((counts[idx], c.text)),
            input.state.enabled_types[idx],
            ht,
            &c,
        );
    }

    let range_active = match input.state.range {
        LogRange::Today => 0,
        LogRange::Days7 => 1,
        LogRange::Days30 => 2,
    };
    let range_ht = range_hovered.map_or(0.0, |i| log_hover_t(anim, LogHit::Range(range_opts[i]), true));
    let range_pos = anim.map_or(range_active as f32, |a| a.segment_pos(SEG_LOG_RANGE, range_active));
    push_segmented_control_anim(
        &mut shapes,
        range_outer,
        &range_labels,
        &range_widths,
        range_active,
        range_pos,
        range_hovered,
        range_ht,
        &c,
    );

    push_search_box_frame(
        &mut shapes,
        search_rect,
        &input.state.query,
        t(lang, StrKey::SearchLogPlaceholder),
        input.draw_search_text,
        input.dark_theme,
        &c,
    );

    let export_disabled = visible_indices.is_empty();
    let csv_ht = if export_disabled {
        0.0
    } else {
        log_hover_t(anim, LogHit::ExportCsv, hovered_toolbar == Some(LogHit::ExportCsv))
    };
    let jsonl_ht = if export_disabled {
        0.0
    } else {
        log_hover_t(
            anim,
            LogHit::ExportJsonl,
            hovered_toolbar == Some(LogHit::ExportJsonl),
        )
    };
    push_button_anim(
        &mut shapes,
        csv_rect,
        csv_lbl,
        false,
        csv_ht,
        export_disabled,
        &c,
    );
    push_button_anim(
        &mut shapes,
        jsonl_rect,
        jsonl_lbl,
        false,
        jsonl_ht,
        export_disabled,
        &c,
    );

    // ------------------------------------------------------------------------
    // 2. Frosted glass panels (left grouped list + right 400 px detail panel)
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        list_panel_rect,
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
    // 3. Left grouped log list
    // ------------------------------------------------------------------------
    let list_max_scroll = push_grouped_log_list(
        &mut shapes,
        &mut hit_targets,
        list_panel_rect,
        &input.state.entries,
        &visible_indices,
        effective_selected,
        input.state.truncated,
        input.today,
        input.state.list_scroll,
        input.hover,
        anim,
        input.dark_theme,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 4. Right detail panel (400 px) with pretty JSONL
    // ------------------------------------------------------------------------
    let selected_entry = effective_selected.and_then(|idx| input.state.entries.get(idx));
    let detail_max_scroll = push_log_detail_panel(
        &mut shapes,
        &mut hit_targets,
        detail_panel_rect,
        selected_entry,
        input.today,
        input.retention_days,
        input.state.detail_scroll,
        input.hover,
        anim,
        input.dark_theme,
        lang,
        &c,
    );

    let hovered = input
        .hover
        .filter(|pt| pt.is_finite())
        .and_then(|pt| hit_targets.iter().find(|(_, r)| r.contains(pt)).map(|(h, _)| *h));

    LogLayout {
        shapes,
        search_rect,
        list_panel_rect,
        detail_panel_rect,
        hit_targets,
        hovered,
        list_max_scroll,
        detail_max_scroll,
        visible_indices,
        effective_selected,
    }
}

fn chip_color(chip: LogTypeChip, c: &FrameColors) -> Color {
    match chip {
        LogTypeChip::Alert => c.red,
        LogTypeChip::NewDestination => c.blue,
        LogTypeChip::TrustChange => c.green,
        LogTypeChip::Capture => c.amber,
    }
}

#[allow(clippy::too_many_arguments)]
fn push_grouped_log_list(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(LogHit, Rect)>,
    panel: Rect,
    entries: &[LogEntry],
    visible_indices: &[usize],
    selected_idx: Option<usize>,
    truncated: bool,
    today: NaiveDate,
    scroll_y: f32,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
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

    let mut content_top = panel.y + 12.0;

    // Show a clear cap banner whenever core truncated results at MAX_LOG_RESULTS (5,000).
    if truncated {
        let banner_h = 26.0;
        shapes.push(Shape::RoundRect {
            x: inner_x,
            y: content_top,
            w: inner_w,
            h: banner_h,
            radius: 6.0,
            fill: Some(Brush::Solid(c.amber.with_alpha(0.12))),
            stroke: Some(Stroke::solid(c.amber.with_alpha(0.35), 1.0)),
            blend: BlendMode::Normal,
        });
        shapes.push(Shape::Text {
            pos: Point::new(inner_x + 10.0, content_top + 16.5),
            text: tf1(lang, StrKey::LogCapBanner, MAX_LOG_RESULTS),
            size: 10.5,
            weight: FontWeight::Normal,
            color: c.amber,
            align: TextAlign::Left,
        });
        content_top += banner_h + 8.0;
    }

    let items = group_log_entries_by_day_lang(entries, visible_indices, today, lang);
    let body_h = (panel.y + panel.h - content_top - 10.0).max(40.0);
    let header_h = 26.0;
    let row_h = 34.0;

    let total_h: f32 = items
        .iter()
        .map(|it| match it {
            GroupedLogItem::DayHeader(_) => header_h,
            GroupedLogItem::Entry { .. } => row_h,
        })
        .sum();
    let max_scroll = (total_h - body_h).max(0.0);
    let scroll = if scroll_y.is_finite() {
        scroll_y.clamp(0.0, max_scroll)
    } else {
        0.0
    };

    let list_clip = Rect::new(panel.x + 2.0, content_top, panel.w - 4.0, body_h);
    shapes.push(Shape::PushClipRoundRect {
        rect: list_clip,
        radius: 0.0,
    });

    let mut y = content_top - scroll;
    let tag_col_w = 88.0;
    let time_col_w = 64.0;
    let summary_x = inner_x + tag_col_w + 10.0;
    let max_summary_chars = ((inner_w - tag_col_w - time_col_w - 22.0) / 6.1).max(12.0) as usize;

    for item in &items {
        match item {
            GroupedLogItem::DayHeader(label) => {
                if y + header_h >= content_top && y <= content_top + body_h {
                    push_section_header(shapes, inner_x + 4.0, y + 18.0, label, c);
                }
                y += header_h;
            }
            GroupedLogItem::Entry { entry_idx } => {
                if y + row_h >= content_top && y <= content_top + body_h {
                    let e = &entries[*entry_idx];
                    let row_rect = Rect::new(inner_x, y, inner_w, row_h);
                    let is_sel = selected_idx == Some(*entry_idx);
                    let is_hov = hover.is_some_and(|pt| list_clip.contains(pt) && row_rect.contains(pt));
                    let row_ht = log_hover_t(anim, LogHit::SelectRow(*entry_idx), is_hov);

                    if is_sel || row_ht > 0.01 {
                        let bg = if is_sel {
                            c.blue.with_alpha(if dark_theme { 0.11 } else { 0.15 })
                        } else {
                            Color::rgba8(
                                255,
                                255,
                                255,
                                (if dark_theme { 0.04 } else { 0.30 }) * row_ht,
                            )
                        };
                        shapes.push(Shape::RoundRect {
                            x: row_rect.x,
                            y: row_rect.y + 1.0,
                            w: row_rect.w,
                            h: row_rect.h - 2.0,
                            radius: 6.0,
                            fill: Some(Brush::Solid(bg)),
                            stroke: None,
                            blend: BlendMode::Normal,
                        });
                    }
                    shapes.push(Shape::Line {
                        from: Point::new(inner_x, y + row_h),
                        to: Point::new(inner_x + inner_w, y + row_h),
                        color: c.border.mul_alpha(0.45),
                        width: 1.0,
                        dash: DashKind::Solid,
                        blend: BlendMode::Normal,
                    });

                    let (tag, summary) = format_log_row_parts_lang(e, lang);
                    let tag_col = match tag {
                        "SUS" => c.red,
                        "UNUSUAL" | "CAPTURE" => c.amber,
                        "NEW" => c.blue,
                        "TRUST" => c.green,
                        _ => c.muted,
                    };

                    // Colored dot + uppercase tag (`● SUS`, `● NEW`, `● CAPTURE`, `● TRUST`)
                    let mid_y = y + row_h * 0.5;
                    let base_y = mid_y + 4.0;
                    shapes.push(Shape::Circle {
                        center: Point::new(inner_x + 10.0, mid_y),
                        radius: 3.0,
                        fill: Some(Brush::Solid(tag_col)),
                        stroke: None,
                        blend: BlendMode::Normal,
                    });
                    shapes.push(Shape::Text {
                        pos: Point::new(inner_x + 19.0, base_y),
                        text: tag.to_string(),
                        size: 9.5,
                        weight: FontWeight::Bold,
                        color: tag_col,
                        align: TextAlign::Left,
                    });

                    // Summary text
                    shapes.push(Shape::Text {
                        pos: Point::new(summary_x, base_y),
                        text: truncate_text(&summary, max_summary_chars),
                        size: 11.5,
                        weight: FontWeight::Normal,
                        color: c.text,
                        align: TextAlign::Left,
                    });

                    // Right-aligned HH:MM:SS timestamp
                    shapes.push(Shape::Text {
                        pos: Point::new(inner_x + inner_w - 6.0, base_y),
                        text: format_entry_hms(&e.ts),
                        size: 11.0,
                        weight: FontWeight::Normal,
                        color: c.muted,
                        align: TextAlign::Right,
                    });

                    let vis_top = y.max(content_top);
                    let vis_bot = (y + row_h).min(content_top + body_h);
                    if vis_bot > vis_top {
                        hit_targets.push((
                            LogHit::SelectRow(*entry_idx),
                            Rect::new(row_rect.x, vis_top, row_rect.w, vis_bot - vis_top),
                        ));
                    }
                }
                y += row_h;
            }
        }
    }

    if visible_indices.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(inner_x + 8.0, content_top + 28.0),
            text: t(lang, StrKey::LogNothingMatches).to_string(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
    }

    if max_scroll > 0.5 && body_h > 20.0 {
        let track = Rect::new(
            panel.x + panel.w - 8.0,
            content_top + 4.0,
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
fn push_log_detail_panel(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(LogHit, Rect)>,
    panel: Rect,
    selected: Option<&LogEntry>,
    today: NaiveDate,
    retention_days: u64,
    scroll_y: f32,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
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
    let detail_content_start = shapes.len();

    let Some(entry) = selected else {
        push_section_header(shapes, inner_x, panel.y + 26.0, t(lang, StrKey::LogEntryHeading), c);
        shapes.push(Shape::Text {
            pos: Point::new(panel.x + panel.w * 0.5, panel.y + panel.h * 0.45),
            text: t(lang, StrKey::LogDetailEmpty).to_string(),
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

    push_section_header(shapes, inner_x, y + 8.0, t(lang, StrKey::LogEntryHeading), c);
    y += 18.0;

    let (tag, summary) = format_log_row_parts_lang(entry, lang);
    let headline = if entry.entry_type == LogEventType::Alert {
        format!("{tag} · {summary}")
    } else {
        summary
    };
    let max_head_ch = (inner_w / 7.5).max(16.0) as usize;
    for line in wrap_text_lines(&headline, max_head_ch, 2) {
        shapes.push(Shape::Text {
            pos: Point::new(inner_x, y + 14.0),
            text: line,
            size: 13.5,
            weight: FontWeight::SemiBold,
            color: c.text,
            align: TextAlign::Left,
        });
        y += 18.0;
    }
    y += 6.0;

    let type_name = LogTypeChip::from_event_type(entry.entry_type)
        .map(|ch| ch.label_lang(lang))
        .unwrap_or(t(lang, StrKey::ConnDetailTitle));
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::LogTypeLabel), type_name, c.text, c);

    let day_str = day_group_label_lang(parse_entry_date(&entry.ts), today, lang);
    let time_str = format!("{} {}", day_str, format_entry_hms(&entry.ts));
    y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::LogTimeLabel), &time_str, c.text, c);

    if let Some(proc_name) = entry.process.as_deref().filter(|s| !s.is_empty()) {
        let proc_val = match entry.pid {
            Some(pid) => format!("{proc_name} ({pid})"),
            None => proc_name.to_string(),
        };
        y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::LogProcessLabel), &proc_val, c.text, c);
    }
    if let Some(score) = entry.score {
        let score_col = if score >= 50 { c.red } else if score >= 20 { c.amber } else { c.text };
        y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::LogScoreLabel), &score.to_string(), score_col, c);
    }
    if let Some(remote) = entry.remote.as_deref().filter(|s| !s.is_empty()) {
        y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailRemote), remote, c.text, c);
    }
    if let Some(dom) = entry.domain.as_deref().filter(|s| !s.is_empty()) {
        y = push_kv_row(shapes, inner_x, y, inner_w, t(lang, StrKey::DetailDomain), dom, c.text, c);
    }

    // Raw JSONL block (`pre.raw`)
    y += 16.0;
    push_section_header(shapes, inner_x, y + 8.0, t(lang, StrKey::LogRawRecord), c);
    y += 16.0;

    let pretty = serde_json::to_string_pretty(entry).unwrap_or_else(|_| "{}".to_string());
    let max_json_ch = ((inner_w - 20.0) / 5.7).max(20.0) as usize;
    let json_lines: Vec<String> = pretty
        .lines()
        .take(18)
        .map(|l| truncate_text(l, max_json_ch))
        .collect();
    let line_h = 15.0;
    let box_h = (json_lines.len() as f32 * line_h + 16.0).clamp(48.0, 290.0);

    shapes.push(Shape::RoundRect {
        x: inner_x,
        y,
        w: inner_w,
        h: box_h,
        radius: 8.0,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(0, 0, 0, 0.35)
        } else {
            Color::rgba8(20, 38, 58, 0.06)
        })),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });
    let json_color = if dark_theme {
        Color::rgb8(185, 217, 239) // #b9d9ef matching `pre.raw`
    } else {
        Color::rgb8(24, 52, 82)
    };
    for (i, line) in json_lines.iter().enumerate() {
        shapes.push(Shape::Text {
            pos: Point::new(inner_x + 10.0, y + 18.0 + i as f32 * line_h),
            text: line.clone(),
            size: 10.5,
            weight: FontWeight::Normal,
            color: json_color,
            align: TextAlign::Left,
        });
    }
    y += box_h + 12.0;

    // Buttons: "Show in Connections" (if entry references a connection/process) + "Copy JSON"
    let has_conn_ref = entry.process.as_deref().is_some_and(|s| !s.is_empty())
        || entry.remote.as_deref().is_some_and(|s| !s.is_empty());
    let btn_h = 28.0;
    let mut bx = inner_x;
    if has_conn_ref {
        let lbl = t(lang, StrKey::BtnShowInConnections);
        let bw = (approx_text_w(lbl, 11.0) + 22.0).max(136.0);
        let r = Rect::new(bx, y, bw, btn_h);
        let vis = r.y + r.h > panel.y && r.y < panel.y + panel.h;
        let show_ht = if vis {
            log_hover_t(
                anim,
                LogHit::ShowInConnections,
                hover.is_some_and(|pt| r.contains(pt)),
            )
        } else {
            0.0
        };
        push_button_anim(shapes, r, lbl, true, show_ht, false, c);
        if vis {
            hit_targets.push((LogHit::ShowInConnections, r));
        }
        bx += bw + 8.0;
    }
    let copy_lbl = t(lang, StrKey::BtnCopyJson);
    let copy_w = (approx_text_w(copy_lbl, 11.0) + 22.0).max(84.0);
    let copy_r = Rect::new(bx, y, copy_w, btn_h);
    let vis = copy_r.y + copy_r.h > panel.y && copy_r.y < panel.y + panel.h;
    let copy_ht = if vis {
        log_hover_t(
            anim,
            LogHit::CopyJson,
            hover.is_some_and(|pt| copy_r.contains(pt)),
        )
    } else {
        0.0
    };
    push_button_anim(shapes, copy_r, copy_lbl, false, copy_ht, false, c);
    if vis {
        hit_targets.push((LogHit::CopyJson, copy_r));
    }
    y += btn_h + 18.0;

    // Log file info footer
    push_section_header(shapes, inner_x, y + 8.0, t(lang, StrKey::LogFileHeading), c);
    y += 18.0;
    let info = tf1(lang, StrKey::LogFileFooter, retention_days);
    shapes.push(Shape::Text {
        pos: Point::new(inner_x, y + 10.0),
        text: truncate_text(&info, (inner_w / 5.8).max(20.0) as usize),
        size: 10.5,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
    y += 24.0;

    let total_h = (y + scroll) - panel.y;
    let detail_max_scroll = (total_h - panel.h).max(0.0);
    if detail_max_scroll > 0.5 && panel.h > 24.0 {
        let track = Rect::new(
            panel.x + panel.w - 8.0,
            panel.y + 8.0,
            5.0,
            (panel.h - 16.0).max(8.0),
        );
        push_scrollbar(
            shapes,
            track,
            scroll.min(detail_max_scroll),
            detail_max_scroll,
            panel.h,
            dark_theme,
        );
    }

    if let Some(a) = anim {
        let fade = a.detail_fade();
        if fade < 0.999 {
            multiply_shapes_alpha(&mut shapes[detail_content_start..], fade);
        }
    }

    shapes.push(Shape::PopClip);

    detail_max_scroll
}

fn wrap_text_lines(text: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    if max_lines == 0 || max_chars == 0 || text.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars || max_lines == 1 {
        return vec![truncate_text(text, max_chars)];
    }
    let mut lines = Vec::new();
    let mut start = 0;
    while start < chars.len() && lines.len() < max_lines {
        if lines.len() + 1 == max_lines {
            let rest: String = chars[start..].iter().collect();
            lines.push(truncate_text(&rest, max_chars));
            break;
        }
        let end = (start + max_chars).min(chars.len());
        let split = if end < chars.len() {
            chars[start..end]
                .iter()
                .rposition(|&c| c == ' ' || c == '·')
                .map(|i| start + i + 1)
                .filter(|&i| i > start + max_chars / 3)
                .unwrap_or(end)
        } else {
            end
        };
        let line: String = chars[start..split].iter().collect();
        lines.push(line.trim_end().to_string());
        start = split;
    }
    lines
}

/// Pure hit-test against a computed [`LogLayout`].
pub fn hit_test_log(layout: &LogLayout, point: Point) -> Option<LogHit> {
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
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    fn mk_entry(ts: &str, entry_type: LogEventType, proc_name: Option<&str>, msg: Option<&str>) -> LogEntry {
        LogEntry {
            ts: ts.to_string(),
            entry_type,
            event: "new".to_string(),
            verdict: (entry_type == LogEventType::Alert).then(|| "SUS".to_string()),
            score: (entry_type == LogEventType::Alert).then_some(87),
            direction: proc_name.map(|_| "OUT".to_string()),
            proto: proc_name.map(|_| "TCP".to_string()),
            pid: proc_name.map(|_| 9120),
            process: proc_name.map(str::to_string),
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: proc_name.map(|_| "203.0.113.77:4444".to_string()),
            domain: None,
            source: Some("etw".to_string()),
            reasons: vec![],
            message: msg.map(str::to_string),
        }
    }

    #[test]
    fn csv_escaping_neutralizes_formula_injection_and_quotes_commas() {
        assert_eq!(escape_csv_cell("normal.exe"), "normal.exe");
        assert_eq!(escape_csv_cell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(escape_csv_cell("+1+2"), "'+1+2");
        assert_eq!(escape_csv_cell("-2+3"), "'-2+3");
        assert_eq!(escape_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(escape_csv_cell("=1,2"), "\"'=1,2\"");
        assert_eq!(escape_csv_cell("hello \"world\""), "\"hello \"\"world\"\"\"");
        assert_eq!(escape_csv_cell("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn groups_entries_into_today_yesterday_and_iso_date() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
        let entries = vec![
            mk_entry("2026-12-14T14:02:11+07:00", LogEventType::Alert, Some("updater_x.exe"), None),
            mk_entry("2026-12-14T13:59:47+07:00", LogEventType::Capture, None, Some("12 events lost")),
            mk_entry("2026-12-13T22:41:05+07:00", LogEventType::Alert, Some("rundll32.exe"), None),
            mk_entry("2026-12-10T09:00:00+07:00", LogEventType::TrustChange, None, Some("Trusted app")),
        ];
        let indices = vec![0, 1, 2, 3];
        let grouped = group_log_entries_by_day(&entries, &indices, today);

        assert_eq!(
            grouped,
            vec![
                GroupedLogItem::DayHeader("Today".into()),
                GroupedLogItem::Entry { entry_idx: 0 },
                GroupedLogItem::Entry { entry_idx: 1 },
                GroupedLogItem::DayHeader("Yesterday".into()),
                GroupedLogItem::Entry { entry_idx: 2 },
                GroupedLogItem::DayHeader("2026-12-10".into()),
                GroupedLogItem::Entry { entry_idx: 3 },
            ]
        );
    }

    #[test]
    fn filter_counts_exports_and_layout_hit_tests() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();
        let entries = vec![
            mk_entry("2026-12-14T14:02:11+07:00", LogEventType::Alert, Some("=evil.exe"), None),
            mk_entry("2026-12-14T13:57:13+07:00", LogEventType::NewDestination, Some("steam.exe"), None),
            mk_entry("2026-12-14T12:58:03+07:00", LogEventType::TrustChange, None, Some("Discord.exe trusted")),
            mk_entry("2026-12-14T09:12:40+07:00", LogEventType::Capture, None, Some("Capture started")),
        ];
        assert_eq!(count_log_types(&entries), [1, 1, 1, 1]);

        let refs: Vec<&LogEntry> = entries.iter().collect();
        let csv = export_logs_to_csv(&refs);
        assert!(csv.contains("'=evil.exe"), "formula-like process name must be neutralized in CSV");
        let jsonl = export_logs_to_jsonl(&refs);
        assert_eq!(jsonl.lines().count(), 4);

        let state = LogTabState {
            entries,
            truncated: true,
            loaded: true,
            ..Default::default()
        };
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Log,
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
        let layout = layout_log_tab(
            &LogLayoutInput {
                state: &state,
                retention_days: 30,
                today,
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
        assert!((layout.detail_panel_rect.w - 400.0).abs() < 0.5);
        for &(hit, rect) in &layout.hit_targets {
            assert_eq!(hit_test_log(&layout, rect.center()), Some(hit));
        }
    }
}
