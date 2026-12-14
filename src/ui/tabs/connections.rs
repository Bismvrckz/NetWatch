//! Connections tab (V2 + P-polish 1): pure filtering, counting, toolbar, responsive
//! virtualized Direct2D table with Path column, and 340 px detail panel layout.
//!
//! Mirrors `#v-conns` and `table.t` in `design/mockup/index.html`:
//! - Toolbar: verdict chips (`All`, `Sus`, `Unusual`, `New`, `App`, `Windows`) with counts,
//!   `Live / History` segmented toggle, `All / In / Out` direction segmented toggle,
//!   search box (native dark Edit control in live `--ui`), and `Hide loopback` chip.
//! - Main split (`1fr` + `340 px` right detail panel):
//!   - Left: frosted glass table rendered directly with Direct2D (virtualized: only visible rows
//!     are emitted so thousands of connections stay fast). Responsive columns fill any window
//!     width (1440 px, 2000 px+, or narrow), verdict uses compact pill badges (`span.v`),
//!     SUS/UNUSUAL rows use faint tints + 3 px left accent bars, NEW gets a blue left accent bar
//!     only, WIN/LOCAL use muted text, and a shortened `Path` column shows exe location.
//!   - Right: full process/connection details (including full path & Local address),
//!     **"Why flagged"** weighted score bars, and action buttons.
//! - Footer: `"N rows"` kept comfortably inside `content_rect` so it is never clipped.

use crate::config::LanguageSetting;
use crate::ipc::protocol::ConnectionDto;
use crate::model::{ConnSource, Direction, Proto, Verdict};
use crate::strings::{Reason, StrKey, t, tf1, tf2};
use crate::ui::anim::{
    AnimBank, HOVER_DOMAIN_CONN, HOVER_DOMAIN_CONN_ROW, SEG_CONN_DIR, SEG_CONN_MODE, hover_id,
    lerp_color,
};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::frame::{FrameColors, frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, Point, Rect, Shape, TextAlign,
    multiply_shapes_alpha,
};
use crate::ui::tabs::{
    approx_text_w, char_width_dip, derive_process_tags_lang, fmt_bytes_short, fmt_unix_hms,
    measure_text_w, push_button_anim, push_chip_anim, push_kv_row, push_scrollbar,
    push_search_box_frame, push_section_header, push_segmented_control_anim, push_tag_pill,
    push_tracked_text, push_verdict_pill, truncate_text, truncate_text_to_width,
};

/// Number of columns in the polished Connections table.
pub const CONN_COL_COUNT: usize = 11;

/// Column heights and padding shared by layout and scrolling helpers.
pub const CONN_TABLE_HEADER_H: f32 = 31.0;
pub const CONN_TABLE_ROW_H: f32 = 30.0;
const TABLE_LEFT_PAD: f32 = 12.0;
const TABLE_RIGHT_PAD: f32 = 14.0;
const CELL_RIGHT_GAP: f32 = 14.0;

/// Column specification used by [`solve_connection_column_widths`].
#[derive(Debug, Clone, Copy)]
struct ColSpec {
    title_key: StrKey,
    min_w: f32,
    /// `0.0` means fixed-width column; `> 0.0` shares remaining horizontal space proportionally.
    flex_weight: f32,
    /// Optional upper cap so compact flex columns (like Remote IP) don't hoard extra width on
    /// ultra-wide windows that is better spent on Process, Domain, Path, and Reason.
    max_w: Option<f32>,
}

/// The 11 Connections table columns (Local and Service dropped; Service shown inline as ` · svc`).
const COL_SPECS: [ColSpec; CONN_COL_COUNT] = [
    ColSpec {
        title_key: StrKey::ColTime,
        min_w: 58.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColVerdict,
        min_w: 68.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColDir,
        min_w: 34.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColProto,
        min_w: 50.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColProcessPid,
        min_w: 124.0,
        flex_weight: 1.35,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColRemote,
        min_w: 92.0,
        flex_weight: 0.85,
        max_w: Some(152.0),
    },
    ColSpec {
        title_key: StrKey::ColDomain,
        min_w: 98.0,
        flex_weight: 1.15,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColPort,
        min_w: 46.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColSentRecv,
        min_w: 116.0,
        flex_weight: 0.0,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColPath,
        min_w: 110.0,
        flex_weight: 1.25,
        max_w: None,
    },
    ColSpec {
        title_key: StrKey::ColReason,
        min_w: 120.0,
        flex_weight: 1.95,
        max_w: None,
    },
];

/// Solve responsive column widths so the Connections table always fills `available_w` DIP.
///
/// - Small fixed columns (`Time`, `Verdict`, `Dir`, `Proto`, `Port`, `Sent / Recv`) keep crisp
///   fixed widths whenever space allows.
/// - Remaining free width is shared proportionally by `Process`, `Remote`, `Domain`, `Path`,
///   and `Reason` (with `Remote` capped at 168 DIP so wide windows give extra space to long
///   paths, domains, and reasons).
/// - On narrow windows (`available_w` smaller than total minimums), all columns scale down
///   proportionally so nothing overflows the panel.
pub fn solve_connection_column_widths(available_w: f32) -> [f32; CONN_COL_COUNT] {
    if !available_w.is_finite() || available_w <= 0.0 {
        return [0.0; CONN_COL_COUNT];
    }

    let min_sum: f32 = COL_SPECS.iter().map(|c| c.min_w).sum();
    let mut widths = [0.0_f32; CONN_COL_COUNT];

    if available_w <= min_sum {
        let scale = available_w / min_sum;
        for (i, spec) in COL_SPECS.iter().enumerate() {
            widths[i] = spec.min_w * scale;
        }
        return widths;
    }

    for (i, spec) in COL_SPECS.iter().enumerate() {
        widths[i] = spec.min_w;
    }

    // Water-filling pass so capped flex columns (e.g. Remote) pass leftover width to uncapped ones.
    let mut remaining = available_w - min_sum;
    let mut active = [false; CONN_COL_COUNT];
    for (i, spec) in COL_SPECS.iter().enumerate() {
        active[i] = spec.flex_weight > 0.0;
    }

    for _ in 0..CONN_COL_COUNT {
        if remaining <= 0.01 {
            break;
        }
        let weight_sum: f32 = COL_SPECS
            .iter()
            .enumerate()
            .filter(|(i, _)| active[*i])
            .map(|(_, c)| c.flex_weight)
            .sum();
        if weight_sum <= 0.0 {
            break;
        }
        let mut capped_any = false;
        let round_budget = remaining;
        for i in 0..CONN_COL_COUNT {
            if !active[i] {
                continue;
            }
            let share = round_budget * (COL_SPECS[i].flex_weight / weight_sum);
            if let Some(cap) = COL_SPECS[i].max_w {
                let headroom = (cap - widths[i]).max(0.0);
                if share >= headroom {
                    widths[i] += headroom;
                    remaining -= headroom;
                    active[i] = false;
                    capped_any = true;
                }
            }
        }
        if !capped_any {
            for i in 0..CONN_COL_COUNT {
                if active[i] {
                    let share = round_budget * (COL_SPECS[i].flex_weight / weight_sum);
                    widths[i] += share;
                }
            }
            break;
        }
    }

    // Absorb any tiny float rounding error in the rightmost column (Reason).
    let used: f32 = widths.iter().sum();
    let drift = available_w - used;
    if drift.is_finite() {
        widths[CONN_COL_COUNT - 1] = (widths[CONN_COL_COUNT - 1] + drift).max(0.0);
    }
    widths
}

/// Shorten a Windows executable path for the table's **Path** column while keeping the end
/// (filename and as many trailing parent folders as fit within `max_w` DIP, e.g. `…\app\claude.exe`).
///
/// Full paths remain visible in the right detail panel.
pub fn shorten_path_to_width(path: &str, max_w: f32, font_size: f32) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "—".to_string();
    }
    if !max_w.is_finite() || max_w <= 0.0 {
        return String::new();
    }
    if measure_text_w(trimmed, font_size, FontWeight::Normal) <= max_w {
        return trimmed.to_string();
    }

    let parts: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return "—".to_string();
    }

    // Try keeping as many whole trailing path segments as fit behind `"…\"`.
    // Start at `parts.len() - 1` (dropping at least the drive/root since full path didn't fit).
    for keep in (1..parts.len()).rev() {
        let tail = parts[parts.len() - keep..].join("\\");
        let candidate = format!("…\\{tail}");
        if measure_text_w(&candidate, font_size, FontWeight::Normal) <= max_w {
            return candidate;
        }
    }

    // Even `"…\<filename>"` is wider than the column: keep the end of the filename with `"…"`.
    let filename = parts[parts.len() - 1];
    let ellipsis_w = char_width_dip('…', font_size, FontWeight::Normal);
    if max_w <= ellipsis_w {
        return "…".to_string();
    }
    let budget = max_w - ellipsis_w;
    let chars: Vec<char> = filename.chars().collect();
    let mut used = 0.0_f32;
    let mut start = chars.len();
    while start > 0 {
        let cw = char_width_dip(chars[start - 1], font_size, FontWeight::Normal);
        if used + cw > budget {
            break;
        }
        used += cw;
        start -= 1;
    }
    let mut out = String::from("…");
    for &ch in &chars[start..] {
        out.push(ch);
    }
    out
}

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

/// Interactive targets inside the Connections tab (toolbar + virtualized table + right detail panel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionsHit {
    Filter(VerdictFilter),
    ModeLive,
    ModeHistory,
    DirAll,
    DirIn,
    DirOut,
    ToggleLoopback,
    SelectRow(usize),
    TableScrollbar,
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
    /// Filtered connections displayed in the virtualized table.
    pub rows: &'a [&'a ConnectionDto],
    /// Index into `rows` currently selected (highlighted and shown in the detail panel).
    pub selected_row_idx: Option<usize>,
    /// Vertical scroll offset of the table body in DIP.
    pub table_scroll: f32,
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
    /// Scrollable table body rectangle (below the sticky header).
    pub table_body_rect: Rect,
    /// Scrollbar track rect when the table overflows vertically (for drag scrolling).
    pub table_scrollbar_track: Option<Rect>,
    pub table_max_scroll: f32,
    /// Computed responsive column widths in DIP (exposed for tests and diagnostics).
    pub col_widths: [f32; CONN_COL_COUNT],
    /// Exact rectangle where the native dark Win32 Edit search control is placed.
    pub search_rect: Rect,
    pub detail_panel_rect: Rect,
    pub hit_targets: Vec<(ConnectionsHit, Rect)>,
    pub hovered: Option<ConnectionsHit>,
    pub detail_max_scroll: f32,
    /// Baseline Y coordinate of the `"N rows"` footer (exposed so tests verify it is never clipped).
    pub footer_baseline_y: f32,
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

/// Localized plain-text connection details for the `"Copy details"` button.
pub fn format_connection_details_lang(conn: &ConnectionDto, lang: LanguageSetting) -> String {
    let mut out = String::with_capacity(384);
    let verdict = if conn.verdict == Verdict::App && conn.is_new_destination {
        "NEW".to_string()
    } else {
        conn.verdict.to_string()
    };
    out.push_str(&format!(
        "{}: {} ({} {})\n",
        t(lang, StrKey::LogProcessLabel),
        conn.process_name,
        t(lang, StrKey::DetailPid),
        conn.key.pid
    ));
    if let Some(path) = &conn.process_path {
        out.push_str(&format!("{}: {path}\n", t(lang, StrKey::DetailFileLocation)));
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
        t(lang, StrKey::LogScoreLabel).to_ascii_lowercase(),
        conn.score
    ));
    out.push_str(&format!(
        "{}: {} {}\n",
        t(lang, StrKey::DetailProtocol),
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
        out.push_str(&format!("{}\n", t(lang, StrKey::CopyWhyFlagged)));
        for (reason, weight) in &conn.reasons {
            out.push_str(&format!("  - {} (+{weight})\n", reason.format(lang)));
        }
    }
    out
}

/// Map a [`ConnectionsHit`] to a stable hover animation ID in [`AnimBank`].
pub fn conn_hit_hover_id(hit: ConnectionsHit) -> Option<u64> {
    match hit {
        ConnectionsHit::Filter(vf) => {
            let idx = VerdictFilter::ALL_CHIPS
                .iter()
                .position(|&c| c == vf)
                .unwrap_or(0) as u32;
            Some(hover_id(HOVER_DOMAIN_CONN, 1 + idx))
        }
        ConnectionsHit::ModeLive => Some(hover_id(HOVER_DOMAIN_CONN, 10)),
        ConnectionsHit::ModeHistory => Some(hover_id(HOVER_DOMAIN_CONN, 11)),
        ConnectionsHit::DirAll => Some(hover_id(HOVER_DOMAIN_CONN, 12)),
        ConnectionsHit::DirIn => Some(hover_id(HOVER_DOMAIN_CONN, 13)),
        ConnectionsHit::DirOut => Some(hover_id(HOVER_DOMAIN_CONN, 14)),
        ConnectionsHit::ToggleLoopback => Some(hover_id(HOVER_DOMAIN_CONN, 15)),
        ConnectionsHit::TrustProcess => Some(hover_id(HOVER_DOMAIN_CONN, 20)),
        ConnectionsHit::TrustDestination => Some(hover_id(HOVER_DOMAIN_CONN, 21)),
        ConnectionsHit::OpenFileLocation => Some(hover_id(HOVER_DOMAIN_CONN, 22)),
        ConnectionsHit::CopyDetails => Some(hover_id(HOVER_DOMAIN_CONN, 23)),
        ConnectionsHit::ShowProcess => Some(hover_id(HOVER_DOMAIN_CONN, 24)),
        ConnectionsHit::SelectRow(idx) => Some(hover_id(HOVER_DOMAIN_CONN_ROW, idx as u32)),
        ConnectionsHit::TableScrollbar => None,
    }
}

#[inline]
fn conn_hover_t(anim: Option<&AnimBank>, hit: ConnectionsHit, fallback_hov: bool) -> f32 {
    match (anim, conn_hit_hover_id(hit)) {
        (Some(a), Some(id)) => a.hover_t(id, fallback_hov),
        _ => if fallback_hov { 1.0 } else { 0.0 },
    }
}

/// Lay out the full Connections tab (toolbar + frosted glass virtualized table + 340 px detail
/// panel + footer).
pub fn layout_connections_tab(
    input: &ConnectionsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
) -> ConnectionsLayout {
    layout_connections_tab_animated(input, content_rect, eye_rect, window_size, None)
}

/// Animated variant of [`layout_connections_tab`] driving eased hover highlights, sliding
/// segmented controls, and detail-panel fade-in from `anim`.
pub fn layout_connections_tab_animated(
    input: &ConnectionsLayoutInput<'_>,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    anim: Option<&AnimBank>,
) -> ConnectionsLayout {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return ConnectionsLayout {
            shapes: Vec::new(),
            table_panel_rect: zero,
            table_body_rect: zero,
            table_scrollbar_track: None,
            table_max_scroll: 0.0,
            col_widths: [0.0; CONN_COL_COUNT],
            search_rect: zero,
            detail_panel_rect: zero,
            hit_targets: Vec::new(),
            hovered: None,
            detail_max_scroll: 0.0,
            footer_baseline_y: 0.0,
        };
    }
    let lang = input.lang;
    let c = frame_colors(input.dark_theme);
    let toolbar_h = 32.0;
    let toolbar_gap = 12.0;
    let footer_h = 22.0;
    let footer_gap = 8.0;
    let split_gap = 14.0;

    let mut hit_targets = Vec::with_capacity(64);
    let mut shapes = Vec::with_capacity(512);

    // ------------------------------------------------------------------------
    // 1. Toolbar: verdict chips | Live/History | All/In/Out | Search | Hide loopback
    //    Wraps Search + Hide loopback onto a second row on narrow windows so nothing overlaps.
    // ------------------------------------------------------------------------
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
    let hide_loop_label = t(lang, StrKey::HideLoopback);
    let loop_w = (approx_text_w(hide_loop_label, 11.0) + 24.0).max(104.0);
    let right_edge = content_rect.x + content_rect.w;
    let single_row_search_w = right_edge - loop_w - 8.0 - x;
    let wrap_toolbar = single_row_search_w < 140.0;
    let (search_rect, loop_rect, total_toolbar_h) = if wrap_toolbar {
        let row2_y = ty + toolbar_h + 8.0;
        let lr = Rect::new((right_edge - loop_w).max(content_rect.x + 80.0), row2_y, loop_w, toolbar_h);
        let sw = (lr.x - 8.0 - content_rect.x).max(60.0);
        (Rect::new(content_rect.x, row2_y, sw, toolbar_h), lr, toolbar_h * 2.0 + 8.0)
    } else {
        let lr = Rect::new(right_edge - loop_w, ty, loop_w, toolbar_h);
        let sw = single_row_search_w.max(60.0);
        (Rect::new(x, ty, sw, toolbar_h), lr, toolbar_h)
    };
    hit_targets.push((ConnectionsHit::ToggleLoopback, loop_rect));

    // 340 DIP right detail panel matching `grid-template-columns: 1fr 340px; gap: 14px`.
    let detail_w = if content_rect.w >= 980.0 {
        340.0
    } else {
        (content_rect.w * 0.34).clamp(240.0, 340.0)
    };
    let table_w = (content_rect.w - detail_w - split_gap).max(200.0);
    let main_y = content_rect.y + total_toolbar_h + toolbar_gap;
    // Reserve footer height strictly inside `content_rect` so "N rows" is never pushed off-screen.
    let main_h = (content_rect.h - total_toolbar_h - toolbar_gap - footer_h - footer_gap).max(40.0);

    let table_panel_rect = Rect::new(content_rect.x, main_y, table_w, main_h);
    let detail_panel_rect = Rect::new(
        table_panel_rect.x + table_w + split_gap,
        main_y,
        detail_w,
        main_h,
    );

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
        let hit = ConnectionsHit::Filter(vf);
        let ht = conn_hover_t(anim, hit, hovered_toolbar == Some(hit));
        push_chip_anim(
            &mut shapes,
            r,
            vf.label_lang(lang),
            None,
            Some((input.counts[idx], count_col)),
            input.filter.verdict == vf,
            ht,
            &c,
        );
    }

    let mode_active = usize::from(input.filter.history_mode);
    let (mode_hovered, mode_ht) = match hovered_toolbar {
        Some(h @ ConnectionsHit::ModeLive) => (Some(0), conn_hover_t(anim, h, true)),
        Some(h @ ConnectionsHit::ModeHistory) => (Some(1), conn_hover_t(anim, h, true)),
        _ => (None, 0.0),
    };
    let mode_pos = anim.map_or(mode_active as f32, |a| a.segment_pos(SEG_CONN_MODE, mode_active));
    push_segmented_control_anim(
        &mut shapes,
        mode_outer,
        &mode_labels,
        &mode_seg_widths,
        mode_active,
        mode_pos,
        mode_hovered,
        mode_ht,
        &c,
    );

    let dir_active = match input.filter.direction {
        DirectionFilter::All => 0,
        DirectionFilter::Inbound => 1,
        DirectionFilter::Outbound => 2,
    };
    let (dir_hovered, dir_ht) = match hovered_toolbar {
        Some(h @ ConnectionsHit::DirAll) => (Some(0), conn_hover_t(anim, h, true)),
        Some(h @ ConnectionsHit::DirIn) => (Some(1), conn_hover_t(anim, h, true)),
        Some(h @ ConnectionsHit::DirOut) => (Some(2), conn_hover_t(anim, h, true)),
        _ => (None, 0.0),
    };
    let dir_pos = anim.map_or(dir_active as f32, |a| a.segment_pos(SEG_CONN_DIR, dir_active));
    push_segmented_control_anim(
        &mut shapes,
        dir_outer,
        &dir_labels,
        &dir_seg_widths,
        dir_active,
        dir_pos,
        dir_hovered,
        dir_ht,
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

    let loop_ht = conn_hover_t(
        anim,
        ConnectionsHit::ToggleLoopback,
        hovered_toolbar == Some(ConnectionsHit::ToggleLoopback),
    );
    push_chip_anim(
        &mut shapes,
        loop_rect,
        hide_loop_label,
        None,
        None,
        input.filter.hide_loopback,
        loop_ht,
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
    // 3. Left virtualized Direct2D Connections table (live UI & PNG previews)
    // ------------------------------------------------------------------------
    let table_res = push_connections_table(
        &mut shapes,
        &mut hit_targets,
        table_panel_rect,
        input.rows,
        input.selected_row_idx,
        input.table_scroll,
        input.hover,
        anim,
        input.dark_theme,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 4. Right detail panel content
    // ------------------------------------------------------------------------
    let detail_max_scroll = push_detail_panel(
        &mut shapes,
        &mut hit_targets,
        detail_panel_rect,
        input.selected,
        input.detail_scroll,
        input.hover,
        anim,
        input.dark_theme,
        lang,
        &c,
    );

    // ------------------------------------------------------------------------
    // 5. Footer: "N rows" (strictly inside `content_rect` with descender clearance)
    // ------------------------------------------------------------------------
    let max_baseline_y = content_rect.y + content_rect.h - 5.0;
    let foot_y = (table_panel_rect.y + table_panel_rect.h + footer_gap + 12.0).min(max_baseline_y);
    let total_rows = input.rows.len();
    let count_str = total_rows.to_string();
    shapes.push(Shape::Text {
        pos: Point::new(content_rect.x + 2.0, foot_y),
        text: count_str.clone(),
        size: 11.0,
        weight: FontWeight::SemiBold,
        color: c.text,
        align: TextAlign::Left,
    });
    let suffix = if total_rows == 1 {
        t(lang, StrKey::RowSingular)
    } else {
        t(lang, StrKey::RowPlural)
    };
    shapes.push(Shape::Text {
        pos: Point::new(
            content_rect.x + 6.0 + measure_text_w(&count_str, 11.0, FontWeight::SemiBold),
            foot_y,
        ),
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
        table_body_rect: table_res.body_rect,
        table_scrollbar_track: table_res.scrollbar_track,
        table_max_scroll: table_res.max_scroll,
        col_widths: table_res.col_widths,
        search_rect,
        detail_panel_rect,
        hit_targets,
        hovered,
        detail_max_scroll,
        footer_baseline_y: foot_y,
    }
}

struct TableBuildResult {
    body_rect: Rect,
    scrollbar_track: Option<Rect>,
    max_scroll: f32,
    col_widths: [f32; CONN_COL_COUNT],
}

/// Emit the responsive, virtualized Connections table directly inside `panel`.
///
/// Only visible rows `[first_row..end_row]` are emitted so large snapshots (thousands of
/// connections) render in constant time with zero vertical grid lines and exact mockup tints.
#[allow(clippy::too_many_arguments)]
fn push_connections_table(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(ConnectionsHit, Rect)>,
    panel: Rect,
    rows: &[&ConnectionDto],
    selected_idx: Option<usize>,
    scroll_y: f32,
    hover: Option<Point>,
    anim: Option<&AnimBank>,
    dark_theme: bool,
    lang: LanguageSetting,
    c: &FrameColors,
) -> TableBuildResult {
    // Inset by 1 px so the glass panel's crisp 1 px rounded rim stays intact.
    let inner = Rect::new(
        panel.x + 1.0,
        panel.y + 1.0,
        (panel.w - 2.0).max(0.0),
        (panel.h - 2.0).max(0.0),
    );
    let header_h = CONN_TABLE_HEADER_H;
    let row_h = CONN_TABLE_ROW_H;
    let body_rect = Rect::new(
        inner.x,
        inner.y + header_h,
        inner.w,
        (inner.h - header_h).max(0.0),
    );

    let avail_w = (inner.w - TABLE_LEFT_PAD - TABLE_RIGHT_PAD).max(0.0);
    let col_widths = solve_connection_column_widths(avail_w);

    let total_content_h = rows.len() as f32 * row_h;
    let max_scroll = (total_content_h - body_rect.h).max(0.0);
    let scroll = if scroll_y.is_finite() {
        scroll_y.clamp(0.0, max_scroll)
    } else {
        0.0
    };

    if inner.w < 80.0 || inner.h < header_h + 10.0 {
        return TableBuildResult {
            body_rect,
            scrollbar_track: None,
            max_scroll,
            col_widths,
        };
    }

    shapes.push(Shape::PushClipRoundRect {
        rect: inner,
        radius: 13.0,
    });

    // ------------------------------------------------------------------------
    // Header bar (`table.t th`: uppercase muted 10 px, 1.1 px letter spacing,
    // `rgba(22,30,40,.96)` fill, 1 px bottom border, NO vertical grid lines)
    // ------------------------------------------------------------------------
    shapes.push(Shape::Rect {
        x: inner.x,
        y: inner.y,
        w: inner.w,
        h: header_h,
        fill: Some(Brush::Solid(if dark_theme {
            Color::rgba8(22, 30, 40, 0.96)
        } else {
            Color::rgba8(236, 242, 248, 0.96)
        })),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Line {
        from: Point::new(inner.x, inner.y + header_h),
        to: Point::new(inner.x + inner.w, inner.y + header_h),
        color: c.border,
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });

    let header_baseline = inner.y + 19.5;
    let mut cx = inner.x + TABLE_LEFT_PAD;
    for (spec, &col_w) in COL_SPECS.iter().zip(col_widths.iter()) {
        if col_w >= 16.0 {
            push_tracked_text(
                shapes,
                cx,
                header_baseline,
                t(lang, spec.title_key),
                10.0,
                FontWeight::Normal,
                c.muted,
                1.1,
            );
        }
        cx += col_w;
    }

    // ------------------------------------------------------------------------
    // Scrollable body (clipped strictly below the sticky header)
    // ------------------------------------------------------------------------
    shapes.push(Shape::PushClipRoundRect {
        rect: body_rect,
        radius: 0.0,
    });

    if rows.is_empty() {
        shapes.push(Shape::Text {
            pos: Point::new(body_rect.x + body_rect.w * 0.5, body_rect.y + 42.0),
            text: t(lang, StrKey::ConnTableEmpty).to_string(),
            size: 11.5,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Center,
        });
        shapes.push(Shape::PopClip);
        shapes.push(Shape::PopClip);
        return TableBuildResult {
            body_rect,
            scrollbar_track: None,
            max_scroll: 0.0,
            col_widths,
        };
    }

    let scrollbar_w = if max_scroll > 0.5 && body_rect.h > 16.0 {
        6.0
    } else {
        0.0
    };
    let scrollbar_track = if max_scroll > 0.5 && body_rect.h > 16.0 {
        Some(Rect::new(
            body_rect.x + body_rect.w - scrollbar_w - 3.0,
            body_rect.y + 4.0,
            scrollbar_w,
            (body_rect.h - 8.0).max(8.0),
        ))
    } else {
        None
    };
    let row_hit_w = if let Some(track) = scrollbar_track {
        (track.x - 2.0 - body_rect.x).max(20.0)
    } else {
        body_rect.w
    };

    let first_idx = (scroll / row_h).floor().max(0.0) as usize;
    let visible_slots = (body_rect.h / row_h).ceil().max(0.0) as usize + 2;
    let end_idx = (first_idx + visible_slots).min(rows.len());

    let sep_color = if dark_theme {
        Color::rgba8(160, 190, 220, 0.06) // Exact mockup `table.t td` separator
    } else {
        Color::rgba8(30, 52, 76, 0.08)
    };
    let win_text_col = if dark_theme {
        Color::rgb8(154, 167, 180) // Exact mockup `#9aa7b4`
    } else {
        Color::rgb8(92, 108, 124)
    };
    let local_text_col = if dark_theme {
        Color::rgb8(111, 125, 139) // Exact mockup `#6f7d8b`
    } else {
        Color::rgb8(136, 150, 164)
    };
    let cell_font_size = 11.0;

    for idx in first_idx..end_idx {
        let conn = rows[idx];
        let ry = body_rect.y + (idx as f32) * row_h - scroll;
        if ry + row_h <= body_rect.y || ry >= body_rect.y + body_rect.h {
            continue;
        }

        // Clipped hit rect so partially visible rows never steal clicks outside the table body.
        let hit_top = ry.max(body_rect.y);
        let hit_bot = (ry + row_h).min(body_rect.y + body_rect.h);
        let row_hit_rect = Rect::new(body_rect.x, hit_top, row_hit_w, (hit_bot - hit_top).max(0.0));
        let is_sel = selected_idx == Some(idx);
        let is_hov = hover.is_some_and(|pt| row_hit_rect.contains(pt));

        // Mockup row styling:
        // - SUS: faint `rgba(255,77,61,.07)` + 3 px red left bar
        // - UNUSUAL: faint `rgba(255,181,71,.05)` + 3 px amber left bar
        // - NEW: NO row background tint, ONLY 3 px blue left bar
        // - WIN & LOCAL: muted text
        let (base_bg, accent_bar, fg) = match conn.verdict {
            Verdict::Suspicious => (
                Some(if dark_theme {
                    Color::rgba8(255, 77, 61, 0.07)
                } else {
                    Color::rgba8(255, 77, 61, 0.10)
                }),
                Some(c.red),
                c.text,
            ),
            Verdict::Unusual => (
                Some(if dark_theme {
                    Color::rgba8(255, 181, 71, 0.05)
                } else {
                    Color::rgba8(255, 181, 71, 0.09)
                }),
                Some(c.amber),
                c.text,
            ),
            _ if conn.is_new_destination => (None, Some(c.blue), c.text),
            Verdict::App => (None, None, c.text),
            Verdict::WindowsCommon => (None, None, win_text_col),
            Verdict::Local => (None, None, local_text_col),
        };

        let row_ht = conn_hover_t(anim, ConnectionsHit::SelectRow(idx), is_hov);
        let row_bg = if is_sel {
            let sel_alpha = if matches!(conn.verdict, Verdict::Suspicious | Verdict::Unusual) {
                if dark_theme { 0.10 } else { 0.16 }
            } else if dark_theme {
                0.09
            } else {
                0.14
            };
            Some(c.blue.with_alpha(sel_alpha))
        } else if row_ht > 0.01 {
            let hov_col = if dark_theme {
                Color::rgba8(255, 255, 255, 0.04)
            } else {
                Color::rgba8(20, 40, 60, 0.05)
            };
            let rest = base_bg.unwrap_or(hov_col.with_alpha(0.0));
            Some(lerp_color(rest, hov_col, row_ht))
        } else {
            base_bg
        };

        if let Some(bg) = row_bg {
            shapes.push(Shape::Rect {
                x: body_rect.x,
                y: ry,
                w: body_rect.w,
                h: row_h,
                fill: Some(Brush::Solid(bg)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        if let Some(bar_col) = accent_bar {
            shapes.push(Shape::Rect {
                x: body_rect.x,
                y: ry,
                w: 3.0,
                h: row_h,
                fill: Some(Brush::Solid(bar_col)),
                stroke: None,
                blend: BlendMode::Normal,
            });
        }
        shapes.push(Shape::Line {
            from: Point::new(body_rect.x, ry + row_h),
            to: Point::new(body_rect.x + body_rect.w, ry + row_h),
            color: sep_color,
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        });

        let base_y = ry + row_h * 0.5 + 4.0;
        let mut tx = inner.x + TABLE_LEFT_PAD;

        // Col 0: TIME
        let w0 = col_widths[0];
        let time_str = fmt_unix_hms(conn.first_seen_unix_ms);
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&time_str, (w0 - CELL_RIGHT_GAP).max(8.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        tx += w0;

        // Col 1: VERDICT pill (`span.v`)
        let w1 = col_widths[1];
        push_verdict_pill(
            shapes,
            tx,
            ry + (row_h - 18.0) * 0.5,
            conn.verdict,
            conn.is_new_destination,
            c,
        );
        tx += w1;

        // Col 2: DIR
        let w2 = col_widths[2];
        let dir_str = conn.direction.to_string();
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&dir_str, (w2 - 4.0).max(8.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: fg,
            align: TextAlign::Left,
        });
        tx += w2;

        // Col 3: PROTO
        let w3 = col_widths[3];
        let proto_str = conn.key.proto.to_string();
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&proto_str, (w3 - 4.0).max(8.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: fg,
            align: TextAlign::Left,
        });
        tx += w3;

        // Col 4: PROCESS (PID) · svc (process name in row `fg`, PID & service in muted text)
        let w4 = col_widths[4];
        let proc_avail = (w4 - CELL_RIGHT_GAP).max(12.0);
        let proc_drawn = truncate_text_to_width(&conn.process_name, proc_avail, cell_font_size, FontWeight::Normal);
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: proc_drawn.clone(),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: fg,
            align: TextAlign::Left,
        });
        if proc_drawn == conn.process_name {
            let name_w = measure_text_w(&proc_drawn, cell_font_size, FontWeight::Normal) + 3.0;
            let rem_w = proc_avail - name_w;
            if rem_w > 18.0 {
                let suffix = match conn.service_name.as_deref().filter(|s| !s.is_empty()) {
                    Some(svc) => format!("({}) · {svc}", conn.key.pid),
                    None => format!("({})", conn.key.pid),
                };
                shapes.push(Shape::Text {
                    pos: Point::new(tx + name_w, base_y),
                    text: truncate_text_to_width(&suffix, rem_w, cell_font_size, FontWeight::Normal),
                    size: cell_font_size,
                    weight: FontWeight::Normal,
                    color: c.muted,
                    align: TextAlign::Left,
                });
            }
        }
        tx += w4;

        // Col 5: REMOTE
        let w5 = col_widths[5];
        let remote_str = conn.key.remote_addr.to_string();
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&remote_str, (w5 - CELL_RIGHT_GAP).max(12.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: fg,
            align: TextAlign::Left,
        });
        tx += w5;

        // Col 6: DOMAIN
        let w6 = col_widths[6];
        let (dom_str, dom_col) = match conn.domain.as_deref().filter(|d| !d.is_empty()) {
            Some(d) => (d, fg),
            None => ("—", c.muted),
        };
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(dom_str, (w6 - CELL_RIGHT_GAP).max(12.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: dom_col,
            align: TextAlign::Left,
        });
        tx += w6;

        // Col 7: PORT
        let w7 = col_widths[7];
        let (port_str, port_col) = if conn.key.remote_port > 0 {
            (conn.key.remote_port.to_string(), fg)
        } else {
            ("—".to_string(), c.muted)
        };
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&port_str, (w7 - 4.0).max(8.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: port_col,
            align: TextAlign::Left,
        });
        tx += w7;

        // Col 8: SENT / RECV
        let w8 = col_widths[8];
        let bytes_str = format!(
            "{} / {}",
            fmt_bytes_short(conn.bytes_sent),
            fmt_bytes_short(conn.bytes_recv)
        );
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: truncate_text_to_width(&bytes_str, (w8 - CELL_RIGHT_GAP).max(12.0), cell_font_size, FontWeight::Normal),
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: fg,
            align: TextAlign::Left,
        });
        tx += w8;

        // Col 9: PATH (shortened keeping the end, e.g. `…\app\claude.exe`)
        let w9 = col_widths[9];
        let path_disp = match conn.process_path.as_deref().filter(|p| !p.is_empty()) {
            Some(p) => shorten_path_to_width(p, (w9 - CELL_RIGHT_GAP).max(12.0), cell_font_size),
            None => "—".to_string(),
        };
        shapes.push(Shape::Text {
            pos: Point::new(tx, base_y),
            text: path_disp,
            size: cell_font_size,
            weight: FontWeight::Normal,
            color: c.muted,
            align: TextAlign::Left,
        });
        tx += w9;

        // Col 10: REASON (reasons joined with ` · ` like mockup; blank when none)
        let w10 = col_widths[10];
        if !conn.reasons.is_empty() {
            let reason_str = conn
                .reasons
                .iter()
                .map(|(r, _)| r.format(lang))
                .collect::<Vec<_>>()
                .join(" · ");
            shapes.push(Shape::Text {
                pos: Point::new(tx, base_y),
                text: truncate_text_to_width(&reason_str, (w10 - 10.0).max(12.0), cell_font_size, FontWeight::Normal),
                size: cell_font_size,
                weight: FontWeight::Normal,
                color: c.muted,
                align: TextAlign::Left,
            });
        }

        if row_hit_rect.h > 0.5 {
            hit_targets.push((ConnectionsHit::SelectRow(idx), row_hit_rect));
        }
    }

    if let Some(track) = scrollbar_track {
        push_scrollbar(shapes, track, scroll, max_scroll, body_rect.h, dark_theme);
        // Slightly widen the hit target so grabbing the 6 px thumb is effortless.
        let hit_track = Rect::new(track.x - 4.0, track.y, track.w + 7.0, track.h);
        hit_targets.push((ConnectionsHit::TableScrollbar, hit_track));
    }

    shapes.push(Shape::PopClip);
    shapes.push(Shape::PopClip);

    TableBuildResult {
        body_rect,
        scrollbar_track,
        max_scroll,
        col_widths,
    }
}

/// Convert a pointer Y coordinate along `track` into a clamped vertical scroll offset.
pub fn table_scroll_from_y(track: Rect, y: f32, max_scroll: f32) -> f32 {
    if track.h <= 0.0 || max_scroll <= 0.0 || !y.is_finite() {
        return 0.0;
    }
    let frac = ((y - track.y) / track.h).clamp(0.0, 1.0);
    frac * max_scroll
}

#[allow(clippy::too_many_arguments)]
fn push_detail_panel(
    shapes: &mut Vec<Shape>,
    hit_targets: &mut Vec<(ConnectionsHit, Rect)>,
    panel: Rect,
    selected: Option<&ConnectionDto>,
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
    shapes.push(Shape::Text {
        pos: Point::new(inner_x, y + 18.0),
        text: truncate_text_to_width(&conn.process_name, inner_w, 17.0, FontWeight::SemiBold),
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
        .unwrap_or_else(|| t(lang, StrKey::PathUnavailable));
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

        for (reason, weight) in weighted_reasons {
            let row_y = y + 13.0;
            let reason_text = reason.format(lang);
            shapes.push(Shape::Text {
                pos: Point::new(inner_x, row_y),
                text: truncate_text_to_width(&reason_text, label_w, 10.5, FontWeight::Normal),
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
        let btn_ht = if disabled {
            0.0
        } else {
            conn_hover_t(anim, hit, is_hov)
        };
        push_button_anim(shapes, br, label, primary, btn_ht, disabled, c);
        if !disabled && visible_in_panel {
            hit_targets.push((hit, br));
        }
        bx += bw + btn_gap;
    }
    y += btn_h + 16.0;

    let total_content_h = (y + scroll) - panel.y;
    let detail_max_scroll = (total_content_h - panel.h).max(0.0);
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::model::ConnectionKey;
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    fn mk_conn(
        proc_name: &str,
        path: Option<&str>,
        service: Option<&str>,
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
            process_path: path.map(str::to_string),
            parent_name: Some("cmd.exe".to_string()),
            service_name: service.map(str::to_string),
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
    fn column_width_solver_fills_panel_at_normal_wide_and_narrow_widths() {
        // 1440 px window table (~1018 DIP) and 2000 px window table (~1578 DIP)
        let w_1440 = solve_connection_column_widths(1018.0);
        let w_2000 = solve_connection_column_widths(1578.0);
        let w_narrow = solve_connection_column_widths(600.0);

        assert!((w_1440.iter().sum::<f32>() - 1018.0).abs() < 0.1);
        assert!((w_2000.iter().sum::<f32>() - 1578.0).abs() < 0.1);
        assert!((w_narrow.iter().sum::<f32>() - 600.0).abs() < 0.1);

        // Fixed columns stay exact at 1440 and 2000 (indices 0,1,2,3,7,8).
        for idx in [0, 1, 2, 3, 7, 8] {
            assert_eq!(w_1440[idx], w_2000[idx], "fixed col {idx} should not grow");
            assert_eq!(w_1440[idx], COL_SPECS[idx].min_w);
        }

        // Flex columns (Process=4, Remote=5, Domain=6, Path=9, Reason=10) grow on wide windows.
        for idx in [4, 5, 6, 9, 10] {
            assert!(
                w_2000[idx] > w_1440[idx],
                "flex col {idx} should expand on 2000px window"
            );
        }
        // Remote caps at 152 DIP so Reason & Path get generous room on 2000px windows.
        assert!((w_2000[5] - 152.0).abs() < 0.1);
        assert!(w_2000[10] > 300.0, "Reason column should be wide on 2000px window");

        // Degenerate inputs never panic or emit NaN.
        for bad in [0.0, -50.0, f32::NAN, f32::INFINITY] {
            let w = solve_connection_column_widths(bad);
            assert!(w.iter().all(|v| *v == 0.0));
        }
    }

    #[test]
    fn path_shortening_keeps_end_of_path_and_fits_width() {
        let deep = r"C:\Users\ahmad\AppData\Local\AnthropicClaude\app\claude.exe";

        // Wide column fits full path unchanged.
        assert_eq!(shorten_path_to_width(deep, 600.0, 11.0), deep);

        // Medium column keeps trailing folder + filename (`…\app\claude.exe`).
        let target_w = measure_text_w(r"…\app\claude.exe", 11.0, FontWeight::Normal) + 4.0;
        let mid = shorten_path_to_width(deep, target_w, 11.0);
        assert_eq!(mid, r"…\app\claude.exe");
        assert!(measure_text_w(&mid, 11.0, FontWeight::Normal) <= target_w);

        // Narrower column keeps filename (`…\claude.exe`).
        let narrow_w = measure_text_w(r"…\claude.exe", 11.0, FontWeight::Normal) + 4.0;
        let narrow = shorten_path_to_width(deep, narrow_w, 11.0);
        assert_eq!(narrow, r"…\claude.exe");

        // Ultra-narrow column keeps trailing chars of the filename with leading `…`.
        let tiny_w = 55.0;
        let tiny = shorten_path_to_width(deep, tiny_w, 11.0);
        assert!(tiny.starts_with('…'));
        assert!(tiny.ends_with(".exe"));
        assert!(measure_text_w(&tiny, 11.0, FontWeight::Normal) <= tiny_w + 0.1);

        // Empty path returns an em-dash; Unicode paths never panic.
        assert_eq!(shorten_path_to_width("", 120.0, 11.0), "—");
        let uni = shorten_path_to_width(r"C:\Users\日本語\アプリ\tool.exe", 95.0, 11.0);
        assert!(uni.ends_with("tool.exe"));
    }

    #[test]
    fn filtering_respects_verdict_direction_history_loopback_and_path_search() {
        let conns = vec![
            mk_conn(
                "updater_x.exe",
                Some(r"C:\Users\user\AppData\Local\Temp\updater_x.exe"),
                None,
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
                Some(r"C:\Windows\System32\svchost.exe"),
                Some("RemoteRegistry"),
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
                "claude.exe",
                Some(r"C:\Users\ahmad\AppData\Local\AnthropicClaude\app\claude.exe"),
                None,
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
                Some(r"C:\Program Files\PostgreSQL\16\bin\postgres.exe"),
                None,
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
                Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                None,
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

        // Search by domain (case-insensitive)
        let f_q = ConnectionsFilterState {
            history_mode: true,
            query: "MARKETPLACE".to_string(),
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_q), vec![2]);

        // Search by port
        let f_port = ConnectionsFilterState {
            history_mode: true,
            query: "4444".to_string(),
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_port), vec![0]);

        // Search by file path segment (e.g. folder name inside `process_path`)
        let f_path = ConnectionsFilterState {
            history_mode: true,
            query: "anthropicclaude".to_string(),
            ..Default::default()
        };
        assert_eq!(filter_connection_indices(&conns, &f_path), vec![2]);
    }

    #[test]
    fn table_row_hit_testing_scrolling_and_footer_bounds_work_at_all_sizes() {
        let conns: Vec<ConnectionDto> = (0..40)
            .map(|i| {
                mk_conn(
                    if i == 0 { "updater_x.exe" } else { "svchost.exe" },
                    Some(r"C:\Users\user\AppData\Local\Temp\updater_x.exe"),
                    if i == 1 { Some("RemoteRegistry") } else { None },
                    Direction::Outbound,
                    if i == 0 {
                        Verdict::Suspicious
                    } else if i == 1 {
                        Verdict::Unusual
                    } else {
                        Verdict::App
                    },
                    i == 2,
                    false,
                    Some("api.example.org"),
                    443,
                    if i == 0 { 87 } else { 0 },
                    if i == 0 {
                        vec![
                            ("Unsigned binary in temp folder", 40),
                            ("Suspicious port 4444", 30),
                            ("Raw IP, no DNS lookup", 17),
                        ]
                    } else {
                        vec![]
                    },
                )
            })
            .collect();
        let row_refs: Vec<&ConnectionDto> = conns.iter().collect();
        let filter = ConnectionsFilterState::default();

        for (w, h) in [(1440.0, 900.0), (2000.0, 1000.0), (960.0, 560.0)] {
            let frame = layout_frame(
                &FrameInput {
                    active_tab: Tab::Connections,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: LanguageSetting::En,
                    paused: false,
                    maximized: false,
                    status: StatusBarData::default(),
                    hover: None,
                },
                (w, h),
            );
            let layout = layout_connections_tab(
                &ConnectionsLayoutInput {
                    filter: &filter,
                    counts: [40, 1, 1, 1, 37, 0],
                    rows: &row_refs,
                    selected_row_idx: Some(0),
                    table_scroll: 0.0,
                    selected: Some(&conns[0]),
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: LanguageSetting::En,
                    hover: None,
                    detail_scroll: 0.0,
                    draw_search_text: true,
                },
                frame.content_rect,
                frame.eye_rect,
                (w, h),
            );
            assert!(all_shapes_finite(&layout.shapes));
            // Footer baseline + 4px descenders must stay strictly inside `content_rect`.
            assert!(
                layout.footer_baseline_y + 4.0 <= frame.content_rect.y + frame.content_rect.h,
                "footer clipped at {w}x{h}: foot_y={}, content_bottom={}",
                layout.footer_baseline_y,
                frame.content_rect.y + frame.content_rect.h
            );
            // Every hit target hits back at its center (including visible table rows).
            for &(hit, rect) in &layout.hit_targets {
                assert_eq!(hit_test_connections(&layout, rect.center()), Some(hit));
            }
            assert!(
                layout
                    .hit_targets
                    .iter()
                    .any(|(h, _)| *h == ConnectionsHit::SelectRow(0)),
                "row 0 should be hit-testable at top scroll"
            );
            assert!(layout.table_max_scroll > 0.0, "40 rows should scroll at {w}x{h}");
        }

        // Scrolling down shifts which rows are hit-testable at the top of the table body.
        let frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Connections,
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
        let scrolled = layout_connections_tab(
            &ConnectionsLayoutInput {
                filter: &filter,
                counts: [40, 1, 1, 1, 37, 0],
                rows: &row_refs,
                selected_row_idx: Some(10),
                table_scroll: CONN_TABLE_ROW_H * 10.0,
                selected: Some(&conns[10]),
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
        let first_row_pt = Point::new(
            scrolled.table_body_rect.x + 60.0,
            scrolled.table_body_rect.y + CONN_TABLE_ROW_H * 0.5,
        );
        assert_eq!(
            hit_test_connections(&scrolled, first_row_pt),
            Some(ConnectionsHit::SelectRow(10))
        );

        let details = format_connection_details(&conns[0]);
        assert!(details.contains("updater_x.exe"));
        assert!(details.contains("203.0.113.77:443"));
        assert!(details.contains("Unsigned binary in temp folder (+40)"));
        assert!(details.contains("Parent: cmd.exe"));
    }
}
