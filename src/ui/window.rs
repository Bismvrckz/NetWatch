//! Main dashboard window for the separate **UI process** (`netwatch.exe --ui`) and
//! offline preview (`examples/ui_preview.rs`).
//!
//! Architecture (R4 + V1–V5 + P-polish):
//! - Direct2D renders the entire window frame (`layout::frame`), frosted blurred-eye glass
//!   panels (`CLSID_D2D1GaussianBlur`), Overview charts (`overview`), and all dashboard tabs
//!   including the virtualized responsive Connections table (`tabs::connections`).
//! - The single native Win32 child control is the dark search `Edit` box (`hwnd_search`)
//!   reused across Connections, Processes, and Log for native text editing / IME / copy-paste.
//! - Redraws happen **only** on new snapshots (1×/s), window resize/DPI change, scroll/click,
//!   or when mouse hover actually changes an interactive element — never a continuous 60 fps loop.
//! - Closing the window exits the UI process completely so GPU/D2D memory returns to the OS.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;
use chrono::NaiveDate;
use windows::core::{HSTRING, PCWSTR, w};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWM_TIMING_INFO, DwmFlush, DwmGetCompositionTimingInfo};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, CreateSolidBrush, DeleteObject, EndPaint, HBRUSH, HDC, HFONT,
    InvalidateRect, PAINTSTRUCT, ScreenToClient, SetBkColor, SetTextColor, ValidateRect,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    EM_SETCUEBANNER, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, WC_EDITW,
    WM_MOUSELEAVE,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, GetSystemMetricsForDpi,
    SetProcessDpiAwarenessContext, SystemParametersInfoForDpi,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SetFocus, TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN, VK_END,
    VK_ESCAPE, VK_HOME, VK_NEXT, VK_PRIOR, VK_RETURN, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CREATESTRUCTW, CW_USEDEFAULT, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, EN_CHANGE, ES_AUTOHSCROLL, GWLP_USERDATA,
    GetClientRect, GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextW,
    HMENU, HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTCLIENT, HTLEFT, HTMAXBUTTON,
    HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, IDC_ARROW, IDC_HAND, IsIconic, IsWindowVisible,
    IsZoomed, KillTimer,
    LoadCursorW, LoadIconW, MF_STRING, MINMAXINFO, MSG, MoveWindow, MsgWaitForMultipleObjects,
    NCCALCSIZE_PARAMS, NONCLIENTMETRICSW, PM_REMOVE, PeekMessageW, PostMessageW, PostQuitMessage,
    QS_ALLINPUT, RegisterClassW, SIZE_MINIMIZED,
    SM_CXPADDEDBORDER, SM_CXSCREEN, SM_CXSIZEFRAME, SM_CYSCREEN, SM_CYSIZEFRAME,
    SPI_GETNONCLIENTMETRICS, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE, SW_SHOW,
    SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SendMessageW, SetCursor, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TPM_LEFTALIGN, TPM_TOPALIGN,
    TrackPopupMenu, TranslateMessage, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLOREDIT, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE,
    WM_NCHITTEST, WM_NCLBUTTONDOWN, WM_NCLBUTTONUP, WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WM_PAINT,
    WM_QUIT, WM_RBUTTONUP, WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_SHOWWINDOW, WM_SIZE,
    WM_TIMER, WM_WTSSESSION_CHANGE, WNDCLASSW, WS_CHILD, WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW,
    WS_TABSTOP,
};

use crate::config::{
    DashboardEffects, LanguageSetting, SettingsConfig, ThemeSetting, sanitize_settings,
};
use crate::default_trust::active_default_publishers;
use crate::ipc::pipe::ClientConnection;
use crate::ipc::protocol::{ConnectionDto, SnapshotDto, UiToCore, WhitelistDto};
use crate::model::ConnectionKey;
use crate::strings::{StrKey, t};
use crate::ui::anim::{
    AnimBank, AnimKey, DUR_BEAM_CARD_MS, TAB_FADE_FROM, DUR_DETAIL_FADE_MS,
    DUR_MODAL_MS, DUR_SEGMENT_MS, DUR_TAB_FADE_MS, DUR_TAB_SLIDE_MS, DUR_TOGGLE_MS, FramePacing,
    SEG_CONN_DIR, SEG_CONN_MODE, SEG_LOG_RANGE, SEG_PROCS_SORT, SEG_SET_EFFECTS, SEG_SET_HASH, SEG_SET_KEEP_LOG,
    SEG_SET_LANG, SEG_SET_THEME, SEG_SET_TRUSTED, TOGGLE_FLAG_NEW_DEST, TOGGLE_NOTIFY_LOST,
    TOGGLE_NOTIFY_SUS, TOGGLE_NOTIFY_UNUSUAL, TOGGLE_OPEN_DASHBOARD_ON_START, TOGGLE_QUIET_HOURS,
    TOGGLE_START_WITH_WINDOWS, TOGGLE_WFP_AUDIT, choose_frame_pacing, vblank_divisor,
};
use crate::ui::d2d::{D2dRenderer, ScrollingStripParams};
use crate::ui::data_source::{PipeDataSource, UiDataSource, UiEvent};
use crate::ui::effects::{
    EffectsMode, animations_enabled, choose_effects, is_remote_session,
    register_wts_session_notification, system_animations_enabled,
    unregister_wts_session_notification,
};
use crate::ui::layout::beams::{BEAM_HIT_RADIUS_X, BeamHit, BeamsData, hit_test_beam};
use crate::ui::layout::beams_motion::BeamsInterpolator;
use crate::ui::layout::events::{EventsAnimParams, EventsData, EventsInterpolator};
use crate::ui::layout::flow::FlowData;
use crate::ui::layout::frame::{
    ConfirmModalHit, ConfirmModalInput, ConfirmModalLayout, FrameHit, FrameInput, FrameLayout,
    NcHitZone, RESIZE_BORDER_DIP, Tab, classify_nc_hit, frame_colors, frame_hit_hover_id,
    hit_test_confirm_modal, hit_test_frame, layout_confirm_modal, layout_frame,
    layout_frame_animated, modal_hit_hover_id,
};
use crate::ui::overview::{
    OverviewHoverSig, build_overview_events_strip_shapes,
    layout_overview_events_overlay_only, layout_overview_split, layout_overview_tab_animated,
    layout_overview_tab_with_selection, snapshot_to_beams_at, snapshot_to_events_lang,
    snapshot_to_flow_lang, snapshot_to_status,
};
use crate::ui::shapes::{BlendMode, Point, Shape, multiply_shapes_alpha};
use crate::ui::tabs::connections::{
    CONN_TABLE_ROW_H, ConnectionsFilterState, ConnectionsHit, ConnectionsLayout,
    ConnectionsLayoutInput, DirectionFilter, conn_hit_hover_id, count_verdicts,
    filter_connection_indices, format_connection_details_lang, hit_test_connections,
    layout_connections_tab, layout_connections_tab_animated, table_scroll_from_y,
};
use crate::ui::tabs::log::{
    LogHit, LogLayout, LogLayoutInput, LogRange, LogTabState, export_logs_to_csv,
    export_logs_to_jsonl, hit_test_log, layout_log_tab, layout_log_tab_animated, log_hit_hover_id,
};
use crate::ui::tabs::processes::{
    ProcessSort, ProcessesHit, ProcessesLayout, ProcessesLayoutInput, ProcessesTabState,
    hit_test_processes, layout_processes_tab, layout_processes_tab_animated, procs_hit_hover_id,
};
use crate::ui::tabs::settings::{
    SettingsHit, SettingsLayout, SettingsLayoutInput, SettingsTabState, SliderKind, trusted_tab_index, hash_provider_idx,
    hit_test_settings, layout_settings_tab_animated, settings_hit_hover_id, slider_value_from_x,
};
use crate::ui::theme::{self, Palette, ThemeMode};
use crate::ui::win_actions;

pub const WINDOW_CLASS_NAME: &str = "NetWatchMainWindow";

const IDT_IPC_POLL: usize = 1;
const IPC_POLL_MS: u32 = 100;

const IDC_SEARCH_EDIT: i32 = 210;
const IDM_CTX_TRUST_PROC: usize = 3001;
const IDM_CTX_TRUST_DEST: usize = 3002;
const IDM_CTX_QUARANTINE: usize = 3003;

/// Default window size in DIP matching the 1440×900 dashboard mockup.
const DEFAULT_WIDTH_DIP: i32 = 1440;
const DEFAULT_HEIGHT_DIP: i32 = 900;

/// Minimum usable dashboard window size in DIP (enforced via `WM_GETMINMAXINFO`).
pub const MIN_WIDTH_DIP: i32 = 960;
pub const MIN_HEIGHT_DIP: i32 = 600;

/// Compute the DPI-scaled minimum window track size in physical pixels.
pub fn min_window_track_size(dpi: u32) -> (i32, i32) {
    let safe_dpi = dpi.max(96) as i64;
    let w = ((MIN_WIDTH_DIP as i64 * safe_dpi + 48) / 96) as i32;
    let h = ((MIN_HEIGHT_DIP as i64 * safe_dpi + 48) / 96) as i32;
    (w, h)
}

/// Full-window scene configuration shared between live `WM_PAINT` and offscreen `--png` previews.
#[derive(Debug, Clone)]
pub struct DashboardSceneInput<'a> {
    pub snapshot: &'a SnapshotDto,
    pub flow: &'a FlowData,
    pub beams: &'a BeamsData,
    pub events: &'a EventsData,
    pub active_tab: Tab,
    pub dark_theme: bool,
    pub effects: EffectsMode,
    pub paused: bool,
    pub maximized: bool,
    pub disconnected: bool,
    pub hover: Option<Point>,
    /// Optional pinned/selected alert beam ID in Overview ("Connection activity").
    pub selected_overview_beam: Option<u64>,
    pub conn_filter: &'a ConnectionsFilterState,
    pub conn_counts: [usize; 6],
    /// Optional pre-filtered indices into `snapshot.connections` (avoids re-filtering on hover/scroll).
    pub conn_filtered_indices: Option<&'a [usize]>,
    pub selected_conn: Option<&'a ConnectionDto>,
    pub selected_conn_row_idx: Option<usize>,
    pub conn_table_scroll: f32,
    pub conn_detail_scroll: f32,
    pub procs_state: &'a ProcessesTabState,
    pub log_state: &'a LogTabState,
    pub log_retention_days: u64,
    pub today: NaiveDate,
    pub settings: &'a SettingsConfig,
    pub whitelist: &'a WhitelistDto,
    pub settings_state: &'a SettingsTabState,
    /// When `true` (offscreen PNG export), draws search box placeholder/query text with Direct2D
    /// because WIC bitmap targets do not capture the native Win32 Edit control.
    pub draw_offscreen_table: bool,
}

/// Output of [`build_dashboard_scene`]: shapes to draw plus layout metadata for hit-testing.
pub struct DashboardScene {
    pub shapes: Vec<Shape>,
    pub frame: FrameLayout,
    pub conn_layout: Option<ConnectionsLayout>,
    pub procs_layout: Option<ProcessesLayout>,
    pub log_layout: Option<LogLayout>,
    pub settings_layout: Option<SettingsLayout>,
    pub overview_hover: OverviewHoverSig,
    pub has_strand_hover: bool,
    pub beams_canvas_origin: Point,
    pub beam_hits: Vec<BeamHit>,
    pub hovered_clickable: bool,
}

/// Pure scene builder used by both live `WM_PAINT` and `examples/ui_preview.rs --png`.
pub fn build_dashboard_scene(
    input: &DashboardSceneInput<'_>,
    size_dip: (f32, f32),
) -> DashboardScene {
    build_dashboard_scene_animated(input, size_dip, None)
}

/// Animated variant of [`build_dashboard_scene`] driving eased hover highlights, sliding tab and
/// segmented-control pills, sliding toggle knobs, and tab/detail fade-ins from `anim`.
pub fn build_dashboard_scene_animated(
    input: &DashboardSceneInput<'_>,
    size_dip: (f32, f32),
    anim: Option<&AnimBank>,
) -> DashboardScene {
    let lang = input.settings.language;
    let status = snapshot_to_status(input.snapshot, input.disconnected);
    let mut frame = layout_frame_animated(
        &FrameInput {
            active_tab: input.active_tab,
            dark_theme: input.dark_theme,
            effects: input.effects,
            lang,
            paused: input.paused,
            maximized: input.maximized,
            status,
            hover: input.hover,
        },
        size_dip,
        anim,
    );

    let mut shapes = std::mem::take(&mut frame.shapes);
    let mut conn_layout = None;
    let mut procs_layout = None;
    let mut log_layout = None;
    let mut settings_layout = None;
    let mut overview_hover = OverviewHoverSig::default();
    let mut has_strand_hover = false;
    let mut beams_canvas_origin = Point::new(0.0, 0.0);
    let mut beam_hits = Vec::new();
    let mut hovered_clickable = frame.hovered.is_some();

    // When the window is tiny (smaller than the frame's minimum chrome threshold), skip tab
    // layout completely so no tab ever runs with a zero-sized content rect.
    if frame.content_rect.w < 1.0 || frame.content_rect.h < 1.0 {
        return DashboardScene {
            shapes,
            frame,
            conn_layout: None,
            procs_layout: None,
            log_layout: None,
            settings_layout: None,
            overview_hover,
            has_strand_hover,
            beams_canvas_origin,
            beam_hits,
            hovered_clickable,
        };
    }

    let tab_shapes_start = shapes.len();

    match input.active_tab {
        Tab::Overview => {
            let beam_card_t = anim.map_or(1.0, AnimBank::beam_card_appear);
            let ov = layout_overview_tab_animated(
                input.flow,
                input.beams,
                input.events,
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                input.hover,
                input.selected_overview_beam,
                input.dark_theme,
                input.effects,
                lang,
                EventsAnimParams::default(),
                beam_card_t,
            );
            overview_hover = ov.hover_sig;
            has_strand_hover = ov.beams_layout.hovered_strand.is_some();
            beams_canvas_origin = ov.beams_canvas_origin;
            if ov.beams_layout.hovered_beam.is_some() {
                hovered_clickable = true;
            }
            beam_hits = ov.beams_layout.beam_hits;
            shapes.extend(ov.shapes);
        }
        Tab::Connections => {
            let owned_indices;
            let indices: &[usize] = match input.conn_filtered_indices {
                Some(pre) => pre,
                None => {
                    owned_indices =
                        filter_connection_indices(&input.snapshot.connections, input.conn_filter);
                    &owned_indices
                }
            };
            let row_refs: Vec<&ConnectionDto> = indices
                .iter()
                .filter_map(|&i| input.snapshot.connections.get(i))
                .collect();
            let sel_idx = input
                .selected_conn_row_idx
                .filter(|&i| i < row_refs.len())
                .or_else(|| (!row_refs.is_empty()).then_some(0));
            let selected_for_panel = input
                .selected_conn
                .or_else(|| sel_idx.and_then(|i| row_refs.get(i).copied()));

            let mut layout = layout_connections_tab_animated(
                &ConnectionsLayoutInput {
                    filter: input.conn_filter,
                    counts: input.conn_counts,
                    rows: &row_refs,
                    selected_row_idx: sel_idx,
                    table_scroll: input.conn_table_scroll,
                    selected: selected_for_panel,
                    dark_theme: input.dark_theme,
                    effects: input.effects,
                    lang,
                    hover: input.hover,
                    detail_scroll: input.conn_detail_scroll,
                    draw_search_text: input.draw_offscreen_table,
                },
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                anim,
            );
            if layout.hovered.is_some() {
                hovered_clickable = true;
            }
            shapes.append(&mut layout.shapes);
            conn_layout = Some(layout);
        }
        Tab::Processes => {
            let mut layout = layout_processes_tab_animated(
                &ProcessesLayoutInput {
                    processes: &input.snapshot.processes,
                    process_bytes: &input.snapshot.process_bytes,
                    state: input.procs_state,
                    dark_theme: input.dark_theme,
                    effects: input.effects,
                    lang,
                    hover: input.hover,
                    draw_search_text: input.draw_offscreen_table,
                },
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                anim,
            );
            if layout.hovered.is_some() {
                hovered_clickable = true;
            }
            shapes.append(&mut layout.shapes);
            procs_layout = Some(layout);
        }
        Tab::Log => {
            let mut layout = layout_log_tab_animated(
                &LogLayoutInput {
                    state: input.log_state,
                    retention_days: input.log_retention_days,
                    today: input.today,
                    dark_theme: input.dark_theme,
                    effects: input.effects,
                    lang,
                    hover: input.hover,
                    draw_search_text: input.draw_offscreen_table,
                },
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                anim,
            );
            if layout.hovered.is_some() {
                hovered_clickable = true;
            }
            shapes.append(&mut layout.shapes);
            log_layout = Some(layout);
        }
        Tab::Settings => {
            let mut layout = layout_settings_tab_animated(
                &SettingsLayoutInput {
                    settings: input.settings,
                    whitelist: input.whitelist,
                    wfp_active: input.snapshot.wfp_active,
                    state: input.settings_state,
                    dark_theme: input.dark_theme,
                    effects: input.effects,
                    hover: input.hover,
                },
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                anim,
            );
            if layout.hovered.is_some() {
                hovered_clickable = true;
            }
            shapes.append(&mut layout.shapes);
            settings_layout = Some(layout);
        }
    }

    if let Some(a) = anim {
        let tab_fade = a.tab_fade();
        if tab_fade < 0.999 {
            multiply_shapes_alpha(&mut shapes[tab_shapes_start..], tab_fade);
        }
    }

    DashboardScene {
        shapes,
        frame,
        conn_layout,
        procs_layout,
        log_layout,
        settings_layout,
        overview_hover,
        has_strand_hover,
        beams_canvas_origin,
        beam_hits,
        hovered_clickable,
    }
}

/// Count connections per filter chip (`[All, Sus, Unusual, New, App, Windows]`).
pub fn count_connections_by_verdict(
    conns: &[ConnectionDto],
    history_mode: bool,
    hide_loopback: bool,
) -> [usize; 6] {
    count_verdicts(conns, history_mode, hide_loopback)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveModal {
    ResetLearnedState,
}

struct WindowState {
    source: Box<dyn UiDataSource>,
    disconnected: bool,
    last_snapshot: SnapshotDto,
    flow_data: FlowData,
    beams_interp: BeamsInterpolator,
    events_data: EventsData,
    events_interp: EventsInterpolator,
    overview_base_gen: u64,
    settings: SettingsConfig,
    whitelist: WhitelistDto,
    active_tab: Tab,
    paused: bool,
    maximized: bool,
    nc_max_pressed: bool,
    tracking_nc_mouse: bool,
    theme_mode: ThemeMode,
    remote_session: bool,
    hw_d2d_ok: bool,
    effects_mode: EffectsMode,
    wts_registered: bool,
    pal: Palette,
    edit_bg_brush: HBRUSH,
    dpi: u32,
    client_dip: (f32, f32),
    hover_pos: Option<Point>,
    tracking_mouse: bool,
    hovered_clickable: bool,
    last_frame_hit: Option<FrameHit>,
    last_conn_hit: Option<ConnectionsHit>,
    last_procs_hit: Option<ProcessesHit>,
    last_procs_chart_min: Option<usize>,
    last_log_hit: Option<LogHit>,
    last_settings_hit: Option<SettingsHit>,
    last_overview_hover: OverviewHoverSig,
    selected_overview_beam: Option<u64>,
    last_beam_hits: Vec<BeamHit>,
    last_beams_origin: Point,
    last_frame_layout: Option<FrameLayout>,
    last_conn_layout: Option<ConnectionsLayout>,
    last_procs_layout: Option<ProcessesLayout>,
    last_log_layout: Option<LogLayout>,
    last_settings_layout: Option<SettingsLayout>,
    confirm_modal: Option<ActiveModal>,
    last_modal_layout: Option<ConfirmModalLayout>,
    last_modal_hit: Option<ConfirmModalHit>,
    renderer: Option<D2dRenderer>,
    hwnd_search: HWND,
    last_search_px: Option<(i32, i32, i32, i32)>,
    last_search_visible: bool,
    updating_search_text: bool,
    font: HFONT,
    conn_filter: ConnectionsFilterState,
    conn_counts: [usize; 6],
    filtered_conn_indices: Vec<usize>,
    selected_conn_key: Option<ConnectionKey>,
    conn_table_scroll: f32,
    dragging_conn_scrollbar: bool,
    dragging_settings_scrollbar: bool,
    dragging_trusted_scrollbar: bool,
    conn_detail_scroll: f32,
    procs_state: ProcessesTabState,
    log_state: LogTabState,
    settings_state: SettingsTabState,
    anim: AnimBank,
    system_animations: bool,
    last_anim_tick: Instant,
    /// Display refresh rate (Hz) used to pick the vblank divisor; re-read about once a second.
    refresh_hz: f32,
    refresh_checked: Option<Instant>,
    was_animating: bool,
    pending_repaint: bool,
    is_hidden: bool,
    cursor_arrow: windows::Win32::UI::WindowsAndMessaging::HCURSOR,
    cursor_hand: windows::Win32::UI::WindowsAndMessaging::HCURSOR,
}

impl WindowState {
    fn px(&self, dip: f32) -> i32 {
        (dip * self.dpi as f32 / 96.0).round() as i32
    }

    fn is_dark(&self) -> bool {
        self.theme_mode.is_dark()
    }

    fn animations_instant(&self) -> bool {
        !animations_enabled(self.effects_mode, self.system_animations)
    }

    fn refresh_animation_policy(&mut self) {
        if self.animations_instant() {
            self.anim.finish_all();
            self.events_interp.finish();
            self.beams_interp.finish();
        }
    }

    fn bump_overview_base(&mut self) {
        self.overview_base_gen = self.overview_base_gen.wrapping_add(1);
    }

    fn snap_tab_indicator_to_current(&mut self) {
        self.anim.clear_tab_indicator();
    }

    fn recompute_effects(&mut self) -> bool {
        let next = choose_effects(
            self.settings.dashboard_effects,
            self.remote_session,
            self.hw_d2d_ok,
        );
        let changed = next != self.effects_mode;
        self.effects_mode = next;
        self.refresh_animation_policy();
        changed
    }

    fn filtered_connection(&self, row_idx: usize) -> Option<&ConnectionDto> {
        let &snap_idx = self.filtered_conn_indices.get(row_idx)?;
        self.last_snapshot.connections.get(snap_idx)
    }

    fn selected_connection(&self) -> Option<(usize, &ConnectionDto)> {
        if let Some(key) = &self.selected_conn_key {
            for (row_idx, &snap_idx) in self.filtered_conn_indices.iter().enumerate() {
                if let Some(conn) = self.last_snapshot.connections.get(snap_idx) {
                    if &conn.key == key {
                        return Some((row_idx, conn));
                    }
                }
            }
        }
        self.filtered_connection(0).map(|c| (0, c))
    }
}

impl Drop for WindowState {
    fn drop(&mut self) {
        self.renderer.take();
        unsafe {
            if !self.font.is_invalid() {
                let _ = DeleteObject(self.font.into());
            }
            if !self.edit_bg_brush.is_invalid() {
                let _ = DeleteObject(self.edit_bg_brush.into());
            }
        }
    }
}

/// Run the production UI window connected to `netwatch.exe` core over a named pipe.
pub fn run_ui_window(conn: ClientConnection) -> anyhow::Result<()> {
    run_ui_window_with_source(Box::new(PipeDataSource::new(conn)))
}

/// Run the dashboard window fed by any [`UiDataSource`] (production pipe or offline demo).
pub fn run_ui_window_with_source(source: Box<dyn UiDataSource>) -> anyhow::Result<()> {
    unsafe {
        // Opt into Per-Monitor DPI v2 so Direct2D and the ListView stay razor-sharp at 100/125/150%.
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let class_wide: Vec<u16> = WINDOW_CLASS_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let cursor_arrow = LoadCursorW(None, IDC_ARROW)?;
        let cursor_hand = LoadCursorW(None, IDC_HAND).unwrap_or(cursor_arrow);

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            hCursor: cursor_arrow,
            // Resource ID 1 = application icon embedded by build.rs (falls back to default in examples).
            hIcon: LoadIconW(Some(hinstance), PCWSTR(1 as *const u16)).unwrap_or_default(),
            lpszClassName: PCWSTR(class_wide.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let settings = SettingsConfig::default();
        // Follow Windows `AppsUseLightTheme` when ThemeSetting::System is selected (V5).
        let theme_mode = match settings.theme {
            ThemeSetting::Light => ThemeMode::Light,
            ThemeSetting::Dark => ThemeMode::Dark,
            ThemeSetting::System => ThemeMode::System,
        };

        let state = Box::new(WindowState {
            source,
            disconnected: false,
            last_snapshot: SnapshotDto::default(),
            flow_data: FlowData::default(),
            beams_interp: BeamsInterpolator::default(),
            events_data: EventsData::default(),
            events_interp: EventsInterpolator::new(),
            overview_base_gen: 1,
            settings,
            whitelist: WhitelistDto::default(),
            active_tab: Tab::Overview,
            paused: false,
            maximized: false,
            nc_max_pressed: false,
            tracking_nc_mouse: false,
            theme_mode,
            remote_session: is_remote_session(),
            hw_d2d_ok: false,
            effects_mode: EffectsMode::Full,
            wts_registered: false,
            pal: theme::palette(theme_mode.is_dark()),
            edit_bg_brush: HBRUSH::default(),
            dpi: 96,
            client_dip: (DEFAULT_WIDTH_DIP as f32, DEFAULT_HEIGHT_DIP as f32),
            hover_pos: None,
            tracking_mouse: false,
            hovered_clickable: false,
            last_frame_hit: None,
            last_conn_hit: None,
            last_procs_hit: None,
            last_procs_chart_min: None,
            last_log_hit: None,
            last_settings_hit: None,
            last_overview_hover: OverviewHoverSig::default(),
            selected_overview_beam: None,
            last_beam_hits: Vec::new(),
            last_beams_origin: Point::new(0.0, 0.0),
            last_frame_layout: None,
            last_conn_layout: None,
            last_procs_layout: None,
            last_log_layout: None,
            last_settings_layout: None,
            confirm_modal: None,
            last_modal_layout: None,
            last_modal_hit: None,
            renderer: None,
            hwnd_search: HWND::default(),
            last_search_px: None,
            last_search_visible: false,
            updating_search_text: false,
            font: HFONT::default(),
            conn_filter: ConnectionsFilterState::default(),
            conn_counts: [0; 6],
            filtered_conn_indices: Vec::new(),
            selected_conn_key: None,
            conn_table_scroll: 0.0,
            dragging_conn_scrollbar: false,
            dragging_settings_scrollbar: false,
            dragging_trusted_scrollbar: false,
            conn_detail_scroll: 0.0,
            procs_state: ProcessesTabState::default(),
            log_state: LogTabState::default(),
            settings_state: SettingsTabState::default(),
            anim: AnimBank::new(),
            system_animations: system_animations_enabled(),
            last_anim_tick: Instant::now(),
            refresh_hz: 60.0,
            refresh_checked: None,
            was_animating: false,
            pending_repaint: false,
            is_hidden: false,
            cursor_arrow,
            cursor_hand,
        });
        let state_ptr = Box::into_raw(state);

        let hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(class_wide.as_ptr()),
            w!("NetWatch"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            DEFAULT_WIDTH_DIP,
            DEFAULT_HEIGHT_DIP,
            None,
            None,
            Some(hinstance),
            Some(state_ptr.cast::<c_void>()),
        )?;

        // Scale initial 1440×900 DIP window to the monitor's DPI, clamped to fit the screen cleanly.
        let dpi = GetDpiForWindow(hwnd).max(96) as i32;
        let screen_w = GetSystemMetrics(SM_CXSCREEN).max(800);
        let screen_h = GetSystemMetrics(SM_CYSCREEN).max(600);
        let init_w = (DEFAULT_WIDTH_DIP * dpi / 96).min(screen_w - 40);
        let init_h = (DEFAULT_HEIGHT_DIP * dpi / 96).min(screen_h - 60);
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            init_w,
            init_h,
            SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE | SWP_FRAMECHANGED,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);

        // Display-driven message loop (D1a):
        // - Nothing animating (`FramePacing::Idle`): block inside `GetMessageW` (~0% CPU).
        // - Otherwise render one frame, then wait `divisor` vblanks with `DwmFlush()`. The divisor is
        //   the whole number of refreshes closest to ~60 fps (170 Hz -> every 3rd vblank), so every
        //   frame interval is identical. The old 25 fps sleep timer drifted against a 170 Hz screen
        //   and against Windows' 15.6 ms timer tick, which the owner saw as stutter.
        let mut msg = MSG::default();
        loop {
            refresh_display_rate(&mut *state_ptr);
            let pacing = current_frame_pacing(hwnd, &*state_ptr);
            let divisor = match pacing {
                FramePacing::Idle => {
                    (*state_ptr).was_animating = false;
                    let gm = GetMessageW(&mut msg, None, 0, 0);
                    if !gm.as_bool() || gm.0 == -1 {
                        break;
                    }
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                    continue;
                }
                FramePacing::DisplaySync => vblank_divisor((*state_ptr).refresh_hz),
                FramePacing::VBlankDivisor { divisor } => divisor,
            };

            let mut quit = false;
            while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                if msg.message == WM_QUIT {
                    quit = true;
                    break;
                }
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if quit {
                break;
            }

            let state = &mut *state_ptr;
            if current_frame_pacing(hwnd, state) == FramePacing::Idle {
                state.was_animating = false;
                continue;
            }

            let now = Instant::now();
            if !state.was_animating {
                state.was_animating = true;
                state.last_anim_tick = now;
            }
            let dt_ms = (now
                .saturating_duration_since(state.last_anim_tick)
                .as_secs_f32()
                * 1000.0)
                .clamp(0.5, 100.0);
            state.last_anim_tick = now;

            let tweens_changed = state.anim.tick(dt_ms);
            let overview_motion = overview_motion_active(state);
            let events_changed = overview_motion && state.events_interp.tick(dt_ms, false);
            if overview_motion {
                state.beams_interp.tick(dt_ms);
            }

            if tweens_changed || events_changed || overview_motion || state.pending_repaint {
                state.pending_repaint = false;
                if paint_frame(hwnd, state) {
                    let _ = ValidateRect(Some(hwnd), None);
                }
            }

            // Wait `divisor` vblanks. If DWM returns at once (monitor off, remote session,
            // composition paused), sleep one frame period instead so the loop never spins.
            let flush_start = Instant::now();
            let mut flushed = true;
            for _ in 0..divisor.max(1) {
                if DwmFlush().is_err() {
                    flushed = false;
                    break;
                }
            }
            if !flushed || flush_start.elapsed() < Duration::from_millis(2) {
                let period_ms = (1000.0 * divisor.max(1) as f32 / state.refresh_hz.max(30.0))
                    .round()
                    .clamp(4.0, 50.0) as u32;
                let _ = MsgWaitForMultipleObjects(None, false, period_ms, QS_ALLINPUT);
            }
        }

        drop(Box::from_raw(state_ptr));
    }
    Ok(())
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        let state_ptr = cs.lpCreateParams as *mut WindowState;
        unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize) };
        let state = unsafe { &mut *state_ptr };
        state.dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        state.maximized = unsafe { IsZoomed(hwnd).as_bool() };
        theme::apply_custom_window_frame(hwnd);
        update_client_dip(hwnd, state);

        // Initialize Direct2D renderer (inside UI process only).
        if let Ok(mut d2d) = D2dRenderer::new() {
            d2d.set_dpi(state.dpi as f32);
            d2d.set_clear_color(frame_colors(state.is_dark()).bg);
            if d2d.attach(hwnd).is_ok() {
                state.hw_d2d_ok = d2d.is_hardware_accelerated();
                state.renderer = Some(d2d);
            }
        }
        state.remote_session = is_remote_session();
        state.recompute_effects();
        state.wts_registered = register_wts_session_notification(hwnd);

        unsafe {
            init_search_edit(hwnd, state);
        }
        apply_font(state);
        apply_theme(hwnd, state);
        sync_native_controls_geometry(hwnd, state);

        unsafe { SetTimer(Some(hwnd), IDT_IPC_POLL, IPC_POLL_MS, None) };
        poll_source(hwnd, state);
        return LRESULT(0);
    }

    // `WM_NCCALCSIZE` and `WM_GETMINMAXINFO` can arrive before `WM_CREATE` (while `GWLP_USERDATA`
    // is still null), so handle both before checking `state_ptr`.
    if msg == WM_NCCALCSIZE {
        if wparam.0 != 0 {
            let params = unsafe { &mut *(lparam.0 as *mut NCCALCSIZE_PARAMS) };
            // When maximized, Windows extends the window rect past the monitor work area by the
            // resize frame thickness; inset `rgrc[0]` so our custom top bar never clips off-screen.
            if unsafe { IsZoomed(hwnd).as_bool() } {
                let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
                let pad_x = unsafe {
                    GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi)
                        + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
                };
                let pad_y = unsafe {
                    GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi)
                        + GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi)
                };
                params.rgrc[0].left += pad_x;
                params.rgrc[0].right -= pad_x;
                params.rgrc[0].top += pad_y;
                params.rgrc[0].bottom -= pad_y;
            }
            return LRESULT(0);
        }
        return LRESULT(0);
    }

    if msg == WM_GETMINMAXINFO {
        let mmi = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
        let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
        let (min_w, min_h) = min_window_track_size(dpi);
        mmi.ptMinTrackSize.x = min_w;
        mmi.ptMinTrackSize.y = min_h;
        return LRESULT(0);
    }

    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState };
    if state_ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *state_ptr };

    match msg {
        WM_ERASEBKGND => {
            // Direct2D paints the entire client area on WM_PAINT; skipping GDI erase removes flicker.
            LRESULT(1)
        }
        WM_NCACTIVATE => {
            // Passing `-1` as lParam tells Windows not to repaint the legacy native caption bar
            // when the window gains or loses focus, avoiding white-bar flashes.
            if unsafe { IsIconic(hwnd).as_bool() } {
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            } else {
                unsafe { DefWindowProcW(hwnd, msg, wparam, LPARAM(-1)) }
            }
        }
        WM_NCHITTEST => {
            let sx = (lparam.0 & 0xFFFF) as i16 as i32;
            let sy = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let mut pt_px = POINT { x: sx, y: sy };
            unsafe {
                let _ = ScreenToClient(hwnd, &mut pt_px);
            }
            let scale = (state.dpi as f32 / 96.0).max(0.5);
            let pt = Point::new(pt_px.x as f32 / scale, pt_px.y as f32 / scale);
            let maximized = unsafe { IsZoomed(hwnd).as_bool() };
            state.maximized = maximized;

            let zone = if let Some(fl) = &state.last_frame_layout {
                classify_nc_hit(fl, state.client_dip, pt, maximized, RESIZE_BORDER_DIP)
            } else {
                let fl = layout_frame(
                    &FrameInput {
                        active_tab: state.active_tab,
                        dark_theme: state.is_dark(),
                        effects: state.effects_mode,
                        lang: state.settings.language,
                        paused: state.paused,
                        maximized,
                        status: snapshot_to_status(&state.last_snapshot, state.disconnected),
                        hover: None,
                    },
                    state.client_dip,
                );
                classify_nc_hit(&fl, state.client_dip, pt, maximized, RESIZE_BORDER_DIP)
            };
            let ht = match zone {
                NcHitZone::Client => HTCLIENT,
                NcHitZone::Caption => HTCAPTION,
                NcHitZone::MaxButton => HTMAXBUTTON,
                NcHitZone::Left => HTLEFT,
                NcHitZone::Right => HTRIGHT,
                NcHitZone::Top => HTTOP,
                NcHitZone::Bottom => HTBOTTOM,
                NcHitZone::TopLeft => HTTOPLEFT,
                NcHitZone::TopRight => HTTOPRIGHT,
                NcHitZone::BottomLeft => HTBOTTOMLEFT,
                NcHitZone::BottomRight => HTBOTTOMRIGHT,
            };
            LRESULT(ht as isize)
        }
        WM_NCMOUSEMOVE => {
            let hit = wparam.0 as u32;
            if hit == HTMAXBUTTON {
                if !state.tracking_nc_mouse {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE | TME_NONCLIENT,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    if unsafe { TrackMouseEvent(&mut tme) }.is_ok() {
                        state.tracking_nc_mouse = true;
                    }
                }
                let sx = (lparam.0 & 0xFFFF) as i16 as i32;
                let sy = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mut pt_px = POINT { x: sx, y: sy };
                unsafe {
                    let _ = ScreenToClient(hwnd, &mut pt_px);
                }
                let scale = (state.dpi as f32 / 96.0).max(0.5);
                let pt = Point::new(pt_px.x as f32 / scale, pt_px.y as f32 / scale);
                handle_mouse_move(hwnd, state, pt);
            } else if state.hover_pos.take().is_some() {
                state.hovered_clickable = false;
                state.last_frame_hit = None;
                let instant = state.animations_instant();
                state.anim.set_active_hover(None, instant);
                note_anim_wakeup(state);
                request_repaint(hwnd);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_NCMOUSELEAVE => {
            state.tracking_nc_mouse = false;
            state.nc_max_pressed = false;
            if state.last_frame_hit == Some(FrameHit::WinMaximize) {
                state.hover_pos = None;
                state.hovered_clickable = false;
                state.last_frame_hit = None;
                let instant = state.animations_instant();
                state.anim.set_active_hover(None, instant);
                note_anim_wakeup(state);
                request_repaint(hwnd);
            }
            LRESULT(0)
        }
        WM_NCLBUTTONDOWN => {
            if wparam.0 as u32 == HTMAXBUTTON {
                // Swallow `WM_NCLBUTTONDOWN` on `HTMAXBUTTON` so Windows never draws a ghost
                // native caption button while still keeping Windows 11 Snap Layouts active.
                state.nc_max_pressed = true;
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_NCLBUTTONUP => {
            if wparam.0 as u32 == HTMAXBUTTON {
                state.nc_max_pressed = false;
                toggle_window_maximize(hwnd, state);
                return LRESULT(0);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_SHOWWINDOW => {
            state.is_hidden = wparam.0 == 0;
            if state.is_hidden {
                state.anim.finish_all();
                state.events_interp.finish();
                state.beams_interp.finish();
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_SIZE => {
            let width = (lparam.0 & 0xFFFF) as u32;
            let height = ((lparam.0 >> 16) & 0xFFFF) as u32;
            let minimized = wparam.0 == SIZE_MINIMIZED as usize;
            state.maximized = unsafe { IsZoomed(hwnd).as_bool() };
            if !minimized && width > 0 && height > 0 {
                if let Some(d2d) = state.renderer.as_mut() {
                    let _ = d2d.resize(width, height);
                }
                update_client_dip(hwnd, state);
                state.bump_overview_base();
                state.snap_tab_indicator_to_current();
                // Render synchronously inside WM_SIZE so the Win32 modal sizing loop presents
                // the resized frame immediately instead of showing stale/stretched/blank bands
                // while waiting for a low-priority WM_PAINT.
                if paint_frame(hwnd, state) {
                    reposition_search_edit_from_layout(state);
                    unsafe {
                        let _ = ValidateRect(Some(hwnd), None);
                    }
                } else {
                    sync_native_controls_geometry(hwnd, state);
                    request_repaint(hwnd);
                }
            } else {
                // Keep `client_dip` accurate when minimized/zeroed, settle active tweens,
                // and hide the search child so minimized windows burn zero CPU.
                state.client_dip = (0.0, 0.0);
                state.anim.finish_all();
                state.events_interp.finish();
                state.beams_interp.finish();
                if !state.hwnd_search.0.is_null() && state.last_search_visible {
                    unsafe {
                        let _ = ShowWindow(state.hwnd_search, SW_HIDE);
                    }
                    state.last_search_visible = false;
                }
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as u32;
            state.dpi = new_dpi.max(96);
            if let Some(d2d) = state.renderer.as_mut() {
                d2d.set_dpi(state.dpi as f32);
                d2d.clear_base_cache();
            }
            apply_font(state);
            let rc = unsafe { &*(lparam.0 as *const RECT) };
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    rc.left,
                    rc.top,
                    rc.right - rc.left,
                    rc.bottom - rc.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
            update_client_dip(hwnd, state);
            state.bump_overview_base();
            state.snap_tab_indicator_to_current();
            if paint_frame(hwnd, state) {
                reposition_search_edit_from_layout(state);
                unsafe {
                    let _ = ValidateRect(Some(hwnd), None);
                }
            } else {
                sync_native_controls_geometry(hwnd, state);
                request_repaint(hwnd);
            }
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            // Re-read Windows "Animation effects" preference (SPI_GETCLIENTAREAANIMATION).
            state.system_animations = system_animations_enabled();
            state.refresh_animation_policy();
            state.bump_overview_base();
            if state.theme_mode == ThemeMode::System && lparam.0 != 0 {
                let name = unsafe { PCWSTR(lparam.0 as *const u16).to_string() }.unwrap_or_default();
                if name == "ImmersiveColorSet" {
                    apply_theme(hwnd, state);
                    request_repaint(hwnd);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_WTSSESSION_CHANGE => {
            // Re-evaluate Auto effects mode when RDP connects/disconnects.
            state.remote_session = is_remote_session();
            if let Some(d2d) = state.renderer.as_ref() {
                state.hw_d2d_ok = d2d.is_hardware_accelerated();
            }
            if state.recompute_effects() {
                state.bump_overview_base();
                request_repaint(hwnd);
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            if !state.tracking_mouse {
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                if unsafe { TrackMouseEvent(&mut tme) }.is_ok() {
                    state.tracking_mouse = true;
                }
            }
            let mx = (lparam.0 & 0xFFFF) as i16 as f32;
            let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let scale = state.dpi as f32 / 96.0;
            let pt = Point::new(mx / scale, my / scale);
            handle_mouse_move(hwnd, state, pt);
            LRESULT(0)
        }
        WM_MOUSELEAVE => {
            state.tracking_mouse = false;
            if state.hover_pos.take().is_some() {
                state.hovered_clickable = false;
                state.last_frame_hit = None;
                state.last_conn_hit = None;
                state.last_procs_hit = None;
                state.last_procs_chart_min = None;
                state.last_log_hit = None;
                state.last_settings_hit = None;
                state.last_overview_hover = OverviewHoverSig::default();
                state.last_modal_hit = None;
                state.bump_overview_base();
                let instant = state.animations_instant();
                state.anim.set_active_hover(None, instant);
                note_anim_wakeup(state);
                request_repaint(hwnd);
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            let hit_area = (lparam.0 & 0xFFFF) as u32;
            // HTCLIENT == 1
            if hit_area == 1 {
                unsafe {
                    SetCursor(Some(if state.hovered_clickable {
                        state.cursor_hand
                    } else {
                        state.cursor_arrow
                    }));
                }
                return LRESULT(1);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_LBUTTONDOWN => {
            let mx = (lparam.0 & 0xFFFF) as i16 as f32;
            let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let scale = state.dpi as f32 / 96.0;
            let pt = Point::new(mx / scale, my / scale);
            // Move keyboard focus back to the main window when clicking outside the search box
            // so Up/Down/PageUp/PageDown navigate the Connections table smoothly.
            unsafe {
                let _ = SetFocus(Some(hwnd));
            }
            if state.active_tab == Tab::Settings {
                if let Some(hit) = state
                    .last_settings_layout
                    .as_ref()
                    .and_then(|sl| hit_test_settings(sl, pt))
                {
                    match hit {
                        SettingsHit::Slider(kind) => {
                            state.settings_state.dragging_slider = Some(kind);
                            apply_slider_drag(hwnd, state, kind, pt.x);
                        }
                        SettingsHit::Scrollbar => {
                            state.dragging_settings_scrollbar = true;
                            apply_settings_scrollbar_drag(hwnd, state, pt.y);
                        }
                        SettingsHit::TrustedScrollbar => {
                            state.dragging_trusted_scrollbar = true;
                            apply_trusted_scrollbar_drag(hwnd, state, pt.y);
                        }
                        _ => {}
                    }
                }
            } else if state.active_tab == Tab::Connections {
                if let Some(ConnectionsHit::TableScrollbar) = state
                    .last_conn_layout
                    .as_ref()
                    .and_then(|cl| hit_test_connections(cl, pt))
                {
                    state.dragging_conn_scrollbar = true;
                    apply_conn_scrollbar_drag(hwnd, state, pt.y);
                }
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            state.nc_max_pressed = false;
            let mx = (lparam.0 & 0xFFFF) as i16 as f32;
            let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let scale = state.dpi as f32 / 96.0;
            let pt = Point::new(mx / scale, my / scale);
            if state.dragging_conn_scrollbar {
                state.dragging_conn_scrollbar = false;
                apply_conn_scrollbar_drag(hwnd, state, pt.y);
                return LRESULT(0);
            }
            if state.dragging_settings_scrollbar {
                state.dragging_settings_scrollbar = false;
                apply_settings_scrollbar_drag(hwnd, state, pt.y);
                return LRESULT(0);
            }
            if state.dragging_trusted_scrollbar {
                state.dragging_trusted_scrollbar = false;
                apply_trusted_scrollbar_drag(hwnd, state, pt.y);
                return LRESULT(0);
            }
            if let Some(kind) = state.settings_state.dragging_slider.take() {
                apply_slider_drag(hwnd, state, kind, pt.x);
                push_settings_to_core(hwnd, state);
                return LRESULT(0);
            }
            handle_click(hwnd, state, pt);
            LRESULT(0)
        }
        WM_RBUTTONUP => {
            if state.active_tab == Tab::Connections && !state.disconnected {
                let mx = (lparam.0 & 0xFFFF) as i16 as f32;
                let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
                let scale = state.dpi as f32 / 96.0;
                let pt = Point::new(mx / scale, my / scale);
                if let Some(ConnectionsHit::SelectRow(row_idx)) = state
                    .last_conn_layout
                    .as_ref()
                    .and_then(|cl| hit_test_connections(cl, pt))
                {
                    if let Some(conn) = state.filtered_connection(row_idx).cloned() {
                        state.selected_conn_key = Some(conn.key.clone());
                        state.conn_detail_scroll = 0.0;
                        request_repaint(hwnd);
                        let quarantined = conn.process_path.as_deref().is_some_and(|p| {
                            state.whitelist.quarantined.iter().any(|q| q.path.eq_ignore_ascii_case(p))
                        });
                        let can_quarantine = conn.process_path.is_some();
                        unsafe { show_row_context_menu(hwnd, state.settings.language, can_quarantine, quarantined) };
                    }
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            let vk = wparam.0 as u16;
            if let Some(modal) = state.confirm_modal {
                if vk == VK_ESCAPE.0 {
                    close_confirm_modal(hwnd, state);
                } else if vk == VK_RETURN.0 {
                    confirm_active_modal(hwnd, state, modal);
                }
                return LRESULT(0);
            }
            if state.active_tab == Tab::Connections {
                handle_connections_keydown(hwnd, state, vk);
            } else if state.active_tab == Tab::Settings {
                handle_settings_keydown(hwnd, state, vk);
            }
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) & 0xFFFF) as i16;
            handle_mouse_wheel(hwnd, state, delta);
            LRESULT(0)
        }
        WM_CTLCOLOREDIT => {
            let hdc = HDC(wparam.0 as *mut c_void);
            unsafe {
                let bg = if state.is_dark() {
                    theme::rgb(13, 19, 27)
                } else {
                    theme::rgb(252, 253, 255)
                };
                SetTextColor(hdc, state.pal.text);
                SetBkColor(hdc, bg);
            }
            if !state.edit_bg_brush.is_invalid() {
                return LRESULT(state.edit_bg_brush.0 as isize);
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            unsafe {
                let _ = BeginPaint(hwnd, &mut ps);
            }
            paint_frame(hwnd, state);
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_IPC_POLL {
                poll_source(hwnd, state);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as usize;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            if id == IDC_SEARCH_EDIT as usize && code == EN_CHANGE && !state.updating_search_text {
                let text = read_edit_text(state.hwnd_search);
                match state.active_tab {
                    Tab::Connections => {
                        if state.conn_filter.query != text {
                            state.conn_filter.query = text;
                            state.conn_table_scroll = 0.0;
                            rebuild_filtered_connections(state);
                            request_repaint(hwnd);
                        }
                    }
                    Tab::Processes => {
                        if state.procs_state.query != text {
                            state.procs_state.query = text;
                            state.procs_state.list_scroll = 0.0;
                            request_repaint(hwnd);
                        }
                    }
                    Tab::Log => {
                        if state.log_state.query != text {
                            state.log_state.query = text;
                            state.log_state.list_scroll = 0.0;
                            request_repaint(hwnd);
                        }
                    }
                    _ => {}
                }
                return LRESULT(0);
            }
            match id {
                IDM_CTX_TRUST_PROC => {
                    if let Some((path, signer)) = state
                        .selected_connection()
                        .and_then(|(_, c)| c.process_path.clone().map(|p| (p, c.signer.clone())))
                    {
                        send_command(hwnd, state, UiToCore::TrustProcess { path, signer });
                    }
                }
                IDM_CTX_TRUST_DEST => {
                    if let Some((host, port)) = state.selected_connection().map(|(_, c)| {
                        let host = c
                            .domain
                            .clone()
                            .filter(|d| !d.is_empty())
                            .unwrap_or_else(|| c.key.remote_addr.to_string());
                        let port = (c.key.remote_port != 0).then_some(c.key.remote_port);
                        (host, port)
                    }) {
                        send_command(hwnd, state, UiToCore::TrustDestination { host, port });
                    }
                }
                IDM_CTX_QUARANTINE => {
                    if let Some(path) = state.selected_connection().and_then(|(_, c)| c.process_path.clone()) {
                        quarantine_or_release(hwnd, state, path);
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            // Exiting the UI process releases 100% of Direct2D/GPU memory back to Windows.
            let _ = state.source.send(UiToCore::Bye);
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            if state.wts_registered {
                unregister_wts_session_notification(hwnd);
                state.wts_registered = false;
            }
            state.renderer.take();
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn toggle_window_maximize(hwnd: HWND, state: &mut WindowState) {
    let is_max = unsafe { IsZoomed(hwnd).as_bool() };
    unsafe {
        let _ = ShowWindow(hwnd, if is_max { SW_RESTORE } else { SW_MAXIMIZE });
    }
    state.maximized = !is_max;
    request_repaint(hwnd);
}

fn request_repaint(hwnd: HWND) {
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
    }
}

/// `true` while the Overview "Events per second" chart should scroll continuously.
fn overview_motion_active(state: &WindowState) -> bool {
    state.active_tab == Tab::Overview
        && !state.animations_instant()
        && !state.paused
        && !state.disconnected
        && state.confirm_modal.is_none()
        && state.events_interp.is_scrolling()
}

/// Decide the active message-loop frame pacing mode for `hwnd`.
fn current_frame_pacing(hwnd: HWND, state: &WindowState) -> FramePacing {
    let visible = !state.is_hidden
        && unsafe { !IsIconic(hwnd).as_bool() && IsWindowVisible(hwnd).as_bool() };
    choose_frame_pacing(
        visible,
        state.animations_instant(),
        state.anim.is_animating(),
        overview_motion_active(state),
        state.refresh_hz,
    )
}

/// Re-read the display refresh rate about once a second (handles monitor moves and
/// refresh-rate changes without needing extra window messages).
fn refresh_display_rate(state: &mut WindowState) {
    if state
        .refresh_checked
        .is_some_and(|t| t.elapsed() < Duration::from_secs(1))
    {
        return;
    }
    state.refresh_checked = Some(Instant::now());
    let mut info = DWM_TIMING_INFO {
        cbSize: std::mem::size_of::<DWM_TIMING_INFO>() as u32,
        ..Default::default()
    };
    if unsafe { DwmGetCompositionTimingInfo(HWND::default(), &mut info) }.is_ok() {
        let r = info.rateRefresh;
        if r.uiDenominator > 0 {
            let hz = r.uiNumerator as f32 / r.uiDenominator as f32;
            if hz.is_finite() && (24.0..=500.0).contains(&hz) {
                state.refresh_hz = hz;
            }
        }
    }
}

/// Record that a transition just started so the display-driven loop computes a clean first `dt`.
fn note_anim_wakeup(state: &mut WindowState) {
    if !state.was_animating && state.anim.is_animating() {
        state.last_anim_tick = Instant::now();
    }
    state.pending_repaint = true;
}

fn trigger_tab_switch(hwnd: HWND, state: &mut WindowState, next_tab: Tab) {
    let _ = hwnd;
    if state.active_tab == next_tab {
        return;
    }
    let instant = state.animations_instant();
    if let Some(fl) = &state.last_frame_layout {
        let old_rect = fl
            .tab_rects
            .iter()
            .find(|(t, _)| *t == state.active_tab)
            .map(|(_, r)| *r);
        let new_rect = fl
            .tab_rects
            .iter()
            .find(|(t, _)| *t == next_tab)
            .map(|(_, r)| *r);
        match (old_rect, new_rect) {
            (Some(old_r), Some(new_r)) => {
                state
                    .anim
                    .animate_to(AnimKey::TabIndicatorX, old_r.x, new_r.x, DUR_TAB_SLIDE_MS, instant);
                state
                    .anim
                    .animate_to(AnimKey::TabIndicatorW, old_r.w, new_r.w, DUR_TAB_SLIDE_MS, instant);
            }
            (None, Some(new_r)) => {
                state
                    .anim
                    .restart(AnimKey::TabIndicatorX, new_r.x, new_r.x, 0.0, true);
                state
                    .anim
                    .restart(AnimKey::TabIndicatorW, new_r.w, new_r.w, 0.0, true);
            }
            _ => {}
        }
    }
    state
        .anim
        .restart(AnimKey::TabFade, TAB_FADE_FROM, 1.0, DUR_TAB_FADE_MS, instant);
    state.active_tab = next_tab;
    state.last_overview_hover = OverviewHoverSig::default();
    state.bump_overview_base();
    if next_tab != Tab::Overview {
        if let Some(d2d) = state.renderer.as_mut() {
            d2d.clear_base_cache();
        }
    }
    note_anim_wakeup(state);
}

fn trigger_detail_fade(_hwnd: HWND, state: &mut WindowState) {
    let instant = state.animations_instant();
    state
        .anim
        .restart(AnimKey::DetailFade, 0.0, 1.0, DUR_DETAIL_FADE_MS, instant);
    note_anim_wakeup(state);
}

fn trigger_toggle_anim(
    _hwnd: HWND,
    state: &mut WindowState,
    toggle_id: u32,
    old_on: bool,
    new_on: bool,
) {
    let instant = state.animations_instant();
    state.anim.animate_to(
        AnimKey::Toggle(toggle_id),
        if old_on { 1.0 } else { 0.0 },
        if new_on { 1.0 } else { 0.0 },
        DUR_TOGGLE_MS,
        instant,
    );
    note_anim_wakeup(state);
}

fn trigger_segment_anim(
    _hwnd: HWND,
    state: &mut WindowState,
    seg_id: u32,
    old_idx: usize,
    new_idx: usize,
) {
    let instant = state.animations_instant();
    state.anim.animate_to(
        AnimKey::Segmented(seg_id),
        old_idx as f32,
        new_idx as f32,
        DUR_SEGMENT_MS,
        instant,
    );
    note_anim_wakeup(state);
}

fn open_confirm_modal(hwnd: HWND, state: &mut WindowState, modal: ActiveModal) {
    state.confirm_modal = Some(modal);
    state.last_modal_hit = None;
    let instant = state.animations_instant();
    state
        .anim
        .restart(AnimKey::ModalAppear, 0.0, 1.0, DUR_MODAL_MS, instant);
    if !state.hwnd_search.0.is_null() && state.last_search_visible {
        unsafe {
            let _ = ShowWindow(state.hwnd_search, SW_HIDE);
        }
        state.last_search_visible = false;
    }
    note_anim_wakeup(state);
    request_repaint(hwnd);
}

fn close_confirm_modal(hwnd: HWND, state: &mut WindowState) {
    state.confirm_modal = None;
    state.last_modal_layout = None;
    state.last_modal_hit = None;
    sync_native_controls_geometry(hwnd, state);
    request_repaint(hwnd);
}

fn confirm_active_modal(hwnd: HWND, state: &mut WindowState, modal: ActiveModal) {
    close_confirm_modal(hwnd, state);
    match modal {
        ActiveModal::ResetLearnedState => {
            send_command(hwnd, state, UiToCore::ResetLearnedState);
        }
    }
}

fn update_client_dip(hwnd: HWND, state: &mut WindowState) {
    let mut rc = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut rc);
    }
    let scale = (state.dpi as f32 / 96.0).max(0.5);
    state.client_dip = (
        (rc.right - rc.left).max(1) as f32 / scale,
        (rc.bottom - rc.top).max(1) as f32 / scale,
    );
}

fn paint_frame(hwnd: HWND, state: &mut WindowState) -> bool {
    // Skip all scene building and Direct2D rendering while hidden, minimized, or zero-sized.
    if state.is_hidden {
        return false;
    }
    let mut rc = RECT::default();
    unsafe {
        if IsIconic(hwnd).as_bool() || !IsWindowVisible(hwnd).as_bool() {
            return false;
        }
        let _ = GetClientRect(hwnd, &mut rc);
    }
    if rc.right <= rc.left || rc.bottom <= rc.top {
        return false;
    }

    let dark = state.is_dark();
    let render_dip = state
        .renderer
        .as_ref()
        .and_then(|d| d.target_size_dip())
        .unwrap_or(state.client_dip);
    state.client_dip = render_dip;

    // Fast path for Overview in Full effects when no tab fade / modal is active:
    // cache the static chrome + Flow + Beams + Events grid in a GPU bitmap and redraw ONLY the
    // scrolling Events/s curves + legend on ambient frames, keeping Overview CPU under 3%.
    let use_overview_cached_base = state.active_tab == Tab::Overview
        && state.confirm_modal.is_none()
        && !state.effects_mode.is_simple()
        && state.anim.tab_fade() >= 0.999
        && render_dip.0 >= 160.0
        && render_dip.1 >= 120.0;

    if use_overview_cached_base {
        let (ev_data, ev_anim, legend_vals) = if state.animations_instant() {
            (state.events_data.clone(), EventsAnimParams::default(), Vec::new())
        } else {
            state.events_interp.sample_for_strip()
        };
        let legend_opt = (!legend_vals.is_empty()).then_some(legend_vals.as_slice());
        let lang = state.settings.language;
        let max_rate_key = state.events_interp.display_max_rate_key();
        let strip_key = state.events_interp.strip_key() ^ (u64::from(dark) << 1);
        let strip_blend = if dark {
            BlendMode::Additive
        } else {
            BlendMode::Normal
        };
        let base_key = if state.anim.is_animating() {
            state.overview_base_gen = state.overview_base_gen.wrapping_add(1);
            state.overview_base_gen
        } else {
            (state.overview_base_gen.wrapping_mul(0x9E37_79B9_7F4A_7C15))
                ^ ((max_rate_key as u64) << 16)
                ^ (u64::from(dark) << 1)
                ^ (u64::from(state.paused) << 2)
                ^ (u64::from(state.disconnected) << 3)
        };

        let can_reuse_base = state
            .renderer
            .as_ref()
            .is_some_and(|d| d.has_cached_base(base_key))
            && state.last_frame_layout.is_some()
            && !state.anim.is_animating();

        if can_reuse_base {
            let content_rect = state
                .last_frame_layout
                .as_ref()
                .expect("checked above")
                .content_rect;
            let ev_strip = layout_overview_events_overlay_only(
                state.beams_interp.data(),
                &ev_data,
                content_rect,
                state.hover_pos,
                state.selected_overview_beam,
                dark,
                state.effects_mode,
                lang,
                ev_anim,
                legend_opt,
                state.anim.beam_card_appear(),
            );
            let strip_param = ev_strip.strip_layout.map(|sl| ScrollingStripParams {
                strip_key,
                clip_rect: sl.clip_rect,
                strip_size_dip: sl.strip_size,
                draw_origin: sl.draw_origin,
                blend: strip_blend,
                build_strip: || {
                    build_overview_events_strip_shapes(
                        &ev_data,
                        ev_strip.events_inner,
                        dark,
                        state.effects_mode,
                        lang,
                        ev_anim,
                    )
                },
            });
            if let Some(d2d) = state.renderer.as_mut() {
                d2d.set_clear_color(frame_colors(dark).bg);
                if d2d
                    .draw_overview_cached(base_key, Vec::new, strip_param, &ev_strip.overlay_shapes)
                    .is_ok()
                {
                    return true;
                }
            }
        }

        let status = snapshot_to_status(&state.last_snapshot, state.disconnected);
        let mut frame = layout_frame_animated(
            &FrameInput {
                active_tab: Tab::Overview,
                dark_theme: dark,
                effects: state.effects_mode,
                lang,
                paused: state.paused,
                maximized: state.maximized,
                status,
                hover: state.hover_pos,
            },
            render_dip,
            Some(&state.anim),
        );
        let beam_card_t = state.anim.beam_card_appear();
        let (ov, ev_strip) = layout_overview_split(
            &state.flow_data,
            state.beams_interp.data(),
            &ev_data,
            frame.content_rect,
            frame.eye_rect,
            render_dip,
            state.hover_pos,
            state.selected_overview_beam,
            dark,
            state.effects_mode,
            lang,
            ev_anim,
            legend_opt,
            beam_card_t,
        );
        let mut base_shapes = std::mem::take(&mut frame.shapes);
        base_shapes.extend(ov.shapes);

        state.hovered_clickable =
            frame.hovered.is_some() || ov.beams_layout.hovered_beam.is_some();
        state.last_frame_hit = frame.hovered;
        state.last_overview_hover = ov.hover_sig;
        state.last_beam_hits = ov.beams_layout.beam_hits;
        state.last_beams_origin = ov.beams_canvas_origin;
        state.last_frame_layout = Some(frame);
        state.last_conn_layout = None;
        state.last_procs_layout = None;
        state.last_log_layout = None;
        state.last_settings_layout = None;
        state.last_modal_layout = None;

        let strip_param = ev_strip.strip_layout.map(|sl| ScrollingStripParams {
            strip_key,
            clip_rect: sl.clip_rect,
            strip_size_dip: sl.strip_size,
            draw_origin: sl.draw_origin,
            blend: strip_blend,
            build_strip: || {
                build_overview_events_strip_shapes(
                    &ev_data,
                    ev_strip.events_inner,
                    dark,
                    state.effects_mode,
                    lang,
                    ev_anim,
                )
            },
        });

        if let Some(d2d) = state.renderer.as_mut() {
            d2d.set_clear_color(frame_colors(dark).bg);
            if d2d
                .draw_overview_cached(
                    base_key,
                    || base_shapes,
                    strip_param,
                    &ev_strip.overlay_shapes,
                )
                .is_err()
            {
                if d2d.attach(hwnd).is_ok() {
                    let hw = d2d.is_hardware_accelerated();
                    if hw != state.hw_d2d_ok {
                        state.hw_d2d_ok = hw;
                        if state.recompute_effects() {
                            request_repaint(hwnd);
                        }
                    }
                }
            }
        }
        return true;
    }

    let (sel_row_idx, sel_conn_owned) = match state.selected_connection() {
        Some((idx, c)) => (Some(idx), Some(c.clone())),
        None => (None, None),
    };
    let scene_input = DashboardSceneInput {
        snapshot: &state.last_snapshot,
        flow: &state.flow_data,
        beams: state.beams_interp.data(),
        events: &state.events_data,
        active_tab: state.active_tab,
        dark_theme: dark,
        effects: state.effects_mode,
        paused: state.paused,
        maximized: state.maximized,
        disconnected: state.disconnected,
        hover: if state.confirm_modal.is_some() {
            None
        } else {
            state.hover_pos
        },
        selected_overview_beam: state.selected_overview_beam,
        conn_filter: &state.conn_filter,
        conn_counts: state.conn_counts,
        conn_filtered_indices: Some(&state.filtered_conn_indices),
        selected_conn: sel_conn_owned.as_ref(),
        selected_conn_row_idx: sel_row_idx,
        conn_table_scroll: state.conn_table_scroll,
        conn_detail_scroll: state.conn_detail_scroll,
        procs_state: &state.procs_state,
        log_state: &state.log_state,
        log_retention_days: state.settings.log_retention_days,
        today: Local::now().date_naive(),
        settings: &state.settings,
        whitelist: &state.whitelist,
        settings_state: &state.settings_state,
        draw_offscreen_table: false,
    };
    let mut scene = build_dashboard_scene_animated(&scene_input, render_dip, Some(&state.anim));
    let mut modal_layout = None;
    if let Some(ActiveModal::ResetLearnedState) = state.confirm_modal {
        let lang = state.settings.language;
        let mut ml = layout_confirm_modal(
            &ConfirmModalInput {
                title: t(lang, StrKey::ResetLearnedDialogTitle),
                body: t(lang, StrKey::ResetLearnedDialogBody),
                cancel_label: t(lang, StrKey::BtnCancel),
                confirm_label: t(lang, StrKey::BtnConfirmReset),
                destructive: true,
                dark_theme: dark,
                effects: state.effects_mode,
                hover: state.hover_pos,
                appear_t: state.anim.modal_appear(),
            },
            render_dip,
            scene.frame.eye_rect,
            Some(&state.anim),
        );
        scene.hovered_clickable = matches!(
            ml.hovered,
            Some(ConfirmModalHit::Cancel | ConfirmModalHit::Confirm)
        );
        scene.shapes.append(&mut ml.shapes);
        modal_layout = Some(ml);
    }

    state.hovered_clickable = scene.hovered_clickable;
    state.last_frame_hit = scene.frame.hovered;
    state.last_conn_hit = scene.conn_layout.as_ref().and_then(|c| c.hovered);
    state.last_procs_hit = scene.procs_layout.as_ref().and_then(|p| p.hovered.clone());
    state.last_procs_chart_min = scene.procs_layout.as_ref().and_then(|p| p.chart_hover_minute);
    state.last_log_hit = scene.log_layout.as_ref().and_then(|l| l.hovered);
    state.last_settings_hit = scene.settings_layout.as_ref().and_then(|s| s.hovered);
    state.last_overview_hover = scene.overview_hover;
    state.last_beam_hits = scene.beam_hits;
    state.last_beams_origin = scene.beams_canvas_origin;
    state.last_frame_layout = Some(scene.frame);
    state.last_conn_layout = scene.conn_layout;
    state.last_procs_layout = scene.procs_layout;
    state.last_log_layout = scene.log_layout;
    state.last_settings_layout = scene.settings_layout;
    state.last_modal_hit = modal_layout.as_ref().and_then(|m| m.hovered);
    state.last_modal_layout = modal_layout;

    if let Some(d2d) = state.renderer.as_mut() {
        d2d.set_clear_color(frame_colors(dark).bg);
        if d2d.draw(&scene.shapes).is_err() {
            // Re-attach cleanly if a transient target error occurred.
            if d2d.attach(hwnd).is_ok() {
                let hw = d2d.is_hardware_accelerated();
                if hw != state.hw_d2d_ok {
                    state.hw_d2d_ok = hw;
                    if state.recompute_effects() {
                        request_repaint(hwnd);
                    }
                }
            }
        }
    }
    true
}

fn handle_mouse_wheel(hwnd: HWND, state: &mut WindowState, wheel_delta: i16) {
    let step = -(wheel_delta as f32 / 120.0) * 42.0;
    // Settings has a single scrollable body, so allow wheel scrolling anywhere in the window
    // even before the pointer moves over the cards.
    if state.active_tab == Tab::Settings {
        if let Some(layout) = &state.last_settings_layout {
            // If hovering inside the Trusted List card and it overflows, scroll that inner list first.
            let over_trusted = state
                .hover_pos
                .is_some_and(|pt| layout.trusted_list_rect.contains(pt));
            if over_trusted && layout.trusted_max_scroll > 0.5 {
                let next_t = (state.settings_state.trusted_scroll + step)
                    .clamp(0.0, layout.trusted_max_scroll.max(0.0));
                if (next_t - state.settings_state.trusted_scroll).abs() > 0.1 {
                    state.settings_state.trusted_scroll = next_t;
                    request_repaint(hwnd);
                    return;
                }
            }
            if layout.body_max_scroll > 0.5 {
                let next = (state.settings_state.body_scroll + step)
                    .clamp(0.0, layout.body_max_scroll.max(0.0));
                if (next - state.settings_state.body_scroll).abs() > 0.1 {
                    state.settings_state.body_scroll = next;
                    request_repaint(hwnd);
                }
            }
        }
        return;
    }
    let Some(pt) = state.hover_pos else {
        return;
    };
    match state.active_tab {
        Tab::Connections => {
            if let Some(layout) = &state.last_conn_layout {
                if layout.table_panel_rect.contains(pt) {
                    let next = (state.conn_table_scroll + step * 1.5)
                        .clamp(0.0, layout.table_max_scroll.max(0.0));
                    if (next - state.conn_table_scroll).abs() > 0.1 {
                        state.conn_table_scroll = next;
                        request_repaint(hwnd);
                    }
                } else if layout.detail_panel_rect.contains(pt) {
                    let next = (state.conn_detail_scroll + step)
                        .clamp(0.0, layout.detail_max_scroll.max(0.0));
                    if (next - state.conn_detail_scroll).abs() > 0.1 {
                        state.conn_detail_scroll = next;
                        request_repaint(hwnd);
                    }
                }
            }
        }
        Tab::Processes => {
            if let Some(layout) = &state.last_procs_layout {
                if layout.list_panel_rect.contains(pt) {
                    let next = (state.procs_state.list_scroll + step)
                        .clamp(0.0, layout.list_max_scroll.max(0.0));
                    if (next - state.procs_state.list_scroll).abs() > 0.1 {
                        state.procs_state.list_scroll = next;
                        request_repaint(hwnd);
                    }
                } else if layout.dest_panel_rect.contains(pt) {
                    let next = (state.procs_state.dest_scroll + step)
                        .clamp(0.0, layout.dest_max_scroll.max(0.0));
                    if (next - state.procs_state.dest_scroll).abs() > 0.1 {
                        state.procs_state.dest_scroll = next;
                        request_repaint(hwnd);
                    }
                } else if layout.listen_panel_rect.contains(pt) {
                    let next = (state.procs_state.listen_scroll + step)
                        .clamp(0.0, layout.listen_max_scroll.max(0.0));
                    if (next - state.procs_state.listen_scroll).abs() > 0.1 {
                        state.procs_state.listen_scroll = next;
                        request_repaint(hwnd);
                    }
                }
            }
        }
        Tab::Log => {
            if let Some(layout) = &state.last_log_layout {
                if layout.list_panel_rect.contains(pt) {
                    let next = (state.log_state.list_scroll + step)
                        .clamp(0.0, layout.list_max_scroll.max(0.0));
                    if (next - state.log_state.list_scroll).abs() > 0.1 {
                        state.log_state.list_scroll = next;
                        request_repaint(hwnd);
                    }
                } else if layout.detail_panel_rect.contains(pt) {
                    let next = (state.log_state.detail_scroll + step)
                        .clamp(0.0, layout.detail_max_scroll.max(0.0));
                    if (next - state.log_state.detail_scroll).abs() > 0.1 {
                        state.log_state.detail_scroll = next;
                        request_repaint(hwnd);
                    }
                }
            }
        }
        Tab::Settings => {
            if let Some(layout) = &state.last_settings_layout {
                if layout.body_viewport_rect.contains(pt) {
                    let next = (state.settings_state.body_scroll + step)
                        .clamp(0.0, layout.body_max_scroll.max(0.0));
                    if (next - state.settings_state.body_scroll).abs() > 0.1 {
                        state.settings_state.body_scroll = next;
                        request_repaint(hwnd);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Only schedule a repaint when hovering actually changes an interactive target or chart readout.
fn handle_mouse_move(hwnd: HWND, state: &mut WindowState, pt: Point) {
    state.hover_pos = Some(pt);

    if state.confirm_modal.is_some() {
        let new_hit = state
            .last_modal_layout
            .as_ref()
            .and_then(|ml| hit_test_confirm_modal(ml, pt));
        let clickable = matches!(
            new_hit,
            Some(ConfirmModalHit::Cancel | ConfirmModalHit::Confirm)
        );
        let active_hover_id = new_hit.and_then(modal_hit_hover_id);
        let instant = state.animations_instant();
        let mut needs_repaint = new_hit != state.last_modal_hit;
        if state.anim.set_active_hover(active_hover_id, instant) {
            needs_repaint = true;
        }
        note_anim_wakeup(state);
        state.hovered_clickable = clickable;
        if needs_repaint {
            request_repaint(hwnd);
        }
        return;
    }

    let new_frame_hit = state
        .last_frame_layout
        .as_ref()
        .and_then(|fl| hit_test_frame(fl, pt));
    let mut needs_repaint = new_frame_hit != state.last_frame_hit;
    let mut clickable = new_frame_hit.is_some();
    let mut active_hover_id: Option<u64> = new_frame_hit.map(frame_hit_hover_id);

    match state.active_tab {
        Tab::Overview => {
            if let Some(fl) = &state.last_frame_layout {
                let ov = layout_overview_tab_with_selection(
                    &state.flow_data,
                    state.beams_interp.data(),
                    &state.events_data,
                    fl.content_rect,
                    fl.eye_rect,
                    state.client_dip,
                    Some(pt),
                    state.selected_overview_beam,
                    state.is_dark(),
                    state.effects_mode,
                    state.settings.language,
                );
                if ov.beams_layout.hovered_beam.is_some() {
                    clickable = true;
                }
                if ov.beams_layout.hovered_beam != state.last_overview_hover.beam
                    && ov.beams_layout.hovered_beam.is_some()
                {
                    let instant = state.animations_instant();
                    state.anim.restart(
                        AnimKey::BeamCardAppear,
                        0.0,
                        1.0,
                        DUR_BEAM_CARD_MS,
                        instant,
                    );
                }
                if ov.hover_sig != state.last_overview_hover
                    || ov.beams_layout.hovered_strand.is_some()
                {
                    state.bump_overview_base();
                    needs_repaint = true;
                }
            }
        }
        Tab::Connections => {
            if state.dragging_conn_scrollbar {
                apply_conn_scrollbar_drag(hwnd, state, pt.y);
                clickable = true;
            } else {
                let new_conn_hit = state
                    .last_conn_layout
                    .as_ref()
                    .and_then(|ch| hit_test_connections(ch, pt));
                if new_conn_hit.is_some() {
                    clickable = true;
                }
                if active_hover_id.is_none() {
                    active_hover_id = new_conn_hit.and_then(conn_hit_hover_id);
                }
                if new_conn_hit != state.last_conn_hit {
                    needs_repaint = true;
                }
            }
        }
        Tab::Processes => {
            if let Some(pl) = &state.last_procs_layout {
                let new_hit = hit_test_processes(pl, pt);
                if new_hit.is_some() {
                    clickable = true;
                }
                if active_hover_id.is_none() {
                    active_hover_id = new_hit.as_ref().map(procs_hit_hover_id);
                }
                if new_hit != state.last_procs_hit {
                    needs_repaint = true;
                }
                if pl.chart_rect.contains(pt) || state.last_procs_chart_min.is_some() {
                    needs_repaint = true;
                }
            }
        }
        Tab::Log => {
            if let Some(ll) = &state.last_log_layout {
                let new_hit = hit_test_log(ll, pt);
                if new_hit.is_some() {
                    clickable = true;
                }
                if active_hover_id.is_none() {
                    active_hover_id = new_hit.map(log_hit_hover_id);
                }
                if new_hit != state.last_log_hit {
                    needs_repaint = true;
                }
            }
        }
        Tab::Settings => {
            if state.dragging_settings_scrollbar {
                apply_settings_scrollbar_drag(hwnd, state, pt.y);
                clickable = true;
            } else if state.dragging_trusted_scrollbar {
                apply_trusted_scrollbar_drag(hwnd, state, pt.y);
                clickable = true;
            } else if let Some(kind) = state.settings_state.dragging_slider {
                apply_slider_drag(hwnd, state, kind, pt.x);
                clickable = true;
            } else if let Some(sl) = &state.last_settings_layout {
                let new_hit = hit_test_settings(sl, pt);
                if new_hit.is_some() {
                    clickable = true;
                }
                if active_hover_id.is_none() {
                    active_hover_id = new_hit.and_then(settings_hit_hover_id);
                }
                if new_hit != state.last_settings_hit {
                    needs_repaint = true;
                }
            }
        }
    }

    let instant = state.animations_instant();
    if state.anim.set_active_hover(active_hover_id, instant) {
        needs_repaint = true;
    }
    if needs_repaint {
        if state.active_tab == Tab::Overview {
            state.bump_overview_base();
        }
        note_anim_wakeup(state);
    }

    state.hovered_clickable = clickable;
    if needs_repaint {
        request_repaint(hwnd);
    }
}

fn handle_click(hwnd: HWND, state: &mut WindowState, pt: Point) {
    if let Some(modal) = state.confirm_modal {
        if let Some(hit) = state
            .last_modal_layout
            .as_ref()
            .and_then(|ml| hit_test_confirm_modal(ml, pt))
        {
            match hit {
                ConfirmModalHit::Confirm => confirm_active_modal(hwnd, state, modal),
                ConfirmModalHit::Cancel | ConfirmModalHit::Backdrop => {
                    close_confirm_modal(hwnd, state);
                }
            }
        }
        return;
    }
    if let Some(hit) = state
        .last_frame_layout
        .as_ref()
        .and_then(|fl| hit_test_frame(fl, pt))
    {
        match hit {
            FrameHit::Tab(tab) => {
                if state.active_tab != tab {
                    trigger_tab_switch(hwnd, state, tab);
                    if tab == Tab::Log && !state.log_state.loaded {
                        request_log_reload(hwnd, state);
                    }
                    sync_native_controls_geometry(hwnd, state);
                    request_repaint(hwnd);
                }
            }
            FrameHit::Settings => {
                let next_tab = if state.active_tab == Tab::Settings {
                    Tab::Overview
                } else {
                    Tab::Settings
                };
                trigger_tab_switch(hwnd, state, next_tab);
                sync_native_controls_geometry(hwnd, state);
                request_repaint(hwnd);
            }
            FrameHit::Pause => {
                state.paused = !state.paused;
                state.last_snapshot.paused = state.paused;
                state.bump_overview_base();
                send_command(hwnd, state, UiToCore::Pause(state.paused));
                request_repaint(hwnd);
            }
            FrameHit::Theme => {
                let old_theme_idx = match state.settings.theme {
                    ThemeSetting::System => 0,
                    ThemeSetting::Light => 1,
                    ThemeSetting::Dark => 2,
                };
                let next_dark = !state.is_dark();
                state.theme_mode = if next_dark {
                    ThemeMode::Dark
                } else {
                    ThemeMode::Light
                };
                state.settings.theme = if next_dark {
                    ThemeSetting::Dark
                } else {
                    ThemeSetting::Light
                };
                let new_theme_idx = if next_dark { 2 } else { 1 };
                trigger_segment_anim(hwnd, state, SEG_SET_THEME, old_theme_idx, new_theme_idx);
                apply_theme(hwnd, state);
                send_command(hwnd, state, UiToCore::SetSettings(state.settings.clone()));
                request_repaint(hwnd);
            }
            FrameHit::WinMinimize => unsafe {
                let _ = ShowWindow(hwnd, SW_MINIMIZE);
            },
            FrameHit::WinMaximize => {
                toggle_window_maximize(hwnd, state);
            }
            FrameHit::WinClose => unsafe {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            },
        }
        return;
    }

    if state.active_tab == Tab::Overview {
        let local = Point::new(pt.x - state.last_beams_origin.x, pt.y - state.last_beams_origin.y);
        let hit = hit_test_beam(&state.last_beam_hits, local, BEAM_HIT_RADIUS_X);
        let next_sel = match hit {
            Some(id) if state.selected_overview_beam == Some(id) => None,
            Some(id) => Some(id),
            None => None,
        };
        if next_sel != state.selected_overview_beam {
            state.selected_overview_beam = next_sel;
            state.bump_overview_base();
            request_repaint(hwnd);
        }
        return;
    }

    if state.active_tab == Tab::Connections {
        if let Some(hit) = state
            .last_conn_layout
            .as_ref()
            .and_then(|ch| hit_test_connections(ch, pt))
        {
            match hit {
                ConnectionsHit::Filter(f) => {
                    if state.conn_filter.verdict != f {
                        state.conn_filter.verdict = f;
                        state.conn_table_scroll = 0.0;
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::ModeLive => {
                    if state.conn_filter.history_mode {
                        state.conn_filter.history_mode = false;
                        state.conn_table_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_CONN_MODE, 1, 0);
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::ModeHistory => {
                    if !state.conn_filter.history_mode {
                        state.conn_filter.history_mode = true;
                        state.conn_table_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_CONN_MODE, 0, 1);
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::DirAll => {
                    if state.conn_filter.direction != DirectionFilter::All {
                        let old = dir_filter_idx(state.conn_filter.direction);
                        state.conn_filter.direction = DirectionFilter::All;
                        state.conn_table_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_CONN_DIR, old, 0);
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::DirIn => {
                    if state.conn_filter.direction != DirectionFilter::Inbound {
                        let old = dir_filter_idx(state.conn_filter.direction);
                        state.conn_filter.direction = DirectionFilter::Inbound;
                        state.conn_table_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_CONN_DIR, old, 1);
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::DirOut => {
                    if state.conn_filter.direction != DirectionFilter::Outbound {
                        let old = dir_filter_idx(state.conn_filter.direction);
                        state.conn_filter.direction = DirectionFilter::Outbound;
                        state.conn_table_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_CONN_DIR, old, 2);
                        rebuild_filtered_connections(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::ToggleLoopback => {
                    state.conn_filter.hide_loopback = !state.conn_filter.hide_loopback;
                    state.conn_table_scroll = 0.0;
                    rebuild_filtered_connections(state);
                    request_repaint(hwnd);
                }
                ConnectionsHit::SelectRow(row_idx) => {
                    if let Some(conn) = state.filtered_connection(row_idx) {
                        if state.selected_conn_key.as_ref() != Some(&conn.key) {
                            state.selected_conn_key = Some(conn.key.clone());
                            state.conn_detail_scroll = 0.0;
                            trigger_detail_fade(hwnd, state);
                            request_repaint(hwnd);
                        }
                    }
                }
                ConnectionsHit::TableScrollbar => {
                    apply_conn_scrollbar_drag(hwnd, state, pt.y);
                }
                ConnectionsHit::TrustProcess => {
                    if let Some((_, c)) = state.selected_connection() {
                        if let Some(path) = c.process_path.clone() {
                            let signer = c.signer.clone();
                            send_command(hwnd, state, UiToCore::TrustProcess { path, signer });
                        }
                    }
                }
                ConnectionsHit::TrustDestination => {
                    if let Some((_, c)) = state.selected_connection() {
                        let host = c
                            .domain
                            .clone()
                            .filter(|d| !d.is_empty())
                            .unwrap_or_else(|| c.key.remote_addr.to_string());
                        let port = (c.key.remote_port != 0).then_some(c.key.remote_port);
                        send_command(hwnd, state, UiToCore::TrustDestination { host, port });
                    }
                }
                ConnectionsHit::OpenFileLocation => {
                    if let Some((_, c)) = state.selected_connection() {
                        if let Some(path) = c.process_path.as_deref() {
                            let _ = win_actions::open_file_location(path);
                        }
                    }
                }
                ConnectionsHit::CopyDetails => {
                    if let Some((_, c)) = state.selected_connection() {
                        let text = format_connection_details_lang(c, state.settings.language);
                        let _ = win_actions::copy_text_to_clipboard(hwnd, &text);
                    }
                }
                ConnectionsHit::ShowProcess => {
                    if let Some((_, c)) = state.selected_connection() {
                        state.procs_state.selected_name = Some(c.process_name.clone());
                        state.procs_state.dest_scroll = 0.0;
                        state.procs_state.listen_scroll = 0.0;
                        trigger_tab_switch(hwnd, state, Tab::Processes);
                        trigger_detail_fade(hwnd, state);
                        sync_native_controls_geometry(hwnd, state);
                        request_repaint(hwnd);
                    }
                }
            }
        }
    } else if state.active_tab == Tab::Processes {
        if let Some(hit) = state
            .last_procs_layout
            .as_ref()
            .and_then(|pl| hit_test_processes(pl, pt))
        {
            match hit {
                ProcessesHit::Sort(sort) => {
                    if state.procs_state.sort != sort {
                        let old = procs_sort_idx(state.procs_state.sort);
                        let new = procs_sort_idx(sort);
                        state.procs_state.sort = sort;
                        state.procs_state.list_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_PROCS_SORT, old, new);
                        request_repaint(hwnd);
                    }
                }
                ProcessesHit::SelectProcess(name) => {
                    if state.procs_state.selected_name.as_deref() != Some(name.as_str()) {
                        state.procs_state.selected_name = Some(name);
                        state.procs_state.dest_scroll = 0.0;
                        state.procs_state.listen_scroll = 0.0;
                        trigger_detail_fade(hwnd, state);
                        request_repaint(hwnd);
                    }
                }
                ProcessesHit::TrustProcess => {
                    let sel_name = state
                        .last_procs_layout
                        .as_ref()
                        .and_then(|pl| pl.effective_selected.clone());
                    if let Some(proc) = sel_name.and_then(|n| {
                        state
                            .last_snapshot
                            .processes
                            .iter()
                            .find(|p| p.name.eq_ignore_ascii_case(&n))
                            .cloned()
                    }) {
                        if let Some(path) = proc.path {
                            send_command(
                                hwnd,
                                state,
                                UiToCore::TrustProcess {
                                    path,
                                    signer: proc.signer,
                                },
                            );
                        }
                    }
                }
                ProcessesHit::OpenLocation => {
                    let sel_name = state
                        .last_procs_layout
                        .as_ref()
                        .and_then(|pl| pl.effective_selected.clone());
                    if let Some(path) = sel_name.and_then(|n| {
                        state
                            .last_snapshot
                            .processes
                            .iter()
                            .find(|p| p.name.eq_ignore_ascii_case(&n))
                            .and_then(|p| p.path.clone())
                    }) {
                        let _ = win_actions::open_file_location(&path);
                    }
                }
            }
        }
    } else if state.active_tab == Tab::Log {
        if let Some(hit) = state
            .last_log_layout
            .as_ref()
            .and_then(|ll| hit_test_log(ll, pt))
        {
            match hit {
                LogHit::ToggleType(chip) => {
                    state.log_state.toggle_type(chip);
                    state.log_state.list_scroll = 0.0;
                    request_repaint(hwnd);
                }
                LogHit::Range(rng) => {
                    if state.log_state.range != rng {
                        let old = log_range_idx(state.log_state.range);
                        let new = log_range_idx(rng);
                        state.log_state.range = rng;
                        state.log_state.list_scroll = 0.0;
                        trigger_segment_anim(hwnd, state, SEG_LOG_RANGE, old, new);
                        request_log_reload(hwnd, state);
                        request_repaint(hwnd);
                    }
                }
                LogHit::SelectRow(idx) => {
                    if state.log_state.selected_idx != Some(idx) {
                        state.log_state.selected_idx = Some(idx);
                        state.log_state.detail_scroll = 0.0;
                        trigger_detail_fade(hwnd, state);
                        request_repaint(hwnd);
                    }
                }
                LogHit::CopyJson => {
                    let sel = state
                        .last_log_layout
                        .as_ref()
                        .and_then(|ll| ll.effective_selected)
                        .and_then(|i| state.log_state.entries.get(i));
                    if let Some(entry) = sel {
                        if let Ok(json) = serde_json::to_string_pretty(entry) {
                            let _ = win_actions::copy_text_to_clipboard(hwnd, &json);
                        }
                    }
                }
                LogHit::ShowInConnections => {
                    let sel = state
                        .last_log_layout
                        .as_ref()
                        .and_then(|ll| ll.effective_selected)
                        .and_then(|i| state.log_state.entries.get(i))
                        .cloned();
                    if let Some(entry) = sel {
                        jump_log_entry_to_connections(hwnd, state, &entry);
                    }
                }
                LogHit::ExportCsv => {
                    let refs: Vec<_> = state
                        .last_log_layout
                        .as_ref()
                        .map(|ll| {
                            ll.visible_indices
                                .iter()
                                .filter_map(|&i| state.log_state.entries.get(i))
                                .collect()
                        })
                        .unwrap_or_default();
                    if !refs.is_empty() {
                        let lang = state.settings.language;
                        if let Some(path) = win_actions::save_file_dialog(
                            hwnd,
                            t(lang, StrKey::ExportCsvDialogTitle),
                            "netwatch-log.csv",
                            "csv",
                            t(lang, StrKey::ExportCsvFilter),
                            "*.csv",
                        ) {
                            let csv = export_logs_to_csv(&refs);
                            let _ = std::fs::write(path, csv);
                        }
                    }
                }
                LogHit::ExportJsonl => {
                    let refs: Vec<_> = state
                        .last_log_layout
                        .as_ref()
                        .map(|ll| {
                            ll.visible_indices
                                .iter()
                                .filter_map(|&i| state.log_state.entries.get(i))
                                .collect()
                        })
                        .unwrap_or_default();
                    if !refs.is_empty() {
                        let lang = state.settings.language;
                        if let Some(path) = win_actions::save_file_dialog(
                            hwnd,
                            t(lang, StrKey::ExportJsonlDialogTitle),
                            "netwatch-log.jsonl",
                            "jsonl",
                            t(lang, StrKey::ExportJsonlFilter),
                            "*.jsonl",
                        ) {
                            let jsonl = export_logs_to_jsonl(&refs);
                            let _ = std::fs::write(path, jsonl);
                        }
                    }
                }
            }
        }
    } else if state.active_tab == Tab::Settings {
        if let Some(hit) = state
            .last_settings_layout
            .as_ref()
            .and_then(|sl| hit_test_settings(sl, pt))
        {
            handle_settings_click(hwnd, state, hit, pt);
        }
    }
}

fn netwatch_data_dir() -> PathBuf {
    crate::winutil::program_data().join("NetWatch")
}

fn apply_slider_drag(hwnd: HWND, state: &mut WindowState, kind: SliderKind, x: f32) {
    let Some(sl) = &state.last_settings_layout else {
        return;
    };
    let track = match kind {
        SliderKind::Suspicious => sl.sus_slider_rect,
        SliderKind::Unusual => sl.unusual_slider_rect,
    };
    let val = slider_value_from_x(track, x, 1, 100);
    let changed = match kind {
        SliderKind::Suspicious => {
            let prev = state.settings.suspicious_threshold;
            state.settings.suspicious_threshold = val;
            if state.settings.unusual_threshold > val {
                state.settings.unusual_threshold = val;
            }
            state.settings.suspicious_threshold != prev
        }
        SliderKind::Unusual => {
            let prev = state.settings.unusual_threshold;
            state.settings.unusual_threshold = val;
            if state.settings.suspicious_threshold < val {
                state.settings.suspicious_threshold = val;
            }
            state.settings.unusual_threshold != prev
        }
    };
    if changed {
        request_repaint(hwnd);
    }
}

fn push_settings_to_core(hwnd: HWND, state: &mut WindowState) {
    state.settings = sanitize_settings(state.settings.clone());
    send_command(hwnd, state, UiToCore::SetSettings(state.settings.clone()));
}

fn dir_filter_idx(d: DirectionFilter) -> usize {
    match d {
        DirectionFilter::All => 0,
        DirectionFilter::Inbound => 1,
        DirectionFilter::Outbound => 2,
    }
}

fn procs_sort_idx(s: ProcessSort) -> usize {
    match s {
        ProcessSort::Risk => 0,
        ProcessSort::Traffic => 1,
        ProcessSort::Name => 2,
    }
}

fn log_range_idx(r: LogRange) -> usize {
    match r {
        LogRange::Today => 0,
        LogRange::Days7 => 1,
        LogRange::Days30 => 2,
    }
}

fn keep_log_idx(days: u64) -> usize {
    if days <= 7 {
        0
    } else if days <= 30 {
        1
    } else {
        2
    }
}

fn effects_setting_idx(e: DashboardEffects) -> usize {
    match e {
        DashboardEffects::Auto => 0,
        DashboardEffects::Full => 1,
        DashboardEffects::Simple => 2,
    }
}

fn handle_settings_click(hwnd: HWND, state: &mut WindowState, hit: SettingsHit, pt: Point) {
    match hit {
        SettingsHit::Language(lang) => {
            if state.settings.language != lang {
                let old = usize::from(state.settings.language == LanguageSetting::Id);
                let new = usize::from(lang == LanguageSetting::Id);
                state.settings.language = lang;
                trigger_segment_anim(hwnd, state, SEG_SET_LANG, old, new);
                rebuild_overview_data(state);
                sync_native_controls_geometry(hwnd, state);
                push_settings_to_core(hwnd, state);
                request_repaint(hwnd);
            }
        }
        SettingsHit::Theme(th) => {
            if state.settings.theme != th {
                let old = match state.settings.theme {
                    ThemeSetting::System => 0,
                    ThemeSetting::Light => 1,
                    ThemeSetting::Dark => 2,
                };
                let new = match th {
                    ThemeSetting::System => 0,
                    ThemeSetting::Light => 1,
                    ThemeSetting::Dark => 2,
                };
                state.settings.theme = th;
                state.theme_mode = match th {
                    ThemeSetting::System => ThemeMode::System,
                    ThemeSetting::Light => ThemeMode::Light,
                    ThemeSetting::Dark => ThemeMode::Dark,
                };
                trigger_segment_anim(hwnd, state, SEG_SET_THEME, old, new);
                apply_theme(hwnd, state);
                push_settings_to_core(hwnd, state);
                request_repaint(hwnd);
            }
        }
        SettingsHit::ToggleStartWithWindows => {
            let old = state.settings.start_with_windows;
            state.settings.start_with_windows = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_START_WITH_WINDOWS, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::ToggleOpenDashboardOnStart => {
            let old = state.settings.open_dashboard_on_start;
            state.settings.open_dashboard_on_start = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_OPEN_DASHBOARD_ON_START, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::Slider(kind) => {
            apply_slider_drag(hwnd, state, kind, pt.x);
            push_settings_to_core(hwnd, state);
        }
        SettingsHit::ToggleFlagNewDest => {
            let old = state.settings.flag_new_destination;
            state.settings.flag_new_destination = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_FLAG_NEW_DEST, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::EditRulesToml => {
            let path = netwatch_data_dir().join("rules.toml");
            let _ = win_actions::open_in_notepad(&path);
        }
        SettingsHit::TrustedTab(tab) => {
            if state.settings_state.trusted_tab != tab {
                let old = trusted_tab_index(state.settings_state.trusted_tab);
                let new = trusted_tab_index(tab);
                state.settings_state.trusted_tab = tab;
                state.settings_state.trusted_scroll = 0.0;
                trigger_segment_anim(hwnd, state, SEG_SET_TRUSTED, old, new);
                request_repaint(hwnd);
            }
        }
        SettingsHit::RemoveTrustedProcess(idx) => {
            if let Some(entry) = state.whitelist.processes.get(idx).cloned() {
                send_command(
                    hwnd,
                    state,
                    UiToCore::RemoveTrustProcess {
                        path: entry.path,
                        signer: entry.signer,
                    },
                );
            }
        }
        SettingsHit::RemoveDefaultPublisher(idx) => {
            let active = active_default_publishers(&state.whitelist.disabled_default_publishers);
            if let Some(pub_entry) = active.get(idx) {
                send_command(
                    hwnd,
                    state,
                    UiToCore::RemoveDefaultPublisher {
                        publisher_id: pub_entry.id.to_string(),
                    },
                );
            }
        }
        SettingsHit::ReleaseQuarantine(idx) => {
            if let Some(entry) = state.whitelist.quarantined.get(idx).cloned() {
                send_command(hwnd, state, UiToCore::ReleaseQuarantine { path: entry.path });
            }
        }
        SettingsHit::RemoveTrustedDestination(idx) => {
            if let Some(entry) = state.whitelist.destinations.get(idx).cloned() {
                send_command(
                    hwnd,
                    state,
                    UiToCore::RemoveTrustDestination {
                        host: entry.host,
                        port: entry.port,
                    },
                );
            }
        }
        SettingsHit::ToggleWfpAudit => {
            let old = state.last_snapshot.wfp_active;
            let next = !old;
            state.last_snapshot.wfp_active = next;
            trigger_toggle_anim(hwnd, state, TOGGLE_WFP_AUDIT, old, next);
            send_command(hwnd, state, UiToCore::SetWfpAudit(next));
            request_repaint(hwnd);
        }
        SettingsHit::ToggleNotifySuspicious => {
            let old = state.settings.notifications.notify_suspicious;
            state.settings.notifications.notify_suspicious = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_NOTIFY_SUS, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::ToggleNotifyUnusual => {
            let old = state.settings.notifications.notify_unusual;
            state.settings.notifications.notify_unusual = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_NOTIFY_UNUSUAL, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::ToggleNotifyEventsLost => {
            let old = state.settings.notifications.notify_events_lost;
            state.settings.notifications.notify_events_lost = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_NOTIFY_LOST, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::ToggleQuietHours => {
            let old = state.settings.notifications.quiet_hours_enabled;
            state.settings.notifications.quiet_hours_enabled = !old;
            trigger_toggle_anim(hwnd, state, TOGGLE_QUIET_HOURS, old, !old);
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::CycleQuietStart => {
            state.settings.notifications.quiet_start_hour =
                (state.settings.notifications.quiet_start_hour + 1) % 24;
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::CycleQuietEnd => {
            state.settings.notifications.quiet_end_hour =
                (state.settings.notifications.quiet_end_hour + 1) % 24;
            push_settings_to_core(hwnd, state);
            request_repaint(hwnd);
        }
        SettingsHit::KeepLogDays(days) => {
            if state.settings.log_retention_days != days {
                let old = keep_log_idx(state.settings.log_retention_days);
                let new = keep_log_idx(days);
                state.settings.log_retention_days = days;
                trigger_segment_anim(hwnd, state, SEG_SET_KEEP_LOG, old, new);
                push_settings_to_core(hwnd, state);
                request_repaint(hwnd);
            }
        }
        SettingsHit::Effects(eff) => {
            if state.settings.dashboard_effects != eff {
                let old = effects_setting_idx(state.settings.dashboard_effects);
                let new = effects_setting_idx(eff);
                state.settings.dashboard_effects = eff;
                state.recompute_effects();
                state.bump_overview_base();
                trigger_segment_anim(hwnd, state, SEG_SET_EFFECTS, old, new);
                push_settings_to_core(hwnd, state);
                request_repaint(hwnd);
            }
        }
        SettingsHit::HashProvider(p) => {
            if state.settings.hash_provider != p {
                let old = hash_provider_idx(state.settings.hash_provider);
                state.settings.hash_provider = p;
                trigger_segment_anim(hwnd, state, SEG_SET_HASH, old, hash_provider_idx(p));
                push_settings_to_core(hwnd, state);
                request_repaint(hwnd);
            }
        }
        SettingsHit::PasteVtKey => {
            // VirusTotal keys are 64 hex chars; refuse anything else so a stray clipboard never gets saved.
            let key = win_actions::read_clipboard_text(hwnd).unwrap_or_default().trim().to_string();
            if key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()) {
                state.settings.vt_api_key = key;
                push_settings_to_core(hwnd, state);
            } else {
                let lang = state.settings.language;
                win_actions::show_warning(hwnd, t(lang, StrKey::SetVtKey), t(lang, StrKey::VtKeyInvalid));
            }
            request_repaint(hwnd);
        }
        SettingsHit::OpenLogFolder => {
            let dir = netwatch_data_dir().join("logs");
            let _ = win_actions::open_folder(&dir);
        }
        SettingsHit::ResetLearnedState => {
            open_confirm_modal(hwnd, state, ActiveModal::ResetLearnedState);
        }
        SettingsHit::Scrollbar => {
            apply_settings_scrollbar_drag(hwnd, state, pt.y);
        }
        SettingsHit::TrustedScrollbar => {
            apply_trusted_scrollbar_drag(hwnd, state, pt.y);
        }
    }
}

fn request_log_reload(hwnd: HWND, state: &mut WindowState) {
    let days = state.log_state.range.days();
    send_command(
        hwnd,
        state,
        UiToCore::ReadLog {
            days,
            types: Some(LogTabState::core_request_types()),
            query: String::new(),
        },
    );
}

fn jump_log_entry_to_connections(
    hwnd: HWND,
    state: &mut WindowState,
    entry: &crate::logger::LogEntry,
) {
    // Try to locate the exact connection in the live/history snapshot; fall back to filtering by process name.
    let found = state.last_snapshot.connections.iter().find(|c| {
        let proc_ok = entry
            .process
            .as_deref()
            .is_some_and(|p| c.process_name.eq_ignore_ascii_case(p));
        let remote_ok = entry.remote.as_deref().is_some_and(|r| {
            let full = format!("{}:{}", c.key.remote_addr, c.key.remote_port);
            full.eq_ignore_ascii_case(r) || c.key.remote_addr.to_string().eq_ignore_ascii_case(r)
        });
        let dom_ok = entry.domain.as_deref().is_some_and(|d| {
            c.domain
                .as_deref()
                .is_some_and(|cd| cd.eq_ignore_ascii_case(d))
        });
        proc_ok && (remote_ok || dom_ok || (entry.remote.is_none() && entry.domain.is_none()))
    });

    state.conn_filter.verdict = crate::ui::tabs::connections::VerdictFilter::All;
    state.conn_filter.direction = DirectionFilter::All;
    state.conn_filter.history_mode = true;
    if let Some(conn) = found {
        state.selected_conn_key = Some(conn.key.clone());
        state.conn_filter.query.clear();
    } else if let Some(proc_name) = entry.process.as_deref().filter(|s| !s.is_empty()) {
        state.conn_filter.query = proc_name.to_string();
        state.selected_conn_key = None;
    }
    state.conn_table_scroll = 0.0;
    state.conn_detail_scroll = 0.0;
    trigger_tab_switch(hwnd, state, Tab::Connections);
    trigger_detail_fade(hwnd, state);
    rebuild_filtered_connections(state);
    // Scroll the jumped-to connection into view when found.
    if let Some((row_idx, _)) = state.selected_connection() {
        state.conn_table_scroll = (row_idx as f32 * CONN_TABLE_ROW_H).max(0.0);
    }
    sync_native_controls_geometry(hwnd, state);
    request_repaint(hwnd);
}

fn apply_conn_scrollbar_drag(hwnd: HWND, state: &mut WindowState, y_dip: f32) {
    let Some(layout) = &state.last_conn_layout else {
        return;
    };
    let Some(track) = layout.table_scrollbar_track else {
        return;
    };
    let next = table_scroll_from_y(track, y_dip, layout.table_max_scroll);
    if (next - state.conn_table_scroll).abs() > 0.1 {
        state.conn_table_scroll = next;
        request_repaint(hwnd);
    }
}

fn apply_settings_scrollbar_drag(hwnd: HWND, state: &mut WindowState, y_dip: f32) {
    let Some(layout) = &state.last_settings_layout else {
        return;
    };
    let Some(track) = layout.body_scrollbar_track else {
        return;
    };
    let next = table_scroll_from_y(track, y_dip, layout.body_max_scroll);
    if (next - state.settings_state.body_scroll).abs() > 0.1 {
        state.settings_state.body_scroll = next;
        request_repaint(hwnd);
    }
}

fn apply_trusted_scrollbar_drag(hwnd: HWND, state: &mut WindowState, y_dip: f32) {
    let Some(layout) = &state.last_settings_layout else {
        return;
    };
    let Some(track) = layout.trusted_scrollbar_track else {
        return;
    };
    let next = table_scroll_from_y(track, y_dip, layout.trusted_max_scroll);
    if (next - state.settings_state.trusted_scroll).abs() > 0.1 {
        state.settings_state.trusted_scroll = next;
        request_repaint(hwnd);
    }
}

fn handle_settings_keydown(hwnd: HWND, state: &mut WindowState, vkey: u16) {
    let Some(layout) = &state.last_settings_layout else {
        return;
    };
    if layout.body_max_scroll <= 0.5 {
        return;
    }
    let page = (layout.body_viewport_rect.h * 0.85).max(80.0);
    let next = if vkey == VK_UP.0 {
        state.settings_state.body_scroll - 48.0
    } else if vkey == VK_DOWN.0 {
        state.settings_state.body_scroll + 48.0
    } else if vkey == VK_PRIOR.0 {
        state.settings_state.body_scroll - page
    } else if vkey == VK_NEXT.0 {
        state.settings_state.body_scroll + page
    } else if vkey == VK_HOME.0 {
        0.0
    } else if vkey == VK_END.0 {
        layout.body_max_scroll
    } else {
        return;
    }
    .clamp(0.0, layout.body_max_scroll);
    if (next - state.settings_state.body_scroll).abs() > 0.1 {
        state.settings_state.body_scroll = next;
        request_repaint(hwnd);
    }
}

fn handle_connections_keydown(hwnd: HWND, state: &mut WindowState, vkey: u16) {
    let total = state.filtered_conn_indices.len();
    if total == 0 {
        return;
    }
    let cur_idx = state.selected_connection().map_or(0, |(idx, _)| idx);
    let page_rows = state
        .last_conn_layout
        .as_ref()
        .map(|l| (l.table_body_rect.h / CONN_TABLE_ROW_H).floor().max(1.0) as usize)
        .unwrap_or(10);

    let next_idx = if vkey == VK_UP.0 {
        cur_idx.saturating_sub(1)
    } else if vkey == VK_DOWN.0 {
        (cur_idx + 1).min(total - 1)
    } else if vkey == VK_PRIOR.0 {
        cur_idx.saturating_sub(page_rows)
    } else if vkey == VK_NEXT.0 {
        (cur_idx + page_rows).min(total - 1)
    } else if vkey == VK_HOME.0 {
        0
    } else if vkey == VK_END.0 {
        total - 1
    } else {
        return;
    };

    if let Some(conn) = state.filtered_connection(next_idx) {
        let changed = state.selected_conn_key.as_ref() != Some(&conn.key);
        state.selected_conn_key = Some(conn.key.clone());
        state.conn_detail_scroll = 0.0;
        if changed {
            trigger_detail_fade(hwnd, state);
        }
        if let Some(layout) = &state.last_conn_layout {
            let row_top = next_idx as f32 * CONN_TABLE_ROW_H;
            let row_bot = row_top + CONN_TABLE_ROW_H;
            let view_h = layout.table_body_rect.h.max(CONN_TABLE_ROW_H);
            if row_top < state.conn_table_scroll {
                state.conn_table_scroll = row_top;
            } else if row_bot > state.conn_table_scroll + view_h {
                state.conn_table_scroll = (row_bot - view_h).clamp(0.0, layout.table_max_scroll);
            }
        }
        request_repaint(hwnd);
    }
}

/// Drain non-blocking updates from `UiDataSource`. Redraws only when new data arrives.
fn poll_source(hwnd: HWND, state: &mut WindowState) {
    if state.disconnected {
        return;
    }

    let events = state.source.poll();
    if events.is_empty() {
        return;
    }

    let mut received_snapshot = false;
    let mut received_log_result = false;
    let mut received_whitelist = false;
    let mut disconnected_now = false;
    let mut shutdown_now = false;
    let mut focus_now = false;
    let mut focus_connection: Option<Option<ConnectionKey>> = None;
    let mut updated_settings: Option<SettingsConfig> = None;

    for ev in events {
        match ev {
            UiEvent::Snapshot(snap) => {
                state.paused = snap.paused;
                state.last_snapshot = snap;
                received_snapshot = true;
            }
            UiEvent::SettingsChanged(cfg) => {
                updated_settings = Some(cfg);
            }
            UiEvent::WhitelistChanged(wl) => {
                state.whitelist = wl;
                received_whitelist = true;
            }
            UiEvent::LogResult { entries, truncated } => {
                state.log_state.selected_idx = (!entries.is_empty()).then_some(0);
                state.log_state.entries = entries;
                state.log_state.truncated = truncated;
                state.log_state.loaded = true;
                state.log_state.list_scroll = 0.0;
                state.log_state.detail_scroll = 0.0;
                received_log_result = true;
            }
            UiEvent::Focus => focus_now = true,
            UiEvent::FocusConnection(target) => {
                focus_now = true;
                focus_connection = Some(target);
            }
            UiEvent::Shutdown => {
                shutdown_now = true;
                break;
            }
            UiEvent::Disconnected => {
                disconnected_now = true;
                break;
            }
        }
    }

    if shutdown_now {
        unsafe {
            let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
            let _ = DestroyWindow(hwnd);
        }
        return;
    }

    if disconnected_now {
        mark_disconnected(hwnd, state);
        return;
    }

    let mut need_repaint = false;

    let mut autostart_refused = false;
    if let Some(cfg) = updated_settings {
        // The switch flips at once here; the core answers "off" if Windows refused the task.
        autostart_refused = state.settings.start_with_windows && !cfg.start_with_windows;
        need_repaint |= autostart_refused;
        let prev_lang = state.settings.language;
        let new_mode = match cfg.theme {
            ThemeSetting::Light => ThemeMode::Light,
            ThemeSetting::Dark => ThemeMode::Dark,
            ThemeSetting::System => ThemeMode::System,
        };
        state.settings = cfg;
        if state.settings.language != prev_lang {
            rebuild_overview_data(state);
            sync_native_controls_geometry(hwnd, state);
            need_repaint = true;
        }
        if state.recompute_effects() {
            need_repaint = true;
        }
        if new_mode != state.theme_mode {
            state.theme_mode = new_mode;
            apply_theme(hwnd, state);
            need_repaint = true;
        }
    }

    if focus_now {
        unsafe {
            if IsIconic(hwnd).as_bool() {
                let _ = ShowWindow(hwnd, SW_RESTORE);
            } else {
                let _ = ShowWindow(hwnd, SW_SHOW);
            }
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
    }

    if received_snapshot {
        rebuild_overview_data(state);
        rebuild_filtered_connections(state);
        need_repaint = true;
    }

    if let Some(target) = focus_connection {
        focus_connections_tab(hwnd, state, target);
        need_repaint = true;
    }

    if received_log_result || received_whitelist {
        need_repaint = true;
    }

    if need_repaint {
        request_repaint(hwnd);
    }
    if autostart_refused {
        let lang = state.settings.language;
        win_actions::show_warning(hwnd, t(lang, StrKey::SetStartWithWindows), t(lang, StrKey::AutostartFailed));
    }
}

fn send_command(hwnd: HWND, state: &mut WindowState, cmd: UiToCore) {
    if state.disconnected {
        return;
    }
    if !state.source.send(cmd) {
        mark_disconnected(hwnd, state);
    }
}

fn rebuild_overview_data(state: &mut WindowState) {
    let lang = state.settings.language;
    state.flow_data = snapshot_to_flow_lang(&state.last_snapshot, lang);
    let now_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    let beams = snapshot_to_beams_at(&state.last_snapshot, lang, now_unix_ms);
    state.events_data = snapshot_to_events_lang(&state.last_snapshot, lang);
    let instant = state.animations_instant();
    state
        .events_interp
        .push_snapshot(state.events_data.clone(), instant);
    // While paused no frames tick the ribbon clock, so show each snapshot as it is.
    state.beams_interp.push_snapshot(beams, instant || state.paused);
    state.bump_overview_base();
}

/// Open the Connections tab and select `target` (called when clicking a tray notification).
fn focus_connections_tab(hwnd: HWND, state: &mut WindowState, target: Option<ConnectionKey>) {
    trigger_tab_switch(hwnd, state, Tab::Connections);
    if let Some(key) = target {
        state.conn_filter.verdict = crate::ui::tabs::connections::VerdictFilter::All;
        state.conn_filter.direction = DirectionFilter::All;
        state.conn_filter.query.clear();
        if let Some(conn) = state.last_snapshot.connections.iter().find(|c| c.key == key) {
            if conn.closed {
                state.conn_filter.history_mode = true;
            }
            if conn.verdict == crate::model::Verdict::Local {
                state.conn_filter.hide_loopback = false;
            }
        }
        state.selected_conn_key = Some(key);
        state.conn_detail_scroll = 0.0;
        rebuild_filtered_connections(state);
        if let Some((row_idx, _)) = state.selected_connection() {
            state.conn_table_scroll = (row_idx as f32 * CONN_TABLE_ROW_H).max(0.0);
        }
    }
    sync_native_controls_geometry(hwnd, state);
}

fn mark_disconnected(hwnd: HWND, state: &mut WindowState) {
    state.disconnected = true;
    let title = HSTRING::from(t(state.settings.language, StrKey::WindowTitleDisconnected));
    unsafe {
        let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
        let _ = SetWindowTextW(hwnd, PCWSTR(title.as_ptr()));
    }
    request_repaint(hwnd);
}

unsafe fn init_search_edit(hwnd: HWND, state: &mut WindowState) {
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(None) }.unwrap_or_default().into();
    state.hwnd_search = unsafe {
        CreateWindowExW(
            Default::default(),
            WC_EDITW,
            PCWSTR::null(),
            WS_CHILD | WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
            0,
            0,
            0,
            0,
            Some(hwnd),
            Some(HMENU(IDC_SEARCH_EDIT as isize as *mut c_void)),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default();

    if !state.hwnd_search.0.is_null() {
        let cue = HSTRING::from(t(
            state.settings.language,
            StrKey::SearchConnectionsPlaceholder,
        ));
        unsafe {
            SendMessageW(
                state.hwnd_search,
                EM_SETCUEBANNER,
                Some(WPARAM(1)),
                Some(LPARAM(cue.as_ptr() as isize)),
            );
        }
    }
}

fn read_edit_text(hwnd_edit: HWND) -> String {
    if hwnd_edit.0.is_null() {
        return String::new();
    }
    let mut buf = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd_edit, &mut buf) }.max(0) as usize;
    String::from_utf16_lossy(&buf[..len.min(buf.len())])
}

fn set_search_edit_text_and_cue(state: &mut WindowState, text: &str, cue: &str) {
    if state.hwnd_search.0.is_null() {
        return;
    }
    state.updating_search_text = true;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let cue_h = HSTRING::from(cue);
    unsafe {
        let _ = SetWindowTextW(state.hwnd_search, PCWSTR(wide.as_ptr()));
        SendMessageW(
            state.hwnd_search,
            EM_SETCUEBANNER,
            Some(WPARAM(1)),
            Some(LPARAM(cue_h.as_ptr() as isize)),
        );
    }
    state.updating_search_text = false;
}

/// Lightweight resize-time helper: repositions `hwnd_search` from the already-computed active
/// tab layout without re-running layout or resetting the Edit control's text/cue banner.
fn reposition_search_edit_from_layout(state: &mut WindowState) {
    if state.hwnd_search.0.is_null() {
        return;
    }
    let search_rect = match state.active_tab {
        Tab::Connections => state.last_conn_layout.as_ref().map(|l| l.search_rect),
        Tab::Processes => state.last_procs_layout.as_ref().map(|l| l.search_rect),
        Tab::Log => state.last_log_layout.as_ref().map(|l| l.search_rect),
        Tab::Overview | Tab::Settings => None,
    };

    if let Some(sr) = search_rect.filter(|r| r.w > 4.0 && r.h > 4.0) {
        let px_rect = (
            state.px(sr.x + 10.0),
            state.px(sr.y + 7.0),
            state.px(sr.w - 20.0).max(20),
            state.px((sr.h - 14.0).max(16.0)),
        );
        if state.last_search_px != Some(px_rect) {
            unsafe {
                let _ = MoveWindow(
                    state.hwnd_search,
                    px_rect.0,
                    px_rect.1,
                    px_rect.2,
                    px_rect.3,
                    true,
                );
            }
            state.last_search_px = Some(px_rect);
        }
        if !state.last_search_visible {
            unsafe {
                let _ = ShowWindow(state.hwnd_search, SW_SHOW);
            }
            state.last_search_visible = true;
        }
    } else if state.last_search_visible {
        unsafe {
            let _ = ShowWindow(state.hwnd_search, SW_HIDE);
        }
        state.last_search_visible = false;
    }
}

/// Show and position the native dark search Edit box for tabs that have a search bar.
fn sync_native_controls_geometry(_hwnd: HWND, state: &mut WindowState) {
    if state.hwnd_search.0.is_null() {
        return;
    }
    let lang = state.settings.language;
    let frame = layout_frame(
        &FrameInput {
            active_tab: state.active_tab,
            dark_theme: state.is_dark(),
            effects: state.effects_mode,
            lang,
            paused: state.paused,
            maximized: state.maximized,
            status: snapshot_to_status(&state.last_snapshot, state.disconnected),
            hover: None,
        },
        state.client_dip,
    );

    if frame.content_rect.w < 1.0 || frame.content_rect.h < 1.0 {
        unsafe {
            let _ = ShowWindow(state.hwnd_search, SW_HIDE);
        }
        state.last_search_visible = false;
        return;
    }

    match state.active_tab {
        Tab::Connections => {
            let layout = layout_connections_tab(
                &ConnectionsLayoutInput {
                    filter: &state.conn_filter,
                    counts: state.conn_counts,
                    rows: &[],
                    selected_row_idx: None,
                    table_scroll: 0.0,
                    selected: None,
                    dark_theme: state.is_dark(),
                    effects: state.effects_mode,
                    lang,
                    hover: None,
                    detail_scroll: 0.0,
                    draw_search_text: false,
                },
                frame.content_rect,
                frame.eye_rect,
                state.client_dip,
            );
            let sr = layout.search_rect;
            let query = state.conn_filter.query.clone();
            set_search_edit_text_and_cue(
                state,
                &query,
                t(lang, StrKey::SearchConnectionsPlaceholder),
            );
            let px_rect = (
                state.px(sr.x + 10.0),
                state.px(sr.y + 7.0),
                state.px(sr.w - 20.0).max(20),
                state.px((sr.h - 14.0).max(16.0)),
            );
            unsafe {
                let _ = MoveWindow(
                    state.hwnd_search,
                    px_rect.0,
                    px_rect.1,
                    px_rect.2,
                    px_rect.3,
                    true,
                );
                let _ = ShowWindow(state.hwnd_search, SW_SHOW);
            }
            state.last_search_px = Some(px_rect);
            state.last_search_visible = true;
        }
        Tab::Processes => {
            let layout = layout_processes_tab(
                &ProcessesLayoutInput {
                    processes: &state.last_snapshot.processes,
                    process_bytes: &state.last_snapshot.process_bytes,
                    state: &state.procs_state,
                    dark_theme: state.is_dark(),
                    effects: state.effects_mode,
                    lang,
                    hover: None,
                    draw_search_text: false,
                },
                frame.content_rect,
                frame.eye_rect,
                state.client_dip,
            );
            let sr = layout.search_rect;
            let query = state.procs_state.query.clone();
            set_search_edit_text_and_cue(
                state,
                &query,
                t(lang, StrKey::SearchProcessesPlaceholder),
            );
            let px_rect = (
                state.px(sr.x + 10.0),
                state.px(sr.y + 7.0),
                state.px(sr.w - 20.0).max(20),
                state.px((sr.h - 14.0).max(16.0)),
            );
            unsafe {
                let _ = MoveWindow(
                    state.hwnd_search,
                    px_rect.0,
                    px_rect.1,
                    px_rect.2,
                    px_rect.3,
                    true,
                );
                let _ = ShowWindow(state.hwnd_search, SW_SHOW);
            }
            state.last_search_px = Some(px_rect);
            state.last_search_visible = true;
        }
        Tab::Log => {
            let layout = layout_log_tab(
                &LogLayoutInput {
                    state: &state.log_state,
                    retention_days: state.settings.log_retention_days,
                    today: Local::now().date_naive(),
                    dark_theme: state.is_dark(),
                    effects: state.effects_mode,
                    lang,
                    hover: None,
                    draw_search_text: false,
                },
                frame.content_rect,
                frame.eye_rect,
                state.client_dip,
            );
            let sr = layout.search_rect;
            let query = state.log_state.query.clone();
            set_search_edit_text_and_cue(state, &query, t(lang, StrKey::SearchLogPlaceholder));
            let px_rect = (
                state.px(sr.x + 10.0),
                state.px(sr.y + 7.0),
                state.px(sr.w - 20.0).max(20),
                state.px((sr.h - 14.0).max(16.0)),
            );
            unsafe {
                let _ = MoveWindow(
                    state.hwnd_search,
                    px_rect.0,
                    px_rect.1,
                    px_rect.2,
                    px_rect.3,
                    true,
                );
                let _ = ShowWindow(state.hwnd_search, SW_SHOW);
            }
            state.last_search_px = Some(px_rect);
            state.last_search_visible = true;
        }
        _ => {
            unsafe {
                let _ = ShowWindow(state.hwnd_search, SW_HIDE);
            }
            state.last_search_visible = false;
        }
    }
}

fn apply_font(state: &mut WindowState) {
    let mut ncm = NONCLIENTMETRICSW {
        cbSize: size_of::<NONCLIENTMETRICSW>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        SystemParametersInfoForDpi(
            SPI_GETNONCLIENTMETRICS.0,
            ncm.cbSize,
            Some((&mut ncm as *mut NONCLIENTMETRICSW).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0).0,
            state.dpi,
        )
    };
    if ok.is_err() {
        return;
    }
    let new_font = unsafe { CreateFontIndirectW(&ncm.lfMessageFont) };
    unsafe {
        if !state.hwnd_search.0.is_null() {
            SendMessageW(
                state.hwnd_search,
                WM_SETFONT,
                Some(WPARAM(new_font.0 as usize)),
                Some(LPARAM(1)),
            );
        }
    }
    if !state.font.is_invalid() {
        unsafe {
            let _ = DeleteObject(state.font.into());
        }
    }
    state.font = new_font;
}

fn apply_theme(hwnd: HWND, state: &mut WindowState) {
    let dark = state.is_dark();
    state.pal = theme::palette(dark);
    state.bump_overview_base();
    if let Some(d2d) = state.renderer.as_mut() {
        d2d.clear_base_cache();
    }

    theme::apply_title_bar(hwnd, dark);
    theme::apply_menu_mode(dark);

    if !state.hwnd_search.0.is_null() {
        theme::apply_control_theme(state.hwnd_search, dark, w!("DarkMode_CFD"));
    }

    unsafe {
        if !state.edit_bg_brush.is_invalid() {
            let _ = DeleteObject(state.edit_bg_brush.into());
        }
        let edit_bg = if dark {
            theme::rgb(13, 19, 27)
        } else {
            theme::rgb(252, 253, 255)
        };
        state.edit_bg_brush = CreateSolidBrush(edit_bg);

        if !state.hwnd_search.0.is_null() {
            let _ = InvalidateRect(Some(state.hwnd_search), None, true);
        }
    }
}

fn rebuild_filtered_connections(state: &mut WindowState) {
    state.conn_counts = count_connections_by_verdict(
        &state.last_snapshot.connections,
        state.conn_filter.history_mode,
        state.conn_filter.hide_loopback,
    );
    state.filtered_conn_indices =
        filter_connection_indices(&state.last_snapshot.connections, &state.conn_filter);

    if state.selected_conn_key.is_none() {
        if let Some(first) = state.filtered_connection(0) {
            state.selected_conn_key = Some(first.key.clone());
        }
    }
    let max_h = (state.filtered_conn_indices.len() as f32) * CONN_TABLE_ROW_H;
    state.conn_table_scroll = state.conn_table_scroll.clamp(0.0, max_h);
}

/// Toggle quarantine for one exe. Quarantining always asks first; releasing does not (it only
/// gives the app its network back).
fn quarantine_or_release(hwnd: HWND, state: &mut WindowState, path: String) {
    let lang = state.settings.language;
    if state.whitelist.quarantined.iter().any(|q| q.path.eq_ignore_ascii_case(&path)) {
        send_command(hwnd, state, UiToCore::ReleaseQuarantine { path });
        return;
    }
    if crate::quarantine::validate(&path, std::env::current_exe().ok().as_deref()).is_err() {
        win_actions::show_warning(hwnd, t(lang, StrKey::QuarantineConfirmTitle), t(lang, StrKey::QuarantineRefusedSystem));
        return;
    }
    let body = crate::strings::tf1(lang, StrKey::QuarantineConfirmBody, &path);
    if win_actions::confirm_warning(hwnd, t(lang, StrKey::QuarantineConfirmTitle), &body) {
        send_command(hwnd, state, UiToCore::Quarantine { path });
    }
}

unsafe fn show_row_context_menu(hwnd: HWND, lang: LanguageSetting, can_quarantine: bool, quarantined: bool) {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let trust_proc = HSTRING::from(t(lang, StrKey::CtxTrustProcess));
        let trust_dest = HSTRING::from(t(lang, StrKey::CtxTrustDestination));
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_PROC,
            PCWSTR(trust_proc.as_ptr()),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_DEST,
            PCWSTR(trust_dest.as_ptr()),
        );
        if can_quarantine {
            let q_label = HSTRING::from(t(
                lang,
                if quarantined { StrKey::CtxReleaseQuarantine } else { StrKey::CtxQuarantine },
            ));
            let _ = AppendMenuW(menu, windows::Win32::UI::WindowsAndMessaging::MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, IDM_CTX_QUARANTINE, PCWSTR(q_label.as_ptr()));
        }

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu,
            TPM_LEFTALIGN | TPM_TOPALIGN,
            pt.x,
            pt.y,
            None,
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
    }
}

pub fn fmt_bytes(b: u64) -> String {
    const KB: f64 = 1024.0;
    let f = b as f64;
    if f < KB {
        format!("{b} B")
    } else if f < KB * KB {
        format!("{:.1} KB", f / KB)
    } else if f < KB * KB * KB {
        format!("{:.1} MB", f / (KB * KB))
    } else {
        format!("{:.2} GB", f / (KB * KB * KB))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};

    use chrono::NaiveDate;

    use super::{DashboardSceneInput, build_dashboard_scene, fmt_bytes};
    use crate::config::{SettingsConfig, WhitelistedDestination, WhitelistedProcess};
    use crate::ipc::protocol::{ConnectionDto, SnapshotDto, WhitelistDto};
    use crate::logger::{LogEntry, LogEventType};
    use crate::model::{ConnSource, ConnectionKey, Direction, Proto, Verdict};
    use crate::processes::aggregate_processes;
    use crate::stats::{EventKind, EventRateSnapshot, ProcessByteSnapshot, SecondRateStats};
    use crate::strings::{Reason, ReasonKey};
    use crate::ui::effects::EffectsMode;
    use crate::ui::layout::frame::{FrameInput, StatusBarData, Tab, layout_frame};
    use crate::ui::overview::{snapshot_to_beams, snapshot_to_events, snapshot_to_flow};
    use crate::ui::shapes::{Point, all_shapes_finite};
    use crate::ui::tabs::connections::{ConnectionsFilterState, count_verdicts};
    use crate::ui::tabs::log::LogTabState;
    use crate::ui::tabs::processes::ProcessesTabState;
    use crate::ui::tabs::settings::SettingsTabState;

    #[test]
    fn fmt_bytes_units() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
    }

    fn demo_snapshot_for_stress_test() -> SnapshotDto {
        let mut connections = Vec::new();
        for i in 0..30u16 {
            connections.push(ConnectionDto {
                key: ConnectionKey {
                    pid: 1000 + i as u32,
                    proto: if i % 3 == 0 { Proto::Udp } else { Proto::Tcp },
                    local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                    local_port: 50000 + i,
                    remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, (i % 250) as u8 + 1)),
                    remote_port: if i == 0 { 4444 } else { 443 },
                },
                process_name: if i == 0 {
                    "updater_x.exe".into()
                } else if i % 2 == 0 {
                    "firefox.exe".into()
                } else {
                    "svchost.exe".into()
                },
                process_path: Some(r"C:\Users\user\AppData\Local\Temp\updater_x.exe".into()),
                parent_name: Some("cmd.exe".into()),
                service_name: (i % 2 == 1).then(|| "Dnscache".into()),
                signer: if i == 0 {
                    String::new()
                } else {
                    "Microsoft Windows".into()
                },
                domain: Some("example.org".into()),
                direction: if i == 1 {
                    Direction::Inbound
                } else {
                    Direction::Outbound
                },
                source: ConnSource::Etw,
                bytes_sent: 12_000 + i as u64 * 100,
                bytes_recv: 48_000 + i as u64 * 200,
                packets_sent: 10,
                packets_recv: 20,
                first_seen_unix_ms: 1_797_231_731_000 - (i as u64) * 60_000,
                first_seen_ms: 1000,
                last_seen_ms: 2000,
                closed: false,
                is_new_destination: i == 2,
                verdict: if i == 0 {
                    Verdict::Suspicious
                } else if i == 1 {
                    Verdict::Unusual
                } else {
                    Verdict::App
                },
                score: if i == 0 {
                    87
                } else if i == 1 {
                    45
                } else {
                    0
                },
                reasons: if i == 0 {
                    vec![
                        (Reason::simple(ReasonKey::UnsignedRiskyDir), 40),
                        (Reason::with_arg(ReasonKey::SuspiciousPort, "4444"), 30),
                    ]
                } else {
                    vec![]
                },
            });
        }
        let mut by_kind = HashMap::new();
        by_kind.insert(
            EventKind::Udp,
            vec![
                SecondRateStats {
                    total: 25,
                    avg_per_sec: 25.0,
                    min_per_sec: 15,
                    max_per_sec: 35,
                };
                60
            ],
        );
        let mut process_bytes = HashMap::new();
        process_bytes.insert(
            "updater_x.exe".to_string(),
            ProcessByteSnapshot {
                minutes: vec![(10_000, 20_000); 60],
                total_sent: 600_000,
                total_recv: 1_200_000,
            },
        );
        let origin = std::time::Instant::now();
        let raw_conns: Vec<_> = connections.iter().map(|c| c.to_connection(origin)).collect();
        let processes = aggregate_processes(&raw_conns);
        SnapshotDto {
            connections,
            processes,
            event_rates: EventRateSnapshot {
                by_kind,
                lost_per_sec: vec![0; 60],
            },
            process_bytes,
            wfp_active: true,
            core_ram_bytes: 14_200_000,
            ..Default::default()
        }
    }

    #[test]
    fn every_tab_and_frame_handles_tiny_sizes_without_panic() {
        let snap = demo_snapshot_for_stress_test();
        let flow = snapshot_to_flow(&snap);
        let beams = snapshot_to_beams(&snap);
        let events = snapshot_to_events(&snap);
        let conn_filter = ConnectionsFilterState::default();
        let conn_counts = count_verdicts(&snap.connections, false, true);
        let procs_state = ProcessesTabState::default();
        let log_state = LogTabState {
            entries: vec![LogEntry {
                ts: "2026-12-14T14:02:11+07:00".into(),
                entry_type: LogEventType::Alert,
                event: "new".into(),
                verdict: Some("SUS".into()),
                score: Some(87),
                direction: Some("OUT".into()),
                proto: Some("TCP".into()),
                pid: Some(1000),
                process: Some("updater_x.exe".into()),
                path: None,
                service: None,
                signer: None,
                local: None,
                remote: Some("203.0.113.1:4444".into()),
                domain: None,
                source: Some("etw".into()),
                reasons: vec!["Unsigned in risky folder".into()],
                message: None,
            }],
            truncated: true,
            loaded: true,
            ..Default::default()
        };
        let settings = SettingsConfig::default();
        let whitelist = WhitelistDto {
            quarantined: Vec::new(),
            processes: vec![WhitelistedProcess {
                path: r"C:\Apps\Discord.exe".into(),
                signer: "Discord Inc.".into(),
            }],
            destinations: vec![WhitelistedDestination {
                host: "api.example.org".into(),
                port: Some(443),
            }],
            disabled_default_publishers: Vec::new(),
        };
        let settings_state = SettingsTabState::default();
        let today = NaiveDate::from_ymd_opt(2026, 12, 14).unwrap();

        let sizes = [
            (0.0_f32, 0.0_f32),
            (1.0, 1.0),
            (50.0, 30.0),
            (160.0, 120.0),
            (200.0, 150.0),
            (300.0, 226.0),
            (400.0, 230.0),
            (640.0, 400.0),
        ];

        for &size in &sizes {
            let direct_rect = crate::ui::shapes::Rect::new(0.0, 0.0, size.0, size.1);
            let direct_hover = Some(Point::new(size.0 * 0.5, size.1 * 0.5));
            let row_refs: Vec<&ConnectionDto> = snap.connections.iter().collect();

            // Direct calls to every tab layout (even when bypassing `layout_frame`) must never panic.
            let ov_direct = crate::ui::overview::layout_overview_tab(
                &flow,
                &beams,
                &events,
                direct_rect,
                direct_rect,
                size,
                direct_hover,
                true,
                EffectsMode::Full,
                settings.language,
            );
            assert!(all_shapes_finite(&ov_direct.shapes));

            let conn_direct = crate::ui::tabs::connections::layout_connections_tab(
                &crate::ui::tabs::connections::ConnectionsLayoutInput {
                    filter: &conn_filter,
                    counts: conn_counts,
                    rows: &row_refs,
                    selected_row_idx: Some(0),
                    table_scroll: 0.0,
                    selected: snap.connections.first(),
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: settings.language,
                    hover: direct_hover,
                    detail_scroll: 0.0,
                    draw_search_text: true,
                },
                direct_rect,
                direct_rect,
                size,
            );
            assert!(all_shapes_finite(&conn_direct.shapes));

            let procs_direct = crate::ui::tabs::processes::layout_processes_tab(
                &crate::ui::tabs::processes::ProcessesLayoutInput {
                    processes: &snap.processes,
                    process_bytes: &snap.process_bytes,
                    state: &procs_state,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: settings.language,
                    hover: direct_hover,
                    draw_search_text: true,
                },
                direct_rect,
                direct_rect,
                size,
            );
            assert!(all_shapes_finite(&procs_direct.shapes));

            let log_direct = crate::ui::tabs::log::layout_log_tab(
                &crate::ui::tabs::log::LogLayoutInput {
                    state: &log_state,
                    retention_days: 30,
                    today,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    lang: settings.language,
                    hover: direct_hover,
                    draw_search_text: true,
                },
                direct_rect,
                direct_rect,
                size,
            );
            assert!(all_shapes_finite(&log_direct.shapes));

            let settings_direct = crate::ui::tabs::settings::layout_settings_tab(
                &crate::ui::tabs::settings::SettingsLayoutInput {
                    settings: &settings,
                    whitelist: &whitelist,
                    wfp_active: true,
                    state: &settings_state,
                    dark_theme: true,
                    effects: EffectsMode::Full,
                    hover: direct_hover,
                },
                direct_rect,
                direct_rect,
                size,
            );
            assert!(all_shapes_finite(&settings_direct.shapes));

            for tab in [
                Tab::Overview,
                Tab::Connections,
                Tab::Processes,
                Tab::Log,
                Tab::Settings,
            ] {
                let frame = layout_frame(
                    &FrameInput {
                        active_tab: tab,
                        dark_theme: true,
                        effects: EffectsMode::Full,
                        lang: settings.language,
                        paused: false,
                        maximized: false,
                        status: StatusBarData::default(),
                        hover: direct_hover,
                    },
                    size,
                );
                assert!(
                    all_shapes_finite(&frame.shapes),
                    "frame emitted non-finite shape at {size:?} for {tab:?}"
                );

                let scene = build_dashboard_scene(
                    &DashboardSceneInput {
                        snapshot: &snap,
                        flow: &flow,
                        beams: &beams,
                        events: &events,
                        active_tab: tab,
                        dark_theme: true,
                        effects: EffectsMode::Full,
                        paused: false,
                        maximized: false,
                        disconnected: false,
                        hover: direct_hover,
                        selected_overview_beam: None,
                        conn_filter: &conn_filter,
                        conn_counts,
                        conn_filtered_indices: None,
                        selected_conn: snap.connections.first(),
                        selected_conn_row_idx: Some(0),
                        conn_table_scroll: 0.0,
                        conn_detail_scroll: 0.0,
                        procs_state: &procs_state,
                        log_state: &log_state,
                        log_retention_days: 30,
                        today,
                        settings: &settings,
                        whitelist: &whitelist,
                        settings_state: &settings_state,
                        draw_offscreen_table: true,
                    },
                    size,
                );
                assert!(
                    all_shapes_finite(&scene.shapes),
                    "scene emitted non-finite shape at {size:?} for {tab:?}"
                );
            }
        }
    }

    #[test]
    fn min_window_track_size_scales_with_dpi() {
        assert_eq!(super::min_window_track_size(96), (960, 600));
        assert_eq!(super::min_window_track_size(144), (1440, 900));
        assert_eq!(super::min_window_track_size(192), (1920, 1200));
        // Below 96 DPI clamps cleanly to 96 DPI baseline.
        assert_eq!(super::min_window_track_size(0), (960, 600));
    }
}
