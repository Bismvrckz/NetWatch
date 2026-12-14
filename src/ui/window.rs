//! Main dashboard window for the separate **UI process** (`netwatch.exe --ui`) and
//! offline preview (`examples/ui_preview.rs`).
//!
//! Architecture (R4 + V1 + V2-light):
//! - Direct2D renders the entire window frame (`layout::frame`), frosted blurred-eye glass
//!   panels (`CLSID_D2D1GaussianBlur`), Overview charts (`overview`), Connections toolbar
//!   chrome (`panels`), and stub "Coming soon" panels.
//! - The Connections tab hosts the native virtual Win32 ListView (`LVS_OWNERDATA`) inside
//!   its glass panel so thousands of connections stay fast and dark-themed; the ListView is
//!   hidden on all other tabs.
//! - Redraws happen **only** on new snapshots (1×/s), window resize/DPI change, or when
//!   mouse hover actually changes an interactive element — never a continuous 60 fps loop.
//! - Closing the window exits the UI process completely so GPU/D2D memory returns to the OS.

use std::ffi::c_void;
use std::mem::size_of;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local};
use windows::core::{PCWSTR, PWSTR, w};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontIndirectW, DeleteObject, EndPaint, HFONT, InvalidateRect, PAINTSTRUCT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{
    CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NEWFONT, CDRF_NOTIFYITEMDRAW,
    ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx,
    LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCFMT_LEFT, LVCOLUMNW, LVIF_TEXT, LVM_GETCOLUMNWIDTH,
    LVM_GETHEADER, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_SETBKCOLOR, LVM_SETCOLUMNWIDTH,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVM_SETTEXTBKCOLOR, LVM_SETTEXTCOLOR,
    LVN_GETDISPINFOW, LVNI_SELECTED, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_OWNERDATA,
    LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL, LVSICF_NOINVALIDATEALL, LVSICF_NOSCROLL,
    NM_CUSTOMDRAW, NM_RCLICK, NMHDR, NMLVCUSTOMDRAW, NMLVDISPINFOW, WC_LISTVIEWW, WM_MOUSELEAVE,
};
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetProcessDpiAwarenessContext,
    SystemParametersInfoForDpi,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CREATESTRUCTW, CW_USEDEFAULT, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetClientRect, GetCursorPos,
    GetMessageW, GetSystemMetrics, GetWindowLongPtrW, HMENU, IDC_ARROW, IDC_HAND, IsIconic,
    KillTimer, LoadCursorW, LoadIconW, MF_STRING, MSG, MoveWindow, NONCLIENTMETRICSW,
    PostQuitMessage, RegisterClassW, SM_CXSCREEN, SM_CYSCREEN, SPI_GETNONCLIENTMETRICS,
    SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SendMessageW, SetCursor, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, SetWindowPos, SetWindowTextW, ShowWindow, TPM_LEFTALIGN, TPM_TOPALIGN,
    TrackPopupMenu, TranslateMessage, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY,
    WM_DPICHANGED, WM_ERASEBKGND, WM_LBUTTONUP, WM_MOUSEMOVE, WM_NOTIFY, WM_PAINT,
    WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_SIZE, WM_TIMER, WNDCLASSW, WS_CHILD,
    WS_CLIPCHILDREN, WS_OVERLAPPEDWINDOW, WS_TABSTOP,
};

use crate::config::{SettingsConfig, ThemeSetting};
use crate::ipc::pipe::ClientConnection;
use crate::ipc::protocol::{ConnectionDto, SnapshotDto, UiToCore};
use crate::model::Verdict;
use crate::ui::d2d::D2dRenderer;
use crate::ui::data_source::{PipeDataSource, UiDataSource, UiEvent};
use crate::ui::layout::beams::BeamsData;
use crate::ui::layout::events::EventsData;
use crate::ui::layout::flow::FlowData;
use crate::ui::layout::frame::{
    FrameHit, FrameInput, FrameLayout, Tab, frame_colors, hit_test_frame, layout_frame,
    layout_placeholder_tab,
};
use crate::ui::overview::{
    OverviewHoverSig, layout_overview_tab, snapshot_to_beams, snapshot_to_events, snapshot_to_flow,
    snapshot_to_status,
};
use crate::ui::panels::{
    ConnectionsChromeInput, ConnectionsChromeLayout, ConnectionsHit, VerdictFilter,
    hit_test_connections, layout_connections_chrome, push_connections_table_preview,
};
use crate::ui::shapes::{Point, Shape};
use crate::ui::theme::{self, Palette, ThemeMode};

pub const WINDOW_CLASS_NAME: &str = "NetWatchMainWindow";

const IDT_IPC_POLL: usize = 1;
const IPC_POLL_MS: u32 = 100;

const IDC_LISTVIEW: i32 = 209;
const IDM_CTX_TRUST_PROC: usize = 3001;
const IDM_CTX_TRUST_DEST: usize = 3002;

/// Default window size in DIP matching the 1440×900 dashboard mockup.
const DEFAULT_WIDTH_DIP: i32 = 1440;
const DEFAULT_HEIGHT_DIP: i32 = 900;

const COLUMNS: [(&str, i32); 13] = [
    ("Time", 72),
    ("Verdict", 78),
    ("Dir", 54),
    ("Proto", 54),
    ("Process (PID)", 170),
    ("Service", 104),
    ("Local", 140),
    ("Remote", 140),
    ("Domain", 170),
    ("Port", 56),
    ("Sent / Recv", 112),
    ("Signer", 140),
    ("Reason", 250),
];

/// Full-window scene configuration shared between live `WM_PAINT` and offscreen `--png` previews.
#[derive(Debug, Clone)]
pub struct DashboardSceneInput<'a> {
    pub snapshot: &'a SnapshotDto,
    pub flow: &'a FlowData,
    pub beams: &'a BeamsData,
    pub events: &'a EventsData,
    pub active_tab: Tab,
    pub dark_theme: bool,
    pub paused: bool,
    pub disconnected: bool,
    pub hover: Option<Point>,
    pub conn_filter: VerdictFilter,
    pub conn_counts: [usize; 5],
    pub history_mode: bool,
    pub hide_loopback: bool,
    /// When `true` (offscreen PNG export), draws the Connections table rows with Direct2D
    /// because WIC bitmap targets do not capture native Win32 child ListView controls.
    pub draw_offscreen_table: bool,
}

/// Output of [`build_dashboard_scene`]: shapes to draw plus layout metadata for hit-testing.
pub struct DashboardScene {
    pub shapes: Vec<Shape>,
    pub frame: FrameLayout,
    pub conn_chrome: Option<ConnectionsChromeLayout>,
    pub overview_hover: OverviewHoverSig,
    pub has_strand_hover: bool,
    pub beams_canvas_origin: Point,
    pub hovered_clickable: bool,
}

/// Pure scene builder used by both live `WM_PAINT` and `examples/ui_preview.rs --png`.
pub fn build_dashboard_scene(
    input: &DashboardSceneInput<'_>,
    size_dip: (f32, f32),
) -> DashboardScene {
    let status = snapshot_to_status(input.snapshot, input.disconnected);
    let frame = layout_frame(
        &FrameInput {
            active_tab: input.active_tab,
            dark_theme: input.dark_theme,
            paused: input.paused,
            status,
            hover: input.hover,
        },
        size_dip,
    );

    let mut shapes = frame.shapes.clone();
    let mut conn_chrome = None;
    let mut overview_hover = OverviewHoverSig::default();
    let mut has_strand_hover = false;
    let mut beams_canvas_origin = Point::new(0.0, 0.0);
    let mut hovered_clickable = frame.hovered.is_some();

    match input.active_tab {
        Tab::Overview => {
            let ov = layout_overview_tab(
                input.flow,
                input.beams,
                input.events,
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                input.hover,
                input.dark_theme,
            );
            overview_hover = ov.hover_sig;
            has_strand_hover = ov.beams_layout.hovered_strand.is_some();
            beams_canvas_origin = ov.beams_canvas_origin;
            shapes.extend(ov.shapes);
        }
        Tab::Connections => {
            let chrome = layout_connections_chrome(
                &ConnectionsChromeInput {
                    active_filter: input.conn_filter,
                    counts: input.conn_counts,
                    history_mode: input.history_mode,
                    hide_loopback: input.hide_loopback,
                    dark_theme: input.dark_theme,
                    hover: input.hover,
                },
                frame.content_rect,
                frame.eye_rect,
                size_dip,
            );
            if chrome.hovered.is_some() {
                hovered_clickable = true;
            }
            shapes.extend(chrome.shapes.clone());
            if input.draw_offscreen_table {
                let filtered = filter_connections(
                    &input.snapshot.connections,
                    input.conn_filter,
                    input.history_mode,
                    input.hide_loopback,
                );
                push_connections_table_preview(
                    &mut shapes,
                    chrome.listview_rect,
                    &filtered,
                    input.dark_theme,
                );
            }
            conn_chrome = Some(chrome);
        }
        Tab::Processes => {
            shapes.extend(layout_placeholder_tab(
                "Processes",
                "Per-process identity, 60-minute traffic, destinations, and listening ports",
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                input.dark_theme,
            ));
        }
        Tab::Log => {
            shapes.extend(layout_placeholder_tab(
                "Log",
                "Searchable JSONL event history with CSV / JSONL export",
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                input.dark_theme,
            ));
        }
        Tab::Settings => {
            shapes.extend(layout_placeholder_tab(
                "Settings",
                "Detection thresholds, notifications, quiet hours, and dashboard effects",
                frame.content_rect,
                frame.eye_rect,
                size_dip,
                input.dark_theme,
            ));
        }
    }

    DashboardScene {
        shapes,
        frame,
        conn_chrome,
        overview_hover,
        has_strand_hover,
        beams_canvas_origin,
        hovered_clickable,
    }
}

/// Count connections per filter chip (`[All, SUS, UNUSUAL, WIN, APP]`).
pub fn count_connections_by_verdict(
    conns: &[ConnectionDto],
    history_mode: bool,
    hide_loopback: bool,
) -> [usize; 5] {
    let mut counts = [0usize; 5];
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
            Verdict::WindowsCommon => counts[3] += 1,
            Verdict::App => counts[4] += 1,
            Verdict::Local => {}
        }
    }
    counts
}

fn filter_connections(
    conns: &[ConnectionDto],
    filter: VerdictFilter,
    history_mode: bool,
    hide_loopback: bool,
) -> Vec<ConnectionDto> {
    conns
        .iter()
        .filter(|c| {
            if !history_mode && c.closed {
                return false;
            }
            if hide_loopback && c.verdict == Verdict::Local {
                return false;
            }
            match filter {
                VerdictFilter::All => true,
                VerdictFilter::Suspicious => c.verdict == Verdict::Suspicious,
                VerdictFilter::Unusual => c.verdict == Verdict::Unusual,
                VerdictFilter::Windows => c.verdict == Verdict::WindowsCommon,
                VerdictFilter::App => c.verdict == Verdict::App,
            }
        })
        .cloned()
        .collect()
}

struct RowDisplay {
    conn: ConnectionDto,
    cols: [String; 13],
}

struct WindowState {
    source: Box<dyn UiDataSource>,
    disconnected: bool,
    last_snapshot: SnapshotDto,
    flow_data: FlowData,
    beams_data: BeamsData,
    events_data: EventsData,
    settings: SettingsConfig,
    active_tab: Tab,
    paused: bool,
    theme_mode: ThemeMode,
    pal: Palette,
    dpi: u32,
    client_dip: (f32, f32),
    hover_pos: Option<Point>,
    tracking_mouse: bool,
    hovered_clickable: bool,
    last_frame_hit: Option<FrameHit>,
    last_conn_hit: Option<ConnectionsHit>,
    last_overview_hover: OverviewHoverSig,
    last_frame_layout: Option<FrameLayout>,
    last_conn_chrome: Option<ConnectionsChromeLayout>,
    renderer: Option<D2dRenderer>,
    hwnd_list: HWND,
    font: HFONT,
    filter: VerdictFilter,
    filter_counts: [usize; 5],
    history_mode: bool,
    hide_loopback: bool,
    rows: Vec<RowDisplay>,
    scratch_text: Vec<u16>,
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
}

impl Drop for WindowState {
    fn drop(&mut self) {
        self.renderer.take();
        unsafe {
            if !self.font.is_invalid() {
                let _ = DeleteObject(self.font.into());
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
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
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
        // Default to Dark theme matching the mockup unless user settings explicitly request Light/System.
        let theme_mode = match settings.theme {
            ThemeSetting::Light => ThemeMode::Light,
            ThemeSetting::Dark | ThemeSetting::System => ThemeMode::Dark,
        };

        let state = Box::new(WindowState {
            source,
            disconnected: false,
            last_snapshot: SnapshotDto::default(),
            flow_data: FlowData::default(),
            beams_data: BeamsData::default(),
            events_data: EventsData::default(),
            settings,
            active_tab: Tab::Overview,
            paused: false,
            theme_mode,
            pal: theme::palette(theme_mode.is_dark()),
            dpi: 96,
            client_dip: (DEFAULT_WIDTH_DIP as f32, DEFAULT_HEIGHT_DIP as f32),
            hover_pos: None,
            tracking_mouse: false,
            hovered_clickable: false,
            last_frame_hit: None,
            last_conn_hit: None,
            last_overview_hover: OverviewHoverSig::default(),
            last_frame_layout: None,
            last_conn_chrome: None,
            renderer: None,
            hwnd_list: HWND::default(),
            font: HFONT::default(),
            filter: VerdictFilter::All,
            filter_counts: [0; 5],
            history_mode: true,
            hide_loopback: true,
            rows: Vec::new(),
            scratch_text: Vec::with_capacity(256),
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
            SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOMOVE,
        );
        let _ = ShowWindow(hwnd, SW_SHOW);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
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
        update_client_dip(hwnd, state);

        // Initialize Direct2D renderer (inside UI process only).
        if let Ok(mut d2d) = D2dRenderer::new() {
            d2d.set_dpi(state.dpi as f32);
            d2d.set_clear_color(frame_colors(state.is_dark()).bg);
            if d2d.attach(hwnd).is_ok() {
                state.renderer = Some(d2d);
            }
        }

        unsafe { init_listview(hwnd, state) };
        apply_font(state);
        apply_theme(hwnd, state);
        sync_listview_geometry(hwnd, state);

        unsafe { SetTimer(Some(hwnd), IDT_IPC_POLL, IPC_POLL_MS, None) };
        poll_source(hwnd, state);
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
        WM_SIZE => {
            let width = (lparam.0 & 0xFFFF) as u32;
            let height = ((lparam.0 >> 16) & 0xFFFF) as u32;
            if width > 0 && height > 0 {
                if let Some(d2d) = state.renderer.as_mut() {
                    let _ = d2d.resize(width, height);
                }
                update_client_dip(hwnd, state);
                sync_listview_geometry(hwnd, state);
                request_repaint(hwnd);
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as u32;
            let old_dpi = state.dpi;
            state.dpi = new_dpi.max(96);
            if let Some(d2d) = state.renderer.as_mut() {
                d2d.set_dpi(state.dpi as f32);
            }
            // Scale ListView column widths proportionally to the new monitor DPI.
            for i in 0..COLUMNS.len() {
                unsafe {
                    let w = SendMessageW(state.hwnd_list, LVM_GETCOLUMNWIDTH, Some(WPARAM(i)), None).0;
                    let w = w * state.dpi as isize / old_dpi.max(96) as isize;
                    SendMessageW(
                        state.hwnd_list,
                        LVM_SETCOLUMNWIDTH,
                        Some(WPARAM(i)),
                        Some(LPARAM(w)),
                    );
                }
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
            sync_listview_geometry(hwnd, state);
            request_repaint(hwnd);
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            if state.theme_mode == ThemeMode::System && lparam.0 != 0 {
                let name = unsafe { PCWSTR(lparam.0 as *const u16).to_string() }.unwrap_or_default();
                if name == "ImmersiveColorSet" {
                    apply_theme(hwnd, state);
                    request_repaint(hwnd);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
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
                state.last_overview_hover = OverviewHoverSig::default();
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
        WM_LBUTTONUP => {
            let mx = (lparam.0 & 0xFFFF) as i16 as f32;
            let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as f32;
            let scale = state.dpi as f32 / 96.0;
            let pt = Point::new(mx / scale, my / scale);
            handle_click(hwnd, state, pt);
            LRESULT(0)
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
            match id {
                IDM_CTX_TRUST_PROC => {
                    if let Some((path, signer)) = selected_row(state)
                        .and_then(|r| r.conn.process_path.clone().map(|p| (p, r.conn.signer.clone())))
                    {
                        send_command(hwnd, state, UiToCore::TrustProcess { path, signer });
                    }
                }
                IDM_CTX_TRUST_DEST => {
                    if let Some((host, port)) = selected_row(state).map(|r| {
                        let host = r
                            .conn
                            .domain
                            .clone()
                            .unwrap_or_else(|| r.conn.key.remote_addr.to_string());
                        let port = if r.conn.key.remote_port != 0 {
                            Some(r.conn.key.remote_port)
                        } else {
                            None
                        };
                        (host, port)
                    }) {
                        send_command(hwnd, state, UiToCore::TrustDestination { host, port });
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_NOTIFY => {
            let nm = unsafe { &*(lparam.0 as *const NMHDR) };
            if nm.hwndFrom == state.hwnd_list {
                match nm.code {
                    LVN_GETDISPINFOW => {
                        let disp = unsafe { &mut *(lparam.0 as *mut NMLVDISPINFOW) };
                        let row_idx = disp.item.iItem as usize;
                        let col_idx = disp.item.iSubItem as usize;
                        if (disp.item.mask & LVIF_TEXT) != Default::default() {
                            if let Some(row) = state.rows.get(row_idx) {
                                if let Some(text) = row.cols.get(col_idx) {
                                    state.scratch_text.clear();
                                    state.scratch_text.extend(text.encode_utf16());
                                    state.scratch_text.push(0);
                                    let max = disp.item.cchTextMax as usize;
                                    if max > 0 {
                                        let copy_len = state.scratch_text.len().min(max);
                                        unsafe {
                                            std::ptr::copy_nonoverlapping(
                                                state.scratch_text.as_ptr(),
                                                disp.item.pszText.0,
                                                copy_len,
                                            );
                                            *disp.item.pszText.0.add(copy_len - 1) = 0;
                                        }
                                    }
                                }
                            }
                        }
                        return LRESULT(0);
                    }
                    NM_CUSTOMDRAW => {
                        let cd = unsafe { &mut *(lparam.0 as *mut NMLVCUSTOMDRAW) };
                        return match cd.nmcd.dwDrawStage {
                            CDDS_PREPAINT => LRESULT(CDRF_NOTIFYITEMDRAW as isize),
                            CDDS_ITEMPREPAINT => {
                                let idx = cd.nmcd.dwItemSpec;
                                if let Some(row) = state.rows.get(idx) {
                                    let p = &state.pal;
                                    let dark = state.is_dark();
                                    let (fg, bg) = match row.conn.verdict {
                                        Verdict::Suspicious => p.row_sus,
                                        Verdict::Unusual => p.row_unusual,
                                        Verdict::App if row.conn.is_new_destination => {
                                            if dark {
                                                (theme::rgb(159, 216, 255), theme::rgb(22, 36, 52))
                                            } else {
                                                (theme::rgb(18, 102, 178), theme::rgb(232, 244, 255))
                                            }
                                        }
                                        Verdict::App => p.row_app,
                                        Verdict::WindowsCommon => p.row_windows,
                                        Verdict::Local => p.row_local,
                                    };
                                    cd.clrText = fg;
                                    cd.clrTextBk = bg;
                                    LRESULT(CDRF_NEWFONT as isize)
                                } else {
                                    LRESULT(CDRF_DODEFAULT as isize)
                                }
                            }
                            _ => LRESULT(CDRF_DODEFAULT as isize),
                        };
                    }
                    NM_RCLICK => {
                        if !state.disconnected && selected_row(state).is_some() {
                            unsafe { show_row_context_menu(hwnd) };
                        }
                        return LRESULT(0);
                    }
                    _ => {}
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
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

fn request_repaint(hwnd: HWND) {
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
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

fn paint_frame(hwnd: HWND, state: &mut WindowState) {
    let dark = state.is_dark();
    let scene_input = DashboardSceneInput {
        snapshot: &state.last_snapshot,
        flow: &state.flow_data,
        beams: &state.beams_data,
        events: &state.events_data,
        active_tab: state.active_tab,
        dark_theme: dark,
        paused: state.paused,
        disconnected: state.disconnected,
        hover: state.hover_pos,
        conn_filter: state.filter,
        conn_counts: state.filter_counts,
        history_mode: state.history_mode,
        hide_loopback: state.hide_loopback,
        draw_offscreen_table: false,
    };
    let scene = build_dashboard_scene(&scene_input, state.client_dip);
    state.hovered_clickable = scene.hovered_clickable;
    state.last_frame_hit = scene.frame.hovered;
    state.last_conn_hit = scene.conn_chrome.as_ref().and_then(|c| c.hovered);
    state.last_overview_hover = scene.overview_hover;
    state.last_frame_layout = Some(scene.frame);
    state.last_conn_chrome = scene.conn_chrome;

    if let Some(d2d) = state.renderer.as_mut() {
        d2d.set_clear_color(frame_colors(dark).bg);
        if d2d.draw(&scene.shapes).is_err() {
            // Re-attach cleanly if a transient target error occurred.
            let _ = d2d.attach(hwnd);
        }
    }
}

/// Only schedule a repaint when hovering actually changes an interactive target or chart readout.
fn handle_mouse_move(hwnd: HWND, state: &mut WindowState, pt: Point) {
    state.hover_pos = Some(pt);

    let new_frame_hit = state
        .last_frame_layout
        .as_ref()
        .and_then(|fl| hit_test_frame(fl, pt));
    let mut needs_repaint = new_frame_hit != state.last_frame_hit;
    let mut clickable = new_frame_hit.is_some();

    match state.active_tab {
        Tab::Overview => {
            if let Some(fl) = &state.last_frame_layout {
                let ov = layout_overview_tab(
                    &state.flow_data,
                    &state.beams_data,
                    &state.events_data,
                    fl.content_rect,
                    fl.eye_rect,
                    state.client_dip,
                    Some(pt),
                    state.is_dark(),
                );
                if ov.hover_sig != state.last_overview_hover
                    || ov.beams_layout.hovered_strand.is_some()
                {
                    needs_repaint = true;
                }
            }
        }
        Tab::Connections => {
            let new_conn_hit = state
                .last_conn_chrome
                .as_ref()
                .and_then(|ch| hit_test_connections(ch, pt));
            if new_conn_hit.is_some() {
                clickable = true;
            }
            if new_conn_hit != state.last_conn_hit {
                needs_repaint = true;
            }
        }
        Tab::Processes | Tab::Log | Tab::Settings => {}
    }

    state.hovered_clickable = clickable;
    if needs_repaint {
        request_repaint(hwnd);
    }
}

fn handle_click(hwnd: HWND, state: &mut WindowState, pt: Point) {
    if let Some(hit) = state
        .last_frame_layout
        .as_ref()
        .and_then(|fl| hit_test_frame(fl, pt))
    {
        match hit {
            FrameHit::Tab(tab) => {
                if state.active_tab != tab {
                    state.active_tab = tab;
                    state.last_overview_hover = OverviewHoverSig::default();
                    sync_listview_geometry(hwnd, state);
                    request_repaint(hwnd);
                }
            }
            FrameHit::Settings => {
                state.active_tab = if state.active_tab == Tab::Settings {
                    Tab::Overview
                } else {
                    Tab::Settings
                };
                sync_listview_geometry(hwnd, state);
                request_repaint(hwnd);
            }
            FrameHit::Pause => {
                state.paused = !state.paused;
                state.last_snapshot.paused = state.paused;
                send_command(hwnd, state, UiToCore::Pause(state.paused));
                request_repaint(hwnd);
            }
            FrameHit::Theme => {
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
                apply_theme(hwnd, state);
                send_command(hwnd, state, UiToCore::SetSettings(state.settings.clone()));
                request_repaint(hwnd);
            }
        }
        return;
    }

    if state.active_tab == Tab::Connections {
        if let Some(hit) = state
            .last_conn_chrome
            .as_ref()
            .and_then(|ch| hit_test_connections(ch, pt))
        {
            match hit {
                ConnectionsHit::Filter(f) => {
                    if state.filter != f {
                        state.filter = f;
                        rebuild_listview_rows(state);
                        request_repaint(hwnd);
                    }
                }
                ConnectionsHit::ToggleHistory => {
                    state.history_mode = !state.history_mode;
                    rebuild_listview_rows(state);
                    request_repaint(hwnd);
                }
                ConnectionsHit::ToggleLoopback => {
                    state.hide_loopback = !state.hide_loopback;
                    rebuild_listview_rows(state);
                    request_repaint(hwnd);
                }
            }
        }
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
    let mut disconnected_now = false;
    let mut shutdown_now = false;
    let mut focus_now = false;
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
            UiEvent::Focus => focus_now = true,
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

    if let Some(cfg) = updated_settings {
        let new_mode = match cfg.theme {
            ThemeSetting::Light => ThemeMode::Light,
            ThemeSetting::Dark => ThemeMode::Dark,
            ThemeSetting::System => ThemeMode::System,
        };
        state.settings = cfg;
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
            let _ = SetForegroundWindow(hwnd);
        }
    }

    if received_snapshot {
        state.flow_data = snapshot_to_flow(&state.last_snapshot);
        state.beams_data = snapshot_to_beams(&state.last_snapshot);
        state.events_data = snapshot_to_events(&state.last_snapshot);
        rebuild_listview_rows(state);
        need_repaint = true;
    }

    if need_repaint {
        request_repaint(hwnd);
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

fn mark_disconnected(hwnd: HWND, state: &mut WindowState) {
    state.disconnected = true;
    unsafe {
        let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
        let _ = SetWindowTextW(hwnd, w!("NetWatch — Disconnected from NetWatch core"));
    }
    request_repaint(hwnd);
}

unsafe fn init_listview(hwnd: HWND, state: &mut WindowState) {
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(None) }.unwrap_or_default().into();
    state.hwnd_list = unsafe {
        CreateWindowExW(
            Default::default(),
            WC_LISTVIEWW,
            PCWSTR::null(),
            WS_CHILD
                | WS_TABSTOP
                | WINDOW_STYLE(LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS),
            0,
            0,
            0,
            0,
            Some(hwnd),
            Some(HMENU(IDC_LISTVIEW as isize as *mut c_void)),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default();

    unsafe {
        SendMessageW(
            state.hwnd_list,
            LVM_SETEXTENDEDLISTVIEWSTYLE,
            None,
            Some(LPARAM((LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize)),
        );
    }

    for (idx, (title, width)) in COLUMNS.iter().enumerate() {
        let mut wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let lvc = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
            fmt: LVCFMT_LEFT,
            cx: state.px(*width as f32),
            pszText: PWSTR(wide.as_mut_ptr()),
            ..Default::default()
        };
        unsafe {
            SendMessageW(
                state.hwnd_list,
                LVM_INSERTCOLUMNW,
                Some(WPARAM(idx)),
                Some(LPARAM((&lvc as *const LVCOLUMNW) as isize)),
            );
        }
    }
}

/// Show and position the native ListView on the Connections tab; hide it on all other tabs.
fn sync_listview_geometry(_hwnd: HWND, state: &WindowState) {
    if state.hwnd_list.0.is_null() {
        return;
    }
    if state.active_tab != Tab::Connections {
        unsafe {
            let _ = ShowWindow(state.hwnd_list, SW_HIDE);
        }
        return;
    }

    let frame = layout_frame(
        &FrameInput {
            active_tab: Tab::Connections,
            dark_theme: state.is_dark(),
            paused: state.paused,
            status: snapshot_to_status(&state.last_snapshot, state.disconnected),
            hover: None,
        },
        state.client_dip,
    );
    let chrome = layout_connections_chrome(
        &ConnectionsChromeInput {
            active_filter: state.filter,
            counts: state.filter_counts,
            history_mode: state.history_mode,
            hide_loopback: state.hide_loopback,
            dark_theme: state.is_dark(),
            hover: None,
        },
        frame.content_rect,
        frame.eye_rect,
        state.client_dip,
    );
    let r = chrome.listview_rect;
    unsafe {
        let _ = MoveWindow(
            state.hwnd_list,
            state.px(r.x),
            state.px(r.y),
            state.px(r.w).max(20),
            state.px(r.h).max(20),
            true,
        );
        let _ = ShowWindow(state.hwnd_list, SW_SHOW);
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
        SendMessageW(
            state.hwnd_list,
            WM_SETFONT,
            Some(WPARAM(new_font.0 as usize)),
            Some(LPARAM(1)),
        );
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

    theme::apply_title_bar(hwnd, dark);
    theme::apply_menu_mode(dark);

    theme::apply_control_theme(state.hwnd_list, dark, w!("DarkMode_Explorer"));
    let header = HWND(
        unsafe { SendMessageW(state.hwnd_list, LVM_GETHEADER, None, None) }.0 as *mut c_void,
    );
    theme::apply_control_theme(header, dark, w!("DarkMode_ItemsView"));

    unsafe {
        let s = LPARAM(state.pal.surface.0 as isize);
        SendMessageW(state.hwnd_list, LVM_SETBKCOLOR, None, Some(s));
        SendMessageW(state.hwnd_list, LVM_SETTEXTBKCOLOR, None, Some(s));
        SendMessageW(
            state.hwnd_list,
            LVM_SETTEXTCOLOR,
            None,
            Some(LPARAM(state.pal.text.0 as isize)),
        );
        let _ = InvalidateRect(Some(state.hwnd_list), None, true);
    }
}

fn rebuild_listview_rows(state: &mut WindowState) {
    state.filter_counts = count_connections_by_verdict(
        &state.last_snapshot.connections,
        state.history_mode,
        state.hide_loopback,
    );

    let filtered = filter_connections(
        &state.last_snapshot.connections,
        state.filter,
        state.history_mode,
        state.hide_loopback,
    );

    let mut new_rows = Vec::with_capacity(filtered.len());
    for c in filtered {
        let sys_time = UNIX_EPOCH + Duration::from_millis(c.first_seen_unix_ms);
        let dt: DateTime<Local> = sys_time.into();
        let verdict_text = if c.verdict == Verdict::App && c.is_new_destination {
            "NEW".to_string()
        } else {
            c.verdict.to_string()
        };
        let cols = [
            dt.format("%H:%M:%S").to_string(),
            verdict_text,
            c.direction.to_string(),
            c.key.proto.to_string(),
            format!("{} ({})", c.process_name, c.key.pid),
            c.service_name.clone().unwrap_or_else(|| "-".to_string()),
            format!("{}:{}", c.key.local_addr, c.key.local_port),
            format!("{}:{}", c.key.remote_addr, c.key.remote_port),
            c.domain.clone().unwrap_or_else(|| "-".to_string()),
            c.key.remote_port.to_string(),
            format!("{} / {}", fmt_bytes(c.bytes_sent), fmt_bytes(c.bytes_recv)),
            c.signer.clone(),
            c.reasons_text(),
        ];
        new_rows.push(RowDisplay { conn: c, cols });
    }

    state.rows = new_rows;
    let count = state.rows.len();
    unsafe {
        SendMessageW(
            state.hwnd_list,
            LVM_SETITEMCOUNT,
            Some(WPARAM(count)),
            Some(LPARAM((LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as isize)),
        );
        if state.active_tab == Tab::Connections {
            let _ = InvalidateRect(Some(state.hwnd_list), None, false);
        }
    }
}

fn selected_row(state: &WindowState) -> Option<&RowDisplay> {
    let idx = unsafe {
        SendMessageW(
            state.hwnd_list,
            LVM_GETNEXTITEM,
            Some(WPARAM(usize::MAX)),
            Some(LPARAM(LVNI_SELECTED as isize)),
        )
    }
    .0;
    if idx >= 0 {
        state.rows.get(idx as usize)
    } else {
        None
    }
}

unsafe fn show_row_context_menu(hwnd: HWND) {
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_PROC,
            w!("Trust this process (path + signer)"),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_DEST,
            w!("Trust this destination"),
        );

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
    use super::fmt_bytes;

    #[test]
    fn fmt_bytes_units() {
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(1023), "1023 B");
        assert_eq!(fmt_bytes(1024), "1.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(fmt_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");
    }
}
