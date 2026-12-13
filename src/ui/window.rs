use std::ffi::c_void;
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Local};
use crossbeam_channel::Sender;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{GetStockObject, InvalidateRect, DEFAULT_GUI_FONT, HBRUSH};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, CDRF_DODEFAULT, CDRF_NEWFONT, CDRF_NOTIFYITEMDRAW, CDDS_ITEMPREPAINT,
    CDDS_PREPAINT, ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, LVCFMT_LEFT, LVCOLUMNW,
    LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVIF_TEXT, LVSICF_NOINVALIDATEALL, LVSICF_NOSCROLL,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_OWNERDATA, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVNI_SELECTED, LVN_GETDISPINFOW,
    NMLVCUSTOMDRAW, NMLVDISPINFOW, NMHDR, NM_CUSTOMDRAW, NM_RCLICK, SB_SETPARTS, SB_SETTEXTW,
    STATUSCLASSNAMEW, WC_LISTVIEWW,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW, GetWindowTextW, LoadCursorW,
    MoveWindow, PostQuitMessage, RegisterClassW, SendMessageW, SetForegroundWindow, SetTimer,
    ShowWindow, TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX,
    BS_PUSHBUTTON, CREATESTRUCTW, CW_USEDEFAULT, EN_CHANGE, ES_AUTOHSCROLL, GWLP_USERDATA,
    GetWindowLongPtrW, IDC_ARROW, MF_STRING, MSG, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_LEFTALIGN,
    TPM_TOPALIGN, WM_APP, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_DESTROY, WM_NOTIFY, WM_SETFONT,
    WM_SIZE, WM_TIMER, WNDCLASSW, WS_BORDER, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_OVERLAPPEDWINDOW, WS_VISIBLE, SetWindowLongPtrW,
};

use crate::aggregator::SharedState;
use crate::capture::wfp::{
    enable_wfp_audit, revert_wfp_audit, start_wfp_subscription, WfpSubscription,
};
use crate::model::{ConnEvent, Connection, Verdict};
use crate::ui::tray::{
    TrayManager, TrayStatus, IDM_TRAY_EXIT, IDM_TRAY_LOGS, IDM_TRAY_OPEN, IDM_TRAY_PAUSE,
    IDM_TRAY_WFP, WM_TRAYICON,
};

pub const WINDOW_CLASS_NAME: &str = "NetWatchMainWindow";
pub const WM_RESTORE_INSTANCE: u32 = WM_APP + 2;

const IDT_REFRESH: usize = 1;

const IDC_BTN_ALL: i32 = 201;
const IDC_BTN_SUS: i32 = 202;
const IDC_BTN_UNUSUAL: i32 = 203;
const IDC_BTN_WIN: i32 = 204;
const IDC_BTN_APP: i32 = 205;
const IDC_BTN_MODE: i32 = 206;
const IDC_EDIT_SEARCH: i32 = 207;
const IDC_CHK_HIDE_LOCAL: i32 = 208;
const IDC_LISTVIEW: i32 = 209;
const IDC_STATUSBAR: i32 = 210;

const IDM_CTX_TRUST_PROC: usize = 3001;
const IDM_CTX_TRUST_DEST: usize = 3002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerdictFilter {
    All,
    Suspicious,
    Unusual,
    Windows,
    App,
}

struct RowDisplay {
    conn: Connection,
    cols: [String; 13],
}

pub struct UiContext {
    pub shared: Arc<RwLock<SharedState>>,
    pub tx: Sender<ConnEvent>,
    pub paused: Arc<AtomicBool>,
    pub logs_dir: PathBuf,
    pub wfp_prev_path: PathBuf,
    pub wfp_sub: Option<WfpSubscription>,
}

struct WindowState {
    ctx: UiContext,
    tray: Option<TrayManager>,
    hwnd_list: HWND,
    hwnd_status: HWND,
    hwnd_search: HWND,
    hwnd_mode_btn: HWND,
    hwnd_chk_local: HWND,
    filter: VerdictFilter,
    history_mode: bool,
    hide_loopback: bool,
    search_query: String,
    rows: Vec<RowDisplay>,
    scratch_text: Vec<u16>,
}

pub fn run_gui(ctx: UiContext) -> anyhow::Result<()> {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);

        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let class_wide: Vec<u16> = WINDOW_CLASS_NAME
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            hbrBackground: HBRUSH((5 + 1) as *mut c_void), // COLOR_WINDOW + 1
            lpszClassName: PCWSTR(class_wide.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let state = Box::new(WindowState {
            ctx,
            tray: None,
            hwnd_list: HWND::default(),
            hwnd_status: HWND::default(),
            hwnd_search: HWND::default(),
            hwnd_mode_btn: HWND::default(),
            hwnd_chk_local: HWND::default(),
            filter: VerdictFilter::All,
            history_mode: true,
            hide_loopback: false,
            search_query: String::new(),
            rows: Vec::new(),
            scratch_text: Vec::with_capacity(256),
        });
        let state_ptr = Box::into_raw(state);

        let title_wide: Vec<u16> = "NetWatch — Monitor Jaringan"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(class_wide.as_ptr()),
            PCWSTR(title_wide.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1220,
            700,
            None,
            None,
            Some(hinstance),
            Some(state_ptr.cast::<c_void>()),
        )?;

        let _ = ShowWindow(hwnd, SW_SHOW);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        // Bersihkan WindowState setelah message loop berakhir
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
        unsafe { init_controls(hwnd, state) };
        state.tray = Some(TrayManager::new(hwnd));
        unsafe { SetTimer(Some(hwnd), IDT_REFRESH, 1000, None) };
        refresh_view(hwnd, state);
        return LRESULT(0);
    }

    let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut WindowState };
    if state_ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *state_ptr };

    match msg {
        WM_SIZE => {
            unsafe { layout_controls(hwnd, state) };
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_REFRESH {
                refresh_view(hwnd, state);
            }
            LRESULT(0)
        }
        WM_RESTORE_INSTANCE => {
            unsafe {
                let _ = ShowWindow(hwnd, SW_RESTORE);
                let _ = SetForegroundWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_TRAYICON => {
            let event_msg = (lparam.0 & 0xFFFF) as u32;
            match event_msg {
                0x0203 /* WM_LBUTTONDBLCLK */ | 0x0202 /* WM_LBUTTONUP */ => {
                    unsafe {
                        let _ = ShowWindow(hwnd, SW_RESTORE);
                        let _ = SetForegroundWindow(hwnd);
                    }
                }
                0x0205 /* WM_RBUTTONUP */ => {
                    let paused = state.ctx.paused.load(Ordering::Relaxed);
                    let wfp_active = state.ctx.wfp_sub.is_some();
                    if let Some(tray) = &state.tray {
                        tray.show_context_menu(paused, wfp_active);
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            match id {
                IDC_BTN_ALL => {
                    state.filter = VerdictFilter::All;
                    refresh_view(hwnd, state);
                }
                IDC_BTN_SUS => {
                    state.filter = VerdictFilter::Suspicious;
                    refresh_view(hwnd, state);
                }
                IDC_BTN_UNUSUAL => {
                    state.filter = VerdictFilter::Unusual;
                    refresh_view(hwnd, state);
                }
                IDC_BTN_WIN => {
                    state.filter = VerdictFilter::Windows;
                    refresh_view(hwnd, state);
                }
                IDC_BTN_APP => {
                    state.filter = VerdictFilter::App;
                    refresh_view(hwnd, state);
                }
                IDC_BTN_MODE => {
                    state.history_mode = !state.history_mode;
                    let label = if state.history_mode {
                        windows::core::w!("Mode: Riwayat")
                    } else {
                        windows::core::w!("Mode: Aktif")
                    };
                    unsafe {
                        let _ = windows::Win32::UI::WindowsAndMessaging::SetWindowTextW(
                            state.hwnd_mode_btn,
                            label,
                        );
                    }
                    refresh_view(hwnd, state);
                }
                IDC_CHK_HIDE_LOCAL => {
                    let checked =
                        unsafe { SendMessageW(state.hwnd_chk_local, BM_GETCHECK, None, None) }.0
                            == 1;
                    state.hide_loopback = checked;
                    refresh_view(hwnd, state);
                }
                IDC_EDIT_SEARCH if code == EN_CHANGE => {
                    let mut buf = [0u16; 256];
                    let len = unsafe { GetWindowTextW(state.hwnd_search, &mut buf) } as usize;
                    state.search_query = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
                    refresh_view(hwnd, state);
                }
                x if x == IDM_TRAY_OPEN as i32 => unsafe {
                    let _ = ShowWindow(hwnd, SW_RESTORE);
                    let _ = SetForegroundWindow(hwnd);
                },
                x if x == IDM_TRAY_PAUSE as i32 => {
                    let prev = state.ctx.paused.load(Ordering::Relaxed);
                    state.ctx.paused.store(!prev, Ordering::Relaxed);
                }
                x if x == IDM_TRAY_LOGS as i32 => {
                    let path_wide: Vec<u16> = state
                        .ctx
                        .logs_dir
                        .to_string_lossy()
                        .encode_utf16()
                        .chain(std::iter::once(0))
                        .collect();
                    unsafe {
                        ShellExecuteW(
                            Some(hwnd),
                            windows::core::w!("open"),
                            PCWSTR(path_wide.as_ptr()),
                            None,
                            None,
                            SW_SHOW,
                        );
                    }
                }
                x if x == IDM_TRAY_WFP as i32 => {
                    toggle_wfp(state);
                    refresh_view(hwnd, state);
                }
                x if x == IDM_TRAY_EXIT as i32 => unsafe {
                    state.tray.take();
                    let _ = DestroyWindow(hwnd);
                },
                x if x == IDM_CTX_TRUST_PROC as i32 => {
                    if let Some(row) = selected_row(state) {
                        if let Some(path) = row.conn.process_path.clone() {
                            let _ = state.ctx.tx.send(ConnEvent::TrustProcess {
                                path,
                                signer: row.conn.signer.clone(),
                            });
                        }
                    }
                }
                x if x == IDM_CTX_TRUST_DEST as i32 => {
                    if let Some(row) = selected_row(state) {
                        let host = row
                            .conn
                            .domain
                            .clone()
                            .unwrap_or_else(|| row.conn.key.remote_addr.to_string());
                        let port = if row.conn.key.remote_port != 0 {
                            Some(row.conn.key.remote_port)
                        } else {
                            None
                        };
                        let _ = state.ctx.tx.send(ConnEvent::TrustDestination { host, port });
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
                                    let (fg, bg) = match row.conn.verdict {
                                        Verdict::Suspicious => (rgb(190, 20, 20), rgb(255, 232, 232)),
                                        Verdict::Unusual => (rgb(155, 95, 0), rgb(255, 248, 220)),
                                        Verdict::App => (rgb(20, 20, 20), rgb(255, 255, 255)),
                                        Verdict::WindowsCommon => {
                                            (rgb(100, 100, 100), rgb(255, 255, 255))
                                        }
                                        Verdict::Local => (rgb(155, 155, 155), rgb(250, 250, 250)),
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
                        if selected_row(state).is_some() {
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
            // Menutup jendela = minimize ke tray, bukan keluar
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            state.tray.take();
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

unsafe fn init_controls(hwnd: HWND, state: &mut WindowState) {
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(None) }.unwrap_or_default().into();
    let font = unsafe { GetStockObject(DEFAULT_GUI_FONT) };

    let mk_btn = |text: PCWSTR, id: i32, x: i32, w: i32| -> HWND {
        let h = unsafe {
            CreateWindowExW(
                Default::default(),
                windows::core::w!("BUTTON"),
                text,
                WS_CHILD | WS_VISIBLE | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_PUSHBUTTON as u32),
                x,
                8,
                w,
                26,
                Some(hwnd),
                Some(windows::Win32::UI::WindowsAndMessaging::HMENU(id as isize as *mut c_void)),
                Some(hinst),
                None,
            )
        }
        .unwrap_or_default();
        unsafe { SendMessageW(h, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1))) };
        h
    };

    mk_btn(windows::core::w!("Semua"), IDC_BTN_ALL, 8, 65);
    mk_btn(windows::core::w!("Sus"), IDC_BTN_SUS, 78, 55);
    mk_btn(windows::core::w!("Unusual"), IDC_BTN_UNUSUAL, 138, 70);
    mk_btn(windows::core::w!("Windows"), IDC_BTN_WIN, 213, 75);
    mk_btn(windows::core::w!("App"), IDC_BTN_APP, 293, 55);
    state.hwnd_mode_btn = mk_btn(windows::core::w!("Mode: Riwayat"), IDC_BTN_MODE, 360, 105);

    state.hwnd_search = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            windows::core::w!("EDIT"),
            None,
            WS_CHILD
                | WS_VISIBLE
                | WS_BORDER
                | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(ES_AUTOHSCROLL as u32),
            475,
            9,
            230,
            24,
            Some(hwnd),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                IDC_EDIT_SEARCH as isize as *mut c_void,
            )),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default();
    unsafe {
        SendMessageW(
            state.hwnd_search,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        )
    };

    state.hwnd_chk_local = unsafe {
        CreateWindowExW(
            Default::default(),
            windows::core::w!("BUTTON"),
            windows::core::w!("Sembunyikan loopback"),
            WS_CHILD
                | WS_VISIBLE
                | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(BS_AUTOCHECKBOX as u32),
            715,
            10,
            165,
            22,
            Some(hwnd),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                IDC_CHK_HIDE_LOCAL as isize as *mut c_void,
            )),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default();
    unsafe {
        SendMessageW(
            state.hwnd_chk_local,
            WM_SETFONT,
            Some(WPARAM(font.0 as usize)),
            Some(LPARAM(1)),
        );
        SendMessageW(state.hwnd_chk_local, BM_SETCHECK, Some(WPARAM(0)), None);
    }

    // ListView virtual (LVS_OWNERDATA)
    state.hwnd_list = unsafe {
        CreateWindowExW(
            WS_EX_CLIENTEDGE,
            WC_LISTVIEWW,
            None,
            WS_CHILD
                | WS_VISIBLE
                | windows::Win32::UI::WindowsAndMessaging::WINDOW_STYLE(
                    LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
                ),
            0,
            42,
            1000,
            500,
            Some(hwnd),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                IDC_LISTVIEW as isize as *mut c_void,
            )),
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
            Some(LPARAM((LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_GRIDLINES) as isize)),
        );
    }

    let columns: [(&str, i32); 13] = [
        ("Waktu", 70),
        ("Verdict", 72),
        ("Arah", 55),
        ("Proto", 52),
        ("Proses (PID)", 160),
        ("Service", 95),
        ("Lokal", 130),
        ("Remote", 130),
        ("Domain", 150),
        ("Port", 52),
        ("Bytes", 95),
        ("Signer", 130),
        ("Alasan", 210),
    ];

    for (idx, (title, width)) in columns.iter().enumerate() {
        let mut wide: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
        let lvc = LVCOLUMNW {
            mask: LVCF_FMT | LVCF_WIDTH | LVCF_TEXT,
            fmt: LVCFMT_LEFT,
            cx: *width,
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

    // Status bar
    state.hwnd_status = unsafe {
        CreateWindowExW(
            Default::default(),
            STATUSCLASSNAMEW,
            None,
            WS_CHILD | WS_VISIBLE,
            0,
            0,
            0,
            0,
            Some(hwnd),
            Some(windows::Win32::UI::WindowsAndMessaging::HMENU(
                IDC_STATUSBAR as isize as *mut c_void,
            )),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default();

    unsafe { layout_controls(hwnd, state) };
}

unsafe fn layout_controls(hwnd: HWND, state: &WindowState) {
    let mut rc = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut rc);
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;

        let _ = MoveWindow(state.hwnd_status, 0, h - 24, w, 24, true);
        let parts = [w / 4, w / 2, (w * 3) / 4, -1];
        SendMessageW(
            state.hwnd_status,
            SB_SETPARTS,
            Some(WPARAM(4)),
            Some(LPARAM(parts.as_ptr() as isize)),
        );

        let list_h = (h - 42 - 24).max(50);
        let _ = MoveWindow(state.hwnd_list, 0, 42, w, list_h, true);
    }
}

fn refresh_view(hwnd: HWND, state: &mut WindowState) {
    let (conns, ev_sec, lost, buf_lost, wfp_active, alerts) = {
        let Ok(mut guard) = state.ctx.shared.write() else {
            return;
        };
        let alerts = std::mem::take(&mut guard.pending_alerts);
        (
            guard.connections.clone(),
            guard.events_per_sec,
            guard.events_lost,
            guard.buffers_lost,
            guard.wfp_active,
            alerts,
        )
    };

    // Update tray icon & kirim balloon untuk Suspicious baru
    let mut has_sus = false;
    let mut has_unusual = false;
    for c in &conns {
        match c.verdict {
            Verdict::Suspicious => has_sus = true,
            Verdict::Unusual => has_unusual = true,
            _ => {}
        }
    }
    if let Some(tray) = &mut state.tray {
        let status = if has_sus {
            TrayStatus::Red
        } else if has_unusual {
            TrayStatus::Yellow
        } else {
            TrayStatus::Green
        };
        tray.update_status(status);
        for alert in alerts {
            tray.notify_suspicious(&alert.process_name, &alert.remote, &alert.reason);
        }
    }

    // Filter baris sesuai pilihan user
    let mut new_rows = Vec::new();
    for c in conns {
        if !state.history_mode && c.closed {
            continue;
        }
        if state.hide_loopback && c.verdict == Verdict::Local {
            continue;
        }
        let verdict_ok = match state.filter {
            VerdictFilter::All => true,
            VerdictFilter::Suspicious => c.verdict == Verdict::Suspicious,
            VerdictFilter::Unusual => c.verdict == Verdict::Unusual,
            VerdictFilter::Windows => c.verdict == Verdict::WindowsCommon,
            VerdictFilter::App => c.verdict == Verdict::App,
        };
        if !verdict_ok {
            continue;
        }

        if !state.search_query.is_empty() {
            let q = &state.search_query;
            let hit = c.process_name.to_ascii_lowercase().contains(q)
                || c.key.remote_addr.to_string().contains(q)
                || c.key.remote_port.to_string().contains(q)
                || c.domain
                    .as_deref()
                    .is_some_and(|d| d.to_ascii_lowercase().contains(q))
                || c.signer.to_ascii_lowercase().contains(q)
                || c.service_name
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(q));
            if !hit {
                continue;
            }
        }

        let dt: DateTime<Local> = c.first_seen_sys.into();
        let cols = [
            dt.format("%H:%M:%S").to_string(),
            c.verdict.to_string(),
            c.direction.to_string(),
            c.key.proto.to_string(),
            format!("{} ({})", c.process_name, c.key.pid),
            c.service_name.clone().unwrap_or_else(|| "-".to_string()),
            format!("{}:{}", c.key.local_addr, c.key.local_port),
            format!("{}:{}", c.key.remote_addr, c.key.remote_port),
            c.domain.clone().unwrap_or_else(|| "-".to_string()),
            c.key.remote_port.to_string(),
            format!("{}/{}", c.bytes_sent, c.bytes_recv),
            c.signer.clone(),
            c.reasons.join("; "),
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
        let _ = InvalidateRect(Some(state.hwnd_list), None, false);
    }

    // Update status bar
    let paused_str = if state.ctx.paused.load(Ordering::Relaxed) {
        " [JEDA]"
    } else {
        ""
    };
    let s0 = format!("Baris: {} | {} ev/dtk{}", count, ev_sec, paused_str);
    let s1 = format!("Events lost: {} (buf: {})", lost, buf_lost);
    let s2 = if wfp_active {
        "WFP: aktif (ICMP/raw dipantau)".to_string()
    } else {
        "WFP: nonaktif (ICMP/raw tidak dipantau)".to_string()
    };
    let s3 = format!("RAM: {:.1} MB", current_process_ram_mb());

    set_status_text(state.hwnd_status, 0, &s0);
    set_status_text(state.hwnd_status, 1, &s1);
    set_status_text(state.hwnd_status, 2, &s2);
    set_status_text(state.hwnd_status, 3, &s3);
    let _ = hwnd;
}

fn set_status_text(hwnd_status: HWND, part: usize, text: &str) {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        SendMessageW(
            hwnd_status,
            SB_SETTEXTW,
            Some(WPARAM(part)),
            Some(LPARAM(wide.as_ptr() as isize)),
        );
    }
}

fn current_process_ram_mb() -> f64 {
    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    unsafe {
        if GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut pmc,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
        .is_ok()
        {
            return pmc.WorkingSetSize as f64 / (1024.0 * 1024.0);
        }
    }
    0.0
}

fn selected_row(state: &WindowState) -> Option<&RowDisplay> {
    let idx = unsafe {
        SendMessageW(
            state.hwnd_list,
            LVM_GETNEXTITEM,
            Some(WPARAM(usize::MAX)), // -1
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
            windows::core::w!("Percayai proses ini (path + signer)"),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_DEST,
            windows::core::w!("Percayai tujuan ini"),
        );

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN, pt.x, pt.y, None, hwnd, None);
        let _ = DestroyMenu(menu);
    }
}

fn toggle_wfp(state: &mut WindowState) {
    if state.ctx.wfp_sub.is_some() {
        state.ctx.wfp_sub.take();
        let _ = revert_wfp_audit(&state.ctx.wfp_prev_path);
        if let Ok(mut g) = state.ctx.shared.write() {
            g.wfp_active = false;
        }
    } else if enable_wfp_audit(&state.ctx.wfp_prev_path).is_ok() {
        if let Ok(sub) = start_wfp_subscription(state.ctx.tx.clone()) {
            state.ctx.wfp_sub = Some(sub);
            if let Ok(mut g) = state.ctx.shared.write() {
                g.wfp_active = true;
            }
        }
    }
}

const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}
