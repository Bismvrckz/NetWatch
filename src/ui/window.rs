//! Jendela utama proses **UI** (`netwatch.exe --ui`).
//!
//! Membaca snapshot & event dari proses core melalui `ClientConnection` (named pipe),
//! dan mengirim perintah user (Trust proses/tujuan, ganti tema/settings, Bye) lewat pipe.
//! Menutup jendela akan mengakhiri proses UI sepenuhnya (tidak bersembunyi ke tray).

use std::ffi::c_void;
use std::mem::size_of;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    CreateFontIndirectW, CreateSolidBrush, DeleteObject, FillRect, InvalidateRect, SetBkColor,
    SetTextColor, HBRUSH, HDC, HFONT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDRF_DODEFAULT, CDRF_NEWFONT,
    CDRF_NOTIFYITEMDRAW, EM_SETCUEBANNER, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES,
    INITCOMMONCONTROLSEX, LVCFMT_LEFT, LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_TEXT,
    LVM_GETCOLUMNWIDTH, LVM_GETHEADER, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_SETBKCOLOR,
    LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVM_SETTEXTBKCOLOR,
    LVM_SETTEXTCOLOR, LVNI_SELECTED, LVN_GETDISPINFOW, LVSICF_NOINVALIDATEALL, LVSICF_NOSCROLL,
    LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_OWNERDATA, LVS_REPORT, LVS_SHOWSELALWAYS,
    LVS_SINGLESEL, NMHDR, NMLVCUSTOMDRAW, NMLVDISPINFOW, NM_CUSTOMDRAW, NM_RCLICK, WC_LISTVIEWW,
};
use windows::Win32::UI::HiDpi::{GetDpiForWindow, SystemParametersInfoForDpi};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetClientRect, GetCursorPos, GetMessageW, GetWindowLongPtrW, GetWindowTextW,
    IsIconic, KillTimer, LoadCursorW, LoadIconW, MoveWindow, PostQuitMessage, RegisterClassW,
    SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, SetWindowPos, SetWindowTextW,
    ShowWindow, TrackPopupMenu, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX,
    BS_AUTORADIOBUTTON, BS_PUSHBUTTON, BS_PUSHLIKE, CREATESTRUCTW, CW_USEDEFAULT, EN_CHANGE,
    ES_AUTOHSCROLL, GWLP_USERDATA, HMENU, IDC_ARROW, MF_STRING, MSG, NONCLIENTMETRICSW,
    SPI_GETNONCLIENTMETRICS, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOZORDER, SW_RESTORE, SW_SHOW,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, TPM_LEFTALIGN, TPM_TOPALIGN, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE, WM_CTLCOLORBTN, WM_CTLCOLOREDIT,
    WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_ERASEBKGND, WM_NOTIFY, WM_SETFONT,
    WM_SETTINGCHANGE, WM_SIZE, WM_TIMER, WNDCLASSW, WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE,
    WS_GROUP, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VISIBLE,
};

use crate::config::{SettingsConfig, ThemeSetting};
use crate::ipc::pipe::ClientConnection;
use crate::ipc::protocol::{ConnectionDto, CoreToUi, SnapshotDto, UiToCore};
use crate::model::Verdict;
use crate::ui::theme::{self, Palette, ThemeMode};

pub const WINDOW_CLASS_NAME: &str = "NetWatchMainWindow";

const IDT_IPC_POLL: usize = 1;
const IPC_POLL_MS: u32 = 100;

const IDC_BTN_ALL: i32 = 201;
const IDC_BTN_SUS: i32 = 202;
const IDC_BTN_UNUSUAL: i32 = 203;
const IDC_BTN_WIN: i32 = 204;
const IDC_BTN_APP: i32 = 205;
const IDC_BTN_MODE: i32 = 206;
const IDC_EDIT_SEARCH: i32 = 207;
const IDC_CHK_HIDE_LOCAL: i32 = 208;
const IDC_LISTVIEW: i32 = 209;
const IDC_STATUS: i32 = 210;
const IDC_BTN_THEME: i32 = 211;

const IDM_CTX_TRUST_PROC: usize = 3001;
const IDM_CTX_TRUST_DEST: usize = 3002;

/// Label dasar tombol filter (urutan = urutan `VerdictFilter`); jumlah baris ditambahkan saat refresh.
const FILTER_LABELS: [&str; 5] = ["Semua", "Sus", "Unusual", "Windows", "App"];
/// Lebar tombol dalam DIP (96 dpi), di-scale sesuai DPI monitor.
const FILTER_WIDTHS: [i32; 5] = [92, 76, 100, 104, 80];

const COLUMNS: [(&str, i32); 13] = [
    ("Waktu", 70),
    ("Verdict", 80),
    ("Arah", 60),
    ("Proto", 56),
    ("Proses (PID)", 170),
    ("Service", 100),
    ("Lokal", 140),
    ("Remote", 140),
    ("Domain", 170),
    ("Port", 56),
    ("Kirim/Terima", 110),
    ("Signer", 140),
    ("Alasan", 260),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerdictFilter {
    All,
    Suspicious,
    Unusual,
    Windows,
    App,
}

struct RowDisplay {
    conn: ConnectionDto,
    cols: [String; 13],
}

struct WindowState {
    conn: Option<ClientConnection>,
    disconnected: bool,
    has_snapshot: bool,
    last_snapshot: SnapshotDto,
    settings: SettingsConfig,
    hwnd_list: HWND,
    hwnd_status: HWND,
    hwnd_search: HWND,
    hwnd_mode_btn: HWND,
    hwnd_chk_local: HWND,
    hwnd_theme_btn: HWND,
    filter_btns: [HWND; 5],
    filter_counts: [usize; 5],
    filter: VerdictFilter,
    history_mode: bool,
    hide_loopback: bool,
    search_query: String,
    rows: Vec<RowDisplay>,
    scratch_text: Vec<u16>,
    theme_mode: ThemeMode,
    pal: Palette,
    brush_bg: HBRUSH,
    brush_surface: HBRUSH,
    font: HFONT,
    dpi: u32,
}

impl WindowState {
    /// Ubah ukuran DIP (96 dpi) ke piksel monitor saat ini.
    fn px(&self, dip: i32) -> i32 {
        dip * self.dpi as i32 / 96
    }

    fn all_controls(&self) -> Vec<HWND> {
        let mut v = self.filter_btns.to_vec();
        v.extend([
            self.hwnd_mode_btn,
            self.hwnd_search,
            self.hwnd_chk_local,
            self.hwnd_theme_btn,
            self.hwnd_list,
            self.hwnd_status,
        ]);
        v
    }
}

impl Drop for WindowState {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(self.brush_bg.into());
            let _ = DeleteObject(self.brush_surface.into());
            let _ = DeleteObject(self.font.into());
        }
    }
}

/// Buka jendela utama UI dan jalankan message loop Win32 sampai user menutup jendela
/// atau core mengirim `CoreToUi::Shutdown`.
pub fn run_ui_window(conn: ClientConnection) -> anyhow::Result<()> {
    unsafe {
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

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            // Resource ID 1 = ikon aplikasi (build.rs); kalau tidak ada, Windows pakai ikon default.
            hIcon: LoadIconW(Some(hinstance), PCWSTR(1 as *const u16)).unwrap_or_default(),
            lpszClassName: PCWSTR(class_wide.as_ptr()),
            ..Default::default()
        };
        RegisterClassW(&wc);

        let settings = SettingsConfig::default();
        let theme_mode = theme_setting_to_mode(settings.theme);

        let state = Box::new(WindowState {
            conn: Some(conn),
            disconnected: false,
            has_snapshot: false,
            last_snapshot: SnapshotDto::default(),
            settings,
            hwnd_list: HWND::default(),
            hwnd_status: HWND::default(),
            hwnd_search: HWND::default(),
            hwnd_mode_btn: HWND::default(),
            hwnd_chk_local: HWND::default(),
            hwnd_theme_btn: HWND::default(),
            filter_btns: [HWND::default(); 5],
            filter_counts: [usize::MAX; 5],
            filter: VerdictFilter::All,
            history_mode: true,
            hide_loopback: false,
            search_query: String::new(),
            rows: Vec::new(),
            scratch_text: Vec::with_capacity(256),
            theme_mode,
            pal: theme::palette(false),
            brush_bg: HBRUSH::default(),
            brush_surface: HBRUSH::default(),
            font: HFONT::default(),
            dpi: 96,
        });
        let state_ptr = Box::into_raw(state);

        let hwnd = CreateWindowExW(
            Default::default(),
            PCWSTR(class_wide.as_ptr()),
            w!("NetWatch — Monitor Jaringan"),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1280,
            720,
            None,
            None,
            Some(hinstance),
            Some(state_ptr.cast::<c_void>()),
        )?;

        // Ukuran awal dalam DIP; sesuaikan dengan DPI monitor tempat jendela muncul.
        let dpi = GetDpiForWindow(hwnd) as i32;
        let _ = SetWindowPos(
            hwnd,
            None,
            0,
            0,
            1280 * dpi / 96,
            720 * dpi / 96,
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
        unsafe { init_controls(hwnd, state) };
        apply_font(state);
        apply_theme(hwnd, state);
        set_status_text(state, "Menghubungkan ke NetWatch core...");
        unsafe { SetTimer(Some(hwnd), IDT_IPC_POLL, IPC_POLL_MS, None) };
        poll_ipc(hwnd, state);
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
        WM_ERASEBKGND => {
            let mut rc = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut rc);
                FillRect(HDC(wparam.0 as *mut c_void), &rc, state.brush_bg);
            }
            LRESULT(1)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = HDC(wparam.0 as *mut c_void);
            unsafe {
                SetTextColor(hdc, state.pal.muted);
                SetBkColor(hdc, state.pal.bg);
            }
            LRESULT(state.brush_bg.0 as isize)
        }
        WM_CTLCOLOREDIT => {
            let hdc = HDC(wparam.0 as *mut c_void);
            unsafe {
                SetTextColor(hdc, state.pal.text);
                SetBkColor(hdc, state.pal.surface);
            }
            LRESULT(state.brush_surface.0 as isize)
        }
        WM_SETTINGCHANGE => {
            // Windows kirim "ImmersiveColorSet" saat user ganti mode terang/gelap di Settings.
            if state.theme_mode == ThemeMode::System && lparam.0 != 0 {
                let name = unsafe { PCWSTR(lparam.0 as *const u16).to_string() }.unwrap_or_default();
                if name == "ImmersiveColorSet" {
                    apply_theme(hwnd, state);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 >> 16) & 0xFFFF) as u32;
            let old_dpi = state.dpi;
            state.dpi = new_dpi.max(96);
            // Pertahankan lebar kolom yang mungkin sudah diatur user, cukup di-scale.
            for i in 0..COLUMNS.len() {
                unsafe {
                    let w = SendMessageW(state.hwnd_list, LVM_GETCOLUMNWIDTH, Some(WPARAM(i)), None).0;
                    let w = w * state.dpi as isize / old_dpi as isize;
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
                layout_controls(hwnd, state);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_IPC_POLL {
                poll_ipc(hwnd, state);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u32;
            match id {
                IDC_BTN_ALL | IDC_BTN_SUS | IDC_BTN_UNUSUAL | IDC_BTN_WIN | IDC_BTN_APP => {
                    state.filter = match id {
                        IDC_BTN_SUS => VerdictFilter::Suspicious,
                        IDC_BTN_UNUSUAL => VerdictFilter::Unusual,
                        IDC_BTN_WIN => VerdictFilter::Windows,
                        IDC_BTN_APP => VerdictFilter::App,
                        _ => VerdictFilter::All,
                    };
                    if !state.disconnected && state.has_snapshot {
                        rebuild_view_from_snapshot(state);
                    }
                }
                IDC_BTN_MODE => {
                    state.history_mode = !state.history_mode;
                    let label = if state.history_mode {
                        w!("Mode: Riwayat")
                    } else {
                        w!("Mode: Aktif")
                    };
                    unsafe {
                        let _ = SetWindowTextW(state.hwnd_mode_btn, label);
                    }
                    if !state.disconnected && state.has_snapshot {
                        rebuild_view_from_snapshot(state);
                    }
                }
                IDC_BTN_THEME => {
                    state.theme_mode = state.theme_mode.next();
                    state.settings.theme = theme_mode_to_setting(state.theme_mode);
                    apply_theme(hwnd, state);
                    send_ui_command(
                        hwnd,
                        state,
                        &UiToCore::SetSettings(state.settings.clone()),
                    );
                }
                IDC_CHK_HIDE_LOCAL => {
                    let checked =
                        unsafe { SendMessageW(state.hwnd_chk_local, BM_GETCHECK, None, None) }.0
                            == 1;
                    state.hide_loopback = checked;
                    if !state.disconnected && state.has_snapshot {
                        rebuild_view_from_snapshot(state);
                    }
                }
                IDC_EDIT_SEARCH if code == EN_CHANGE => {
                    let mut buf = [0u16; 256];
                    let len = unsafe { GetWindowTextW(state.hwnd_search, &mut buf) } as usize;
                    state.search_query = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
                    if !state.disconnected && state.has_snapshot {
                        rebuild_view_from_snapshot(state);
                    }
                }
                x if x == IDM_CTX_TRUST_PROC as i32 => {
                    if let Some((path, signer)) = selected_row(state)
                        .and_then(|r| r.conn.process_path.clone().map(|p| (p, r.conn.signer.clone())))
                    {
                        send_ui_command(hwnd, state, &UiToCore::TrustProcess { path, signer });
                    }
                }
                x if x == IDM_CTX_TRUST_DEST as i32 => {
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
                        send_ui_command(hwnd, state, &UiToCore::TrustDestination { host, port });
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
                                    let (fg, bg) = match row.conn.verdict {
                                        Verdict::Suspicious => p.row_sus,
                                        Verdict::Unusual => p.row_unusual,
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
            // Di proses UI terpisah, menutup jendela langsung mengakhiri proses UI
            // agar RAM UI/GPU dilepas 100% ke OS.
            if let Some(conn) = state.conn.take() {
                let _ = conn.send(&UiToCore::Bye);
            }
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            state.conn.take();
            unsafe {
                let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Baca semua pesan yang masuk dari proses core secara non-blocking lalu perbarui tampilan.
fn poll_ipc(hwnd: HWND, state: &mut WindowState) {
    if state.disconnected {
        return;
    }

    let mut received_snapshot = false;
    let mut disconnected_now = false;
    let mut shutdown_now = false;
    let mut focus_now = false;
    let mut updated_settings: Option<SettingsConfig> = None;

    if let Some(conn) = &state.conn {
        while let Some(res) = conn.try_recv() {
            match res {
                Ok(CoreToUi::Snapshot(snap)) => {
                    state.last_snapshot = snap;
                    state.has_snapshot = true;
                    received_snapshot = true;
                }
                Ok(CoreToUi::Alert(_)) => {
                    // Notifikasi balloon sudah ditangani oleh tray di proses core.
                }
                Ok(CoreToUi::SettingsChanged(new_settings)) => {
                    updated_settings = Some(new_settings);
                }
                Ok(CoreToUi::LogResult { .. }) => {}
                Ok(CoreToUi::Focus) => {
                    focus_now = true;
                }
                Ok(CoreToUi::Shutdown) => {
                    shutdown_now = true;
                    break;
                }
                Err(_) => {
                    disconnected_now = true;
                    break;
                }
            }
        }
    }

    if shutdown_now {
        state.conn.take();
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

    if let Some(new_settings) = updated_settings {
        let new_mode = theme_setting_to_mode(new_settings.theme);
        state.settings = new_settings;
        if new_mode != state.theme_mode {
            state.theme_mode = new_mode;
            apply_theme(hwnd, state);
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
        rebuild_view_from_snapshot(state);
    }
}

fn send_ui_command(hwnd: HWND, state: &mut WindowState, cmd: &UiToCore) {
    if state.disconnected {
        return;
    }
    let failed = match &state.conn {
        Some(conn) => conn.send(cmd).is_err(),
        None => true,
    };
    if failed {
        mark_disconnected(hwnd, state);
    }
}

fn mark_disconnected(hwnd: HWND, state: &mut WindowState) {
    state.disconnected = true;
    state.conn.take();
    unsafe {
        let _ = KillTimer(Some(hwnd), IDT_IPC_POLL);
        let _ = SetWindowTextW(hwnd, w!("NetWatch — Disconnected from NetWatch core"));
    }
    set_status_text(
        state,
        "Disconnected from NetWatch core — close this window and relaunch NetWatch from tray.",
    );
}

fn theme_setting_to_mode(setting: ThemeSetting) -> ThemeMode {
    match setting {
        ThemeSetting::System => ThemeMode::System,
        ThemeSetting::Light => ThemeMode::Light,
        ThemeSetting::Dark => ThemeMode::Dark,
    }
}

fn theme_mode_to_setting(mode: ThemeMode) -> ThemeSetting {
    match mode {
        ThemeMode::System => ThemeSetting::System,
        ThemeMode::Light => ThemeSetting::Light,
        ThemeMode::Dark => ThemeSetting::Dark,
    }
}

/// Buat child control; posisi diatur belakangan oleh `layout_controls`.
unsafe fn mk_child(
    parent: HWND,
    ex: WINDOW_EX_STYLE,
    class: PCWSTR,
    text: PCWSTR,
    style: WINDOW_STYLE,
    id: i32,
) -> HWND {
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(None) }.unwrap_or_default().into();
    unsafe {
        CreateWindowExW(
            ex,
            class,
            text,
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            0,
            0,
            Some(parent),
            Some(HMENU(id as isize as *mut c_void)),
            Some(hinst),
            None,
        )
    }
    .unwrap_or_default()
}

unsafe fn init_controls(hwnd: HWND, state: &mut WindowState) {
    // Filter = radio "push-like": tombol yang aktif tampil tertekan, jadi kelihatan filter mana yang dipakai.
    let ids = [
        IDC_BTN_ALL,
        IDC_BTN_SUS,
        IDC_BTN_UNUSUAL,
        IDC_BTN_WIN,
        IDC_BTN_APP,
    ];
    for (i, id) in ids.iter().enumerate() {
        let label: Vec<u16> = FILTER_LABELS[i]
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let group = if i == 0 { WS_GROUP } else { WINDOW_STYLE(0) };
        state.filter_btns[i] = unsafe {
            mk_child(
                hwnd,
                Default::default(),
                w!("BUTTON"),
                PCWSTR(label.as_ptr()),
                group | WS_TABSTOP | WINDOW_STYLE((BS_AUTORADIOBUTTON | BS_PUSHLIKE) as u32),
                *id,
            )
        };
    }
    unsafe { SendMessageW(state.filter_btns[0], BM_SETCHECK, Some(WPARAM(1)), None) };

    state.hwnd_mode_btn = unsafe {
        mk_child(
            hwnd,
            Default::default(),
            w!("BUTTON"),
            w!("Mode: Riwayat"),
            WS_GROUP | WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
            IDC_BTN_MODE,
        )
    };

    state.hwnd_search = unsafe {
        mk_child(
            hwnd,
            WS_EX_CLIENTEDGE,
            w!("EDIT"),
            PCWSTR::null(),
            WS_TABSTOP | WINDOW_STYLE(ES_AUTOHSCROLL as u32),
            IDC_EDIT_SEARCH,
        )
    };
    unsafe {
        SendMessageW(
            state.hwnd_search,
            EM_SETCUEBANNER,
            Some(WPARAM(1)),
            Some(LPARAM(w!("Cari proses, IP, domain, port…").as_ptr() as isize)),
        );
    }

    state.hwnd_chk_local = unsafe {
        mk_child(
            hwnd,
            Default::default(),
            w!("BUTTON"),
            w!("Sembunyikan loopback"),
            WS_TABSTOP | WINDOW_STYLE((BS_AUTOCHECKBOX | BS_PUSHLIKE) as u32),
            IDC_CHK_HIDE_LOCAL,
        )
    };

    let theme_label: Vec<u16> = state
        .theme_mode
        .label()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    state.hwnd_theme_btn = unsafe {
        mk_child(
            hwnd,
            Default::default(),
            w!("BUTTON"),
            PCWSTR(theme_label.as_ptr()),
            WS_TABSTOP | WINDOW_STYLE(BS_PUSHBUTTON as u32),
            IDC_BTN_THEME,
        )
    };

    // ListView virtual (LVS_OWNERDATA)
    state.hwnd_list = unsafe {
        mk_child(
            hwnd,
            Default::default(),
            WC_LISTVIEWW,
            PCWSTR::null(),
            WS_TABSTOP
                | WINDOW_STYLE(LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS),
            IDC_LISTVIEW,
        )
    };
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
            cx: state.px(*width),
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

    // Satu baris status; pakai STATIC biar warnanya bisa ikut tema.
    state.hwnd_status = unsafe {
        mk_child(
            hwnd,
            Default::default(),
            w!("STATIC"),
            PCWSTR::null(),
            WINDOW_STYLE(0x4000), // SS_LEFT | SS_ENDELLIPSIS
            IDC_STATUS,
        )
    };
}

unsafe fn layout_controls(hwnd: HWND, state: &WindowState) {
    let mut rc = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut rc);
    }
    let w = rc.right - rc.left;
    let h = rc.bottom - rc.top;
    let m = state.px(10);
    let gap = state.px(4);
    let top = state.px(10);
    let ctl_h = state.px(30);
    let status_h = state.px(22);

    let mv = |hw: HWND, x: i32, y: i32, cw: i32, ch: i32| unsafe {
        let _ = MoveWindow(hw, x, y, cw, ch, true);
    };

    let mut x = m;
    for (i, btn) in state.filter_btns.iter().enumerate() {
        let bw = state.px(FILTER_WIDTHS[i]);
        mv(*btn, x, top, bw, ctl_h);
        x += bw + gap;
    }
    x += state.px(8);
    mv(state.hwnd_mode_btn, x, top, state.px(120), ctl_h);
    x += state.px(120) + state.px(12);

    let theme_w = state.px(120);
    let theme_x = w - m - theme_w;
    mv(state.hwnd_theme_btn, theme_x, top, theme_w, ctl_h);

    let loop_w = state.px(170);
    let search_w = (theme_x - state.px(12) - loop_w - gap - x).clamp(state.px(120), state.px(360));
    mv(state.hwnd_search, x, top, search_w, ctl_h);
    x += search_w + gap;
    mv(state.hwnd_chk_local, x, top, loop_w, ctl_h);

    let list_y = top + ctl_h + state.px(10);
    let list_h = (h - list_y - status_h - state.px(8)).max(state.px(50));
    mv(state.hwnd_list, m, list_y, w - 2 * m, list_h);
    mv(
        state.hwnd_status,
        m,
        list_y + list_h + state.px(5),
        w - 2 * m,
        status_h,
    );
}

/// Font UI sistem (Segoe UI) sesuai DPI monitor, dipasang ke semua control.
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
    for c in state.all_controls() {
        unsafe {
            SendMessageW(
                c,
                WM_SETFONT,
                Some(WPARAM(new_font.0 as usize)),
                Some(LPARAM(1)),
            )
        };
    }
    if !state.font.is_invalid() {
        unsafe {
            let _ = DeleteObject(state.font.into());
        }
    }
    state.font = new_font;
}

/// Terapkan palet terang/gelap ke jendela, control, menu, dan ListView.
fn apply_theme(hwnd: HWND, state: &mut WindowState) {
    let dark = state.theme_mode.is_dark();
    state.pal = theme::palette(dark);
    unsafe {
        let _ = DeleteObject(state.brush_bg.into());
        let _ = DeleteObject(state.brush_surface.into());
        state.brush_bg = CreateSolidBrush(state.pal.bg);
        state.brush_surface = CreateSolidBrush(state.pal.surface);
    }

    theme::apply_title_bar(hwnd, dark);
    theme::apply_menu_mode(dark);

    let mut buttons = state.filter_btns.to_vec();
    buttons.extend([
        state.hwnd_mode_btn,
        state.hwnd_chk_local,
        state.hwnd_theme_btn,
    ]);
    for b in buttons {
        theme::apply_control_theme(b, dark, w!("DarkMode_Explorer"));
    }
    theme::apply_control_theme(state.hwnd_search, dark, w!("DarkMode_CFD"));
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
    }

    let label: Vec<u16> = state
        .theme_mode
        .label()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = SetWindowTextW(state.hwnd_theme_btn, PCWSTR(label.as_ptr()));
        let _ = InvalidateRect(Some(hwnd), None, true);
        for c in state.all_controls() {
            let _ = InvalidateRect(Some(c), None, true);
        }
    }
}

/// Filter dan bangun ulang baris ListView serta baris status dari `last_snapshot`.
fn rebuild_view_from_snapshot(state: &mut WindowState) {
    let mut counts = [0usize; 5];
    let mut new_rows = Vec::new();

    for c in &state.last_snapshot.connections {
        if !state.history_mode && c.closed {
            continue;
        }
        if state.hide_loopback && c.verdict == Verdict::Local {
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

        counts[0] += 1;
        match c.verdict {
            Verdict::Suspicious => counts[1] += 1,
            Verdict::Unusual => counts[2] += 1,
            Verdict::WindowsCommon => counts[3] += 1,
            Verdict::App => counts[4] += 1,
            Verdict::Local => {}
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

        let sys_time = UNIX_EPOCH + Duration::from_millis(c.first_seen_unix_ms);
        let dt: DateTime<Local> = sys_time.into();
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
            format!("{} / {}", fmt_bytes(c.bytes_sent), fmt_bytes(c.bytes_recv)),
            c.signer.clone(),
            c.reasons_text(),
        ];
        new_rows.push(RowDisplay {
            conn: c.clone(),
            cols,
        });
    }

    // Label tombol cuma diganti kalau angkanya berubah, biar tidak kedip tiap detik.
    for i in 0..5 {
        if counts[i] != state.filter_counts[i] {
            state.filter_counts[i] = counts[i];
            let label: Vec<u16> = format!("{} ({})", FILTER_LABELS[i], counts[i])
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                let _ = SetWindowTextW(state.filter_btns[i], PCWSTR(label.as_ptr()));
            }
        }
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

    let snap = &state.last_snapshot;
    let paused = if snap.paused { "[JEDA]   ·   " } else { "" };
    let lost_warn = if snap.events_lost > 0 || snap.buffers_lost > 0 {
        "⚠ "
    } else {
        ""
    };
    let wfp = if snap.wfp_active {
        "WFP aktif (ICMP/raw dipantau)"
    } else {
        "WFP nonaktif (ICMP/raw tidak dipantau)"
    };
    let status = format!(
        "{paused}{count} baris   ·   {} event/dtk   ·   {lost_warn}Events lost: {} (buf {})   ·   {wfp}   ·   UI RAM {:.1} MB",
        snap.events_per_sec,
        snap.events_lost,
        snap.buffers_lost,
        current_process_ram_mb()
    );
    set_status_text(state, &status);
}

fn set_status_text(state: &WindowState, text: &str) {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let _ = SetWindowTextW(state.hwnd_status, PCWSTR(wide.as_ptr()));
    }
}

fn fmt_bytes(b: u64) -> String {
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
            w!("Percayai proses ini (path + signer)"),
        );
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            IDM_CTX_TRUST_DEST,
            w!("Percayai tujuan ini"),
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
