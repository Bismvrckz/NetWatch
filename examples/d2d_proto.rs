//! NetWatch R1/R2 — Direct2D "events/sec glow bundles" prototype + RAM/CPU benchmark.
//!
//! Menggunakan backend `netwatch::ui::d2d::D2dRenderer` dan layout portabel
//! `netwatch::ui::layout::events` untuk menguji rendering live HWND, ekspor PNG WIC,
//! dan pelepasan resource total saat jendela disembunyikan/diminimize.
//!
//! Cara menjalankan (tidak butuh admin / UAC):
//!   - Jendela interaktif (animasi 1 detik/tick, minimize untuk test lepas resource):
//!       cargo run --release --example d2d_proto
//!   - Benchmark RAM (before / shown / hidden / 20x show-hide) + CPU (1 fps & 30 fps):
//!       cargo run --release --example d2d_proto -- --bench
//!   - Render 1 frame offscreen ke PNG lewat WIC (untuk cek tampilan tanpa layar):
//!       cargo run --release --example d2d_proto -- --png design/r1-proto.png
//!   - Jalankan unit test layout murni:
//!       cargo test --example d2d_proto

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use netwatch::ui::d2d::D2dRenderer;
use netwatch::ui::shapes::Color;
use windows::Win32::Foundation::{FILETIME, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow,
    SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CREATESTRUCTW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GWLP_USERDATA, GetMessageW, GetWindowLongPtrW, HMENU, IDC_ARROW, KillTimer,
    LoadCursorW, MSG, MsgWaitForMultipleObjects, PM_REMOVE, PeekMessageW, PostQuitMessage,
    QS_ALLINPUT, RegisterClassW, SIZE_MINIMIZED, SW_HIDE, SW_SHOW, SW_SHOWNOACTIVATE,
    SWP_NOACTIVATE, SWP_NOZORDER, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TranslateMessage, WINDOW_EX_STYLE, WM_CLOSE, WM_CREATE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_PAINT, WM_SHOWWINDOW, WM_SIZE, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};
use windows::core::w;

const DEFAULT_WIDTH_DIP: f32 = 900.0;
const DEFAULT_HEIGHT_DIP: f32 = 260.0;
const BG_COLOR: Color = Color::rgb8(11, 17, 24); // #0b1118
const IDT_TICK_1S: usize = 1;

// ============================================================================
// 1. Synthetic data generator (memakai netwatch::stats::EventRateTracker)
// ============================================================================

mod synthetic {
    use netwatch::stats::{EventKind, EventRateSnapshot, EventRateTracker};
    use netwatch::ui::layout::events::ChartMark;
    use netwatch::ui::shapes::Color;

    /// Penghasil data sintetis 60 detik untuk seluruh 7 `EventKind` + burst `events_lost`.
    /// Memakai `EventRateTracker` asli dari `netwatch::stats` agar bentuk datanya
    /// (bucket 100 ms -> avg/min/max per detik) identik dengan backend nyata (task B4).
    pub struct SyntheticFeed {
        tracker: EventRateTracker,
        current_sec: u64,
        seed: u64,
    }

    impl SyntheticFeed {
        pub fn new() -> Self {
            let mut feed = Self {
                tracker: EventRateTracker::new(),
                current_sec: 0,
                seed: 7, // seed sama dengan mockup JS supaya pola awal terasa akrab
            };
            for s in 0..60 {
                feed.generate_second(s);
            }
            feed.current_sec = 59;
            feed
        }

        /// Maju 1 detik (dipanggil tiap timer 1 detik atau tiap step animasi).
        pub fn advance_one_second(&mut self) {
            self.current_sec += 1;
            self.generate_second(self.current_sec);
        }

        /// Ambil snapshot 60 detik terakhir (index 0 = -59s, index 59 = now).
        pub fn snapshot(&self) -> EventRateSnapshot {
            // `snapshot_at` memakai milidetik; +950 ms berarti detik `current_sec` sudah selesai.
            self.tracker.snapshot_at(self.current_sec * 1000 + 950)
        }

        /// Daftar penanda (burst & events lost) yang posisinya ikut bergeser bersama jendela 60 dtk.
        pub fn marks(&self, snapshot: &EventRateSnapshot) -> Vec<ChartMark> {
            let start_sec = self.current_sec.saturating_sub(59);
            let mut marks = Vec::new();

            for (phase, label, color) in [
                (18u64, "firefox.exe · burst", Color::rgb8(127, 211, 255)),
                (40u64, "node.exe · 40 conns", Color::rgb8(255, 181, 71)),
            ] {
                let base = (start_sec / 60) * 60 + phase;
                let candidate = if base < start_sec { base + 60 } else { base };
                if candidate <= self.current_sec {
                    let idx = (candidate - start_sec) as usize;
                    marks.push(ChartMark {
                        sec_index: idx,
                        label: label.to_string(),
                        color,
                    });
                }
            }

            if let Some((idx, &count)) = snapshot
                .lost_per_sec
                .iter()
                .enumerate()
                .filter(|&(_, &c)| c > 0)
                .max_by_key(|&(_, &c)| c)
            {
                marks.push(ChartMark {
                    sec_index: idx,
                    label: format!("{count} events lost"),
                    color: Color::rgb8(255, 77, 61),
                });
            }

            marks.sort_by_key(|m| m.sec_index);
            marks
        }

        /// LCG deterministik (Park-Miller, sama seperti mockup JS) -> [0.0, 1.0).
        fn next_f64(&mut self) -> f64 {
            self.seed = (self.seed * 16807) % 2_147_483_647;
            self.seed as f64 / 2_147_483_647.0
        }

        fn burst(s: f64, at: f64, height: f64, width: f64) -> f64 {
            height * (-((s - at).powi(2)) / width).exp()
        }

        fn generate_second(&mut self, sec: u64) {
            let phase = (sec % 60) as f64;

            let udp_rate = 12.0 + self.next_f64() * 5.0 + Self::burst(phase, 40.0, 34.0, 3.0);
            let tcp_conn_rate = 6.0
                + self.next_f64() * 4.0
                + Self::burst(phase, 18.0, 22.0, 2.0)
                + Self::burst(phase, 47.0, 10.0, 1.5);
            let wfp5156_rate = 9.0
                + self.next_f64() * 4.0
                + Self::burst(phase, 18.0, 14.0, 2.0)
                + Self::burst(phase, 40.0, 12.0, 3.0);
            let dns_rate = 3.0 + self.next_f64() * 3.0 + Self::burst(phase, 18.0, 12.0, 1.5);
            let tcp_acc_rate = 1.0 + self.next_f64() * 2.0 + Self::burst(phase, 31.0, 6.0, 1.0);
            let wfp5157_rate =
                if self.next_f64() < 0.25 { 1.0 } else { 0.0 } + Self::burst(phase, 47.0, 4.0, 1.2);
            let proc_rate: f64 = if self.next_f64() < 0.15 { 2.0 } else { 0.0 };

            let per_kind = [
                (EventKind::Udp, udp_rate.round() as u32),
                (EventKind::TcpConnect, tcp_conn_rate.round() as u32),
                (EventKind::Wfp5156, wfp5156_rate.round() as u32),
                (EventKind::Dns, dns_rate.round() as u32),
                (EventKind::TcpAccept, tcp_acc_rate.round() as u32),
                (EventKind::Wfp5157, wfp5157_rate.round() as u32),
                (EventKind::ProcessStart, proc_rate.round() as u32),
            ];

            for (kind, total) in per_kind {
                self.record_distributed(kind, sec, total);
            }

            if sec % 60 == 47 {
                self.tracker.record_lost_at(sec, 12);
            }
        }

        fn record_distributed(&mut self, kind: EventKind, sec: u64, total: u32) {
            if total == 0 {
                return;
            }
            let base = total / 10;
            let rem = (total % 10) as usize;
            let mut buckets = [base; 10];
            for i in 0..rem {
                buckets[(i * 3) % 10] += 1;
            }

            let swing = ((total as f64) * (0.015 + self.next_f64() * 0.02)).round() as u32;
            let swing = swing.max(if total >= 6 { 1 } else { 0 });
            for pair in 0..5 {
                let donor = pair * 2;
                let receiver = pair * 2 + 1;
                let move_n = swing.min(buckets[donor]);
                buckets[donor] -= move_n;
                buckets[receiver] += move_n;
            }

            let sec_ms = sec * 1000;
            for (sub, &count) in buckets.iter().enumerate() {
                let t_ms = sec_ms + (sub as u64) * 100 + 25;
                for _ in 0..count {
                    self.tracker.record_at(kind, t_ms);
                }
            }
        }
    }
}

// ============================================================================
// 2. Thin layout wrapper delegating to `netwatch::ui::shapes` & `ui::layout::events`
// ============================================================================

pub mod layout {
    use netwatch::stats::{EventKind, EventRateSnapshot};
    pub use netwatch::ui::layout::events::{ChartMark, EventsData, SERIES_SPECS};
    use netwatch::ui::layout::events::layout_events;
    pub use netwatch::ui::shapes::{
        Brush, Point, Shape, Stroke, all_shapes_finite, catmull_rom_to_beziers,
    };

    /// Bangun daftar `Shape` untuk jendela prototipe memakai modul layout portabel di library.
    pub fn build_eps_chart_shapes(
        snapshot: &EventRateSnapshot,
        marks: &[ChartMark],
        width: f32,
        height: f32,
    ) -> Vec<Shape> {
        let mut data = EventsData::from_snapshot(snapshot, marks.to_vec());
        data.title = Some("EVENTS PER SECOND".to_string());
        data.status_text = Some("Window: 60 s   ·   Direct2D glow prototype".to_string());
        layout_events(&data, (width.max(360.0), height.max(140.0)), None).shapes
    }

    /// Self-check deterministik untuk memverifikasi layout murni (dipanggil dari `--bench` & unit test).
    pub fn self_check() {
        let pts = [
            Point::new(0.0, 100.0),
            Point::new(10.0, 80.0),
            Point::new(20.0, 90.0),
            Point::new(30.0, 60.0),
        ];
        let (start, segs) = catmull_rom_to_beziers(&pts, 0.0, 200.0).expect("valid curve");
        assert_eq!(start, pts[0]);
        assert_eq!(segs.len(), pts.len() - 1);
        for (seg, expected_end) in segs.iter().zip(pts.iter().skip(1)) {
            assert_eq!(seg.end, *expected_end);
        }

        let feed = super::synthetic::SyntheticFeed::new();
        let snap = feed.snapshot();
        let marks = feed.marks(&snap);
        let shapes = build_eps_chart_shapes(&snap, &marks, 900.0, 260.0);
        assert!(all_shapes_finite(&shapes));

        let curve_count = shapes
            .iter()
            .filter(|s| matches!(s, Shape::Path { .. }))
            .count();
        let expected_fibers: usize = SERIES_SPECS.iter().map(|s| s.bundle_procs * 4).sum();
        assert_eq!(
            curve_count,
            expected_fibers + EventKind::COUNT,
            "jumlah kurva harus = serat bundle ({expected_fibers}) + 7 garis rata-rata"
        );

        let halo_count = shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Path {
                        stroke: Some(Stroke {
                            glow_halo: true,
                            ..
                        }),
                        ..
                    }
                )
            })
            .count();
        assert_eq!(halo_count, 3, "hanya 3 tipe Versi B yang memakai glow halo");

        let red_band_count = shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Rect {
                        fill: Some(Brush::Solid(c)),
                        ..
                    } if c.r > 0.9 && c.g < 0.4 && c.a < 0.3
                )
            })
            .count();
        assert_eq!(red_band_count, 1, "harus ada 1 pita merah untuk detik events lost");
    }
}

#[cfg(test)]
mod tests {
    use super::layout;

    #[test]
    fn layout_catmull_rom_and_version_b_counts() {
        layout::self_check();
    }

    #[test]
    fn layout_handles_small_window_without_panic() {
        let feed = super::synthetic::SyntheticFeed::new();
        let snap = feed.snapshot();
        let marks = feed.marks(&snap);
        let shapes = layout::build_eps_chart_shapes(&snap, &marks, 200.0, 90.0);
        assert!(!shapes.is_empty());
    }
}

// ============================================================================
// 3. Win32 window state, creation, and window procedure (using ui::d2d)
// ============================================================================

struct AppState {
    feed: synthetic::SyntheticFeed,
    /// `None` saat jendela tersembunyi/minimized agar seluruh objek Direct2D & DirectWrite dilepas.
    renderer: Option<D2dRenderer>,
    dpi: f32,
    frames_drawn: u64,
    additive_active: bool,
    interactive: bool,
    force_software: bool,
}

impl AppState {
    fn new(interactive: bool, force_software: bool) -> Self {
        Self {
            feed: synthetic::SyntheticFeed::new(),
            renderer: None,
            dpi: 96.0,
            frames_drawn: 0,
            additive_active: false,
            interactive,
            force_software,
        }
    }

    /// Lepas seluruh objek Direct2D & DirectWrite saat jendela disembunyikan/minimized.
    fn release_all_resources(&mut self) {
        self.renderer = None;
    }

    /// Pastikan `D2dRenderer` siap dan terhubung ke `hwnd`, lalu gambar satu frame.
    fn paint(&mut self, hwnd: HWND) -> Result<()> {
        if self.renderer.is_none() {
            let mut r = D2dRenderer::new_with_software(self.force_software)?;
            r.set_clear_color(BG_COLOR);
            r.set_dpi(self.dpi);
            r.attach(hwnd)?;
            self.additive_active = r.additive_supported();
            self.renderer = Some(r);
        }

        let renderer = self.renderer.as_mut().expect("renderer present");
        if !renderer.is_attached() {
            renderer.set_dpi(self.dpi);
            renderer.attach(hwnd)?;
            self.additive_active = renderer.additive_supported();
        }

        let (width, height) = renderer
            .target_size_dip()
            .unwrap_or((DEFAULT_WIDTH_DIP, DEFAULT_HEIGHT_DIP));

        let snap = self.feed.snapshot();
        let marks = self.feed.marks(&snap);
        let shapes = layout::build_eps_chart_shapes(&snap, &marks, width, height);

        renderer.draw(&shapes)?;
        self.frames_drawn += 1;
        Ok(())
    }
}

/// Membuat jendela Win32 polos (900x260 DIP, dark title bar, DPI-aware).
/// Jendela dibuat dalam keadaan tersembunyi dulu agar `--bench` bisa mengukur baseline RAM (a).
fn create_window(state: &mut AppState) -> Result<HWND> {
    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(None)?.into();
        let class_name = w!("NetWatchD2DProtoWindow");

        let wc = WNDCLASSW {
            lpfnWndProc: Some(wnd_proc),
            hInstance: hinstance,
            hCursor: LoadCursorW(None, IDC_ARROW)?,
            lpszClassName: class_name,
            ..Default::default()
        };
        RegisterClassW(&wc);

        let mut rect = RECT {
            left: 0,
            top: 0,
            right: DEFAULT_WIDTH_DIP as i32,
            bottom: DEFAULT_HEIGHT_DIP as i32,
        };
        let style = WS_OVERLAPPEDWINDOW;
        let ex_style = WINDOW_EX_STYLE(0);
        let _ = AdjustWindowRectExForDpi(&mut rect, style, false, ex_style, 96);

        let hwnd = CreateWindowExW(
            ex_style,
            class_name,
            w!("NetWatch R2 — Direct2D Glow Bundles (via ui::d2d)"),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            None,
            Some(HMENU::default()),
            Some(hinstance),
            Some((state as *mut AppState).cast::<c_void>()),
        )?;

        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            size_of::<i32>() as u32,
        );

        let dpi = GetDpiForWindow(hwnd);
        let dpi_f = if dpi > 0 { dpi as f32 } else { 96.0 };
        state.dpi = dpi_f;
        if dpi != 96 && dpi > 0 {
            let mut scaled = RECT {
                left: 0,
                top: 0,
                right: (DEFAULT_WIDTH_DIP * dpi_f / 96.0).round() as i32,
                bottom: (DEFAULT_HEIGHT_DIP * dpi_f / 96.0).round() as i32,
            };
            let _ = AdjustWindowRectExForDpi(&mut scaled, style, false, ex_style, dpi);
            let _ = SetWindowPos(
                hwnd,
                None,
                80,
                80,
                scaled.right - scaled.left,
                scaled.bottom - scaled.top,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }

        Ok(hwnd)
    }
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_CREATE {
        let cs = unsafe { &*(lparam.0 as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        }
        return LRESULT(0);
    }

    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState };
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let state = unsafe { &mut *ptr };

    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            unsafe {
                let _ = BeginPaint(hwnd, &mut ps);
            }
            if let Err(err) = state.paint(hwnd) {
                eprintln!("paint error: {err:#}");
            }
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_SIZE => {
            if wparam.0 as u32 == SIZE_MINIMIZED {
                state.release_all_resources();
            } else {
                let width = (lparam.0 & 0xFFFF) as u32;
                let height = ((lparam.0 >> 16) & 0xFFFF) as u32;
                if width > 0 && height > 0 {
                    if let Some(renderer) = &mut state.renderer {
                        let _ = renderer.resize(width, height);
                    }
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_SHOWWINDOW => {
            if wparam.0 == 0 {
                state.release_all_resources();
            } else {
                unsafe {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
            }
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = (wparam.0 & 0xFFFF) as f32;
            if new_dpi > 0.0 {
                state.dpi = new_dpi;
                if let Some(renderer) = &mut state.renderer {
                    renderer.set_dpi(new_dpi);
                }
            }
            let suggested = unsafe { &*(lparam.0 as *const RECT) };
            unsafe {
                let _ = SetWindowPos(
                    hwnd,
                    None,
                    suggested.left,
                    suggested.top,
                    suggested.right - suggested.left,
                    suggested.bottom - suggested.top,
                    SWP_NOZORDER | SWP_NOACTIVATE,
                );
                let _ = InvalidateRect(Some(hwnd), None, false);
            }
            LRESULT(0)
        }
        WM_TIMER => {
            if wparam.0 == IDT_TICK_1S {
                state.feed.advance_one_second();
                if state.renderer.is_some() {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            state.release_all_resources();
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            state.release_all_resources();
            if state.interactive {
                unsafe {
                    PostQuitMessage(0);
                }
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

// ============================================================================
// 4. Offscreen PNG rendering via `netwatch::ui::d2d` (`--png <path>`)
// ============================================================================

fn render_to_png(path: &Path, force_software: bool) -> Result<()> {
    let width = DEFAULT_WIDTH_DIP as u32;
    let height = DEFAULT_HEIGHT_DIP as u32;

    let feed = synthetic::SyntheticFeed::new();
    let snap = feed.snapshot();
    let marks = feed.marks(&snap);
    let shapes = layout::build_eps_chart_shapes(&snap, &marks, width as f32, height as f32);

    let mut renderer = D2dRenderer::new_with_software(force_software)?;
    renderer.set_clear_color(BG_COLOR);
    let additive = renderer.render_to_png(&shapes, (width, height), 96.0, path)?;

    println!(
        "Saved PNG: {} ({}x{}, additive_blend={})",
        path.display(),
        width,
        height,
        additive
    );
    Ok(())
}

// ============================================================================
// 5. Benchmark mode (`--bench`): RAM & CPU measurement
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct MemSample {
    private_bytes: usize,
    working_set: usize,
}

fn read_memory() -> Result<MemSample> {
    let mut pmc = PROCESS_MEMORY_COUNTERS_EX::default();
    pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
        .context("GetProcessMemoryInfo failed")?;
    }
    Ok(MemSample {
        private_bytes: pmc.PrivateUsage,
        working_set: pmc.WorkingSetSize,
    })
}

fn fmt_mb(bytes: usize) -> String {
    format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
}

fn filetime_to_100ns(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

#[derive(Debug, Clone, Copy)]
struct CpuTimes {
    kernel_100ns: u64,
    user_100ns: u64,
}

fn read_cpu_times() -> Result<CpuTimes> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
        .context("GetProcessTimes failed")?;
    }
    Ok(CpuTimes {
        kernel_100ns: filetime_to_100ns(kernel),
        user_100ns: filetime_to_100ns(user),
    })
}

fn pump_pending_messages() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn draw_n_frames(state: &mut AppState, hwnd: HWND, count: usize) -> Result<()> {
    for i in 0..count {
        if i % 10 == 0 {
            state.feed.advance_one_second();
        }
        state.paint(hwnd)?;
        pump_pending_messages();
    }
    Ok(())
}

fn measure_cpu_window(
    state: &mut AppState,
    hwnd: HWND,
    fps: u32,
    duration: Duration,
) -> Result<(usize, Duration, f64, f64, f64)> {
    let interval = Duration::from_secs_f64(1.0 / fps as f64);
    let start_cpu = read_cpu_times()?;
    let start_wall = Instant::now();
    let end_wall = start_wall + duration;
    let mut next_frame = start_wall;
    let mut frames = 0usize;

    loop {
        let now = Instant::now();
        if now >= end_wall {
            break;
        }
        if now >= next_frame {
            state.feed.advance_one_second();
            state.paint(hwnd)?;
            frames += 1;
            next_frame += interval;
            if next_frame < now {
                next_frame = now + interval;
            }
        }
        pump_pending_messages();

        let now2 = Instant::now();
        if now2 >= end_wall {
            break;
        }
        let sleep_until = next_frame.min(end_wall);
        if sleep_until > now2 {
            let wait_ms = sleep_until
                .saturating_duration_since(now2)
                .as_millis()
                .min(u32::MAX as u128) as u32;
            if wait_ms > 0 {
                unsafe {
                    let _ = MsgWaitForMultipleObjects(None, false, wait_ms, QS_ALLINPUT);
                }
            }
        }
    }

    let elapsed = start_wall.elapsed();
    let end_cpu = read_cpu_times()?;
    let user_ms = (end_cpu.user_100ns.saturating_sub(start_cpu.user_100ns)) as f64 / 10_000.0;
    let kernel_ms =
        (end_cpu.kernel_100ns.saturating_sub(start_cpu.kernel_100ns)) as f64 / 10_000.0;
    let total_cpu_s = (user_ms + kernel_ms) / 1000.0;
    let cpu_pct = (total_cpu_s / elapsed.as_secs_f64()) * 100.0;

    Ok((frames, elapsed, user_ms, kernel_ms, cpu_pct))
}

fn run_benchmark(force_software: bool) -> Result<()> {
    layout::self_check();
    let mode_label = if force_software {
        "SOFTWARE (D2D1_RENDER_TARGET_TYPE_SOFTWARE / WARP)"
    } else {
        "DEFAULT (hardware GPU if available)"
    };
    println!("=== NetWatch R2 Direct2D Backend Benchmark (via ui::d2d) ===");
    println!("Render target type: {mode_label}");
    println!("Layout self-check: PASS");

    let mut state = Box::new(AppState::new(false, force_software));
    let hwnd = create_window(&mut state)?;
    pump_pending_messages();

    // (a) Sebelum membuat objek Direct2D / DirectWrite apa pun.
    assert!(state.renderer.is_none());
    let mem_a = read_memory()?;

    // (b) Tampilkan jendela dan gambar 120 frame.
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }
    pump_pending_messages();
    draw_n_frames(&mut state, hwnd, 120)?;
    let mem_b = read_memory()?;
    let additive_ok = state.additive_active;

    // (c) Sembunyikan jendela -> WM_SHOWWINDOW melepas SEMUA objek D2D/DWrite.
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
    pump_pending_messages();
    assert!(
        state.renderer.is_none(),
        "D2D/DWrite objects must all be released when hidden"
    );
    std::thread::sleep(Duration::from_millis(150));
    pump_pending_messages();
    let mem_c = read_memory()?;

    // (d) 20 siklus show/hide, tiap siklus gambar 30 frame, berakhir tersembunyi.
    let mut cycle_samples = Vec::new();
    for cycle in 1..=20 {
        unsafe {
            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        }
        pump_pending_messages();
        draw_n_frames(&mut state, hwnd, 30)?;
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        pump_pending_messages();
        assert!(state.renderer.is_none());
        if cycle % 5 == 0 {
            let m = read_memory()?;
            cycle_samples.push((cycle, m));
        }
    }
    std::thread::sleep(Duration::from_millis(150));
    pump_pending_messages();
    let mem_d = read_memory()?;

    println!();
    println!("Additive blend (D2D1_PRIMITIVE_BLEND_ADD): {additive_ok}");
    println!("Total frames drawn in RAM phase: {}", state.frames_drawn);
    println!();
    println!(
        "{:<48} | {:>12} | {:>12}",
        "State", "Private Bytes", "Working Set"
    );
    println!("{}", "-".repeat(78));
    for (label, m) in [
        ("(a) Before creating any D2D object", mem_a),
        ("(b) Window shown + 120 frames drawn", mem_b),
        ("(c) After hide + release all D2D/DWrite", mem_c),
        ("(d) After 20 show/hide cycles (30f each), hidden", mem_d),
    ] {
        println!(
            "{:<48} | {:>12} | {:>12}",
            label,
            fmt_mb(m.private_bytes),
            fmt_mb(m.working_set)
        );
    }
    println!();
    println!("Show/hide cycle progression (after hide):");
    for (cycle, m) in cycle_samples {
        println!(
            "  cycle {:>2}: private {:>8}, working set {:>8}",
            cycle,
            fmt_mb(m.private_bytes),
            fmt_mb(m.working_set)
        );
    }

    let delta_d_c = mem_d.private_bytes as isize - mem_c.private_bytes as isize;
    println!(
        "Delta private bytes (d - c): {:+.2} MB",
        delta_d_c as f64 / (1024.0 * 1024.0)
    );

    // --- Benchmark CPU saat jendela tampil ---
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
    }
    pump_pending_messages();
    state.paint(hwnd)?;
    pump_pending_messages();

    println!();
    println!("Measuring CPU (10 s @ 1 redraw/sec)...");
    let (f1, wall1, u1, k1, pct1) =
        measure_cpu_window(&mut state, hwnd, 1, Duration::from_secs(10))?;

    println!("Measuring CPU (10 s @ 30 redraws/sec)...");
    let (f30, wall30, u30, k30, pct30) =
        measure_cpu_window(&mut state, hwnd, 30, Duration::from_secs(10))?;

    println!();
    println!(
        "{:<24} | {:>6} | {:>7} | {:>9} | {:>9} | {:>9} | {:>7}",
        "Animation rate", "Frames", "Wall", "User ms", "Kernel ms", "Total ms", "CPU %"
    );
    println!("{}", "-".repeat(86));
    println!(
        "{:<24} | {:>6} | {:>6.2}s | {:>9.1} | {:>9.1} | {:>9.1} | {:>6.2}%",
        "1 redraw/sec (10 s)",
        f1,
        wall1.as_secs_f64(),
        u1,
        k1,
        u1 + k1,
        pct1
    );
    println!(
        "{:<24} | {:>6} | {:>6.2}s | {:>9.1} | {:>9.1} | {:>9.1} | {:>6.2}%",
        "30 redraws/sec (10 s)",
        f30,
        wall30.as_secs_f64(),
        u30,
        k30,
        u30 + k30,
        pct30
    );

    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
    pump_pending_messages();
    state.release_all_resources();
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    pump_pending_messages();

    Ok(())
}

// ============================================================================
// 6. Interactive mode + CLI entrypoint
// ============================================================================

fn run_interactive(force_software: bool) -> Result<()> {
    let mut state = Box::new(AppState::new(true, force_software));
    let hwnd = create_window(&mut state)?;

    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        SetTimer(Some(hwnd), IDT_TICK_1S, 1000, None);
    }

    unsafe {
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).into() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let _ = KillTimer(Some(hwnd), IDT_TICK_1S);
    }

    Ok(())
}

struct ComGuard;
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

fn main() -> Result<()> {
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        if hr.is_err() {
            return Err(anyhow!("CoInitializeEx failed: {hr:?}"));
        }
    }
    let _com = ComGuard;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let force_software = args.iter().any(|a| a == "--software");
    let filtered: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|&a| a != "--software")
        .collect();
    match filtered.as_slice() {
        ["--bench"] => run_benchmark(force_software),
        ["--png", out] => render_to_png(Path::new(out), force_software),
        [] => run_interactive(force_software),
        _ => {
            eprintln!("Usage:");
            eprintln!("  d2d_proto [--software]            (interactive window)");
            eprintln!("  d2d_proto --bench [--software]    (RAM & CPU benchmark)");
            eprintln!("  d2d_proto --png <path>            (render offscreen PNG)");
            std::process::exit(2);
        }
    }
}
