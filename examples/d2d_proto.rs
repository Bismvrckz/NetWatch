//! NetWatch R1 — Direct2D "events/sec glow bundles" prototype + RAM/CPU benchmark.
//!
//! Tujuan prototipe ini: membuktikan bahwa menggambar grafik "events/sec glow bundles"
//! (seperti di `design/mockup/index.html`) memakai Direct2D + DirectWrite tetap hemat RAM,
//! dan yang paling penting: saat jendela disembunyikan/diminimize, SEMUA objek Direct2D
//! dan DirectWrite dilepas agar RAM kembali rendah (seperti saat NetWatch diam di tray).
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
//!
//! Struktur file ini sengaja dipisah per tanggung jawab supaya mudah dibaca:
//!   1. `synthetic` — penghasil data sintetis 60 detik memakai `netwatch::stats::EventRateTracker`.
//!   2. `layout`    — matematika murni (data -> `Vec<Shape>`), TANPA tipe Win32/Direct2D;
//!                    siap dipindah ke `src/ui/shapes.rs` di task R3.
//!   3. Resource Direct2D/DirectWrite:
//!        - `create_device_independent_resources` (Factory D2D, Factory DirectWrite, font, stroke style)
//!        - `create_device_resources` (HwndRenderTarget, DeviceContext, brush)
//!        - `release_device_resources` (dipanggil saat `D2DERR_RECREATE_TARGET` / GPU reset)
//!        - `release_all_resources` (dipanggil saat window disembunyikan/minimized)
//!   4. `draw_shapes` — menggambar daftar `Shape` ke `ID2D1RenderTarget` apa pun (HWND maupun WIC).
//!   5. `create_window` + `wnd_proc` — jendela Win32 DPI-aware (per-monitor v2).
//!   6. `render_to_png` (WIC offscreen) dan `run_benchmark` (`--bench`).

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use windows::core::{w, Interface, HSTRING, PCWSTR};
use windows::Foundation::Numerics::{Matrix3x2, Vector2};
use windows::Win32::Foundation::{
    D2DERR_RECREATE_TARGET, FILETIME, GENERIC_WRITE, HINSTANCE, HWND, LPARAM, LRESULT, RECT,
    WPARAM,
};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_BEZIER_SEGMENT, D2D1_COLOR_F,
    D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_OPEN, D2D1_GRADIENT_STOP, D2D1_PIXEL_FORMAT,
    D2D_RECT_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1DeviceContext, ID2D1Factory, ID2D1HwndRenderTarget,
    ID2D1RadialGradientBrush, ID2D1RenderTarget, ID2D1SolidColorBrush, ID2D1StrokeStyle,
    D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_ROUND,
    D2D1_DASH_STYLE_CUSTOM, D2D1_DASH_STYLE_SOLID, D2D1_DRAW_TEXT_OPTIONS_NONE, D2D1_ELLIPSE,
    D2D1_EXTEND_MODE_CLAMP, D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_FEATURE_LEVEL_DEFAULT,
    D2D1_GAMMA_2_2, D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_LINE_JOIN_ROUND,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_PRIMITIVE_BLEND_ADD, D2D1_PRIMITIVE_BLEND_SOURCE_OVER,
    D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES, D2D1_RENDER_TARGET_PROPERTIES,
    D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_TYPE_SOFTWARE,
    D2D1_RENDER_TARGET_USAGE_NONE, D2D1_STROKE_STYLE_PROPERTIES,
    D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE,
};
use windows::Win32::Graphics::DirectWrite::{
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, DWRITE_FACTORY_TYPE_SHARED,
    DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_WEIGHT_NORMAL,
    DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING,
};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT};
use windows::Win32::Graphics::Imaging::{
    CLSID_WICImagingFactory, GUID_ContainerFormatPng, GUID_WICPixelFormat32bppPBGRA,
    IWICBitmapFrameEncode, IWICImagingFactory, WICBitmapCacheOnLoad, WICBitmapEncoderNoCache,
};
use windows::Win32::System::Com::StructuredStorage::IPropertyBag2;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows::Win32::UI::HiDpi::{
    AdjustWindowRectExForDpi, GetDpiForWindow, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetMessageW, GetWindowLongPtrW, KillTimer, LoadCursorW, MsgWaitForMultipleObjects,
    PeekMessageW, PostQuitMessage, RegisterClassW, SetTimer, SetWindowLongPtrW, SetWindowPos,
    ShowWindow, TranslateMessage, CREATESTRUCTW, CW_USEDEFAULT, GWLP_USERDATA, HMENU, IDC_ARROW,
    MSG, PM_REMOVE, QS_ALLINPUT, SIZE_MINIMIZED, SWP_NOACTIVATE, SWP_NOZORDER, SW_HIDE, SW_SHOW,
    SW_SHOWNOACTIVATE, WINDOW_EX_STYLE, WM_CLOSE, WM_CREATE, WM_DESTROY, WM_DPICHANGED,
    WM_ERASEBKGND, WM_PAINT, WM_SHOWWINDOW, WM_SIZE, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

const DEFAULT_WIDTH_DIP: f32 = 900.0;
const DEFAULT_HEIGHT_DIP: f32 = 260.0;
const BG_COLOR: [f32; 4] = [11.0 / 255.0, 17.0 / 255.0, 24.0 / 255.0, 1.0]; // #0b1118
const IDT_TICK_1S: usize = 1;

// ============================================================================
// 1. Synthetic data generator (memakai netwatch::stats::EventRateTracker)
// ============================================================================

mod synthetic {
    use super::layout::{ChartMark, Color};
    use netwatch::stats::{EventKind, EventRateSnapshot, EventRateTracker};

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
                // Mulai di detik 59 sehingga window awal [0..=59] terisi penuh 60 detik.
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

            // Penanda burst periodik tiap 60 detik (detik 18 dan 40 pada frame pertama, sama seperti mockup).
            for offset_in_cycle in [(18u64, "firefox.exe · burst", Color::rgb8(127, 211, 255)), (40u64, "node.exe · 40 conns", Color::rgb8(255, 181, 71))] {
                let (phase, label, color) = offset_in_cycle;
                // Cari kelipatan 60 + phase yang jatuh di dalam [start_sec..=current_sec].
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

            // Penanda merah otomatis dari `snapshot.lost_per_sec` (prioritas nomor 1 README:
            // kalau ada event yang hilang, NetWatch WAJIB menampilkannya secara jelas).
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
            // Pola berulang halus tiap 60 detik agar animasi selalu punya burst yang menarik.
            let phase = (sec % 60) as f64;

            let udp_rate =
                12.0 + self.next_f64() * 5.0 + Self::burst(phase, 40.0, 34.0, 3.0);
            let tcp_conn_rate = 6.0
                + self.next_f64() * 4.0
                + Self::burst(phase, 18.0, 22.0, 2.0)
                + Self::burst(phase, 47.0, 10.0, 1.5);
            let wfp5156_rate = 9.0
                + self.next_f64() * 4.0
                + Self::burst(phase, 18.0, 14.0, 2.0)
                + Self::burst(phase, 40.0, 12.0, 3.0);
            let dns_rate =
                3.0 + self.next_f64() * 3.0 + Self::burst(phase, 18.0, 12.0, 1.5);
            let tcp_acc_rate =
                1.0 + self.next_f64() * 2.0 + Self::burst(phase, 31.0, 6.0, 1.0);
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

            // Satu burst events lost di detik 47 (sama seperti mockup: 12 events lost).
            if sec % 60 == 47 {
                self.tracker.record_lost_at(sec, 12);
            }
        }

        /// Sebar `total` event ke 10 bucket 100 ms dalam detik `sec` dengan variasi realistis.
        /// Kenapa tidak seragam? Karena di grafik glow bundles, ketebalan bundle mencerminkan
        /// rentang min..max antar bucket 100 ms (seberapa "bursty" trafik dalam 1 detik).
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

            // Pindahkan sebagian kecil event dari bucket genap ke ganjil agar ada spread min..max
            // yang proporsional (~20–35% dari avg), mirip karakter trafik jaringan nyata & mockup.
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
// 2. Pure layout module (NO Direct2D / Win32 types — siap pindah ke src/ui/shapes.rs)
// ============================================================================

pub mod layout {
    use netwatch::stats::{EventKind, EventRateSnapshot};

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Point {
        pub x: f32,
        pub y: f32,
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct Color {
        pub r: f32,
        pub g: f32,
        pub b: f32,
        pub a: f32,
    }

    impl Color {
        pub const fn rgba8(r: u8, g: u8, b: u8, a: f32) -> Self {
            Self {
                r: r as f32 / 255.0,
                g: g as f32 / 255.0,
                b: b as f32 / 255.0,
                a,
            }
        }

        pub const fn rgb8(r: u8, g: u8, b: u8) -> Self {
            Self::rgba8(r, g, b, 1.0)
        }

        pub const fn with_alpha(self, a: f32) -> Self {
            Self { a, ..self }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct CubicSegment {
        pub c1: Point,
        pub c2: Point,
        pub end: Point,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BlendMode {
        Normal,
        /// Additive blending (`D2D1_PRIMITIVE_BLEND_ADD` / HTML5 Canvas `lighter`).
        /// Garis-garis tipis yang bertumpuk akan saling menjumlahkan kecerahan -> efek glow.
        Additive,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DashKind {
        Solid,
        Grid, // [4, 6]
        Mark, // [2, 3]
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TextAlign {
        Left,
        Center,
        Right,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FontStyle {
        Title,
        Axis,
        Label,
        Status,
    }

    /// Penanda kejadian khusus di bagian atas grafik (burst proses atau events lost).
    #[derive(Debug, Clone)]
    pub struct ChartMark {
        pub sec_index: usize,
        pub label: String,
        pub color: Color,
    }

    /// Konfigurasi visual per jenis event (Versi B: hanya 3 tipe tersibuk yang jadi glow bundle).
    #[derive(Debug, Clone, Copy)]
    pub struct SeriesSpec {
        pub kind: EventKind,
        pub name: &'static str,
        pub rgb: (u8, u8, u8),
        /// Jumlah "proses/lajur" untuk bundle; `0` = satu garis tipis saja.
        pub bundle_procs: usize,
    }

    /// Urutan legend & warna mengikuti `design/mockup/index.html` + tambahan `WFP 5157`.
    pub const SERIES_SPECS: [SeriesSpec; EventKind::COUNT] = [
        SeriesSpec {
            kind: EventKind::Udp,
            name: "UDP send/recv",
            rgb: (92, 200, 255),
            bundle_procs: 6,
        },
        SeriesSpec {
            kind: EventKind::TcpConnect,
            name: "TCP connect",
            rgb: (127, 211, 255),
            bundle_procs: 5,
        },
        SeriesSpec {
            kind: EventKind::Wfp5156,
            name: "WFP 5156",
            rgb: (61, 155, 224),
            bundle_procs: 4,
        },
        SeriesSpec {
            kind: EventKind::Dns,
            name: "DNS query",
            rgb: (169, 227, 255),
            bundle_procs: 0,
        },
        SeriesSpec {
            kind: EventKind::TcpAccept,
            name: "TCP accept",
            rgb: (47, 127, 214),
            bundle_procs: 0,
        },
        SeriesSpec {
            kind: EventKind::Wfp5157,
            name: "WFP 5157",
            rgb: (88, 146, 202),
            bundle_procs: 0,
        },
        SeriesSpec {
            kind: EventKind::ProcessStart,
            name: "Process start",
            rgb: (111, 182, 232),
            bundle_procs: 0,
        },
    ];

    /// Daftar bentuk independen-platform yang nanti dipakai ulang oleh `src/ui/shapes.rs` (R3).
    #[derive(Debug, Clone, PartialEq)]
    pub enum Shape {
        Line {
            from: Point,
            to: Point,
            color: Color,
            width: f32,
            dash: DashKind,
            blend: BlendMode,
        },
        Rect {
            x: f32,
            y: f32,
            w: f32,
            h: f32,
            fill: Option<Color>,
            stroke: Option<(Color, f32)>,
            blend: BlendMode,
        },
        Curve {
            start: Point,
            segments: Vec<CubicSegment>,
            color: Color,
            width: f32,
            /// Jika true, backend menggambar lapisan halo lembut sebelum garis utamanya.
            glow_halo: bool,
            blend: BlendMode,
        },
        RadialGlow {
            center: Point,
            radius: f32,
            inner: Color,
            outer: Color,
            blend: BlendMode,
        },
        Text {
            x: f32,
            y: f32,
            w: f32,
            h: f32,
            text: String,
            color: Color,
            align: TextAlign,
            font: FontStyle,
        },
    }

    /// Konversi daftar titik (x, y) menjadi kurva halus Catmull-Rom -> Cubic Bezier.
    /// Rumus persis mengikuti fungsi `curve(pts)` di `design/mockup/index.html` baris 400–402:
    ///   c1 = p1 + (p - p0) / 6
    ///   c2 = p  - (p2 - p1) / 6
    pub fn catmull_rom_to_beziers(
        pts: &[Point],
        y_min: f32,
        y_max: f32,
    ) -> Option<(Point, Vec<CubicSegment>)> {
        if pts.len() < 2 {
            return None;
        }
        let mut segments = Vec::with_capacity(pts.len() - 1);
        for i in 1..pts.len() {
            let p0 = if i >= 2 { pts[i - 2] } else { pts[i - 1] };
            let p1 = pts[i - 1];
            let p = pts[i];
            let p2 = if i + 1 < pts.len() { pts[i + 1] } else { p };

            let c1 = Point {
                x: p1.x + (p.x - p0.x) / 6.0,
                y: (p1.y + (p.y - p0.y) / 6.0).clamp(y_min, y_max),
            };
            let c2 = Point {
                x: p.x - (p2.x - p1.x) / 6.0,
                y: (p.y - (p2.y - p1.y) / 6.0).clamp(y_min, y_max),
            };
            segments.push(CubicSegment { c1, c2, end: p });
        }
        Some((pts[0], segments))
    }

    /// Fungsi layout utama (matematika murni): ubah `EventRateSnapshot` + ukuran kanvas (DIP)
    /// menjadi daftar `Shape` yang siap digambar oleh backend Direct2D (atau backend OS lain).
    pub fn build_eps_chart_shapes(
        snapshot: &EventRateSnapshot,
        marks: &[ChartMark],
        width: f32,
        height: f32,
    ) -> Vec<Shape> {
        let w = width.max(360.0);
        let h = height.max(140.0);

        // Margin responsif agar tampilan tetap proporsional di 900x260 maupun setelah di-resize.
        let pad_x = 20.0;
        let header_h = 26.0;
        let legend_w = 178.0_f32.min(w * 0.28);

        let x0 = pad_x + 28.0; // ruang angka sumbu Y di kiri
        let x1 = (w - pad_x - legend_w - 14.0).max(x0 + 160.0);
        let y0 = header_h + 36.0; // ruang tag burst di atas grafik
        let y1 = (h - 24.0).max(y0 + 60.0);

        // Skala maksimum sumbu Y: default 60/s (seperti mockup), naik otomatis kalau ada lonjakan.
        let peak_observed = SERIES_SPECS
            .iter()
            .filter_map(|spec| snapshot.by_kind.get(&spec.kind))
            .flat_map(|rows| rows.iter())
            .map(|r| r.avg_per_sec as f32)
            .fold(0.0_f32, f32::max);
        let max_rate = if peak_observed <= 60.0 {
            60.0
        } else {
            ((peak_observed / 20.0).ceil() * 20.0).max(60.0)
        };

        let ex = |sec: usize| -> f32 { x0 + (sec as f32 / 59.0) * (x1 - x0) };
        let ey = |val: f32| -> f32 {
            let clamped = val.clamp(0.0, max_rate);
            y1 - (clamped / max_rate) * (y1 - y0)
        };

        let mut shapes = Vec::with_capacity(220);

        // --- Header judul & ringkasan status (mirip panel bawah mockup) ---
        shapes.push(Shape::Text {
            x: pad_x,
            y: 12.0,
            w: 240.0,
            h: 16.0,
            text: "EVENTS PER SECOND".to_string(),
            color: Color::rgb8(138, 154, 171), // #8a9aab
            align: TextAlign::Left,
            font: FontStyle::Title,
        });

        let total_lost_60s: u32 = snapshot.lost_per_sec.iter().copied().sum();
        let right_edge = w - pad_x;
        let meta_text = "Window: 60 s   ·   Direct2D glow prototype";
        shapes.push(Shape::Text {
            x: right_edge - 255.0,
            y: 11.0,
            w: 255.0,
            h: 16.0,
            text: meta_text.to_string(),
            color: Color::rgb8(138, 154, 171),
            align: TextAlign::Right,
            font: FontStyle::Status,
        });
        let lost_text = format!("Events lost: {total_lost_60s} (60 s)");
        shapes.push(Shape::Text {
            x: right_edge - 420.0,
            y: 11.0,
            w: 155.0,
            h: 16.0,
            text: lost_text,
            color: if total_lost_60s > 0 {
                Color::rgb8(255, 102, 88)
            } else {
                Color::rgb8(138, 154, 171)
            },
            align: TextAlign::Right,
            font: FontStyle::Status,
        });

        // --- Sumbu Y + garis grid putus-putus ---
        let step = (max_rate / 3.0).round().max(20.0);
        let mut tick = 0.0;
        while tick <= max_rate + 0.01 {
            let y = ey(tick);
            shapes.push(Shape::Line {
                from: Point { x: x0, y },
                to: Point { x: x1, y },
                color: Color::rgba8(160, 190, 220, 0.09),
                width: 1.0,
                dash: DashKind::Grid,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Text {
                x: pad_x - 2.0,
                y: y - 7.0,
                w: 24.0,
                h: 14.0,
                text: format!("{}", tick as u32),
                color: Color::rgb8(138, 154, 171),
                align: TextAlign::Right,
                font: FontStyle::Axis,
            });
            tick += step;
        }

        // --- Label sumbu X (-59s, -44s, -29s, -14s, now) ---
        for &sec in &[0usize, 15, 30, 45, 59] {
            let x = ex(sec);
            let label = if sec == 59 {
                "now".to_string()
            } else {
                format!("-{}s", 59 - sec)
            };
            shapes.push(Shape::Text {
                x: x - 22.0,
                y: y1 + 5.0,
                w: 44.0,
                h: 14.0,
                text: label,
                color: Color::rgb8(138, 154, 171),
                align: TextAlign::Center,
                font: FontStyle::Axis,
            });
        }

        // --- Pita merah "events lost" ---
        for (sec, &lost_count) in snapshot.lost_per_sec.iter().enumerate() {
            if lost_count == 0 || sec >= 60 {
                continue;
            }
            let x = ex(sec);
            shapes.push(Shape::Rect {
                x: x - 6.0,
                y: y0,
                w: 12.0,
                h: y1 - y0,
                fill: Some(Color::rgba8(255, 77, 61, 0.16)),
                stroke: None,
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Line {
                from: Point { x, y: y0 },
                to: Point { x, y: y1 },
                color: Color::rgba8(255, 77, 61, 0.72),
                width: 1.0,
                dash: DashKind::Solid,
                blend: BlendMode::Normal,
            });
        }

        // --- Kurva seri: tipe garis tipis dulu, baru glow bundles di atasnya ---
        // (Urutan menggambar tidak mengubah hasil additive blend, tetapi tetap rapi kalau
        //  suatu saat fallback ke normal blend).
        let draw_order: Vec<(usize, &SeriesSpec)> = SERIES_SPECS
            .iter()
            .enumerate()
            .filter(|(_, s)| s.bundle_procs == 0)
            .chain(
                SERIES_SPECS
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| s.bundle_procs > 0),
            )
            .collect();

        for (spec_idx, spec) in draw_order {
            let Some(rows) = snapshot.by_kind.get(&spec.kind) else {
                continue;
            };
            if rows.len() < 2 {
                continue;
            }
            let (r, g, b) = spec.rgb;

            // Versi B: serat glow bundle hanya untuk UDP send/recv, TCP connect, WFP 5156.
            if spec.bundle_procs > 0 {
                let fiber_count = spec.bundle_procs * 4;
                for p in 0..fiber_count {
                    let lane = p as f32 / (fiber_count - 1) as f32 - 0.5;
                    let phase = p as f32 * 0.9 + spec_idx as f32;
                    let pts: Vec<Point> = rows
                        .iter()
                        .enumerate()
                        .map(|(s, d)| {
                            let avg = d.avg_per_sec as f32;
                            // Setengah rentang dari bucket 100 ms (min..max), dijaga agar tetap proporsional.
                            let raw_half = ((d.max_per_sec.saturating_sub(d.min_per_sec)) as f32) * 0.5;
                            let half_span = raw_half.clamp(1.0 + avg * 0.14, 2.0 + avg * 0.34);
                            let wave = (s as f32 / 4.0 + phase).sin() * 0.35;
                            let val = avg + (lane * 2.0 + wave) * half_span;
                            Point {
                                x: ex(s),
                                y: ey(val),
                            }
                        })
                        .collect();

                    if let Some((start, segments)) = catmull_rom_to_beziers(&pts, y0, y1) {
                        let alpha = 0.075 + if p % 4 == 0 { 0.06 } else { 0.0 };
                        shapes.push(Shape::Curve {
                            start,
                            segments,
                            color: Color::rgba8(r, g, b, alpha),
                            width: 0.85,
                            glow_halo: false,
                            blend: BlendMode::Additive,
                        });
                    }
                }
            }

            // Garis rata-rata utama (crisp avg line) di atas bundle / sebagai garis tunggal.
            let avg_pts: Vec<Point> = rows
                .iter()
                .enumerate()
                .map(|(s, d)| Point {
                    x: ex(s),
                    y: ey(d.avg_per_sec as f32),
                })
                .collect();

            if let Some((start, segments)) = catmull_rom_to_beziers(&avg_pts, y0, y1) {
                let is_bundle = spec.bundle_procs > 0;
                shapes.push(Shape::Curve {
                    start,
                    segments,
                    color: Color::rgba8(r, g, b, if is_bundle { 0.68 } else { 0.36 }),
                    width: if is_bundle { 1.25 } else { 0.95 },
                    glow_halo: is_bundle,
                    blend: BlendMode::Additive,
                });
            }

            // Kilau radial di puncak lonjakan (avg >= 20/s), sama seperti mockup baris 423–425.
            if let Some((peak_sec, peak_row)) = rows
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.avg_per_sec.total_cmp(&b.1.avg_per_sec))
            {
                if peak_row.avg_per_sec >= 20.0 {
                    shapes.push(Shape::RadialGlow {
                        center: Point {
                            x: ex(peak_sec),
                            y: ey(peak_row.avg_per_sec as f32),
                        },
                        radius: 24.0,
                        inner: Color::rgba8(220, 245, 255, 0.48),
                        outer: Color::rgba8(92, 200, 255, 0.0),
                        blend: BlendMode::Additive,
                    });
                }
            }
        }

        // --- Penanda burst & events lost di bagian atas (BlendMode::Normal) ---
        for (i, mark) in marks.iter().enumerate() {
            if mark.sec_index >= 60 {
                continue;
            }
            let x = ex(mark.sec_index);
            let y = header_h + 13.0 + (i % 2) as f32 * 13.0;

            // Kotak indikator berlapis (frame luar + titik dalam) seperti mockup baris 430.
            shapes.push(Shape::Rect {
                x: x - 4.0,
                y: y - 4.0,
                w: 8.0,
                h: 8.0,
                fill: None,
                stroke: Some((mark.color, 1.1)),
                blend: BlendMode::Normal,
            });
            shapes.push(Shape::Rect {
                x: x - 2.0,
                y: y - 2.0,
                w: 4.0,
                h: 4.0,
                fill: Some(mark.color),
                stroke: None,
                blend: BlendMode::Normal,
            });

            // Jika terlalu dekat batas kanan plot, taruh teks di kiri marker agar tidak nabrak legend.
            let near_right = x + 115.0 > x1;
            let (tx, align) = if near_right {
                (x - 128.0, TextAlign::Right)
            } else {
                (x + 8.0, TextAlign::Left)
            };
            shapes.push(Shape::Text {
                x: tx,
                y: y - 7.0,
                w: 120.0,
                h: 14.0,
                text: mark.label.clone(),
                color: Color::rgb8(201, 214, 226), // #c9d6e2
                align,
                font: FontStyle::Label,
            });

            // Garis putus-putus vertikal turun ke dasar grafik.
            shapes.push(Shape::Line {
                from: Point { x, y: y + 5.0 },
                to: Point { x, y: y1 },
                color: Color::rgba8(160, 190, 220, 0.22),
                width: 1.0,
                dash: DashKind::Mark,
                blend: BlendMode::Normal,
            });
        }

        // --- Legend di sisi kanan dengan nilai terkini (/s) ---
        let legend_x = x1 + 18.0;
        let value_w = 46.0;
        let name_w = (w - pad_x - legend_x - value_w).max(60.0);
        let row_step = ((y1 - y0 - 8.0) / (SERIES_SPECS.len() as f32)).clamp(16.0, 22.0);

        for (k, spec) in SERIES_SPECS.iter().enumerate() {
            let y = y0 + 2.0 + (k as f32) * row_step;
            let (r, g, b) = spec.rgb;
            let current_val = snapshot
                .by_kind
                .get(&spec.kind)
                .and_then(|rows| rows.last())
                .map(|d| d.avg_per_sec.round() as u64)
                .unwrap_or(0);

            // Indikator garis kecil warna seri (tebal + terang untuk bundle, tipis untuk non-bundle).
            shapes.push(Shape::Line {
                from: Point { x: legend_x, y: y + 7.0 },
                to: Point {
                    x: legend_x + 10.0,
                    y: y + 7.0,
                },
                color: Color::rgba8(r, g, b, if spec.bundle_procs > 0 { 0.95 } else { 0.55 }),
                width: if spec.bundle_procs > 0 { 2.2 } else { 1.1 },
                dash: DashKind::Solid,
                blend: BlendMode::Normal,
            });

            shapes.push(Shape::Text {
                x: legend_x + 15.0,
                y,
                w: name_w,
                h: 15.0,
                text: spec.name.to_string(),
                color: Color::rgba8(r, g, b, if spec.bundle_procs > 0 { 1.0 } else { 0.80 }),
                align: TextAlign::Left,
                font: FontStyle::Label,
            });

            shapes.push(Shape::Text {
                x: w - pad_x - value_w,
                y,
                w: value_w,
                h: 15.0,
                text: format!("{current_val}/s"),
                color: Color::rgb8(223, 232, 241), // #dfe8f1
                align: TextAlign::Right,
                font: FontStyle::Label,
            });
        }

        shapes
    }

    /// Self-check deterministik untuk memverifikasi layout murni (dipanggil dari `--bench` & unit test).
    pub fn self_check() {
        // 1. Cek Catmull-Rom -> Cubic Bezier menghasilkan N-1 segmen dan ujung tepat di titik input.
        let pts = [
            Point { x: 0.0, y: 100.0 },
            Point { x: 10.0, y: 80.0 },
            Point { x: 20.0, y: 90.0 },
            Point { x: 30.0, y: 60.0 },
        ];
        let (start, segs) = catmull_rom_to_beziers(&pts, 0.0, 200.0).expect("valid curve");
        assert_eq!(start, pts[0]);
        assert_eq!(segs.len(), pts.len() - 1);
        for (seg, expected_end) in segs.iter().zip(pts.iter().skip(1)) {
            assert_eq!(seg.end, *expected_end);
        }

        // 2. Cek Versi B: hanya 3 tipe (UDP=24, TCP connect=20, WFP 5156=16 -> 60 serat) +
        //    7 garis rata-rata utama = total 67 kurva; 1 detik lost menghasilkan pita merah.
        let feed = super::synthetic::SyntheticFeed::new();
        let snap = feed.snapshot();
        let marks = feed.marks(&snap);
        let shapes = build_eps_chart_shapes(&snap, &marks, 900.0, 260.0);

        let curve_count = shapes
            .iter()
            .filter(|s| matches!(s, Shape::Curve { .. }))
            .count();
        let expected_fibers: usize = SERIES_SPECS.iter().map(|s| s.bundle_procs * 4).sum();
        assert_eq!(
            curve_count,
            expected_fibers + EventKind::COUNT,
            "jumlah kurva harus = serat bundle ({expected_fibers}) + 7 garis rata-rata"
        );

        let halo_count = shapes
            .iter()
            .filter(|s| matches!(s, Shape::Curve { glow_halo: true, .. }))
            .count();
        assert_eq!(halo_count, 3, "hanya 3 tipe Versi B yang memakai glow halo");

        let red_band_count = shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Rect {
                        fill: Some(c),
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
// 3. Direct2D + DirectWrite resource lifecycle
// ============================================================================

/// Resource yang TIDAK bergantung pada GPU/HWND (Factory, DirectWrite font, StrokeStyle).
///
/// Catatan penting untuk NetWatch:
/// - Saat terjadi `D2DERR_RECREATE_TARGET` (misal GPU driver reset), kita cukup melepas
///   `DeviceResources` saja dan mempertahankan `DeviceIndependentResources`.
/// - Saat jendela **disembunyikan / minimized**, kita melepas KEDUANYA (`DeviceResources`
///   DAN `DeviceIndependentResources`) supaya RAM di tray kembali serendah mungkin.
struct DeviceIndependentResources {
    d2d_factory: ID2D1Factory,
    #[allow(dead_code)] // disimpan agar Factory DirectWrite tetap hidup selama TextFormat dipakai
    dwrite_factory: IDWriteFactory,
    fmt_title: IDWriteTextFormat,
    fmt_axis_right: IDWriteTextFormat,
    fmt_axis_center: IDWriteTextFormat,
    fmt_label_left: IDWriteTextFormat,
    fmt_label_right: IDWriteTextFormat,
    fmt_status_right: IDWriteTextFormat,
    stroke_smooth: ID2D1StrokeStyle,
    stroke_grid_dash: ID2D1StrokeStyle,
    stroke_mark_dash: ID2D1StrokeStyle,
}

/// Resource yang bergantung pada render target (HwndRenderTarget, DeviceContext, Brush).
struct DeviceResources {
    render_target: ID2D1HwndRenderTarget,
    /// Hasil `QueryInterface` ke `ID2D1DeviceContext` (Direct2D 1.1+, selalu ada di Windows 10/11).
    /// Kita membutuhkannya untuk `SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_ADD)` agar garis yang
    /// tumpang tindih menjumlahkan warna (efek additive glow seperti `lighter` di HTML Canvas).
    device_context: Option<ID2D1DeviceContext>,
    brushes: TargetBrushes,
}

/// Brush yang diikat ke satu `ID2D1RenderTarget` (bisa HWND maupun WIC offscreen).
/// Disimpan dan dipakai ulang lewat `SetColor`/`SetCenter` agar 0 alokasi COM per frame.
struct TargetBrushes {
    solid: ID2D1SolidColorBrush,
    peak_glow: ID2D1RadialGradientBrush,
}

fn create_text_format(
    dwrite: &IDWriteFactory,
    size_dip: f32,
    weight: windows::Win32::Graphics::DirectWrite::DWRITE_FONT_WEIGHT,
    align: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
    valign: windows::Win32::Graphics::DirectWrite::DWRITE_PARAGRAPH_ALIGNMENT,
) -> Result<IDWriteTextFormat> {
    unsafe {
        let fmt = dwrite
            .CreateTextFormat(
                w!("Segoe UI"),
                None,
                weight,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size_dip,
                w!("en-US"),
            )
            .context("CreateTextFormat failed")?;
        fmt.SetTextAlignment(align)?;
        fmt.SetParagraphAlignment(valign)?;
        Ok(fmt)
    }
}

/// Membuat semua resource device-independent (Direct2D Factory, DirectWrite Factory, font, stroke style).
fn create_device_independent_resources() -> Result<DeviceIndependentResources> {
    unsafe {
        let d2d_factory: ID2D1Factory =
            D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)
                .context("D2D1CreateFactory failed")?;

        let dwrite_factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
            .context("DWriteCreateFactory failed")?;

        let fmt_title = create_text_format(
            &dwrite_factory,
            10.5,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
        )?;
        let fmt_axis_right = create_text_format(
            &dwrite_factory,
            9.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_TRAILING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        )?;
        let fmt_axis_center = create_text_format(
            &dwrite_factory,
            9.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
        )?;
        let fmt_label_left = create_text_format(
            &dwrite_factory,
            10.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        )?;
        let fmt_label_right = create_text_format(
            &dwrite_factory,
            10.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_TRAILING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
        )?;
        let fmt_status_right = create_text_format(
            &dwrite_factory,
            10.5,
            DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_TEXT_ALIGNMENT_TRAILING,
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
        )?;

        // Round cap & join agar sambungan segmen Bezier terlihat halus tanpa sudut tajam.
        let smooth_props = D2D1_STROKE_STYLE_PROPERTIES {
            startCap: D2D1_CAP_STYLE_ROUND,
            endCap: D2D1_CAP_STYLE_ROUND,
            dashCap: D2D1_CAP_STYLE_ROUND,
            lineJoin: D2D1_LINE_JOIN_ROUND,
            miterLimit: 10.0,
            dashStyle: D2D1_DASH_STYLE_SOLID,
            dashOffset: 0.0,
        };
        let stroke_smooth = d2d_factory.CreateStrokeStyle(&smooth_props, None)?;

        let grid_props = D2D1_STROKE_STYLE_PROPERTIES {
            startCap: D2D1_CAP_STYLE_FLAT,
            endCap: D2D1_CAP_STYLE_FLAT,
            dashCap: D2D1_CAP_STYLE_FLAT,
            lineJoin: D2D1_LINE_JOIN_ROUND,
            miterLimit: 10.0,
            dashStyle: D2D1_DASH_STYLE_CUSTOM,
            dashOffset: 0.0,
        };
        let stroke_grid_dash = d2d_factory.CreateStrokeStyle(&grid_props, Some(&[4.0, 6.0]))?;
        let stroke_mark_dash = d2d_factory.CreateStrokeStyle(&grid_props, Some(&[2.0, 3.0]))?;

        Ok(DeviceIndependentResources {
            d2d_factory,
            dwrite_factory,
            fmt_title,
            fmt_axis_right,
            fmt_axis_center,
            fmt_label_left,
            fmt_label_right,
            fmt_status_right,
            stroke_smooth,
            stroke_grid_dash,
            stroke_mark_dash,
        })
    }
}

fn create_target_brushes(rt: &ID2D1RenderTarget) -> Result<TargetBrushes> {
    unsafe {
        let initial_color = D2D1_COLOR_F {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 1.0,
        };
        let solid = rt
            .CreateSolidColorBrush(&initial_color, None)
            .context("CreateSolidColorBrush failed")?;

        // Radial gradient brush untuk efek kilau puncak burst (>= 20/s).
        let stops = [
            D2D1_GRADIENT_STOP {
                position: 0.0,
                color: D2D1_COLOR_F {
                    r: 220.0 / 255.0,
                    g: 245.0 / 255.0,
                    b: 1.0,
                    a: 0.48,
                },
            },
            D2D1_GRADIENT_STOP {
                position: 0.45,
                color: D2D1_COLOR_F {
                    r: 92.0 / 255.0,
                    g: 200.0 / 255.0,
                    b: 1.0,
                    a: 0.16,
                },
            },
            D2D1_GRADIENT_STOP {
                position: 1.0,
                color: D2D1_COLOR_F {
                    r: 92.0 / 255.0,
                    g: 200.0 / 255.0,
                    b: 1.0,
                    a: 0.0,
                },
            },
        ];
        let stop_col = rt
            .CreateGradientStopCollection(&stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
            .context("CreateGradientStopCollection failed")?;
        let rad_props = D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES {
            center: Vector2 { x: 0.0, y: 0.0 },
            gradientOriginOffset: Vector2 { x: 0.0, y: 0.0 },
            radiusX: 24.0,
            radiusY: 24.0,
        };
        let peak_glow = rt
            .CreateRadialGradientBrush(&rad_props, None, &stop_col)
            .context("CreateRadialGradientBrush failed")?;

        Ok(TargetBrushes { solid, peak_glow })
    }
}

/// Membuat resource GPU/target untuk HWND tertentu (dipanggil saat pertama kali tampil,
/// setelah show dari keadaan hidden, atau setelah `D2DERR_RECREATE_TARGET`).
fn create_device_resources(
    indep: &DeviceIndependentResources,
    hwnd: HWND,
    dpi: f32,
    force_software: bool,
) -> Result<DeviceResources> {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc)?;
        let pixel_size = D2D_SIZE_U {
            width: (rc.right - rc.left).max(1) as u32,
            height: (rc.bottom - rc.top).max(1) as u32,
        };

        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: if force_software {
                D2D1_RENDER_TARGET_TYPE_SOFTWARE
            } else {
                D2D1_RENDER_TARGET_TYPE_DEFAULT
            },
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            dpiX: dpi,
            dpiY: dpi,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: pixel_size,
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };

        let render_target = indep
            .d2d_factory
            .CreateHwndRenderTarget(&rt_props, &hwnd_props)
            .context("CreateHwndRenderTarget failed")?;
        render_target.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        render_target.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

        // `ID2D1HwndRenderTarget` mewarisi `ID2D1RenderTarget`; kita cast ke keduanya.
        let base_rt: ID2D1RenderTarget = render_target.cast()?;
        let device_context = render_target.cast::<ID2D1DeviceContext>().ok();
        let brushes = create_target_brushes(&base_rt)?;

        Ok(DeviceResources {
            render_target,
            device_context,
            brushes,
        })
    }
}

/// Lepas hanya device resources (target & brush) saat Direct2D melaporkan `D2DERR_RECREATE_TARGET`.
fn release_device_resources(state: &mut AppState) {
    state.device = None;
}

/// Lepas SEMUA objek Direct2D & DirectWrite saat jendela disembunyikan/minimized.
/// Urutan penting: `device` (child) dilepas lebih dulu, baru `independent` (factory).
fn release_all_resources(state: &mut AppState) {
    state.device = None;
    state.independent = None;
}

// ============================================================================
// 4. Drawing backend (Shape -> Direct2D)
// ============================================================================

fn to_d2d_color(c: layout::Color) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: c.r,
        g: c.g,
        b: c.b,
        a: c.a,
    }
}

fn to_vec2(p: layout::Point) -> Vector2 {
    Vector2 { x: p.x, y: p.y }
}

/// Menggambar daftar `Shape` ke `ID2D1RenderTarget` apa pun (live HWND atau WIC offscreen).
///
/// Kenapa ada `BeginDraw` / `EndDraw`?
/// Direct2D mengumpulkan semua perintah gambar dalam satu batch GPU lalu mengeksekusinya
/// sekaligus di `EndDraw()`. Kalau di tengah frame terjadi reset GPU atau perubahan display,
/// `EndDraw()` mengembalikan `Err` dengan kode `D2DERR_RECREATE_TARGET` supaya caller tahu
/// device resources harus dibuang dan dibuat ulang.
fn draw_shapes(
    indep: &DeviceIndependentResources,
    rt: &ID2D1RenderTarget,
    dc: Option<&ID2D1DeviceContext>,
    brushes: &TargetBrushes,
    shapes: &[layout::Shape],
) -> windows::core::Result<()> {
    unsafe {
        rt.BeginDraw();
        rt.SetTransform(&Matrix3x2::identity());
        rt.Clear(Some(&D2D1_COLOR_F {
            r: BG_COLOR[0],
            g: BG_COLOR[1],
            b: BG_COLOR[2],
            a: BG_COLOR[3],
        }));

        let mut current_blend = layout::BlendMode::Normal;
        if let Some(ctx) = dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        let set_blend = |target: layout::BlendMode, current: &mut layout::BlendMode| {
            if *current == target {
                return;
            }
            if let Some(ctx) = dc {
                let d2d_blend = match target {
                    layout::BlendMode::Normal => D2D1_PRIMITIVE_BLEND_SOURCE_OVER,
                    layout::BlendMode::Additive => D2D1_PRIMITIVE_BLEND_ADD,
                };
                ctx.SetPrimitiveBlend(d2d_blend);
            }
            *current = target;
        };

        for shape in shapes {
            match shape {
                layout::Shape::Line {
                    from,
                    to,
                    color,
                    width,
                    dash,
                    blend,
                } => {
                    set_blend(*blend, &mut current_blend);
                    brushes.solid.SetColor(&to_d2d_color(*color));
                    let style = match dash {
                        layout::DashKind::Solid => Some(&indep.stroke_smooth),
                        layout::DashKind::Grid => Some(&indep.stroke_grid_dash),
                        layout::DashKind::Mark => Some(&indep.stroke_mark_dash),
                    };
                    rt.DrawLine(to_vec2(*from), to_vec2(*to), &brushes.solid, *width, style);
                }
                layout::Shape::Rect {
                    x,
                    y,
                    w,
                    h,
                    fill,
                    stroke,
                    blend,
                } => {
                    set_blend(*blend, &mut current_blend);
                    let rect = D2D_RECT_F {
                        left: *x,
                        top: *y,
                        right: x + w,
                        bottom: y + h,
                    };
                    if let Some(c) = fill {
                        brushes.solid.SetColor(&to_d2d_color(*c));
                        rt.FillRectangle(&rect, &brushes.solid);
                    }
                    if let Some((c, sw)) = stroke {
                        brushes.solid.SetColor(&to_d2d_color(*c));
                        rt.DrawRectangle(&rect, &brushes.solid, *sw, None);
                    }
                }
                layout::Shape::Curve {
                    start,
                    segments,
                    color,
                    width,
                    glow_halo,
                    blend,
                } => {
                    set_blend(*blend, &mut current_blend);
                    if let Ok(path) = indep.d2d_factory.CreatePathGeometry() {
                        if let Ok(sink) = path.Open() {
                            sink.BeginFigure(to_vec2(*start), D2D1_FIGURE_BEGIN_HOLLOW);
                            for seg in segments {
                                sink.AddBezier(&D2D1_BEZIER_SEGMENT {
                                    point1: to_vec2(seg.c1),
                                    point2: to_vec2(seg.c2),
                                    point3: to_vec2(seg.end),
                                });
                            }
                            sink.EndFigure(D2D1_FIGURE_END_OPEN);
                            let _ = sink.Close();

                            // Untuk garis rata-rata pada glow bundle, gambar 3 lapisan lebar
                            // ber-alpha rendah dengan additive blend untuk meniru `shadowBlur = 10`
                            // di HTML Canvas TANPA mengalokasikan bitmap offscreen Gaussian blur.
                            if *glow_halo {
                                for (halo_w, halo_a) in [(11.0_f32, 0.045_f32), (6.0, 0.085), (3.0, 0.16)] {
                                    brushes
                                        .solid
                                        .SetColor(&to_d2d_color(color.with_alpha(halo_a)));
                                    rt.DrawGeometry(
                                        &path,
                                        &brushes.solid,
                                        halo_w,
                                        Some(&indep.stroke_smooth),
                                    );
                                }
                            }

                            brushes.solid.SetColor(&to_d2d_color(*color));
                            rt.DrawGeometry(
                                &path,
                                &brushes.solid,
                                *width,
                                Some(&indep.stroke_smooth),
                            );
                        }
                    }
                }
                layout::Shape::RadialGlow {
                    center,
                    radius,
                    blend,
                    ..
                } => {
                    set_blend(*blend, &mut current_blend);
                    brushes.peak_glow.SetCenter(to_vec2(*center));
                    brushes.peak_glow.SetRadiusX(*radius);
                    brushes.peak_glow.SetRadiusY(*radius);
                    let ellipse = D2D1_ELLIPSE {
                        point: to_vec2(*center),
                        radiusX: *radius,
                        radiusY: *radius,
                    };
                    rt.FillEllipse(&ellipse, &brushes.peak_glow);
                }
                layout::Shape::Text {
                    x,
                    y,
                    w,
                    h,
                    text,
                    color,
                    align,
                    font,
                } => {
                    set_blend(layout::BlendMode::Normal, &mut current_blend);
                    brushes.solid.SetColor(&to_d2d_color(*color));
                    let fmt = match (font, align) {
                        (layout::FontStyle::Title, _) => &indep.fmt_title,
                        (layout::FontStyle::Status, _) => &indep.fmt_status_right,
                        (layout::FontStyle::Axis, layout::TextAlign::Center) => {
                            &indep.fmt_axis_center
                        }
                        (layout::FontStyle::Axis, _) => &indep.fmt_axis_right,
                        (layout::FontStyle::Label, layout::TextAlign::Right) => {
                            &indep.fmt_label_right
                        }
                        (layout::FontStyle::Label, _) => &indep.fmt_label_left,
                    };
                    let utf16: Vec<u16> = text.encode_utf16().collect();
                    let rect = D2D_RECT_F {
                        left: *x,
                        top: *y,
                        right: x + w,
                        bottom: y + h,
                    };
                    rt.DrawText(
                        &utf16,
                        fmt,
                        &rect,
                        &brushes.solid,
                        D2D1_DRAW_TEXT_OPTIONS_NONE,
                        DWRITE_MEASURING_MODE_NATURAL,
                    );
                }
            }
        }

        // Kembalikan ke source-over sebelum EndDraw agar state selalu bersih.
        if let Some(ctx) = dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        rt.EndDraw(None, None)
    }
}

// ============================================================================
// 5. Win32 window state, creation, and window procedure
// ============================================================================

struct AppState {
    feed: synthetic::SyntheticFeed,
    independent: Option<DeviceIndependentResources>,
    device: Option<DeviceResources>,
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
            independent: None,
            device: None,
            dpi: 96.0,
            frames_drawn: 0,
            additive_active: false,
            interactive,
            force_software,
        }
    }

    /// Pastikan resource Direct2D siap lalu gambar satu frame ke `hwnd`.
    fn paint(&mut self, hwnd: HWND) -> Result<()> {
        if self.independent.is_none() {
            self.independent = Some(create_device_independent_resources()?);
        }
        if self.device.is_none() {
            let indep = self.independent.as_ref().expect("independent created");
            let dev = create_device_resources(indep, hwnd, self.dpi, self.force_software)?;
            self.additive_active = dev.device_context.is_some();
            self.device = Some(dev);
        }

        let indep = self.independent.as_ref().expect("independent present");
        let dev = self.device.as_ref().expect("device present");
        let base_rt: ID2D1RenderTarget = dev.render_target.cast()?;
        let size = unsafe { base_rt.GetSize() };

        let snap = self.feed.snapshot();
        let marks = self.feed.marks(&snap);
        let shapes = layout::build_eps_chart_shapes(&snap, &marks, size.width, size.height);

        let result = draw_shapes(
            indep,
            &base_rt,
            dev.device_context.as_ref(),
            &dev.brushes,
            &shapes,
        );

        match result {
            Ok(()) => {
                self.frames_drawn += 1;
                Ok(())
            }
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => {
                // GPU driver reset / ganti adapter / sleep-wake:
                // buang device resources lalu minta repaint agar dibuat ulang otomatis.
                release_device_resources(self);
                unsafe {
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                Ok(())
            }
            Err(err) => Err(err.into()),
        }
    }
}

/// Membuat jendela Win32 polos (900x260 DIP, dark title bar, DPI-aware).
/// Penting: jendela dibuat dalam keadaan TERSEMBUNYI dulu (`WS_OVERLAPPEDWINDOW` tanpa `WS_VISIBLE`)
/// dan belum membuat objek Direct2D apa pun, sehingga `--bench` bisa mengukur baseline RAM (a).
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

        // Hitung ukuran window luar agar area client tepat 900x260 DIP pada 96 DPI (lalu disesuaikan
        // dengan DPI monitor setelah HWND dibuat).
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
            w!("NetWatch R1 — Direct2D Glow Bundles Prototype (minimize to release D2D)"),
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

        // Aktifkan dark title bar Windows 10/11 agar serasi dengan latar #0b1118.
        let dark: i32 = 1;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark as *const i32).cast(),
            size_of::<i32>() as u32,
        );

        // Sesuaikan ukuran awal terhadap DPI monitor aktual tempat jendela muncul.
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
        WM_ERASEBKGND => {
            // Direct2D menimpa seluruh area client dengan `Clear()`, jadi kita skip erase GDI
            // supaya tidak ada kedipan putih saat resize.
            LRESULT(1)
        }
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
                // Saat minimized: lepas SEMUA resource Direct2D + DirectWrite.
                release_all_resources(state);
            } else {
                let width = (lparam.0 & 0xFFFF) as u32;
                let height = ((lparam.0 >> 16) & 0xFFFF) as u32;
                if width > 0 && height > 0 {
                    if let Some(dev) = &state.device {
                        let res = unsafe { dev.render_target.Resize(&D2D_SIZE_U { width, height }) };
                        if let Err(err) = res {
                            if err.code() == D2DERR_RECREATE_TARGET {
                                release_device_resources(state);
                            }
                        }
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
                // Window disembunyikan (`SW_HIDE`): lepas SEMUA objek Direct2D & DirectWrite!
                release_all_resources(state);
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
                if let Some(dev) = &state.device {
                    unsafe {
                        dev.render_target.SetDpi(new_dpi, new_dpi);
                    }
                }
            }
            // Pindahkan & ubah ukuran jendela sesuai saran Windows untuk DPI monitor baru.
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
                // Hanya minta gambar ulang jika window tidak sedang hidden/released.
                if state.device.is_some() {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            release_all_resources(state);
            unsafe {
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            release_all_resources(state);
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
// 6. Offscreen PNG rendering via WIC (`--png <path>`)
// ============================================================================

/// Render 1 frame offscreen ke PNG memakai WIC (`IWICBitmap` + `CreateWicBitmapRenderTarget`).
/// Tidak membuka jendela sama sekali, memakai fungsi `layout` dan `draw_shapes` yang persis sama.
fn render_to_png(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let width = DEFAULT_WIDTH_DIP as u32;
    let height = DEFAULT_HEIGHT_DIP as u32;

    let indep = create_device_independent_resources()?;
    let feed = synthetic::SyntheticFeed::new();
    let snap = feed.snapshot();
    let marks = feed.marks(&snap);
    let shapes = layout::build_eps_chart_shapes(&snap, &marks, width as f32, height as f32);

    unsafe {
        let wic: IWICImagingFactory =
            CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance(CLSID_WICImagingFactory) failed")?;

        let bitmap = wic
            .CreateBitmap(
                width,
                height,
                &GUID_WICPixelFormat32bppPBGRA,
                WICBitmapCacheOnLoad,
            )
            .context("IWICImagingFactory::CreateBitmap failed")?;

        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let rt = indep
            .d2d_factory
            .CreateWicBitmapRenderTarget(&bitmap, &rt_props)
            .context("CreateWicBitmapRenderTarget failed")?;
        rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

        let dc = rt.cast::<ID2D1DeviceContext>().ok();
        let brushes = create_target_brushes(&rt)?;

        draw_shapes(&indep, &rt, dc.as_ref(), &brushes, &shapes)
            .context("draw_shapes on WIC render target failed")?;

        // Tulis bitmap WIC ke file PNG.
        let stream = wic.CreateStream()?;
        let path_h = HSTRING::from(path.as_os_str());
        stream.InitializeFromFilename(PCWSTR(path_h.as_ptr()), GENERIC_WRITE.0)?;

        let encoder = wic.CreateEncoder(&GUID_ContainerFormatPng, std::ptr::null())?;
        encoder.Initialize(&stream, WICBitmapEncoderNoCache)?;

        let mut frame_opt: Option<IWICBitmapFrameEncode> = None;
        let mut props_opt: Option<IPropertyBag2> = None;
        encoder.CreateNewFrame(&mut frame_opt, &mut props_opt)?;
        let frame = frame_opt.ok_or_else(|| anyhow!("CreateNewFrame returned None"))?;
        frame.Initialize(props_opt.as_ref())?;
        frame.SetSize(width, height)?;
        let mut fmt_guid = GUID_WICPixelFormat32bppPBGRA;
        frame.SetPixelFormat(&mut fmt_guid)?;
        frame.WriteSource(&bitmap, std::ptr::null())?;
        frame.Commit()?;
        encoder.Commit()?;

        println!(
            "Saved PNG: {} ({}x{}, additive_blend={})",
            path.display(),
            width,
            height,
            dc.is_some()
        );
    }

    Ok(())
}

// ============================================================================
// 7. Benchmark mode (`--bench`): RAM & CPU measurement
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

/// Kuras semua pesan Win32 yang sedang antre (non-blocking) agar `WM_SHOWWINDOW` / `WM_PAINT`
/// dieksekusi sebelum kita mengambil angka memori.
fn pump_pending_messages() {
    unsafe {
        let mut msg = MSG::default();
        while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Gambar `count` frame secara langsung (maju 1 detik tiap 10 frame agar kurva benar-benar berubah).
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

/// Jalankan animasi selama `duration` dengan laju `fps` menggunakan `MsgWaitForMultipleObjects`
/// (tidur beneran di antara frame, bukan busy-loop) dan ukur CPU time lewat `GetProcessTimes`.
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
    // Pastikan logika layout murni sehat sebelum mulai benchmark.
    layout::self_check();
    let mode_label = if force_software {
        "SOFTWARE (D2D1_RENDER_TARGET_TYPE_SOFTWARE / WARP)"
    } else {
        "DEFAULT (hardware GPU if available)"
    };
    println!("=== NetWatch R1 Direct2D Prototype Benchmark ===");
    println!("Render target type: {mode_label}");
    println!("Layout self-check: PASS");

    let mut state = Box::new(AppState::new(false, force_software));
    let hwnd = create_window(&mut state)?;
    pump_pending_messages();

    // (a) Sebelum membuat objek Direct2D / DirectWrite apa pun.
    assert!(state.independent.is_none() && state.device.is_none());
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
        state.device.is_none() && state.independent.is_none(),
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
        assert!(state.device.is_none() && state.independent.is_none());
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
    // Warm-up 1 frame agar pembuatan resource tidak masuk hitungan CPU animasi.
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

    // Bersih-bersih sebelum keluar.
    unsafe {
        let _ = ShowWindow(hwnd, SW_HIDE);
    }
    pump_pending_messages();
    release_all_resources(&mut state);
    unsafe {
        let _ = DestroyWindow(hwnd);
    }
    pump_pending_messages();

    Ok(())
}

// ============================================================================
// 8. Interactive mode + CLI entrypoint
// ============================================================================

fn run_interactive(force_software: bool) -> Result<()> {
    let mut state = Box::new(AppState::new(true, force_software));
    let hwnd = create_window(&mut state)?;

    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
        // Timer 1 detik untuk menggeser data sintetis & menggambar ulang grafik.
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
    // Per-monitor DPI awareness v2 harus dipanggil sebelum membuat jendela apa pun.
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
        ["--png", out] => render_to_png(Path::new(out)),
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
