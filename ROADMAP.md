# NetWatch — Roadmap (UI baru + data dashboard)

Status: M1–M8 dari docs/BUILD-INSTRUCTIONS.md selesai (lihat REPORT.md). Roadmap ini lanjutan: tampilan baru sesuai mockup
`design/mockup/index.html` + data backend yang dibutuhkan mockup itu.

Keputusan yang sudah final (jangan diubah tanpa tanya pemilik):
- **Windows saja dulu.** UI = Win32 (tabel ListView native, input) + **Direct2D** untuk visual Overview.
  Tauri/WebView2 ditolak (RAM).
- **Dua proses (opsi C, diputuskan setelah R1):** proses **core** (capture, aggregator, logger, tray, notifikasi;
  **tanpa Direct2D**) jalan terus ~15 MB. Jendela dashboard = proses **UI** terpisah (exe yang sama, `--ui`),
  dijalankan dari tray dan **keluar saat jendela ditutup**. Alasan: driver GPU (mis. `nvwgf2umx.dll`) yang dimuat
  Direct2D menahan ~30 MB walau semua objek D2D dilepas; hanya proses keluar yang membebaskannya.
- **Siap dipindah OS nanti:** logika layout grafik dipisah dari kode gambar (layout → daftar bentuk → backend
  Direct2D), dan capture dibungkus di balik satu trait.
- **Teks UI bahasa Inggris**, nanti ada switch bahasa di Settings.
- Tetap: tidak memblokir koneksi, tidak ada telemetry, 100% lokal.

## Cara pakai roadmap ini

Kolom **Siapa**:
- **G** = cocok dikerjakan Gemini (spesifikasi jelas, Rust murni, bisa dites tanpa lihat layar).
- **C** = dikerjakan Claude (Win32/Direct2D, visual, atau butuh keputusan desain).
- **U** = butuh pemilik (keputusan, atau jalan sebagai admin).

Aturan untuk yang mengerjakan task **G**:
1. Baca docs/BUILD-INSTRUCTIONS.md (dulu README) bagian 0 dulu, lalu task di sini, lalu `design/NOTES.md`.
2. Satu task = satu branch dari `devel`, nama `gemini/<ID>` (contoh `gemini/B1`). Jangan push ke `main`.
3. **Jangan sentuh `src/ui/`** kecuali task-nya menyebut file itu. Task C jalan paralel di sana.
4. Jangan tambah crate baru tanpa tanya. Pakai yang sudah ada di `Cargo.toml`.
5. Selesai = `cargo build --release` lulus **dan** test baru lulus (`cargo test`, setelah A2 beres).
   Tulis 1–3 test kecil untuk logika baru (lihat kolom "Selesai kalau").
6. Kode dibaca pemilik yang baru belajar Rust: fungsi kecil, nama jelas, komentar menjelaskan *kenapa*.
7. Akhiri dengan ringkasan singkat di PR/commit: apa yang berubah, file apa, cara mengetes.

Status: ☐ belum · ◐ jalan · ☑ selesai · ⛔ menunggu keputusan

---

## Fase A — Beresin yang sekarang

| ID | Siapa | Task | Butuh | Selesai kalau |
|---|---|---|---|---|
| A1 | C | Commit pekerjaan UI yang belum di-commit (tema gelap/terang, DPI, icon, `theme.rs`, `assets/`, `design/`). | — | ☑ `git status` bersih di `devel`. |
| A2 | C | `cargo test` bisa jalan: manifest `requireAdministrator` cuma ditempel ke binary, bukan ke test (`cargo:rustc-link-arg-bins`). | A1 | ☑ `cargo test` jalan tanpa UAC; test `fmt_bytes_units` lulus. |
| A3 | U | Jalankan acceptance test docs/BUILD-INSTRUCTIONS.md (butuh admin) dan catat hasilnya di REPORT.md. | A1 | Semua tes README punya hasil tertulis. |

## Fase B — Data untuk dashboard (backend, cocok untuk Gemini)

Referensi bentuk data: fungsi JS di `design/mockup/index.html` (cari `alerts`, `strands`, `types`, `conns`, `logs`).

| ID | Siapa | Task | File | Selesai kalau |
|---|---|---|---|---|
| B1 | G | **Simpan skor risiko.** `Classifier::classify` mengembalikan skor (0–100, di-clamp) selain verdict + alasan. Alasan dikembalikan bersama bobotnya `(String, i32)`. Simpan di `Connection` (`score`, `reasons`). | `classify.rs`, `model.rs`, `aggregator.rs` | ☑ Test: input dengan 2 aturan kena → skor = jumlah bobot, alasan berisi 2 item dengan bobot benar. |
| B2 | G | **Catat tujuan yang pernah dilihat.** `PersistentState` dapat `seen_destinations: HashMap<String, HashSet<String>>` (proses → host/IP:port). Kontak pertama ke tujuan baru → tandai `is_new_destination` di `Connection` (bukan verdict baru; verdict tetap). Bisa dimatikan lewat config. | `classify.rs`, `model.rs`, `config.rs` | ☑ Test: koneksi pertama ke X → new = true; kedua → false; state tersimpan & terbaca ulang. |
| B3 | G | **Riwayat byte per proses, 60 menit.** Ring buffer 60 slot (1 slot = 1 menit) per nama proses: sent, recv. Fungsi `snapshot()` untuk UI. | modul baru `src/stats.rs`, `aggregator.rs` | ☑ Test: tambah byte di menit 0 dan 61 → slot lama terganti; total benar. |
| B4 | G | **Hitungan event per jenis, 60 detik.** Jenis: TcpConnect, TcpAccept, Udp, Dns, Wfp5156, Wfp5157, ProcessStart. Bucket 100 ms, simpan 60 dtk. Plus events lost per detik (dari `query_etw_stats`). `snapshot()` memberi per detik: rata-rata, min, max (dari 10 bucket). | `src/stats.rs`, tempat event diterima di `capture/*` / `aggregator.rs` | ☑ Test: masukkan event sintetis → avg/min/max per detik benar; detik ke-61 menggeser jendela. |
| B5 | G | **Log kejadian (untuk tab Log).** Tulis entry JSONL bertipe `alert`, `new_destination`, `trust_change`, `capture` (mulai/berhenti, events lost, WFP on/off). Tambah pembaca: `read_log(days, types, query) -> Vec<LogEntry>`. Retensi N hari (hapus file lama). | `logger.rs` | ☑ Test: tulis 3 tipe → baca dengan filter tipe & teks → hasil benar; file > N hari terhapus. |
| B6 | G | **Agregasi per proses (untuk tab Processes).** Fungsi yang mengelompokkan koneksi per program: jumlah koneksi, total byte, verdict terburuk, daftar tujuan, port yang listen (dari snapshot IP Helper) + apakah terbuka ke semua interface. | modul baru `src/processes.rs` | ☑ Test: 3 koneksi 2 proses → kelompok & verdict terburuk benar; listen `0.0.0.0` → `all_interfaces = true`. |
| B7 | G | **Settings tersimpan.** `settings.toml` di data dir: language, theme, threshold sus/unusual, flag new destination, notifikasi (sus/unusual/lost, quiet hours), retensi log, dashboard effects (Auto/Full/Simple), start with Windows (default off). Load + save + default. Pindahkan `theme.txt` ke sini. | `config.rs` (+ baca di `main.rs`) | ☑ Test: file tidak ada → default; save lalu load → sama; field tak dikenal diabaikan. |
| B8 | G ☑ | **Teks UI bahasa Inggris + tabel terjemahan.** Modul `strings.rs`: `fn t(lang, key) -> &'static str` dengan tabel EN dan ID. Ganti semua teks Indonesia di `src/ui/*`, `tray_host.rs`, dialog core, dan alasan di `classify.rs`. | `src/strings.rs`, `src/ui/*`, `classify.rs`, `tray_host.rs`, `core_app.rs` | ☑ Tidak ada teks UI Indonesia hard-coded (unit test scan `src/ui`, `tray_host.rs`, `core_app.rs`, `classify.rs`); semua key punya EN & ID; switch bahasa live di UI & tray. |
| B9 | G | **Trait capture.** `trait CaptureSource { fn start(..); fn stats(..); }` dibungkus untuk ETW, snapshot, WFP. `main.rs` cuma bicara lewat trait. Perilaku tidak berubah. | `capture/*`, `main.rs` | Build lulus; acceptance test A3 tetap lulus. Kerjakan setelah B1–B7 merge (banyak sentuh file yang sama). |
| B10 | U ⛔ | **GeoIP: putuskan.** Tambah database GeoIP offline (~5–60 MB) untuk kode negara, atau buang kode negara dari label. | — | Keputusan tertulis di sini. |

## Fase R — Fondasi Direct2D (Claude)

| ID | Siapa | Task | Butuh | Selesai kalau |
|---|---|---|---|---|
| R1 | G ☑ | **Prototipe:** satu grafik events/s (gaya "glow bundles") digambar Direct2D. Ukur RAM. | A1 | ☑ `examples/d2d_proto.rs`, `design/r1-proto.png`, angka di bawah. Pemilik pilih **opsi C** (dua proses). |
| I1 | G ☑ | **Protokol IPC (Rust murni).** `src/ipc/protocol.rs`: enum pesan core→UI (`Snapshot` tiap 1 dtk: koneksi, `event_rates`, `process_bytes`, statistik capture; `Alert`; `LogResult`) dan UI→core (`TrustProcess`, `TrustDestination`, `Pause`, `Clear`, `SetSettings`, `ReadLog{days,types,query}`, `Bye`). Bingkai = panjang `u32` little-endian + JSON (`serde_json`, sudah ada). Tolak bingkai > 16 MB / JSON rusak tanpa panic. Tipe yang memakai `Instant` diganti angka (ms sejak start) di sisi pesan. | A2 | ☑ Test: roundtrip tiap pesan; bingkai kepotong/terlalu besar/JSON rusak → error, bukan panic. |
| I2 | G ☑ | **Named pipe.** `src/ipc/pipe.rs`: server (core) + client (UI), blocking di thread sendiri. Nama `\\.\pipe\netwatch-<session id>`. Keamanan: DACL hanya SYSTEM + Administrators (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, dan server cek `GetNamedPipeClientProcessId` = PID proses UI yang dia jalankan. Satu client sekaligus; client putus → server kembali menunggu. | I1 | ☑ Test (tanpa admin: test boleh pakai DACL user saat ini lewat parameter): client kirim/terima pesan; client kedua ditolak; server tetap hidup setelah client putus. |
| S1 | C/G ◐ | **Pisah proses.** Core: tanpa jendela utama (cukup message-only window untuk tray), jalankan pipe server, menu tray "Open" / double-click → spawn `netwatch.exe --ui` (kalau UI sudah jalan → fokuskan saja). UI: jendela sekarang dipindah ke mode `--ui`, ambil data dari pipe, kirim perintah lewat pipe, **exit saat jendela ditutup**. Core mati → UI tampilkan "Disconnected". UI crash → core tidak terpengaruh. | I2 | ◐ Kode & unit test lulus di `gemini/S1`; menunggu uji manual admin (buka/tutup UI 20× → RAM core ≤ 20 MB; semua fitur jalan). |
| R2 | C+G ◐ | Modul `ui/d2d.rs` (hanya di proses UI): factory, render target, DirectWrite (font), device lost (`D2DERR_RECREATE_TARGET`). Ambil dari kode R1. | S1 | ☑ Backend `src/ui/d2d.rs` + preview PNG selesai (G); menunggu S1 untuk sambung ke jendela UI dengan data asli dari pipe. |
| R3 | C+G | **Lapisan bentuk (portable):** `ui/shapes.rs` (`Shape::Line/Curve/Rect/Text/Glow`) + backend Direct2D. Fungsi layout grafik = Rust murni → **G** bisa port layout dari JS mockup (beams, bundles, ribbon) ke fungsi yang mengembalikan `Vec<Shape>`, dengan test. **C** mengerjakan backend gambarnya. | R2 | Test layout (G): jumlah serat = f(koneksi), titik ujung = f(skor). Gambar sama dengan mockup (C, dicek pemilik). |
| R4 | C/G ◐ | Kerangka jendela baru: top bar (logo NETWATCH, tab, ikon), ganti tab, DPI, tema gelap/terang, background kaca (Mica/Acrylic DWM) + mata blur di belakang. | R2 | ◐ Selesai di `gemini/R4` (kode, test, dumpbin, preview PNG 1440×900); menunggu uji manual admin (DPI 100/150%, live pipe). |

### Hasil pengukuran R1 (`cargo run --release --example d2d_proto -- --bench`)

Teknologi gambar: `ID2D1Factory` + `ID2D1HwndRenderTarget` di-cast ke `ID2D1DeviceContext` dengan additive blending asli (`D2D1_PRIMITIVE_BLEND_ADD` = `true`), kurva Catmull-Rom → Cubic Bezier (`ID2D1PathGeometry`), halo berlapis di atas garis rata-rata (tanpa bitmap Gaussian blur offscreen), radial flare (`ID2D1RadialGradientBrush`), dan DirectWrite untuk teks. Screenshot offscreen: `design/r1-proto.png`.

**Mode default (Hardware GPU — `D2D1_RENDER_TARGET_TYPE_DEFAULT`):**

| State | Private Bytes | Working Set |
|---|---:|---:|
| (a) Before creating any D2D object | 1.57 MB | 8.89 MB |
| (b) Window shown + 120 frames drawn | 60.99 MB | 47.17 MB |
| (c) After hide + release all D2D/DWrite | 26.91 MB | 28.35 MB |
| (d) After 20 show/hide cycles (30f each), hidden | 29.16 MB | 42.86 MB |

*(Progresi siklus hide: siklus 5 = 28.48 MB, siklus 10 = 28.61 MB, siklus 15 = 29.68 MB, siklus 20 = 29.16 MB → stabil/plateau, tidak ada leak linear.)*

**Perbandingan mode Software (`--software` — `D2D1_RENDER_TARGET_TYPE_SOFTWARE` / WARP):**

| State | Private Bytes | Working Set |
|---|---:|---:|
| (a) Before creating any D2D object | 1.53 MB | 8.86 MB |
| (b) Window shown + 120 frames drawn | 16.02 MB | 27.17 MB |
| (c) After hide + release all D2D/DWrite | 8.66 MB | 21.13 MB |
| (d) After 20 show/hide cycles (30f each), hidden | 12.57 MB | 25.48 MB |

**CPU saat jendela terbuka (10 detik animasi):**

| Mode & laju redraw | Frames | CPU time (user + kernel) | CPU % (1 core) |
|---|---:|---:|---:|
| Hardware — 1 redraw/sec | 10 | 15.6 ms | 0.16% |
| Hardware — 30 redraws/sec | 300 | 1281.2 ms | 12.80% |
| Software (WARP) — 1 redraw/sec | 10 | 156.2 ms | 1.56% |
| Software (WARP) — 30 redraws/sec | 300 | 7421.9 ms | 74.16% |

**Catatan jujur R1:**
- **Kemiripan dengan mockup (`design/r1-proto.png`):** sangat dekat. Additive blending (`D2D1_PRIMITIVE_BLEND_ADD`) bekerja mulus baik di `HwndRenderTarget` maupun WIC offscreen; 3 tipe Versi B (UDP send/recv, TCP connect, WFP 5156) membentuk serat cahaya biru-putih dengan halo lembut dan kilau radial di puncak, 4 tipe lain (DNS query, TCP accept, WFP 5157, Process start) berupa garis tunggal tipis, pita merah + penanda `12 events lost` jelas, dan legend kanan menampilkan semua 7 tipe.
- **Temuan penting / hal yang sulit:** meskipun **semua** objek COM Direct2D dan DirectWrite sudah dilepas saat jendela disembunyikan (`device = None; independent = None`), pada mode **Hardware GPU** driver GPU user-mode + pool allocator DXGI/D3D11 tetap tinggal di proses sehingga Private Bytes hanya turun dari 60.99 MB ke **26.91–29.16 MB** (tidak kembali ke 1.57 MB). Pada mode **Software (WARP)** tanpa driver GPU, RAM jauh lebih kecil (16.02 MB saat tampil → 8.66–12.57 MB saat disembunyikan), tetapi CPU naik dari 0.16% menjadi 1.56% pada 1 redraw/detik (dan 74% pada 30 redraw/detik).
- **Yang belum ada di prototipe ini (memang di luar scope R1):** tooltip hover angka per detik, efek kaca background panel (Mica/Acrylic — masuk R4), serta integrasi data live dari `SharedState` (masuk V1).

## Fase V — Halaman (pakai data Fase B)

| ID | Siapa | Task | Butuh | Selesai kalau |
|---|---|---|---|---|
| V1 | C/G ◐ | **Overview:** flow proses→tujuan, grafik sapu (alert beams) + kartu saat hover, pita proses + hover, grafik events/s. | R3, R4, B1–B4 | ◐ Selesai di `gemini/R4` (konverter snapshot→Flow/Beams/Events, hover card tidak lagi menimpa label, preview PNG); menunggu uji live admin. |
| V2 | C/G ◐ | **Connections:** ListView owner-draw gelap, chip verdict + jumlah, Live/History, In/Out, cari, sembunyikan loopback, panel detail + "Why flagged" (bobot), tombol Trust/Open location/Copy. | R4, B1, B2 | ◐ Selesai penuh di `gemini/V` (chip 6 verdict, Live/History, All/In/Out, search Edit gelap, Hide loopback, panel detail 340 px + bar bobot "Why flagged" + 5 tombol aksi + footer "N rows", `connections.png`); menunggu uji live admin. |
| V3 | C/G ◐ | **Processes:** daftar per program (urut risk/traffic/name), header identitas, grafik trafik 60 menit, tujuan, listening ports. | R4, B3, B6 | ◐ Selesai di `gemini/V` (agregasi `aggregate_processes` di snapshot core hanya saat UI konek, daftar kiri 380 px + sort + filter, header identitas + tag, grafik `proc_traffic` 60 mnt, tabel Destinations & Listening ports + `⚠ all interfaces`, `processes.png`); menunggu uji live admin. |
| V4 | C/G ◐ | **Log:** chip tipe, Today/7/30 hari, cari, detail + JSON mentah, "Show in Connections", Export CSV/JSONL. | R4, B5 | ◐ Selesai di `gemini/V` (`ReadLog` capped 5.000 entri, chip 4 tipe + range + search, grup Today/Yesterday/tanggal, panel detail 400 px + JSONL mentah + "Show in Connections", Export CSV anti-formula-injection & JSONL, `log.png`); menunggu uji live admin. |
| V5 | C/G ◐ | **Settings:** semua bagian di mockup, tersambung ke `settings.toml`. | R4, B7 | ◐ Selesai di `gemini/V` (nav kiri + 7 kartu pengaturan, tema System ikut `AppsUseLightTheme`, slider threshold live + validasi core, Trusted list + Remove via IPC, WFP toggle, Reset learned state + konfirmasi, `settings.png`); menunggu uji live admin. |
| V6 | G ☑ | **Mode efek otomatis:** deteksi Remote Desktop (`GetSystemMetrics(SM_REMOTESESSION)`) / tanpa GPU (Direct2D software) → pakai mode Simple. | R2, B7 | Test fungsi pemilih mode (input: rdp/gpu/setting → output mode). |

## Fase P — Rapikan & rilis

| ID | Siapa | Task | Butuh |
|---|---|---|---|
| P1 | G ◐ | Notifikasi toast Windows untuk Sus / Unusual / events lost, hormati quiet hours & rate limit (logika jadwal murni + test), klik toast buka tab Connections + pilih koneksi. | B7 |
| P2 | C | Uji performa: RAM/CPU idle di tray, jendela terbuka (proses UI terpisah), RAM core setelah UI dibuka-tutup, 1000 koneksi/menit. Target: tray ≤ 20 MB, CPU idle < 1%. | V1–V5 |
| P3 | U | Jalankan ulang acceptance test + uji pemakaian sehari-hari. | P2 |
| P4 | G | README akhir (bahasa Inggris) + screenshot + batasan jujur (bagian 4.7 docs/BUILD-INSTRUCTIONS.md). | P3 |
| P5 | U ⛔ | Putuskan distribusi: zip portable / installer, code signing (berbayar). | P3 |

---

## Urutan & paralel

```
A1 ─ A2 ─┬─ B1 ─ B2 ─ B3 ─ B4 ─┐    (Gemini, branch gemini/*; rantai ini sama-sama sentuh classify/model/aggregator)
         │                     ├─ B9
         ├─ B5 ─ B6 ───────────┤
         ├─ B7 ────────────────┘
         ├─ R1 ☑
         └─ I1 ☑ ─ I2 ☑ ─ S1 ◐ ─ R2 ─ R3 ─ R4 ─ V1…V5 ─ P2 ─ P3 ─ P4   (I1, I2, S1 = Gemini; R*, V* = Claude)
                                         └─ B8 (setelah R4)
```

Fase B (Gemini) dan Fase R (Claude) jalan bersamaan: B menyentuh `src/*.rs` non-UI, R menyentuh `src/ui/*`.
B1→B2→B3→B4 berurutan (file sama). B5, B6, B7 lepas dan bisa dikerjakan kapan saja setelah A2.

---

## Laporan Gemini (malam 1)

Semua task malam 1 (**A1**, **A2** di `devel`, dan **B1–B7** di `gemini/night-1`) selesai dengan `cargo test` (**10/10 lulus** tanpa UAC) dan `cargo build --release` lulus.

| Task | Status | Commit | File berubah | Test ditambah | Catatan |
|---|---|---|---|---|---|
| A1 | ☑ | `01e76b4` (`devel`) | `Cargo.toml`, `Cargo.lock`, `build.rs`, `src/main.rs`, `src/ui/*`, `assets/`, `design/`, `ROADMAP.md` | — | `design/mockup/.figma/entity_refs.json` tetap untracked (gitignored). |
| A2 | ☑ | `24117bd` (`devel`) | `Cargo.toml`, `build.rs`, `src/lib.rs`, `src/main.rs` | `ui::window::tests::fmt_bytes_units` (berhasil jalan tanpa UAC) | Dipisah ke `[lib]` + `[[bin]] test = false`; manifest `requireAdministrator` & icon hanya ditempel ke binary `netwatch`. `target/release/netwatch.exe` terverifikasi masih mengandung `requireAdministrator`. |
| B1 | ☑ | `eada49c` (`gemini/night-1`) | `src/model.rs`, `src/classify.rs`, `src/aggregator.rs`, `src/logger.rs`, `src/ui/window.rs` | `score_sums_two_triggered_rules_and_clamps`, `score_sums_lightweight_rules_without_clamping` | 1 baris di `src/ui/window.rs` disesuaikan ke `c.reasons_text()` karena tipe `Connection.reasons` berubah jadi `Vec<(String, i32)>`. |
| B2 | ☑ | `151f1b3` (`gemini/night-1`) | `src/config.rs`, `src/model.rs`, `src/classify.rs`, `src/aggregator.rs` | `seen_destination_flags_first_contact_and_persists` | `PersistentState` sekarang menyimpan `seen_destinations`; bisa dimatikan via `flag_new_destination` di `rules.toml` / `settings.toml`. |
| B3 | ☑ | `c172d88` (`gemini/night-1`) | `src/stats.rs`, `src/lib.rs`, `src/aggregator.rs` | `byte_history_replaces_old_slot_after_60_minutes` | Ring buffer 60 slot per proses (`ProcessByteTracker`), hasil tersedia di `SharedState.process_bytes`. |
| B4 | ☑ | `e692f6c` (`gemini/night-1`) | `src/stats.rs`, `src/aggregator.rs` | `event_rate_computes_avg_min_max_and_slides_window` | Ring buffer 600 bucket × 100 ms untuk 7 `EventKind` + delta `events_lost` per detik di `SharedState.event_rates`. |
| B5 | ☑ | `7ceacb1` (`gemini/night-1`) | `src/logger.rs`, `src/aggregator.rs` | `write_three_types_and_read_log_with_filters_and_retention` | Menulis tipe `connection`, `alert`, `new_destination`, `trust_change`, `capture`; fungsi `read_log(logs_dir, days, types, query)` + pembersihan file lebih tua dari N hari. |
| B6 | ☑ | `73261f9` (`gemini/night-1`) | `src/processes.rs`, `src/lib.rs` | `aggregates_connections_by_process_and_detects_open_listen` | `aggregate_processes(&[Connection])` mengelompokkan per program, menghitung total byte, verdict terburuk, tujuan, dan port listen (`all_interfaces` untuk `0.0.0.0`/`::`). |
| B7 | ☑ | `6ab8384` (`gemini/night-1`) | `src/config.rs`, `src/main.rs`, `src/ui/window.rs` | `settings_missing_returns_default`, `settings_save_load_roundtrip_and_ignore_unknown_fields` | `settings.toml` di `%ProgramData%\NetWatch\` menggantikan `theme.txt` (dengan migrasi otomatis bila `theme.txt` lama ada). |

### Yang perlu dicek / diputuskan pemilik
- Review dan merge `gemini/night-1` ke `devel` jika sudah cocok.
- Task **A3** (acceptance test sebagai admin) dan **B10** (keputusan GeoIP) masih menunggu pemilik.
- Task **B8** (tabel terjemahan EN/ID) & **B9** (`CaptureSource` trait) sengaja belum disentuh sesuai jadwal roadmap (setelah R4 / setelah B1–B7 merge).

---

## Laporan Gemini (R1)

- **Status:** Prototipe R1 selesai dibangun, diuji, dan diukur (`⛔` menunggu pemilik melihat hasil gambar & memutuskan arah RAM sebelum lanjut ke R2).
- **Branch:** `gemini/R1` (dari `devel`, belum di-push, `main` dan `src/ui/*` tidak disentuh).
- **Commit:**
  - `7ffca7b` — `R1: add Direct2D glow bundles prototype, PNG export, and RAM/CPU benchmark`
  - *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*
- **File berubah / baru:**
  - `Cargo.toml` — tambah feature flag `windows` untuk Direct2D, DirectWrite, DXGI Common, WIC Imaging, COM, dan `Foundation_Numerics` (tanpa crate baru).
  - `examples/d2d_proto.rs` — contoh mandiri (tidak butuh admin/UAC) dengan struktur rapi untuk dipelajari: data sintetis memakai `netwatch::stats::EventRateTracker`, modul `layout` murni (tanpa tipe Win32/D2D, siap pindah ke `src/ui/shapes.rs` di R3, plus 2 unit test + `self_check`), lifecycle resource D2D/DWrite dengan lepas total saat hide/minimize, DPI per-monitor v2, handling `D2DERR_RECREATE_TARGET`, mode `--bench`, dan mode `--png`.
  - `design/r1-proto.png` — hasil render offscreen 900×260 via WIC.
  - `ROADMAP.md` — tabel angka RAM/CPU, catatan jujur R1, dan laporan ini.
- **Verifikasi build & test:**
  - `cargo build --release` — lulus
  - `cargo build --release --examples` — lulus
  - `cargo test` — **11/11 lulus**
  - `cargo test --examples` — **2/2 lulus** (`layout_catmull_rom_and_version_b_counts`, `layout_handles_small_window_without_panic`)
- **Ringkasan angka utama (`--bench`):**
  - **Hardware GPU (default):** baseline 1.57 MB → tampil 120 frame 60.99 MB → setelah hide & lepas semua D2D/DWrite 26.91 MB → setelah 20 siklus show/hide (ending hidden) 29.16 MB (plateau, tidak leak). CPU saat tampil: **0.16%** @ 1 redraw/detik, **12.80%** @ 30 redraw/detik.
  - **Software WARP (`--software`):** baseline 1.53 MB → tampil 16.02 MB → setelah hide 8.66 MB → setelah 20 siklus 12.57 MB. CPU saat tampil: **1.56%** @ 1 redraw/detik, **74.16%** @ 30 redraw/detik.
- **Screenshot untuk dilihat pemilik:** `design/r1-proto.png` (dan bisa coba jalankan langsung `cargo run --release --example d2d_proto`, lalu minimize/restore jendela).

### Yang perlu dicek / diputuskan pemilik
1. **Cek visual `design/r1-proto.png`:** apakah tampilan glow bundles Direct2D ini sudah cukup cocok untuk lanjut ke R2–R4?
2. **Keputusan target RAM di tray (penting sebelum R2):**
   - Pada Direct2D **Hardware GPU** di dalam proses yang sama dengan tray, setelah jendela pernah dibuka lalu disembunyikan, driver GPU Windows tetap menahan ~25–28 MB Private Bytes di proses (sehingga total tray NetWatch nanti kemungkinan ~35–42 MB, melebihi target ≤ 20 MB di P2, walaupun CPU-nya sangat ringan 0.16%).
   - Tiga opsi untuk dipilih pemilik:
     - **Opsi A (paling sederhana):** Pakai Hardware Direct2D di proses yang sama, dan naikkan target RAM tray setelah jendela pernah dibuka menjadi ~35–45 MB (CPU super ringan 0.16%, hover 30–60 fps mulus).
     - **Opsi B (hemat RAM di proses yang sama):** Pakai Software Direct2D (`D2D1_RENDER_TARGET_TYPE_SOFTWARE`) untuk chart (~16 MB saat buka, ~9–12.5 MB ekstra saat hide, 1.56% CPU @ 1 fps; cocok jika grafik hanya redraw 1×/detik + cache bitmap untuk hover).
     - **Opsi C (tray benar-benar ~15 MB + GPU penuh):** Pisahkan proses UI dari proses capture/tray; saat jendela ditutup/disembunyikan, proses UI benar-benar exit sehingga driver GPU ikut hilang 100% dari RAM (arsitektur sedikit lebih kompleks karena perlu IPC).

---

## Laporan Gemini (IPC)

Semua task lapisan IPC (**I1** dan **I2**) selesai dikerjakan di branch `gemini/ipc` (dibuat dari `devel`, belum di-push; `main`, `src/main.rs`, dan `src/ui/*` tidak disentuh).

| Task | Status | Commit | File berubah / baru | Test ditambah | Catatan |
|---|---|---|---|---|---|
| I1 | ☑ | `ffcc369` | `src/ipc/mod.rs`, `src/ipc/protocol.rs`, `src/lib.rs`, `src/model.rs`, `src/stats.rs`, `src/logger.rs` | 8 unit test (`roundtrip_all_core_to_ui_variants`, `roundtrip_all_ui_to_core_variants`, `validate_hello_checks_protocol_version`, `connection_dto_from_trait_and_conversion`, `read_frame_rejects_truncated_frames`, `read_frame_rejects_oversized_length_without_allocating`, `read_frame_rejects_garbage_json`, `snapshot_with_5000_connections_serializes_and_reports_size`) | Enum `CoreToUi` & `UiToCore`, DTO `ConnectionDto` (`From<&Connection>` + `from_connection` + `to_connection`), `SnapshotDto`, `AlertDto`, `VERSION = 1`, framing `u32` LE + JSON dengan batas 16 MiB dicek sebelum alokasi. |
| I2 | ☑ | `4e2e8ec` | `Cargo.toml`, `src/ipc/mod.rs`, `src/ipc/pipe.rs` | 6 unit test (`default_pipe_name_contains_session_id`, `client_connects_and_exchanges_messages_both_ways`, `second_client_is_refused_while_first_is_connected`, `client_with_wrong_pid_is_refused_and_server_keeps_waiting`, `server_accepts_new_client_after_first_disconnects`, `second_server_on_same_name_fails_due_to_first_pipe_instance`) | `PipeServer` & `connect` memakai Win32 named pipe (`FILE_FLAG_OVERLAPPED` + reader thread + `mpsc` agar kirim snapshot & terima perintah tidak pernah deadlock). Keamanan produksi: `PipeSecurity::AdminsOnly` (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`), `FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, `nMaxInstances = 1`, cek `GetNamedPipeClientProcessId`. |

### Verifikasi build & test
- `cargo test` — **25/25 lulus** (tanpa admin/UAC; 11 test lama + 8 test I1 + 6 test I2, jalan ~0.36 detik).
- `cargo build --release` — lulus tanpa warning.
- `cargo build --release --examples` — lulus tanpa warning.

### Ukuran Snapshot untuk 5.000 koneksi
- Hasil tes `snapshot_with_5000_connections_serializes_and_reports_size`: **3.214.242 byte (~3,07 MiB / 3,21 MB)** per frame JSON (termasuk 5.000 `ConnectionDto`, `EventRateSnapshot` 60 detik, dan `ProcessByteSnapshot` 50 proses).
- **Perhatian untuk masa depan (> 2 MB):** ukurannya masih jauh di bawah batas keras 16 MiB dan lewat named pipe lokal tetap cepat, tetapi mengirim ~3 MB JSON tiap 1 detik saat ada 5.000 koneksi aktif bisa terasa di CPU (serialisasi/deserialisasi JSON) maupun alokasi memori sementara. Sesuai instruksi, diffing/kompresi **belum** dibuat sekarang; jika nanti uji performa P2 menunjukkan penggunaan CPU naik saat ribuan koneksi aktif, opsi paling bersih adalah mengirim diff koneksi (hanya yang berubah) atau menurunkan frekuensi snapshot penuh.

### Pertanyaan terbuka / catatan untuk S1 & pemilik
1. **Review & merge:** `gemini/ipc` siap di-review dan di-merge ke `devel` sebelum **S1** mulai memasang IPC ke `src/main.rs` dan mode `--ui`.
2. **Alur spawn & PID di S1:** core membuat `PipeServer::bind_production()` *sebelum* men-spawn `netwatch.exe --ui`, lalu mengambil PID child process untuk diberikan ke `server.accept_one(ui_pid)`. Jika ada proses lain yang mencoba menyambung, server otomatis memutusnya dan tetap menunggu PID yang benar.
3. **Verifikasi mode `AdminsOnly`:** unit test I2 menguji seluruh jalur pipe dengan `PipeSecurity::CurrentUser` agar bisa jalan tanpa UAC. Saat **S1** / **P3** dijalankan sebagai Administrator, pastikan `PipeServer::bind_production()` + `connect_production()` diuji sekalian dengan proses UI yang di-spawn core.
4. **Pertimbangan payload 5.000 koneksi (~3,07 MiB):** apakah di S1 nanti core perlu membatasi jumlah koneksi historis yang dikirim per snapshot, atau cukup evaluasi dulu saat uji performa P2?

## Laporan Gemini (R3 layout)

- **Status:** Selesai untuk bagian **G** dari task **R3** (lapisan bentuk portabel + 4 layout grafik Rust murni + unit test + preview SVG). Siap disambung ke backend Direct2D (bagian **C**).
- **Branch:** `gemini/R3-layout` (dari `devel`, belum di-push, `main` dan file `src/ipc/*` tidak disentuh).
- **Commits:**
  - `12915eb` — `R3: add portable shapes vocabulary, events layout, and wire d2d_proto`
  - `1d93718` — `R3: implement beams, flow, and proc_traffic layouts with unit tests`
  - `d6b3008` — `R3: add SVG preview example and generated layout previews`
  - *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*
- **File baru / berubah:**
  - `src/ui/shapes.rs` — kosa kata bentuk portabel tanpa import `windows`: `Point`, `Rect`, `Color`, `BlendMode { Normal, Additive }`, `DashKind`, `FontWeight`, `TextAlign`, `GradientStop`, `Brush { Solid, LinearGradient, RadialGradient }`, `Stroke`, `CubicSegment`, `PathSegment`, `Shape { Line, Polyline, Path, Rect, RoundRect, Circle, Text }`, helper `catmull_rom_to_beziers` / `catmull_rom_to_path`, dan validator `all_shapes_finite`.
  - `src/ui/layout/mod.rs` — registrasi 4 modul layout + helper deterministik `Lcg` (Park-Miller), `sanitize_f32`, `format_bytes_short`, dan test ketahanan input NaN/Inf.
  - `src/ui/layout/events.rs` — port grafik events/sec "glow bundles" (Versi B) dari `d2d_proto.rs`, lengkap dengan `EventsData::from_snapshot`, hit-test plot, dan readout hover per detik.
  - `src/ui/layout/beams.rs` — port grafik "Connection activity · 60 min" (pita proses 60 menit di atas, penggaris risiko 0–100 di kiri, beam per alert dengan jumlah serat `round(10 + min(conns, 40) * 1.3)`, gradien vertikal per serat, ujung bercahaya radial, label 3 baris, hover beam → sorot beam + redupkan beam lain + isi `BeamHoverCard`, dan hover pita proses → sorot strand terdekat).
  - `src/ui/layout/flow.rs` — port panel Overview "Processes → Destinations" (kartu proses dengan hatch diagonal + 3 meter verdict, kartu tujuan dengan ikon vektor + badge pill, dan kurva Bezier penghubung 1 garis glow untuk SUS/UNUSUAL atau 4 garis tipis untuk Normal, plus highlight hover).
  - `src/ui/layout/proc_traffic.rs` — port grafik "Traffic · last 60 min" dari `drawProcChart` (area gradien + garis glow untuk received biru `#5cc8ff` dan sent oranye `#ffb27a`, grid putus-putus, label sumbu, dan crosshair hover).
  - `src/ui/mod.rs` — hanya menambah `pub mod layout;` dan `pub mod shapes;` (file UI lain tidak diubah).
  - `examples/d2d_proto.rs` — sekarang memakai `netwatch::ui::shapes` dan `netwatch::ui::layout::events` (duplikat modul layout dihapus; build & kedua test tetap lulus).
  - `examples/layout_svg.rs` — renderer SVG ringan tanpa crate baru untuk menghasilkan preview semua 4 layout memakai data contoh dari `design/mockup/index.html`.
  - `design/layout-preview/events.svg`, `beams.svg`, `flow.svg`, `proc_traffic.svg` — hasil render SVG yang bisa langsung dibuka di browser.
- **Verifikasi build & test:**
  - `cargo build --release` — lulus (0 warning)
  - `cargo build --release --examples` — lulus (0 warning)
  - `cargo test` — **30/30 lulus** (19 test baru di `ui::shapes` dan `ui::layout::*`: Catmull-Rom, deteksi NaN/Inf, jumlah serat `f(conns)` + batas 40, posisi ujung beam `f(score)` di penggaris risiko 0/50/100, hover beam + dimming + hover card, hover ribbon, determinisme antar frame, hit-test & kurva `flow`, area & hover `proc_traffic`, data kosong, dan ukuran nol/kecil tanpa panic/NaN/Inf).
  - `cargo test --examples` — **3/3 lulus** (`d2d_proto` 2 test + `layout_svg` 1 test).
- **Preview SVG untuk dibuka di browser:**
  - `design/layout-preview/events.svg` (820×210)
  - `design/layout-preview/beams.svg` (526×756)
  - `design/layout-preview/flow.svg` (820×600)
  - `design/layout-preview/proc_traffic.svg` (960×160)
- **Perbedaan jujur dibanding `design/mockup/index.html`:**
  1. **Ikon di `flow.rs`:** kartu tujuan memakai ikon lingkaran konsentris vektor (bukan emoji Unicode `⚠` / `◎`) agar tampilan konsisten di Direct2D dan SVG tanpa bergantung pada font emoji. Selain itu, link tunggal SUS/UNUSUAL dipusatkan tepat di titik jangkar kartu (`offset = 0`), bukan bergeser `-4.5 px` seperti efek samping loop JS mockup.
  2. **Label sumbu Y di `proc_traffic.rs`:** ruang kosong 34–44 px di kiri grafik diisi label ukuran ringkas (`0`, `442 KB`, `884 KB`) agar skala langsung terbaca, plus crosshair & titik sorot saat hover.
  3. **Kartu hover & determinisme di `beams.rs`:** wobble serat di-seed deterministik dari `alert.id` (bukan satu PRNG global berurutan) supaya beam tidak berkedip saat alert baru masuk; kode negara (`cc`) tidak ditampilkan di label (mengikuti draw loop mockup & keputusan GeoIP B10 yang masih terbuka); kartu detail hover dikembalikan sebagai struct data `BeamHoverCard` (bukan digambar langsung di dalam kanvas beam) supaya layer UI R4/V1 bisa menggambarnya di atas kaca.
  4. **Seri di `events.rs`:** mendukung seluruh 7 `EventKind` termasuk `WFP 5157` (mockup hanya menggambar 6 seri), dan menambah garis crosshair tipis saat hover.
  5. **Aproksimasi di preview SVG:** efek additive blend memakai CSS `mix-blend-mode: plus-lighter` (fallback `screen`), halo garis memakai 3 lapisan stroke lebar ber-alpha rendah (sama seperti pendekatan R1 tanpa bitmap blur), dan belum ada efek kaca/mata latar belakang (masuk R4).
- **Pertanyaan terbuka untuk pemilik / tahap C:**
  1. Cek visual 4 file di `design/layout-preview/*.svg` di browser: apakah proporsi, warna, dan kepadatan glow sudah cocok dengan `design/mockup/index.html`?
  2. Untuk `BeamHoverCard` di `beams.rs`, apakah nanti mau digambar langsung lewat helper `Vec<Shape>` di layer layout ini, atau digambar oleh komponen overlay di R4/V1?
  3. Untuk `flow.rs`, apakah pemotongan daftar (misal maksimal 4 proses & 8 tujuan seperti mockup) cukup dilakukan di sisi caller saat menyiapkan `FlowData`, atau perlu opsi `max_items` di dalam `layout_flow`?

---

## Laporan Gemini (S1)

- **Status:** Implementasi pemisahan dua proses (**core** + **UI `--ui`**) selesai dibangun dan lulus seluruh build release serta unit test (`◐` menunggu uji manual oleh pemilik sebagai Administrator karena `netwatch.exe` butuh hak admin).
- **Branch:** `gemini/S1` (dibuat dari `devel`, belum di-push; `main`, `src/ui/shapes.rs`, dan `src/ui/layout/*` tidak disentuh).
- **Commits:**
  - `2eb8d93` — `S1: bump IPC protocol to v2 and add Clear/ApplySettings aggregator support`
  - `40da3e9` — `S1: split core and --ui processes with tray host, IPC server, and pipe-backed UI`
  - *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*

### File baru & berubah
- **Baru:**
  - `src/cli.rs` — parsing argumen baris perintah (`LaunchMode::Core` vs `LaunchMode::Ui` untuk `--ui`).
  - `src/core_ipc.rs` — thread IPC sisi core: memakai `PipeServer` yang di-bind sekali saat startup, tidur penuh (0 snapshot / 0 polling) saat tidak ada UI terbuka, spawn `current_exe --ui` + `accept_one_timeout(child_pid, 10 dtk)`, kirim `SettingsChanged` + `Snapshot` tiap 1 detik (buffer dipakai ulang dan langsung di-drop/dibebaskan saat UI tutup/`Bye`), teruskan `Alert`, fokuskan UI (`AllowSetForegroundWindow` + `CoreToUi::Focus`), tutup UI saat core keluar (`CoreToUi::Shutdown`), plus `WfpController` & pemetaan murni `map_ui_command`.
  - `src/tray_host.rs` — jendela tersembunyi ringan (`NetWatchCoreHost`, tanpa `WS_VISIBLE`, tanpa ListView/Direct2D) di proses core untuk menampung `TrayManager`, update warna ikon tray (Hijau/Kuning/Merah) tanpa menyalin `Vec<Connection>`, kirim balloon Suspicious, handle menu tray (Open, Jeda/Lanjutkan, Folder Log, WFP Audit, Keluar), dan terima `WM_RESTORE_INSTANCE` dari instance kedua.
  - `src/core_app.rs` — orkestrasi startup & shutdown bersih proses core (single-instance mutex, `PipeServer::bind_production()`, dialog WFP audit saat startup, ETW, snapshot, aggregator, reconciler, thread IPC, tray host, dan revert WFP audit policy saat keluar).
  - `src/ui/app.rs` — titik masuk proses UI (`--ui`): konek lewat `connect_production()`, tampilkan dialog `"NetWatch core is not running"` jika core tidak aktif, kirim `Hello`, lalu jalankan jendela utama.
- **Berubah:**
  - `src/ipc/protocol.rs` — naikkan `VERSION` ke `2`; tambah `CoreToUi::Focus`, `CoreToUi::Shutdown`, `UiToCore::SetWfpAudit(bool)`, `SnapshotDto::fill_from_shared_state` (dengan penyusutan kapasitas setelah `Clear`), dan `write_frame_with_buf`.
  - `src/ipc/pipe.rs` — tambah `PipeConnection::send_with_buf` dan perbaiki race kecil di test `server_accepts_new_client_after_first_disconnects` agar menunggu client 2 membaca sebelum `DisconnectNamedPipe`.
  - `src/model.rs`, `src/logger.rs`, `src/aggregator.rs` — tambah `ConnEvent::Clear`, `ConnEvent::ApplySettings(SettingsConfig)`, dan `JsonlLogger::set_retention_days` (tetap diproses walau sedang dijeda).
  - `src/ui/window.rs` — dipindah penuh ke proses UI: membaca `CoreToUi` lewat `ClientConnection::try_recv()`, mengirim perintah (`TrustProcess`, `TrustDestination`, `SetSettings`, `Bye`) lewat pipe, menampilkan status `"Disconnected from NetWatch core"` dan berhenti update jika pipe putus, serta **menutup jendela = keluar proses UI** (bukan hide ke tray).
  - `src/ui/mod.rs`, `src/lib.rs`, `src/main.rs` — daftarkan modul baru dan arahkan `main.rs` ke `run_core_process()` atau `run_ui_process()` sesuai `parse_launch_mode`.

### Verifikasi build, test & cek statis
- `cargo test` — **52/52 lulus** (0 gagal, 0 warning), termasuk 8 unit test baru:
  - `cli::tests::no_args_defaults_to_core`, `ui_flag_selects_ui_mode`, `unknown_args_stay_in_core_mode`
  - `core_ipc::tests::maps_every_ui_command_to_expected_core_action`
  - `core_ipc::tests::snapshot_from_shared_state_copies_fields_and_shrinks_after_clear`
  - `core_ipc::tests::handle_ui_command_executes_actions_over_local_pipe` (uji end-to-end semua perintah UI→core lewat named pipe lokal)
  - `tray_host::tests::compute_tray_status_prioritizes_red_over_yellow_over_green`
  - `aggregator::tests::clear_and_apply_settings_work_even_when_paused`
- `cargo test --examples` — **3/3 lulus**.
- `cargo build --release` — lulus, **0 warning**.
- `cargo build --release --examples` — lulus, **0 warning**.
- **Cek statis modul core:** grep `Direct2D|D2D1|d3d|DirectWrite|Dxgi|WC_LISTVIEWW|ICC_LISTVIEW_CLASSES` di seluruh modul core bersih (0 kode/import); `target/release/netwatch.exe` terverifikasi masih memuat manifest `requireAdministrator` dan tidak mereferensikan `d2d1.dll`, `dwrite.dll`, `d3d11.dll`, maupun `dxgi.dll`.

### Checklist uji manual untuk pemilik (jalankan sebagai Administrator)
Jalankan `target\release\netwatch.exe` (UAC admin) lalu cek urutan ini:
1. **Startup di tray:** tidak ada jendela yang langsung terbuka; ikon NetWatch muncul di system tray dan hanya ada 1 proses `netwatch.exe` di Task Manager (~15 MB RAM).
2. **Buka UI dari tray:** klik kiri / double-click ikon tray (atau klik kanan → *Buka NetWatch*) → muncul proses kedua `netwatch.exe --ui` dan jendela menampilkan koneksi live (filter, pencarian, tema, status bar bekerja normal).
3. **Tutup jendela → proses UI hilang:** klik tombol `X` pada jendela → proses `netwatch.exe --ui` langsung hilang dari Task Manager, proses core tetap jalan di tray, dan RAM core tetap rendah (~15–20 MB).
4. **Buka/tutup berulang 20×:** buka lalu tutup jendela 20 kali berturut-turut → pastikan tidak ada kebocoran RAM di proses core dan tidak ada proses `netwatch.exe` yatim yang tertinggal.
5. **Second launch fokuskan UI:** saat UI sedang terbuka di belakang jendela lain (atau di-minimize), jalankan `netwatch.exe` lagi → jendela UI yang ada langsung naik ke depan (tidak membuat jendela kedua). Saat UI sedang tertutup, menjalankan `netwatch.exe` kedua kalinya harus membuka UI.
6. **Tombol Trust:** klik kanan satu baris koneksi → *Percayai proses ini* / *Percayai tujuan ini* → verdict baris berubah menjadi `APP` dan tersimpan ke `whitelist.toml`.
7. **Pause / Resume:** klik kanan tray → *Jeda Pemantauan* → status bar di UI menampilkan `[JEDA]` dan koneksi baru tidak bertambah; klik *Lanjutkan Pemantauan* → kembali normal.
8. **Uji `--ui` tanpa core & core mati:** saat core belum jalan, jalankan `target\release\netwatch.exe --ui` manual → muncul dialog `"NetWatch core is not running"` lalu keluar. (Opsional: jika proses core di-End Task saat UI terbuka, UI menampilkan `"Disconnected from NetWatch core"` dan berhenti update.)
9. **Exit bersih & restore WFP audit:** klik kanan tray → *Keluar* (coba saat UI sedang terbuka) → jendela UI ikut tertutup bersih, ikon tray hilang, tidak ada proses `netwatch.exe` tersisa, dan jika sebelumnya WFP audit diaktifkan lewat NetWatch, cek `auditpol /get /subcategory:"Filtering Platform Connection"` sudah kembali ke kondisi semula.

### Risiko & pertanyaan terbuka
1. **Uji `AdminsOnly` + spawn elevated belum dijalankan langsung:** karena lingkungan ini tidak boleh menjalankan `netwatch.exe` sebagai admin, jalur `PipeServer::bind_production()` + `connect_production()` (DACL `SY`/`BA` + verifikasi PID child) perlu dikonfirmasi lewat checklist manual di atas.
2. **Startup diam di tray vs langsung buka UI:** sesuai spesifikasi S1 (*"No visible window"* di core, *"tray icon appears, Open shows window"*), core sekarang mulai diam di tray sampai user klik ikon tray atau menjalankan `netwatch.exe` lagi. Jika pemilik ingin jendela otomatis terbuka saat pertama kali diluncurkan, cukup tambahkan satu `ipc_tx.send(IpcControl::OpenOrFocusUi)` saat startup core.
3. **Payload snapshot besar (catatan dari I1/I2):** buffer snapshot kini dipakai ulang saat UI terbuka dan dibebaskan total saat UI tutup, namun jika suatu saat ada >5.000 koneksi aktif terus-menerus sambil UI terbuka, pengiriman ~3 MB JSON/detik tetap perlu dipantau di tahap P2.
4. **Satu executable untuk core & UI:** ketika Direct2D ditambahkan ke `src/ui/d2d.rs` di R2 nanti, pastikan pemanggilan DLL Direct2D/DWrite tidak memicu load DLL di startup core (misalnya pakai `/DELAYLOAD:d2d1.dll` & `/DELAYLOAD:dwrite.dll` atau `LoadLibraryW` di proses UI saja), karena jika DLL di-import secara statis di satu binary yang sama, Windows loader bisa memuat `d2d1.dll` ke proses core juga! Ini catatan penting sebelum R2.

## Laporan Gemini (R2)

- **Status:** Selesai untuk bagian backend Direct2D (`src/ui/d2d.rs`), migrasi `examples/d2d_proto.rs`, helper kartu hover `layout_beam_hover_card`, dan 5 preview PNG (`◐` di tabel R2: backend selesai, tinggal disambungkan ke jendela proses `--ui` setelah S1 merge).
- **Branch:** `gemini/R2` (dari `devel`, belum di-push; `main`, `src/main.rs`, `src/ui/window.rs`, dan `src/ui/tray.rs` tidak disentuh).
- **Commits:**
  - `630159c` — `R2: add Direct2D backend (ui::d2d) and migrate d2d_proto`
  - `965a858` — `R2: add BeamHoverCard layout, layout_png example, and preview PNGs`
  - *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*
- **File baru / berubah:**
  - `src/ui/d2d.rs` — backend Direct2D + DirectWrite untuk `&[Shape]` (hanya dipakai di proses UI):
    - Bagian device-independent: `ID2D1Factory1`, `IDWriteFactory`, stroke style solid/grid/mark, pengukuran rasio baseline Segoe UI sekali saat init, dan cache `IDWriteTextFormat` dengan kunci `(size, weight)`.
    - Bagian per-target: `ID2D1HwndRenderTarget` + `ID2D1DeviceContext` (`D2D1_PRIMITIVE_BLEND_ADD` aktif; bila tidak tersedia, otomatis fallback ke normal blend dan mencetak peringatan), brush solid yang dipakai ulang, serta cache linear/radial gradient brush (kunci stop warna, dibatasi 128 entri agar tidak tumbuh tanpa batas). Buffer sementara UTF-16/titik/stop dipakai ulang antar frame.
    - Pemulihan otomatis saat `D2DERR_RECREATE_TARGET` (lepas dan buat ulang target HWND tanpa membongkar factory).
    - Mode offscreen PNG lewat WIC: `render_png(shapes, size, dpi, path)` dan `D2dRenderer::render_to_png(...)`.
    - API publik bersih tanpa membocorkan tipe `windows` kecuali `HWND` pada `attach(hwnd)` (`resize`, `set_dpi`, `set_clear_color`, `target_size_dip`, `additive_supported`, `draw`, `detach`).
  - `src/ui/mod.rs` — hanya menambah 1 baris `pub mod d2d;`.
  - `src/ui/layout/beams.rs` — murni tambahan: fungsi baru `layout_beam_hover_card(&BeamHoverCard) -> Vec<Shape>` untuk menggambar kartu kaca hover (bayangan halus, latar gelap transparan, border tipis sesuai verdict, garis gradien di bawah endpoint, baris detail, dan pil merah `Risk score`) + pengecekan di unit test.
  - `examples/d2d_proto.rs` — dimigrasikan ke `netwatch::ui::d2d::D2dRenderer` (~826 baris kode D2D/WIC duplikat dihapus; mode interaktif, `--bench`, `--software`, dan `--png` tetap jalan).
  - `examples/layout_png.rs` — contoh penghasil 5 PNG preview memakai `d2d::render_png` dan data contoh yang sama dengan `examples/layout_svg.rs`.
  - `design/layout-preview/events.png`, `beams.png`, `beams-hover.png`, `flow.png`, `proc_traffic.png` — 5 hasil render Direct2D.
- **Verifikasi build, test, dan benchmark:**
  - `cargo test` — **47/47 lulus** (0 warning), termasuk 3 test baru di `ui::d2d`: `render_png_draws_every_shape_variant_and_brush_type`, `text_format_cache_reuses_same_size_and_weight`, `standalone_render_png_respects_dpi_scaling` (cek 144 DPI = 1,5× piksel di header PNG).
  - `cargo test --examples` — **4/4 lulus** (`d2d_proto` 2 test, `layout_png` 1 test, `layout_svg` 1 test).
  - `cargo build --release` — lulus (0 warning).
  - `cargo build --release --examples` — lulus (0 warning).
  - `cargo run --release --example d2d_proto -- --png ...` — lulus (`additive_blend=true`).
  - `cargo run --release --example d2d_proto -- --bench` (Hardware GPU, via `ui::d2d`):
    - `D2D1_PRIMITIVE_BLEND_ADD`: **true**
    - Private Bytes: baseline `1.64 MB` → tampil 120 frame `60.98 MB` (R1: `60.99 MB`) → setelah hide `26.37 MB` (R1: `26.91 MB`) → setelah 20 siklus show/hide `32.22 MB` (plateau di siklus 10/15/20: `31.80 / 32.10 / 32.22 MB`).
    - CPU saat tampil: **0.62%** @ 1 redraw/detik (`62.5 ms` / 10 dtk), **5.93%** @ 30 redraws/detik (`593.8 ms` / 10 dtk — lebih dari 2× lebih ringan dibanding R1 `12.80%` karena cache brush/font & buffer scratch dipakai ulang).
- **Preview PNG untuk dicek visual:**
  - `design/layout-preview/events.png` (820×210)
  - `design/layout-preview/beams.png` (526×756)
  - `design/layout-preview/beams-hover.png` (526×756, hover `updater_x.exe` SUS + kartu kaca `Suspicious connection`)
  - `design/layout-preview/flow.png` (820×600)
  - `design/layout-preview/proc_traffic.png` (960×160)
- **Perbedaan jujur dibanding SVG preview dan mockup (`design/mockup/index.html`):**
  1. **Efek blur kaca & latar belakang mata:** `beams-hover.png` memakai kartu gelap semi-transparan bergradien (terlihat garis beam redup di baliknya), tetapi belum memakai `backdrop-filter: blur(18px)` sungguhan maupun latar mata biru DWM/Mica (memang masuk task R4).
  2. **Posisi kartu hover di `beams-hover.png`:** `card_rect` dari `build_hover_card` (`beam.x + 40`) sedikit menimpa bagian kanan teks label `203.0.113.77` milik beam yang sedang di-hover (perilaku sama seperti formula JS mockup `hot.x + 40`; `build_hover_card` tidak diubah agar perubahan di `beams.rs` tetap murni aditif).
  3. **Judul kartu hover:** mockup HTML memakai `text-transform: uppercase` + dua baris (`SUSPICIOUS\nCONNECTION`), sedangkan `layout_beam_hover_card` menampilkan satu baris `"Suspicious connection"` sesuai `BeamHoverCard.title` dan spesifikasi R2.
  4. **Additive blending & halo:** di Direct2D (`D2D1_PRIMITIVE_BLEND_ADD`), pendaran puncak grafik `events.png` dan ujung beam `beams.png` terlihat lebih halus dan konsisten daripada SVG (`mix-blend-mode: plus-lighter` yang hasilnya bisa beda antar browser). Garis `Polyline` pada pita atas `beams.png` digambar sebagai satu `ID2D1PathGeometry` sehingga mulus tanpa titik terang di tiap simpul.
  5. **Perbedaan bawaan dari layout R3:** sama seperti laporan R3 (ikon lingkaran konsentris vektor di `flow.png` alih-alih emoji Unicode, label sumbu Y byte di `proc_traffic.png`, dan seri ke-7 `WFP 5157` di `events.png`).
- **Pertanyaan terbuka untuk pemilik / tahap R4 & V1:**
  1. Cek visual 5 PNG di `design/layout-preview/*.png` (terutama `beams-hover.png`): apakah gaya kartu kaca `Suspicious connection` dan jarak posisinya terhadap label beam sudah pas, atau sebaiknya `build_hover_card` nanti menggeser kartu sedikit lebih ke kanan/atas supaya label `203.0.113.77` tidak tertutup?
  2. Saat menyambungkan `D2dRenderer` ke jendela UI (R4/V1) yang punya efek DWM Mica/Acrylic di belakang panel, apakah `clear_color` perlu mendukung `alpha = 0.0` (transparan di atas kompositor DWM / `DirectComposition`) atau cukup `HwndRenderTarget` opaque dulu untuk tahap awal?
  3. Untuk mode **Simple** di V6 (RDP / tanpa GPU), apakah `D2dRenderer::new_with_software(true)` sudah cukup atau perlu opsi tambahan di `D2dRenderer` untuk mematikan `glow_halo`?

---

## Laporan Gemini (R4+V1)

- **Status:** Implementasi **R4** (kerangka jendela baru Direct2D + kaca buram), **V1** (tab Overview tersambung ke snapshot + perbaikan posisi hover card beam), dan **V2-light** (tab Connections memakai ListView gelap di dalam frame baru + tab Processes/Log/Settings *"Coming soon"*) selesai dibangun, diuji, dan diverifikasi `dumpbin` serta screenshot 1440×900 (`◐` menunggu uji manual pemilik sebagai Administrator karena `netwatch.exe` butuh hak admin).
- **Branch:** `gemini/R4` (dibuat dari `devel`, belum di-push; `main` dan history lama tidak disentuh).
- **Commits:**
  - `c9e8e88` — `R4: rebuild --ui window frame with D2D frosted glass, core RAM IPC, V1 Overview, and V2-light Connections`
  - `be99ce9` — `V1: add offline ui_preview example and 1440x900 UI preview PNGs`
  - *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*

### File baru & berubah
- **Baru:**
  - `src/ui/layout/frame.rs` — layout murni + hit-test kerangka jendela (latar radial gelap/terang, mata latar `eye-bg.png`, top bar logo + **NET** tebal / **WATCH** tipis, pil tab `Overview · Connections · Processes · Log` dengan titik hijau aktif, tombol ikon vektor Pause / Tema / Settings, helper panel kaca buram `push_glass_panel`, stub *"Coming soon"*, dan status bar bawah) + 4 unit test.
  - `src/ui/overview.rs` — konverter murni `SnapshotDto -> FlowData / BeamsData / EventsData / StatusBarData` (batas 4 proses, 8 tujuan, 7 beam, 10 strand, prioritas SUS/UNUSUAL, pengelompokan burst) + kompositor grid Overview 3 panel + tooltip hover pita proses & events/s + 4 unit test.
  - `src/ui/panels.rs` — layout murni toolbar tab Connections (chip filter All/SUS/UNUSUAL/WIN/APP dengan jumlah, Mode Live/History, Hide loopback, posisi kotak ListView) + renderer tabel offscreen untuk `--png` + 1 unit test.
  - `src/ui/data_source.rs` — trait `UiDataSource` (`PipeDataSource` untuk `--ui` produksi, dan bisa diisi demo oleh `examples/ui_preview.rs`).
  - `examples/ui_preview.rs` — preview mandiri tanpa admin/pipe memakai kode jendela yang sama dengan `--ui`, mendukung mode interaktif dan `--png <dir>` (1440×900) + 1 test.
  - `design/ui-preview/overview.png`, `overview-hover.png`, `connections.png`, `processes.png`, `overview-light.png` — 5 screenshot Direct2D 1440×900.
- **Berubah:**
  - `src/ipc/protocol.rs`, `src/core_ipc.rs` — protokol IPC naik ke `VERSION = 3`, tambah `SnapshotDto.core_ram_bytes` (diisi working set proses **core** lewat `GetProcessMemoryInfo` agar status bar menampilkan RAM core yang paling dipedulikan pemilik).
  - `src/ui/shapes.rs` — tambah `ImageAsset { Logo, EyeBg }`, `Shape::Image`, `Shape::PushClipRoundRect`, `Shape::PopClip`, `translate_shapes`, dan `remap_shapes_for_light_theme`.
  - `src/ui/d2d.rs` — embed `design/mockup/logo.png` & `eye-bg.png` dengan `include_bytes!`, decode via WIC (hanya di proses `--ui`), terapkan filter warna CSS mockup (`invert`/`sepia`/`hue-rotate`/`saturate`/`brightness`) pada buffer PBGRA, dukung blur kaca sungguhan via `CLSID_D2D1GaussianBlur` (`ID2D1DeviceContext`) + clip rounded rect `PushLayer`, + 1 unit test baru.
  - `src/ui/layout/beams.rs` — perbaiki `build_hover_card` supaya kartu hover memilih posisi (prioritas kanan/atas, di-clamp di dalam panel) yang **tidak menutupi label 3 baris milik beam yang di-hover** + unit test untuk semua posisi beam.
  - `src/ui/theme.rs` — tambah DWM Mica title bar (`DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_MAINWINDOW`, fallback ke `DWMWA_CAPTION_COLOR` di Windows 10) dan selaraskan warna baris ListView gelap dengan tint mockup.
  - `src/ui/window.rs` — rombak total memakai `D2dRenderer` + `UiDataSource`, per-monitor DPI v2, pindah 5 tab, ListView virtual gelap muncul hanya di tab Connections (tersembunyi di tab lain), redraw hanya saat snapshot baru (1×/dtk) atau hover berubah (tanpa loop 60 fps), teks UI bahasa Inggris.
  - `src/ui/mod.rs`, `Cargo.toml` (tambah feature flag `Win32_UI_Input_KeyboardAndMouse` untuk `TrackMouseEvent`, tanpa crate baru), `build.rs` (hapus `/DELAYLOAD:windowscodecs.dll` karena WIC dipanggil via COM `CoCreateInstance` sehingga tidak punya PE import — warning `LNK4199` hilang 100%), `examples/layout_svg.rs` (tangani varian `Shape` baru).

### Verifikasi build, test & cek memori (`dumpbin`)
- `cargo test` — **66/66 lulus** (0 gagal, 0 warning; termasuk 10 unit test baru untuk R4/V1).
- `cargo test --examples` — **5/5 lulus** (`d2d_proto` 2, `layout_png` 1, `layout_svg` 1, `ui_preview` 1).
- `cargo build --release` — lulus, **0 warning** (semua warning `LNK4199` sudah bersih).
- `cargo build --release --examples` — lulus, **0 warning**.
- **`dumpbin /dependents` & `dumpbin /imports` pada `target\release\netwatch.exe`:**
  - **Normal imports:** hanya DLL standar OS/capture (`kernel32.dll`, `user32.dll`, `comctl32.dll`, `gdi32.dll`, `tdh.dll`, `iphlpapi.dll`, `wevtapi.dll`, `wintrust.dll`, `crypt32.dll`, `ole32.dll`, `shell32.dll`, `dwmapi.dll`, `uxtheme.dll`, `psapi.dll`, dll.). **Tidak ada** `d2d1.dll`, `dwrite.dll`, `windowscodecs.dll`, `d3d11.dll`, maupun `dxgi.dll`.
  - **Delay load imports:** hanya `d2d1.dll` dan `dwrite.dll`.
  - **WIC (`windowscodecs.dll`):** diaktifkan murni lewat COM `CoCreateInstance(&CLSID_WICImagingFactory)` di dalam `src/ui/d2d.rs` (hanya dipanggil proses `--ui`), sehingga tidak pernah dimuat ke proses core.

### Preview PNG (1440×900, tanpa admin)
- `design/ui-preview/overview.png` — Tab Overview (tema gelap, kaca buram di atas mata biru blur, 4 proses → 8 tujuan, 7 beam, grafik events/s, status bar bawah).
- `design/ui-preview/overview-hover.png` — Tab Overview saat hover beam `updater_x.exe` (kartu `Suspicious connection` tampil bersih di kanan/atas tanpa menutupi label `203.0.113.77`).
- `design/ui-preview/connections.png` — Tab Connections (toolbar filter chip + warna tint baris per verdict).
- `design/ui-preview/processes.png` — Tab Processes (panel kaca buram + `"Coming soon"`).
- `design/ui-preview/overview-light.png` — Tab Overview tema terang (verifikasi kontras & keterbacaan).

### Perbedaan jujur dibanding `design/mockup/index.html`
1. **Posisi status bar:** metrik `"Events lost N (60 s) · WFP active · RAM x.x MB · Active connections N"` diletakkan di status bar bawah agar selalu terlihat di semua tab (di mockup HTML hanya ada di kanan header panel Events/s pada tab Overview dan footer terpisah di Connections).
2. **Tab Connections (V2-light):** saat dijalankan langsung (`--ui` / `ui_preview`), tabel memakai **Win32 virtual ListView** native di dalam panel kaca (belum ada kolom pencarian inline maupun panel detail kanan "Why flagged" — memang masuk tahap V2 penuh). Khusus pada screenshot `design/ui-preview/connections.png`, isi tabel dirender dengan Direct2D karena render offscreen WIC tidak menangkap child HWND ListView.
3. **Mica DWM di title bar:** menggunakan `DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_MAINWINDOW` untuk area title bar Windows 11 (dengan fallback warna caption `#0b1016` di Windows 10), sedangkan kanvas utama tetap digambar penuh oleh Direct2D (`opaque`) agar efek kaca buram di atas mata biru persis seperti mockup.
4. **Ikon top bar:** tombol Pause, Tema (bulan/matahari), dan Settings (gerigi) digambar dengan vektor murni (bukan karakter Unicode `⏸`/`☾`/`⚙`) supaya tajam di semua DPI tanpa tergantung font simbol Windows.
5. **Tab Processes, Log, Settings:** sementara menampilkan panel kaca buram *"Coming soon"* sesuai ruang lingkup R4+V1 (implementasi penuh di V3–V5).

### Checklist uji manual untuk pemilik
**A. Uji cepat tanpa admin (interaktif, data demo):**
```powershell
cargo run --release --example ui_preview
```
1. Cek tampilan awal tab **Overview** (logo **NET**WATCH, mata biru blur di balik panel kaca, Flow, Beams, Events/s, status bar `RAM 14.2 MB`).
2. Arahkan mouse ke beam `updater_x.exe` → kartu `Suspicious connection` muncul di atas/kanan tanpa menutupi label `203.0.113.77`; arahkan ke pita atas & grafik Events/s → tooltip muncul dan CPU kembali 0% saat mouse diam.
3. Klik tab **Connections** → ListView gelap muncul dengan warna baris SUS/UNUSUAL/NEW/WIN/APP; klik chip filter (`SUS`, `UNUSUAL`, `Hide loopback`) & klik kanan baris untuk menu Trust.
4. Klik tab **Processes**, **Log**, dan ikon **⚙ Settings** → ListView tersembunyi, muncul panel kaca *"Coming soon"*.
5. Klik ikon **Pause** (berubah kuning + ikon play) dan ikon **Tema** (berpindah gelap ↔ terang dengan teks tetap mudah dibaca).
6. Resize jendela & pindah antar monitor 100% / 150% DPI (jika ada) → layout tetap rapi tanpa buram/flicker.

**B. Uji produksi sebagai Administrator (`target\release\netwatch.exe`):**
1. Jalankan `target\release\netwatch.exe` (UAC admin) → cek Task Manager / Process Explorer bahwa hanya proses core yang berjalan (~15 MB) dan `d2d1.dll` / `dwrite.dll` / `windowscodecs.dll` **tidak** dimuat di proses core.
2. Klik ikon tray untuk membuka UI (`netwatch.exe --ui`) → tab Overview menampilkan koneksi live, flow, beam, grafik events/s, dan status bar menampilkan **RAM proses core** secara real-time.
3. Klik tombol Pause & Tema di top bar → cek efeknya tersinkron ke core (status tray ikut pause / `settings.toml` tersimpan).
4. Klik kanan baris di tab Connections → *Trust this process* / *Trust this destination* → verdict berubah jadi `APP` dan tersimpan ke `whitelist.toml`.
5. Tutup jendela (`X`) → proses `netwatch.exe --ui` langsung keluar, proses core tetap di tray dengan RAM tetap rendah.

### Pertanyaan terbuka untuk pemilik
1. **Visual 5 PNG di `design/ui-preview/*.png`:** apakah intensitas mata biru blur di balik panel kaca, proporsi 3 panel Overview, dan posisi kartu hover beam sudah cocok, atau ada yang ingin diperhalus sebelum lanjut ke **V2** (Connections penuh)?
2. **Status bar vs header Events/s:** apakah status bar bawah yang selalu tampil di semua tab sudah sesuai keinginan, atau pemilik lebih suka metrik itu hanya ada di kanan atas panel *Events per second*?
3. **Tema default:** saat `settings.toml` bernilai `theme = "system"`, UI baru saat ini memprioritaskan tema gelap mockup di startup awal kecuali user memilih `light` di settings. Apakah sebaiknya `theme = "system"` tetap mengikuti `AppsUseLightTheme` Windows secara otomatis?

---

## Laporan Gemini (V2–V5)

Keempat halaman tersisa (**V2 Connections penuh**, **V3 Processes**, **V4 Log**, dan **V5 Settings**) selesai dikerjakan berurutan di branch **`gemini/V`** (dibuat dari `devel`, belum di-push; `main` dan history lama tidak disentuh). Setiap task lulus `cargo test`, `cargo test --examples`, `cargo build --release`, dan `cargo build --release --examples` dengan **0 warning**, lengkap dengan preview PNG 1440×900.

### Status & Commit per Task

| Task | Status | Commit | Ringkasan |
|---|---|---|---|
| **V2** | ◐ | `e9d9dd6` | **Connections tab penuh:** 6 chip verdict (`All`, `Sus`, `Unusual`, `New`, `App`, `Windows`) + jumlah, toggle `Live / History`, arah `All / In / Out`, kotak cari Win32 Edit gelap, chip `Hide loopback`, ListView virtual gelap tetap dipakai, panel detail kanan 340 px (termasuk `parent_name` baru di `Connection`/`ConnectionDto`, IPC v4), bar gradien **"Why flagged"** berbobot (`reasons: Vec<(String, i32)>`), 5 tombol aksi (*Trust process*, *Trust destination*, *Open file location*, *Copy details*, *Show process* → lompat ke tab Processes), dan footer `"N rows"`. |
| **V3** | ◐ | `7c44a9d` | **Processes tab:** agregasi `processes::aggregate_processes` dikirim via `SnapshotDto.processes` (IPC v5 — hanya dihitung di core saat proses UI terhubung), daftar kiri 380 px dengan filter + sort `Risk / Traffic / Name` + bar trafik biru, header identitas (inisial, nama, badge verdict, path, tag `unsigned`/`LOLBin`/`new`/`system`, PID/instances, parent, signer, tombol *Trust* & *Open location*), grafik trafik 60 menit (`layout::proc_traffic` dari `process_bytes` + tooltip hover), tabel *Destinations* (`Destination / Conns / Bytes / Last`), dan tabel *Listening ports* (`⚠ all interfaces` kuning saat terbuka ke `0.0.0.0`/`::`). |
| **V4** | ◐ | `b0fbbcb` | **Log tab:** 4 chip tipe (*Alerts*, *New destinations*, *Trust changes*, *Capture health*) dengan titik warna & jumlah, range `Today / 7 days / 30 days`, kotak cari, daftar terkelompok `Today / Yesterday / YYYY-MM-DD`, panel detail kanan 400 px dengan raw JSONL terformat + *Show in Connections* + *Copy JSON*, serta *Export CSV* (dialog Save COM `IFileSaveDialog`, aman dari *CSV formula injection* untuk awalan `=`, `+`, `-`, `@`, `\t`, `\r`) dan *Export JSONL*. Core memakai `logger::read_log_capped` dengan batas **5.000 entri** terbaru + banner peringatan bila terpotong (`CoreToUi::LogResult { entries, truncated }`, IPC v6). |
| **V5** | ◐ | `3f173e6` | **Settings tab:** nav kiri 220 px + grid 2 kolom berisi 7 kartu (*General*, *Detection rules*, *Trusted list*, *Capture*, *Notifications*, *Data & performance*, *About*). Tema `System` kini otomatis mengikuti `AppsUseLightTheme` Windows; slider threshold *Suspicious*/*Unusual* bisa di-drag dan langsung me-reclassify koneksi aktif tanpa restart; core memvalidasi semua nilai lewat `sanitize_settings`; *Trusted list* menampilkan isi `whitelist.toml` dengan tombol *Remove* via `UiToCore::RemoveTrustProcess` / `RemoveTrustDestination` (IPC v7, core cek entri benar-benar ada sebelum hapus); *Edit rules.toml* buka Notepad; *Open log folder* buka Explorer; *Reset learned state…* tampilkan konfirmasi lalu kirim `UiToCore::ResetLearnedState`; *Start with Windows* hanya disimpan di TOML (tidak membuat autostart). |

*(Status `◐` mengikuti konvensi R4+V1: seluruh kode, test otomatis, `dumpbin`, dan PNG 1440×900 selesai; tinggal verifikasi manual sebagai Administrator oleh pemilik.)*

### File Baru & Berubah
- **Baru (modul kecil per tugas supaya mudah dibaca):**
  - `src/ui/tabs/mod.rs` — helper gambar murni lintas tab (chip, segmented control, tombol, pil verdict, tag, baris KV, switch, slider, truncator teks, deteksi tag LOLBin/unsigned/system).
  - `src/ui/tabs/connections.rs` — logika filter, hitung chip, format copy details, layout toolbar + panel detail 340 px + preview tabel (V2).
  - `src/ui/tabs/processes.rs` — filter & sort proses, daftar kiri, header identitas, panel grafik `proc_traffic`, tabel Destinations & Listening ports (V3).
  - `src/ui/tabs/log.rs` — filter & grouping hari, CSV formula-injection escaping + export CSV/JSONL, layout toolbar + daftar + detail JSONL 400 px (V4).
  - `src/ui/tabs/settings.rs` — nav kiri + 7 kartu pengaturan, konversi koordinat slider, hit-testing (V5).
  - `src/ui/win_actions.rs` — helper desktop khusus proses `--ui` (clipboard, Explorer `/select`, buka folder, Notepad, konfirmasi `MessageBoxW`, dialog Save COM `IFileSaveDialog`).
- **Berubah:**
  - `Cargo.toml` — tambah feature flag `Win32_System_DataExchange` (clipboard) dan `Win32_UI_Shell_Common` (`COMDLG_FILTERSPEC` untuk `IFileSaveDialog`), **tanpa crate baru**.
  - `src/model.rs`, `src/classify.rs`, `src/config.rs`, `src/aggregator.rs`, `src/processes.rs`, `src/logger.rs`, `src/ipc/protocol.rs`, `src/core_ipc.rs` — `parent_name`, `ProcessSummary` + `DestinationSummary`, `read_log_capped` (cap 5.000), `sanitize_settings`, `WhitelistDto`, `RemoveTrustProcess`/`RemoveTrustDestination`/`ResetLearnedState`, live threshold re-classification, protokol IPC v7.
  - `src/ui/mod.rs`, `src/ui/panels.rs`, `src/ui/data_source.rs`, `src/ui/overview.rs`, `src/ui/window.rs`, `src/tray_host.rs` — integrasi penuh V2–V5, kontrol search native gelap dipakai ulang di Connections/Processes/Log, scroll wheel per panel, drag slider, tema `System` mengikuti Windows.
  - `examples/ui_preview.rs` — demo data lengkap (termasuk `parent_name`, listening ports, 13 entri log Today/Yesterday, whitelist) dan generator 7 PNG 1440×900.

### Verifikasi Build, Test & `dumpbin /dependents`
- `cargo test`: **75/75 lulus** (0 gagal, 0 warning), termasuk test baru:
  - `ui::tabs::connections::tests::filtering_respects_verdict_direction_history_loopback_and_search`
  - `ui::tabs::connections::tests::detail_panel_layout_has_340px_width_and_all_hit_targets`
  - `ui::tabs::processes::tests::sort_and_filter_processes_work_for_risk_traffic_and_name`
  - `ui::tabs::processes::tests::layout_processes_emits_finite_shapes_and_hit_tests_cleanly`
  - `ui::tabs::log::tests::csv_escaping_neutralizes_formula_injection_and_quotes_commas`
  - `ui::tabs::log::tests::groups_entries_into_today_yesterday_and_iso_date`
  - `ui::tabs::log::tests::filter_counts_exports_and_layout_hit_tests`
  - `ui::tabs::settings::tests::slider_value_from_x_maps_and_clamps_bounds`
  - `ui::tabs::settings::tests::layout_settings_renders_all_seven_sections_and_hit_tests`
  - `config::tests::sanitize_settings_clamps_out_of_range_values`
  - Tambahan coverage roundtrip & mapping IPC di `ipc::protocol::tests` dan `core_ipc::tests`.
- `cargo test --examples`: **5/5 lulus** (termasuk verifikasi seluruh 7 PNG 1440×900 di `ui_preview`).
- `cargo build --release` & `cargo build --release --examples`: **lulus, 0 warning**.
- **`dumpbin /dependents target\release\netwatch.exe`:**
  - **Normal imports:** hanya DLL standar OS & capture (`kernel32.dll`, `user32.dll`, `comctl32.dll`, `advapi32.dll`, `gdi32.dll`, `tdh.dll`, `iphlpapi.dll`, `wevtapi.dll`, `wintrust.dll`, `crypt32.dll`, `ole32.dll`, `oleaut32.dll`, `shell32.dll`, `combase.dll`, `dwmapi.dll`, `uxtheme.dll`, `psapi.dll`, CRT). **Tidak ada** `d2d1.dll`, `dwrite.dll`, `windowscodecs.dll`, `d3d11.dll`, `dxgi.dll`, maupun `comdlg32.dll`.
  - **Delay load imports:** hanya **`d2d1.dll`** dan **`dwrite.dll`** (tidak bertambah).

### Preview PNG (1440×900, sudah di-commit)
- `design/ui-preview/connections.png` — Tab Connections penuh (toolbar lengkap + tabel gelap + panel detail 340 px dengan bar *"Why flagged · score 87"* + 5 tombol aksi + footer `212 rows`).
- `design/ui-preview/processes.png` — Tab Processes (daftar kiri 380 px + header `updater_x.exe` + grafik trafik 60 menit + Destinations + Listening ports `⚠ all interfaces`).
- `design/ui-preview/log.png` — Tab Log (4 chip tipe + range + search + grup Today/Yesterday + detail 400 px dengan raw JSONL + *Show in Connections*).
- `design/ui-preview/settings.png` — Tab Settings (nav kiri + seluruh 7 kartu pengaturan).
- *(Tetap ada: `overview.png`, `overview-hover.png`, `overview-light.png`.)*

### Perbedaan Jujur dibanding `design/mockup/index.html`
1. **Header Processes (tombol "Look up hash ↗"):** sengaja tidak dipasang di V3 karena belum ada perhitungan SHA-256 file di backend dan menjaga prinsip 100% lokal (tidak membuka browser eksternal). Yang aktif adalah *Trust* dan *Open location* sesuai spesifikasi V3.
2. **Settings — General & Data:** sesuai arsitektur 2 proses (Opsi C), tombol tutup jendela (`X`) memang keluar dari proses UI untuk membebaskan RAM GPU, sehingga di Settings ditampilkan sebagai info *"Exits UI (frees GPU RAM)"* dan *"Free GPU renderer on close: Enabled (separate UI process)"* alih-alih toggle yang menyesatkan.
3. **Settings — Quiet hours & Language/Keep log:** alih-alih dropdown `<select>` HTML (yang di Win32 harus membuat combobox child terpisah di atas kanvas scroll), Language (`English / Bahasa Indonesia`) dan Keep log (`7 days / 30 days / 90 days`) memakai segmented control kaca yang menyatu dengan tema, dan Quiet hours memakai tombol jam klik (`23:00` – `07:00`) yang menaikkan jam per klik + switch on/off.
4. **Blok JSON mentah di Log detail:** menggunakan font Segoe UI DirectWrite yang sama (belum menambah family Consolas terpisah ke cache `IDWriteTextFormat`), dipotong hingga 18 baris pertama agar tetap rapi di panel (salinan lengkap tetap utuh lewat tombol *Copy JSON* atau *Export JSONL*).
5. **Screenshot `connections.png` vs runtime:** sama seperti R4, pada `connections.png` offscreen isi tabel dirender Direct2D karena WIC tidak menangkap child HWND ListView; saat runtime (`--ui` dan `ui_preview`), tabel memakai **native virtual ListView** gelap + native dark Edit control untuk pencarian.

### Checklist Uji Manual untuk Pemilik
**A. Uji cepat tanpa admin (interaktif, data demo):**
```powershell
cargo run --release --example ui_preview
```
1. **Connections:** klik chip `Sus`/`Unusual`/`New`, ganti `Live`/`History` & `All`/`In`/`Out`, ketik di kotak cari, klik beberapa baris → panel detail kanan 340 px ikut berubah, coba *Copy details* dan *Show process* (harus pindah ke tab Processes dengan proses itu terpilih).
2. **Processes:** coba sort `Risk / Traffic / Name`, ketik filter, pilih proses lain (mis. `svchost.exe` atau `Code.exe`), arahkan mouse ke grafik 60 menit → tooltip muncul; cek `⚠ all interfaces` vs `localhost only`.
3. **Log:** klik chip tipe untuk toggle on/off, ganti `Today` / `7 days` / `30 days`, ketik pencarian, klik baris → JSONL kanan berubah, coba *Show in Connections*, *Copy JSON*, *Export CSV*, dan *Export JSONL* (buka CSV di Excel/Notepad untuk memastikan sel bersih).
4. **Settings:** klik nav kiri, geser slider *Suspicious*/*Unusual*, klik *Remove* di *Trusted list*, ganti tema `System / Light / Dark` dan lihat perubahan langsung.

**B. Uji produksi sebagai Administrator (`target\release\netwatch.exe`):**
1. Jalankan `target\release\netwatch.exe` (UAC admin) → cek di Task Manager/Process Explorer proses core ~15 MB dan tidak memuat `d2d1.dll`/`dwrite.dll`.
2. Buka UI dari tray → cek semua 5 tab (*Overview*, *Connections*, *Processes*, *Log*, *Settings*) menampilkan data asli PC ini.
3. Di **Connections**: pilih satu baris, klik *Open file location* (Explorer membuka folder & menyorot `.exe`), klik *Trust process* → baris jadi `APP` dan muncul di *Settings → Trusted list*.
4. Di **Settings**:
   - Geser slider threshold *Suspicious*/*Unusual* → cek `settings.toml` ter-update & verdict di Connections berubah tanpa restart.
   - Klik *Remove* pada entri di *Trusted list* → cek `whitelist.toml` ter-update.
   - Klik *Edit rule weights (rules.toml)* → terbuka di Notepad; klik *Open log folder* → folder log terbuka di Explorer.
   - Toggle *WFP audit* → cek status WFP di status bar ikut berubah (dan tetap kembali ke semula saat core keluar).
   - Klik *Reset learned state…* → muncul dialog konfirmasi; klik Yes → `state.json` ter-reset.
   - Set Theme = `System` lalu ubah mode Gelap/Terang di Windows Settings → UI mengikuti otomatis.
5. Tutup jendela UI (`X`) → proses `netwatch.exe --ui` langsung hilang dari Task Manager, proses core tetap ~15 MB tanpa menghitung `aggregate_processes` lagi.

### Pertanyaan Terbuka untuk Pemilik
1. **Review & merge `gemini/V` ke `devel`:** cek 4 PNG baru di `design/ui-preview/` (`connections.png`, `processes.png`, `log.png`, `settings.png`) — apakah sudah cocok dengan mockup sebelum lanjut ke **V6** (deteksi RDP/no-GPU untuk mode *Simple*), **B8** (tabel terjemahan EN/ID), dan **P1–P2** (toast quiet hours & benchmark RAM/CPU)?
2. **Font monospace di Log detail:** apakah perlu menambah family font `Consolas` di `src/ui/d2d.rs` khusus untuk kotak `RAW RECORD (JSONL)` di tab Log, atau font sekarang sudah cukup nyaman dibaca?
3. **Tombol "Look up hash ↗" di Processes:** apakah ingin ditambahkan di tahap lanjutan (menghitung SHA-256 lokal lalu membuka VirusTotal/browser), atau memang sengaja dihilangkan agar NetWatch 100% offline?
4. **Settings "Dashboard effects = Simple":** nilai pengaturannya sudah tersimpan dan dikirim ke core; wiring otomatis untuk mematikan blur/glow + deteksi RDP (`SM_REMOTESESSION`) masuk task **V6** berikutnya. Apakah urutan **V6 → B8 → P1 → P2** sudah pas?

## Catatan Claude (sesi 14 Des, setelah V2–V5)

- **V6 ☑** (`014daed`, merge `9d2e6b9`): `src/ui/effects.rs` memilih Full/Simple (Auto → Simple saat Remote Desktop atau Direct2D hardware tidak ada); Simple = tanpa blur, glow aditif, dan mata latar. Preview: `design/ui-preview/overview-simple.png`. Build + 79 test lulus; `d2d1.dll`/`dwrite.dll` tetap delay-load saja.
- **B8 ◐:** kuota Gemini (agy) habis di tengah jalan. Hasil setengah jadi disimpan di branch `gemini/P-b8-wip` (`6194807`, **belum bisa di-build**: 10 error, kebanyakan field `lang` yang belum diisi di input layout). Lanjutkan dari branch itu, jangan mulai ulang.
- **P1 ☐:** belum dimulai.

## Catatan pemilik (uji pertama, 14 Des)

App jalan sebagai admin, Overview/Connections/Settings tampil. Catatan:

1. **Overview → Connection activity (kanan):** label beam saling tumpang tindih kalau banyak alert di waktu/skor berdekatan (mis. 4 alert wininit/spoolsv di 16:06:20). Dicatat dulu, solusi belum diputuskan (opsi: gabung beam berdekatan jadi satu "×N", atau label cuma untuk hover/yang terpilih).
2. **Connections → tabel:** masih kasar, perlu dipoles + tambah kolom lokasi file (path exe). → dikerjakan (P-polish).
3. **Settings → sidebar kiri:** nggak berguna, semua section udah kelihatan di satu layar. → dihapus, grid pakai lebar penuh (P-polish).

---

## Laporan Gemini (polish)

Dua catatan pemilik dari uji pertama (**poin 2: tabel Connections** dan **poin 3: Settings tanpa sidebar kiri**) selesai dikerjakan di branch **`gemini/polish`** (dibuat dari `devel`, belum di-push; `main`, history lama, dan grafik Overview beams pada poin 1 tidak disentuh).

### Apa yang berubah
1. **P-polish 1 — Tabel Connections & kolom Path (`9d5ec19`):**
   - Mengganti Win32 ListView native (`WC_LISTVIEWW`) di tab Connections dengan tabel **Direct2D virtual** (hanya menggambar baris yang tampak di layar, sehingga tetap ringan untuk ribuan koneksi dan tampilan runtime `--ui` 100% identik dengan preview PNG & panel kaca buram).
   - **Gaya baris sesuai mockup:** baris `SUS` memakai tint merah sangat tipis (`rgba(255,77,61,.07)`) + bilah aksen 3 px di kiri; `UNUSUAL` memakai tint amber tipis (`rgba(255,181,71,.05)`) + bilah aksen 3 px; `NEW` hanya memakai bilah biru 3 px tanpa blok warna latar; `WIN` dan `LOCAL` memakai teks redup (`#9aa7b4` / `#6f7d8b`).
   - **Pil verdict (`span.v`):** kolom Verdict kini menampilkan pil badge ringkas (`push_verdict_pill`) yang konsisten dengan bagian lain aplikasi.
   - **Kolom responsif & isi panel penuh:** kolom `Local` dan `Service` dihapus dari tabel (Service ditampilkan sebagai teks redup ` · svc` di belakang nama proses + PID; alamat Local tetap ada di panel detail). Enam kolom kecil dibuat tetap (`Time`, `Verdict`, `Dir`, `Proto`, `Port`, `Sent / Recv`), sementara sisa lebar dibagi secara proporsional untuk `Process (PID)`, `Remote`, `Domain`, `Path`, dan `Reason` lewat helper murni `solve_connection_column_widths` (dengan batas atas 152 DIP untuk `Remote` supaya layar lebar 2000 px memberi ruang lega ke `Path` dan `Reason`).
   - **Header & garis pemisah:** header huruf kapital 10 px redup dengan *letter spacing* `1.1 px`, garis antar-baris sangat tipis (`rgba(160,190,220,.06)`), tanpa garis kisi vertikal.
   - **Kolom Path:** menampilkan lokasi exe dari `process_path` secara ringkas dengan mempertahankan bagian akhir path (mis. `…\Temp\updater_x.exe`, `…\app\claude.exe`) lewat helper murni `shorten_path_to_width`; path lengkap tetap ada di panel detail, dan kotak pencarian mencocokkan isi path.
   - **Pemotongan teks & footer:** pemotongan teks memakai perkiraan lebar proporsional Segoe UI (`measure_text_w` / `truncate_text_to_width`) agar konsisten di semua kolom; footer `"N rows"` dijaga ketat di dalam `content_rect` agar tidak pernah terpotong di bawah jendela.
   - **Interaksi tetap lengkap:** klik baris untuk pilih, klik kanan baris untuk menu *Trust process* / *Trust destination*, scroll roda mouse + tarik scrollbar, navigasi tombol panah Atas/Bawah/PageUp/PageDown/Home/End, serta semua chip filter & pencarian.
2. **P-polish 2 — Settings tanpa sidebar kiri (`6ca20c4`):**
   - Menghapus panel navigasi kiri, enum `SettingsSection`, `SettingsHit::Nav`, serta state/offset scroll terkait dari `src/ui/tabs/settings.rs` dan `src/ui/window.rs`.
   - Ketujuh kartu pengaturan kini memakai **lebar penuh** dalam grid 2 kolom dengan jarak (*gutter*) rata 14 px dan tinggi baris sejajar di tiap pasangan kartu.
   - Pada ukuran 1440×900, seluruh 7 kartu (termasuk kartu `About` di kiri bawah) muat utuh tanpa terpotong (`body_max_scroll == 0.0`). Jika jendela dibuat pendek (mis. 1280×600) atau daftar *Trusted list* panjang, area panel **bisa di-scroll vertikal** dengan roda mouse dan menampilkan indikator scrollbar tipis di sisi kanan tanpa tumpang tindih.

### Commits (`gemini/polish`)
- `9d5ec19` — `P-polish 1: polish Connections table with responsive columns, verdict pills, and Path column`
- `6ca20c4` — `P-polish 2: remove Settings left nav and use full-width 2-column grid`
- *(commit laporan ini di `ROADMAP.md` menyusul tepat setelahnya)*

### Verifikasi Build, Test & `dumpbin`
- `cargo test`: **81/81 lulus** (0 gagal, 0 warning), termasuk test baru/diperbarui:
  - `ui::tabs::connections::tests::column_width_solver_fills_panel_at_normal_wide_and_narrow_widths`
  - `ui::tabs::connections::tests::path_shortening_keeps_end_of_path_and_fits_width`
  - `ui::tabs::connections::tests::filtering_respects_verdict_direction_history_loopback_and_path_search`
  - `ui::tabs::connections::tests::table_row_hit_testing_scrolling_and_footer_bounds_work_at_all_sizes`
  - `ui::tabs::settings::tests::layout_settings_uses_full_width_two_column_grid_and_scrolls_when_short`
- `cargo test --examples`: **5/5 lulus** (termasuk verifikasi PNG 1440×900 dan `connections-wide.png` 2000×1000 di `ui_preview`).
- `cargo build --release --examples`: lulus, **0 warning**.
- `cargo build --release`: saat dijalankan langsung ke `target\release\netwatch.exe`, Windows mengembalikan `Access is denied (os error 5)` karena proses `netwatch.exe` (PID 8708) sedang berjalan di mesin pemilik. Untuk memverifikasi kompilasi, linking penuh, dan `dumpbin`, build release dijalankan bersih ke folder target sementara (`cargo build --release --target-dir %TEMP%\netwatch-polish-check`) → **lulus, 0 warning**. (Setelah pemilik menutup NetWatch yang sedang jalan di tray, `cargo build --release` biasa akan memperbarui `target\release\netwatch.exe`.)
- **`dumpbin /dependents` pada `netwatch.exe` hasil build release:**
  - **Normal imports:** hanya DLL standar Windows & capture (tidak ada `d2d1.dll`, `dwrite.dll`, `windowscodecs.dll`, `d3d11.dll`, maupun `dxgi.dll`).
  - **Delay load imports:** hanya **`d2d1.dll`** dan **`dwrite.dll`**.

### Preview PNG yang diperbarui
- `design/ui-preview/connections.png` (1440×900) — tabel Connections polesan + kolom `PATH` + footer `"212 rows"` utuh.
- `design/ui-preview/connections-wide.png` (2000×1000) — bukti tabel mengisi 100% lebar panel di jendela lebar dengan `PATH` dan `REASON` lega.
- `design/ui-preview/settings.png` (1440×900) — Settings grid 2 kolom lebar penuh tanpa sidebar kiri, seluruh 7 kartu utuh tanpa terpotong.

### Perbedaan jujur dibanding `design/mockup/index.html`
1. **Kolom `PATH` menggantikan `SIGNER` di tabel Connections:** sesuai permintaan pemilik, tabel menampilkan kolom `PATH` (lokasi exe yang dipersingkat) dan tetap menampilkan `Signer` di panel detail kanan; mockup HTML asli tidak punya kolom `Path`.
2. **Pengukuran lebar teks pemotongan (`…`):** belum memanggil `IDWriteTextLayout` per sel karena fungsi layout dijaga murni Rust tanpa ketergantungan DirectWrite/Win32 (agar semua unit test jalan tanpa COM/GPU). Pemotongan memakai estimator lebar karakter proporsional Segoe UI (`measure_text_w`) yang jauh lebih konsisten daripada hitungan jumlah karakter datar dan sudah dikalibrasi terhadap hasil render PNG.
3. **Settings tanpa sidebar kiri:** sengaja berbeda dari `#v-settings` mockup sesuai catatan pemilik (poin 3). Kontrol di dalamnya tetap sama dengan V5 (segmented control kaca untuk *Language* & *Keep log*, tombol jam klik untuk *Quiet hours*, serta info *Exits UI (frees GPU RAM)* untuk arsitektur 2 proses).
4. **Teks alasan Indonesia:** belum diterjemahkan ke bahasa Inggris (memang masuk task terpisah **B8**).

### Pertanyaan terbuka untuk pemilik
1. **Urutan kolom `PATH`:** saat ini `PATH` diletakkan sebelum `REASON` (menjaga kolom `Time`–`Sent / Recv` sama persis dengan urutan mockup). Apakah posisi ini sudah pas, atau lebih nyaman jika `PATH` langsung di sebelah kanan `PROCESS (PID)`?
2. **Kartu `About` di Settings:** saat ini menempati kolom kiri baris terakhir (lebar 50% sama dengan kartu lain) agar pasangan key-value tidak terlalu renggang. Apakah mau dibiarkan seperti ini atau direntangkan lebar penuh?
3. **Build ulang exe produksi:** jangan lupa keluar dari `netwatch.exe` yang sedang aktif di tray (PID 8708) sebelum menjalankan `cargo build --release` setelah merge `gemini/polish`.

---

## Laporan Gemini (B8, P1)

Dua task (**B8: terjemahan EN/ID + alasan terstruktur** dan **P1: notifikasi toast dengan quiet hours & rate limit**) selesai dikerjakan di branch **`gemini/B8P1`** (dibuat dari `devel`, belum di-push; `main` dan riwayat lama tidak disentuh). Seluruh build release, build examples, dan unit test lulus dengan **0 warning**.

### Status & Commit per Task

| Task | Status | Commit | Ringkasan |
|---|---|---|---|
| **B8** | ☑ | `12394ec` | **Tabel terjemahan EN/ID & teks UI bahasa Inggris:** modul baru `src/strings.rs` (`StrKey`, `t(lang, key)`, `tf1/tf2/tf3`, serta `Reason { key: ReasonKey, args }`). Mengganti semua teks UI hard-coded di `src/ui/*`, menu/tooltip/notifikasi tray (`src/tray_host.rs`, `src/ui/tray.rs`), dialog WFP audit (`src/core_app.rs`), dialog `"NetWatch core is not running"` (`src/ui/app.rs`), serta alasan classifier (`src/classify.rs`, `src/aggregator.rs`). Log JSONL tetap menulis bahasa Inggris (`Reason::to_english()`). Default bahasa Inggris; ganti bahasa di *Settings → General* langsung mengubah UI dan tray tanpa restart. Protokol IPC naik ke v8. |
| **P1** | ◐ | `c7f6a1d` | **Notifikasi toast dengan quiet hours & rate limit:** modul murni baru `src/notify.rs` memakai mekanisme balloon tray yang sudah ada (`Shell_NotifyIconW` / `NIF_INFO`, tanpa crate baru). Mendukung toast untuk **Suspicious**, **Unusual**, dan **events lost** sesuai toggle di *Settings → Notifications*, menghormati **quiet hours** (termasuk rentang lewat tengah malam seperti `23:00 → 07:00`, jam mulai = jam selesai dianggap tidak aktif, dan toggle on/off), serta **rate limit**: maks 1 toast per `(proses, tujuan)` per 10 menit dan maks 5 toast per menit total lalu 1 ringkasan `"N more alerts"` (terjemahan EN/ID). **Klik toast** (`NIN_BALLOONUSERCLICK`) membuka/memfokuskan UI langsung pada tab **Connections** dengan koneksi pemicu toast terpilih (protokol IPC naik ke v9: `CoreToUi::FocusConnection`). Perubahan pengaturan di Settings langsung berlaku tanpa restart. *(Status `◐` menunggu uji manual sebagai Administrator.)* |

### File Baru & Berubah
- **Baru:**
  - `src/strings.rs` — tabel terjemahan EN/ID terpusat, tipe `Reason` / `ReasonKey`, dan 3 unit test (cakupan EN/ID semua key, format semua `ReasonKey`, dan pengecekan otomatis tidak ada kata UI Indonesia tertinggal di `src/ui/*`, `src/tray_host.rs`, `src/core_app.rs`, `src/classify.rs`).
  - `src/notify.rs` — logika jadwal notifikasi murni (`is_quiet_range`, `is_quiet_time`, `NotificationScheduler`, `NotifyKind`, `ToastAction`, `format_toast`) + 5 unit test.
- **Berubah:**
  - Backend & IPC: `src/lib.rs`, `src/config.rs`, `src/model.rs`, `src/classify.rs`, `src/aggregator.rs`, `src/logger.rs`, `src/ipc/protocol.rs` (v9), `src/ipc/pipe.rs`, `src/core_app.rs`, `src/core_ipc.rs`, `src/tray_host.rs`.
  - UI & Preview: `src/ui/app.rs`, `src/ui/theme.rs`, `src/ui/tray.rs`, `src/ui/data_source.rs`, `src/ui/window.rs`, `src/ui/overview.rs`, `src/ui/layout/{beams,events,flow,frame,proc_traffic}.rs`, `src/ui/tabs/{mod,connections,processes,log,settings}.rs`, `examples/ui_preview.rs`.
  - Preview PNG (dirender ulang): `design/ui-preview/*.png` (9 file).

### Verifikasi Build, Test, PNG & `dumpbin`
- `cargo test`: **89/89 lulus** (0 gagal, 0 warning), termasuk 8 test baru:
  - **B8:** `strings::tests::every_key_has_non_empty_en_and_id`, `strings::tests::every_reason_key_formats_in_both_languages`, `strings::tests::ui_and_core_sources_have_no_leftover_indonesian_ui_words`.
  - **P1:** `notify::tests::quiet_hours_midnight_crossing_edges` (`22:59`/`23:00`/`00:00`/`06:59`/`07:00`), `notify::tests::quiet_hours_daytime_same_start_end_and_disabled_toggle`, `notify::tests::per_target_cooldown_limits_same_process_and_destination_to_10_minutes`, `notify::tests::burst_caps_at_five_per_minute_then_one_summary_and_recovers_after_window`, `notify::tests::category_toggles_quiet_hours_and_live_settings_changes_apply_immediately`.
- `cargo test --examples`: **5/5 lulus** (0 warning).
- `cargo build --release` & `cargo build --release --examples`: **lulus, 0 warning**.
- **Preview PNG (`design/ui-preview/*.png`):** semua 9 file dirender ulang dengan `examples/ui_preview.rs` dan dicek visual. Alasan bahasa Inggris (`Unsigned in risky folder`, `Suspicious port (4444)`, `Raw IP, no DNS (background)`, `Windows normal`, `Normal application`) pas di kolom **Reason** dan di panel detail *Why flagged* tanpa terpotong janggal.
- **`dumpbin /dependents` & `dumpbin /headers` pada `target\release\netwatch.exe`:**
  - **Normal imports:** hanya DLL OS & capture standar — **tidak ada** `d2d1.dll`, `dwrite.dll`, `windowscodecs.dll`, `d3d11.dll`, maupun `dxgi.dll`.
  - **Delay load imports:** hanya **`d2d1.dll`** dan **`dwrite.dll`**.
  - **Resource Directory:** `24F000 [37F68]` (`.rsrc` = `0x38000`, ikon tray + ikon aplikasi + manifest tetap tertanam utuh; `build.rs` tidak disentuh).

### Checklist Uji Manual untuk Pemilik (jalankan sebagai Administrator)
1. **Bahasa default & switch live (B8):**
   - Jalankan `target\release\netwatch.exe` (UAC admin). Jika dialog WFP audit muncul, pastikan teksnya bahasa Inggris (atau sesuai `language` di `settings.toml`).
   - Cek tooltip ikon tray (*NetWatch — Safe*) dan klik kanan menu tray (*Open NetWatch*, *Pause Monitoring*, *Open Log Folder*, *Enable/Disable WFP Audit*, *Exit*) sudah bahasa Inggris.
   - Buka UI → cek semua tab (Overview, Connections kolom **Reason**, Processes, Log, Settings) berbahasa Inggris.
   - Buka *Settings → General* → ganti **Language** ke **Bahasa Indonesia** → pastikan seluruh tab UI, kolom Reason, menu klik kanan baris, dan menu/tooltip tray langsung berubah ke Bahasa Indonesia tanpa restart; lalu kembalikan ke **English**.
   - Buka file log JSONL hari ini di `%ProgramData%\NetWatch\logs\` → pastikan field `reasons` tetap bahasa Inggris.
2. **Notifikasi toast, quiet hours & klik toast (P1):**
   - Pastikan *Settings → Notifications* → *Toast on Suspicious* aktif dan *Quiet hours* nonaktif.
   - Picu koneksi Suspicious (atau sementara turunkan slider *Suspicious from score* di Settings agar koneksi mudah kena) → pastikan muncul notifikasi Windows di pojok kanan bawah.
   - **Klik notifikasi toast tersebut** → pastikan jendela UI terbuka/fokus langsung pada tab **Connections** dengan baris koneksi pemicu toast terpilih.
   - Aktifkan *Toast on Unusual* tanpa restart → cek koneksi Unusual baru ikut memunculkan toast.
   - Aktifkan *Quiet hours* dengan rentang yang mencakup jam sekarang (mis. jam sekarang s.d. jam berikutnya, atau coba rentang lewat tengah malam) → pastikan tidak ada toast yang muncul selama jam tenang.
   - Cek Task Manager/Process Explorer: proses core tetap ~15 MB dan tidak memuat `d2d1.dll` / `dwrite.dll`.

### Pertanyaan Terbuka untuk Pemilik
1. **Perilaku `quiet_start_hour == quiet_end_hour`:** saat ini jika jam mulai dan jam selesai sama (mis. `23:00 – 23:00`), quiet hours dianggap rentang kosong (tidak membungkam notifikasi) agar user yang mengklik tombol jam tidak sengaja membungkam semua notifikasi 24 jam. Apakah perilaku ini sudah sesuai keinginan?
2. **Ringkasan `"N more alerts"` saat lonjakan:** saat ada >5 notifikasi dalam 1 menit, NetWatch menampilkan 5 notifikasi pertama lalu 1 ringkasan `"N more alerts"` (maks 1 ringkasan per menit). Klik pada ringkasan tersebut membuka tab Connections tanpa memilih satu baris tertentu (karena merangkum beberapa alert). Apakah sudah pas?

## Keputusan pemilik (14 Des, setelah B8/P1)

- RAM terukur: core + UI terbuka ±25 MB, core saja (UI ditutup) ±3 MB. Target memori tercapai.
- **Label beam Connection activity:** cuma muncul saat hover (bukan digabung ×N). → task U1.
- **B9 (capture trait) & B10 (GeoIP):** ditunda sampai pengguna sudah banyak.
- Catatan uji: animasi masih kaku; Settings kepotong saat jendela kecil; jendela ditarik sangat kecil malah menutup sendiri; title bar bawaan Windows kurang elok. → task U1 (paket polish jendela & animasi).

---

## Laporan Gemini (U1)

Seluruh paket **U1 (U1a – U1e)** selesai dikerjakan di branch **`gemini/U1`** (dibuat dari `devel`, belum di-push; `main` dan riwayat lama tidak disentuh). Semua commit membangun bersih dengan **0 warning** dan lulus semua unit test.

### Status & Commit per Sub-Task

| Sub-task | Status | Commit | Ringkasan |
|---|---|---|---|
| **U1a** | ☑ | `18cf439` | **Perbaikan crash saat jendela ditarik sangat kecil + ukuran minimum 960×600 DIP:** memperbaiki dua panic `f32::clamp(min > max)` di layout, melewati rendering saat area klien 0 atau jendela diminimize (`IsIconic`), dan membatasi ukuran minimum jendela melalui `WM_GETMINMAXINFO` (960×600 DIP, diskalakan per DPI). |
| **U1b** | ☑ | `b204f18` | **Settings tidak lagi terpotong di jendela kecil + cek tab lain:** area Settings kini scroll halus dengan roda mouse (di mana saja dalam jendela), tombol Panah/PageUp/PageDown/Home/End, serta scrollbar tipis yang bisa di-drag; otomatis beralih ke **1 kolom** saat lebar jendela < 1100 DIP (`body_viewport_rect.w < 1056 DIP`). Tab lain ikut dirapikan untuk ukuran minimum 960×600 (toolbar Connections & Log wrap ke 2 baris saat sempit, scrollbar tipis ditambahkan di panel detail/daftar Processes & Log, kartu Flow merapat tanpa teks bertumpuk). Preview baru `design/ui-preview/settings-small.png` (1000×620) dirender dan diverifikasi. |
| **U1c** | ◐ | `0676561` | **Custom title bar tanpa bar putih bawaan Windows:** `WM_NCCALCSIZE` memperluas area klien ke caption (dengan inset `SM_CXSIZEFRAME + SM_CXPADDEDBORDER` saat maximized agar sisi atas tidak terpotong keluar layar), `WM_NCHITTEST` mengembalikan `HTCAPTION` di area kosong top bar (drag & double-click maximize), `HTLEFT/RIGHT/TOP/BOTTOM`/sudut pada tepi resize 6 DIP, dan `HTMAXBUTTON` di tombol Maximize agar **Windows 11 Snap Layouts** tetap muncul. Tombol Minimize / Maximize-Restore / Close digambar di kanan atas sesuai tema gelap & terang (Close menyala merah saat hover). Sudut membulat dan bayangan DWM dipertahankan (`DWMWA_WINDOW_CORNER_PREFERENCE` + `DwmExtendFrameIntoClientArea` 1 px). *(Status `◐` menunggu uji interaksi DWM/Snap Layouts oleh pemilik.)* |
| **U1d** | ☑ | `b2dfd85` | **Label beam "Connection activity" hanya muncul saat hover/dipilih:** secara default tidak ada label di bawah beam sehingga tidak saling bertumpuk. Saat kursor mengarah ke beam (hit-test murni `hit_test_beam` berdasarkan jarak X terdekat ±14 DIP) atau beam diklik untuk di-pin, label 3 baris (alamat, proses, jumlah koneksi & waktu) digambar paling atas dengan latar belakang gelap semi-transparan (dan warna terang di tema terang) agar selalu mudah dibaca. |
| **U1e** | ◐ | `fc4eb7f` | **Transisi animasi halus & hemat CPU:** modul murni baru `src/ui/anim.rs` (`ease_out_cubic`, 140–200 ms) untuk hover highlight (tombol, baris tabel, chip, tab, tombol caption), indikator tab aktif yang bergeser antar tab, knob toggle yang bergeser, pil segmented control yang bergeser, fade-in isi panel detail saat pilihan berubah, dan fade cepat saat pindah tab. Timer cepat ~60 fps (`IDT_ANIM_TICK`, 16 ms) **hanya berjalan saat ada animasi aktif**, lalu langsung dimatikan kembali ke mode idle begitu selesai; saat jendela disembunyikan/minimize tidak menggambar sama sekali. Menghormati `EffectsMode::Simple` dan setelan Windows *"Animation effects"* (`SPI_GETCLIENTAREAANIMATION`): jika nonaktif, semua transisi langsung instan. *(Status `◐` menunggu uji rasa gerak oleh pemilik.)* |

### Akar Penyebab Bug "Jendela Ditarik Sangat Kecil Menutup Sendiri" (U1a)

Reproduksi lewat unit test `every_tab_and_frame_handles_tiny_sizes_without_panic` menemukan **dua panic `f32::clamp` dengan `min > max`**:
1. **`src/ui/tabs/settings.rs` (`push_card_detection`):**
   `let edit_w = (approx_text_w(...) + 24.0).clamp(178.0, w)` — ketika jendela ditarik sempit hingga lebar konten kartu `w < 178.0` (atau `content_rect` menjadi `0x0`), `f32::clamp(178.0, w)` langsung panic (`min = 178.0 > max = 144.0`).
2. **`src/ui/tabs/mod.rs` (`push_scrollbar`):**
   `((viewport_h / total_h) * track.h).clamp(24.0, track.h)` — ketika tinggi jendela ditarik pendek hingga `track.h` berada di kisaran `12..24` DIP (terjadi di tab Connections maupun Settings), `f32::clamp(24.0, track.h)` panic (`min = 24.0 > max = 16.0`).

Karena `Cargo.toml` memakai `panic = "abort"` pada profil release, panic di dalam `wnd_proc` langsung mematikan proses `--ui` tanpa dialog error — sehingga di mata pengguna jendela terlihat menutup sendiri. Selain memperbaiki kedua `clamp` tersebut, semua fungsi layout kini menolak ukuran nol/terlalu kecil dengan aman, `paint_frame`/`WM_SIZE` melewati gambar saat minimize atau ukuran klien 0, dan `WM_GETMINMAXINFO` menjaga ukuran minimum jendela di **960×600 DIP** (diskalakan DPI).

### File Baru & Berubah
- **Baru:**
  - `src/ui/anim.rs` — helper animasi murni (`ease_out_cubic`, `lerp`, `lerp_color`, `Tween`, `AnimKey`, `AnimBank`, + 5 unit test).
  - `design/ui-preview/settings-small.png` — preview tab Settings pada ukuran kecil `1000×620` (1 kolom + scrollbar terlihat).
- **Berubah:**
  - `src/ui/mod.rs`, `src/ui/effects.rs`, `src/ui/shapes.rs`, `src/ui/theme.rs`, `src/ui/d2d.rs`, `src/ui/overview.rs`, `src/ui/window.rs`
  - `src/ui/layout/frame.rs`, `src/ui/layout/beams.rs`, `src/ui/layout/flow.rs`
  - `src/ui/tabs/mod.rs`, `src/ui/tabs/connections.rs`, `src/ui/tabs/processes.rs`, `src/ui/tabs/log.rs`, `src/ui/tabs/settings.rs`
  - `examples/ui_preview.rs` (tambah preview `settings-small.png` dan mode benchmark CPU `--bench`)
  - `design/ui-preview/*.png` (10 file PNG diperbarui)

### Verifikasi Build, Test & Preview PNG
- `cargo test`: **99/99 lulus** (0 gagal, 0 warning), termasuk test baru:
  - **U1a:** `ui::window::tests::every_tab_and_frame_handles_tiny_sizes_without_panic` (uji semua 5 tab + frame pada `0x0`, `1x1`, `50x30`, `160x120`, `200x150`, `300x226`, `400x230`, `640x400`), `ui::window::tests::min_window_track_size_scales_with_dpi`.
  - **U1b:** perluasan test Settings (verifikasi switch 1 kolom di `< 1100 DIP` dan `body_scrollbar_track` aktif).
  - **U1c:** test `classify_nc_hit` (caption, resize border 6 px, `HTMAXBUTTON`, maximized).
  - **U1d:** `ui::layout::beams::tests::default_view_hides_beam_labels_and_hover_or_selection_shows_backed_label`, `ui::layout::beams::tests::hit_test_beam_picks_nearest_x_within_radius_and_checks_vertical_span`.
  - **U1e:** 5 test di `ui::anim::tests::*` + `ui::effects::tests::animations_require_full_effects_and_system_preference`.
- `cargo test --examples`: **5/5 lulus** (0 warning, memverifikasi ke-10 PNG).
- `cargo build --release --examples`: **lulus, 0 warning**.
- `cargo build --release`: karena `target\release\netwatch.exe` sedang berjalan di mesin pemilik (`os error 5`), verifikasi build release dilakukan dengan `--target-dir %TEMP%\nw-u1` → **lulus, 0 warning** (folder sementara sudah dihapus kembali setelah verifikasi `dumpbin`).
- **Path PNG preview yang diperbarui (sudah dicek visual):**
  - `design/ui-preview/overview.png` (1440×900 — custom title bar, beam bersih tanpa label default)
  - `design/ui-preview/overview-hover.png` (1440×900 — label beam berlatar gelap + kartu hover tanpa tumpang tindih)
  - `design/ui-preview/overview-light.png` (1440×900 — tema terang + tombol caption gelap)
  - `design/ui-preview/overview-simple.png` (1440×900 — mode Simple)
  - `design/ui-preview/connections.png` (1440×900) & `design/ui-preview/connections-wide.png` (2000×1000)
  - `design/ui-preview/processes.png` (1440×900)
  - `design/ui-preview/log.png` (1440×900)
  - `design/ui-preview/settings.png` (1440×900) & `design/ui-preview/settings-small.png` (1000×620 — 1 kolom + scrollbar)

### Pengukuran CPU (Idle vs Hover, U1e)

Diukur lewat `cargo run --release --example ui_preview -- --bench` (1440×900, Direct2D hardware GPU aktif `hw_d2d=true`, `GetProcessTimes`, tanpa menjalankan `netwatch.exe`):

| Skenario | Frame | Durasi | CPU (ms) | CPU % (1 core) |
|---|---:|---:|---:|---:|
| **Idle (1 snapshot/dtk, 0 animasi aktif)** | 5 | 5,00 s | 31,2 ms | **0,62%** |
| **Hover bursts (2 geser hover/dtk, 60 fps 140 ms → balik idle)** | 70 | 5,00 s | 578,1 ms | **11,56%** |
| **Transisi terus-menerus 60 fps (puncak sesaat 160–200 ms)** | 87 | 2,00 s | 546,9 ms | **27,32%** |

Saat tidak ada gerakan mouse / transisi selesai, timer 60 fps otomatis mati dan beban kembali ke **~0,6% single-core** (setara < 0,1% total CPU mesin multi-core). Saat jendela diminimize atau disembunyikan, tidak ada frame yang digambar (0% CPU UI).

### Verifikasi `dumpbin` pada `netwatch.exe` (Release)
- **`dumpbin /dependents`:**
  - **Normal imports:** hanya DLL standar Windows & capture (tidak ada `d2d1.dll`, `dwrite.dll`, `d3d11.dll`, `dxgi.dll`, atau `windowscodecs.dll`).
  - **Delay load imports:** tetap hanya **`d2d1.dll`** dan **`dwrite.dll`** (proses core tidak pernah memuat Direct2D/DirectWrite).
- **`dumpbin /headers`:**
  - **Resource Directory:** `25A000 [37F68]` (`.rsrc` = `0x38000`, ikon aplikasi, ikon tray, dan manifest tetap tertanam utuh; `build.rs` tidak diubah).

### Checklist Uji Manual untuk Pemilik (jalankan sebagai Administrator)
*(Tutup dulu `netwatch.exe` yang sedang aktif di tray sebelum `cargo build --release` setelah merge `gemini/U1`.)*
1. **Tarik jendela sekecil mungkin (U1a):** tarik sisi/sudut jendela ke ukuran terkecil → jendela berhenti rapi di 960×600 DIP dan **tidak pernah menutup sendiri** di semua tab. Coba juga minimize ke taskbar lalu restore.
2. **Custom title bar, maximize, double-click & Snap Layouts (U1c):**
   - Pastikan tidak ada bar putih bawaan Windows di bagian atas; sudut jendela membulat dan ada bayangan tipis DWM.
   - Drag area kosong di top bar untuk memindahkan jendela; **double-click** area kosong untuk maximize/restore.
   - Saat **maximized**, pastikan top bar (logo, tab, tombol kanan atas) utuh dan tidak terpotong keluar atas layar.
   - Arahkan kursor (diam ~0,5 detik) di atas tombol **Maximize** (ikon kotak) → pastikan **Windows 11 Snap Layouts** muncul.
   - Coba `Win + Panah Kiri/Kanan/Atas/Bawah` dan seret ke tepi layar (Aero Snap) serta resize dari keempat sisi & sudut.
   - Arahkan kursor ke tombol **Close (×)** → berubah menjadi merah halus; cek juga di **Light theme** dan **Dark theme**.
   - Cek ikon dan judul `NetWatch` di taskbar dan `Alt+Tab` tetap normal.
3. **Settings scroll & responsif (U1b):**
   - Perkecil jendela ke sekitar `1000×620` atau `1450×680` → buka tab **Settings** → pastikan scrollbar tipis terlihat di sisi kanan, bisa di-scroll dengan roda mouse & di-drag, dan kartu otomatis menjadi 1 kolom di bawah lebar ~1100 DIP sehingga **Notifications** dan **Data & performance** terjangkau penuh.
   - Cek tab Overview, Connections, Processes, dan Log di ukuran minimum 960×600: tidak ada teks/tombol yang tumpang tindih atau terpotong tanpa scrollbar.
4. **Hover beam di Overview (U1d):**
   - Buka **Overview** → pastikan panel *Connection activity* bersih tanpa label bertumpuk di bawah beam.
   - Arahkan kursor ke salah satu beam → label 3 baris berlatar gelap + kartu detail muncul di atas beam tersebut tanpa saling menutupi; klik beam untuk pin/unpin.
5. **Animasi & hemat daya (U1e):**
   - Pindah antar tab (*Overview / Connections / Processes / Log*) → pil tab bergeser halus + isi tab fade cepat.
   - Buka *Settings*: klik toggle switch & segmented control → knob/pil bergeser halus; ubah *Dashboard effects* ke **Simple** → semua transisi langsung instan.
   - Klik baris di *Connections / Processes / Log* → panel detail fade-in halus; geser mouse di tombol/chip/baris → highlight muncul/hilang lembut.
   - Diamkan kursor beberapa detik dan cek Task Manager → CPU proses `--ui` turun kembali mendekati 0% saat idle.

### Pertanyaan Terbuka untuk Pemilik
1. **Ukuran minimum 960×600 DIP:** apakah batas minimum ini sudah nyaman di layar laptop/monitor pemilik, atau ingin lebih kecil (mis. 900×560)?
2. **Klik beam di Overview untuk pin label (U1d):** selain tampil saat hover, saat ini klik pada sebuah beam akan me-pin label beam tersebut (klik lagi atau klik area kosong untuk melepas). Apakah perilaku pin ini terasa membantu, atau lebih suka murni hover saja?
3. **Kecepatan animasi (U1e):** durasi saat ini 140 ms (hover), 150–160 ms (fade & toggle), 180–200 ms (segmented & slide tab). Kalau terasa terlalu cepat atau terlalu lambat, tinggal ubah konstanta `DUR_*_MS` di `src/ui/anim.rs`.


## Catatan pemilik (14 Des, setelah U1)
1. **Strands Overview ngebosenin**, dan beam yang naik ke atas gak jelas nyambung ke mana (ujung atasnya pudar, gak keliatan nempel ke strand proses di ribbon). → U2a.
2. **Animasi masih patah-patah**: modal muncul, ganti tab, highlight, grafik events per second. → U2b.
3. **Resize jendela masih clunky** di semua tab. → U2c.

---

## Laporan Gemini (U2)

Seluruh paket **U2 (U2c, U2b, U2a)** selesai dikerjakan berurutan di branch **`gemini/U2`** (dibuat dari `devel`, belum di-push; `main` dan riwayat lama tidak disentuh). Semua commit membangun bersih dengan **0 warning** dan lulus semua unit test serta verifikasi `dumpbin`.

### Status & Commit per Sub-Task

| Sub-task | Status | Commit | Ringkasan |
|---|---|---|---|
| **U2c** | ◐ | `3ede5a4` | **Live resize halus di semua tab:** `WM_SIZE` & `WM_DPICHANGED` kini menggambar secara sinkron (`paint_frame` + `ValidateRect`) sehingga tidak ada lagi pita kosong/gambar melar saat jendela ditarik; posisi kotak cari di-update langsung dari layout yang baru dihitung tanpa re-layout ganda atau reset teks; pil tab aktif otomatis dilepas setelah selesai geser sehingga tidak pernah tertinggal 1 frame saat resize; menambahkan cache bitmap mata yang sudah di-blur (`CreateCompatibleRenderTarget` + `quantize_blur_sigma`, menghapus 6–11× Gaussian blur 1024×1024 per frame), cache dua-generasi `IDWriteTextLayout` tanpa alokasi saat hit (menghapus shaping ulang DirectWrite tiap frame), pool `ID2D1Layer`, kunci cache gradien di stack, dan melewati `Resize()` bila ukuran piksel tidak berubah. |
| **U2b** | ◐ | `f7c9795` | **Frame pacing sinkron layar & animasi mulus:** menghapus timer `WM_TIMER` 16 ms yang bentrok dengan vsync; menggantinya dengan loop pesan berbasis `FramePacing` (`Idle` → `GetMessageW` 0% CPU; `DisplaySync` → `PeekMessageW` + `DwmFlush()` dengan `dt` dari `Instant` dan `D2D1_PRESENT_OPTIONS_IMMEDIATELY`; `AmbientCapped` → 25 fps dengan `MsgWaitForMultipleObjects` agar input bangun instan). Menambahkan modal konfirmasi kaca buram untuk *"Reset learned state…"* (fade + geser naik 160 ms ease-out, mendukung `Esc`/`Enter`), animasi muncul kartu hover beam Overview (fade + geser naik 160 ms), dan grafik **Events per second** yang mengalir mulus (`EventsInterpolator`: geser sumbu waktu terus-menerus + nilai baru & skala Y masuk halus) memakai cache lapisan statis + strip kurva GPU 1 Hz agar CPU Overview Full tetap < 3%. Mode `Simple` dan Windows *"Animation effects"* nonaktif tetap instan. |
| **U2a** | ◐ | `c1b8622` | **Strands & beams Overview lebih hidup dan jelas:** tiap alert beam kini terhubung jelas dari titik simpul bercahaya (*anchor node*) tepat di atas strand proses sumbernya pada menit alert, dengan tulang kurva S lembut yang tetap terlihat sejak dari strand (tidak lagi pudar hilang di atas) serta berkas serat yang mekar keluar dari titik simpul menuju bintang risiko. Strand ribbon memakai kurva halus Catmull-Rom dengan variasi ketebalan mengikuti trafik dan variasi rona biru, plus pulsa cahaya lembut yang berjalan pelan di sepanjang strand & turun mengikuti kurva beam (hanya di Overview + efek `Full`, memakai frame pacing U2b; statis di `Simple`). Hover sebuah beam kini ikut menyalakan seluruh strand proses sumbernya di ribbon atas. Semua 10 PNG `design/ui-preview/*.png` dirender ulang dan dicek visual. |

*(Status `◐` menunggu uji interaksi langsung oleh pemilik sebagai Administrator.)*

### File Berubah
- `src/ui/d2d.rs` — cache bitmap mata blur (`quantize_blur_sigma`), cache dua-generasi `IDWriteTextLayout`, pool `ID2D1Layer`, kunci cache gradien stack, `PushAxisAlignedClip` untuk clip kotak, `D2D1_PRESENT_OPTIONS_IMMEDIATELY`, serta `draw_overview_cached` (cache lapisan statis + strip kurva Events/s GPU 1 Hz).
- `src/ui/anim.rs` — `FramePacing`, `choose_frame_pacing`, `AMBIENT_OVERVIEW_INTERVAL_MS` (40 ms / 25 fps), `AnimKey::ModalAppear`, `AnimKey::BeamCardAppear`, dan `clear_tab_indicator` agar pil tab tidak tertinggal saat resize.
- `src/ui/layout/frame.rs` — modal konfirmasi kaca buram (`layout_confirm_modal`, `hit_test_confirm_modal`) dengan fade + slide 160 ms ease-out.
- `src/ui/layout/events.rs` — `EventsInterpolator`, `layout_events_animated`, dan `layout_events_strip_parts` untuk scroll sumbu waktu mulus + easing nilai baru & skala Y.
- `src/ui/layout/beams.rs` — strand Catmull-Rom halus dengan bobot ketebalan trafik (`strand_traffic_weights`), pencocokan strand sumber case-insensitive, simpul bercahaya di strand, tulang kurva S + serat mekar dari simpul, highlight strand sumber saat hover beam, dan pulsa cahaya ambient (`layout_beams_pulses`).
- `src/ui/overview.rs` — integrasi animasi kartu hover beam, split render Overview untuk cache GPU, dan overlay pulsa beam/strand.
- `src/ui/window.rs` — sinkron `WM_SIZE`/`WM_DPICHANGED`, reposisi kotak cari ringan, loop pesan `DwmFlush()` / `MsgWaitForMultipleObjects` / `GetMessageW`, modal konfirmasi in-window, dan fast path Overview cached-base.
- `src/strings.rs` — tambah label terlokalisasi `BtnCancel` dan `BtnConfirmReset` (EN/ID).
- `examples/ui_preview.rs` — benchmark resize (`--bench-resize`), benchmark CPU U2b/U2a (`--bench`), dan render ulang seluruh PNG preview.
- `design/ui-preview/*.png` — 10 file PNG diperbarui (`overview.png`, `overview-hover.png`, `overview-light.png`, `overview-simple.png`, `connections.png`, `connections-wide.png`, `processes.png`, `log.png`, `settings.png`, `settings-small.png`).

### Verifikasi Build & Test
- `cargo build --release`: **lulus, 0 warning**.
- `cargo build --release --examples`: **lulus, 0 warning**.
- `cargo test`: **107/107 lulus** (0 gagal, 0 warning), termasuk 8 unit test baru:
  - **U2c:** `ui::d2d::tests::quantize_blur_sigma_buckets_resize_range_into_few_cache_keys`, `ui::anim::tests::tab_indicator_returns_some_only_while_animating_and_clears_on_resize`, serta verifikasi reuse `text_layout` di `ui::d2d::tests::text_format_cache_reuses_same_size_and_weight`.
  - **U2b:** `ui::anim::tests::choose_frame_pacing_respects_visibility_instant_mode_tweens_and_ambient`, `ui::anim::tests::modal_and_beam_card_appear_ease_from_zero_to_one_over_160ms`, `ui::layout::events::tests::events_interpolator_scrolls_continuously_and_respects_instant_mode`, `ui::layout::frame::tests::confirm_modal_fades_slides_and_hit_tests_buttons_and_backdrop`.
  - **U2a:** `ui::layout::beams::tests::beams_connect_visibly_to_strand_anchor_nodes_and_never_fade_to_zero_at_top`, `ui::layout::beams::tests::traffic_weights_scale_strands_and_pulses_move_only_in_full_mode`, ditambah cek `highlighted_strand_idx` pada `hover_inside_beam_selects_it_dims_others_and_populates_card`.
- `cargo test --examples`: **5/5 lulus** (0 warning, memverifikasi seluruh 10 PNG).

### Angka Terukur

#### 1. Waktu frame saat live resize (`--bench-resize`, 40 langkah 1440×900 ↔ 960×600, `hw_d2d=true`)

| Tab | Sebelum avg (p95) | Sesudah avg (p95) | Peningkatan | CPU 40 frame (sebelum → sesudah) |
|---|---:|---:|---:|---:|
| **Overview** | 7,95 ms (10,31 ms) | **6,51 ms (8,58 ms)** | -18% | 328,1 ms → 296,9 ms |
| **Connections** | 5,75 ms (6,62 ms) | **2,54 ms (3,18 ms)** | **-56% (2,26×)** | 265,6 ms → 140,6 ms |
| **Processes** | 4,78 ms (6,47 ms) | **3,36 ms (4,30 ms)** | **-30% (1,42×)** | 171,9 ms → 125,0 ms |
| **Log** | 2,87 ms (3,29 ms) | **1,77 ms (2,52 ms)** | **-38% (1,62×)** | 156,2 ms → 78,1 ms |
| **Settings** | 4,34 ms (4,87 ms) | **2,36 ms (3,41 ms)** | **-46% (1,84×)** | 171,9 ms → 78,1 ms |

*(Selain percepatan waktu render per frame, rendering sinkron langsung di `WM_SIZE` + `ValidateRect` dan `D2D1_PRESENT_OPTIONS_IMMEDIATELY` menghilangkan jeda `WM_PAINT` dan pita kosong/melar selama drag resize.)*

#### 2. CPU proses UI (`--bench`, 1440×900, `hw_d2d=true`, % dari 1 core)

| Skenario | Sebelum (U1e / awal U2b) | Sesudah (U2b + U2a) | Catatan |
|---|---:|---:|---|
| **Idle (1 snapshot/dtk, 0 animasi)** | 0,94% (5 frame / 5 dtk) | **0,62%** (5 frame / 5 dtk) | Blok penuh di `GetMessageW`, 0 timer animasi. |
| **Ganti tab (2×/dtk, `DwmFlush`)** | 13,18% @ ~55 fps (U1e timer 16 ms) | **19,97%** @ **342 frame / 5 dtk** (~170 Hz monitor vsync selama burst 200 ms, lalu balik idle) | Mengikuti penuh refresh rate monitor selama transisi singkat 160–200 ms tanpa beat timer. |
| **Overview terbuka (efek Full, 25 fps Events/s scroll + pulsa U2a)** | 11,19% (tanpa strip cache) | **2,79%** (125 frame / 5,03 dtk, 140,6 ms CPU) | Di bawah target **< 3%** dari 1 core berkat cache lapisan statis + strip kurva GPU 1 Hz. |

### Verifikasi `dumpbin` pada `target\release\netwatch.exe`
- **`dumpbin /dependents`:**
  - **Normal imports:** hanya DLL OS & capture standar — **tidak ada** `d2d1.dll`, `dwrite.dll`, `d3d11.dll`, `dxgi.dll`, atau `windowscodecs.dll`.
  - **Delay load imports:** tetap hanya **`d2d1.dll`** dan **`dwrite.dll`**.
- **`dumpbin /headers`:**
  - **Resource Directory:** `26A000 [37F68]` (`.rsrc = 0x38000` — ikon aplikasi, ikon tray, dan manifest tetap utuh; `build.rs` tidak diubah).

### Preview PNG yang Diperbarui (`design/ui-preview/`)
- `design/ui-preview/overview.png` — strand Catmull-Rom halus berbobot trafik, simpul bercahaya di strand, tulang kurva beam yang jelas terhubung ke strand, dan pulsa cahaya.
- `design/ui-preview/overview-hover.png` — hover beam `updater_x.exe` (SUS, risk 87) kini menerangi seluruh strand proses sumbernya di ribbon atas + simpul merah menyala + label & kartu kaca tanpa tumpang tindih.
- `design/ui-preview/overview-light.png` & `overview-simple.png` — tema terang dan mode Simple (statis, tanpa glow/pulsa, tetap jelas terhubung ke strand).
- `connections.png`, `connections-wide.png`, `processes.png`, `log.png`, `settings.png`, `settings-small.png` — dirender ulang dan diverifikasi tajam.

### Checklist Uji Manual untuk Pemilik (jalankan sebagai Administrator)
*(Tutup dulu `netwatch.exe` yang mungkin masih jalan di tray sebelum `cargo build --release` setelah merge `gemini/U2`.)*
1. **Live resize di semua tab (U2c):** tarik sudut & keempat sisi jendela perlahan maupun cepat di tab *Overview*, *Connections*, *Processes*, *Log*, dan *Settings* → jendela mengikuti kursor mulus tanpa pita kosong/gambar melar, pil tab aktif tidak tertinggal, dan kotak pencarian ikut bergeser bersih tanpa kedip.
2. **Animasi sinkron layar (U2b):**
   - Pindah-pindah tab → pil tab bergeser dan isi tab fade halus sesuai refresh rate monitor tanpa patah-patah.
   - Arahkan mouse cepat melintasi tombol, chip, baris Connections, dan beam Overview → highlight & kartu hover kaca muncul mulus (fade + slide naik halus 160 ms).
   - Buka *Settings → Data & performance* → klik **Reset learned state…** → muncul modal kaca buram di dalam jendela dengan animasi fade + slide naik 160 ms; tekan `Esc` atau klik area gelap untuk batal.
   - Buka **Overview** dan amati grafik **Events per second** beberapa detik → grafik bergulir halus ke kiri tanpa loncat tiap detik; cek Task Manager → CPU proses `--ui` tetap ringan (< ~3% dari 1 core, ~0,2–0,4% total CPU multi-core).
   - Ganti *Dashboard effects* ke **Simple** (atau matikan Windows *Animation effects*) → semua transisi langsung instan dan grafik Events/s kembali ke update langkah (step) tanpa pulsa, CPU turun mendekati 0%.
3. **Overview strands & beams (U2a):**
   - Amati panel *Connection activity · 60 min* → setiap beam terlihat jelas berasal dari simpul bercahaya pada strand proses di ribbon atas menuju titik risiko di bawah, dengan pulsa cahaya lembut berjalan pelan.
   - Arahkan mouse ke salah satu beam → seluruh strand proses sumbernya di ribbon atas ikut menyala terang sementara strand lain meredup, dan label 3 baris + kartu kaca tampil rapi.
4. **Cek RAM core:** tutup jendela UI (`X`) → proses `--ui` hilang total, proses core tetap di tray dengan RAM kecil (~3–15 MB) tanpa `d2d1.dll` / `dwrite.dll`.

### Pertanyaan Terbuka untuk Pemilik
1. **Laju animasi ambient Overview (25 fps):** saat ini scroll grafik Events/s dan pulsa strand/beam dibatasi 25 fps (40 ms) agar CPU tetap nyaman di **2,79%** (< 3% target). Jika ingin sedikit lebih cepat (30 fps ≈ ~3,4% CPU) atau lebih hemat daya lagi (20 fps ≈ ~2,1% CPU), cukup ubah satu konstanta `AMBIENT_OVERVIEW_INTERVAL_MS` di `src/ui/anim.rs`.
2. **Intensitas pulsa cahaya di Overview (U2a):** apakah kilau simpul strand dan pulsa cahaya yang turun di sepanjang beam sudah pas dilihat langsung di layar, atau mau dibuat lebih halus / lebih terang lagi?
3. **Modal konfirmasi kaca buram:** saat ini modal kaca in-window dipakai untuk *"Reset learned state…"* di Settings. Apakah pemilik ingin dialog lain (seperti dialog *"NetWatch core is not running"* saat `--ui` dibuka tanpa core) tetap memakai `MessageBoxW` native OS (karena jendela utama belum ada) — sudah pas seperti sekarang?

---

## Laporan Gemini (U3)

Seluruh paket **U3 (U3a & U3b)** selesai dikerjakan di branch **`gemini/U3`** (dibuat dari `devel`, belum di-push; `main` dan riwayat lama tidak disentuh). Semua commit lulus build release, build examples, unit test, dan verifikasi `dumpbin` dengan **0 warning**.

### Status & Commit per Sub-Task

| Sub-task | Status | Commit | Ringkasan |
|---|---|---|---|
| **U3a** | ◐ | `74b6866` | **Perilaku saat pertama kali dibuka + `--autostart` + toggle Settings:** saat user menjalankan `netwatch.exe` secara manual dan core belum berjalan, core langsung mengirim `IpcControl::OpenOrFocusUi` agar dashboard langsung terbuka (jalur yang sama seperti klik "Open" di tray, ditambah `AllowSetForegroundWindow` + `SetForegroundWindow`). Ditambahkan flag `--autostart` di `src/cli.rs` (`LaunchMode::Core { autostart }`) dan fungsi murni `should_open_dashboard_on_start(autostart, open_dashboard_on_start)` sehingga `--autostart` **selalu** diam di tray apa pun isi setting. Ditambahkan field `open_dashboard_on_start: bool` di `SettingsConfig` (`#[serde(default = "default_true")]` supaya `settings.toml` lama tetap terbaca normal dengan nilai `true`), terjemahan EN/ID di `strings.rs` (*"Open dashboard on start"* / *"Buka dashboard saat mulai"*), toggle baru di **Settings → General**, dan `VERSION` IPC naik ke `10`. |
| **U3b** | ◐ | `7d5bcee` | **Peluncuran kedua buka/fokuskan dashboard (lintas UIPI):** pesan `WM_APP + 2` diganti menjadi pesan jendela terdaftar `RegisterWindowMessageW("NetWatch.OpenOrFocusDashboard")` yang unik di sistem. Jendela tray tersembunyi milik core (`NetWatchCoreHost`) memanggil `ChangeWindowMessageFilterEx(hwnd, open_msg, MSGFLT_ALLOW, None)` pada `WM_CREATE` agar **hanya** pesan terdaftar ini yang diizinkan melewati UIPI dari proses non-elevated (pesan lain seperti `WM_COMMAND`/`WM_CLOSE`/`WM_DESTROY` tetap diblokir UIPI). Di `core_app.rs`, `try_acquire_single_instance` juga menangani `ERROR_ACCESS_DENIED` dari `CreateMutexW("Global\\NetWatchSingleInstance")` saat proses kedua non-elevated bertemu core elevated, lalu mengirim pesan terdaftar dan keluar bersih (bila `--autostart`, langsung keluar diam tanpa membuka UI). Jika UI sudah terbuka, `CoreToUi::Focus` memulihkan jendela jika diminimize lalu memanggil `BringWindowToTop` + `SetForegroundWindow`. |

*(Status `◐` menunggu uji langsung sebagai Administrator oleh pemilik.)*

### File Berubah
- `src/cli.rs` — ubah `LaunchMode::Core` menjadi `LaunchMode::Core { autostart: bool }`, parse `--autostart`, tambah helper `should_open_dashboard_on_start`, dan tambah unit test.
- `src/main.rs` — teruskan `autostart` ke `run_core_process(autostart)`.
- `src/config.rs` — tambah `open_dashboard_on_start: bool` (default `true`, serde default `true`) pada `SettingsConfig` + test kompatibilitas file `settings.toml` lama.
- `src/ipc/protocol.rs` — naikkan `VERSION` ke `10` (catatan perubahan `SettingsConfig::open_dashboard_on_start`).
- `src/core_app.rs` — `run_core_process(autostart)`, langsung kirim `IpcControl::OpenOrFocusUi` pada peluncuran manual jika diaktifkan, dan helper `try_acquire_single_instance` untuk `ERROR_ALREADY_EXISTS` serta `ERROR_ACCESS_DENIED` (non-elevated → elevated).
- `src/core_ipc.rs` — panggil `AllowSetForegroundWindow(child_pid)` saat `spawn_and_accept_ui` agar jendela UI baru langsung naik ke depan.
- `src/tray_host.rs` — ganti `WM_RESTORE_INSTANCE` dengan `open_dashboard_message_id()` (`RegisterWindowMessageW`), `allow_open_dashboard_message()` (`ChangeWindowMessageFilterEx` + komentar UIPI), `existing_core_window_present()`, `notify_existing_core_instance()`, dan 2 unit test Win32.
- `src/strings.rs` — tambah `StrKey::SetOpenDashboardOnStart` (EN: `"Open dashboard on start"`, ID: `"Buka dashboard saat mulai"`).
- `src/ui/anim.rs` — tambah konstanta animasi toggle `TOGGLE_OPEN_DASHBOARD_ON_START`.
- `src/ui/tabs/settings.rs` — tambah `SettingsHit::ToggleOpenDashboardOnStart`, baris toggle di kartu **General** (tinggi kartu `206` DIP, `row_h = 32` DIP — semua 7 kartu tetap muat rapi di `1440×900` tanpa scroll), dan assertion hit-test di unit test.
- `src/ui/window.rs` — tangani klik `ToggleOpenDashboardOnStart`, panggil `SetForegroundWindow` saat jendela baru tampil, dan tambah `BringWindowToTop` sebelum `SetForegroundWindow` pada `UiEvent::Focus`.
- `design/ui-preview/settings.png` & `design/ui-preview/settings-small.png` — dirender ulang dan diperiksa visual.

### Verifikasi Build & Test
- `cargo test`: **112/112 lulus** (0 gagal, 0 warning), termasuk 5 unit test baru:
  - `cli::tests::autostart_flag_selects_core_autostart`
  - `cli::tests::should_open_dashboard_respects_autostart_and_setting`
  - `config::tests::settings_old_file_without_open_dashboard_defaults_to_true`
  - `tray_host::tests::open_dashboard_message_id_is_registered_and_stable`
  - `tray_host::tests::registered_message_filter_and_notify_delivers_to_hidden_window`
- `cargo test --examples`: **5/5 lulus** (0 warning).
- `cargo build --release`: **lulus, 0 warning**.
- `cargo build --release --examples`: **lulus, 0 warning**.

### Preview PNG yang Diperbarui (`design/ui-preview/`)
- `design/ui-preview/settings.png` (1440×900, 2 kolom): kartu **General** menampilkan baris baru **Open dashboard on start** (toggle ON biru) tepat di bawah **Start with Windows** (OFF); seluruh 7 kartu tetap muat bersih tanpa scrollbar atau teks terpotong.
- `design/ui-preview/settings-small.png` (1000×620, 1 kolom + scrollbar): kartu **General** rapi sejajar tanpa tumpang tindih.

### Verifikasi `dumpbin` pada `target\release\netwatch.exe`
- **`dumpbin /dependents`:**
  - **Normal imports:** hanya DLL OS & capture standar — **tidak ada** `d2d1.dll`, `dwrite.dll`, `d3d11.dll`, `dxgi.dll`, atau `windowscodecs.dll`.
  - **Delay load imports:** tetap hanya **`d2d1.dll`** dan **`dwrite.dll`**.
- **`dumpbin /headers`:**
  - **Resource Directory:** `26B000 [37F68]` (`.rsrc = 0x38000` — ikon aplikasi, ikon tray, dan manifest tetap utuh; `build.rs` tidak disentuh).

### Audit "Start with Windows" Saat Ini (Belum Diubah)
- **Yang sudah ada hari ini:** field `start_with_windows: bool` (default `false`) di `SettingsConfig` (`src/config.rs`) dan toggle *"Start with Windows"* di **Settings → General** (`src/ui/tabs/settings.rs` + `src/ui/window.rs`). Saat diubah, nilainya hanya disimpan ke `%ProgramData%\NetWatch\settings.toml` (*store-only*).
- **Yang belum ada (belum diimplementasikan sesuai instruksi):** belum ada kode yang mendaftarkan atau menghapus autostart di Windows — tidak ada penulisan registry `CurrentVersion\Run`, tidak ada tugas Task Scheduler (`schtasks` / COM `ITaskService`), dan tidak ada shortcut di folder Startup.
- **Catatan penting untuk implementasi nanti:** karena `netwatch.exe` memakai manifest `requireAdministrator`, entri registry biasa `HKCU\...\CurrentVersion\Run` akan diblokir diam-diam oleh Windows saat login (tidak jalan karena butuh UAC). Cara yang benar di Windows nanti adalah membuat **Scheduled Task** (pemicu *At log on*, *Run with highest privileges*) yang menjalankan `"<path>\netwatch.exe" --autostart` — flag `--autostart` sudah siap dari U3a ini.

### Checklist Uji Manual untuk Pemilik (jalankan sebagai Administrator)
*(Tutup dulu `netwatch.exe` lama di tray sebelum `cargo build --release` setelah merge `gemini/U3`.)*
1. **Peluncuran manual pertama (default ON):** pastikan tidak ada `netwatch.exe` berjalan, lalu jalankan `target\release\netwatch.exe` (klik ganda / terminal admin) → ikon tray muncul **dan** jendela dashboard langsung terbuka di depan layar.
2. **Cek Settings → General:** buka tab **Settings** → pastikan toggle **Open dashboard on start** terlihat di kartu **General** dalam posisi ON (cek juga saat bahasa diubah ke **Bahasa Indonesia** → tampil *"Buka dashboard saat mulai"*).
3. **Peluncuran kedua saat dashboard sudah terbuka (terhalang / minimize):** tutup jendela lain di depan NetWatch (atau minimize NetWatch), lalu jalankan `target\release\netwatch.exe` lagi → tidak muncul proses/jendela kedua; jendela dashboard yang sudah ada langsung muncul/naik ke depan layar, lalu proses kedua keluar.
4. **Peluncuran kedua saat dashboard ditutup (core di tray):** tutup jendela dashboard (`X`), pastikan hanya core di tray, lalu jalankan `target\release\netwatch.exe` lagi → dashboard langsung terbuka kembali dan proses kedua keluar.
5. **Peluncuran kedua non-elevated → core elevated (uji UIPI):** dengan core berjalan elevated, jalankan `cmd /c "set __COMPAT_LAYER=RunAsInvoker && target\release\netwatch.exe"` dari terminal biasa (non-admin) → tidak ada prompt UAC, proses kedua langsung mengirim pesan terdaftar lewat UIPI, dashboard terbuka/naik ke depan, dan proses kedua keluar bersih.
6. **Matikan "Open dashboard on start":** matikan toggle di Settings → General, keluar total dari NetWatch (*Exit* di tray), lalu jalankan `target\release\netwatch.exe` manual → hanya ikon tray yang muncul (dashboard tidak otomatis terbuka).
7. **Uji `--autostart`:** nyalakan kembali toggle **Open dashboard on start** ke ON, keluar total dari NetWatch, lalu jalankan `target\release\netwatch.exe --autostart` → tetap diam di tray saja (dashboard tidak terbuka). Jalankan `target\release\netwatch.exe --autostart` sekali lagi saat core sudah aktif → tetap diam, tidak membuka dashboard.
8. **Cek RAM core:** tutup UI (`X`) → proses `--ui` hilang, RAM core tetap rendah (~3–15 MB) tanpa `d2d1.dll` / `dwrite.dll`.

### Pertanyaan Terbuka untuk Pemilik
1. **Implementasi registrasi "Start with Windows" berikutnya:** apakah nanti pemilik ingin memakai **Task Scheduler** (*At log on*, *Run with highest privileges*, argumen `--autostart`) agar bisa langsung aktif elevated tanpa prompt UAC saat login?
2. **Perilaku dialog WFP saat `--autostart`:** saat ini jika WFP audit belum aktif dan core baru mulai, `core_app.rs` menampilkan `MessageBoxW` izin WFP. Apakah saat `--autostart` nanti dialog WFP itu sebaiknya dilewati (tidak muncul popup saat baru login Windows)?

## Keputusan pemilik (14 Des, setelah U3)
1. **Toast lebih bagus** → pakai toast Windows native (WinRT ToastNotification): ikon app, judul, warna/label verdict, tombol Open/Trust, masuk Action Center. → U4a.
2. **Toast nyepam** → whitelist default untuk app umum (Claude, agy/Antigravity, VS Code, Chrome, Free Download Manager, Discord, Steam, dll.), dicocokkan dari **publisher + signature valid**, bukan nama exe. LOLBins (powershell, cmd, rundll32, mshta, certutil, wscript, cscript, regsvr32, bitsadmin, dll.) tetap dicek walau ditandatangani Microsoft. → U4b.
3. **Cek hash VirusTotal** → dicatat saja, jangan dikerjakan dulu. Arah yang dipilih: opt-in (mati default), API key milik user, hanya hash yang dikirim (bukan file), hasil di-cache; hash jahat = langsung Suspicious, hash bersih = skor turun, belum dikenal = aturan biasa tetap jalan. Mengubah janji "100% local" jadi "100% local kecuali kamu nyalakan cek VirusTotal".
4. Pemilik masih punya catatan bug/ketidaksrekan lain, menyusul.

## Keputusan pemilik (14 Des, arah alert & karantina)
Prinsip: **user gak boleh keganggu; setiap alert harus valid**, bukan sekadar "ada koneksi baru". Toast hanya kalau NetWatch benar-benar yakin ada yang aneh.
1. **Presisi alert (U5, setelah U4):**
   - "Koneksi/tujuan baru" sendirian tidak pernah memicu toast. Cukup dicatat di log dan ditampilkan di UI. Default "Flag first contact with new destinations" ditinjau ulang.
   - Toast Suspicious butuh sinyal kuat atau gabungan beberapa sinyal. Contoh: signature tidak valid/tidak ada + lokasi file aneh (Temp/Downloads/AppData acak), IP mentah tanpa DNS dari proses tak dipercaya, nama mirip proses sistem tapi path salah, LOLBin (powershell/rundll32/mshta/certutil...) konek ke tujuan langka, pola beacon berulang, dan nanti hash jahat dari VirusTotal.
   - Setiap alert menjelaskan alasannya dalam bahasa sederhana.
   - Buat kumpulan kasus contoh (normal vs jahat) sebagai test, supaya bisa diukur: app normal = 0 toast.
2. **Karantina (nanti, bareng VirusTotal):**
   - Hanya kalau user sendiri yang minta, dari UI atau toast. Tidak pernah otomatis.
   - Bisa dibatalkan (restore).
   - Pilihan: blokir jaringan exe itu lewat aturan Windows Firewall, hentikan prosesnya, dan opsional pindahkan file ke folder karantina.
   - Mengubah non-goal "tidak memblokir" menjadi "tidak pernah memblokir otomatis".

## Catatan pemilik (14 Des, evaluasi desain setelah U2) → D1
Prinsip: UX tidak boleh kalah dari fungsinya. User harus merasa enak, nyaman, dan aman.
1. **Events per second dan Connection activity masih patah-patah:** jalan, berhenti, jalan lagi, berhenti lagi. Ilusi strand yang mengalir jadi hilang.
2. **Bola-bola lampu kecil yang berjalan di Connection activity:** hapus, norak. Ditambah animasinya yang patah-patah, strand jadi terlihat jelek.
3. **Ganti tab:** elemen hilang dulu baru muncul lagi, jadi background (mata) terlihat sepersekian detik. Tidak boleh ada frame kosong.

## Laporan D1 (dikerjakan Claude, 15 Des dini hari)
Gemini dihentikan karena kuota mingguan, jadi D1 diselesaikan langsung.

**Penyebab gerak patah-patah (D1a):**
- Grafik Events per second bergeser satu kolom menuju snapshot terbaru, lalu **berhenti menunggu**. Snapshot datang sekitar tiap 1 detik tapi tidak pas (timer core + poll IPC 100 ms). Kalau telat, grafik diam. Kalau cepat, posisinya di-reset. Hasilnya: jalan, berhenti, jalan lagi.
- Gerakan Overview memakai timer tidur 25 fps. Timer ini tidak sinkron dengan monitor 170 Hz dan tick Windows 15,6 ms, jadi jarak antar-frame tidak rata.

**Perbaikan:**
- **D1a:**
  - Grafik diputar sekitar 1 snapshot di belakang, dari antrean kecil. Sisa geseran dibawa ke kolom berikutnya, jadi tidak pernah reset. Kecepatan disesuaikan pelan, maksimal ±15%, supaya selalu ada cadangan 1 snapshot.
  - Setiap frame animasi menunggu sejumlah vblank yang tetap lewat `DwmFlush`. Jumlahnya dipilih supaya paling dekat ke ~60 fps: di 170 Hz itu tiap 3 vblank (56,7 fps). Refresh rate dibaca ulang tiap detik.
  - Kalau DWM langsung kembali (monitor mati atau remote), loop tidur satu periode frame, jadi tidak muter-muter.
- **D1b:** bola-bola lampu di strand dan beam dihapus beserta kodenya. Beam yang nyambung ke strand dan efek hover tetap ada.
- **D1c:** tab baru mulai dari opasitas 0,88, bukan 0, jadi panel tidak pernah hilang dan background tidak berkedip. Ada test yang memastikan opasitasnya tidak pernah turun di bawah 0,85.

**Commit:** `d8c5fc6` (D1a/D1b), D1c sesudahnya.

**Verifikasi:**
- 115/115 test lulus. Build release dan examples tanpa warning.
- `dumpbin`: d2d1/dwrite tetap delay-load, Resource Directory `37F68`.
- CPU (`ui_preview --bench`, 1440×900):
  - Idle 0,31%.
  - Overview Full 57 fps: 3,12%.
  - Bench "Tab switching" 22% masih memakai flush tiap vblank. Di app asli, ganti tab sekarang ikut pembagi vblank (~57 fps), jadi seharusnya lebih ringan. Ini belum diukur di app asli.

**Uji manual pemilik (jalankan sebagai admin):**
1. Buka Overview selama 30 detik. Events per second harus bergeser terus dengan kecepatan rata, tanpa berhenti.
2. Ganti tab bolak-balik. Background (mata) tidak boleh terlihat berkedip.
3. Connection activity: tidak ada bola lampu, beam tetap nyambung ke strand.
4. Matikan monitor atau kunci layar sebentar, lalu cek CPU proses `--ui` di Task Manager. Harus tetap kecil.

**Catatan:**
- Grafik sekarang tertinggal sekitar 1–2 detik dari data asli. Ini sengaja, sebagai cadangan supaya tidak patah.
- Kalau masih terasa kurang halus di app asli, penyebab berikutnya yang dicurigai adalah biaya gambar per frame. Langkah berikutnya: tracing di app asli.

## Laporan U4 (Gemini mulai, Claude selesaikan, 15 Des dini hari)
- **U4a** `7e27e1d`, Gemini: toast native WinRT.
  - Mesin toast di-load hanya saat toast pertama muncul.
  - AppUserModelID didaftarkan di `HKCU\Software\Classes\AppUserModelId\NetWatch.Monitor`, tanpa shortcut Start Menu.
  - Tombol Open / Trust app. Kalau WinRT gagal, otomatis kembali ke balon tray.
  - Uji tampil sekali lewat `examples/toast_test.rs`. Key registry sisa uji sudah dicek dan tidak ada yang tertinggal.
- **U4b** `56d809b` + `5ab857d`: whitelist default berdasarkan publisher + signature valid, di `src/default_trust.rs`.
  - Isi: Anthropic, Google, Microsoft Corporation, Discord, Valve, Spotify, Mozilla, Brave, JetBrains, GitHub, Docker, Zoom, Telegram, Notion, Slack, Opera, Tonec/Softdeluxe.
  - LOLBin tidak pernah ikut dipercaya. Claude menambahkan alat Microsoft yang sering dipakai penyerang: psexec, procdump, dotnet, csc/vbc/jsc, msdt, msxsl, ieexec, mpcmdrun, control.
  - Path Temp/Downloads tidak pernah dipercaya.
  - Di Settings → Trusted list muncul dengan tag "Default". Bisa dihapus dan tetap terhapus setelah restart (`disabled_default_publishers`).
- **Verifikasi setelah merge dengan D1:**
  - 127/127 test lulus. Build release dan examples tanpa warning.
  - `dumpbin`: d2d1/dwrite tetap delay-load, Resource Directory `37F68`.
  - Preview Settings sudah dilihat.
- **Belum diukur:** RAM core sebelum/sesudah toast pertama (target tambahan < 3 MB). Cek di Task Manager setelah toast pertama.
- **Catatan:**
  - Free Download Manager versi baru mungkin tidak ditandatangani, jadi tidak ikut whitelist default. Ini sengaja: tanpa signature valid, tidak dipercaya.
  - Microsoft Corporation dipercaya secara luas (VS Code, Edge, Teams). Kalau terlalu longgar, bisa dihapus dari Settings.

**Uji manual pemilik (admin):**
1. Picu alert Suspicious, misalnya dari test app unsigned di Downloads. Toast native harus muncul dengan ikon, judul, dan dua tombol.
2. Klik **Open** → dashboard terbuka di koneksi itu. Klik **Trust app** → proses masuk Trusted list.
3. Alert berulang dari proses yang sama menggantikan toast lama, tidak menumpuk.
4. Settings → Trusted list: entri "Default" ada. Hapus satu, restart, entri itu tetap hilang.
5. RAM core di Task Manager sebelum dan sesudah toast pertama.

## Laporan U5 tahap 1 (Claude, 15 Des dini hari): presisi alert
**Penyebab spam:**
- Sinyal ringan bisa dijumlah sampai lewat ambang Suspicious (50). Contoh: unsigned 20 + port tidak umum 20 + proses baru 20 = 60.
- Akibatnya app normal yang unsigned atau dari vendor tak dikenal bisa memicu toast Suspicious.

**Perbaikan:**
- Suspicious sekarang **wajib** punya minimal satu sinyal kuat. Sinyal kuat: unsigned di folder berisiko, nama sistem di lokasi salah, typosquat, LOLBin keluar, parent LOLBin mencurigakan, listen terbuka dari app tak dipercaya, port jahat yang dikenal, RDP masuk dari internet, beaconing, WFP blok berulang.
- Tanpa sinyal kuat, skor setinggi apa pun maksimal Unusual. Unusual tetap tercatat di log dan UI, tapi tidak muncul toast (Toast on Unusual default mati).
- "Koneksi/tujuan baru" memang sudah tidak pernah memicu toast. Itu hanya penanda "New" di UI.
- Test korpus `alert_precision_corpus_weak_signals_never_suspicious`:
  - App normal yang bising dengan skor ≥ 50 dari sinyal ringan → tidak Suspicious.
  - Dropper unsigned di Temp dan powershell ke port 4444 → tetap Suspicious.

**Belum dikerjakan (tahap berikutnya):**
- Uji korpus dari data log asli milik pemilik, supaya bisa diukur "app normal = 0 toast".
- Penjelasan alasan dalam bahasa sederhana di toast. Alasan sudah ada, tinggal dirapikan.
- Hash/VirusTotal tetap menunggu keputusan pemilik.

## Laporan 15 Des (Claude): Start with Windows, cek hash, karantina, U5 tahap 2

Pemilik minta (15 Des): "lanjutin semuanya, ampe karantina sama cek hash. Bikin opsional mau ke VT atau Defender."

**Start with Windows (`src/autostart.rs`):**
- Toggle sekarang beneran mendaftarkan tugas Task Scheduler "NetWatch": jalan saat login, elevated tanpa prompt UAC, hanya tray (`--autostart`).
- Tugasnya tanpa batas waktu dan tetap jalan pakai baterai.
- Didaftar ulang tiap core start, jadi ikut kalau exe dipindah.
- Mematikan toggle menghapus tugasnya.

**Cek reputasi file (`src/hashcheck.rs`), Settings > Capture:**
- Pilihan: Off (default) / Defender / VirusTotal.
- Hanya exe yang sudah dapat skor yang di-hash (SHA-256 via Windows CNG). Tiap exe dicek sekali.
- Defender: scan lokal via `MpCmdRun -Scan -ScanType 3 -File ... -DisableRemediation`, jadi Defender tidak menghapus apa pun.
- VirusTotal: hanya hash yang dikirim (`GET /api/v3/files/{sha256}` via WinHTTP), pakai API key milik user. Key ditempel dari clipboard dan hanya diterima kalau 64 hex. Jarak antar-lookup minimal 16 detik (batas free tier).
- Efek ke skor:
  - Hash jahat (Defender threat, atau 2+ engine VirusTotal): sinyal kuat +90, bisa jadi Suspicious.
  - Bersih menurut VirusTotal: skor −20.
  - Tidak dikenal: tidak ada efek.
- Kartu About menyesuaikan: kalau VirusTotal aktif, "Data dikirim" menyebut hash ke VirusTotal.

**Karantina (`src/quarantine.rs`), atas permintaan user, bisa dibatalkan:**
- Cara: klik kanan koneksi > "Karantina app…", lalu konfirmasi.
- Yang dilakukan core:
  - Membuat 2 aturan Windows Firewall "NetWatch quarantine" (masuk + keluar) untuk exe itu.
  - Menghentikan proses yang sedang jalan.
- File tidak dipindah atau dihapus. Opsi pindah file sengaja tidak dibuat: bisa merusak app yang terpasang, dan firewall + stop sudah cukup.
- Lepas karantina: Settings > Trusted > Karantina > Lepas (menghapus aturan firewall). Daftar tersimpan di `quarantine.json`.
- Ditolak: file di `C:\Windows\` (memblokir svchost bisa memutus seluruh jaringan) dan NetWatch sendiri.

**U5 tahap 2: diukur dari log asli 15 Des (setelah U5 tahap 1):**
- Ada 13 Suspicious, semuanya alarm palsu:
  - `wininit.exe` / `services.exe`: listen RPC.
  - `spoolsv.exe`: terbaca unsigned.
  - `TheCrew.exe`: game ber-tanda-tangan, listen di 443.
- Perbaikan:
  - Exe di System32/SysWOW64 tidak kena aturan "listen terbuka".
  - App dengan tanda tangan valid yang listen jadi sinyal lemah (bobot setengah, maksimal Unusual).
  - NetWatch tidak menilai dirinya sendiri.
- Ke-4 kasus itu masuk test `alert_precision_corpus_weak_signals_never_suspicious`, bersama kasus backdoor di Temp yang tetap Suspicious.
- Tanggal 14 Des ada 422 Suspicious dari fdm.exe. Itu terjadi sebelum U5 tahap 1, dan hari ini sudah 0.

**Belum:**
- Kenapa `spoolsv.exe` terbaca unsigned (kemungkinan lookup katalog gagal untuk beberapa file sistem).
- Alasan alert dalam bahasa yang lebih sederhana.
- Animasi strand masih bisa patah-patah (catatan pemilik, nanti).
