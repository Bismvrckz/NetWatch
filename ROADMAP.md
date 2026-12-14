# NetWatch — Roadmap (UI baru + data dashboard)

Status: M1–M8 dari README selesai (lihat REPORT.md). Roadmap ini lanjutan: tampilan baru sesuai mockup
`design/mockup/index.html` + data backend yang dibutuhkan mockup itu.

Keputusan yang sudah final (jangan diubah tanpa tanya pemilik):
- **Windows saja dulu.** UI = Win32 (tabel ListView native, input, tray) + **Direct2D** untuk visual Overview.
  Tauri/WebView2 ditolak (RAM). Direct2D dilepas saat jendela disembunyikan → RAM di tray tetap ~15 MB.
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
1. Baca README bagian 0 dulu, lalu task di sini, lalu `design/NOTES.md`.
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
| A3 | U | Jalankan acceptance test README (butuh admin) dan catat hasilnya di REPORT.md. | A1 | Semua tes README punya hasil tertulis. |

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
| B8 | G | **Teks UI bahasa Inggris + tabel terjemahan.** Modul `strings.rs`: `fn t(key) -> &'static str` dengan tabel EN dan ID. Ganti semua teks Indonesia di `src/ui/*` dan alasan di `classify.rs`. | `src/strings.rs`, `src/ui/*`, `classify.rs` | Tidak ada teks UI Indonesia hard-coded (grep); test: semua key punya EN dan ID. **Kerjakan setelah R4** (UI sedang dirombak). |
| B9 | G | **Trait capture.** `trait CaptureSource { fn start(..); fn stats(..); }` dibungkus untuk ETW, snapshot, WFP. `main.rs` cuma bicara lewat trait. Perilaku tidak berubah. | `capture/*`, `main.rs` | Build lulus; acceptance test A3 tetap lulus. Kerjakan setelah B1–B7 merge (banyak sentuh file yang sama). |
| B10 | U ⛔ | **GeoIP: putuskan.** Tambah database GeoIP offline (~5–60 MB) untuk kode negara, atau buang kode negara dari label. | — | Keputusan tertulis di sini. |

## Fase R — Fondasi Direct2D (Claude)

| ID | Siapa | Task | Butuh | Selesai kalau |
|---|---|---|---|---|
| R1 | C | **Prototipe:** satu grafik events/s (gaya "glow bundles") digambar Direct2D di jendela sekarang. Ukur RAM: jendela terbuka, disembunyikan, di tray. | A1 | Angka RAM tertulis di sini; pemilik setuju lanjut. |
| R2 | C | Modul `ui/d2d.rs`: factory, render target, DirectWrite (font), resource hilang (device lost), **lepas semua saat jendela disembunyikan**. | R1 | Buka/tutup jendela 20× → RAM kembali ke angka tray. |
| R3 | C+G | **Lapisan bentuk (portable):** `ui/shapes.rs` (`Shape::Line/Curve/Rect/Text/Glow`) + backend Direct2D. Fungsi layout grafik = Rust murni → **G** bisa port layout dari JS mockup (beams, bundles, ribbon) ke fungsi yang mengembalikan `Vec<Shape>`, dengan test. **C** mengerjakan backend gambarnya. | R2 | Test layout (G): jumlah serat = f(koneksi), titik ujung = f(skor). Gambar sama dengan mockup (C, dicek pemilik). |
| R4 | C | Kerangka jendela baru: top bar (logo NETWATCH, tab, ikon), ganti tab, DPI, tema gelap/terang, background kaca (Mica/Acrylic DWM) + mata blur di belakang. | R2 | Bisa pindah 5 view (kosong dulu); DPI 100/150% rapi. |

## Fase V — Halaman (pakai data Fase B)

| ID | Siapa | Task | Butuh | Selesai kalau |
|---|---|---|---|---|
| V1 | C | **Overview:** flow proses→tujuan, grafik sapu (alert beams) + kartu saat hover, pita proses + hover, grafik events/s. | R3, R4, B1–B4 | Sama dengan mockup; hover jalan; data asli. |
| V2 | C | **Connections:** ListView owner-draw gelap, chip verdict + jumlah, Live/History, In/Out, cari, sembunyikan loopback, panel detail + "Why flagged" (bobot), tombol Trust/Open location/Copy. | R4, B1, B2 | Ribuan baris tetap mulus; detail sesuai baris dipilih. |
| V3 | C | **Processes:** daftar per program (urut risk/traffic/name), header identitas, grafik trafik 60 menit, tujuan, listening ports. | R4, B3, B6 | Sesuai mockup. |
| V4 | C | **Log:** chip tipe, Today/7/30 hari, cari, detail + JSON mentah, "Show in Connections", Export CSV/JSONL. | R4, B5 | Export menghasilkan file valid. |
| V5 | C | **Settings:** semua bagian di mockup, tersambung ke `settings.toml`. | R4, B7 | Ubah setting → tersimpan & berlaku tanpa restart (kecuali yang ditandai). |
| V6 | G | **Mode efek otomatis:** deteksi Remote Desktop (`GetSystemMetrics(SM_REMOTESESSION)`) / tanpa GPU (Direct2D software) → pakai mode Simple. | R2, B7 | Test fungsi pemilih mode (input: rdp/gpu/setting → output mode). |

## Fase P — Rapikan & rilis

| ID | Siapa | Task | Butuh |
|---|---|---|---|
| P1 | G | Notifikasi toast Windows untuk Sus / events lost, hormati quiet hours (logika jadwal + test). | B7 |
| P2 | C | Uji performa: RAM/CPU idle di tray, jendela terbuka, 1000 koneksi/menit. Target: tray ≤ 20 MB, CPU idle < 1%. | V1–V5 |
| P3 | U | Jalankan ulang acceptance test + uji pemakaian sehari-hari. | P2 |
| P4 | G | README akhir (bahasa Inggris) + screenshot + batasan jujur (bagian 4.7 README). | P3 |
| P5 | U ⛔ | Putuskan distribusi: zip portable / installer, code signing (berbayar). | P3 |

---

## Urutan & paralel

```
A1 ─ A2 ─┬─ B1 ─ B2 ─ B3 ─ B4 ─┐    (Gemini, branch gemini/*; rantai ini sama-sama sentuh classify/model/aggregator)
         │                     ├─ B9
         ├─ B5 ─ B6 ───────────┤
         ├─ B7 ────────────────┘
         └─ R1 ─ R2 ─ R3 ─ R4 ─ V1…V5 ─ P2 ─ P3 ─ P4   (Claude, src/ui/*)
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
