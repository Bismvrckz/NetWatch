# NetWatch — Laporan Implementasi & Hasil Uji

NetWatch adalah aplikasi desktop Windows ringan berbahasa **Rust** untuk memantau seluruh koneksi jaringan masuk (inbound) dan keluar (outbound) secara real-time, mengklasifikasikan trafik mencurigakan vs trafik normal Windows, dan mencatat riwayatnya ke log lokal.

---

## 1. Ringkasan Arsitektur

```text
netwatch.exe (requireAdministrator, single-instance)
  │
  ├── [ETW Session "NetWatch" (64 × 256 KB buffer)]
  │     ├── Microsoft-Windows-Kernel-Network  (TCP/UDP IPv4 & IPv6)
  │     ├── Microsoft-Windows-Kernel-Process  (ProcessStart / ProcessStop)
  │     └── Microsoft-Windows-DNS-Client      (QueryName / QueryResults)
  │
  ├── [WFP Audit (EvtSubscribe Security Log 5156/5157)]
  │     └── ICMP, ICMPv6, raw socket, & firewall blocks (opsional, dengan izin user)
  │
  ├── [IP Helper Snapshot (GetExtendedTcpTable / GetExtendedUdpTable)]
  │     └── Snapshot awal + rekonsiliasi tiap 5 detik + deteksi port LISTEN
  │
  ▼ (crossbeam-channel unbounded)
[Aggregator Thread]
  ├── ProcCache   (QueryFullProcessImageNameW, WinVerifyTrust + Catalog, svchost services, parent PID)
  ├── DnsCache    (IP -> domain)
  ├── Classifier  (aturan skor: Suspicious / Unusual / App / WindowsCommon / Local + beaconing)
  ├── JsonlLogger (C:\ProgramData\NetWatch\logs\connections-YYYY-MM-DD.jsonl, rotasi harian 30 hari)
  └── SharedState (Arc<RwLock<SharedState>>)
        │
        ▼ (refresh tiap 1 detik)
[Win32 Native GUI & System Tray]
  ├── Virtual ListView (LVS_OWNERDATA, 13 kolom, custom row colors)
  ├── Filter (Semua / Sus / Unusual / Windows / App, Mode Aktif / Riwayat, Search, Sembunyikan loopback)
  ├── Whitelist interaktif (klik kanan: Percayai proses / Percayai tujuan -> whitelist.toml)
  └── Tray Icon dinamis (hijau / kuning / merah) + notifikasi balloon rate-limited
```

---

## 2. Daftar Modul & File Project

| File | Fungsi |
|---|---|
| [Cargo.toml](Cargo.toml) | Konfigurasi package, dependencies (`ferrisetw 1.2.0`, `windows 0.101.0`, `crossbeam-channel 0.5.17`, `serde 1.0.230`, `serde_json 1.0.157`, `toml 1.2.3`, `chrono 0.4.46`, `anyhow 1.0.105`), dan profil `[profile.release]` |
| [build.rs](build.rs) | Menanamkan manifest Windows `requireAdministrator` via `embed-manifest 1.5.1` |
| [src/main.rs](src/main.rs) | Entry point, single-instance mutex (`Global\NetWatchSingleInstance`), dialog izin WFP audit (`MessageBoxW`), inisialisasi thread |
| [src/model.rs](src/model.rs) | Definisi tipe inti (`Proto`, `Direction`, `ConnSource`, `Verdict`, `ConnectionKey`, `ConnEvent`, `Connection`) |
| [src/capture/etw.rs](src/capture/etw.rs) | Consumer ETW real-time + query statistik `ControlTraceW` (`EventsLost`, `RealTimeBuffersLost`) |
| [src/capture/snapshot.rs](src/capture/snapshot.rs) | Pengambilan tabel TCP/UDP IPv4 & IPv6 via `GetExtendedTcpTable` & `GetExtendedUdpTable` |
| [src/capture/wfp.rs](src/capture/wfp.rs) | Langganan WFP Security log (`EvtSubscribe` 5156/5157) serta helper `auditpol` (enable & revert) |
| [src/procinfo.rs](src/procinfo.rs) | Resolusi proses, verifikasi signature (`WinVerifyTrust` + Catalog Signing fallback), mapping service `svchost`, deteksi jendela terlihat |
| [src/dns.rs](src/dns.rs) | Cache resolusi `IP -> domain` dari ETW DNS-Client |
| [src/config.rs](src/config.rs) | Inisialisasi & load/save `C:\ProgramData\NetWatch\whitelist.toml` dan `rules.toml` |
| [src/classify.rs](src/classify.rs) | Mesin klasifikasi berbasis skor (WindowsCommon, Suspicious, Unusual, App, Local, beaconing, LOLBins) |
| [src/logger.rs](src/logger.rs) | Penulisan log JSONL dengan `BufWriter` (flush berkala, rotasi harian, retensi 30 hari) dan penyimpanan `state.json` |
| [src/aggregator.rs](src/aggregator.rs) | Penggabungan event ETW/Snapshot/WFP, deduplikasi, dan publikasi state ke UI |
| [src/ui/tray.rs](src/ui/tray.rs) | System tray icon (hijau/kuning/merah), menu tray, dan balloon alert rate-limited (maks 1× per proses per 5 menit) |
| [src/ui/window.rs](src/ui/window.rs) | Jendela utama Win32, Virtual ListView (`LVS_OWNERDATA`), filter, status bar, dan menu klik kanan whitelist |
| [config/rules.toml](config/rules.toml) | Template aturan bobot skor, ambang verdict, daftar LOLBins, port mencurigakan, dan daftar Windows normal |
| [config/whitelist.toml](config/whitelist.toml) | Template daftar vendor tepercaya dan whitelist proses/tujuan |

---

## 3. Milestone yang Diselesaikan (M1–M8)

1. **M1 — Setup Toolchain & Manifest:** Instalasi MSVC Build Tools, Rustup (`rustc 1.100.1` / `cargo 1.100.1`), Git, serta embed manifest `requireAdministrator`.
2. **M2 — ETW Mentah:** Verifikasi GUID provider via `logman`, verifikasi event ID `Kernel-Network`, verifikasi byte order port (`u16::from_be`), serta pemakaian field `"PID"` (bukan header PID).
3. **M3 — Snapshot + Model + Aggregator:** Penggabungan ETW dan tabel IP Helper (`GetExtendedTcpTable` / `GetExtendedUdpTable`), rekonsiliasi 5 detik, penghitungan `EventsLost`, dan penggabungan UDP send/recv.
4. **M4 — ProcInfo + DNS + Kernel-Process:** Penamaan proses termasuk proses singkat yang langsung exit, verifikasi Authenticode + Catalog Signing, mapping `svchost.exe` ke nama service, dan resolusi domain dari DNS-Client.
5. **M5 — Klasifikasi + Log JSONL:** Mesin skor `Suspicious` / `Unusual` / `App` / `WindowsCommon` / `Local`, deteksi LOLBins, deteksi beaconing, serta pencatatan ke JSONL harian.
6. **M6 — WFP Audit:** Langganan event `5156`/`5157` untuk ICMP, ICMPv6, dan blokir firewall, lengkap dengan dialog persetujuan user serta opsi revert.
7. **M7 — GUI Win32 Native:** Jendela utama dengan Virtual ListView (`LVS_OWNERDATA`), filter cepat, mode Aktif/Riwayat, status bar, system tray dinamis, notifikasi toast/balloon, dan single-instance mutex.
8. **M8 — Optimisasi & Release:** Build release dengan `opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = true`, dan `panic = "abort"`.

---

## 4. Hasil Build & Pengujian

- **Ukuran binary release (`target/release/netwatch.exe`):** **897 KB** (target `< 10 MB`).
- **Events lost selama pengujian normal:** `0` (`buf: 0`).
- **Uji penerimaan (Acceptance Tests) yang telah diverifikasi:**
  - 20× koneksi TCP singkat (`1.1.1.1:443` dari `powershell.exe`) tercatat seluruhnya pada `Mode: Riwayat`.
  - Permintaan HTTPS (`curl.exe` & `powershell.exe` ke `example.com` / `example.org`) menampilkan domain tujuan yang sesuai.
  - Listener port mencurigakan (`0.0.0.0:4444`) dan LOLBin outbound (`powershell.exe`) terklasifikasi `SUS` (merah) beserta alasan yang sesuai.
  - Trafik ICMP (`ping 1.1.1.1`) terpantau saat WFP Audit aktif.
  - Deteksi pola beaconing dan notifikasi toast Windows aktif sesuai rate-limit.

---

## 5. Batasan yang Diketahui

- Trafik dari driver kernel Windows tampil sebagai `PID 4 (System)`.
- Malware tingkat rootkit yang memakai driver jaringan sendiri di luar stack TCP/IP Windows tidak dapat dijamin tertangkap oleh pemantauan user-mode; pemantauan tingkat jaringan luar PC (router/firewall) tetap diperlukan untuk skenario tersebut.
- NetWatch bersifat 100% lokal (tanpa telemetry dan tanpa lookup reputasi IP ke internet) serta tidak memblokir koneksi.

---

## 6. Cara Menjalankan & Konfigurasi

- Jalankan `target/release/netwatch.exe` (otomatis meminta hak Administrator melalui UAC).
- File konfigurasi dan log tersimpan di `C:\ProgramData\NetWatch\`:
  - `whitelist.toml` — daftar vendor tepercaya & whitelist proses/tujuan (bisa diedit manual atau via klik kanan di UI).
  - `rules.toml` — bobot skor dan daftar aturan klasifikasi.
  - `logs\connections-YYYY-MM-DD.jsonl` — log koneksi harian.
  - `state.json` — daftar proses yang pernah terlihat & riwayat beaconing.
