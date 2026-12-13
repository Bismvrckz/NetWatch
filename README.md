# NetWatch

Program **ringan** untuk Windows yang memantau **semua koneksi jaringan masuk (inbound) dan keluar (outbound)** di PC ini. NetWatch menandai koneksi yang **mencurigakan** dan memisahkannya dari koneksi yang **umum/normal untuk Windows**.

Bentuknya aplikasi desktop: ikon di system tray dan satu jendela berisi tabel koneksi. Bahasanya **Rust**.

> Dokumen ini adalah **instruksi lengkap untuk AI agent (Gemini)** yang akan membangun NetWatch dari nol, sekaligus dokumentasi untuk pemilik project. Baca seluruhnya sebelum menulis kode.

---

## 0. Untuk AI yang mengerjakan: baca dulu

### Prioritas (urutan ini mutlak)
1. **Semua koneksi harus terlihat.** Tidak boleh ada koneksi yang lolos, termasuk yang hidupnya cuma beberapa milidetik. Kalau ada event yang hilang, NetWatch harus **memberi tahu** (menampilkan jumlahnya), bukan diam saja.
2. **Penandaan yang benar:** mencurigakan vs umum Windows vs aplikasi biasa.
3. **Ringan** (RAM/CPU kecil). Ini optimisasi. **Jangan pernah** mengorbankan poin 1 demi poin 3.

### Tentang pemilik project
- **Baru di ekosistem Rust.** Jelaskan singkat setiap langkah `cargo`/`rustup` dan konsep Rust yang muncul (ownership, `Result`/`?`, `unsafe` untuk FFI, `Arc<Mutex<_>>`, channel). Beri komentar di kode untuk idiom Rust yang tidak jelas. Selalu berikan perintah persis yang harus dijalankan.
- Berkomunikasi dalam **bahasa Indonesian santai** (lu/gw).
- **Minta izin dulu** sebelum: menginstal software, mengubah setting sistem (misalnya `auditpol`), atau menjalankan sesuatu sebagai admin.

### Aturan kerja
- Kerjakan **bertahap sesuai milestone di bagian 9**. Setiap milestone harus bisa di-build dan dites sebelum lanjut.
- Pakai `cargo add <crate>` supaya dapat versi terbaru. Jangan menebak versi crate atau signature API; **cek docs.rs** untuk versi yang terpasang.
- **Jangan menebak GUID provider ETW atau ID event.** Verifikasi di mesin ini dengan `logman` (lihat bagian 4) dan dengan mencetak event mentah sebelum mem-parse.
- Jangan menambah fitur di luar dokumen ini tanpa bertanya.

---

## 1. Kondisi mesin saat README ditulis (Des 2026)

- Windows 11 Pro baru (instalasi lama terhapus; NetWatch versi lama, berupa script terminal, ikut hilang dan **tidak ada kode yang tersisa**).
- **Belum ada:** Rust, VS Build Tools, git, Python, Go, Node.
- Ada .NET 8 runtime (tidak dipakai).
- Folder project: `C:\Users\ahmad\Documents\NetWatch` (saat ini hanya berisi README ini).

---

## 2. Setup toolchain (minta izin dulu, ±3–5 GB)

Rust di Windows butuh linker MSVC dari VS Build Tools. Jalankan di PowerShell. Instalasi akan memunculkan prompt UAC yang harus disetujui user.

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

```powershell
winget install --id Rustlang.Rustup
```

Setelah itu **tutup dan buka lagi terminal** (supaya PATH ter-update), lalu cek:

```powershell
rustup default stable-x86_64-pc-windows-msvc
```

```powershell
cargo --version
```

Opsional tapi disarankan: `winget install --id Git.Git`, lalu `git init` di folder project.

Buat project (di dalam folder NetWatch yang sudah ada):

```powershell
cargo init --name netwatch
```

---

## 3. Arsitektur

```
 ┌─────────────────────────── netwatch.exe (requireAdministrator) ───────────────────────────┐
 │                                                                                           │
 │  [ETW session "NetWatch"]                                                                 │
 │    ├─ Microsoft-Windows-Kernel-Network  ─┐                                                │
 │    ├─ Microsoft-Windows-Kernel-Process  ─┤  (thread ETW, callback cepat, tanpa blocking)  │
 │    └─ Microsoft-Windows-DNS-Client      ─┤                                                │
 │                                          ├──► channel ──► [Aggregator thread] ──► state   │
 │  [WFP audit 5156/5157 via EvtSubscribe] ─┤                     │  (Arc<RwLock>)           │
 │  [Snapshot GetExtendedTcp/UdpTable]     ─┘                     ├─► Classifier             │
 │      (saat start + rekonsiliasi tiap 5 dtk)                    ├─► Logger JSONL           │
 │                                                                └─► UI (refresh 1 dtk)     │
 │  [UI thread Win32] tray icon + jendela ListView + notifikasi                              │
 └───────────────────────────────────────────────────────────────────────────────────────────┘
```

Prinsip:
- **Callback ETW harus secepat mungkin**: hanya parse field lalu `send` ke channel. Semua kerja berat (lookup proses, cek signature, klasifikasi) dilakukan di aggregator. Callback yang lambat = buffer ETW penuh = event hilang.
- Pakai channel tak-terbatas atau sangat besar (`crossbeam-channel`) supaya thread ETW tidak pernah memblok.
- UI tidak mengakses data mentah; UI membaca snapshot state yang sudah diagregasi.

### Struktur modul yang disarankan
```
src/
  main.rs            // entry, cek admin, start semua thread, single-instance (named mutex)
  model.rs           // struct ConnEvent, Connection, Direction, Proto, Verdict
  capture/
    mod.rs
    etw.rs           // session ETW + parsing Kernel-Network, Kernel-Process, DNS-Client
    snapshot.rs      // GetExtendedTcpTable / GetExtendedUdpTable
    wfp.rs           // EvtSubscribe ke Security log, event 5156/5157
  procinfo.rs        // PID -> path, nama, service (svchost), signature, parent; ada cache
  dns.rs             // cache IP -> domain dari DNS-Client
  classify.rs        // aturan penandaan + whitelist
  aggregator.rs      // gabung event jadi Connection, dedup, update state
  logger.rs          // tulis JSONL + rotasi
  ui/
    mod.rs
    tray.rs
    window.rs        // ListView virtual (LVS_OWNERDATA)
config/
  whitelist.toml     // bisa diedit user
build.rs             // embed manifest requireAdministrator + ikon
```

### Crate yang disarankan
| Kebutuhan | Crate |
|---|---|
| ETW consumer | `ferrisetw` |
| Win32 API (IP Helper, proses, WinVerifyTrust, EvtSubscribe, Shell_NotifyIcon, ListView) | `windows` (aktifkan feature seperlunya, misalnya `Win32_NetworkManagement_IpHelper`, `Win32_System_Threading`, `Win32_Security_WinTrust`, `Win32_Security_Cryptography_Catalog`, `Win32_System_EventLog`, `Win32_UI_Shell`, `Win32_UI_Controls`, `Win32_UI_WindowsAndMessaging`, `Win32_System_Services`) |
| Channel | `crossbeam-channel` |
| Config | `serde`, `toml` |
| Log | `serde_json` |
| Manifest admin | `embed-manifest` (di `build.rs`) |
| Error handling | `anyhow` |

**GUI:** pakai **Win32 native** lewat crate `windows`, **bukan** egui/iced/Tauri (terlalu berat RAM-nya). Alternatif yang lebih mudah untuk pemula: `native-windows-gui` (ada TrayNotification dan ListView). Boleh dipakai kalau masih bisa di-build dengan toolchain terbaru; kalau tidak, kembali ke `windows` langsung.

---

## 4. Capture: supaya tidak ada yang lolos

### 4.1 Verifikasi provider di mesin ini dulu
```powershell
logman query providers "Microsoft-Windows-Kernel-Network"
```
```powershell
logman query providers "Microsoft-Windows-Kernel-Process"
```
```powershell
logman query providers "Microsoft-Windows-DNS-Client"
```
Ambil GUID dan keyword dari output ini. Kernel-Network seharusnya `{7DD42A49-5329-4832-8DFD-43D979153A88}`; **pastikan cocok**.

### 4.2 ETW: Microsoft-Windows-Kernel-Network (sumber utama)
- Buat **real-time user session** sendiri bernama `NetWatch` lewat `ferrisetw` (`UserTrace`). Butuh admin.
- Kalau session dengan nama yang sama masih nyangkut dari run sebelumnya (misalnya karena crash), **stop dulu** sebelum start (ferrisetw punya helper untuk stop trace berdasarkan nama; atau pakai `ControlTraceW` dengan `EVENT_TRACE_CONTROL_STOP`).
- Event penting (ID dari manifest; **verifikasi dengan mencetak event mentah**):
  - TCP IPv4: connect `12`, accept `15`, disconnect `13`, reconnect `16`, send `10`, recv `11`
  - TCP IPv6: connect `28`, accept `31`, disconnect `29`, reconnect `32`, send `26`, recv `27`
  - UDP IPv4: send `42`, recv `43`. UDP IPv6: send `58`, recv `59`
- Field: `PID`, `size`, `daddr`, `saddr`, `dport`, `sport`. **Periksa byte order port** (kemungkinan network byte order). Tes dengan koneksi ke port yang diketahui (443) dan pastikan angkanya benar.
- Arah koneksi: **connect = outbound**, **accept = inbound**. Untuk UDP tidak ada handshake, jadi arahnya ditentukan dari event pertama (send-duluan = outbound, recv-duluan = inbound) **dan** dari apakah port lokal adalah port yang sedang listen (data snapshot).
- Event send/recv **bervolume tinggi**: jangan buat baris baru per paket. Agregasikan menjadi counter bytes/paket per koneksi. Kalau CPU terlalu tinggi, boleh menyaring send/recv TCP via keyword, **tapi connect/accept dan semua UDP wajib tetap di-capture**.
- **Event hilang:** secara berkala (tiap 5 detik) query statistik session (`ControlTraceW` + `EVENT_TRACE_CONTROL_QUERY` → `EventsLost`, `RealTimeBuffersLost`). Tampilkan di status bar UI. Kalau > 0, tampilkan peringatan dan tulis ke log. Perbesar buffer session (misalnya 64 buffer × 256 KB) supaya ini jarang terjadi.

### 4.3 ETW: Microsoft-Windows-Kernel-Process
Tujuannya supaya proses yang hidupnya sangat singkat tetap punya nama/path. Saat koneksi diproses, prosesnya mungkin sudah exit dan `OpenProcess` gagal.
- Simpan map `PID -> (image path, parent PID, start time, command line kalau ada)` dari event process start. Hapus entri beberapa menit setelah process stop (jangan langsung, karena event koneksi bisa datang sedikit terlambat).
- Perhitungkan **reuse PID**: gunakan start time untuk membedakan.

### 4.4 ETW: Microsoft-Windows-DNS-Client
- Dari event query-completed (cek ID-nya, biasanya 3008), ambil `QueryName` dan `QueryResults` (daftar IP).
- Simpan cache `IP -> (domain, PID yang query, waktu)`. Dipakai untuk menampilkan domain dan untuk aturan "koneksi ke IP tanpa DNS lookup".

### 4.5 Snapshot tabel koneksi (IP Helper)
- Saat start, panggil `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`, untuk `AF_INET` **dan** `AF_INET6`) dan `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`, dua family). Ini menangkap koneksi dan port listen yang **sudah ada sebelum NetWatch berjalan**.
- Ulangi **tiap 5 detik** sebagai rekonsiliasi. Kalau snapshot menemukan koneksi yang tidak pernah terlihat di ETW, tandai `source = snapshot_only` dan catat. Itu indikasi ada celah capture yang harus diselidiki.
- Daftar port **LISTEN** dari sini juga dipakai untuk menentukan arah inbound.

### 4.6 WFP audit (menutup ICMP, raw socket, dan jadi sumber kedua)
ETW Kernel-Network tidak meliput ICMP (ping) dan raw socket. Windows Filtering Platform mencatat **semua** koneksi yang diizinkan atau diblokir, termasuk ICMP.
- Butuh audit policy diaktifkan. **Ini mengubah setting sistem, jadi tanya user dulu** (tampilkan dialog saat first run):
  ```powershell
  auditpol /set /subcategory:"Filtering Platform Connection" /success:enable /failure:enable
  ```
  Simpan state awal (`auditpol /get /subcategory:"Filtering Platform Connection"`) supaya bisa **dikembalikan** dari menu tray ("Matikan WFP audit").
- Langganan real-time ke channel `Security` dengan `EvtSubscribe`, query event ID **5156** (diizinkan) dan **5157** (diblokir). Field: `ProcessID`, `Application` (path dalam format `\device\harddiskvolumeN\...`, jadi konversi ke path DOS), `Direction`, `SourceAddress`, `SourcePort`, `DestAddress`, `DestPort`, `Protocol` (1 = ICMP, 6 = TCP, 17 = UDP, 58 = ICMPv6).
- Audit ini bisa membuat Security log cepat penuh. Sarankan ke user untuk memperbesar ukuran log, atau biarkan log itu menimpa entri lama; NetWatch tetap menyimpan datanya sendiri.
- Kalau user menolak WFP audit: NetWatch tetap jalan, tapi status bar menampilkan "ICMP/raw tidak dipantau".

### 4.7 Batasan yang harus dijelaskan di UI/README akhir (jujur)
- Traffic dari driver kernel tampil sebagai PID 4 (System).
- Malware tingkat rootkit dengan driver jaringan sendiri bisa melewati seluruh stack TCP/IP Windows. Tidak ada tool user-mode yang bisa menjamin menangkapnya; satu-satunya cara adalah memantau dari luar PC (router/firewall).

---

## 5. Info proses (`procinfo.rs`)
Untuk setiap PID (dengan cache):
- Path image: `QueryFullProcessImageNameW`. Kalau gagal, ambil dari map Kernel-Process atau dari field WFP.
- **Signature:** `WinVerifyTrust`. **Penting:** banyak file sistem Windows **catalog-signed** (tidak ada signature di filenya sendiri), jadi `WINTRUST_FILE_INFO` saja akan gagal. Kalau itu gagal, cari lewat catalog (`CryptCATAdminAcquireContext2` → `CryptCATAdminCalcHashFromFileHandle2` → `CryptCATAdminEnumCatalogFromHash` → `WinVerifyTrust` dengan `WINTRUST_CATALOG_INFO`). Ambil nama signer (subject sertifikat).
- Cache signature berdasarkan `(path, ukuran file, waktu modifikasi)`. Jangan cek ulang tiap event; cek signature itu mahal.
- **svchost:** petakan PID ke nama service lewat `EnumServicesStatusExW` (`SERVICE_PROCESS_INFO`, cocokkan `dwProcessId`). Tampilkan, misalnya, `svchost.exe (Dnscache)`.
- Parent process, untuk aturan "Office/browser memunculkan powershell".
- Apakah proses punya jendela yang terlihat (`EnumWindows` + `GetWindowThreadProcessId`). Opsional, untuk aturan "proses background".

---

## 6. Klasifikasi (`classify.rs`)

Setiap koneksi mendapat **Verdict** dan **daftar alasan** (alasan selalu ditampilkan, supaya user tahu kenapa sebuah koneksi diberi tanda):

| Verdict | Warna | Arti |
|---|---|---|
| `Suspicious` | merah | ada minimal satu aturan "sus" yang kena (skor ≥ ambang) |
| `Unusual` | kuning | ada aturan ringan yang kena, layak dilihat |
| `App` | putih | aplikasi pihak ketiga yang ditandatangani dan berperilaku normal |
| `WindowsCommon` | abu-abu | traffic normal Windows |
| `Local` | abu-abu muda | loopback (127.0.0.0/8, ::1) |

Pakai sistem skor sederhana. Aturan, bobot, dan ambang disimpan di `config/whitelist.toml` (atau `rules.toml`) supaya mudah diatur.

### Aturan "WindowsCommon" (semua harus terpenuhi)
- Path di bawah `C:\Windows\System32`, `C:\Windows\SysWOW64`, `C:\Windows\SystemApps`, `C:\Program Files\WindowsApps` (khusus paket Microsoft), atau `C:\ProgramData\Microsoft\Windows Defender`, **dan**
- Ditandatangani Microsoft (signer mengandung "Microsoft Windows" / "Microsoft Corporation"), **dan**
- Proses atau service termasuk daftar dikenal, misalnya: `svchost` (Dnscache, wuauserv, BITS, DoSvc, W32Time, CryptSvc, WpnService, DiagTrack, NlaSvc, Dhcp, iphlpsvc, LanmanServer/Workstation, mpssvc), `MsMpEng.exe`, `MpDefenderCoreService.exe`, `SearchHost.exe`, `StartMenuExperienceHost.exe`, `msedge.exe`, `OneDrive.exe`, `smartscreen.exe`, `backgroundTaskHost.exe`, `WWAHost.exe`, `lsass.exe` (lokal/domain), `System` (PID 4, port 445/139/137/138/5357 di LAN).
- Port/protokol yang wajar: DNS 53, DHCP 67/68, NTP 123, mDNS 5353, LLMNR 5355, SSDP 1900, NetBIOS 137–139, SMB 445 (**di LAN saja**), HTTPS 443, HTTP 80.

### Aturan "Suspicious" (bobot tinggi)
- Image **tidak ditandatangani** atau signature tidak valid, **dan** berjalan dari `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%` (selain `Programs`), `Downloads`, `C:\Users\Public`, `C:\ProgramData` (root), atau Recycle Bin.
- Nama mirip proses sistem tapi lokasinya salah (`svchost.exe`, `lsass.exe`, `csrss.exe`, `services.exe` di luar `System32`) atau typosquat (`scvhost`, `svch0st`, `lsas`).
- LOLBins yang membuat koneksi keluar: `powershell.exe`, `pwsh.exe`, `cmd.exe`, `rundll32.exe`, `regsvr32.exe`, `mshta.exe`, `wscript.exe`, `cscript.exe`, `certutil.exe`, `bitsadmin.exe`, `msbuild.exe`, `installutil.exe`.
- Parent mencurigakan: Office (`winword`, `excel`, `powerpnt`, `outlook`) atau browser yang memunculkan shell/LOLBin yang kemudian membuka koneksi.
- **Listen** di `0.0.0.0` / `::` (terbuka ke jaringan) oleh proses yang tidak di whitelist.
- Port yang sering dipakai malware/C2/tool: 4444, 1337, 31337, 6666–6669 (IRC), 9001/9030/9050/9150 (Tor), 5555, 8333/18333 (bitcoin node), 3333/14444 (stratum mining), 23 (telnet), RDP 3389 inbound dari internet.
- Koneksi keluar ke **IP mentah tanpa DNS lookup sebelumnya** dari proses yang tidak punya jendela (pakai cache DNS-Client). Ini cukup "Unusual", kecuali dikombinasikan dengan aturan lain.
- **Beaconing:** koneksi berulang ke tujuan yang sama dengan interval sangat teratur (misalnya variasi < 10% selama ≥ 5 kali). Simpan riwayat waktu per `(proses, tujuan)`.
- Diblokir oleh firewall (WFP 5157) secara berulang.

### Aturan "Unusual" (bobot ringan)
- Ditandatangani, tapi bukan oleh vendor di daftar trusted.
- Port tujuan tidak umum (bukan 80/443/53/123/dll.) dari aplikasi biasa.
- Proses yang baru pertama kali terlihat membuat koneksi (simpan daftar proses yang pernah dilihat di file state).

### Whitelist user
- Klik kanan baris di UI → "Percayai proses ini" / "Percayai tujuan ini" → disimpan ke `whitelist.toml` (berdasarkan path **plus** signer, bukan nama file saja, supaya tidak bisa ditiru).

---

## 7. UI

- **Tray icon** dengan warna sesuai status: hijau = aman, kuning = ada yang unusual, merah = ada yang suspicious. Menu: Buka, Jeda/Lanjut, Buka folder log, Matikan/Aktifkan WFP audit, Keluar.
- **Notifikasi** (balloon/toast) **hanya** untuk koneksi `Suspicious` baru. Rate-limit maksimal 1 notifikasi per proses per 5 menit.
- **Jendela utama**: ListView **virtual** (`LVS_OWNERDATA`, supaya tetap ringan walaupun ada ribuan baris). Kolom:
  `Waktu | Verdict | Arah (IN/OUT/LISTEN) | Proto | Proses (PID) | Service | Lokal | Remote | Domain | Port | Bytes | Signer | Alasan`
- Filter cepat: tombol/tab **Semua / Sus / Unusual / Windows / App**, kotak pencarian teks, centang "sembunyikan loopback".
- Dua mode tampilan: **Aktif sekarang** dan **Riwayat** (semua koneksi sejak NetWatch start, termasuk yang sudah tertutup; ini penting supaya koneksi singkat tetap terlihat).
- **Status bar:** jumlah event/detik, **events lost (ETW)**, status WFP audit (aktif/tidak), RAM NetWatch sendiri.
- Menutup jendela = minimize ke tray, bukan keluar.
- Single instance (named mutex). Kalau dijalankan lagi, buka jendela instance yang sudah ada.

---

## 8. Logging & penyimpanan

- Folder: `%ProgramData%\NetWatch\` (karena app berjalan sebagai admin).
  - `logs\connections-YYYY-MM-DD.jsonl`: satu baris per koneksi baru dan per perubahan verdict. Rotasi harian, hapus otomatis setelah 30 hari (bisa diatur).
  - `state.json`: proses yang pernah terlihat, riwayat beaconing yang ringkas.
  - `whitelist.toml` dan `rules.toml`: disalin dari `config/` saat first run.
- Tulis log dengan `BufWriter` dan flush berkala (tiap 1–2 detik), jangan flush per event.

---

## 9. Milestone (kerjakan berurutan, tes setiap milestone)

1. **M1: Setup.** Toolchain terpasang, `cargo run` mencetak "hello". Manifest `requireAdministrator` sudah ter-embed (exe memunculkan UAC).
2. **M2: ETW mentah.** Program console mencetak setiap event Kernel-Network (ID, PID, alamat, port) apa adanya. Verifikasi ID dan byte order port. **Belum ada GUI.**
3. **M3: Snapshot + model + aggregator.** Gabungkan ETW dan snapshot jadi `Connection`, tampilkan tabel di console tiap 2 detik, tampilkan events lost.
4. **M4: procinfo + DNS + Kernel-Process.** Nama/path/signer/service/domain terisi, termasuk untuk proses yang sudah exit.
5. **M5: Klasifikasi + log JSONL.**
6. **M6: WFP audit** (dengan dialog izin dan opsi revert).
7. **M7: GUI** (tray, jendela ListView virtual, filter, notifikasi). Pakai flag `#![windows_subsystem = "windows"]` hanya untuk build release; build debug tetap punya console untuk log.
8. **M8: Optimisasi & release.** `cargo build --release` dengan `[profile.release]` berisi `opt-level = 3`, `lto = true`, `codegen-units = 1`, `strip = true`, `panic = "abort"`. Ukur RAM/CPU (lihat target di bawah).

### Target ringan (setelah M8)
- RAM idle < 20 MB, CPU idle ≈ 0% (jendela tertutup), CPU < 2% saat browsing/download biasa.
- Ukuran exe < 10 MB.

---

## 10. Cara mengetes "tidak ada yang lolos" (acceptance test)

Jalankan NetWatch (sebagai admin), lalu di PowerShell lain:

**Koneksi TCP super singkat (20×), semuanya harus muncul di Riwayat:**
```powershell
1..20 | ForEach-Object { try { $c = New-Object Net.Sockets.TcpClient; $c.Connect('1.1.1.1', 443); $c.Close() } catch {} }
```

**HTTP request biasa:**
```powershell
curl.exe -s -o NUL https://example.com
```

**DNS (UDP 53); domain harus terlihat di kolom Domain:**
```powershell
Resolve-DnsName example.org -DnsOnly
```

**ICMP; harus muncul kalau WFP audit aktif:**
```powershell
ping -n 2 1.1.1.1
```

**Listener inbound di port sus; harus berwarna MERAH:**
```powershell
$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, 4444); $l.Start(); Start-Sleep 15; $l.Stop()
```

**LOLBin keluar (powershell ke internet); harus SUS/Unusual dengan alasan "LOLBin":**
```powershell
powershell -NoProfile -Command "Invoke-WebRequest https://example.com -UseBasicParsing | Out-Null"
```

**Proses singkat yang langsung exit; nama proses harus tetap terisi (bukan "unknown"):**
```powershell
cmd /c "curl.exe -s -o NUL https://example.com"
```

Kriteria lulus:
- Semua tes di atas muncul dengan PID/nama proses yang benar.
- Counter **events lost = 0** selama tes normal.
- Tidak ada baris `snapshot_only` yang tidak bisa dijelaskan.
- Windows Update / Defender / DNS tampil sebagai `WindowsCommon`, bukan merah.

---

## 11. Hal yang sengaja TIDAK dikerjakan (kecuali user minta)
- Memblokir koneksi (NetWatch hanya memantau, bukan firewall).
- Packet capture isi payload (Npcap/pcap).
- Mengirim data ke server mana pun. **NetWatch 100% lokal, tanpa telemetry**, termasuk tanpa lookup reputasi IP online.
- Auto-start saat boot. Boleh ditawarkan nanti lewat Task Scheduler (`schtasks` dengan "run with highest privileges"), tapi tanya dulu.
