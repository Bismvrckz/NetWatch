//! Transport named pipe Win32 untuk komunikasi core ↔ UI.
//!
//! Arsitektur keamanan (wajib aktif di mode produksi):
//! 1. **DACL ketat (`PipeSecurity::AdminsOnly`)**: SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)`
//!    hanya mengizinkan SYSTEM dan Built-in Administrators mengakses pipe.
//!    `P` (Protected) mencegah pewarisan izin yang lebih longgar.
//! 2. **`FILE_FLAG_FIRST_PIPE_INSTANCE`**: gagal jika sudah ada proses lain yang
//!    lebih dulu membuat pipe dengan nama sama (mencegah serangan *pipe squatting*).
//! 3. **`PIPE_REJECT_REMOTE_CLIENTS`**: menolak koneksi dari mesin lain lewat SMB/jaringan.
//! 4. **Maksimal 1 instance (`nMaxInstances = 1`)**: hanya satu UI yang boleh terhubung sekaligus.
//! 5. **Verifikasi PID client (`GetNamedPipeClientProcessId`)**: setelah client terhubung,
//!    server memastikan PID client sama dengan PID proses UI yang baru saja di-spawn core.
//!    Jika tidak cocok, server langsung memutus client tersebut dan kembali menunggu.
//!
//! Kenapa memakai `FILE_FLAG_OVERLAPPED` walau API publiknya blocking?
//! Di Windows, handle named pipe *synchronous* (tanpa `FILE_FLAG_OVERLAPPED`) mengunci
//! `ReadFile` dan `WriteFile` secara global di kernel. Akibatnya jika thread pembaca sedang
//! menunggu perintah UI di `ReadFile`, thread pengirim tidak bisa mengirim `Snapshot` (deadlock!).
//! Dengan `FILE_FLAG_OVERLAPPED` + event masing-masing, baca dan tulis berjalan full-duplex
//! tanpa deadlock, dan penutupan koneksi bisa membatalkan `ReadFile` dengan `CancelIoEx`.

use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::Serialize;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
    TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, ResetEvent, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE,
};

use crate::ipc::protocol::{
    read_frame, write_frame, write_frame_with_buf, CoreToUi, ProtocolError, UiToCore,
};

/// Ukuran buffer I/O kernel untuk named pipe (64 KiB).
const PIPE_BUFFER_SIZE: u32 = 64 * 1024;

/// SDDL produksi: DACL terlindungi (`P`), akses penuh (`GA`) hanya untuk SYSTEM (`SY`)
/// dan Built-in Administrators (`BA`).
const PRODUCTION_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Koneksi di sisi core (kirim `CoreToUi`, terima `UiToCore`).
pub type ServerConnection = PipeConnection<CoreToUi, UiToCore>;

/// Koneksi di sisi UI (kirim `UiToCore`, terima `CoreToUi`).
pub type ClientConnection = PipeConnection<UiToCore, CoreToUi>;

/// Kebijakan DACL untuk named pipe server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeSecurity {
    /// Mode produksi: hanya SYSTEM dan Built-in Administrators (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`).
    AdminsOnly,
    /// Mode pengujian tanpa hak admin: hanya SID user yang sedang menjalankan proses ini.
    CurrentUser,
}

impl PipeSecurity {
    fn to_sddl(self) -> io::Result<String> {
        match self {
            PipeSecurity::AdminsOnly => Ok(PRODUCTION_SDDL.to_string()),
            PipeSecurity::CurrentUser => {
                let sid = current_user_sid_string()?;
                Ok(format!("D:P(A;;GA;;;{})", sid))
            }
        }
    }
}

/// Kembalikan nama named pipe produksi untuk sesi Windows saat ini:
/// `\\.\pipe\netwatch-<session id>`.
///
/// Memakai session ID agar pengguna berbeda (RDP / Fast User Switching) tidak saling bentrok.
pub fn default_pipe_name() -> io::Result<String> {
    let pid = unsafe { GetCurrentProcessId() };
    let mut session_id: u32 = 0;
    unsafe {
        ProcessIdToSessionId(pid, &mut session_id).map_err(win_err_to_io)?;
    }
    Ok(format!(r"\\.\pipe\netwatch-{}", session_id))
}

/// Pembungkus RAII untuk `HANDLE` Windows agar selalu ditutup saat `Drop`.
struct OwnedHandle(HANDLE);

// Safety: HANDLE kernel Windows (pipe, event, token) aman dipindahkan antar-thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Pembungkus RAII untuk `PSECURITY_DESCRIPTOR` hasil `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
/// Memori dialokasikan oleh Windows sehingga wajib dibebaskan dengan `LocalFree`.
struct OwnedSecurityDescriptor {
    raw: PSECURITY_DESCRIPTOR,
}

impl OwnedSecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let wide = to_wide_null(sddl);
        let mut raw = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut raw,
                None,
            )
            .map_err(win_err_to_io)?;
        }
        Ok(Self { raw })
    }

    fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.raw.0,
            // Jangan izinkan handle pipe diwariskan otomatis ke proses anak.
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.raw.0.is_null() {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.raw.0)));
            }
        }
    }
}

/// Server named pipe (sisi **core**).
///
/// Menyimpan satu instance pipe secara terus-menerus selama `PipeServer` hidup sehingga:
/// - Tidak ada celah *pipe squatting* saat berganti dari satu client ke client berikutnya.
/// - Server lain yang mencoba membuka nama yang sama akan ditolak (`FILE_FLAG_FIRST_PIPE_INSTANCE`).
/// - Client kedua saat satu client aktif akan ditolak (`nMaxInstances = 1`).
pub struct PipeServer {
    name: String,
    handle: Arc<OwnedHandle>,
    /// Menandai apakah saat ini sudah ada `ServerConnection` yang aktif memegang pipe.
    client_active: Arc<AtomicBool>,
}

impl PipeServer {
    /// Buat server produksi pada `\\.\pipe\netwatch-<session id>` dengan keamanan `PipeSecurity::AdminsOnly`.
    pub fn bind_production() -> io::Result<Self> {
        let name = default_pipe_name()?;
        Self::bind(&name, PipeSecurity::AdminsOnly)
    }

    /// Buat server named pipe pada `name` dengan kebijakan keamanan `security`.
    /// Untuk produksi, selalu gunakan `bind_production()` atau `PipeSecurity::AdminsOnly`.
    pub fn bind(name: &str, security: PipeSecurity) -> io::Result<Self> {
        let sddl = security.to_sddl()?;
        let sd = OwnedSecurityDescriptor::from_sddl(&sddl)?;
        let sa = sd.as_security_attributes();
        let wide_name = to_wide_null(name);

        // Gabungan flag keamanan & mode pipe:
        // - PIPE_ACCESS_DUPLEX: komunikasi dua arah (core <-> UI)
        // - FILE_FLAG_FIRST_PIPE_INSTANCE: gagal jika pipe dengan nama sama sudah dibuat proses lain (anti-squatting)
        // - FILE_FLAG_OVERLAPPED: mengizinkan ReadFile & WriteFile paralel tanpa deadlock di kernel
        let open_mode =
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED;

        // Mode transmisi & batas akses jaringan:
        // - PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT: stream byte cocok untuk framing [u32 LE][JSON]
        // - PIPE_REJECT_REMOTE_CLIENTS: blokir koneksi dari mesin lain melalui jaringan (SMB)
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

        let raw_handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide_name.as_ptr()),
                open_mode,
                pipe_mode,
                1, // nMaxInstances = 1: hanya satu client sekaligus
                PIPE_BUFFER_SIZE,
                PIPE_BUFFER_SIZE,
                0,
                Some(&sa),
            )
        };

        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_invalid() {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            name: name.to_string(),
            handle: Arc::new(OwnedHandle(raw_handle)),
            client_active: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Nama pipe yang sedang didengarkan server ini.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Tunggu satu client terhubung dan pastikan PID client sama dengan `expected_pid`.
    ///
    /// Jika proses dengan PID lain mencoba terhubung, server langsung memutus koneksi itu
    /// (`DisconnectNamedPipe`) dan terus menunggu sampai proses dengan `expected_pid` terhubung.
    pub fn accept_one(&self, expected_pid: u32) -> io::Result<ServerConnection> {
        self.accept_one_matching(|pid| pid == expected_pid, None)
    }

    /// Sama seperti `accept_one`, tetapi berhenti dengan `io::ErrorKind::TimedOut` bila
    /// melewati `timeout` tanpa ada client dengan PID yang cocok.
    pub fn accept_one_timeout(
        &self,
        expected_pid: u32,
        timeout: Duration,
    ) -> io::Result<ServerConnection> {
        self.accept_one_matching(|pid| pid == expected_pid, Some(timeout))
    }

    /// Implementasi internal `accept_one` dengan predicate verifikasi PID yang bisa disuntikkan
    /// (memudahkan pengujian skenario "PID salah ditolak lalu client berikutnya diterima").
    fn accept_one_matching<F>(
        &self,
        mut pid_allowed: F,
        timeout: Option<Duration>,
    ) -> io::Result<ServerConnection>
    where
        F: FnMut(u32) -> bool,
    {
        if self
            .client_active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "pipe server already has an active client connection",
            ));
        }

        // Guard memastikan `client_active` kembali `false` jika `accept` gagal/timeout sebelum mengembalikan koneksi.
        let mut active_guard = ActiveFlagGuard {
            flag: Some(Arc::clone(&self.client_active)),
        };

        let deadline = timeout.map(|d| Instant::now() + d);

        loop {
            let remaining = match deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(r) if !r.is_zero() => Some(r),
                    _ => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "timed out waiting for expected pipe client",
                        ));
                    }
                },
                None => None,
            };

            match connect_pipe_overlapped(self.handle.0, remaining) {
                Ok(()) => {}
                Err(err) if err.raw_os_error() == Some(ERROR_NO_DATA.0 as i32) => {
                    // Client terhubung lalu langsung tutup sebelum `ConnectNamedPipe` sempat dipanggil.
                    // Reset instance pipe lalu lanjut menunggu client berikutnya.
                    unsafe {
                        let _ = DisconnectNamedPipe(self.handle.0);
                    }
                    continue;
                }
                Err(err) => return Err(err),
            }

            // Cek PID proses client melalui kernel Windows (tidak bisa dipalsukan oleh client).
            let mut client_pid: u32 = 0;
            let pid_ok = unsafe { GetNamedPipeClientProcessId(self.handle.0, &mut client_pid) };
            match pid_ok {
                Ok(()) if pid_allowed(client_pid) => {
                    // Lepas guard agar ownership status `client_active` pindah ke `ServerConnection`.
                    active_guard.disarm();
                    return PipeConnection::new(
                        Arc::clone(&self.handle),
                        true,
                        Some(Arc::clone(&self.client_active)),
                    );
                }
                _ => {
                    // PID tidak cocok (atau gagal dibaca): putus segera dan lanjut menunggu.
                    unsafe {
                        let _ = DisconnectNamedPipe(self.handle.0);
                    }
                }
            }
        }
    }
}

/// Guard kecil untuk mereset `client_active` bila `accept_one` keluar karena error/timeout.
struct ActiveFlagGuard {
    flag: Option<Arc<AtomicBool>>,
}

impl ActiveFlagGuard {
    fn disarm(&mut self) {
        self.flag = None;
    }
}

impl Drop for ActiveFlagGuard {
    fn drop(&mut self) {
        if let Some(flag) = self.flag.take() {
            flag.store(false, Ordering::Release);
        }
    }
}

/// Hubungkan proses **UI** (client) ke named pipe produksi `\\.\pipe\netwatch-<session id>`.
pub fn connect_production(timeout: Duration) -> io::Result<ClientConnection> {
    let name = default_pipe_name()?;
    connect(&name, timeout)
}

/// Hubungkan proses client ke named pipe `name`, mencoba ulang sampai batas `timeout`.
///
/// Mengembalikan error `TimedOut` jika pipe sedang sibuk oleh client lain hingga batas waktu habis,
/// atau `NotFound` jika server belum berjalan sampai batas waktu habis.
pub fn connect(name: &str, timeout: Duration) -> io::Result<ClientConnection> {
    let wide_name = to_wide_null(name);
    let deadline = Instant::now() + timeout;

    loop {
        let open_res = unsafe {
            CreateFileW(
                PCWSTR(wide_name.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                // Overlapped agar client juga bisa kirim perintah sambil terus membaca snapshot.
                FILE_FLAG_OVERLAPPED,
                None,
            )
        };

        match open_res {
            Ok(raw_handle) if !raw_handle.is_invalid() => {
                return PipeConnection::new(Arc::new(OwnedHandle(raw_handle)), false, None);
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "CreateFileW returned invalid handle",
                ));
            }
            Err(err) => {
                let win_code = win32_code_from_error(&err);
                let remaining = deadline.saturating_duration_since(Instant::now());

                if win_code == ERROR_PIPE_BUSY.0 {
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "named pipe is busy (another client is connected)",
                        ));
                    }
                    // Tunggu hingga instance pipe bebas (dibatasi potongan 50ms agar deadline akurat).
                    let wait_ms = remaining.as_millis().min(50) as u32;
                    let _ = unsafe { WaitNamedPipeW(PCWSTR(wide_name.as_ptr()), wait_ms.max(1)) };
                    continue;
                }

                if win_code == ERROR_FILE_NOT_FOUND.0 {
                    if remaining.is_zero() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("named pipe not found: {}", name),
                        ));
                    }
                    thread::sleep(remaining.min(Duration::from_millis(10)));
                    continue;
                }

                return Err(win_err_to_io(err));
            }
        }
    }
}

/// Koneksi named pipe aktif yang mendukung pengiriman (`send`) dan penerimaan (`recv`/`try_recv`)
/// secara bersamaan tanpa saling memblokir.
///
/// Di balik layar, satu thread pembaca khusus membaca bingkai dari pipe lalu mengirimkannya
/// melalui `std::sync::mpsc` channel. Dengan begitu, core dapat mendorong `Snapshot` setiap 1 detik
/// sambil tetap responsif terhadap perintah dari UI.
pub struct PipeConnection<Tx, Rx> {
    handle: Arc<OwnedHandle>,
    is_server: bool,
    server_active_flag: Option<Arc<AtomicBool>>,
    closing: Arc<AtomicBool>,
    stop_event: Arc<OwnedHandle>,
    writer: Mutex<OverlappedPipeWriter>,
    rx: Mutex<mpsc::Receiver<Result<Rx, ProtocolError>>>,
    reader_thread: Mutex<Option<JoinHandle<()>>>,
    _marker: PhantomData<fn(Tx)>,
}

impl<Tx, Rx> PipeConnection<Tx, Rx>
where
    Tx: Serialize,
    Rx: DeserializeOwned + Send + 'static,
{
    fn new(
        handle: Arc<OwnedHandle>,
        is_server: bool,
        server_active_flag: Option<Arc<AtomicBool>>,
    ) -> io::Result<Self> {
        let writer = OverlappedPipeWriter::new(Arc::clone(&handle))?;
        let reader_event = create_manual_reset_event()?;
        let stop_event = Arc::new(create_manual_reset_event()?);
        let closing = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<Result<Rx, ProtocolError>>();

        let reader_handle = Arc::clone(&handle);
        let reader_closing = Arc::clone(&closing);
        let reader_stop_event = Arc::clone(&stop_event);

        let reader_thread = thread::Builder::new()
            .name("netwatch-ipc-reader".to_string())
            .spawn(move || {
                let mut reader = OverlappedPipeReader {
                    handle: reader_handle,
                    event: reader_event,
                    stop_event: reader_stop_event,
                    closing: Arc::clone(&reader_closing),
                };
                loop {
                    if reader_closing.load(Ordering::Acquire) {
                        break;
                    }
                    match read_frame::<_, Rx>(&mut reader) {
                        Ok(msg) => {
                            if tx.send(Ok(msg)).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            // Jika penutupan disengaja oleh sisi ini, langsung keluar tanpa noise.
                            if !reader_closing.load(Ordering::Acquire) {
                                let _ = tx.send(Err(err));
                            }
                            break;
                        }
                    }
                }
            })?;

        Ok(Self {
            handle,
            is_server,
            server_active_flag,
            closing,
            stop_event,
            writer: Mutex::new(writer),
            rx: Mutex::new(rx),
            reader_thread: Mutex::new(Some(reader_thread)),
            _marker: PhantomData,
        })
    }

    /// Kirim satu pesan ke sisi lawan (thread-safe; tidak diblokir oleh `recv`).
    pub fn send(&self, msg: &Tx) -> Result<(), ProtocolError> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "IPC writer lock poisoned"))?;
        write_frame(&mut *writer, msg)
    }

    /// Kirim satu pesan memakai buffer serialisasi yang dapat dipakai ulang.
    pub fn send_with_buf(&self, msg: &Tx, buf: &mut Vec<u8>) -> Result<(), ProtocolError> {
        let mut writer = self
            .writer
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "IPC writer lock poisoned"))?;
        write_frame_with_buf(&mut *writer, msg, buf)
    }

    /// Tunggu (blocking) sampai pesan berikutnya diterima dari sisi lawan.
    pub fn recv(&self) -> Result<Rx, ProtocolError> {
        let rx = self
            .rx
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "IPC receiver lock poisoned"))?;
        match rx.recv() {
            Ok(res) => res,
            Err(_) => Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "IPC peer disconnected",
            ))),
        }
    }

    /// Tunggu pesan berikutnya maksimal selama `timeout`.
    /// Mengembalikan `Ok(None)` jika tidak ada pesan sampai batas waktu habis.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<Option<Rx>, ProtocolError> {
        let rx = self
            .rx
            .lock()
            .map_err(|_| io::Error::new(io::ErrorKind::Other, "IPC receiver lock poisoned"))?;
        match rx.recv_timeout(timeout) {
            Ok(res) => res.map(Some),
            Err(mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "IPC peer disconnected",
            ))),
        }
    }

    /// Cek secara non-blocking apakah sudah ada pesan masuk di antrean.
    pub fn try_recv(&self) -> Option<Result<Rx, ProtocolError>> {
        let rx = self.rx.lock().ok()?;
        match rx.try_recv() {
            Ok(res) => Some(res),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "IPC peer disconnected",
            )))),
        }
    }

}

impl<Tx, Rx> PipeConnection<Tx, Rx> {
    /// Putus koneksi secara bersih dan hentikan thread pembaca.
    /// Aman dipanggil lebih dari sekali (juga dipanggil otomatis saat `Drop`).
    pub fn close(&self) {
        if self.closing.swap(true, Ordering::AcqRel) {
            return;
        }

        // Nyalakan `stop_event` (manual-reset, tetap aktif) sebelum `CancelIoEx`:
        // ini menghilangkan race condition apabila thread pembaca baru saja akan memanggil `ReadFile`.
        unsafe {
            let _ = SetEvent(self.stop_event.0);
            let _ = CancelIoEx(self.handle.0, None);
        }

        if let Ok(mut guard) = self.reader_thread.lock() {
            if let Some(join) = guard.take() {
                let _ = join.join();
            }
        }

        // Di sisi server, DisconnectNamedPipe mereset instance pipe tanpa menutup handle server,
        // sehingga `PipeServer::accept_one` bisa langsung menerima client baru.
        if self.is_server {
            unsafe {
                let _ = DisconnectNamedPipe(self.handle.0);
            }
            if let Some(flag) = &self.server_active_flag {
                flag.store(false, Ordering::Release);
            }
        }
    }
}

impl<Tx, Rx> Drop for PipeConnection<Tx, Rx> {
    fn drop(&mut self) {
        self.close();
    }
}

/// Pembaca sinkron di atas handle named pipe overlapped.
struct OverlappedPipeReader {
    handle: Arc<OwnedHandle>,
    event: OwnedHandle,
    stop_event: Arc<OwnedHandle>,
    closing: Arc<AtomicBool>,
}

impl Read for OverlappedPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.closing.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "pipe closed",
            ));
        }

        unsafe {
            ResetEvent(self.event.0).map_err(win_err_to_io)?;
        }

        let mut ov = OVERLAPPED {
            hEvent: self.event.0,
            ..Default::default()
        };

        let read_res = unsafe { ReadFile(self.handle.0, Some(buf), None, Some(&mut ov)) };
        let is_pending = match read_res {
            Ok(()) => false,
            Err(err) => {
                let code = win32_code_from_error(&err);
                if code == ERROR_BROKEN_PIPE.0 || code == ERROR_PIPE_NOT_CONNECTED.0 {
                    // Peer menutup pipe: di Rust `Read`, EOF direpresentasikan dengan `Ok(0)`.
                    return Ok(0);
                }
                if code == ERROR_IO_PENDING.0 {
                    true
                } else {
                    return Err(win_err_to_io(err));
                }
            }
        };

        if is_pending {
            // Tunggu salah satu: data tiba (`self.event`) ATAU `close()` dipanggil (`self.stop_event`).
            // Pola ini menutup penuh race condition antara `ReadFile` dan `CancelIoEx`.
            let handles = [self.event.0, self.stop_event.0];
            let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
            if wait != WAIT_OBJECT_0 {
                // Wajib batalkan I/O lalu tunggu `GetOverlappedResult` agar kernel pasti
                // melepas pointer `ov` & `buf` sebelum fungsi ini kembali.
                unsafe {
                    let _ = CancelIoEx(self.handle.0, Some(&ov));
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(self.handle.0, &ov, &mut dummy, true);
                }
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "pipe read cancelled",
                ));
            }
        }

        let mut transferred: u32 = 0;
        let wait_res = unsafe { GetOverlappedResult(self.handle.0, &ov, &mut transferred, true) };
        match wait_res {
            Ok(()) => Ok(transferred as usize),
            Err(err) => {
                let code = win32_code_from_error(&err);
                if code == ERROR_BROKEN_PIPE.0 || code == ERROR_PIPE_NOT_CONNECTED.0 {
                    Ok(0)
                } else if code == ERROR_OPERATION_ABORTED.0 {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "pipe read cancelled",
                    ))
                } else {
                    Err(win_err_to_io(err))
                }
            }
        }
    }
}

/// Penulis sinkron di atas handle named pipe overlapped.
struct OverlappedPipeWriter {
    handle: Arc<OwnedHandle>,
    event: OwnedHandle,
}

impl OverlappedPipeWriter {
    fn new(handle: Arc<OwnedHandle>) -> io::Result<Self> {
        let event = create_manual_reset_event()?;
        Ok(Self { handle, event })
    }
}

impl Write for OverlappedPipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        unsafe {
            ResetEvent(self.event.0).map_err(win_err_to_io)?;
        }

        let mut ov = OVERLAPPED {
            hEvent: self.event.0,
            ..Default::default()
        };

        let write_res = unsafe { WriteFile(self.handle.0, Some(buf), None, Some(&mut ov)) };
        match write_res {
            Ok(()) => {}
            Err(err) => {
                let code = win32_code_from_error(&err);
                if code != ERROR_IO_PENDING.0 {
                    return Err(win_err_to_io(err));
                }
            }
        }

        let mut transferred: u32 = 0;
        unsafe {
            GetOverlappedResult(self.handle.0, &ov, &mut transferred, true)
                .map_err(win_err_to_io)?;
        }
        Ok(transferred as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Tidak ada buffer userspace di sini; `WriteFile` langsung memasukkan data ke buffer kernel pipe.
        // Sengaja tidak memanggil `FlushFileBuffers` karena di named pipe itu memblokir sampai peer
        // selesai membaca seluruh buffer, yang berisiko deadlock jika kedua sisi menulis bersamaan.
        Ok(())
    }
}

/// Tunggu satu client terhubung lewat `ConnectNamedPipe` dengan dukungan timeout aman.
fn connect_pipe_overlapped(handle: HANDLE, timeout: Option<Duration>) -> io::Result<()> {
    let event = create_manual_reset_event()?;
    let mut ov = OVERLAPPED {
        hEvent: event.0,
        ..Default::default()
    };

    let res = unsafe { ConnectNamedPipe(handle, Some(&mut ov)) };
    match res {
        Ok(()) => return Ok(()),
        Err(err) => {
            let code = win32_code_from_error(&err);
            // ERROR_PIPE_CONNECTED bukan kegagalan: artinya client sudah terhubung
            // tepat sebelum server sempat memanggil `ConnectNamedPipe`.
            if code == ERROR_PIPE_CONNECTED.0 {
                return Ok(());
            }
            if code != ERROR_IO_PENDING.0 {
                return Err(win_err_to_io(err));
            }
        }
    }

    let mut dummy: u32 = 0;
    match timeout {
        None => {
            unsafe {
                GetOverlappedResult(handle, &ov, &mut dummy, true).map_err(win_err_to_io)?;
            }
            Ok(())
        }
        Some(dur) => {
            let wait_ms = dur.as_millis().min(u32::MAX as u128) as u32;
            let wait = unsafe { WaitForSingleObject(event.0, wait_ms) };
            if wait == WAIT_OBJECT_0 {
                unsafe {
                    GetOverlappedResult(handle, &ov, &mut dummy, true).map_err(win_err_to_io)?;
                }
                Ok(())
            } else if wait == WAIT_TIMEOUT {
                // Wajib batalkan I/O dan tunggu hasil overlapped sebelum `ov` di-drop dari stack!
                unsafe {
                    let _ = CancelIoEx(handle, Some(&ov));
                    let cancel_res = GetOverlappedResult(handle, &ov, &mut dummy, true);
                    if cancel_res.is_ok() {
                        // Jika client sempat masuk di celah mikrodetik sebelum cancel, putus agar pipe bersih.
                        let _ = DisconnectNamedPipe(handle);
                    }
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for pipe client",
                ))
            } else {
                unsafe {
                    let _ = CancelIoEx(handle, Some(&ov));
                    let _ = GetOverlappedResult(handle, &ov, &mut dummy, true);
                }
                Err(io::Error::last_os_error())
            }
        }
    }
}

fn create_manual_reset_event() -> io::Result<OwnedHandle> {
    let h = unsafe { CreateEventW(None, true, false, None).map_err(win_err_to_io)? };
    Ok(OwnedHandle(h))
}

/// Ambil SID user saat ini dalam format string (mis. `"S-1-5-21-..."`) untuk `PipeSecurity::CurrentUser`.
fn current_user_sid_string() -> io::Result<String> {
    let mut raw_token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token)
            .map_err(win_err_to_io)?;
    }
    let token = OwnedHandle(raw_token);

    // Panggilan pertama: minta ukuran buffer yang diperlukan.
    let mut needed: u32 = 0;
    let first = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
    if let Err(err) = first {
        let code = win32_code_from_error(&err);
        if code != ERROR_INSUFFICIENT_BUFFER.0 {
            return Err(win_err_to_io(err));
        }
    }

    let mut buf = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
        .map_err(win_err_to_io)?;
    }

    let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    let mut sid_pwstr = PWSTR::null();
    unsafe {
        ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr).map_err(win_err_to_io)?;
    }

    // Salin string UTF-16 lalu bebaskan buffer milik Windows dengan `LocalFree`.
    let sid_result = unsafe { sid_pwstr.to_string() };
    unsafe {
        if !sid_pwstr.0.is_null() {
            let _ = LocalFree(Some(HLOCAL(sid_pwstr.0.cast())));
        }
    }

    sid_result.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Ekstrak kode error Win32 (`u32`) dari `windows::core::Error` (HRESULT FACILITY_WIN32).
fn win32_code_from_error(err: &windows::core::Error) -> u32 {
    let hresult = err.code().0 as u32;
    // HRESULT dari Win32 berbentuk 0x8007_XXXX, kode Win32 ada di 16 bit bawah.
    if (hresult & 0xFFFF_0000) == 0x8007_0000 {
        hresult & 0x0000_FFFF
    } else {
        unsafe { GetLastError().0 }
    }
}

fn win_err_to_io(err: windows::core::Error) -> io::Error {
    let code = win32_code_from_error(&err);
    if code != 0 {
        io::Error::from_raw_os_error(code as i32)
    } else {
        io::Error::new(io::ErrorKind::Other, err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    use crate::ipc::protocol::{validate_hello, AlertDto, SnapshotDto, VERSION};

    /// Buat nama pipe unik per unit test agar test paralel tidak saling bentrok.
    fn unique_test_pipe_name(tag: &str) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        format!(r"\\.\pipe\netwatch-test-{}-{}-{}", pid, tag, n)
    }

    #[test]
    fn default_pipe_name_contains_session_id() {
        let name = default_pipe_name().expect("default_pipe_name should succeed");
        assert!(name.starts_with(r"\\.\pipe\netwatch-"));
        let suffix = name.strip_prefix(r"\\.\pipe\netwatch-").unwrap();
        let _session_id: u32 = suffix.parse().expect("session id must be numeric");
    }

    #[test]
    fn client_connects_and_exchanges_messages_both_ways() {
        let pipe_name = unique_test_pipe_name("roundtrip");
        let server = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser)
            .expect("bind test pipe server");
        let my_pid = std::process::id();

        let server_thread = thread::spawn(move || {
            let conn = server
                .accept_one_timeout(my_pid, Duration::from_secs(3))
                .expect("accept client");

            // Terima Hello dan validasi versi
            let hello = conn
                .recv_timeout(Duration::from_secs(2))
                .expect("recv hello")
                .expect("hello present");
            validate_hello(&hello).expect("valid hello");

            // Kirim Snapshot + Alert ke UI
            let mut snap = SnapshotDto::default();
            snap.events_processed = 42;
            snap.wfp_active = true;
            conn.send(&CoreToUi::Snapshot(snap)).expect("send snapshot");
            conn.send(&CoreToUi::Alert(AlertDto {
                process_name: "test.exe".to_string(),
                remote: "1.2.3.4:4444".to_string(),
                reasons: vec![crate::strings::Reason::custom("Test alert")],
            }))
            .expect("send alert");

            // Terima perintah Pause(true) lalu Bye dari UI
            let pause = conn
                .recv_timeout(Duration::from_secs(2))
                .expect("recv pause")
                .expect("pause present");
            assert_eq!(pause, UiToCore::Pause(true));

            let bye = conn
                .recv_timeout(Duration::from_secs(2))
                .expect("recv bye")
                .expect("bye present");
            assert_eq!(bye, UiToCore::Bye);
        });

        let client = connect(&pipe_name, Duration::from_secs(2)).expect("client connect");
        client
            .send(&UiToCore::Hello { version: VERSION })
            .expect("send hello");

        let msg1 = client
            .recv_timeout(Duration::from_secs(2))
            .expect("recv snapshot")
            .expect("snapshot present");
        match msg1 {
            CoreToUi::Snapshot(s) => {
                assert_eq!(s.events_processed, 42);
                assert!(s.wfp_active);
            }
            other => panic!("expected Snapshot, got {:?}", other),
        }

        let msg2 = client
            .recv_timeout(Duration::from_secs(2))
            .expect("recv alert")
            .expect("alert present");
        match msg2 {
            CoreToUi::Alert(a) => assert_eq!(a.process_name, "test.exe"),
            other => panic!("expected Alert, got {:?}", other),
        }

        client.send(&UiToCore::Pause(true)).expect("send pause");
        client.send(&UiToCore::Bye).expect("send bye");
        drop(client);

        server_thread.join().expect("server thread finished cleanly");
    }

    #[test]
    fn second_client_is_refused_while_first_is_connected() {
        let pipe_name = unique_test_pipe_name("busy");
        let server = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser).unwrap();
        let my_pid = std::process::id();

        let (tx_done, rx_done) = mpsc::channel::<()>();
        let server_thread = thread::spawn(move || {
            let _conn = server
                .accept_one_timeout(my_pid, Duration::from_secs(3))
                .expect("accept first client");
            // Tahan koneksi pertama sampai tes client kedua selesai.
            let _ = rx_done.recv_timeout(Duration::from_secs(3));
        });

        let client1 = connect(&pipe_name, Duration::from_secs(2)).expect("first client connects");
        // Pastikan server sudah selesai accept sebelum mencoba client kedua.
        client1
            .send(&UiToCore::Hello { version: VERSION })
            .expect("client1 hello");

        // Client kedua harus ditolak (TimedOut karena PIPE_BUSY dengan nMaxInstances = 1).
        let client2 = connect(&pipe_name, Duration::from_millis(200));
        match client2 {
            Ok(_) => panic!("second client must be refused while first is connected"),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::TimedOut),
        }

        let _ = tx_done.send(());
        drop(client1);
        server_thread.join().unwrap();
    }

    #[test]
    fn client_with_wrong_pid_is_refused_and_server_keeps_waiting() {
        let pipe_name = unique_test_pipe_name("wrong-pid");
        let server = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser).unwrap();
        let wrong_pid = std::process::id().wrapping_add(1);

        // Bagian 1: server mengharapkan PID berbeda -> client saat ini langsung diputus & server tetap menunggu sampai timeout.
        let pipe_name_clone = pipe_name.clone();
        let client_thread = thread::spawn(move || {
            let client = connect(&pipe_name_clone, Duration::from_secs(2))
                .expect("OS opens pipe before server PID check");
            // Server akan langsung memutus pipe karena PID salah; recv harus mengembalikan error.
            let _ = client.send(&UiToCore::Hello { version: VERSION });
            let recv_res = client.recv_timeout(Duration::from_secs(1));
            assert!(
                recv_res.is_err(),
                "client with wrong PID must be disconnected by server"
            );
        });

        let accept_res = server.accept_one_timeout(wrong_pid, Duration::from_millis(350));
        match accept_res {
            Ok(_) => panic!("server must not accept client with mismatched PID"),
            Err(err) => assert_eq!(err.kind(), io::ErrorKind::TimedOut),
        }
        client_thread.join().unwrap();

        // Bagian 2: buktikan server tetap menunggu dan menerima client berikutnya setelah menolak koneksi pertama.
        let mut attempts = 0u32;
        let pipe_name_clone2 = pipe_name.clone();
        let clients_thread = thread::spawn(move || {
            // Koneksi 1 (akan ditolak oleh predicate simulasi wrong PID)
            let bad = connect(&pipe_name_clone2, Duration::from_secs(2)).unwrap();
            let _ = bad.send(&UiToCore::Hello { version: VERSION });
            assert!(bad.recv_timeout(Duration::from_secs(1)).is_err());
            drop(bad);

            // Koneksi 2 (diterima oleh server yang tetap menunggu)
            let good = connect(&pipe_name_clone2, Duration::from_secs(2)).unwrap();
            good.send(&UiToCore::Clear).unwrap();
            let reply = good
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .expect("reply from server");
            assert!(matches!(reply, CoreToUi::Alert(_)));
        });

        let conn = server
            .accept_one_matching(
                |pid| {
                    attempts += 1;
                    // Tolak percobaan pertama (simulasi PID salah), terima percobaan kedua jika PID cocok.
                    attempts >= 2 && pid == std::process::id()
                },
                Some(Duration::from_secs(3)),
            )
            .expect("server should accept second client after rejecting first");
        assert_eq!(attempts, 2);

        let cmd = conn.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
        assert_eq!(cmd, UiToCore::Clear);
        conn.send(&CoreToUi::Alert(AlertDto {
            process_name: "ok.exe".to_string(),
            remote: "127.0.0.1:80".to_string(),
            reasons: vec![crate::strings::Reason::custom("accepted")],
        }))
        .unwrap();

        drop(conn);
        clients_thread.join().unwrap();
    }

    #[test]
    fn server_accepts_new_client_after_first_disconnects() {
        let pipe_name = unique_test_pipe_name("reconnect");
        let server = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser).unwrap();
        let my_pid = std::process::id();

        let server_thread = thread::spawn(move || {
            // Sesi client 1
            {
                let conn1 = server
                    .accept_one_timeout(my_pid, Duration::from_secs(3))
                    .expect("accept client 1");
                let msg = conn1.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
                assert_eq!(msg, UiToCore::Pause(true));
                // Kirim balasan agar client 1 tahu pesannya sudah diterima sebelum memutus koneksi.
                conn1
                    .send(&CoreToUi::Snapshot(SnapshotDto::default()))
                    .expect("ack client 1");
                // Tunggu client 1 putus (recv mengembalikan Err)
                assert!(conn1.recv_timeout(Duration::from_secs(2)).is_err());
                // `conn1` di-drop di akhir blok -> DisconnectNamedPipe dipanggil otomatis
            }

            // Sesi client 2 pada PipeServer yang sama
            {
                let conn2 = server
                    .accept_one_timeout(my_pid, Duration::from_secs(3))
                    .expect("accept client 2 after client 1 disconnected");
                let msg = conn2.recv_timeout(Duration::from_secs(2)).unwrap().unwrap();
                assert_eq!(msg, UiToCore::Pause(false));
                conn2
                    .send(&CoreToUi::Snapshot(SnapshotDto::default()))
                    .expect("send snapshot to client 2");
                // Tunggu client 2 selesai membaca dan menutup koneksi sebelum `DisconnectNamedPipe`.
                assert!(conn2.recv_timeout(Duration::from_secs(2)).is_err());
            }
        });

        // Client 1 connect, bertukar pesan, lalu tutup
        {
            let client1 = connect(&pipe_name, Duration::from_secs(2)).unwrap();
            client1.send(&UiToCore::Pause(true)).unwrap();
            let ack = client1
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .expect("ack for client 1");
            assert!(matches!(ack, CoreToUi::Snapshot(_)));
        }

        // Client 2 connect setelah client 1 keluar
        {
            let client2 = connect(&pipe_name, Duration::from_secs(3)).unwrap();
            client2.send(&UiToCore::Pause(false)).unwrap();
            let snap = client2
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .expect("snapshot for client 2");
            assert!(matches!(snap, CoreToUi::Snapshot(_)));
        }

        server_thread.join().unwrap();
    }

    #[test]
    fn second_server_on_same_name_fails_due_to_first_pipe_instance() {
        let pipe_name = unique_test_pipe_name("squat");
        let _server1 = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser)
            .expect("first server should bind");

        // Server kedua dengan nama yang sama wajib ditolak karena FILE_FLAG_FIRST_PIPE_INSTANCE.
        let server2 = PipeServer::bind(&pipe_name, PipeSecurity::CurrentUser);
        assert!(
            server2.is_err(),
            "second server on the same pipe name must fail (FILE_FLAG_FIRST_PIPE_INSTANCE)"
        );
    }
}
