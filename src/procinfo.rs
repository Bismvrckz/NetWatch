use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::mem::size_of;
use std::path::Path;
use std::time::{Duration, Instant, UNIX_EPOCH};

use windows::core::{BOOL, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{
    CertGetNameStringW, BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_DATA_UICHOICE, WINTRUST_FILE_INFO, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetLogicalDriveStringsW, QueryDosDeviceW, FILE_ATTRIBUTE_NORMAL,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    Signed(String),
    Unsigned,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub parent_pid: Option<u32>,
    pub service_name: Option<String>,
    pub signature: SignatureStatus,
    pub has_visible_window: bool,
}

#[derive(Debug, Clone)]
struct KernelProcRecord {
    image_path: String,
    parent_pid: Option<u32>,
    started_at: Instant,
    exited_at: Option<Instant>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SigCacheKey {
    path_lower: String,
    file_size: u64,
    modified_secs: u64,
}

/// Cache informasi proses, tanda tangan digital (termasuk catalog-signed), service `svchost`, dan jendela.
pub struct ProcCache {
    /// Data dari ETW Kernel-Process (tetap disimpan beberapa menit setelah proses exit).
    kernel_procs: HashMap<u32, KernelProcRecord>,
    /// Cache hasil lookup lengkap per PID.
    resolved: HashMap<u32, ProcInfo>,
    /// Cache verifikasi signature berdasarkan (path, ukuran, waktu modifikasi).
    sig_cache: HashMap<SigCacheKey, SignatureStatus>,
    /// Peta PID -> daftar service Windows (untuk `svchost.exe`).
    services_by_pid: HashMap<u32, String>,
    last_services_refresh: Instant,
    /// Peta PID yang memiliki jendela terlihat.
    visible_window_pids: HashSet<u32>,
    last_windows_refresh: Instant,
    /// Peta prefix NT device (`\Device\HarddiskVolume3`) -> drive letter (`C:`).
    nt_drive_map: Vec<(String, String)>,
}

impl ProcCache {
    pub fn new() -> Self {
        Self {
            kernel_procs: HashMap::new(),
            resolved: HashMap::new(),
            sig_cache: HashMap::new(),
            services_by_pid: refresh_services_map(),
            last_services_refresh: Instant::now(),
            visible_window_pids: refresh_visible_windows(),
            last_windows_refresh: Instant::now(),
            nt_drive_map: build_nt_drive_map(),
        }
    }

    pub fn on_process_start(&mut self, pid: u32, parent_pid: Option<u32>, raw_image: &str, at: Instant) {
        let path = self.normalize_nt_path(raw_image);
        self.kernel_procs.insert(
            pid,
            KernelProcRecord {
                image_path: path,
                parent_pid,
                started_at: at,
                exited_at: None,
            },
        );
        // Jika PID di-reuse, buang cache resolved lama agar di-resolve ulang.
        self.resolved.remove(&pid);
    }

    pub fn on_process_stop(&mut self, pid: u32, at: Instant) {
        if let Some(rec) = self.kernel_procs.get_mut(&pid) {
            // Hanya tandai exit jika record ini sudah berjalan sebelum stop (antisipasi PID reuse).
            if at >= rec.started_at {
                rec.exited_at = Some(at);
            }
        }
    }

    /// Jika proses belum tercatat di cache (misal dari WFP `Application`), isi path-nya.
    pub fn seed_path_if_missing(&mut self, pid: u32, raw_image: &str, at: Instant) {
        if pid == 0 || pid == 4 || raw_image.trim().is_empty() {
            return;
        }
        if !self.kernel_procs.contains_key(&pid) {
            let path = self.normalize_nt_path(raw_image);
            self.kernel_procs.insert(
                pid,
                KernelProcRecord {
                    image_path: path,
                    parent_pid: None,
                    started_at: at,
                    exited_at: None,
                },
            );
            self.resolved.remove(&pid);
        }
    }

    /// Bersihkan entri proses yang sudah exit lebih dari 5 menit lalu.
    pub fn prune_exited(&mut self) {
        let now = Instant::now();
        self.kernel_procs.retain(|pid, rec| {
            let keep = rec
                .exited_at
                .map_or(true, |ex| now.duration_since(ex) < Duration::from_secs(300));
            if !keep {
                self.resolved.remove(pid);
            }
            keep
        });
    }

    /// Ambil info proses untuk `pid` (memakai cache, hanya melakukan lookup berat sekali per proses).
    pub fn get_or_resolve(&mut self, pid: u32) -> ProcInfo {
        if self.last_services_refresh.elapsed() >= Duration::from_secs(10) {
            self.services_by_pid = refresh_services_map();
            self.last_services_refresh = Instant::now();
        }
        if self.last_windows_refresh.elapsed() >= Duration::from_secs(5) {
            self.visible_window_pids = refresh_visible_windows();
            self.last_windows_refresh = Instant::now();
        }

        if let Some(cached) = self.resolved.get(&pid) {
            return cached.clone();
        }

        let info = self.resolve_uncached(pid);
        self.resolved.insert(pid, info.clone());
        info
    }

    fn resolve_uncached(&mut self, pid: u32) -> ProcInfo {
        if pid == 0 {
            return ProcInfo {
                pid,
                name: "System Idle".to_string(),
                path: None,
                parent_pid: None,
                service_name: None,
                signature: SignatureStatus::Signed("Microsoft Windows".to_string()),
                has_visible_window: false,
            };
        }
        if pid == 4 {
            return ProcInfo {
                pid,
                name: "System".to_string(),
                path: None,
                parent_pid: Some(0),
                service_name: None,
                signature: SignatureStatus::Signed("Microsoft Windows".to_string()),
                has_visible_window: false,
            };
        }

        // 1. Coba QueryFullProcessImageNameW; kalau proses sudah exit, fallback ke Kernel-Process map.
        let path = query_process_image_path(pid).or_else(|| {
            self.kernel_procs
                .get(&pid)
                .map(|r| r.image_path.clone())
                .filter(|p| !p.is_empty())
        });

        let name = path
            .as_deref()
            .and_then(|p| Path::new(p).file_name())
            .and_then(|n| n.to_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("pid:{}", pid));

        let parent_pid = self.kernel_procs.get(&pid).and_then(|r| r.parent_pid);
        let service_name = self.services_by_pid.get(&pid).cloned();
        let has_visible_window = self.visible_window_pids.contains(&pid);

        let signature = match path.as_deref() {
            Some(p) => self.verify_signature_cached(p),
            None => SignatureStatus::Unknown,
        };

        ProcInfo {
            pid,
            name,
            path,
            parent_pid,
            service_name,
            signature,
            has_visible_window,
        }
    }

    fn verify_signature_cached(&mut self, path: &str) -> SignatureStatus {
        let Ok(meta) = fs::metadata(path) else {
            return SignatureStatus::Unknown;
        };
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());

        let key = SigCacheKey {
            path_lower: path.to_ascii_lowercase(),
            file_size: meta.len(),
            modified_secs,
        };

        if let Some(cached) = self.sig_cache.get(&key) {
            return cached.clone();
        }

        let status = verify_file_signature(path);
        self.sig_cache.insert(key, status.clone());
        status
    }

    fn normalize_nt_path(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        let lower = trimmed.to_ascii_lowercase();
        for (nt_prefix, dos_drive) in &self.nt_drive_map {
            if lower.starts_with(nt_prefix) {
                return format!("{}{}", dos_drive, &trimmed[nt_prefix.len()..]);
            }
        }
        trimmed.to_string()
    }
}

pub(crate) fn query_process_image_path(pid: u32) -> Option<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(handle);

        if ok && len > 0 {
            Some(String::from_utf16_lossy(&buf[..len as usize]))
        } else {
            None
        }
    }
}

fn build_nt_drive_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 {
        return map;
    }

    for slice in buf[..len.min(buf.len())].split(|&c| c == 0) {
        if slice.len() < 2 {
            continue;
        }
        let drive_letter = String::from_utf16_lossy(&slice[..2]); // misal "C:"
        let drive_wide: Vec<u16> = drive_letter.encode_utf16().chain(std::iter::once(0)).collect();
        let mut target = vec![0u16; 512];
        let n = unsafe { QueryDosDeviceW(PCWSTR(drive_wide.as_ptr()), Some(&mut target)) } as usize;
        if n > 0 {
            let nt_path = String::from_utf16_lossy(&target)
                .trim_end_matches('\0')
                .to_ascii_lowercase();
            if !nt_path.is_empty() {
                map.push((nt_path, drive_letter));
            }
        }
    }
    map
}

fn refresh_services_map() -> HashMap<u32, String> {
    let mut map: HashMap<u32, String> = HashMap::new();
    unsafe {
        let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_ENUMERATE_SERVICE) else {
            return map;
        };

        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let mut resume_handle: u32 = 0;

        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            None,
            &mut bytes_needed,
            &mut services_returned,
            Some(&mut resume_handle),
            None,
        );

        if bytes_needed > 0 {
            let mut buf = vec![0u8; bytes_needed as usize];
            if EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(&mut buf),
                &mut bytes_needed,
                &mut services_returned,
                Some(&mut resume_handle),
                None,
            )
            .is_ok()
            {
                let entries = std::slice::from_raw_parts(
                    buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                    services_returned as usize,
                );
                for e in entries {
                    let pid = e.ServiceStatusProcess.dwProcessId;
                    if pid != 0 && !e.lpServiceName.is_null() {
                        let name = e.lpServiceName.to_string().unwrap_or_default();
                        if !name.is_empty() {
                            map.entry(pid)
                                .and_modify(|existing| {
                                    if !existing.contains(&name) {
                                        existing.push_str(", ");
                                        existing.push_str(&name);
                                    }
                                })
                                .or_insert(name);
                        }
                    }
                }
            }
        }

        let _ = CloseServiceHandle(scm);
    }
    map
}

fn refresh_visible_windows() -> HashSet<u32> {
    let mut pids = HashSet::new();
    unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if unsafe { IsWindowVisible(hwnd) }.as_bool() {
            let mut pid: u32 = 0;
            unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
            if pid != 0 {
                let set = unsafe { &mut *(lparam.0 as *mut HashSet<u32>) };
                set.insert(pid);
            }
        }
        BOOL(1)
    }

    let ptr = (&mut pids as *mut HashSet<u32>) as isize;
    let _ = unsafe { EnumWindows(Some(enum_cb), LPARAM(ptr)) };
    pids
}

/// Verifikasi tanda tangan digital file via WinVerifyTrust (file embedded, lalu fallback catalog).
pub fn verify_file_signature(path: &str) -> SignatureStatus {
    let wide_path: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();

    // 1. Coba verifikasi embedded Authenticode signature terlebih dahulu
    if let Some(signer) = verify_embedded_signature(&wide_path) {
        return SignatureStatus::Signed(signer);
    }

    // 2. Fallback: banyak file sistem Windows memakai catalog signing
    if let Some(signer) = verify_catalog_signature(&wide_path) {
        return SignatureStatus::Signed(signer);
    }

    SignatureStatus::Unsigned
}

fn verify_embedded_signature(wide_path: &[u16]) -> Option<String> {
    unsafe {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: PCWSTR(wide_path.as_ptr()),
            hFile: HANDLE::default(),
            pgKnownSubject: std::ptr::null_mut(),
        };

        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WINTRUST_DATA_UICHOICE(WTD_UI_NONE.0),
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        );

        let signer = if status == 0 {
            extract_signer_name(data.hWVTStateData)
        } else {
            None
        };

        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
        );

        if status == 0 {
            Some(signer.unwrap_or_else(|| "Signed (Unknown)".to_string()))
        } else {
            None
        }
    }
}

fn verify_catalog_signature(wide_path: &[u16]) -> Option<String> {
    // Most system files are listed in SHA-256 catalogs; some packages still ship SHA-1 ones.
    verify_catalog_with(wide_path, BCRYPT_SHA256_ALGORITHM)
        .or_else(|| verify_catalog_with(wide_path, BCRYPT_SHA1_ALGORITHM))
}

fn verify_catalog_with(wide_path: &[u16], algorithm: PCWSTR) -> Option<String> {
    unsafe {
        let mut cat_admin: isize = 0;
        CryptCATAdminAcquireContext2(&mut cat_admin, None, algorithm, None, Some(0)).ok()?;

        let signer = (|| {
            let file_handle = CreateFileW(
                PCWSTR(wide_path.as_ptr()),
                0x8000_0000, // GENERIC_READ
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
            .ok()?;
            let signer = find_catalog_signer(cat_admin, file_handle, wide_path);
            let _ = CloseHandle(file_handle);
            signer
        })();

        let _ = CryptCATAdminReleaseContext(cat_admin, 0);
        signer
    }
}

/// Try every catalog that lists this file's hash. The first one is not always the valid one:
/// after an update, a superseded catalog can come first.
unsafe fn find_catalog_signer(cat_admin: isize, file_handle: HANDLE, wide_path: &[u16]) -> Option<String> {
    unsafe {
        let mut hash_len: u32 = 0;
        let _ = CryptCATAdminCalcHashFromFileHandle2(cat_admin, file_handle, &mut hash_len, None, Some(0));
        if hash_len == 0 {
            return None;
        }
        let mut hash = vec![0u8; hash_len as usize];
        CryptCATAdminCalcHashFromFileHandle2(
            cat_admin,
            file_handle,
            &mut hash_len,
            Some(hash.as_mut_ptr()),
            Some(0),
        )
        .ok()?;
        let member_tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
        let member_tag_wide: Vec<u16> = member_tag.encode_utf16().chain(std::iter::once(0)).collect();

        // Passing the previous context to Enum releases it, so only the context still held when
        // the loop breaks needs an explicit release.
        let mut prev: isize = 0;
        loop {
            let cat_ctx = CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                &hash,
                Some(0),
                if prev == 0 { None } else { Some(&mut prev) },
            );
            if cat_ctx == 0 {
                return None;
            }
            let mut cat_info = CATALOG_INFO {
                cbStruct: size_of::<CATALOG_INFO>() as u32,
                wszCatalogFile: [0u16; 260],
            };
            if CryptCATCatalogInfoFromContext(cat_ctx, &mut cat_info, 0).is_ok() {
                let mut wci = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: PCWSTR(cat_info.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(member_tag_wide.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(wide_path.as_ptr()),
                    hMemberFile: file_handle,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: hash_len,
                    // Tells WinVerifyTrust which hash algorithm this catalog context uses.
                    hCatAdmin: cat_admin,
                    ..Default::default()
                };
                let mut data = WINTRUST_DATA {
                    cbStruct: size_of::<WINTRUST_DATA>() as u32,
                    dwUIChoice: WINTRUST_DATA_UICHOICE(WTD_UI_NONE.0),
                    fdwRevocationChecks: WTD_REVOKE_NONE,
                    dwUnionChoice: WTD_CHOICE_CATALOG,
                    Anonymous: WINTRUST_DATA_0 { pCatalog: &mut wci },
                    dwStateAction: WTD_STATEACTION_VERIFY,
                    ..Default::default()
                };
                let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let data_ptr = (&mut data as *mut WINTRUST_DATA).cast::<c_void>();
                let status = WinVerifyTrust(HWND::default(), &mut action, data_ptr);
                let signer = (status == 0).then(|| {
                    extract_signer_name(data.hWVTStateData)
                        .unwrap_or_else(|| "Signed (Catalog)".to_string())
                });
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                let _ = WinVerifyTrust(
                    HWND::default(),
                    &mut action,
                    (&mut data as *mut WINTRUST_DATA).cast::<c_void>(),
                );
                if signer.is_some() {
                    let _ = CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
                    return signer;
                }
            }
            prev = cat_ctx;
        }
    }
}

unsafe fn extract_signer_name(state_data: HANDLE) -> Option<String> {
    if state_data.is_invalid() || state_data.0.is_null() {
        return None;
    }
    let prov_data = unsafe { WTHelperProvDataFromStateData(state_data) };
    if prov_data.is_null() {
        return None;
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(prov_data, 0, false, 0) };
    if signer.is_null() {
        return None;
    }
    let cert = unsafe { WTHelperGetProvCertFromChain(signer, 0) };
    if cert.is_null() {
        return None;
    }
    let p_cert = unsafe { (*cert).pCert };
    if p_cert.is_null() {
        return None;
    }

    let mut name_buf = [0u16; 256];
    let len = unsafe {
        CertGetNameStringW(
            p_cert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut name_buf),
        )
    };
    if len > 1 {
        Some(String::from_utf16_lossy(&name_buf[..(len as usize - 1)]))
    } else {
        None
    }
}
