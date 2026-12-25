//! Small Windows helpers for running elevated safely: trusted paths, folder permissions,
//! crash-safe file writes and encryption of secrets.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_NOT_ALL_ASSIGNED, GetLastError, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::{
    ACL, AdjustTokenPrivileges, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    GetTokenInformation, LookupPrivilegeValueW, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::{GUID, HSTRING, PCWSTR};

/// Data folder: full control for SYSTEM and Administrators, read-only for local users (so "Open
/// logs" works in a normal Explorer window), nothing inherited from `C:\ProgramData`, where any
/// program may create files.
const DATA_DIR_SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
/// Entries inside it: owned by Administrators, only inherited permissions.
const INHERIT_SDDL: &str = "O:BAD:";
/// Files holding secrets: not even readable for normal programs.
const PRIVATE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Remember a startup problem until the log is available (a GUI process has no stderr).
pub fn note(message: String) {
    if let Ok(mut n) = NOTES.lock() {
        n.push(message);
    }
}

pub fn take_notes() -> Vec<String> {
    NOTES.lock().map(|mut n| std::mem::take(&mut *n)).unwrap_or_default()
}

/// Full path of a tool in System32. NetWatch runs elevated, and a bare name is searched in the
/// exe's own folder first, where a planted `netsh.exe` would get admin rights.
pub fn system32(name: &str) -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    dir_or(&buf, n, r"C:\Windows\System32").join(name)
}

/// Full path of a tool in the Windows folder (`explorer.exe`).
pub fn windows_dir(name: &str) -> PathBuf {
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    dir_or(&buf, n, r"C:\Windows").join(name)
}

fn dir_or(buf: &[u16], n: usize, fallback: &str) -> PathBuf {
    if n == 0 || n >= buf.len() {
        fallback.into()
    } else {
        String::from_utf16_lossy(&buf[..n]).into()
    }
}

/// Asked from the shell, not `%ProgramData%`: a normal program can set that variable for its user.
pub fn program_data() -> PathBuf {
    known_folder(&FOLDERID_ProgramData).unwrap_or_else(|| r"C:\ProgramData".into())
}

pub fn program_files() -> PathBuf {
    known_folder(&FOLDERID_ProgramFiles).unwrap_or_else(|| r"C:\Program Files".into())
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None).ok()?;
        let s = p.to_string().ok();
        CoTaskMemFree(Some(p.0 as *const _));
        s.map(PathBuf::from)
    }
}

/// `true` if `path` lies inside `dir` (whole components, ignoring case).
pub fn is_inside(path: &Path, dir: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().replace('/', "\\").to_ascii_lowercase());
    lower(path).starts_with(lower(dir))
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut info = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut info as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && info.TokenIsElevated != 0
    }
}

/// Administrators hold privileges such as "manage auditing" switched off; turn one on for this
/// process.
pub fn enable_privilege(name: PCWSTR) -> Result<()> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            .context("OpenProcessToken")?;
        let mut tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, ..Default::default() };
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        let result = LookupPrivilegeValueW(None, name, &mut tp.Privileges[0].Luid)
            .and_then(|()| AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None));
        // Succeeds even when the account does not hold the privilege; only the last error tells.
        let missing = GetLastError() == ERROR_NOT_ALL_ASSIGNED;
        let _ = CloseHandle(token);
        result.context("AdjustTokenPrivileges")?;
        if missing {
            bail!("this account lacks a required privilege");
        }
        Ok(())
    }
}

fn set_security(path: &Path, sddl: &str, inherit: bool) -> Result<()> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(sddl),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .context("parse SDDL")?;
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut flag = Default::default();
        let mut present = Default::default();
        let parts = GetSecurityDescriptorOwner(sd, &mut owner, &mut flag)
            .and_then(|()| GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut flag));
        let mut what = DACL_SECURITY_INFORMATION
            | if inherit { UNPROTECTED_DACL_SECURITY_INFORMATION } else { PROTECTED_DACL_SECURITY_INFORMATION };
        let has_owner = !owner.0.is_null();
        if has_owner {
            what |= OWNER_SECURITY_INFORMATION;
        }
        let status = SetNamedSecurityInfoW(
            &HSTRING::from(path.as_os_str()),
            SE_FILE_OBJECT,
            what,
            has_owner.then_some(owner),
            None,
            Some(dacl),
            None,
        );
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        parts.context("read SDDL parts")?;
        status.ok().with_context(|| format!("set permissions of {}", path.display()))
    }
}

/// Take the data folder away from normal programs, including anything one of them created there
/// before NetWatch first ran (a file's owner could otherwise give itself access again).
pub fn lock_data_dir(dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(dir)?.file_type().is_symlink() {
        bail!("{} is a link, refusing to use it", dir.display());
    }
    set_security(dir, DATA_DIR_SDDL, false)?;
    lock_children(dir)
}

fn lock_children(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir)?.flatten() {
        let kind = entry.file_type()?;
        // Never follow a link out of the folder.
        if kind.is_symlink() {
            continue;
        }
        set_security(&entry.path(), INHERIT_SDDL, true)?;
        if kind.is_dir() {
            lock_children(&entry.path())?;
        }
    }
    Ok(())
}

/// Replace a file in one step, so a crash or power cut leaves the old or the new content, never
/// half of it. `private` also hides it from non-admin programs.
pub fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    use std::io::Write;
    let mut name = path.file_name().context("file name")?.to_os_string();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    let mut file = std::fs::File::create(&tmp).with_context(|| format!("create {}", tmp.display()))?;
    // Only when elevated: a normal process would lock itself out of its own file.
    if private && is_elevated() {
        set_security(&tmp, PRIVATE_SDDL, false)?;
    }
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
}

const SECRET_PREFIX: &str = "dpapi:";

/// Encrypt a secret for the current Windows user (DPAPI).
pub fn protect_secret(plain: &str) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    let out = dpapi(plain.as_bytes(), true)?;
    let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{SECRET_PREFIX}{hex}"))
}

/// Reverse of [`protect_secret`]. A value without the prefix comes from an older version and is
/// returned as is.
pub fn unprotect_secret(stored: &str) -> Result<String> {
    let Some(hex) = stored.strip_prefix(SECRET_PREFIX) else {
        return Ok(stored.to_string());
    };
    let bytes = hex
        .as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c)?, 16).map_err(anyhow::Error::from))
        .collect::<Result<Vec<u8>>>()?;
    Ok(String::from_utf8(dpapi(&bytes, false)?)?)
}

fn dpapi(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB::default();
    unsafe {
        if encrypt {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
                .context("CryptProtectData")?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
                .context("CryptUnprotectData")?;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_round_trips_and_is_not_stored_in_clear() {
        let stored = protect_secret("abc123").unwrap();
        assert!(stored.starts_with(SECRET_PREFIX) && !stored.contains("abc123"));
        assert_eq!(unprotect_secret(&stored).unwrap(), "abc123");
        assert_eq!(unprotect_secret("legacy").unwrap(), "legacy");
        assert!(unprotect_secret("dpapi:00ff").is_err());
        assert_eq!(protect_secret("").unwrap(), "");
    }

    #[test]
    fn inside_compares_whole_components() {
        let pf = Path::new(r"C:\Program Files");
        assert!(is_inside(Path::new(r"c:\program files\NetWatch\netwatch.exe"), pf));
        assert!(!is_inside(Path::new(r"C:\Program Files Evil\netwatch.exe"), pf));
        assert!(!is_inside(Path::new(r"C:\Users\u\netwatch.exe"), pf));
    }

    #[test]
    fn atomic_write_replaces_and_permissions_apply() {
        let dir = std::env::temp_dir().join(format!("netwatch_winutil_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.toml");
        write_atomic(&f, b"one", false).unwrap();
        write_atomic(&f, b"two", false).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"two");
        assert!(!dir.join("a.toml.tmp").exists());
        // Everyone read-only: writing must now fail, then inheriting again gives access back.
        set_security(&f, "D:P(A;;FR;;;WD)(A;;WDSD;;;WD)", false).unwrap();
        assert!(std::fs::write(&f, b"x").is_err());
        set_security(&f, "D:", true).unwrap();
        std::fs::write(&f, b"three").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exe_version_info_matches_cargo() {
        let rc = include_str!("../assets/netwatch.rc");
        let v = env!("CARGO_PKG_VERSION");
        let commas = format!("{},0", v.replace('.', ","));
        assert_eq!(rc.matches(&format!("\"{v}\"")).count(), 2);
        assert_eq!(rc.matches(&format!("VERSION {commas}")).count(), 2);
    }

    #[test]
    fn system_tools_exist() {
        assert!(system32("netsh.exe").exists());
        assert!(system32("schtasks.exe").exists());
        assert!(windows_dir("explorer.exe").exists());
        assert!(program_files().is_dir() && program_data().is_dir());
    }
}
