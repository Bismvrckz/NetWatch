//! User-initiated, reversible quarantine of one executable.
//!
//! Quarantine = Windows Firewall rules that block the exe in both directions, plus stopping
//! its running copies. The file itself is never moved, renamed or deleted, so releasing it
//! (removing the two rules) gives the app back exactly as it was. NetWatch never quarantines
//! on its own; only the user's click in the UI gets here.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Every NetWatch rule has this name; `program=` tells them apart.
pub const RULE_NAME: &str = "NetWatch quarantine";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub path: String,
    /// Local time it was quarantined, `YYYY-MM-DD HH:MM`.
    pub since: String,
}

pub fn load(file: &Path) -> Vec<QuarantineEntry> {
    std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save(file: &Path, list: &[QuarantineEntry]) -> Result<()> {
    let tmp = file.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(list)?).context("write quarantine list")?;
    std::fs::rename(&tmp, file).context("replace quarantine list")?;
    Ok(())
}

/// Refuse what would break Windows or NetWatch itself: blocking a system binary such as
/// svchost.exe could cut the whole machine off the network.
pub fn validate(path: &str, own_exe: Option<&Path>) -> Result<()> {
    let p = Path::new(path);
    if !p.is_absolute() || !path.to_ascii_lowercase().ends_with(".exe") {
        bail!("not an absolute .exe path");
    }
    let lower = path.to_ascii_lowercase();
    let windir = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    if lower.starts_with(&format!(r"{}\", windir.trim_end_matches('\\'))) {
        bail!("Windows system files cannot be quarantined");
    }
    if own_exe.is_some_and(|own| own.to_string_lossy().eq_ignore_ascii_case(path)) {
        bail!("NetWatch cannot quarantine itself");
    }
    Ok(())
}

/// Add the block rules, then stop running copies. Returns how many processes were stopped.
pub fn apply(path: &str) -> Result<u32> {
    // Remove first so a repeat click never stacks duplicate rules.
    let _ = release(path);
    for dir in ["out", "in"] {
        netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={RULE_NAME}"),
            &format!("dir={dir}"),
            "action=block",
            &format!("program={path}"),
            "enable=yes",
            "profile=any",
        ])?;
    }
    Ok(stop_processes(path))
}

/// Remove both block rules. The exe can be started again by the user.
pub fn release(path: &str) -> Result<()> {
    netsh(&[
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        &format!("name={RULE_NAME}"),
        &format!("program={path}"),
    ])
}

fn netsh(args: &[&str]) -> Result<()> {
    let out = Command::new("netsh.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("run netsh")?;
    if !out.status.success() {
        bail!("netsh failed: {}", String::from_utf8_lossy(&out.stdout).trim());
    }
    Ok(())
}

/// Terminate every running process whose image is exactly `path`.
fn stop_processes(path: &str) -> u32 {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::ProcessStatus::EnumProcesses;
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess};

    let mut pids = vec![0u32; 4096];
    let mut bytes = 0u32;
    if unsafe { EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut bytes) }.is_err() {
        return 0;
    }
    pids.truncate(bytes as usize / 4);
    let mut stopped = 0;
    for pid in pids.into_iter().filter(|&p| p > 4) {
        let matches = crate::procinfo::query_process_image_path(pid)
            .is_some_and(|img| img.eq_ignore_ascii_case(path));
        if !matches {
            continue;
        }
        unsafe {
            if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
                if TerminateProcess(h, 1).is_ok() {
                    stopped += 1;
                }
                let _ = CloseHandle(h);
            }
        }
    }
    stopped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_refuses_system_files_self_and_non_exe() {
        let own = Path::new(r"C:\Tools\netwatch.exe");
        assert!(validate(r"C:\Windows\System32\svchost.exe", Some(own)).is_err());
        assert!(validate(r"C:\Tools\NETWATCH.EXE", Some(own)).is_err());
        assert!(validate(r"C:\Users\u\Downloads\file.txt", Some(own)).is_err());
        assert!(validate(r"relative\app.exe", Some(own)).is_err());
        assert!(validate(r"C:\Users\u\AppData\Local\Temp\update.exe", Some(own)).is_ok());
        // A folder that merely starts with "Windows" is not the system folder.
        assert!(validate(r"C:\WindowsApps2\tool.exe", Some(own)).is_ok());
    }

    #[test]
    fn list_round_trips_through_disk() {
        let dir = std::env::temp_dir().join("netwatch_quarantine_test");
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("quarantine.json");
        let list = vec![QuarantineEntry { path: r"C:\x\a.exe".into(), since: "2026-12-15 10:00".into() }];
        save(&f, &list).unwrap();
        assert_eq!(load(&f), list);
        assert!(load(&dir.join("missing.json")).is_empty());
    }
}
