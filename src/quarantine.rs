//! User-initiated, reversible quarantine of one executable.
//!
//! Quarantine = Windows Firewall rules that block the exe in both directions, plus stopping
//! its running copies. The file itself is never moved, renamed or deleted, so releasing it
//! (removing the two rules) gives the app back exactly as it was. NetWatch never quarantines
//! on its own; only the user's click in the UI gets here.

use std::path::{Component, Path};
use std::sync::mpsc::{Receiver, Sender, channel};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::VARIANT_TRUE;
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_BLOCK, NET_FW_PROFILE2_ALL,
    NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIRECTION, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::core::BSTR;

/// Start of every rule name; the exe path and direction follow, so each name is unique.
pub const RULE_PREFIX: &str = "NetWatch quarantine";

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
    crate::winutil::write_atomic(file, &serde_json::to_vec_pretty(list)?, false)
}

/// Refuse what would break Windows or NetWatch itself: blocking a system binary such as
/// svchost.exe could cut the whole machine off the network.
pub fn validate(path: &str, own_exe: Option<&Path>) -> Result<()> {
    let p = Path::new(path);
    if !p.is_absolute() || !path.to_ascii_lowercase().ends_with(".exe") {
        bail!("not an absolute .exe path");
    }
    if p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        bail!("path must not contain . or ..");
    }
    // The resolved path too: a link or an 8.3 short name can hide a system folder.
    let resolved = std::fs::canonicalize(p)
        .ok()
        .map(|r| std::path::PathBuf::from(r.to_string_lossy().trim_start_matches(r"\\?\")));
    let protected = [
        crate::winutil::windows_dir(""),
        crate::winutil::program_files().join("Windows Defender"),
        crate::winutil::program_data().join(r"Microsoft\Windows Defender"),
    ];
    for candidate in std::iter::once(p).chain(resolved.as_deref()) {
        if protected.iter().any(|dir| crate::winutil::is_inside(candidate, dir)) {
            bail!("Windows system files cannot be quarantined");
        }
    }
    if own_exe.is_some_and(|own| own.to_string_lossy().eq_ignore_ascii_case(path)) {
        bail!("NetWatch cannot quarantine itself");
    }
    Ok(())
}

/// Add the block rules, then stop running copies. Returns how many processes were stopped.
/// All or nothing: if one rule cannot be added, the other is removed again.
pub fn apply(path: &str) -> Result<u32> {
    with_firewall(|rules| {
        remove_rules(rules, path)?;
        for (dir, name) in rule_names(path) {
            if let Err(err) = add_block_rule(rules, path, dir, &name) {
                let _ = remove_rules(rules, path);
                return Err(err);
            }
        }
        Ok(())
    })?;
    Ok(stop_processes(path))
}

/// Remove both block rules; rules already gone (deleted by hand) are fine. The exe can be
/// started again by the user.
pub fn release(path: &str) -> Result<()> {
    with_firewall(|rules| remove_rules(rules, path))
}

fn rule_names(path: &str) -> [(NET_FW_RULE_DIRECTION, String); 2] {
    [
        (NET_FW_RULE_DIR_OUT, format!("{RULE_PREFIX} (out): {path}")),
        (NET_FW_RULE_DIR_IN, format!("{RULE_PREFIX} (in): {path}")),
    ]
}

/// The firewall COM API instead of `netsh`: netsh reports "no such rule" and real failures with
/// the same exit code, and its text is translated.
fn with_firewall<T>(f: impl FnOnce(&INetFwRules) -> Result<T>) -> Result<T> {
    unsafe {
        let initialized = CoInitializeEx(None, COINIT_MULTITHREADED).is_ok();
        let result = (|| {
            let policy: INetFwPolicy2 = CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)
                .context("open Windows Firewall")?;
            f(&policy.Rules().context("list firewall rules")?)
        })();
        if initialized {
            CoUninitialize();
        }
        result
    }
}

fn add_block_rule(rules: &INetFwRules, path: &str, dir: NET_FW_RULE_DIRECTION, name: &str) -> Result<()> {
    unsafe {
        let rule: INetFwRule =
            CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER).context("create firewall rule")?;
        rule.SetName(&BSTR::from(name))?;
        rule.SetApplicationName(&BSTR::from(path))?;
        rule.SetDirection(dir)?;
        rule.SetAction(NET_FW_ACTION_BLOCK)?;
        rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
        rule.SetEnabled(VARIANT_TRUE)?;
        rules.Add(&rule).context("add firewall rule")
    }
}

fn remove_rules(rules: &INetFwRules, path: &str) -> Result<()> {
    for (_, name) in rule_names(path) {
        // Succeeds when there is no such rule.
        unsafe { rules.Remove(&BSTR::from(name.as_str())) }.context("remove firewall rule")?;
    }
    Ok(())
}

pub enum Job {
    Apply(String),
    Release(String),
}

pub struct Done {
    pub job: Job,
    /// Processes stopped (0 for a release).
    pub result: Result<u32>,
}

/// Runs firewall changes on their own thread, in order, so capture never waits for them.
pub struct Worker {
    jobs: Sender<Job>,
    done: Receiver<Done>,
}

impl Worker {
    pub fn spawn() -> Self {
        let (jobs, job_rx) = channel::<Job>();
        let (done_tx, done) = channel::<Done>();
        let _ = std::thread::Builder::new().name("quarantine".into()).spawn(move || {
            for job in job_rx {
                let result = match &job {
                    Job::Apply(p) => apply(p),
                    Job::Release(p) => release(p).map(|()| 0),
                };
                if done_tx.send(Done { job, result }).is_err() {
                    break;
                }
            }
        });
        Self { jobs, done }
    }

    pub fn submit(&self, job: Job) {
        let _ = self.jobs.send(job);
    }

    pub fn try_done(&self) -> Option<Done> {
        self.done.try_recv().ok()
    }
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
        assert!(validate(r"C:\Users\..\Windows\System32\svchost.exe", Some(own)).is_err());
        assert!(validate("C:/Windows/System32/svchost.exe", Some(own)).is_err());
        assert!(validate(r"C:\ProgramData\Microsoft\Windows Defender\Platform\x\MsMpEng.exe", Some(own)).is_err());
        // A folder that merely starts with "Windows" is not the system folder.
        assert!(validate(r"C:\WindowsApps2\tool.exe", Some(own)).is_ok());
    }

    /// Changes the real firewall, so run it by hand in an administrator terminal:
    /// `cargo test --lib quarantine -- --ignored`
    #[test]
    #[ignore = "needs administrator, adds and removes real firewall rules"]
    fn firewall_rules_are_added_and_removed() {
        let path = r"C:\NetWatchTest\does-not-exist.exe";
        let present = || {
            with_firewall(|rules| {
                Ok(rule_names(path).iter().filter(|(_, n)| unsafe { rules.Item(&BSTR::from(n.as_str())) }.is_ok()).count())
            })
            .unwrap()
        };
        apply(path).unwrap();
        apply(path).unwrap();
        assert_eq!(present(), 2);
        release(path).unwrap();
        assert_eq!(present(), 0);
        release(path).unwrap();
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
