//! "Start with Windows": register NetWatch as a Task Scheduler logon task.
//!
//! Why a scheduled task and not the `Run` registry key: the core must run elevated, and a
//! `Run` entry would show a UAC prompt at every login. A task with "Run with highest
//! privileges" starts elevated silently. The task is created from XML (not `schtasks /SC
//! ONLOGON`) because the CLI defaults would kill NetWatch after 72 hours and refuse to start it
//! on battery.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

const TASK_NAME: &str = "NetWatch";
/// Do not flash a console window when the core (a GUI process) runs `schtasks`.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Create or delete the logon task so it matches `enable`.
pub fn set_enabled(enable: bool, exe: &Path, scratch_dir: &Path) -> Result<()> {
    if !enable {
        let out = schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
        // "cannot find" just means it was never registered.
        if !out.status.success() && is_enabled() {
            bail!("schtasks /Delete failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        return Ok(());
    }

    // The task starts elevated without a UAC prompt, so an exe that normal programs can replace
    // would hand admin rights to whatever replaces it.
    if !crate::winutil::is_inside(exe, &crate::winutil::program_files()) {
        if is_enabled() {
            schtasks(&["/Delete", "/TN", TASK_NAME, "/F"])?;
        }
        bail!("NetWatch must be installed in Program Files first (scripts\\install.ps1)");
    }

    let user = current_user();
    let xml = task_xml(&exe.to_string_lossy(), &user);
    std::fs::create_dir_all(scratch_dir).ok();
    let xml_path = scratch_dir.join("autostart-task.xml");
    // schtasks only reads task XML reliably as UTF-16 LE with a BOM.
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&xml_path, bytes).context("write task XML")?;
    let out = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &xml_path.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&xml_path);
    let out = out?;
    if !out.status.success() {
        bail!("schtasks /Create failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

/// `true` if the logon task exists.
pub fn is_enabled() -> bool {
    schtasks(&["/Query", "/TN", TASK_NAME])
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn schtasks(args: &[&str]) -> Result<std::process::Output> {
    Command::new(crate::winutil::system32("schtasks.exe"))
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("run schtasks.exe")
}

fn current_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() => format!(r"{domain}\{user}"),
        _ => user,
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Task definition: start at this user's logon, elevated, in the tray (`--autostart`),
/// no time limit, allowed on battery, never a second copy.
pub fn task_xml(exe: &str, user: &str) -> String {
    let exe = xml_escape(exe);
    let user = xml_escape(user);
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>NetWatch network monitor (tray only at login)</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{user}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{user}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>"{exe}"</Command><Arguments>--autostart</Arguments></Exec></Actions>
</Task>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_an_exe_outside_program_files() {
        // Bails before touching Task Scheduler (the only call before it is a read-only query).
        let err = set_enabled(true, Path::new(r"C:\Users\u\Downloads\netwatch.exe"), Path::new("."));
        assert!(err.unwrap_err().to_string().contains("Program Files"));
    }

    #[test]
    fn task_xml_runs_elevated_in_tray_without_time_limit_and_escapes_paths() {
        let xml = task_xml(r"C:\Apps\A&B\netwatch.exe", r"PC\ahmad");
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains("<Arguments>--autostart</Arguments>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(xml.contains(r"A&amp;B\netwatch.exe"));
        assert!(!xml.contains("A&B"));
    }
}
