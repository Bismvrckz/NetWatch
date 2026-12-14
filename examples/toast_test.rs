//! Toast XML inspection, memory measurement, and single-toast harness for U4a.
//!
//! Usage:
//! - Print rendered `ToastGeneric` XML (no WinRT, no registry writes):
//!     `cargo run --release --example toast_test -- --xml`
//! - Measure Private Working Set before/after initializing WinRT `ToastNotifier`
//!   (uses an isolated temp AUMID and deletes the HKCU key before exit):
//!     `cargo run --release --example toast_test -- --bench`
//! - Same as `--bench`, and also show ONE real Windows toast then clean up its HKCU key:
//!     `cargo run --release --example toast_test -- --show`

use std::fs;
use std::mem::size_of;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::unbounded;
use netwatch::config::LanguageSetting;
use netwatch::model::{ConnectionKey, Proto};
use netwatch::notify::{NotifyKind, ToastAction, render_toast_xml, toast_group_and_tag};
use netwatch::strings::{Reason, ReasonKey};
use netwatch::win_toast::{
    WinToastSender, ensure_toast_icon, file_path_to_uri, register_aumid_hkcu,
    set_process_aumid_custom, unregister_aumid_hkcu,
};
use windows::core::HSTRING;
use windows::UI::Notifications::ToastNotificationManager;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
};
use windows::Win32::System::Threading::GetCurrentProcess;

const TEST_AUMID: &str = "NetWatch.ToastHarnessTest";

#[derive(Debug, Clone, Copy)]
struct MemSample {
    private_ws_bytes: usize,
    private_commit_bytes: usize,
    working_set_bytes: usize,
}

fn read_memory() -> MemSample {
    let mut pmc = PROCESS_MEMORY_COUNTERS_EX2 {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        ..Default::default()
    };
    unsafe {
        let ptr = (&mut pmc as *mut PROCESS_MEMORY_COUNTERS_EX2).cast::<PROCESS_MEMORY_COUNTERS>();
        if GetProcessMemoryInfo(
            GetCurrentProcess(),
            ptr,
            size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
        )
        .is_ok()
        {
            return MemSample {
                private_ws_bytes: pmc.PrivateWorkingSetSize,
                private_commit_bytes: pmc.PrivateUsage,
                working_set_bytes: pmc.WorkingSetSize,
            };
        }
    }
    MemSample {
        private_ws_bytes: 0,
        private_commit_bytes: 0,
        working_set_bytes: 0,
    }
}

fn mb(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

fn sample_actions() -> Vec<(&'static str, ToastAction)> {
    let key = ConnectionKey {
        pid: 9120,
        proto: Proto::Tcp,
        local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
        local_port: 51344,
        remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
        remote_port: 4444,
    };
    vec![
        (
            "Suspicious",
            ToastAction::Alert(NotifyKind::Suspicious {
                key: key.clone(),
                process_name: "updater_x.exe".to_string(),
                process_path: Some(r"C:\Users\user\AppData\Local\Temp\updater_x.exe".to_string()),
                signer: "UNSIGNED".to_string(),
                remote: "203.0.113.77:4444".to_string(),
                reasons: vec![
                    Reason::with_arg(ReasonKey::SuspiciousPort, "4444"),
                    Reason::simple(ReasonKey::UnsignedRiskyDir),
                ],
            }),
        ),
        (
            "Unusual",
            ToastAction::Alert(NotifyKind::Unusual {
                key,
                process_name: "node.exe".to_string(),
                process_path: Some(r"C:\Program Files\nodejs\node.exe".to_string()),
                signer: "OpenJS Foundation".to_string(),
                remote: "api.example.net:9999".to_string(),
                reasons: vec![Reason::with_arg(ReasonKey::UncommonPort, "9999")],
            }),
        ),
        (
            "EventsLost",
            ToastAction::Alert(NotifyKind::EventsLost { delta: 12 }),
        ),
        ("Summary", ToastAction::Summary { count: 4 }),
    ]
}

fn run_xml_dump() {
    let demo_icon = "file:///C:/ProgramData/NetWatch/netwatch-toast.png";
    for (idx, (label, action)) in sample_actions().iter().enumerate() {
        let (group, tag) = toast_group_and_tag(action);
        let xml = render_toast_xml(
            action,
            LanguageSetting::En,
            "14:02",
            Some(demo_icon),
            (idx + 1) as u64,
        );
        println!("=== {label} (group={group}, tag={tag}) ===");
        println!("{xml}\n");
    }
}

fn run_memory_bench(show_real_toast: bool) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp_dir = std::env::temp_dir().join(format!("netwatch_toast_harness_{nanos}"));

    let before = read_memory();
    println!(
        "Before WinRT toast init: PrivateWS={:.2} MB, PrivateBytes={:.2} MB, WorkingSet={:.2} MB",
        mb(before.private_ws_bytes),
        mb(before.private_commit_bytes),
        mb(before.working_set_bytes)
    );

    let aumid_ok = set_process_aumid_custom(TEST_AUMID);
    println!("SetCurrentProcessExplicitAppUserModelID({TEST_AUMID}) = {aumid_ok}");

    let after_notifier = if show_real_toast {
        let (ipc_tx, _ipc_rx) = unbounded();
        let (agg_tx, _agg_rx) = unbounded();
        let mut sender =
            WinToastSender::new_lazy_with_aumid(TEST_AUMID.to_string(), temp_dir.clone(), ipc_tx, agg_tx);
        let (_, sus_action) = &sample_actions()[0];
        match sender.show(sus_action, LanguageSetting::En, "14:02") {
            Ok(()) => println!("Native WinRT toast shown successfully!"),
            Err(err) => println!("Native WinRT toast failed: {err}"),
        }
        let sample = read_memory();
        // Give Windows a brief moment to fetch the icon before cleanup.
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(sender);
        sample
    } else {
        let icon_path = ensure_toast_icon(&temp_dir);
        if let Some(p) = &icon_path {
            println!("Icon written to {} ({})", p.display(), file_path_to_uri(p));
        }
        let reg_res = register_aumid_hkcu(TEST_AUMID, "NetWatch Test", icon_path.as_deref());
        println!("register_aumid_hkcu = {reg_res:?}");

        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(TEST_AUMID));
        println!("CreateToastNotifierWithId ok = {}", notifier.is_ok());
        let sample = read_memory();
        drop(notifier);
        if hr.is_ok() {
            unsafe { CoUninitialize() };
        }
        sample
    };

    // Always clean up temporary HKCU registry key and temp icon folder.
    unregister_aumid_hkcu(TEST_AUMID);
    let _ = fs::remove_dir_all(&temp_dir);
    println!("Cleaned up HKCU\\Software\\Classes\\AppUserModelId\\{TEST_AUMID}");

    println!(
        "After WinRT toast init:  PrivateWS={:.2} MB, PrivateBytes={:.2} MB, WorkingSet={:.2} MB",
        mb(after_notifier.private_ws_bytes),
        mb(after_notifier.private_commit_bytes),
        mb(after_notifier.working_set_bytes)
    );
    let delta_pws = after_notifier.private_ws_bytes as isize - before.private_ws_bytes as isize;
    let delta_priv =
        after_notifier.private_commit_bytes as isize - before.private_commit_bytes as isize;
    println!(
        "Delta:                   PrivateWS={:+.2} MB, PrivateBytes={:+.2} MB",
        delta_pws as f64 / (1024.0 * 1024.0),
        delta_priv as f64 / (1024.0 * 1024.0)
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--show") {
        run_memory_bench(true);
    } else if args.iter().any(|a| a == "--bench") {
        run_memory_bench(false);
    } else {
        run_xml_dump();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_actions_render_valid_toast_xml() {
        for (i, (_, action)) in sample_actions().iter().enumerate() {
            let xml = render_toast_xml(
                action,
                LanguageSetting::En,
                "14:02",
                Some("file:///C:/ProgramData/NetWatch/netwatch-toast.png"),
                (i + 1) as u64,
            );
            assert!(xml.starts_with("<toast "));
            assert!(xml.ends_with("</toast>"));
            assert!(xml.contains("ToastGeneric"));
        }
    }
}
