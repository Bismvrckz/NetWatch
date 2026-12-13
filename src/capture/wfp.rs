use std::ffi::c_void;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use anyhow::Result;
use crossbeam_channel::Sender;
use windows::core::PCWSTR;
use windows::Win32::System::EventLog::{
    EvtClose, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver,
    EvtSubscribeToFutureEvents, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
};

use crate::model::{ConnEvent, Direction, Proto};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditPolState {
    BothEnabled,
    Partial,
    Disabled,
    Unknown,
}

pub struct WfpSubscription {
    handle: EVT_HANDLE,
    _ctx: Box<Sender<ConnEvent>>,
}

unsafe impl Send for WfpSubscription {}

impl Drop for WfpSubscription {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            unsafe {
                let _ = EvtClose(self.handle);
            }
        }
    }
}

/// Cek status audit policy "Filtering Platform Connection" saat ini.
pub fn query_wfp_audit_state() -> AuditPolState {
    let Ok(output) = Command::new("auditpol")
        .args(["/get", "/subcategory:Filtering Platform Connection"])
        .output()
    else {
        return AuditPolState::Unknown;
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_ascii_lowercase();
    if stdout.contains("success and failure") {
        AuditPolState::BothEnabled
    } else if stdout.contains("no auditing") {
        AuditPolState::Disabled
    } else if stdout.contains("success") || stdout.contains("failure") {
        AuditPolState::Partial
    } else {
        AuditPolState::Unknown
    }
}

/// Simpan state awal (kalau belum ada) lalu aktifkan audit WFP success + failure.
pub fn enable_wfp_audit(prev_state_path: &Path) -> Result<()> {
    if !prev_state_path.exists() {
        let prev = match query_wfp_audit_state() {
            AuditPolState::BothEnabled => "both",
            AuditPolState::Partial => "partial",
            AuditPolState::Disabled | AuditPolState::Unknown => "disabled",
        };
        let _ = fs::write(prev_state_path, prev);
    }

    let status = Command::new("auditpol")
        .args([
            "/set",
            "/subcategory:Filtering Platform Connection",
            "/success:enable",
            "/failure:enable",
        ])
        .status()?;

    if !status.success() {
        anyhow::bail!("auditpol /set gagal dengan exit code: {:?}", status.code());
    }
    Ok(())
}

/// Kembalikan setting audit WFP ke state awal (atau matikan).
pub fn revert_wfp_audit(prev_state_path: &Path) -> Result<()> {
    let prev = fs::read_to_string(prev_state_path).unwrap_or_else(|_| "disabled".to_string());
    if prev.trim() == "both" {
        return Ok(());
    }

    let status = Command::new("auditpol")
        .args([
            "/set",
            "/subcategory:Filtering Platform Connection",
            "/success:disable",
            "/failure:disable",
        ])
        .status()?;

    if !status.success() {
        anyhow::bail!("auditpol revert gagal dengan exit code: {:?}", status.code());
    }
    Ok(())
}

/// Mulai langganan real-time ke Windows Security Event Log untuk event WFP 5156 & 5157.
pub fn start_wfp_subscription(tx: Sender<ConnEvent>) -> Result<WfpSubscription> {
    let channel: Vec<u16> = "Security\0".encode_utf16().collect();
    let query: Vec<u16> = "*[System[(EventID=5156 or EventID=5157)]]\0"
        .encode_utf16()
        .collect();

    let mut ctx = Box::new(tx);
    let ctx_ptr = (&mut *ctx as *mut Sender<ConnEvent>).cast::<c_void>();

    let handle = unsafe {
        EvtSubscribe(
            None,
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(query.as_ptr()),
            None,
            Some(ctx_ptr),
            Some(wfp_callback),
            EvtSubscribeToFutureEvents.0,
        )?
    };

    Ok(WfpSubscription { handle, _ctx: ctx })
}

unsafe extern "system" fn wfp_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    if action != EvtSubscribeActionDeliver || user_context.is_null() {
        return 0;
    }

    let tx = unsafe { &*(user_context.cast::<Sender<ConnEvent>>()) };
    if let Some(ev) = unsafe { parse_wfp_event(event) } {
        let _ = tx.send(ev);
    }
    0
}

unsafe fn parse_wfp_event(event: EVT_HANDLE) -> Option<ConnEvent> {
    let mut buf_used: u32 = 0;
    let mut prop_count: u32 = 0;

    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut buf_used,
            &mut prop_count,
        )
    };
    if buf_used == 0 {
        return None;
    }

    let mut buf = vec![0u16; (buf_used as usize / 2) + 2];
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            buf_used,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            &mut buf_used,
            &mut prop_count,
        )
        .ok()?
    };

    let len = (buf_used as usize / 2).min(buf.len());
    let xml = String::from_utf16_lossy(&buf[..len]);
    let xml = xml.trim_end_matches('\0');

    let event_id: u32 = extract_xml_tag(xml, "EventID")?.parse().ok()?;
    let blocked = event_id == 5157;

    let pid: u32 = extract_event_data(xml, "ProcessID")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let application = extract_event_data(xml, "Application").unwrap_or_default();
    let dir_str = extract_event_data(xml, "Direction").unwrap_or_default();
    let direction = match dir_str.as_str() {
        "%%14592" => Direction::Inbound,
        "%%14593" => Direction::Outbound,
        _ => Direction::Unknown,
    };

    let saddr: IpAddr = extract_event_data(xml, "SourceAddress")?.parse().ok()?;
    let daddr: IpAddr = extract_event_data(xml, "DestAddress")?.parse().ok()?;
    let sport: u16 = extract_event_data(xml, "SourcePort")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let dport: u16 = extract_event_data(xml, "DestPort")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let proto_num: u8 = extract_event_data(xml, "Protocol")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let proto = match proto_num {
        1 => Proto::Icmp,
        6 => Proto::Tcp,
        17 => Proto::Udp,
        58 => Proto::IcmpV6,
        other => Proto::Other(other),
    };

    Some(ConnEvent::Wfp {
        pid,
        application,
        proto,
        direction,
        saddr,
        sport,
        daddr,
        dport,
        blocked,
        at: Instant::now(),
    })
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(xml[start..end].trim().to_string())
}

fn extract_event_data(xml: &str, name: &str) -> Option<String> {
    let pattern_single = format!("<Data Name='{}'>", name);
    let pattern_double = format!("<Data Name=\"{}\">", name);
    let start = if let Some(i) = xml.find(&pattern_single) {
        i + pattern_single.len()
    } else if let Some(i) = xml.find(&pattern_double) {
        i + pattern_double.len()
    } else {
        return None;
    };
    let end = start + xml[start..].find("</Data>")?;
    Some(xml[start..end].trim().to_string())
}
