use std::ffi::c_void;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, Result};
use crossbeam_channel::Sender;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
};
use windows::Win32::Security::SE_SECURITY_NAME;
use windows::Win32::System::EventLog::{
    EvtClose, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver,
    EvtSubscribeToFutureEvents, EVT_HANDLE, EVT_SUBSCRIBE_NOTIFY_ACTION,
};

use crate::model::{ConnEvent, Direction, Proto};

/// Audit subcategory "Filtering Platform Connection". The API is used instead of `auditpol.exe`
/// because that tool's names and output are translated on non-English Windows.
const FIREWALL_CONNECTION: GUID = GUID::from_u128(0x0cce9226_69ae_11d9_bed3_505054503030);
const AUDIT_SUCCESS: u32 = 1;
const AUDIT_FAILURE: u32 = 2;
/// "No auditing" (0 would mean "leave unchanged").
const AUDIT_NONE: u32 = 4;
const AUDIT_BOTH: u32 = AUDIT_SUCCESS | AUDIT_FAILURE;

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

fn audit_flags() -> Result<u32> {
    unsafe {
        let mut info: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if AuditQuerySystemPolicy(&[FIREWALL_CONNECTION], &mut info) == 0 || info.is_null() {
            return Err(windows::core::Error::from_thread()).context("AuditQuerySystemPolicy");
        }
        let flags = (*info).AuditingInformation;
        AuditFree(info.cast());
        Ok(flags & AUDIT_BOTH)
    }
}

fn set_audit_flags(flags: u32) -> Result<()> {
    crate::winutil::enable_privilege(SE_SECURITY_NAME)?;
    let info = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: FIREWALL_CONNECTION,
        AuditingInformation: if flags == 0 { AUDIT_NONE } else { flags },
        ..Default::default()
    };
    if unsafe { AuditSetSystemPolicy(&[info]) } != 0 {
        Ok(())
    } else {
        Err(windows::core::Error::from_thread()).context("AuditSetSystemPolicy")
    }
}

/// Current audit policy for "Filtering Platform Connection".
pub fn query_wfp_audit_state() -> AuditPolState {
    match audit_flags() {
        Ok(AUDIT_BOTH) => AuditPolState::BothEnabled,
        Ok(0) => AuditPolState::Disabled,
        Ok(_) => AuditPolState::Partial,
        Err(_) => AuditPolState::Unknown,
    }
}

/// Text saved before NetWatch changes the policy. Its presence also means the user agreed.
fn flags_to_text(flags: u32) -> &'static str {
    match flags & AUDIT_BOTH {
        AUDIT_BOTH => "both",
        AUDIT_SUCCESS => "success",
        AUDIT_FAILURE => "failure",
        _ => "disabled",
    }
}

fn text_to_flags(text: &str) -> u32 {
    match text.trim() {
        "both" => AUDIT_BOTH,
        "success" => AUDIT_SUCCESS,
        "failure" => AUDIT_FAILURE,
        // Includes "partial" from older versions, which did not record which half was on.
        _ => 0,
    }
}

/// Save the current policy, then turn on success + failure auditing.
pub fn enable_wfp_audit(prev_state_path: &Path) -> Result<()> {
    let now = audit_flags()?;
    // Already on: either someone else's choice (nothing to undo) or left over from a NetWatch
    // that was killed (the file from that run still holds the real original).
    if now == AUDIT_BOTH {
        return Ok(());
    }
    fs::write(prev_state_path, flags_to_text(now)).context("save audit policy")?;
    set_audit_flags(AUDIT_BOTH)
}

/// Put the policy back as it was. Without a saved state NetWatch never changed it.
pub fn revert_wfp_audit(prev_state_path: &Path) -> Result<()> {
    let Ok(prev) = fs::read_to_string(prev_state_path) else {
        return Ok(());
    };
    match text_to_flags(&prev) {
        AUDIT_BOTH => Ok(()),
        flags => set_audit_flags(flags),
    }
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

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn saved_policy_text_round_trips() {
        for flags in [0, AUDIT_SUCCESS, AUDIT_FAILURE, AUDIT_BOTH] {
            assert_eq!(text_to_flags(flags_to_text(flags)), flags);
        }
        assert_eq!(text_to_flags("partial"), 0);
    }
}
