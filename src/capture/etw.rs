use std::mem::size_of;
use std::net::IpAddr;
use std::time::Instant;

use anyhow::Result;
use crossbeam_channel::Sender;
use ferrisetw::parser::Parser;
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceProperties, TraceTrait, UserTrace};
use ferrisetw::EventRecord;
use windows::core::PCWSTR;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
};

use crate::model::{ConnEvent, Proto};

pub const TRACE_NAME: &str = "NetWatch";
// GUID terverifikasi via `logman query providers`
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KERNEL_PROCESS_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const DNS_CLIENT_GUID: &str = "1c95126e-7eea-49a9-a3fe-a378b03ddb4d";

#[derive(Debug, Default, Clone, Copy)]
pub struct EtwStats {
    pub events_lost: u32,
    pub buffers_lost: u32,
}

/// Mulai real-time ETW session untuk Kernel-Network.
/// Callback hanya parse field ringan lalu kirim ke channel (tanpa blocking).
pub fn start_etw(tx: Sender<ConnEvent>) -> Result<UserTrace> {
    // Hentikan session lama dengan nama yang sama kalau masih nyangkut
    let _ = stop_trace_by_name(TRACE_NAME);

    let tx_net = tx.clone();
    let network_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
        .any(0x10 | 0x20) // IPv4 + IPv6
        .add_callback(move |record, schema_locator| {
            handle_network_record(record, schema_locator, &tx_net);
        })
        .build();

    let tx_proc = tx.clone();
    let process_provider = Provider::by_guid(KERNEL_PROCESS_GUID)
        .any(0x10) // WINEVENT_KEYWORD_PROCESS
        .add_callback(move |record, schema_locator| {
            handle_process_record(record, schema_locator, &tx_proc);
        })
        .build();

    let dns_provider = Provider::by_guid(DNS_CLIENT_GUID)
        .add_callback(move |record, schema_locator| {
            handle_dns_record(record, schema_locator, &tx);
        })
        .build();

    let props = TraceProperties {
        buffer_size: 256, // 256 KB per buffer
        min_buffer: 64,   // 64 buffer = 16 MB total buffer pool
        max_buffer: 64,
        flush_timer: std::time::Duration::from_secs(1),
        ..Default::default()
    };

    let (trace, handle) = UserTrace::new()
        .named(String::from(TRACE_NAME))
        .set_trace_properties(props)
        .enable(network_provider)
        .enable(process_provider)
        .enable(dns_provider)
        .start()
        .map_err(|e| anyhow::anyhow!("Gagal start ETW UserTrace: {:?}", e))?;

    std::thread::Builder::new()
        .name("etw-consumer".to_string())
        .spawn(move || {
            let _ = UserTrace::process_from_handle(handle);
        })?;

    Ok(trace)
}

fn handle_network_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    tx: &Sender<ConnEvent>,
) {
    let event_id = record.event_id();

    // Filter awal berdasarkan ID event Kernel-Network yang relevan:
    // TCP IPv4: 10=send, 11=recv, 12=connect, 13=disconnect, 15=accept, 16=reconnect
    // TCP IPv6: 26=send, 27=recv, 28=connect, 29=disconnect, 31=accept, 32=reconnect
    // UDP IPv4: 42=send, 43=recv
    // UDP IPv6: 58=send, 59=recv
    let (proto, is_send, is_connect, is_accept, is_disconnect) = match event_id {
        10 | 26 => (Proto::Tcp, true, false, false, false),
        11 | 27 => (Proto::Tcp, false, false, false, false),
        12 | 28 | 16 | 32 => (Proto::Tcp, false, true, false, false),
        15 | 31 => (Proto::Tcp, false, false, true, false),
        13 | 29 => (Proto::Tcp, false, false, false, true),
        42 | 58 => (Proto::Udp, true, false, false, false),
        43 | 59 => (Proto::Udp, false, false, false, false),
        _ => return,
    };

    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);

    // Di Kernel-Network, header PID sering berisi 4 (System); field "PID" berisi PID aplikasi sebenarnya.
    let pid: u32 = parser
        .try_parse("PID")
        .unwrap_or_else(|_| record.process_id());
    let size: u64 = parser.try_parse::<u32>("size").unwrap_or(0) as u64;

    let Ok(saddr) = parser.try_parse::<IpAddr>("saddr") else {
        return;
    };
    let Ok(daddr) = parser.try_parse::<IpAddr>("daddr") else {
        return;
    };

    // Port dari Kernel-Network adalah big-endian (network byte order), sudah terverifikasi di M2.
    let sport = parser.try_parse::<u16>("sport").map(u16::from_be).unwrap_or(0);
    let dport = parser.try_parse::<u16>("dport").map(u16::from_be).unwrap_or(0);

    let _ = tx.send(ConnEvent::Network {
        pid,
        proto,
        is_send,
        is_connect,
        is_accept,
        is_disconnect,
        saddr,
        sport,
        daddr,
        dport,
        size,
        at: Instant::now(),
    });
}

fn handle_process_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    tx: &Sender<ConnEvent>,
) {
    let event_id = record.event_id();
    // Kernel-Process: 1 = ProcessStart, 2 = ProcessStop
    if event_id != 1 && event_id != 2 {
        return;
    }

    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let pid: u32 = parser
        .try_parse("ProcessID")
        .unwrap_or_else(|_| record.process_id());

    if event_id == 1 {
        let parent_pid: Option<u32> = parser.try_parse("ParentProcessID").ok();
        let image_name: String = parser.try_parse("ImageName").unwrap_or_default();
        if !image_name.is_empty() {
            let _ = tx.send(ConnEvent::ProcessStart {
                pid,
                parent_pid,
                image_name,
                at: Instant::now(),
            });
        }
    } else {
        let _ = tx.send(ConnEvent::ProcessStop {
            pid,
            at: Instant::now(),
        });
    }
}

fn handle_dns_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    tx: &Sender<ConnEvent>,
) {
    let event_id = record.event_id();
    // 3008 = DNS query completed (atau event lain yang membawa QueryName + QueryResults)
    if event_id != 3008 && event_id != 3020 {
        return;
    }

    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };
    let parser = Parser::create(record, &schema);
    let Ok(query_name) = parser.try_parse::<String>("QueryName") else {
        return;
    };
    let Ok(query_results) = parser.try_parse::<String>("QueryResults") else {
        return;
    };
    if query_results.trim().is_empty() {
        return;
    }

    let _ = tx.send(ConnEvent::DnsQuery {
        pid: record.process_id(),
        query_name,
        query_results,
        at: Instant::now(),
    });
}

/// Query statistik session ETW (`EventsLost`, `RealTimeBuffersLost`) lewat `ControlTraceW`.
pub fn query_etw_stats() -> Result<EtwStats> {
    let mut name_wide: Vec<u16> = TRACE_NAME.encode_utf16().chain(std::iter::once(0)).collect();

    // Alokasi buffer: struct EVENT_TRACE_PROPERTIES + ruang untuk logger name (512 WCHAR = 1024 bytes)
    let prop_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = prop_size + 1024;
    let mut buf = vec![0u8; total_size];

    let props = unsafe { &mut *(buf.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>()) };
    props.Wnode.BufferSize = total_size as u32;
    props.LoggerNameOffset = prop_size as u32;

    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name_wide.as_mut_ptr()),
            props,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };

    if status.0 != 0 {
        anyhow::bail!("ControlTraceW(QUERY) gagal dengan Win32 error: {}", status.0);
    }

    Ok(EtwStats {
        events_lost: props.EventsLost,
        buffers_lost: props.RealTimeBuffersLost,
    })
}
