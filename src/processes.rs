use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::model::{Connection, Direction, Proto, Verdict};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListeningPortInfo {
    pub proto: Proto,
    pub local_addr: IpAddr,
    pub port: u16,
    /// `true` jika socket listen terbuka ke semua interface (`0.0.0.0` atau `::`).
    pub all_interfaces: bool,
}

/// Ringkasan per tujuan remote milik satu proses (untuk tabel Destinations di tab Processes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DestinationSummary {
    pub label: String,
    pub count: usize,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub worst_verdict: Verdict,
    pub is_new: bool,
    pub last_seen_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessSummary {
    pub name: String,
    pub path: Option<String>,
    #[serde(default)]
    pub parent_name: Option<String>,
    pub signer: String,
    pub pids: Vec<u32>,
    pub active_connections: usize,
    pub total_connections: usize,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub worst_verdict: Verdict,
    pub max_score: u8,
    #[serde(default)]
    pub has_new_destination: bool,
    pub destinations: Vec<String>,
    #[serde(default)]
    pub destination_details: Vec<DestinationSummary>,
    pub listening_ports: Vec<ListeningPortInfo>,
}

struct Accumulator {
    name: String,
    path: Option<String>,
    parent_name: Option<String>,
    signer: String,
    pids: BTreeSet<u32>,
    active_connections: usize,
    total_connections: usize,
    bytes_sent: u64,
    bytes_recv: u64,
    worst_verdict: Verdict,
    max_score: u8,
    has_new_destination: bool,
    destinations: BTreeSet<String>,
    dest_details: HashMap<String, DestinationSummary>,
    listening_ports: Vec<ListeningPortInfo>,
    seen_listen: HashSet<(Proto, u16, IpAddr)>,
}

/// Kelompokkan daftar koneksi per program untuk tab Processes.
pub fn aggregate_processes(connections: &[Connection]) -> Vec<ProcessSummary> {
    let mut groups: HashMap<String, Accumulator> = HashMap::new();

    for c in connections {
        let group_key = c
            .process_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(&c.process_name)
            .to_ascii_lowercase();

        let acc = groups.entry(group_key).or_insert_with(|| Accumulator {
            name: c.process_name.clone(),
            path: c.process_path.clone(),
            parent_name: c.parent_name.clone(),
            signer: c.signer.clone(),
            pids: BTreeSet::new(),
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            worst_verdict: c.verdict,
            max_score: c.score,
            has_new_destination: false,
            destinations: BTreeSet::new(),
            dest_details: HashMap::new(),
            listening_ports: Vec::new(),
            seen_listen: HashSet::new(),
        });

        acc.pids.insert(c.key.pid);
        if acc.parent_name.is_none() && c.parent_name.is_some() {
            acc.parent_name = c.parent_name.clone();
        }
        if acc.signer.is_empty() && !c.signer.is_empty() {
            acc.signer = c.signer.clone();
        }
        if c.is_new_destination {
            acc.has_new_destination = true;
        }
        acc.total_connections += 1;
        if !c.closed && c.direction != Direction::Listen {
            acc.active_connections += 1;
        }
        acc.bytes_sent = acc.bytes_sent.saturating_add(c.bytes_sent);
        acc.bytes_recv = acc.bytes_recv.saturating_add(c.bytes_recv);

        if verdict_rank(c.verdict) > verdict_rank(acc.worst_verdict) {
            acc.worst_verdict = c.verdict;
        }
        acc.max_score = acc.max_score.max(c.score);

        if c.direction == Direction::Listen {
            let listen_key = (c.key.proto, c.key.local_port, c.key.local_addr);
            if acc.seen_listen.insert(listen_key) {
                acc.listening_ports.push(ListeningPortInfo {
                    proto: c.key.proto,
                    local_addr: c.key.local_addr,
                    port: c.key.local_port,
                    all_interfaces: c.key.local_addr.is_unspecified(),
                });
            }
        } else if !c.key.remote_addr.is_unspecified() {
            let dest = match &c.domain {
                Some(dom) if !dom.is_empty() => {
                    format!("{} ({}:{})", dom, c.key.remote_addr, c.key.remote_port)
                }
                _ => format!("{}:{}", c.key.remote_addr, c.key.remote_port),
            };
            acc.destinations.insert(dest);

            let short_host = c
                .domain
                .as_deref()
                .filter(|d| !d.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| c.key.remote_addr.to_string());
            let label = if c.key.remote_port > 0 {
                format!("{short_host}:{}", c.key.remote_port)
            } else {
                short_host
            };
            let unix_ms = c
                .first_seen_sys
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0)
                .saturating_add(
                    c.last_seen
                        .saturating_duration_since(c.first_seen)
                        .as_millis() as u64,
                );
            let entry = acc
                .dest_details
                .entry(label.to_ascii_lowercase())
                .or_insert_with(|| DestinationSummary {
                    label,
                    count: 0,
                    bytes_sent: 0,
                    bytes_recv: 0,
                    worst_verdict: c.verdict,
                    is_new: false,
                    last_seen_unix_ms: unix_ms,
                });
            entry.count += 1;
            entry.bytes_sent = entry.bytes_sent.saturating_add(c.bytes_sent);
            entry.bytes_recv = entry.bytes_recv.saturating_add(c.bytes_recv);
            if verdict_rank(c.verdict) > verdict_rank(entry.worst_verdict) {
                entry.worst_verdict = c.verdict;
            }
            entry.is_new |= c.is_new_destination;
            entry.last_seen_unix_ms = entry.last_seen_unix_ms.max(unix_ms);
        }
    }

    let mut out: Vec<ProcessSummary> = groups
        .into_values()
        .map(|a| {
            let mut destination_details: Vec<DestinationSummary> =
                a.dest_details.into_values().collect();
            destination_details.sort_by(|x, y| {
                verdict_rank(y.worst_verdict)
                    .cmp(&verdict_rank(x.worst_verdict))
                    .then_with(|| y.is_new.cmp(&x.is_new))
                    .then_with(|| {
                        (y.bytes_sent + y.bytes_recv).cmp(&(x.bytes_sent + x.bytes_recv))
                    })
                    .then_with(|| x.label.cmp(&y.label))
            });
            let mut listening_ports = a.listening_ports;
            listening_ports.sort_by(|x, y| {
                y.all_interfaces
                    .cmp(&x.all_interfaces)
                    .then_with(|| x.port.cmp(&y.port))
            });
            ProcessSummary {
                name: a.name,
                path: a.path,
                parent_name: a.parent_name,
                signer: a.signer,
                pids: a.pids.into_iter().collect(),
                active_connections: a.active_connections,
                total_connections: a.total_connections,
                bytes_sent: a.bytes_sent,
                bytes_recv: a.bytes_recv,
                worst_verdict: a.worst_verdict,
                max_score: a.max_score,
                has_new_destination: a.has_new_destination,
                destinations: a.destinations.into_iter().collect(),
                destination_details,
                listening_ports,
            }
        })
        .collect();

    // Urutkan berdasarkan verdict terburuk, lalu total byte terbesar, lalu nama proses
    out.sort_by(|a, b| {
        verdict_rank(b.worst_verdict)
            .cmp(&verdict_rank(a.worst_verdict))
            .then_with(|| b.has_new_destination.cmp(&a.has_new_destination))
            .then_with(|| {
                (b.bytes_sent + b.bytes_recv).cmp(&(a.bytes_sent + a.bytes_recv))
            })
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });

    out
}

fn verdict_rank(v: Verdict) -> u8 {
    match v {
        Verdict::Suspicious => 4,
        Verdict::Unusual => 3,
        Verdict::App => 2,
        Verdict::WindowsCommon => 1,
        Verdict::Local => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ConnSource, ConnectionKey};
    use std::net::Ipv4Addr;
    use std::time::{Instant, SystemTime};

    fn make_conn(
        pid: u32,
        name: &str,
        dir: Direction,
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
        verdict: Verdict,
        sent: u64,
        recv: u64,
    ) -> Connection {
        Connection {
            key: ConnectionKey {
                pid,
                proto: Proto::Tcp,
                local_addr: IpAddr::V4(local_ip),
                local_port,
                remote_addr: IpAddr::V4(remote_ip),
                remote_port,
            },
            process_name: name.to_string(),
            process_path: Some(format!("C:\\Apps\\{}", name)),
            parent_name: Some("explorer.exe".to_string()),
            service_name: None,
            signer: "Test Signer".to_string(),
            domain: None,
            direction: dir,
            source: ConnSource::Etw,
            bytes_sent: sent,
            bytes_recv: recv,
            packets_sent: 1,
            packets_recv: 1,
            first_seen_sys: SystemTime::now(),
            first_seen: Instant::now(),
            last_seen: Instant::now(),
            closed: false,
            is_new_destination: false,
            verdict,
            score: if verdict == Verdict::Suspicious { 75 } else { 0 },
            reasons: vec![],
        }
    }

    #[test]
    fn aggregates_connections_by_process_and_detects_open_listen() {
        let conns = vec![
            make_conn(
                10,
                "alpha.exe",
                Direction::Outbound,
                Ipv4Addr::new(192, 168, 1, 5),
                50000,
                Ipv4Addr::new(1, 1, 1, 1),
                443,
                Verdict::App,
                100,
                200,
            ),
            make_conn(
                10,
                "alpha.exe",
                Direction::Listen,
                Ipv4Addr::UNSPECIFIED,
                4444,
                Ipv4Addr::UNSPECIFIED,
                0,
                Verdict::Suspicious,
                0,
                0,
            ),
            make_conn(
                20,
                "beta.exe",
                Direction::Outbound,
                Ipv4Addr::new(192, 168, 1, 5),
                50001,
                Ipv4Addr::new(8, 8, 8, 8),
                443,
                Verdict::WindowsCommon,
                50,
                60,
            ),
        ];

        let summaries = aggregate_processes(&conns);
        assert_eq!(summaries.len(), 2);

        // alpha.exe harus di urutan pertama karena verdict terburuknya Suspicious
        let alpha = &summaries[0];
        assert_eq!(alpha.name, "alpha.exe");
        assert_eq!(alpha.total_connections, 2);
        assert_eq!(alpha.active_connections, 1);
        assert_eq!(alpha.bytes_sent, 100);
        assert_eq!(alpha.bytes_recv, 200);
        assert_eq!(alpha.worst_verdict, Verdict::Suspicious);
        assert_eq!(alpha.listening_ports.len(), 1);
        assert!(alpha.listening_ports[0].all_interfaces);

        let beta = &summaries[1];
        assert_eq!(beta.name, "beta.exe");
        assert_eq!(beta.worst_verdict, Verdict::WindowsCommon);
        assert!(beta.listening_ports.is_empty());
    }
}
