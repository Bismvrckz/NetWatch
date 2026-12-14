use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use crate::model::{Connection, Direction, Proto, Verdict};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningPortInfo {
    pub proto: Proto,
    pub local_addr: IpAddr,
    pub port: u16,
    /// `true` jika socket listen terbuka ke semua interface (`0.0.0.0` atau `::`).
    pub all_interfaces: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessSummary {
    pub name: String,
    pub path: Option<String>,
    pub signer: String,
    pub pids: Vec<u32>,
    pub active_connections: usize,
    pub total_connections: usize,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub worst_verdict: Verdict,
    pub max_score: u8,
    pub destinations: Vec<String>,
    pub listening_ports: Vec<ListeningPortInfo>,
}

struct Accumulator {
    name: String,
    path: Option<String>,
    signer: String,
    pids: BTreeSet<u32>,
    active_connections: usize,
    total_connections: usize,
    bytes_sent: u64,
    bytes_recv: u64,
    worst_verdict: Verdict,
    max_score: u8,
    destinations: BTreeSet<String>,
    listening_ports: Vec<ListeningPortInfo>,
    seen_listen: BTreeSet<(u16, IpAddr)>,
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
            signer: c.signer.clone(),
            pids: BTreeSet::new(),
            active_connections: 0,
            total_connections: 0,
            bytes_sent: 0,
            bytes_recv: 0,
            worst_verdict: c.verdict,
            max_score: c.score,
            destinations: BTreeSet::new(),
            listening_ports: Vec::new(),
            seen_listen: BTreeSet::new(),
        });

        acc.pids.insert(c.key.pid);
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
            let listen_key = (c.key.local_port, c.key.local_addr);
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
                Some(dom) => format!("{} ({}:{})", dom, c.key.remote_addr, c.key.remote_port),
                None => format!("{}:{}", c.key.remote_addr, c.key.remote_port),
            };
            acc.destinations.insert(dest);
        }
    }

    let mut out: Vec<ProcessSummary> = groups
        .into_values()
        .map(|a| ProcessSummary {
            name: a.name,
            path: a.path,
            signer: a.signer,
            pids: a.pids.into_iter().collect(),
            active_connections: a.active_connections,
            total_connections: a.total_connections,
            bytes_sent: a.bytes_sent,
            bytes_recv: a.bytes_recv,
            worst_verdict: a.worst_verdict,
            max_score: a.max_score,
            destinations: a.destinations.into_iter().collect(),
            listening_ports: a.listening_ports,
        })
        .collect();

    // Urutkan berdasarkan verdict terburuk, lalu total byte terbesar, lalu nama proses
    out.sort_by(|a, b| {
        verdict_rank(b.worst_verdict)
            .cmp(&verdict_rank(a.worst_verdict))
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
