use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct DnsEntry {
    pub domain: String,
    pub pid: u32,
    pub seen_at: Instant,
}

/// Cache IP -> domain yang diisi dari event ETW `Microsoft-Windows-DNS-Client`.
#[derive(Debug, Default)]
pub struct DnsCache {
    entries: HashMap<IpAddr, DnsEntry>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Ekstrak semua alamat IPv4/IPv6 dari string `QueryResults` (misalnya `type: 1 93.184.216.34;`).
    pub fn record_query(&mut self, pid: u32, query_name: &str, query_results: &str, at: Instant) {
        let domain = query_name.trim().trim_end_matches('.').to_string();
        if domain.is_empty() {
            return;
        }

        for token in query_results.split(|c: char| c.is_whitespace() || c == ';') {
            let cleaned = token.trim();
            if cleaned.is_empty() {
                continue;
            }
            if let Ok(ip) = cleaned.parse::<IpAddr>() {
                self.entries.insert(
                    ip,
                    DnsEntry {
                        domain: domain.clone(),
                        pid,
                        seen_at: at,
                    },
                );
            }
        }

        // Jaga ukuran cache supaya RAM tetap ringan
        if self.entries.len() > 8192 {
            self.prune(Duration::from_secs(3600));
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<&DnsEntry> {
        self.entries.get(&ip)
    }

    pub fn prune(&mut self, max_age: Duration) {
        let now = Instant::now();
        self.entries
            .retain(|_, entry| now.duration_since(entry.seen_at) <= max_age);
    }
}
