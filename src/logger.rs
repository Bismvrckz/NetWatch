use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use chrono::{Local, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::classify::PersistentState;
use crate::model::{Connection, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogEventType {
    #[default]
    Connection,
    Alert,
    NewDestination,
    TrustChange,
    Capture,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: String,
    #[serde(default)]
    pub entry_type: LogEventType,
    pub event: String,
    #[serde(default)]
    pub verdict: Option<String>,
    #[serde(default)]
    pub score: Option<u8>,
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
    #[serde(default)]
    pub local: Option<String>,
    #[serde(default)]
    pub remote: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    #[serde(default)]
    pub message: Option<String>,
}

pub struct JsonlLogger {
    logs_dir: PathBuf,
    retention_days: u64,
    current_date: String,
    writer: Option<BufWriter<File>>,
    last_flush: Instant,
}

impl JsonlLogger {
    pub fn new(logs_dir: PathBuf, retention_days: u64) -> Self {
        let mut logger = Self {
            logs_dir,
            retention_days,
            current_date: String::new(),
            writer: None,
            last_flush: Instant::now(),
        };
        let _ = logger.ensure_today_file();
        logger.cleanup_old_logs();
        logger
    }

    pub fn log_connection(&mut self, conn: &Connection, event_kind: &str) {
        let entry_type = if conn.verdict == Verdict::Suspicious {
            LogEventType::Alert
        } else if conn.is_new_destination {
            LogEventType::NewDestination
        } else {
            LogEventType::Connection
        };

        let entry = LogEntry {
            ts: Local::now().to_rfc3339(),
            entry_type,
            event: event_kind.to_string(),
            verdict: Some(conn.verdict.to_string()),
            score: Some(conn.score),
            direction: Some(conn.direction.to_string()),
            proto: Some(conn.key.proto.to_string()),
            pid: Some(conn.key.pid),
            process: Some(conn.process_name.clone()),
            path: conn.process_path.clone(),
            service: conn.service_name.clone(),
            signer: Some(conn.signer.clone()),
            local: Some(format!("{}:{}", conn.key.local_addr, conn.key.local_port)),
            remote: Some(format!("{}:{}", conn.key.remote_addr, conn.key.remote_port)),
            domain: conn.domain.clone(),
            source: Some(conn.source.to_string()),
            reasons: conn.reasons.iter().map(|(r, _)| r.to_english()).collect(),
            message: None,
        };
        self.write_entry(&entry);
    }

    pub fn log_capture(&mut self, event: &str, message: &str) {
        let entry = LogEntry {
            ts: Local::now().to_rfc3339(),
            entry_type: LogEventType::Capture,
            event: event.to_string(),
            verdict: None,
            score: None,
            direction: None,
            proto: None,
            pid: None,
            process: None,
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: None,
            domain: None,
            source: None,
            reasons: Vec::new(),
            message: Some(message.to_string()),
        };
        self.write_entry(&entry);
    }

    pub fn log_trust_change(&mut self, event: &str, message: &str) {
        let entry = LogEntry {
            ts: Local::now().to_rfc3339(),
            entry_type: LogEventType::TrustChange,
            event: event.to_string(),
            verdict: None,
            score: None,
            direction: None,
            proto: None,
            pid: None,
            process: None,
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: None,
            domain: None,
            source: None,
            reasons: Vec::new(),
            message: Some(message.to_string()),
        };
        self.write_entry(&entry);
    }

    pub fn write_entry(&mut self, entry: &LogEntry) {
        if self.ensure_today_file().is_err() {
            return;
        }
        let Some(writer) = self.writer.as_mut() else {
            return;
        };

        if let Ok(line) = serde_json::to_string(entry) {
            let _ = writer.write_all(line.as_bytes());
            let _ = writer.write_all(b"\n");
        }
    }

    /// Flush buffer secara berkala (tiap 1-2 detik), bukan per event.
    pub fn maybe_flush(&mut self) {
        if self.last_flush.elapsed() >= Duration::from_secs(2) {
            self.flush();
            self.last_flush = Instant::now();
        }
    }

    pub fn flush(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.flush();
        }
    }

    /// Perbarui retensi log (hari) secara langsung lalu bersihkan file lama bila perlu.
    pub fn set_retention_days(&mut self, days: u64) {
        self.retention_days = days;
        self.cleanup_old_logs();
    }

    fn ensure_today_file(&mut self) -> Result<()> {
        let today = Local::now().format("%Y-%m-%d").to_string();
        if self.current_date == today && self.writer.is_some() {
            return Ok(());
        }

        if let Some(mut old) = self.writer.take() {
            let _ = old.flush();
        }

        let filename = format!("connections-{}.jsonl", today);
        let path = self.logs_dir.join(filename);
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        self.writer = Some(BufWriter::with_capacity(32 * 1024, file));
        self.current_date = today;
        self.cleanup_old_logs();
        Ok(())
    }

    fn cleanup_old_logs(&self) {
        let today = Local::now().date_naive();
        let max_age = Duration::from_secs(self.retention_days.saturating_mul(86_400));
        let Ok(entries) = fs::read_dir(&self.logs_dir) else {
            return;
        };
        let now = SystemTime::now();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            // Cek tanggal dari nama file `connections-YYYY-MM-DD.jsonl` lebih dulu
            if let Some(file_date) = parse_log_filename_date(&path) {
                let age_days = (today - file_date).num_days();
                if age_days > self.retention_days as i64 {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if let Ok(age) = now.duration_since(modified) {
                        if age > max_age {
                            let _ = fs::remove_file(&path);
                        }
                    }
                }
            }
        }
    }
}

/// Batas maksimum jumlah entri log yang dikirim ke UI per permintaan `ReadLog`
/// agar penggunaan RAM & ukuran frame IPC tetap terkendali.
pub const MAX_LOG_RESULTS: usize = 5_000;

/// Baca log kejadian dari folder `logs_dir` selama `days` hari terakhir, difilter berdasarkan tipe dan query teks.
pub fn read_log(
    logs_dir: &Path,
    days: u32,
    types: Option<&[LogEventType]>,
    query: &str,
) -> Vec<LogEntry> {
    read_log_capped(logs_dir, days, types, query, usize::MAX).0
}

/// Sama seperti [`read_log`], tetapi membatasi jumlah hasil hingga `max_entries` entri terbaru
/// dan mengembalikan `(entries, truncated)` agar UI dapat memberi tahu user bila hasil terpotong.
pub fn read_log_capped(
    logs_dir: &Path,
    days: u32,
    types: Option<&[LogEventType]>,
    query: &str,
    max_entries: usize,
) -> (Vec<LogEntry>, bool) {
    let today = Local::now().date_naive();
    let q_low = query.trim().to_ascii_lowercase();
    let Ok(dir_entries) = fs::read_dir(logs_dir) else {
        return (Vec::new(), false);
    };

    let mut files: Vec<PathBuf> = dir_entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            if p.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                return false;
            }
            match parse_log_filename_date(p) {
                Some(d) => (today - d).num_days() < days as i64,
                None => true,
            }
        })
        .collect();

    // Urutkan file terbaru dulu
    files.sort();
    files.reverse();

    let mut out = Vec::new();
    let mut truncated = false;
    // Ambil file terbaru lebih dulu; hentikan pemindaian file lama bila sudah melewati batas.
    for path in files {
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let reader = BufReader::new(file);
        let mut file_entries = Vec::new();
        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<LogEntry>(trimmed) else {
                continue;
            };
            if let Some(allowed) = types {
                if !allowed.contains(&entry.entry_type) {
                    continue;
                }
            }
            if !q_low.is_empty() && !entry_matches_query(&entry, &q_low) {
                continue;
            }
            file_entries.push(entry);
        }
        // Di dalam satu file harian, entri terbaru berada di akhir file; balikkan dulu.
        file_entries.reverse();
        out.extend(file_entries);
        if out.len() > max_entries {
            truncated = true;
            break;
        }
    }

    out.sort_by(|a, b| b.ts.cmp(&a.ts));
    if out.len() > max_entries {
        out.truncate(max_entries);
        truncated = true;
    }
    (out, truncated)
}

fn entry_matches_query(entry: &LogEntry, q_low: &str) -> bool {
    let fields = [
        entry.event.as_str(),
        entry.process.as_deref().unwrap_or(""),
        entry.remote.as_deref().unwrap_or(""),
        entry.domain.as_deref().unwrap_or(""),
        entry.message.as_deref().unwrap_or(""),
        entry.signer.as_deref().unwrap_or(""),
    ];
    fields
        .iter()
        .any(|f| f.to_ascii_lowercase().contains(q_low))
        || entry
            .reasons
            .iter()
            .any(|r| r.to_ascii_lowercase().contains(q_low))
}

fn parse_log_filename_date(path: &Path) -> Option<NaiveDate> {
    let stem = path.file_stem()?.to_str()?;
    let date_part = stem.strip_prefix("connections-")?;
    NaiveDate::parse_from_str(date_part, "%Y-%m-%d").ok()
}

pub fn load_state(path: &Path) -> PersistentState {
    let Ok(text) = fs::read_to_string(path) else {
        return PersistentState::default();
    };
    serde_json::from_str(&text).unwrap_or_else(|err| {
        crate::config::keep_damaged(path, &err.to_string());
        PersistentState::default()
    })
}

pub fn save_state(path: &Path, state: &PersistentState) {
    if let Ok(json) = serde_json::to_string(state) {
        let _ = crate::winutil::write_atomic(path, json.as_bytes(), false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_log_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("netwatch_test_{}_{}", tag, nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn write_three_types_and_read_log_with_filters_and_retention() {
        let dir = temp_log_dir("b5");
        // Buat file lama > 30 hari untuk menguji retensi
        let old_file = dir.join("connections-2020-01-01.jsonl");
        fs::write(&old_file, "{\"ts\":\"2020-01-01T00:00:00Z\",\"event\":\"old\"}\n").unwrap();

        let mut logger = JsonlLogger::new(dir.clone(), 30);
        // File lama harus terhapus saat cleanup_old_logs berjalan
        assert!(!old_file.exists());

        logger.write_entry(&LogEntry {
            ts: Local::now().to_rfc3339(),
            entry_type: LogEventType::Alert,
            event: "new".to_string(),
            verdict: Some("SUS".to_string()),
            score: Some(80),
            direction: Some("OUT".to_string()),
            proto: Some("TCP".to_string()),
            pid: Some(100),
            process: Some("powershell.exe".to_string()),
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: Some("1.2.3.4:4444".to_string()),
            domain: None,
            source: None,
            reasons: vec!["LOLBin".to_string()],
            message: None,
        });
        logger.write_entry(&LogEntry {
            ts: Local::now().to_rfc3339(),
            entry_type: LogEventType::NewDestination,
            event: "new".to_string(),
            verdict: Some("APP".to_string()),
            score: Some(0),
            direction: Some("OUT".to_string()),
            proto: Some("TCP".to_string()),
            pid: Some(200),
            process: Some("curl.exe".to_string()),
            path: None,
            service: None,
            signer: None,
            local: None,
            remote: Some("93.184.216.34:443".to_string()),
            domain: Some("example.com".to_string()),
            source: None,
            reasons: vec![],
            message: None,
        });
        logger.log_capture("started", "Capture ETW dimulai");
        logger.flush();

        let alerts = read_log(&dir, 1, Some(&[LogEventType::Alert]), "powershell");
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].process.as_deref(), Some("powershell.exe"));

        let captures = read_log(&dir, 1, Some(&[LogEventType::Capture]), "ETW");
        assert_eq!(captures.len(), 1);

        let all_example = read_log(&dir, 1, None, "example.com");
        assert_eq!(all_example.len(), 1);
        assert_eq!(all_example[0].entry_type, LogEventType::NewDestination);

        let _ = fs::remove_dir_all(&dir);
    }
}
