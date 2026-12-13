use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use anyhow::Result;
use chrono::Local;
use serde::Serialize;

use crate::classify::PersistentState;
use crate::model::Connection;

#[derive(Serialize)]
struct JsonlRecord<'a> {
    ts: String,
    event: &'a str,
    verdict: String,
    score: u8,
    direction: String,
    proto: String,
    pid: u32,
    process: &'a str,
    path: Option<&'a str>,
    service: Option<&'a str>,
    signer: &'a str,
    local: String,
    remote: String,
    domain: Option<&'a str>,
    source: String,
    reasons: Vec<&'a str>,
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
        if self.ensure_today_file().is_err() {
            return;
        }
        let Some(writer) = self.writer.as_mut() else {
            return;
        };

        let record = JsonlRecord {
            ts: Local::now().to_rfc3339(),
            event: event_kind,
            verdict: conn.verdict.to_string(),
            score: conn.score,
            direction: conn.direction.to_string(),
            proto: conn.key.proto.to_string(),
            pid: conn.key.pid,
            process: &conn.process_name,
            path: conn.process_path.as_deref(),
            service: conn.service_name.as_deref(),
            signer: &conn.signer,
            local: format!("{}:{}", conn.key.local_addr, conn.key.local_port),
            remote: format!("{}:{}", conn.key.remote_addr, conn.key.remote_port),
            domain: conn.domain.as_deref(),
            source: conn.source.to_string(),
            reasons: conn.reasons.iter().map(|(r, _)| r.as_str()).collect(),
        };

        if let Ok(line) = serde_json::to_string(&record) {
            let _ = writer.write_all(line.as_bytes());
            let _ = writer.write_all(b"\n");
        }
    }

    /// Flush buffer secara berkala (tiap 1-2 detik), bukan per event.
    pub fn maybe_flush(&mut self) {
        if self.last_flush.elapsed() >= Duration::from_secs(2) {
            if let Some(writer) = self.writer.as_mut() {
                let _ = writer.flush();
            }
            self.last_flush = Instant::now();
        }
    }

    pub fn flush(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.flush();
        }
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

pub fn load_state(path: &Path) -> PersistentState {
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_state(path: &Path, state: &PersistentState) {
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = fs::write(path, json);
    }
}
