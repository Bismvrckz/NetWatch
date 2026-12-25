use std::collections::HashMap;
use std::time::Instant;

use serde::{Deserialize, Serialize};

const MINUTE_SLOTS: usize = 60;

#[derive(Debug, Clone, Copy, Default)]
struct ByteMinuteSlot {
    minute_index: u64,
    initialized: bool,
    sent: u64,
    recv: u64,
}

/// Ring buffer 60 slot (1 slot = 1 menit) untuk riwayat byte per proses.
#[derive(Debug, Clone)]
pub struct ProcessByteHistory {
    slots: [ByteMinuteSlot; MINUTE_SLOTS],
}

impl Default for ProcessByteHistory {
    fn default() -> Self {
        Self {
            slots: [ByteMinuteSlot::default(); MINUTE_SLOTS],
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessByteSnapshot {
    /// 60 titik (oldest -> newest) berisi `(bytes_sent, bytes_recv)` per menit.
    pub minutes: Vec<(u64, u64)>,
    pub total_sent: u64,
    pub total_recv: u64,
}

impl ProcessByteHistory {
    pub fn record_at(&mut self, minute_index: u64, sent: u64, recv: u64) {
        let idx = (minute_index % MINUTE_SLOTS as u64) as usize;
        let slot = &mut self.slots[idx];
        if !slot.initialized || slot.minute_index != minute_index {
            *slot = ByteMinuteSlot {
                minute_index,
                initialized: true,
                sent: 0,
                recv: 0,
            };
        }
        slot.sent = slot.sent.saturating_add(sent);
        slot.recv = slot.recv.saturating_add(recv);
    }

    pub fn snapshot_at(&self, current_minute: u64) -> ProcessByteSnapshot {
        let start = current_minute.saturating_sub((MINUTE_SLOTS - 1) as u64);
        let mut minutes = Vec::with_capacity(MINUTE_SLOTS);
        let mut total_sent = 0u64;
        let mut total_recv = 0u64;

        for m in start..=current_minute {
            let idx = (m % MINUTE_SLOTS as u64) as usize;
            let slot = self.slots[idx];
            if slot.initialized && slot.minute_index == m {
                minutes.push((slot.sent, slot.recv));
                total_sent = total_sent.saturating_add(slot.sent);
                total_recv = total_recv.saturating_add(slot.recv);
            } else {
                minutes.push((0, 0));
            }
        }
        // Pastikan panjang selalu 60 slot meskipun current_minute < 59
        while minutes.len() < MINUTE_SLOTS {
            minutes.insert(0, (0, 0));
        }

        ProcessByteSnapshot {
            minutes,
            total_sent,
            total_recv,
        }
    }
}

pub struct ProcessByteTracker {
    started_at: Instant,
    by_process: HashMap<String, ProcessByteHistory>,
}

impl Default for ProcessByteTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessByteTracker {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            by_process: HashMap::new(),
        }
    }

    pub fn record(&mut self, proc_name: &str, sent: u64, recv: u64) {
        if sent == 0 && recv == 0 {
            return;
        }
        let minute = self.started_at.elapsed().as_secs() / 60;
        self.record_at(proc_name, minute, sent, recv);
    }

    pub fn record_at(&mut self, proc_name: &str, minute_index: u64, sent: u64, recv: u64) {
        let key = proc_name.to_ascii_lowercase();
        self.by_process
            .entry(key)
            .or_default()
            .record_at(minute_index, sent, recv);
    }

    /// Forget programs with no traffic in the whole history window.
    pub fn prune_idle(&mut self) {
        let minute = self.started_at.elapsed().as_secs() / 60;
        self.by_process.retain(|_, h| {
            h.slots
                .iter()
                .any(|s| s.initialized && minute.saturating_sub(s.minute_index) < MINUTE_SLOTS as u64)
        });
    }

    /// Snapshot plus the clock it was taken at, in seconds: the last slot is minute `secs / 60`.
    pub fn snapshot(&self) -> (HashMap<String, ProcessByteSnapshot>, f64) {
        let elapsed = self.started_at.elapsed();
        (self.snapshot_at(elapsed.as_secs() / 60), elapsed.as_secs_f64())
    }

    pub fn snapshot_at(&self, current_minute: u64) -> HashMap<String, ProcessByteSnapshot> {
        self.by_process
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot_at(current_minute)))
            .collect()
    }
}

const BUCKET_MS: u64 = 100;
const EVENT_BUCKETS: usize = 600; // 60 detik × 10 bucket/detik
const EVENT_SECONDS: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(usize)]
pub enum EventKind {
    TcpConnect = 0,
    TcpAccept = 1,
    Udp = 2,
    Dns = 3,
    Wfp5156 = 4,
    Wfp5157 = 5,
    ProcessStart = 6,
}

impl EventKind {
    pub const COUNT: usize = 7;
    pub const ALL: [EventKind; Self::COUNT] = [
        EventKind::TcpConnect,
        EventKind::TcpAccept,
        EventKind::Udp,
        EventKind::Dns,
        EventKind::Wfp5156,
        EventKind::Wfp5157,
        EventKind::ProcessStart,
    ];
}

#[derive(Debug, Clone, Copy, Default)]
struct EventBucket {
    bucket_index: u64,
    initialized: bool,
    counts: [u32; EventKind::COUNT],
}

#[derive(Debug, Clone, Copy, Default)]
struct LostSecSlot {
    sec_index: u64,
    initialized: bool,
    lost: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct SecondRateStats {
    pub total: u64,
    /// Rata-rata laju per detik dari 10 bucket 100ms (= total event pada detik tersebut).
    pub avg_per_sec: f64,
    /// Laju minimum per detik (min dari 10 bucket × 10).
    pub min_per_sec: u64,
    /// Laju maksimum per detik (max dari 10 bucket × 10).
    pub max_per_sec: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EventRateSnapshot {
    /// 60 detik (oldest -> newest) untuk masing-masing 7 `EventKind`.
    pub by_kind: HashMap<EventKind, Vec<SecondRateStats>>,
    /// 60 detik (oldest -> newest) untuk events lost per detik.
    pub lost_per_sec: Vec<u32>,
}

/// Melacak jumlah event per jenis dalam bucket 100 ms selama 60 detik terakhir.
pub struct EventRateTracker {
    started_at: Instant,
    buckets: [EventBucket; EVENT_BUCKETS],
    lost_slots: [LostSecSlot; EVENT_SECONDS],
}

impl Default for EventRateTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl EventRateTracker {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            buckets: [EventBucket::default(); EVENT_BUCKETS],
            lost_slots: [LostSecSlot::default(); EVENT_SECONDS],
        }
    }

    pub fn record(&mut self, kind: EventKind) {
        let ms = self.started_at.elapsed().as_millis() as u64;
        self.record_at(kind, ms);
    }

    pub fn record_at(&mut self, kind: EventKind, elapsed_ms: u64) {
        let bucket_index = elapsed_ms / BUCKET_MS;
        let idx = (bucket_index % EVENT_BUCKETS as u64) as usize;
        let b = &mut self.buckets[idx];
        if !b.initialized || b.bucket_index != bucket_index {
            *b = EventBucket {
                bucket_index,
                initialized: true,
                counts: [0; EventKind::COUNT],
            };
        }
        b.counts[kind as usize] = b.counts[kind as usize].saturating_add(1);
    }

    pub fn record_lost(&mut self, lost_delta: u32) {
        if lost_delta == 0 {
            return;
        }
        let sec = self.started_at.elapsed().as_secs();
        self.record_lost_at(sec, lost_delta);
    }

    pub fn record_lost_at(&mut self, sec_index: u64, lost_delta: u32) {
        let idx = (sec_index % EVENT_SECONDS as u64) as usize;
        let slot = &mut self.lost_slots[idx];
        if !slot.initialized || slot.sec_index != sec_index {
            *slot = LostSecSlot {
                sec_index,
                initialized: true,
                lost: 0,
            };
        }
        slot.lost = slot.lost.saturating_add(lost_delta);
    }

    pub fn snapshot(&self) -> EventRateSnapshot {
        let ms = self.started_at.elapsed().as_millis() as u64;
        self.snapshot_at(ms)
    }

    pub fn snapshot_at(&self, current_ms: u64) -> EventRateSnapshot {
        let current_sec = current_ms / 1000;
        let start_sec = current_sec.saturating_sub((EVENT_SECONDS - 1) as u64);

        let mut by_kind: HashMap<EventKind, Vec<SecondRateStats>> = HashMap::new();
        for &kind in &EventKind::ALL {
            by_kind.insert(kind, Vec::with_capacity(EVENT_SECONDS));
        }
        let mut lost_per_sec = Vec::with_capacity(EVENT_SECONDS);

        for s in start_sec..=current_sec {
            let l_idx = (s % EVENT_SECONDS as u64) as usize;
            let l_slot = self.lost_slots[l_idx];
            lost_per_sec.push(if l_slot.initialized && l_slot.sec_index == s {
                l_slot.lost
            } else {
                0
            });

            for &kind in &EventKind::ALL {
                let mut total = 0u64;
                let mut min_b = u64::MAX;
                let mut max_b = 0u64;

                for sub in 0..10u64 {
                    let b_idx_num = s * 10 + sub;
                    let idx = (b_idx_num % EVENT_BUCKETS as u64) as usize;
                    let bucket = self.buckets[idx];
                    let val = if bucket.initialized && bucket.bucket_index == b_idx_num {
                        bucket.counts[kind as usize] as u64
                    } else {
                        0
                    };
                    total += val;
                    min_b = min_b.min(val);
                    max_b = max_b.max(val);
                }

                by_kind.get_mut(&kind).expect("kind initialized").push(SecondRateStats {
                    total,
                    avg_per_sec: total as f64,
                    min_per_sec: min_b * 10,
                    max_per_sec: max_b * 10,
                });
            }
        }

        while lost_per_sec.len() < EVENT_SECONDS {
            lost_per_sec.insert(0, 0);
            for vec in by_kind.values_mut() {
                vec.insert(0, SecondRateStats::default());
            }
        }

        EventRateSnapshot {
            by_kind,
            lost_per_sec,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_rate_computes_avg_min_max_and_slides_window() {
        let mut tracker = EventRateTracker::new();
        // Detik 0: masukkan 2 event di bucket 0ms, 5 event di bucket 200ms (total 7)
        tracker.record_at(EventKind::TcpConnect, 10);
        tracker.record_at(EventKind::TcpConnect, 20);
        for _ in 0..5 {
            tracker.record_at(EventKind::TcpConnect, 210);
        }
        tracker.record_lost_at(0, 3);

        let snap0 = tracker.snapshot_at(950);
        let tcp0 = snap0.by_kind.get(&EventKind::TcpConnect).unwrap();
        let last0 = tcp0.last().unwrap();
        assert_eq!(last0.total, 7);
        assert_eq!(last0.avg_per_sec, 7.0);
        assert_eq!(last0.min_per_sec, 0);
        assert_eq!(last0.max_per_sec, 50); // 5 event dalam 100ms = 50/detik
        assert_eq!(*snap0.lost_per_sec.last().unwrap(), 3);

        // Detik ke-61 (61_000 ms) menggeser jendela sehingga detik 0 keluar dari window [2..=61]
        tracker.record_at(EventKind::TcpConnect, 61_050);
        let snap61 = tracker.snapshot_at(61_500);
        let tcp61 = snap61.by_kind.get(&EventKind::TcpConnect).unwrap();
        assert_eq!(tcp61.len(), 60);
        assert_eq!(tcp61.last().unwrap().total, 1);
        let sum_all: u64 = tcp61.iter().map(|s| s.total).sum();
        assert_eq!(sum_all, 1);
        assert_eq!(snap61.lost_per_sec.iter().sum::<u32>(), 0);
    }

    #[test]
    fn byte_history_replaces_old_slot_after_60_minutes() {
        let mut tracker = ProcessByteTracker::new();
        tracker.record_at("chrome.exe", 0, 100, 200);
        tracker.record_at("chrome.exe", 1, 50, 75);
        // Menit ke-60 memakai slot yang sama dengan menit ke-0 (60 % 60 == 0)
        tracker.record_at("chrome.exe", 60, 300, 400);
        // Menit ke-61 menggantikan slot menit ke-1 (61 % 60 == 1) dan menggeser window ke [2..=61]
        tracker.record_at("chrome.exe", 61, 10, 20);

        let snap = tracker.snapshot_at(61);
        let chrome = snap.get("chrome.exe").expect("chrome.exe ada");
        assert_eq!(chrome.minutes.len(), 60);
        // Window [2..=61] hanya berisi menit 60 (300, 400) dan menit 61 (10, 20)
        assert_eq!(chrome.total_sent, 310);
        assert_eq!(chrome.total_recv, 420);
        assert_eq!(chrome.minutes[58], (300, 400));
        assert_eq!(chrome.minutes[59], (10, 20));
    }
}
