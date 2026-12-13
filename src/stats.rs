use std::collections::HashMap;
use std::time::Instant;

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

#[derive(Debug, Clone, Default)]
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

    pub fn snapshot(&self) -> HashMap<String, ProcessByteSnapshot> {
        let minute = self.started_at.elapsed().as_secs() / 60;
        self.snapshot_at(minute)
    }

    pub fn snapshot_at(&self, current_minute: u64) -> HashMap<String, ProcessByteSnapshot> {
        self.by_process
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot_at(current_minute)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
