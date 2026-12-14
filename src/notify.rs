//! Pure toast notification scheduling, quiet hours, and rate limiting for core (P1).
//!
//! Kept free of Win32 imports so quiet-hour boundaries, per-target cooldowns, and burst
//! summary rate limits can be unit-tested deterministically without admin rights or a tray.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::config::{LanguageSetting, NotificationSettings};
use crate::model::ConnectionKey;
use crate::strings::{Reason, StrKey, format_reasons_list, t, tf1};

/// Minimum interval before the same `(process, destination)` can show another toast (10 min).
pub const PER_TARGET_COOLDOWN: Duration = Duration::from_secs(10 * 60);

/// Sliding window for the global burst limit (1 min).
pub const GLOBAL_WINDOW: Duration = Duration::from_secs(60);

/// Maximum individual toasts allowed within [`GLOBAL_WINDOW`] before collapsing into a summary.
pub const MAX_TOASTS_PER_MINUTE: usize = 5;

/// Candidate notification event emitted by the core aggregator / reconciler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyKind {
    Suspicious {
        key: ConnectionKey,
        process_name: String,
        remote: String,
        reasons: Vec<Reason>,
    },
    Unusual {
        key: ConnectionKey,
        process_name: String,
        remote: String,
        reasons: Vec<Reason>,
    },
    EventsLost {
        delta: u32,
    },
}

impl NotifyKind {
    /// Whether this notification category is enabled in `settings`.
    pub fn is_enabled(&self, settings: &NotificationSettings) -> bool {
        match self {
            NotifyKind::Suspicious { .. } => settings.notify_suspicious,
            NotifyKind::Unusual { .. } => settings.notify_unusual,
            NotifyKind::EventsLost { delta } => settings.notify_events_lost && *delta > 0,
        }
    }

    /// Dedup key for the 10-minute per-(process, destination) cooldown.
    pub fn target_key(&self) -> (String, String) {
        match self {
            NotifyKind::Suspicious {
                process_name,
                remote,
                ..
            }
            | NotifyKind::Unusual {
                process_name,
                remote,
                ..
            } => (
                process_name.to_ascii_lowercase(),
                remote.to_ascii_lowercase(),
            ),
            NotifyKind::EventsLost { .. } => ("__capture__".to_string(), "events_lost".to_string()),
        }
    }

    /// Connection key to focus when the user clicks this notification (if applicable).
    pub fn connection_key(&self) -> Option<&ConnectionKey> {
        match self {
            NotifyKind::Suspicious { key, .. } | NotifyKind::Unusual { key, .. } => Some(key),
            NotifyKind::EventsLost { .. } => None,
        }
    }
}

/// Scheduled toast action produced by [`NotificationScheduler::schedule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToastAction {
    /// Show a single notification for a specific connection or capture drop.
    Alert(NotifyKind),
    /// Show a collapsed summary (`"N more alerts"`) after hitting [`MAX_TOASTS_PER_MINUTE`].
    Summary { count: usize },
}

/// Check whether local wall-clock `(hour, minute)` falls inside `[start_hour:00, end_hour:00)`.
///
/// Supports ranges crossing midnight (e.g. `23:00 -> 07:00`). When `start_hour == end_hour`,
/// the range is treated as empty (`false`) so cycling both hours to the same value does not
/// accidentally mute notifications 24/7.
pub fn is_quiet_range(hour: u8, minute: u8, start_hour: u8, end_hour: u8) -> bool {
    let start_h = start_hour % 24;
    let end_h = end_hour % 24;
    if start_h == end_h {
        return false;
    }

    let now_min = u16::from(hour.min(23)) * 60 + u16::from(minute.min(59));
    let start_min = u16::from(start_h) * 60;
    let end_min = u16::from(end_h) * 60;

    if start_min < end_min {
        now_min >= start_min && now_min < end_min
    } else {
        // Crosses midnight (e.g. 23:00 -> 07:00): quiet from start..24:00 or 00:00..end.
        now_min >= start_min || now_min < end_min
    }
}

/// Check whether notifications should be suppressed right now according to `settings`.
pub fn is_quiet_time(hour: u8, minute: u8, settings: &NotificationSettings) -> bool {
    if !settings.quiet_hours_enabled {
        return false;
    }
    is_quiet_range(hour, minute, settings.quiet_start_hour, settings.quiet_end_hour)
}

/// Format localized `(title, body, is_warning)` for a [`ToastAction`].
pub fn format_toast(action: &ToastAction, lang: LanguageSetting) -> (String, String, bool) {
    match action {
        ToastAction::Alert(NotifyKind::Suspicious {
            process_name,
            remote,
            reasons,
            ..
        }) => {
            let title = t(lang, StrKey::NotifySuspiciousTitle).to_string();
            let reason = format_reasons_list(reasons, lang);
            let body = if reason.is_empty() {
                format!("{process_name} -> {remote}")
            } else {
                format!("{process_name} -> {remote}\n{reason}")
            };
            (title, body, true)
        }
        ToastAction::Alert(NotifyKind::Unusual {
            process_name,
            remote,
            reasons,
            ..
        }) => {
            let title = t(lang, StrKey::NotifyUnusualTitle).to_string();
            let reason = format_reasons_list(reasons, lang);
            let body = if reason.is_empty() {
                format!("{process_name} -> {remote}")
            } else {
                format!("{process_name} -> {remote}\n{reason}")
            };
            (title, body, false)
        }
        ToastAction::Alert(NotifyKind::EventsLost { delta }) => {
            let title = t(lang, StrKey::NotifyEventsLostTitle).to_string();
            let body = tf1(lang, StrKey::NotifyEventsLostBody, delta);
            (title, body, true)
        }
        ToastAction::Summary { count } => {
            let title = t(lang, StrKey::NotifyMoreAlertsTitle).to_string();
            let body = if *count == 1 {
                t(lang, StrKey::NotifyMoreAlertsSingular).to_string()
            } else {
                tf1(lang, StrKey::NotifyMoreAlertsPlural, count)
            };
            (title, body, true)
        }
    }
}

/// Stateful rate-limiter & quiet-hours gate for tray balloon notifications in the core process.
#[derive(Debug, Default)]
pub struct NotificationScheduler {
    last_by_target: HashMap<(String, String), Instant>,
    sent_in_window: VecDeque<Instant>,
    summary_sent_at: Option<Instant>,
    suppressed_count: usize,
}

impl NotificationScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluate a batch of incoming notification events at monotonic `now` and local `(hour, minute)`.
    ///
    /// - Honors `settings` toggles (`notify_suspicious`, `notify_unusual`, `notify_events_lost`)
    ///   and quiet hours immediately (no restart required).
    /// - Enforces at most 1 toast per `(process, destination)` per 10 minutes.
    /// - Enforces at most 5 individual toasts per 1-minute sliding window, followed by at most
    ///   one `"N more alerts"` summary toast per window.
    pub fn schedule(
        &mut self,
        events: Vec<NotifyKind>,
        now: Instant,
        local_hour: u8,
        local_minute: u8,
        settings: &NotificationSettings,
    ) -> Vec<ToastAction> {
        // 1. Slide the 1-minute global window forward.
        while let Some(&front) = self.sent_in_window.front() {
            if now.saturating_duration_since(front) >= GLOBAL_WINDOW {
                self.sent_in_window.pop_front();
            } else {
                break;
            }
        }
        if let Some(ts) = self.summary_sent_at {
            if now.saturating_duration_since(ts) >= GLOBAL_WINDOW {
                self.summary_sent_at = None;
            }
        }

        // Keep memory bounded in core if many short-lived targets accumulate over days.
        if self.last_by_target.len() > 256 {
            self.last_by_target
                .retain(|_, ts| now.saturating_duration_since(*ts) < PER_TARGET_COOLDOWN);
        }

        // 2. Quiet hours silence all notifications completely.
        if is_quiet_time(local_hour, local_minute, settings) {
            self.suppressed_count = 0;
            return Vec::new();
        }

        // 3. Filter and rate-limit incoming events.
        let mut out = Vec::new();
        for ev in events {
            if !ev.is_enabled(settings) {
                continue;
            }
            let target = ev.target_key();
            if let Some(&last) = self.last_by_target.get(&target) {
                if now.saturating_duration_since(last) < PER_TARGET_COOLDOWN {
                    continue;
                }
            }
            self.last_by_target.insert(target, now);

            if self.sent_in_window.len() < MAX_TOASTS_PER_MINUTE {
                self.sent_in_window.push_back(now);
                out.push(ToastAction::Alert(ev));
            } else {
                self.suppressed_count += 1;
            }
        }

        // 4. Emit a single collapsed summary toast when burst alerts were suppressed.
        if self.suppressed_count > 0 && self.summary_sent_at.is_none() {
            out.push(ToastAction::Summary {
                count: self.suppressed_count,
            });
            self.suppressed_count = 0;
            self.summary_sent_at = Some(now);
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ConnectionKey, Proto};
    use crate::strings::ReasonKey;
    use std::net::{IpAddr, Ipv4Addr};

    fn mk_key(pid: u32, last_octet: u8, port: u16) -> ConnectionKey {
        ConnectionKey {
            pid,
            proto: Proto::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            local_port: 50000 + pid as u16,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, last_octet)),
            remote_port: port,
        }
    }

    fn mk_sus(proc_name: &str, last_octet: u8, port: u16) -> NotifyKind {
        NotifyKind::Suspicious {
            key: mk_key(100 + u32::from(last_octet), last_octet, port),
            process_name: proc_name.to_string(),
            remote: format!("203.0.113.{last_octet}:{port}"),
            reasons: vec![Reason::with_arg(ReasonKey::SuspiciousPort, port.to_string())],
        }
    }

    fn mk_unusual(proc_name: &str, last_octet: u8, port: u16) -> NotifyKind {
        NotifyKind::Unusual {
            key: mk_key(200 + u32::from(last_octet), last_octet, port),
            process_name: proc_name.to_string(),
            remote: format!("203.0.113.{last_octet}:{port}"),
            reasons: vec![Reason::with_arg(ReasonKey::UncommonPort, port.to_string())],
        }
    }

    #[test]
    fn quiet_hours_midnight_crossing_edges() {
        let settings = NotificationSettings {
            quiet_hours_enabled: true,
            quiet_start_hour: 23,
            quiet_end_hour: 7,
            ..Default::default()
        };

        assert!(!is_quiet_time(22, 59, &settings), "22:59 must not be quiet");
        assert!(is_quiet_time(23, 0, &settings), "23:00 must be quiet");
        assert!(is_quiet_time(0, 0, &settings), "00:00 must be quiet");
        assert!(is_quiet_time(6, 59, &settings), "06:59 must be quiet");
        assert!(!is_quiet_time(7, 0, &settings), "07:00 must not be quiet");
        assert!(!is_quiet_time(14, 30, &settings), "14:30 must not be quiet");
    }

    #[test]
    fn quiet_hours_daytime_same_start_end_and_disabled_toggle() {
        // Daytime range 09:00 -> 17:00
        let daytime = NotificationSettings {
            quiet_hours_enabled: true,
            quiet_start_hour: 9,
            quiet_end_hour: 17,
            ..Default::default()
        };
        assert!(!is_quiet_time(8, 59, &daytime));
        assert!(is_quiet_time(9, 0, &daytime));
        assert!(is_quiet_time(16, 59, &daytime));
        assert!(!is_quiet_time(17, 0, &daytime));

        // Same start and end hour (23:00 -> 23:00) is an empty window (never quiet).
        let same = NotificationSettings {
            quiet_hours_enabled: true,
            quiet_start_hour: 23,
            quiet_end_hour: 23,
            ..Default::default()
        };
        assert!(!is_quiet_time(23, 0, &same));
        assert!(!is_quiet_time(23, 30, &same));
        assert!(!is_quiet_time(3, 0, &same));

        // Disabled toggle overrides any hour range.
        let disabled = NotificationSettings {
            quiet_hours_enabled: false,
            quiet_start_hour: 23,
            quiet_end_hour: 7,
            ..Default::default()
        };
        assert!(!is_quiet_time(23, 0, &disabled));
        assert!(!is_quiet_time(2, 15, &disabled));
    }

    #[test]
    fn per_target_cooldown_limits_same_process_and_destination_to_10_minutes() {
        let mut sched = NotificationScheduler::new();
        let settings = NotificationSettings::default();
        let t0 = Instant::now();

        // First alert for (evil.exe, 203.0.113.1:4444) fires.
        let out1 = sched.schedule(vec![mk_sus("evil.exe", 1, 4444)], t0, 14, 0, &settings);
        assert_eq!(out1.len(), 1);

        // Same process + destination 9m59s later is suppressed (even with different case).
        let out2 = sched.schedule(
            vec![mk_sus("EVIL.EXE", 1, 4444)],
            t0 + Duration::from_secs(599),
            14,
            9,
            &settings,
        );
        assert!(out2.is_empty());

        // Same process to a DIFFERENT destination fires immediately.
        let out3 = sched.schedule(
            vec![mk_sus("evil.exe", 2, 4444)],
            t0 + Duration::from_secs(10),
            14,
            0,
            &settings,
        );
        assert_eq!(out3.len(), 1);

        // Original target fires again at exactly 10m00s.
        let out4 = sched.schedule(
            vec![mk_sus("evil.exe", 1, 4444)],
            t0 + Duration::from_secs(600),
            14,
            10,
            &settings,
        );
        assert_eq!(out4.len(), 1);
    }

    #[test]
    fn burst_caps_at_five_per_minute_then_one_summary_and_recovers_after_window() {
        let mut sched = NotificationScheduler::new();
        let settings = NotificationSettings::default();
        let t0 = Instant::now();

        // 9 distinct alerts in one burst -> 5 individual + 1 summary ("4 more alerts").
        let batch: Vec<NotifyKind> = (1..=9).map(|i| mk_sus("burst.exe", i, 4444)).collect();
        let out = sched.schedule(batch, t0, 14, 0, &settings);
        assert_eq!(out.len(), 6);
        assert!(matches!(out[0], ToastAction::Alert(_)));
        assert!(matches!(out[4], ToastAction::Alert(_)));
        assert_eq!(out[5], ToastAction::Summary { count: 4 });

        // 3 more distinct alerts 20 seconds later stay silent during the same 1-minute window.
        let more: Vec<NotifyKind> = (10..=12).map(|i| mk_sus("burst.exe", i, 4444)).collect();
        let out_mid = sched.schedule(more, t0 + Duration::from_secs(20), 14, 0, &settings);
        assert!(out_mid.is_empty());

        // Once the 60s window expires, pending suppressed count flushes as one summary,
        // and new individual alerts are allowed again.
        let out_after = sched.schedule(
            vec![mk_sus("burst.exe", 20, 4444)],
            t0 + Duration::from_secs(60),
            14,
            1,
            &settings,
        );
        assert_eq!(out_after.len(), 2);
        assert!(matches!(out_after[0], ToastAction::Alert(_)));
        assert_eq!(out_after[1], ToastAction::Summary { count: 3 });
    }

    #[test]
    fn category_toggles_quiet_hours_and_live_settings_changes_apply_immediately() {
        let mut sched = NotificationScheduler::new();
        let t0 = Instant::now();

        // Default: Suspicious=on, Unusual=off, EventsLost=on.
        let mut settings = NotificationSettings::default();
        let out = sched.schedule(
            vec![
                mk_unusual("tool.exe", 5, 8443),
                NotifyKind::EventsLost { delta: 12 },
            ],
            t0,
            15,
            0,
            &settings,
        );
        assert_eq!(out.len(), 1);
        assert!(matches!(out[0], ToastAction::Alert(NotifyKind::EventsLost { delta: 12 })));

        // Enable Unusual live (no restart): now Unusual fires immediately.
        settings.notify_unusual = true;
        let out2 = sched.schedule(
            vec![mk_unusual("tool.exe", 5, 8443)],
            t0 + Duration::from_secs(1),
            15,
            0,
            &settings,
        );
        assert_eq!(out2.len(), 1);
        assert!(matches!(out2[0], ToastAction::Alert(NotifyKind::Unusual { .. })));

        // Enable quiet hours covering 23:00..07:00: alerts at 23:15 are silenced.
        settings.quiet_hours_enabled = true;
        let out3 = sched.schedule(
            vec![mk_sus("late.exe", 9, 4444)],
            t0 + Duration::from_secs(2),
            23,
            15,
            &settings,
        );
        assert!(out3.is_empty());

        // Localized toast formatting check for EN & ID.
        let (en_t, en_b, warn) = format_toast(&ToastAction::Summary { count: 4 }, LanguageSetting::En);
        assert!(warn);
        assert!(en_t.contains("NetWatch"));
        assert_eq!(en_b, "4 more alerts");
        let (_, id_b, _) = format_toast(&ToastAction::Summary { count: 4 }, LanguageSetting::Id);
        assert_eq!(id_b, "4 peringatan lainnya");
    }
}
