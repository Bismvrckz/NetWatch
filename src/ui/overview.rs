//! Overview tab (V1): pure snapshot converters (`SnapshotDto -> FlowData / BeamsData / EventsData`)
//! and 3-panel grid composition matching `design/mockup/index.html`.
//!
//! Kept 100% pure Rust (zero Win32 / Direct2D imports) so converters, caps, sorting, and
//! hover tooltips can all be unit-tested without admin privileges or a display.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local};

use crate::config::LanguageSetting;
use crate::ipc::protocol::{ConnectionDto, SnapshotDto};
use crate::model::{Direction, Verdict};
use crate::strings::{StrKey, t, tf1, tf2};
use crate::ui::effects::EffectsMode;
use crate::ui::layout::beams::{
    AlertBeam, BeamVerdict, BeamsData, BeamsLayout, ProcessStrand, RibbonClock, StrandHoverInfo,
    layout_beam_hover_card_lang, layout_beams_split,
};
use crate::ui::layout::events::{
    ChartMark, EventsAnimParams, EventsData, EventsHoverInfo, EventsStripLayout,
    layout_events_animated, layout_events_strip_parts,
};
use crate::ui::layout::flow::{
    FlowData, FlowDestination, FlowHover, FlowProcess, FlowSeverity, layout_flow_with_options,
};
use crate::ui::layout::frame::{StatusBarData, frame_colors, push_glass_panel};
use crate::ui::shapes::{
    BlendMode, Brush, Color, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
    multiply_shapes_alpha, remap_shapes_for_light_theme, translate_shapes,
};

/// Maximum items rendered in the Overview panels (matches `design/mockup/index.html`).
pub const MAX_FLOW_PROCESSES: usize = 4;
pub const MAX_FLOW_DESTINATIONS: usize = 8;
pub const MAX_ALERT_BEAMS: usize = 7;
pub const MAX_RIBBON_STRANDS: usize = 10;

/// Grid rectangles for the 3 glass panels inside the Overview tab.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OverviewPanels {
    pub flow_panel: Rect,
    pub beams_panel: Rect,
    pub events_panel: Rect,
}

/// Compact hover fingerprint so the window only repaints when hover state actually changes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OverviewHoverSig {
    pub flow: Option<FlowHover>,
    pub beam: Option<u64>,
    pub strand: Option<(String, u32)>,
    pub events_sec: Option<usize>,
}

/// Combined output of [`layout_overview_tab`].
#[derive(Debug, Clone)]
pub struct OverviewRenderResult {
    pub shapes: Vec<Shape>,
    pub panels: OverviewPanels,
    pub hover_sig: OverviewHoverSig,
    pub beams_layout: BeamsLayout,
    pub beams_canvas_origin: Point,
}

/// Compute the 3 Overview glass panel rectangles from the frame's `content_rect`.
///
/// Mirrors CSS:
/// `grid-template-columns: 820px 1fr; grid-template-rows: 1fr 210px; gap: 14px;`
/// At 1440×900 (`content_rect.w ≈ 1396`), `left_w ≈ 820` (~59.3%) and `right_w ≈ 562`.
pub fn overview_panels(content: Rect) -> OverviewPanels {
    let gap = 14.0;
    let left_ratio = 820.0 / (1440.0 - 44.0 - gap);
    let left_w = ((content.w - gap) * left_ratio)
        .clamp(220.0, (content.w - gap - 200.0).max(220.0));
    let right_x = content.x + left_w + gap;
    let right_w = (content.x + content.w - right_x).max(160.0);

    let events_h = 210.0_f32.min((content.h - gap) * 0.34).max(120.0);
    let flow_h = (content.h - gap - events_h).max(120.0);

    OverviewPanels {
        flow_panel: Rect::new(content.x, content.y, left_w, flow_h),
        beams_panel: Rect::new(right_x, content.y, right_w, content.h),
        events_panel: Rect::new(content.x, content.y + flow_h + gap, left_w, events_h),
    }
}

/// Convert a [`SnapshotDto`] into [`StatusBarData`] for the bottom frame bar.
pub fn snapshot_to_status(snap: &SnapshotDto, disconnected: bool) -> StatusBarData {
    let lost_from_window: u32 = snap.event_rates.lost_per_sec.iter().copied().sum();
    let events_lost_60s = if lost_from_window > 0 {
        lost_from_window
    } else {
        snap.events_lost
    };
    let active_connections = snap.connections.iter().filter(|c| !c.closed).count();
    let core_ram_mb = if snap.core_ram_bytes > 0 {
        Some(snap.core_ram_bytes as f64 / (1024.0 * 1024.0))
    } else {
        None
    };

    StatusBarData {
        events_lost_60s,
        wfp_active: snap.wfp_active,
        core_ram_mb,
        active_connections,
        paused: snap.paused,
        disconnected,
    }
}

/// Convert a [`SnapshotDto`] into Overview left-panel [`FlowData`] (English).
pub fn snapshot_to_flow(snap: &SnapshotDto) -> FlowData {
    snapshot_to_flow_lang(snap, LanguageSetting::En)
}

/// Convert a [`SnapshotDto`] into Overview left-panel [`FlowData`] in `lang`.
///
/// Selects up to 4 top processes (prioritizing Suspicious, then Unusual, then highest
/// connection count) and up to 8 destinations connected to them (prioritizing SUS/UNUSUAL,
/// then highest connection count).
pub fn snapshot_to_flow_lang(snap: &SnapshotDto, lang: LanguageSetting) -> FlowData {
    if snap.connections.is_empty() {
        return FlowData::default();
    }

    struct ProcAcc {
        display_name: String,
        pids: BTreeSet<u32>,
        services: BTreeSet<String>,
        signer: String,
        sample_path: Option<String>,
        sus: u32,
        unusual: u32,
        normal: u32,
    }

    let mut proc_map: HashMap<String, ProcAcc> = HashMap::new();
    for c in &snap.connections {
        // Skip pure loopback noise unless nothing else exists? Keep all non-local first,
        // fallback handled naturally by sorting. Actually skip Local from flow diagram so
        // real external/LAN flows shine like the mockup.
        if c.verdict == Verdict::Local {
            continue;
        }
        let key = c.process_name.to_ascii_lowercase();
        let entry = proc_map.entry(key).or_insert_with(|| ProcAcc {
            display_name: c.process_name.clone(),
            pids: BTreeSet::new(),
            services: BTreeSet::new(),
            signer: c.signer.clone(),
            sample_path: c.process_path.clone(),
            sus: 0,
            unusual: 0,
            normal: 0,
        });
        entry.pids.insert(c.key.pid);
        if let Some(svc) = &c.service_name {
            if !svc.is_empty() {
                entry.services.insert(svc.clone());
            }
        }
        if entry.signer.is_empty() && !c.signer.is_empty() {
            entry.signer = c.signer.clone();
        }
        match c.verdict {
            Verdict::Suspicious => entry.sus += 1,
            Verdict::Unusual => entry.unusual += 1,
            Verdict::App | Verdict::WindowsCommon | Verdict::Local => entry.normal += 1,
        }
    }

    // If only loopback connections existed, fall back to including them so the panel isn't blank.
    if proc_map.is_empty() {
        for c in &snap.connections {
            let key = c.process_name.to_ascii_lowercase();
            let entry = proc_map.entry(key).or_insert_with(|| ProcAcc {
                display_name: c.process_name.clone(),
                pids: BTreeSet::new(),
                services: BTreeSet::new(),
                signer: c.signer.clone(),
                sample_path: c.process_path.clone(),
                sus: 0,
                unusual: 0,
                normal: 0,
            });
            entry.pids.insert(c.key.pid);
            entry.normal += 1;
        }
    }

    let mut ranked: Vec<(String, ProcAcc)> = proc_map.into_iter().collect();
    ranked.sort_by(|a, b| {
        let a_total = a.1.sus + a.1.unusual + a.1.normal;
        let b_total = b.1.sus + b.1.unusual + b.1.normal;
        b.1.sus
            .cmp(&a.1.sus)
            .then_with(|| b.1.unusual.cmp(&a.1.unusual))
            .then_with(|| b_total.cmp(&a_total))
            .then_with(|| a.0.cmp(&b.0))
    });
    ranked.truncate(MAX_FLOW_PROCESSES);

    let mut proc_index: HashMap<String, usize> = HashMap::new();
    let mut processes = Vec::with_capacity(ranked.len());
    for (idx, (key, acc)) in ranked.into_iter().enumerate() {
        proc_index.insert(key, idx);

        let pid_label = if acc.pids.len() > 1 {
            tf1(lang, StrKey::FlowInstances, acc.pids.len())
        } else {
            let pid = acc.pids.iter().next().copied().unwrap_or(0);
            format!("PID {pid}")
        };
        let subtitle =
            format_proc_subtitle(&acc.signer, acc.sample_path.as_deref(), acc.services.len(), lang);

        processes.push(FlowProcess::from_counts_lang(
            (idx + 1) as u64,
            acc.display_name,
            pid_label,
            subtitle,
            acc.sus,
            acc.unusual,
            acc.normal,
            lang,
        ));
    }

    // Aggregate destinations connected to the selected top processes.
    struct DestAcc {
        label: String,
        proto: String,
        port: u16,
        direction: Direction,
        service: Option<String>,
        severity: FlowSeverity,
        count: u32,
        from_procs: Vec<usize>,
    }

    let mut dest_map: HashMap<(String, String, u16), DestAcc> = HashMap::new();
    for c in &snap.connections {
        let pkey = c.process_name.to_ascii_lowercase();
        let Some(&p_idx) = proc_index.get(&pkey) else {
            continue;
        };
        let host = c
            .domain
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| c.key.remote_addr.to_string());
        let proto = c.key.proto.to_string();
        let port = c.key.remote_port;
        let sev = match c.verdict {
            Verdict::Suspicious => FlowSeverity::Sus,
            Verdict::Unusual => FlowSeverity::Unusual,
            _ => FlowSeverity::Normal,
        };

        let entry = dest_map
            .entry((host.to_ascii_lowercase(), proto.clone(), port))
            .or_insert_with(|| DestAcc {
                label: host,
                proto,
                port,
                direction: c.direction,
                service: c.service_name.clone(),
                severity: sev,
                count: 0,
                from_procs: Vec::new(),
            });
        entry.count += 1;
        if severity_rank(sev) > severity_rank(entry.severity) {
            entry.severity = sev;
            entry.direction = c.direction;
        }
        if entry.service.is_none() && c.service_name.is_some() {
            entry.service = c.service_name.clone();
        }
        if !entry.from_procs.contains(&p_idx) {
            entry.from_procs.push(p_idx);
        }
    }

    let mut dest_list: Vec<DestAcc> = dest_map.into_values().collect();
    dest_list.sort_by(|a, b| {
        severity_rank(b.severity)
            .cmp(&severity_rank(a.severity))
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.label.cmp(&b.label))
    });
    dest_list.truncate(MAX_FLOW_DESTINATIONS);

    let destinations = dest_list
        .into_iter()
        .enumerate()
        .map(|(j, d)| {
            let dir_str = match d.direction {
                Direction::Inbound => Some(t(lang, StrKey::DirInShort)),
                Direction::Outbound => Some(t(lang, StrKey::DirOutShort)),
                _ => None,
            };
            let port_part = if d.port > 0 {
                format!("{} {}", d.proto, d.port)
            } else {
                d.proto
            };
            let subtitle = if d.severity != FlowSeverity::Normal {
                match dir_str {
                    Some(dir) => format!("{port_part} · {dir}"),
                    None => port_part,
                }
            } else if let Some(svc) = d.service.filter(|s| !s.is_empty()) {
                format!("{port_part} · {svc}")
            } else {
                port_part
            };
            let badge = match d.severity {
                FlowSeverity::Sus => "SUS".to_string(),
                FlowSeverity::Unusual => "UNUSUAL".to_string(),
                FlowSeverity::Normal => d.count.to_string(),
            };
            FlowDestination {
                id: 100 + j as u64,
                label: d.label,
                subtitle,
                badge,
                severity: d.severity,
                from_processes: d.from_procs,
            }
        })
        .collect();

    FlowData {
        processes,
        destinations,
    }
}

/// Convert a [`SnapshotDto`] into Overview right-panel [`BeamsData`] (English).
pub fn snapshot_to_beams(snap: &SnapshotDto) -> BeamsData {
    snapshot_to_beams_lang(snap, LanguageSetting::En)
}

/// Convert a [`SnapshotDto`] into Overview right-panel [`BeamsData`] in `lang`.
///
/// - Top ribbon: up to 10 process byte-history strands from `snap.process_bytes`.
/// - Alert beams: connections with `Suspicious`, `Unusual`, or `is_new_destination`, grouped
///   by `(process, service, dest, port, verdict)` so bursts combine into `conns`, capped at 7.
pub fn snapshot_to_beams_lang(snap: &SnapshotDto, lang: LanguageSetting) -> BeamsData {
    let latest_unix_ms = snap
        .connections
        .iter()
        .map(|c| c.first_seen_unix_ms)
        .max()
        .unwrap_or(0);
    snapshot_to_beams_at(snap, lang, latest_unix_ms)
}

/// Same, with alert ages measured from `now_unix_ms`. The live UI passes the wall clock: ages
/// relative to the newest connection made every beam hop when a connection opened.
pub fn snapshot_to_beams_at(
    snap: &SnapshotDto,
    lang: LanguageSetting,
    now_unix_ms: u64,
) -> BeamsData {
    // 1. Collect alert connections (SUS, UNUSUAL, or new destination).

    #[derive(Hash, PartialEq, Eq)]
    // One beam per process + service + verdict (not per destination): an app talking to 7 IPs
    // used to draw 7 identical needles side by side, which looked like a comb. Destinations are
    // counted instead and shown in the label and hover card.
    struct BeamGroupKey {
        proc_lower: String,
        service: String,
        verdict_code: u8,
    }

    struct BeamGroupAcc<'a> {
        rep: &'a ConnectionDto,
        verdict: BeamVerdict,
        conns: u32,
        max_risk: u8,
        total_sent: u64,
        total_recv: u64,
        latest_unix_ms: u64,
        dest: String,
        dests: BTreeSet<String>,
    }

    let mut groups: HashMap<BeamGroupKey, BeamGroupAcc<'_>> = HashMap::new();
    for c in &snap.connections {
        let bv = match c.verdict {
            Verdict::Suspicious => BeamVerdict::Sus,
            Verdict::Unusual => BeamVerdict::Unusual,
            _ if c.is_new_destination => BeamVerdict::New,
            _ => continue,
        };
        let dest = c
            .domain
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| c.key.remote_addr.to_string());
        let key = BeamGroupKey {
            proc_lower: c.process_name.to_ascii_lowercase(),
            service: c.service_name.clone().unwrap_or_default(),
            verdict_code: match bv {
                BeamVerdict::Sus => 2,
                BeamVerdict::Unusual => 1,
                BeamVerdict::New => 0,
            },
        };
        let entry = groups.entry(key).or_insert_with(|| BeamGroupAcc {
            rep: c,
            verdict: bv,
            conns: 0,
            max_risk: c.score,
            total_sent: 0,
            total_recv: 0,
            latest_unix_ms: c.first_seen_unix_ms,
            dest: dest.clone(),
            dests: BTreeSet::new(),
        });
        entry.dests.insert(dest.to_ascii_lowercase());
        entry.conns += 1;
        entry.max_risk = entry.max_risk.max(c.score);
        entry.total_sent = entry.total_sent.saturating_add(c.bytes_sent);
        entry.total_recv = entry.total_recv.saturating_add(c.bytes_recv);
        if c.first_seen_unix_ms > entry.latest_unix_ms {
            entry.latest_unix_ms = c.first_seen_unix_ms;
            entry.rep = c;
            entry.dest = dest;
        }
    }

    // Prioritize highest severity & risk score, cap at MAX_ALERT_BEAMS (7), then sort left→right by time.
    let mut group_vec: Vec<BeamGroupAcc<'_>> = groups.into_values().collect();
    group_vec.sort_by(|a, b| {
        beam_verdict_rank(b.verdict)
            .cmp(&beam_verdict_rank(a.verdict))
            .then_with(|| b.max_risk.cmp(&a.max_risk))
            .then_with(|| b.conns.cmp(&a.conns))
            .then_with(|| b.latest_unix_ms.cmp(&a.latest_unix_ms))
    });
    group_vec.truncate(MAX_ALERT_BEAMS);
    group_vec.sort_by_key(|g| g.latest_unix_ms);

    let mut alerting_procs: BTreeSet<String> = BTreeSet::new();
    let mut alerts = Vec::with_capacity(group_vec.len());

    // Spread alerts across the 60-minute axis using their timestamps relative to `now_unix_ms`.
    // When multiple alerts fall in the exact same minute (e.g. fresh startup), nudge slightly
    // so beams remain visually distinct instead of stacking on a single pixel column.
    let mut used_minutes: Vec<f32> = Vec::with_capacity(group_vec.len());
    for g in group_vec {
        alerting_procs.insert(g.rep.process_name.to_ascii_lowercase());
        let age_ms = now_unix_ms.saturating_sub(g.latest_unix_ms);
        let age_min = (age_ms as f64 / 60_000.0) as f32;
        // Real time position. Beams that land on top of each other get only a small nudge
        // (1.5 min) so they stay readable without faking a time spread.
        let mut minute = (60.0 - age_min).clamp(1.0, 59.0);
        while used_minutes.iter().any(|&m| (m - minute).abs() < 1.4) && minute > 1.5 {
            minute -= 1.5;
        }
        used_minutes.push(minute);

        let process_label = match &g.rep.service_name {
            Some(svc) if !svc.is_empty() => format!("{} · {}", g.rep.process_name, svc),
            _ => g.rep.process_name.clone(),
        };
        let inbound = g.rep.direction == Direction::Inbound;
        let details = build_beam_details(g.rep, g.verdict, g.conns, g.total_sent, g.total_recv, lang);

        // Stable FNV-1a hash from process + dest + port so fibre wobble never jitters across snapshots.
        let id = stable_beam_id(&process_label, beam_verdict_tag(g.verdict), 0);

        alerts.push(AlertBeam {
            id,
            minute,
            verdict: g.verdict,
            process: process_label,
            conns: g.conns,
            risk: g.max_risk.min(100),
            dest: if g.dests.len() > 1 {
                format!("{} +{}", g.dest, g.dests.len() - 1)
            } else {
                g.dest
            },
            port: g.rep.key.remote_port,
            time_label: format_clock_time(g.latest_unix_ms),
            inbound,
            details,
        });
    }

    // 2. Build process ribbon strands from `snap.process_bytes` (preserving original casing where known).
    let mut case_lookup: HashMap<String, String> = HashMap::new();
    for c in &snap.connections {
        case_lookup
            .entry(c.process_name.to_ascii_lowercase())
            .or_insert_with(|| c.process_name.clone());
    }

    let mut strand_entries: Vec<(String, u64, bool, Vec<f32>)> = snap
        .process_bytes
        .iter()
        .map(|(k, pb)| {
            let lower = k.to_ascii_lowercase();
            let display = case_lookup.get(&lower).cloned().unwrap_or_else(|| k.clone());
            let total = pb.total_sent.saturating_add(pb.total_recv);
            let has_alert = alerting_procs.contains(&lower);
            let bytes_per_min: Vec<f32> = pb
                .minutes
                .iter()
                .map(|&(s, r)| s.saturating_add(r) as f32)
                .collect();
            (display, total, has_alert, bytes_per_min)
        })
        .collect();

    // Prioritize alerting processes + highest total traffic, cap at MAX_RIBBON_STRANDS.
    strand_entries.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.0.cmp(&b.0))
    });
    strand_entries.truncate(MAX_RIBBON_STRANDS);

    let strands = strand_entries
        .into_iter()
        .map(|(process, _, has_alert, bytes_per_min)| ProcessStrand {
            process,
            bytes_per_min,
            has_alert,
        })
        .collect();

    let clock = if snap.process_bytes_secs > 0.0 {
        RibbonClock {
            now_min: snap.process_bytes_secs / 60.0,
            last_min: (snap.process_bytes_secs / 60.0).floor(),
        }
    } else {
        RibbonClock::default()
    };
    BeamsData {
        strands,
        alerts,
        clock,
        scale_max: None,
    }
}

/// Convert a [`SnapshotDto`] into Overview bottom-panel [`EventsData`] (English).
pub fn snapshot_to_events(snap: &SnapshotDto) -> EventsData {
    snapshot_to_events_lang(snap, LanguageSetting::En)
}

/// Convert a [`SnapshotDto`] into Overview bottom-panel [`EventsData`] in `lang`.
pub fn snapshot_to_events_lang(snap: &SnapshotDto, lang: LanguageSetting) -> EventsData {
    let mut marks = Vec::new();

    // 1. Mark peak events-lost second if any ETW events were dropped in the 60s window.
    if let Some((sec, lost)) = snap
        .event_rates
        .lost_per_sec
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, n)| n > 0)
        .max_by_key(|&(_, n)| n)
    {
        marks.push(ChartMark {
            sec_index: sec,
            label: tf1(lang, StrKey::ChartEventsLostCount, lost),
            color: Color::rgb8(255, 77, 61),
        });
    }

    // 2. Mark up to 2 notable burst peaks (>= 20/s total across kinds) that don't collide with lost mark.
    let mut totals_by_sec = [0.0_f32; 60];
    for rows in snap.event_rates.by_kind.values() {
        for (i, row) in rows.iter().take(60).enumerate() {
            totals_by_sec[i] += row.avg_per_sec as f32;
        }
    }

    // Find top two separated peaks.
    let mut peak_secs: Vec<(usize, f32)> = Vec::new();
    for (sec, &val) in totals_by_sec.iter().enumerate() {
        if val < 25.0 {
            continue;
        }
        let left = sec.checked_sub(1).map(|i| totals_by_sec[i]).unwrap_or(0.0);
        let right = totals_by_sec.get(sec + 1).copied().unwrap_or(0.0);
        if val >= left && val >= right {
            peak_secs.push((sec, val));
        }
    }
    peak_secs.sort_by(|a, b| b.1.total_cmp(&a.1));

    // Label bursts with top alerting/active process if available.
    let burst_labels = burst_process_labels(snap, lang);
    let mut label_idx = 0usize;
    for (sec, val) in peak_secs {
        if marks.len() >= 3 {
            break;
        }
        if marks
            .iter()
            .any(|m| (m.sec_index as isize - sec as isize).abs() < 8)
        {
            continue;
        }
        let (label, color) = if let Some((lbl, col)) = burst_labels.get(label_idx) {
            label_idx += 1;
            (lbl.clone(), *col)
        } else {
            (
                tf1(lang, StrKey::ChartBurstRate, val.round() as u32),
                Color::rgb8(127, 211, 255),
            )
        };
        marks.push(ChartMark {
            sec_index: sec,
            label,
            color,
        });
    }

    marks.sort_by_key(|m| m.sec_index);
    EventsData::from_snapshot_lang(&snap.event_rates, marks, lang)
}

/// Lay out the full Overview tab (3 frosted glass panels + Flow + Beams + Events + hover overlays).
#[allow(clippy::too_many_arguments)]
pub fn layout_overview_tab(
    flow_data: &FlowData,
    beams_data: &BeamsData,
    events_data: &EventsData,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    hover: Option<Point>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> OverviewRenderResult {
    layout_overview_tab_with_selection(
        flow_data,
        beams_data,
        events_data,
        content_rect,
        eye_rect,
        window_size,
        hover,
        None,
        dark_theme,
        effects,
        lang,
    )
}

/// Same as [`layout_overview_tab`] with an optional pinned/selected beam ID whose label stays visible.
#[allow(clippy::too_many_arguments)]
pub fn layout_overview_tab_with_selection(
    flow_data: &FlowData,
    beams_data: &BeamsData,
    events_data: &EventsData,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    hover: Option<Point>,
    selected_beam: Option<u64>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
) -> OverviewRenderResult {
    layout_overview_tab_animated(
        flow_data,
        beams_data,
        events_data,
        content_rect,
        eye_rect,
        window_size,
        hover,
        selected_beam,
        dark_theme,
        effects,
        lang,
        EventsAnimParams::default(),
        1.0,
    )
}

/// Full animated Overview layout supporting smooth scrolling Events/s (`events_anim`) and
/// eased fade + slight slide-up on the floating alert hover card (`beam_card_appear`).
#[allow(clippy::too_many_arguments)]
pub fn layout_overview_tab_animated(
    flow_data: &FlowData,
    beams_data: &BeamsData,
    events_data: &EventsData,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    hover: Option<Point>,
    selected_beam: Option<u64>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    events_anim: EventsAnimParams,
    beam_card_appear: f32,
) -> OverviewRenderResult {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        let zero = Rect::new(0.0, 0.0, 0.0, 0.0);
        return OverviewRenderResult {
            shapes: Vec::new(),
            panels: OverviewPanels {
                flow_panel: zero,
                beams_panel: zero,
                events_panel: zero,
            },
            hover_sig: OverviewHoverSig::default(),
            beams_layout: BeamsLayout {
                shapes: Vec::new(),
                overlay: Vec::new(),
                ruler_top_y: 0.0,
                ruler_bottom_y: 0.0,
                beam_hits: Vec::new(),
                hovered_beam: None,
                hover_card: None,
                hovered_strand: None,
                highlighted_strand_idx: None,
            },
            beams_canvas_origin: Point::new(0.0, 0.0),
        };
    }
    let panels = overview_panels(content_rect);
    let c = frame_colors(dark_theme);
    let mut shapes = Vec::with_capacity(512);

    // ------------------------------------------------------------------------
    // 1. Top-left panel: Processes -> Destinations flow
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        panels.flow_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    let flow_hover = hover.and_then(|p| local_point(p, panels.flow_panel));
    let mut flow_layout = layout_flow_with_options(
        flow_data,
        (panels.flow_panel.w, panels.flow_panel.h),
        flow_hover,
        effects,
        lang,
    );
    if !dark_theme {
        remap_shapes_for_light_theme(&mut flow_layout.shapes);
    }
    translate_shapes(&mut flow_layout.shapes, panels.flow_panel.x, panels.flow_panel.y);
    shapes.extend(flow_layout.shapes);

    // ------------------------------------------------------------------------
    // 2. Right full-height panel: Connection activity · 60 min (Beams)
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        panels.beams_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    shapes.push(Shape::Text {
        pos: Point::new(panels.beams_panel.x + 18.0, panels.beams_panel.y + 24.0),
        text: t(lang, StrKey::OverviewConnActivity60m).to_string(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });

    let (beams_layout, beams_origin) = layout_beams_panel(
        beams_data,
        panels.beams_panel,
        hover,
        selected_beam,
        dark_theme,
        effects,
        lang,
        beam_card_appear,
        true,
    );
    shapes.extend_from_slice(&beams_layout.shapes);
    shapes.extend_from_slice(&beams_layout.overlay);

    // ------------------------------------------------------------------------
    // 3. Bottom-left panel: Events per second
    // ------------------------------------------------------------------------
    push_glass_panel(
        &mut shapes,
        panels.events_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    shapes.push(Shape::Text {
        pos: Point::new(panels.events_panel.x + 18.0, panels.events_panel.y + 24.0),
        text: t(lang, StrKey::OverviewEventsPerSec).to_string(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });

    let events_inner = Rect::new(
        panels.events_panel.x + 8.0,
        panels.events_panel.y + 28.0,
        (panels.events_panel.w - 16.0).max(40.0),
        (panels.events_panel.h - 32.0).max(40.0),
    );
    let events_hover = hover.and_then(|p| local_point(p, events_inner));
    let mut events_layout = layout_events_animated(
        events_data,
        (events_inner.w, events_inner.h),
        events_hover,
        effects,
        lang,
        events_anim,
    );
    if let Some(info) = &events_layout.hovered {
        push_events_tooltip(&mut events_layout.shapes, info, (events_inner.w, events_inner.h), lang);
    }
    if !dark_theme {
        remap_shapes_for_light_theme(&mut events_layout.shapes);
    }
    translate_shapes(&mut events_layout.shapes, events_inner.x, events_inner.y);
    shapes.extend(events_layout.shapes);

    let hover_sig = OverviewHoverSig {
        flow: flow_layout.hovered,
        beam: beams_layout.hovered_beam,
        strand: beams_layout
            .hovered_strand
            .as_ref()
            .map(|s| (s.process.clone(), s.minutes_ago)),
        events_sec: events_layout.hovered.as_ref().map(|e| e.sec_index),
    };

    OverviewRenderResult {
        shapes,
        panels,
        hover_sig,
        beams_layout,
        beams_canvas_origin: beams_origin,
    }
}

/// Geometry + lightweight overlay for the GPU-cached Events/s scrolling strip in Overview.
#[derive(Debug, Clone)]
pub struct OverviewEventsStrip {
    pub strip_layout: Option<EventsStripLayout>,
    pub overlay_shapes: Vec<Shape>,
    pub events_inner: Rect,
}

/// Split Overview layout for cached-base + cached-Events-strip ambient rendering (U2b).
#[allow(clippy::too_many_arguments)]
pub fn layout_overview_split(
    flow_data: &FlowData,
    beams_data: &BeamsData,
    events_data: &EventsData,
    content_rect: Rect,
    eye_rect: Rect,
    window_size: (f32, f32),
    hover: Option<Point>,
    selected_beam: Option<u64>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    events_anim: EventsAnimParams,
    legend_override: Option<&[u64]>,
    beam_card_appear: f32,
) -> (OverviewRenderResult, OverviewEventsStrip) {
    let panels = overview_panels(content_rect);
    let c = frame_colors(dark_theme);
    let mut static_shapes = Vec::with_capacity(420);

    // 1. Flow panel (static between snapshots/hovers).
    push_glass_panel(
        &mut static_shapes,
        panels.flow_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    let flow_hover = hover.and_then(|p| local_point(p, panels.flow_panel));
    let mut flow_layout = layout_flow_with_options(
        flow_data,
        (panels.flow_panel.w, panels.flow_panel.h),
        flow_hover,
        effects,
        lang,
    );
    if !dark_theme {
        remap_shapes_for_light_theme(&mut flow_layout.shapes);
    }
    translate_shapes(&mut flow_layout.shapes, panels.flow_panel.x, panels.flow_panel.y);
    static_shapes.extend(flow_layout.shapes);

    // 2. Beams panel (static base between snapshots/hovers).
    push_glass_panel(
        &mut static_shapes,
        panels.beams_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    static_shapes.push(Shape::Text {
        pos: Point::new(panels.beams_panel.x + 18.0, panels.beams_panel.y + 24.0),
        text: t(lang, StrKey::OverviewConnActivity60m).to_string(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });
    let (mut beams_layout, beams_origin) = layout_beams_panel(
        beams_data,
        panels.beams_panel,
        hover,
        selected_beam,
        dark_theme,
        effects,
        lang,
        beam_card_appear,
        true,
    );
    static_shapes.append(&mut beams_layout.shapes);

    // 3. Events panel: glass + title + axes go in static_shapes; moving curves in GPU strip;
    //    lightweight marks/legend/lost/hover in overlay_shapes.
    push_glass_panel(
        &mut static_shapes,
        panels.events_panel,
        14.0,
        eye_rect,
        window_size,
        dark_theme,
        effects,
    );
    static_shapes.push(Shape::Text {
        pos: Point::new(panels.events_panel.x + 18.0, panels.events_panel.y + 24.0),
        text: t(lang, StrKey::OverviewEventsPerSec).to_string(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });

    let events_inner = Rect::new(
        panels.events_panel.x + 8.0,
        panels.events_panel.y + 28.0,
        (panels.events_panel.w - 16.0).max(40.0),
        (panels.events_panel.h - 32.0).max(40.0),
    );
    let events_hover = hover.and_then(|p| local_point(p, events_inner));
    let (mut ev_static, strip_local, _, mut ev_overlay, ev_hovered) = layout_events_strip_parts(
        events_data,
        (events_inner.w, events_inner.h),
        events_hover,
        effects,
        lang,
        events_anim,
        legend_override,
        false,
    );
    if !dark_theme {
        remap_shapes_for_light_theme(&mut ev_static);
    }
    translate_shapes(&mut ev_static, events_inner.x, events_inner.y);
    static_shapes.extend(ev_static);

    if let Some(info) = &ev_hovered {
        push_events_tooltip(&mut ev_overlay, info, (events_inner.w, events_inner.h), lang);
    }
    if !dark_theme {
        remap_shapes_for_light_theme(&mut ev_overlay);
    }
    translate_shapes(&mut ev_overlay, events_inner.x, events_inner.y);
    ev_overlay.append(&mut beams_layout.overlay);

    let strip_layout = strip_local.map(|sl| EventsStripLayout {
        clip_rect: Rect::new(
            sl.clip_rect.x + events_inner.x,
            sl.clip_rect.y + events_inner.y,
            sl.clip_rect.w,
            sl.clip_rect.h,
        ),
        strip_size: sl.strip_size,
        draw_origin: Point::new(
            sl.draw_origin.x + events_inner.x,
            sl.draw_origin.y + events_inner.y,
        ),
    });

    let hover_sig = OverviewHoverSig {
        flow: flow_layout.hovered,
        beam: beams_layout.hovered_beam,
        strand: beams_layout
            .hovered_strand
            .as_ref()
            .map(|s| (s.process.clone(), s.minutes_ago)),
        events_sec: ev_hovered.as_ref().map(|e| e.sec_index),
    };

    (
        OverviewRenderResult {
            shapes: static_shapes,
            panels,
            hover_sig,
            beams_layout,
            beams_canvas_origin: beams_origin,
        },
        OverviewEventsStrip {
            strip_layout,
            overlay_shapes: ev_overlay,
            events_inner,
        },
    )
}

/// Lay out the beams panel content in window coordinates. The heavy fibres go to `shapes`
/// (skipped when `with_base` is false); ribbon, labels, card and tooltip go to `overlay`.
#[allow(clippy::too_many_arguments)]
fn layout_beams_panel(
    data: &BeamsData,
    panel: Rect,
    hover: Option<Point>,
    selected_beam: Option<u64>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    beam_card_appear: f32,
    with_base: bool,
) -> (BeamsLayout, Point) {
    let origin = Point::new(panel.x + 14.0, panel.y + 36.0);
    let size = ((panel.w - 28.0).max(40.0), (panel.h - 46.0).max(40.0));
    let inner = Rect::new(origin.x, origin.y, size.0, size.1);
    let local_hover = hover.and_then(|p| local_point(p, inner));
    let mut layout =
        layout_beams_split(data, size, local_hover, selected_beam, effects, lang, with_base);
    if let Some(card) = &layout.hover_card {
        let mut card_shapes = layout_beam_hover_card_lang(card, lang);
        let t_card = beam_card_appear.clamp(0.0, 1.0);
        if t_card < 0.999 {
            let slide = (1.0 - t_card) * 6.0;
            translate_shapes(&mut card_shapes, 0.0, slide);
            multiply_shapes_alpha(&mut card_shapes, t_card);
        }
        layout.overlay.extend(card_shapes);
    }
    if let Some(strand) = &layout.hovered_strand {
        push_strand_tooltip(&mut layout.overlay, strand, size);
    }
    for shapes in [&mut layout.shapes, &mut layout.overlay] {
        if !dark_theme {
            remap_shapes_for_light_theme(shapes);
        }
        translate_shapes(shapes, origin.x, origin.y);
    }
    (layout, origin)
}

/// Fast path for ambient Overview frames when the static base bitmap is already cached:
/// computes ONLY the GPU strip geometry and lightweight non-Bezier overlay (lost bands, marks,
/// legend, hover tooltip), plus the moving ribbon of the beams panel.
#[allow(clippy::too_many_arguments)]
pub fn layout_overview_events_overlay_only(
    beams_data: &BeamsData,
    events_data: &EventsData,
    content_rect: Rect,
    hover: Option<Point>,
    selected_beam: Option<u64>,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    events_anim: EventsAnimParams,
    legend_override: Option<&[u64]>,
    beam_card_appear: f32,
) -> OverviewEventsStrip {
    if !content_rect.is_finite() || content_rect.w < 1.0 || content_rect.h < 1.0 {
        return OverviewEventsStrip {
            strip_layout: None,
            overlay_shapes: Vec::new(),
            events_inner: Rect::new(0.0, 0.0, 0.0, 0.0),
        };
    }
    let panels = overview_panels(content_rect);
    let events_inner = Rect::new(
        panels.events_panel.x + 8.0,
        panels.events_panel.y + 28.0,
        (panels.events_panel.w - 16.0).max(40.0),
        (panels.events_panel.h - 32.0).max(40.0),
    );
    let events_hover = hover.and_then(|p| local_point(p, events_inner));
    let (_, strip_local, _, mut ev_overlay, ev_hovered) = layout_events_strip_parts(
        events_data,
        (events_inner.w, events_inner.h),
        events_hover,
        effects,
        lang,
        events_anim,
        legend_override,
        false,
    );
    if let Some(info) = &ev_hovered {
        push_events_tooltip(&mut ev_overlay, info, (events_inner.w, events_inner.h), lang);
    }
    if !dark_theme {
        remap_shapes_for_light_theme(&mut ev_overlay);
    }
    translate_shapes(&mut ev_overlay, events_inner.x, events_inner.y);
    let (mut beams_layout, _) = layout_beams_panel(
        beams_data,
        panels.beams_panel,
        hover,
        selected_beam,
        dark_theme,
        effects,
        lang,
        beam_card_appear,
        false,
    );
    ev_overlay.append(&mut beams_layout.overlay);

    let strip_layout = strip_local.map(|sl| EventsStripLayout {
        clip_rect: Rect::new(
            sl.clip_rect.x + events_inner.x,
            sl.clip_rect.y + events_inner.y,
            sl.clip_rect.w,
            sl.clip_rect.h,
        ),
        strip_size: sl.strip_size,
        draw_origin: Point::new(
            sl.draw_origin.x + events_inner.x,
            sl.draw_origin.y + events_inner.y,
        ),
    });

    OverviewEventsStrip {
        strip_layout,
        overlay_shapes: ev_overlay,
        events_inner,
    }
}

/// Build the Events/s curve strip shapes in local strip coordinates (called ONLY on strip cache
/// miss, i.e., once per 1-second snapshot).
pub fn build_overview_events_strip_shapes(
    events_data: &EventsData,
    events_inner: Rect,
    dark_theme: bool,
    effects: EffectsMode,
    lang: LanguageSetting,
    events_anim: EventsAnimParams,
) -> Vec<Shape> {
    let (_, _, mut strip_shapes, _, _) = layout_events_strip_parts(
        events_data,
        (events_inner.w, events_inner.h),
        None,
        effects,
        lang,
        events_anim,
        None,
        true,
    );
    if !dark_theme {
        remap_shapes_for_light_theme(&mut strip_shapes);
    }
    strip_shapes
}

// ============================================================================
// Helpers
// ============================================================================

fn local_point(p: Point, r: Rect) -> Option<Point> {
    if r.contains(p) {
        Some(Point::new(p.x - r.x, p.y - r.y))
    } else {
        None
    }
}

fn severity_rank(s: FlowSeverity) -> u8 {
    match s {
        FlowSeverity::Sus => 2,
        FlowSeverity::Unusual => 1,
        FlowSeverity::Normal => 0,
    }
}

fn beam_verdict_tag(v: BeamVerdict) -> &'static str {
    match v {
        BeamVerdict::Sus => "sus",
        BeamVerdict::Unusual => "unusual",
        BeamVerdict::New => "new",
    }
}

fn beam_verdict_rank(v: BeamVerdict) -> u8 {
    match v {
        BeamVerdict::Sus => 2,
        BeamVerdict::Unusual => 1,
        BeamVerdict::New => 0,
    }
}

fn format_proc_subtitle(
    signer: &str,
    path: Option<&str>,
    service_count: usize,
    lang: LanguageSetting,
) -> String {
    let unsigned = t(lang, StrKey::TagUnsigned);
    let base = if signer.is_empty() || signer.eq_ignore_ascii_case("unsigned") || signer == "-" {
        if let Some(p) = path {
            let lower = p.to_ascii_lowercase();
            if lower.contains("\\temp\\") || lower.contains("\\tmp\\") {
                format!("{unsigned} · %TEMP%")
            } else if lower.contains("\\appdata\\") {
                format!("{unsigned} · %APPDATA%")
            } else {
                unsigned.to_string()
            }
        } else {
            unsigned.to_string()
        }
    } else {
        signer.to_string()
    };

    if service_count > 1 {
        tf2(lang, StrKey::FlowServices, &base, service_count)
    } else {
        base
    }
}

fn build_beam_details(
    c: &ConnectionDto,
    verdict: BeamVerdict,
    conns: u32,
    total_sent: u64,
    total_recv: u64,
    lang: LanguageSetting,
) -> Vec<(String, String)> {
    let mut rows = Vec::with_capacity(3);
    if c.direction == Direction::Inbound {
        rows.push((
            t(lang, StrKey::DetailDirection).to_string(),
            t(lang, StrKey::DetailInbound).to_string(),
        ));
        if let Some(svc) = &c.service_name {
            if !svc.is_empty() {
                rows.push((t(lang, StrKey::DetailService).to_string(), svc.clone()));
            }
        }
        rows.push((t(lang, StrKey::DetailAttempts).to_string(), conns.to_string()));
        return rows;
    }

    let signer_val = if c.signer.is_empty() || c.signer == "-" {
        t(lang, StrKey::DetailNone).to_string()
    } else {
        c.signer.clone()
    };
    rows.push((t(lang, StrKey::DetailSigner).to_string(), signer_val));

    if verdict == BeamVerdict::Sus {
        if let Some(path) = &c.process_path {
            let lower = path.to_ascii_lowercase();
            let loc = if lower.contains("\\temp\\") {
                "%TEMP%".to_string()
            } else if lower.contains("\\downloads\\") {
                "Downloads".to_string()
            } else if lower.contains("\\appdata\\") {
                "%APPDATA%".to_string()
            } else {
                path.rsplit('\\').nth(1).unwrap_or(path).to_string()
            };
            rows.push((t(lang, StrKey::DetailFileLocation).to_string(), loc));
        } else {
            rows.push((t(lang, StrKey::DetailProtocol).to_string(), c.key.proto.to_string()));
        }
    } else if verdict == BeamVerdict::New {
        rows.push((
            t(lang, StrKey::DetailFirstSeen).to_string(),
            t(lang, StrKey::ChartNow).to_string(),
        ));
    } else {
        rows.push((t(lang, StrKey::DetailProtocol).to_string(), c.key.proto.to_string()));
    }

    if total_sent >= total_recv {
        rows.push((t(lang, StrKey::DetailSent).to_string(), fmt_bytes_compact(total_sent)));
    } else {
        rows.push((
            t(lang, StrKey::DetailReceived).to_string(),
            fmt_bytes_compact(total_recv),
        ));
    }
    rows
}

fn fmt_bytes_compact(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    let f = b as f64;
    if f >= MB {
        format!("{:.1} MB", f / MB)
    } else if f >= KB {
        format!("{:.1} KB", f / KB)
    } else {
        format!("{b} B")
    }
}

fn format_clock_time(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "00:00:00".to_string();
    }
    let sys = UNIX_EPOCH + Duration::from_millis(unix_ms);
    let dt: DateTime<Local> = sys.into();
    dt.format("%H:%M:%S").to_string()
}

fn stable_beam_id(proc_name: &str, dest: &str, port: u16) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in proc_name.bytes().chain(b"|".iter().copied()).chain(dest.bytes()) {
        h ^= byte as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h ^ (port as u64)
}

fn burst_process_labels(snap: &SnapshotDto, lang: LanguageSetting) -> Vec<(String, Color)> {
    // Pick up to 2 notable processes (an unusual burst process and a busy normal process).
    let mut counts: HashMap<String, (String, u32, Verdict)> = HashMap::new();
    for c in &snap.connections {
        let key = c.process_name.to_ascii_lowercase();
        let entry = counts
            .entry(key)
            .or_insert_with(|| (c.process_name.clone(), 0, c.verdict));
        entry.1 += 1;
        if c.verdict < entry.2 {
            entry.2 = c.verdict;
        }
    }
    let mut list: Vec<(String, u32, Verdict)> = counts.into_values().collect();
    list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut out = Vec::new();
    if let Some((name, cnt, _)) = list
        .iter()
        .find(|(_, _, v)| matches!(v, Verdict::Unusual | Verdict::Suspicious))
    {
        out.push((
            tf2(lang, StrKey::ChartBurstConns, name, cnt),
            Color::rgb8(255, 181, 71),
        ));
    }
    if let Some((name, _, _)) = list
        .iter()
        .find(|(n, _, v)| !matches!(v, Verdict::Suspicious | Verdict::Unusual) && !out.iter().any(|(l, _)| l.starts_with(n)))
    {
        out.push((
            tf1(lang, StrKey::ChartBurstTag, name),
            Color::rgb8(127, 211, 255),
        ));
    }
    out
}

fn push_strand_tooltip(shapes: &mut Vec<Shape>, info: &StrandHoverInfo, size: (f32, f32)) {
    let tw = 156.0;
    let th = 44.0;
    let x = (info.anchor.x + 14.0).clamp(6.0, (size.0 - tw - 6.0).max(6.0));
    let y = (info.anchor.y + 12.0).clamp(6.0, (size.1 - th - 6.0).max(6.0));

    shapes.push(Shape::RoundRect {
        x,
        y,
        w: tw,
        h: th,
        radius: 6.0,
        fill: Some(Brush::Solid(Color::rgba8(14, 20, 28, 0.92))),
        stroke: Some(Stroke::solid(Color::rgba8(160, 190, 220, 0.22), 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + 9.0, y + 17.0),
        text: info.process.clone(),
        size: 11.0,
        weight: FontWeight::SemiBold,
        color: Color::rgb8(223, 232, 241),
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + 9.0, y + 34.0),
        text: format!("{} KB/min · -{}m", info.kb_per_min, info.minutes_ago),
        size: 10.0,
        weight: FontWeight::Normal,
        color: Color::rgb8(138, 154, 171),
        align: TextAlign::Left,
    });
}

fn push_events_tooltip(
    shapes: &mut Vec<Shape>,
    info: &EventsHoverInfo,
    size: (f32, f32),
    lang: LanguageSetting,
) {
    let rows = info.values.len() + if info.lost > 0 { 1 } else { 0 };
    let tw = 166.0;
    let th = 22.0 + (rows as f32) * 14.0;
    let x = if info.cursor_x + 16.0 + tw <= size.0 - 6.0 {
        info.cursor_x + 14.0
    } else {
        (info.cursor_x - tw - 14.0).max(6.0)
    };
    let y = 10.0_f32.min((size.1 - th - 4.0).max(4.0));

    shapes.push(Shape::RoundRect {
        x,
        y,
        w: tw,
        h: th,
        radius: 6.0,
        fill: Some(Brush::Solid(Color::rgba8(14, 20, 28, 0.92))),
        stroke: Some(Stroke::solid(Color::rgba8(160, 190, 220, 0.22), 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + 8.0, y + 14.0),
        text: if info.seconds_ago == 0 {
            t(lang, StrKey::ChartNow).to_string()
        } else {
            format!("-{}s", info.seconds_ago)
        },
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: Color::rgb8(138, 154, 171),
        align: TextAlign::Left,
    });

    for (idx, (name, val)) in info.values.iter().enumerate() {
        let ry = y + 28.0 + (idx as f32) * 14.0;
        shapes.push(Shape::Text {
            pos: Point::new(x + 8.0, ry),
            text: name.clone(),
            size: 10.0,
            weight: FontWeight::Normal,
            color: Color::rgb8(169, 192, 212),
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(x + tw - 8.0, ry),
            text: format!("{}/s", val.round() as u32),
            size: 10.0,
            weight: FontWeight::SemiBold,
            color: Color::rgb8(223, 232, 241),
            align: TextAlign::Right,
        });
    }

    if info.lost > 0 {
        let ry = y + 28.0 + (info.values.len() as f32) * 14.0;
        shapes.push(Shape::Text {
            pos: Point::new(x + 8.0, ry),
            text: t(lang, StrKey::ChartEventsLost).to_string(),
            size: 10.0,
            weight: FontWeight::SemiBold,
            color: Color::rgb8(255, 77, 61),
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(x + tw - 8.0, ry),
            text: info.lost.to_string(),
            size: 10.0,
            weight: FontWeight::SemiBold,
            color: Color::rgb8(255, 77, 61),
            align: TextAlign::Right,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    use crate::model::{ConnSource, ConnectionKey, Proto};
    use crate::stats::{EventKind, EventRateTracker, ProcessByteTracker};
    use crate::ui::layout::frame::{FrameInput, Tab, layout_frame};
    use crate::ui::shapes::all_shapes_finite;

    fn mk_conn(
        proc: &str,
        pid: u32,
        remote: Ipv4Addr,
        domain: Option<&str>,
        port: u16,
        verdict: Verdict,
        score: u8,
        is_new: bool,
        unix_ms: u64,
    ) -> ConnectionDto {
        ConnectionDto {
            key: ConnectionKey {
                pid,
                proto: Proto::Tcp,
                local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
                local_port: 50000 + (pid % 1000) as u16,
                remote_addr: IpAddr::V4(remote),
                remote_port: port,
            },
            process_name: proc.to_string(),
            process_path: Some(format!(r"C:\Users\u\AppData\Local\Temp\{proc}")),
            parent_name: Some("cmd.exe".to_string()),
            service_name: None,
            signer: if verdict == Verdict::Suspicious {
                String::new()
            } else {
                "Vendor Corp".to_string()
            },
            domain: domain.map(str::to_string),
            direction: Direction::Outbound,
            source: ConnSource::Etw,
            bytes_sent: 12_000,
            bytes_recv: 4_000,
            packets_sent: 10,
            packets_recv: 8,
            first_seen_unix_ms: unix_ms,
            first_seen_ms: 100,
            last_seen_ms: 500,
            closed: false,
            is_new_destination: is_new,
            verdict,
            score,
            reasons: Vec::new(),
        }
    }

    fn sample_snapshot() -> SnapshotDto {
        let base_ms = 1_700_000_000_000u64;
        let mut connections = Vec::new();
        // 6 distinct processes (must be capped at 4 in FlowData)
        connections.push(mk_conn(
            "updater_x.exe",
            9120,
            Ipv4Addr::new(203, 0, 113, 77),
            None,
            4444,
            Verdict::Suspicious,
            87,
            true,
            base_ms - 48 * 60_000,
        ));
        connections.push(mk_conn(
            "powershell.exe",
            6604,
            Ipv4Addr::new(203, 0, 113, 15),
            Some("files.example.net"),
            443,
            Verdict::Unusual,
            48,
            false,
            base_ms - 33 * 60_000,
        ));
        // 10 destinations under firefox.exe (must cap destinations at 8)
        for i in 0..10u8 {
            connections.push(mk_conn(
                "firefox.exe",
                5120,
                Ipv4Addr::new(198, 51, 100, 10 + i),
                Some(&format!("site-{i}.example.com")),
                443,
                Verdict::App,
                0,
                i < 6, // 6 NEW destinations + 2 SUS/UNUSUAL = 8 alerts -> must cap at 7 beams
                base_ms - ((i as u64 + 1) * 3 * 60_000),
            ));
        }
        // Extra processes to test cap of 4
        for p in ["a.exe", "b.exe", "c.exe"] {
            connections.push(mk_conn(
                p,
                1000,
                Ipv4Addr::new(198, 51, 100, 200),
                Some("extra.example.org"),
                443,
                Verdict::App,
                0,
                false,
                base_ms,
            ));
        }

        let mut rate_tracker = EventRateTracker::new();
        for _ in 0..35 {
            rate_tracker.record_at(EventKind::Udp, 40_100);
        }
        rate_tracker.record_lost_at(47, 12);

        let mut byte_tracker = ProcessByteTracker::new();
        byte_tracker.record_at("updater_x.exe", 12, 12_400, 220);
        byte_tracker.record_at("firefox.exe", 30, 50_000, 300_000);

        SnapshotDto {
            connections,
            processes: Vec::new(),
            event_rates: rate_tracker.snapshot_at(59_500),
            process_bytes: byte_tracker.snapshot_at(59),
            process_bytes_secs: 0.0,
            events_processed: 500,
            events_per_sec: 42,
            events_lost: 12,
            buffers_lost: 0,
            snapshot_only_count: 0,
            wfp_active: true,
            paused: false,
            core_ram_bytes: 14_889_779, // ~14.2 MB
        }
    }

    #[test]
    fn snapshot_to_flow_prioritizes_alerts_and_caps_4_procs_8_dests() {
        let snap = sample_snapshot();
        let flow = snapshot_to_flow(&snap);

        assert_eq!(flow.processes.len(), MAX_FLOW_PROCESSES);
        assert_eq!(flow.destinations.len(), MAX_FLOW_DESTINATIONS);
        // Suspicious process must be ranked first, Unusual second.
        assert_eq!(flow.processes[0].name, "updater_x.exe");
        assert_eq!(flow.processes[1].name, "powershell.exe");
        // Suspicious & Unusual destinations must be ranked at the top with matching badges.
        assert_eq!(flow.destinations[0].badge, "SUS");
        assert_eq!(flow.destinations[1].badge, "UNUSUAL");
    }

    #[test]
    fn snapshot_to_beams_extracts_alerts_and_caps_at_7() {
        let snap = sample_snapshot();
        let beams = snapshot_to_beams(&snap);

        assert!(!beams.alerts.is_empty() && beams.alerts.len() <= MAX_ALERT_BEAMS);
        // One beam per process + verdict: never two needles for the same app and verdict.
        let mut seen = std::collections::HashSet::new();
        for a in &beams.alerts {
            assert!(seen.insert((a.process.clone(), a.verdict as u8)), "duplicate beam for {}", a.process);
        }
        assert!(beams.alerts.iter().any(|a| a.verdict == BeamVerdict::Sus && a.risk == 87));
        assert!(beams.alerts.iter().any(|a| a.verdict == BeamVerdict::Unusual && a.risk == 48));
        assert!(!beams.strands.is_empty());
    }

    #[test]
    fn snapshot_to_events_and_status_wire_core_ram_and_lost_marks() {
        let snap = sample_snapshot();
        let ev = snapshot_to_events(&snap);
        assert_eq!(ev.series.len(), EventKind::COUNT);
        assert!(ev.marks.iter().any(|m| m.label.contains("12 events lost")));

        let status = snapshot_to_status(&snap, false);
        assert_eq!(status.events_lost_60s, 12);
        assert!(status.wfp_active);
        assert_eq!(status.active_connections, snap.connections.len());
        let ram = status.core_ram_mb.expect("core_ram_mb set");
        assert!((ram - 14.2).abs() < 0.1);
    }

    #[test]
    fn overview_tab_composes_cleanly_in_dark_and_light_modes() {
        let snap = sample_snapshot();
        let flow = snapshot_to_flow(&snap);
        let beams = snapshot_to_beams(&snap);
        let events = snapshot_to_events(&snap);

        for dark in [true, false] {
            let frame = layout_frame(
                &FrameInput {
                    active_tab: Tab::Overview,
                    dark_theme: dark,
                    effects: EffectsMode::Full,
                    lang: LanguageSetting::En,
                    paused: false,
                    maximized: false,
                    status: snapshot_to_status(&snap, false),
                    hover: None,
                },
                (1440.0, 900.0),
            );
            let res = layout_overview_tab(
                &flow,
                &beams,
                &events,
                frame.content_rect,
                frame.eye_rect,
                (1440.0, 900.0),
                None,
                dark,
                EffectsMode::Full,
                LanguageSetting::En,
            );
            assert!(all_shapes_finite(&res.shapes));
            assert!(!res.shapes.is_empty());
        }
    }

    #[test]
    fn overview_simple_mode_drops_blur_additive_glow_eye_and_reduces_fibres() {
        let snap = sample_snapshot();
        let flow = snapshot_to_flow(&snap);
        let beams = snapshot_to_beams(&snap);
        let events = snapshot_to_events(&snap);

        let full_frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Overview,
                dark_theme: true,
                effects: EffectsMode::Full,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: snapshot_to_status(&snap, false),
                hover: None,
            },
            (1440.0, 900.0),
        );
        let full = layout_overview_tab(
            &flow,
            &beams,
            &events,
            full_frame.content_rect,
            full_frame.eye_rect,
            (1440.0, 900.0),
            None,
            true,
            EffectsMode::Full,
            LanguageSetting::En,
        );

        let simple_frame = layout_frame(
            &FrameInput {
                active_tab: Tab::Overview,
                dark_theme: true,
                effects: EffectsMode::Simple,
                lang: LanguageSetting::En,
                paused: false,
                maximized: false,
                status: snapshot_to_status(&snap, false),
                hover: None,
            },
            (1440.0, 900.0),
        );
        let simple = layout_overview_tab(
            &flow,
            &beams,
            &events,
            simple_frame.content_rect,
            simple_frame.eye_rect,
            (1440.0, 900.0),
            None,
            true,
            EffectsMode::Simple,
            LanguageSetting::En,
        );

        assert!(all_shapes_finite(&simple.shapes));
        assert!(!simple.shapes.iter().any(|s| matches!(
            s,
            Shape::Image { blur_sigma, .. } if *blur_sigma > 0.0
        )));
        assert!(!simple.shapes.iter().any(|s| matches!(
            s,
            Shape::Image { asset: crate::ui::shapes::ImageAsset::EyeBg, .. }
        )));
        assert!(!simple.shapes.iter().any(|s| matches!(
            s,
            Shape::Path { blend: BlendMode::Additive, .. }
                | Shape::Polyline { blend: BlendMode::Additive, .. }
                | Shape::Circle { blend: BlendMode::Additive, .. }
        )));
        assert!(!simple.shapes.iter().any(|s| matches!(
            s,
            Shape::Path { stroke: Some(Stroke { glow_halo: true, .. }), .. }
                | Shape::RoundRect { stroke: Some(Stroke { glow_halo: true, .. }), .. }
        )));

        let count_paths = |shapes: &[Shape]| {
            shapes
                .iter()
                .filter(|s| matches!(s, Shape::Path { .. }))
                .count()
        };
        assert!(
            count_paths(&simple.shapes) < count_paths(&full.shapes),
            "Simple mode should emit fewer fibre paths than Full ({} vs {})",
            count_paths(&simple.shapes),
            count_paths(&full.shapes)
        );
    }
}
