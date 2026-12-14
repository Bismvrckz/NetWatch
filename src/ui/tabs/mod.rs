//! Pure-Rust layout & drawing helpers shared across dashboard tabs (V2–V5).
//!
//! Every function here emits portable [`Shape`] primitives with zero Win32/Direct2D imports,
//! matching the exact dark glass palette and spacing of `design/mockup/index.html`.

pub mod connections;
pub mod log;
pub mod processes;
pub mod settings;

use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, Local};

use crate::config::LanguageSetting;
use crate::model::Verdict;
use crate::strings::{StrKey, t};
use crate::ui::anim::{lerp, lerp_color};
use crate::ui::layout::frame::FrameColors;
use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, Point, Rect, Shape, Stroke, TextAlign,
};

/// Tag badge color tone matching CSS `.tagx`, `.tagx.red`, `.tagx.blue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TagTone {
    Muted,
    Red,
    Blue,
    Green,
    Amber,
}

/// Small pill tag attached to a process identity (e.g. `unsigned`, `LOLBin`, `new`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadgeTag {
    pub text: String,
    pub tone: TagTone,
}

impl BadgeTag {
    pub fn new(text: impl Into<String>, tone: TagTone) -> Self {
        Self {
            text: text.into(),
            tone,
        }
    }
}

/// Truncate `text` safely at UTF-8 char boundaries to `max_chars` (appending `…`).
pub fn truncate_text(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let take = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(take).collect();
    out.push('…');
    out
}

/// Approximate advance width (in DIP) of one Segoe UI character at `font_size` and `weight`.
///
/// Why a proportional estimator instead of a fixed `chars * 0.56`?
/// Narrow characters (`i`, `l`, `.`, `:`, `1`, spaces) are roughly half the width of `m`/`W`,
/// so measuring glyph-by-glyph keeps truncation consistent across IPs, domains, paths, and
/// prose without requiring a DirectWrite COM call inside pure layout code.
pub fn char_width_dip(ch: char, font_size: f32, weight: FontWeight) -> f32 {
    if !font_size.is_finite() || font_size <= 0.0 {
        return 0.0;
    }
    let weight_scale = match weight {
        FontWeight::Light => 0.96,
        FontWeight::Normal => 1.0,
        FontWeight::SemiBold => 1.04,
        FontWeight::Bold => 1.08,
    };
    let factor = match ch {
        ' ' | '.' | ',' | ':' | ';' | '!' | '|' | '\'' | '·' => 0.27,
        'i' | 'l' | 'I' | 'j' | 't' | 'f' | 'r' | '(' | ')' | '[' | ']' | '/' | '\\' | '-' => 0.34,
        '1' => 0.46,
        '0'..='9' => 0.53,
        'm' | 'w' => 0.81,
        'M' | 'W' => 0.90,
        'A'..='Z' => 0.66,
        '—' | '–' => 0.76,
        '…' => 0.70,
        _ => 0.525,
    };
    font_size * factor * weight_scale
}

/// Estimate the rendered width (in DIP) of a single-line Segoe UI string.
pub fn measure_text_w(text: &str, font_size: f32, weight: FontWeight) -> f32 {
    text.chars()
        .map(|ch| char_width_dip(ch, font_size, weight))
        .sum()
}

/// Truncate `text` to fit within `max_w` DIP (appending `…` when clipped).
///
/// Uses [`measure_text_w`] so narrow columns (e.g. IPs with dots/ones vs uppercase words)
/// truncate consistently by visual width rather than raw character count.
pub fn truncate_text_to_width(
    text: &str,
    max_w: f32,
    font_size: f32,
    weight: FontWeight,
) -> String {
    if !max_w.is_finite() || max_w <= 0.0 || text.is_empty() {
        return String::new();
    }
    if measure_text_w(text, font_size, weight) <= max_w {
        return text.to_string();
    }
    let ellipsis_w = char_width_dip('…', font_size, weight);
    if max_w <= ellipsis_w {
        return "…".to_string();
    }
    let budget = max_w - ellipsis_w;
    let mut used = 0.0_f32;
    let mut out = String::new();
    for ch in text.chars() {
        let cw = char_width_dip(ch, font_size, weight);
        if used + cw > budget {
            break;
        }
        out.push(ch);
        used += cw;
    }
    // Trim trailing spaces so we don't render awkward `"word …"`.
    while out.ends_with(' ') {
        out.pop();
    }
    out.push('…');
    out
}

/// Draw single-line text with explicit inter-character letter spacing (in DIP),
/// matching CSS `letter-spacing` on uppercase table headers (`table.t th`).
#[allow(clippy::too_many_arguments)]
pub fn push_tracked_text(
    shapes: &mut Vec<Shape>,
    x: f32,
    baseline_y: f32,
    text: &str,
    size: f32,
    weight: FontWeight,
    color: Color,
    tracking: f32,
) {
    let mut cursor_x = x;
    for ch in text.chars() {
        let adv = char_width_dip(ch, size, weight);
        if ch != ' ' {
            shapes.push(Shape::Text {
                pos: Point::new(cursor_x + adv * 0.5, baseline_y),
                text: ch.to_string(),
                size,
                weight,
                color,
                align: TextAlign::Center,
            });
        }
        cursor_x += adv + tracking;
    }
}

/// Draw a minimal translucent vertical scrollbar thumb inside `track` when `max_scroll > 0`.
/// Returns the thumb rect so callers can support mouse dragging if desired.
pub fn push_scrollbar(
    shapes: &mut Vec<Shape>,
    track: Rect,
    scroll: f32,
    max_scroll: f32,
    viewport_h: f32,
    dark_theme: bool,
) -> Option<Rect> {
    if !track.is_finite()
        || !scroll.is_finite()
        || !max_scroll.is_finite()
        || !viewport_h.is_finite()
        || viewport_h <= 0.0
        || max_scroll <= 0.5
        || track.h <= 8.0
        || track.w <= 2.0
    {
        return None;
    }
    let total_h = viewport_h + max_scroll;
    if total_h <= 0.0 || !total_h.is_finite() {
        return None;
    }
    let min_thumb = 24.0_f32.min(track.h);
    let thumb_h = ((viewport_h / total_h) * track.h).clamp(min_thumb, track.h);
    let frac = (scroll / max_scroll).clamp(0.0, 1.0);
    let thumb_y = track.y + frac * (track.h - thumb_h);
    let thumb = Rect::new(track.x, thumb_y, track.w, thumb_h);
    let track_fill = if dark_theme {
        Color::rgba8(160, 190, 220, 0.08)
    } else {
        Color::rgba8(40, 62, 86, 0.09)
    };
    let thumb_fill = if dark_theme {
        Color::rgba8(160, 190, 220, 0.34)
    } else {
        Color::rgba8(40, 62, 86, 0.34)
    };
    let radius = (track.w * 0.5).min(4.0);
    shapes.push(Shape::RoundRect {
        x: track.x,
        y: track.y,
        w: track.w,
        h: track.h,
        radius,
        fill: Some(Brush::Solid(track_fill)),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::RoundRect {
        x: thumb.x,
        y: thumb.y,
        w: thumb.w,
        h: thumb.h,
        radius,
        fill: Some(Brush::Solid(thumb_fill)),
        stroke: None,
        blend: BlendMode::Normal,
    });
    Some(thumb)
}

/// Estimate the width in DIP of a single-line Segoe UI label.
pub fn approx_text_w(text: &str, font_size: f32) -> f32 {
    measure_text_w(text, font_size, FontWeight::Normal)
}

/// Format byte counts compactly matching `kb()` in `design/mockup/index.html`.
pub fn fmt_bytes_short(b: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let f = b as f64;
    if f >= GB {
        format!("{:.2} GB", f / GB)
    } else if f >= MB {
        format!("{:.1} MB", f / MB)
    } else if f >= KB {
        format!("{:.1} KB", f / KB)
    } else {
        format!("{b} B")
    }
}

/// Format a UNIX millisecond timestamp into local `HH:MM:SS`.
pub fn fmt_unix_hms(unix_ms: u64) -> String {
    if unix_ms == 0 {
        return "—".to_string();
    }
    let sys = UNIX_EPOCH + Duration::from_millis(unix_ms);
    let dt: DateTime<Local> = sys.into();
    dt.format("%H:%M:%S").to_string()
}

/// Known Windows LOLBins (mirrors `config/rules.toml`) for displaying `LOLBin` tags in UI panels.
pub fn is_lolbin_name(proc_name: &str) -> bool {
    const LOLBINS: &[&str] = &[
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "msbuild.exe",
        "installutil.exe",
    ];
    let lower = proc_name.to_ascii_lowercase();
    LOLBINS.iter().any(|&l| l == lower)
}

/// Derive concise identity tags (`unsigned`, `LOLBin`, `new`, `system`, `trusted`) for a process.
pub fn derive_process_tags(
    proc_name: &str,
    path: Option<&str>,
    signer: &str,
    is_new: bool,
    is_trusted: bool,
) -> Vec<BadgeTag> {
    derive_process_tags_lang(
        proc_name,
        path,
        signer,
        is_new,
        is_trusted,
        LanguageSetting::En,
    )
}

/// Localized variant of [`derive_process_tags`].
pub fn derive_process_tags_lang(
    proc_name: &str,
    path: Option<&str>,
    signer: &str,
    is_new: bool,
    is_trusted: bool,
    lang: LanguageSetting,
) -> Vec<BadgeTag> {
    let mut tags = Vec::new();
    let unsigned = signer.is_empty() || signer == "-" || signer.eq_ignore_ascii_case("unsigned");
    if unsigned {
        tags.push(BadgeTag::new(t(lang, StrKey::TagUnsigned), TagTone::Red));
    }
    if is_lolbin_name(proc_name) {
        tags.push(BadgeTag::new("LOLBin", TagTone::Red));
    }
    if is_new {
        tags.push(BadgeTag::new(t(lang, StrKey::TagNew), TagTone::Blue));
    }
    let is_system_path = path.is_some_and(|p| {
        let l = p.to_ascii_lowercase();
        l.contains(r"\windows\system32\")
            || l.contains(r"\windows\syswow64\")
            || l.contains(r"\windows defender\")
    });
    if is_system_path && signer.to_ascii_lowercase().contains("microsoft") && !is_lolbin_name(proc_name) {
        tags.push(BadgeTag::new(t(lang, StrKey::TagSystem), TagTone::Muted));
    }
    if is_trusted {
        tags.push(BadgeTag::new(t(lang, StrKey::TagTrusted), TagTone::Green));
    }
    tags
}

/// Draw an uppercase tracked section heading (`.h`).
pub fn push_section_header(shapes: &mut Vec<Shape>, x: f32, baseline_y: f32, title: &str, c: &FrameColors) {
    shapes.push(Shape::Text {
        pos: Point::new(x, baseline_y),
        text: title.to_uppercase(),
        size: 10.0,
        weight: FontWeight::SemiBold,
        color: c.muted,
        align: TextAlign::Left,
    });
}

/// Draw a pill filter chip (`.chip`) with optional colored dot and optional bold count.
#[allow(clippy::too_many_arguments)]
pub fn push_chip(
    shapes: &mut Vec<Shape>,
    r: Rect,
    label: &str,
    dot_color: Option<Color>,
    count: Option<(usize, Color)>,
    active: bool,
    hovered: bool,
    c: &FrameColors,
) {
    push_chip_anim(
        shapes,
        r,
        label,
        dot_color,
        count,
        active,
        if hovered { 1.0 } else { 0.0 },
        c,
    );
}

/// Animated variant of [`push_chip`] accepting continuous `hover_t` in `0.0..=1.0`.
#[allow(clippy::too_many_arguments)]
pub fn push_chip_anim(
    shapes: &mut Vec<Shape>,
    r: Rect,
    label: &str,
    dot_color: Option<Color>,
    count: Option<(usize, Color)>,
    active: bool,
    hover_t: f32,
    c: &FrameColors,
) {
    let ht = hover_t.clamp(0.0, 1.0);
    let fill = if active {
        c.glass_hi
    } else {
        lerp_color(c.glass, c.glass_hover, ht)
    };
    let border = if active {
        Color::rgba8(160, 190, 220, 0.35)
    } else {
        lerp_color(c.border, c.blue.with_alpha(0.35), ht)
    };
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: (r.h * 0.5).min(16.0),
        fill: Some(Brush::Solid(fill)),
        stroke: Some(Stroke::solid(border, 1.0)),
        blend: BlendMode::Normal,
    });

    let base_y = r.y + r.h * 0.5 + 3.8;
    let mut left_x = r.x + 11.0;

    if let Some(dc) = dot_color {
        shapes.push(Shape::Circle {
            center: Point::new(left_x + 3.0, r.y + r.h * 0.5),
            radius: 3.0,
            fill: Some(Brush::Solid(dc)),
            stroke: None,
            blend: BlendMode::Normal,
        });
        left_x += 11.0;
    }

    let label_col = if active {
        c.text
    } else {
        lerp_color(c.muted, c.text, ht)
    };
    if let Some((cnt, cnt_col)) = count {
        shapes.push(Shape::Text {
            pos: Point::new(left_x, base_y),
            text: label.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: label_col,
            align: TextAlign::Left,
        });
        shapes.push(Shape::Text {
            pos: Point::new(r.x + r.w - 11.0, base_y),
            text: cnt.to_string(),
            size: 11.0,
            weight: FontWeight::SemiBold,
            color: cnt_col,
            align: TextAlign::Right,
        });
    } else {
        shapes.push(Shape::Text {
            pos: Point::new(r.x + r.w * 0.5, base_y),
            text: label.to_string(),
            size: 11.0,
            weight: FontWeight::Normal,
            color: label_col,
            align: TextAlign::Center,
        });
    }
}

/// Draw a segmented control (`.seg`) container and its inner segments.
/// Returns the individual segment rects so callers can push hit targets cleanly.
pub fn push_segmented_control(
    shapes: &mut Vec<Shape>,
    outer: Rect,
    labels: &[&str],
    widths: &[f32],
    active_idx: usize,
    hovered_idx: Option<usize>,
    c: &FrameColors,
) -> Vec<Rect> {
    push_segmented_control_anim(
        shapes,
        outer,
        labels,
        widths,
        active_idx,
        active_idx as f32,
        hovered_idx,
        if hovered_idx.is_some() { 1.0 } else { 0.0 },
        c,
    )
}

/// Animated variant of [`push_segmented_control`] where `active_pos` slides smoothly between
/// adjacent segment indices (`0.0..=N-1`) and `hover_t` eases the hover highlight.
#[allow(clippy::too_many_arguments)]
pub fn push_segmented_control_anim(
    shapes: &mut Vec<Shape>,
    outer: Rect,
    labels: &[&str],
    widths: &[f32],
    active_idx: usize,
    active_pos: f32,
    hovered_idx: Option<usize>,
    hover_t: f32,
    c: &FrameColors,
) -> Vec<Rect> {
    shapes.push(Shape::RoundRect {
        x: outer.x,
        y: outer.y,
        w: outer.w,
        h: outer.h,
        radius: 9.0,
        fill: Some(Brush::Solid(c.glass)),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });

    let pad = 3.0;
    let inner_h = (outer.h - pad * 2.0).max(12.0);
    let inner_y = outer.y + pad;
    let mut x = outer.x + pad;
    let mut seg_rects = Vec::with_capacity(labels.len());
    for &w in widths.iter().take(labels.len()) {
        seg_rects.push(Rect::new(x, inner_y, w, inner_h));
        x += w;
    }

    // Optional eased hover backing on a non-active segment.
    let ht = hover_t.clamp(0.0, 1.0);
    if let Some(hi) = hovered_idx {
        if hi != active_idx && ht > 0.01 {
            if let Some(&sr) = seg_rects.get(hi) {
                shapes.push(Shape::RoundRect {
                    x: sr.x,
                    y: sr.y,
                    w: sr.w,
                    h: sr.h,
                    radius: 6.0,
                    fill: Some(Brush::Solid(c.glass_hover.mul_alpha(ht))),
                    stroke: None,
                    blend: BlendMode::Normal,
                });
            }
        }
    }

    // Sliding active selection pill interpolated across adjacent segments.
    if !seg_rects.is_empty() {
        let max_i = (seg_rects.len() - 1) as f32;
        let clamped_pos = if active_pos.is_finite() {
            active_pos.clamp(0.0, max_i)
        } else {
            (active_idx as f32).clamp(0.0, max_i)
        };
        let lo = clamped_pos.floor() as usize;
        let hi = clamped_pos.ceil() as usize;
        let frac = clamped_pos - lo as f32;
        let r_lo = seg_rects[lo];
        let r_hi = seg_rects[hi];
        let pill_x = lerp(r_lo.x, r_hi.x, frac);
        let pill_w = lerp(r_lo.w, r_hi.w, frac);
        shapes.push(Shape::RoundRect {
            x: pill_x,
            y: inner_y,
            w: pill_w,
            h: inner_h,
            radius: 6.0,
            fill: Some(Brush::Solid(c.glass_hi)),
            stroke: None,
            blend: BlendMode::Normal,
        });
    }

    // Crisp labels rendered on top of the sliding pill.
    for (i, (&label, &sr)) in labels.iter().zip(seg_rects.iter()).enumerate() {
        let is_on = i == active_idx;
        let seg_ht = if hovered_idx == Some(i) { ht } else { 0.0 };
        let col = if is_on {
            c.text
        } else {
            lerp_color(c.muted, c.text, seg_ht)
        };
        shapes.push(Shape::Text {
            pos: Point::new(sr.x + sr.w * 0.5, sr.y + sr.h * 0.5 + 3.8),
            text: label.to_string(),
            size: 11.0,
            weight: if is_on {
                FontWeight::SemiBold
            } else {
                FontWeight::Normal
            },
            color: col,
            align: TextAlign::Center,
        });
    }

    seg_rects
}

/// Draw a dark rounded search input frame (`.search`).
/// In offscreen PNG previews, draws the placeholder/query text; in live Win32 windows,
/// the native dark Edit control is positioned inside `r`.
pub fn push_search_box_frame(
    shapes: &mut Vec<Shape>,
    r: Rect,
    query: &str,
    placeholder: &str,
    draw_text: bool,
    dark_theme: bool,
    c: &FrameColors,
) {
    let fill = if dark_theme {
        Color::rgba8(0, 0, 0, 0.28)
    } else {
        Color::rgba8(255, 255, 255, 0.85)
    };
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 9.0,
        fill: Some(Brush::Solid(fill)),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });

    if draw_text && r.w > 24.0 {
        let max_chars = ((r.w - 22.0) / 6.2).max(4.0) as usize;
        let (txt, col) = if query.is_empty() {
            (truncate_text(placeholder, max_chars), c.muted.mul_alpha(0.8))
        } else {
            (truncate_text(query, max_chars), c.text)
        };
        shapes.push(Shape::Text {
            pos: Point::new(r.x + 11.0, r.y + r.h * 0.5 + 3.8),
            text: txt,
            size: 11.0,
            weight: FontWeight::Normal,
            color: col,
            align: TextAlign::Left,
        });
    }
}

/// Draw a button (`.btn` or `.btn.pri`).
#[allow(clippy::too_many_arguments)]
pub fn push_button(
    shapes: &mut Vec<Shape>,
    r: Rect,
    label: &str,
    primary: bool,
    hovered: bool,
    disabled: bool,
    c: &FrameColors,
) {
    push_button_anim(
        shapes,
        r,
        label,
        primary,
        if hovered { 1.0 } else { 0.0 },
        disabled,
        c,
    );
}

/// Animated variant of [`push_button`] accepting continuous `hover_t` in `0.0..=1.0`.
#[allow(clippy::too_many_arguments)]
pub fn push_button_anim(
    shapes: &mut Vec<Shape>,
    r: Rect,
    label: &str,
    primary: bool,
    hover_t: f32,
    disabled: bool,
    c: &FrameColors,
) {
    let ht = if disabled { 0.0 } else { hover_t.clamp(0.0, 1.0) };
    let fill = if disabled {
        c.glass.mul_alpha(0.45)
    } else if primary {
        lerp_color(c.blue.with_alpha(0.16), c.blue.with_alpha(0.28), ht)
    } else {
        lerp_color(c.glass_hi, c.glass_hover, ht)
    };
    let border = if disabled {
        c.border.mul_alpha(0.5)
    } else if primary {
        lerp_color(c.blue.with_alpha(0.42), c.blue.with_alpha(0.68), ht)
    } else {
        lerp_color(c.border, c.blue.with_alpha(0.45), ht)
    };
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: 8.0,
        fill: Some(Brush::Solid(fill)),
        stroke: Some(Stroke::solid(border, 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(r.x + r.w * 0.5, r.y + r.h * 0.5 + 3.8),
        text: label.to_string(),
        size: 11.0,
        weight: if primary {
            FontWeight::SemiBold
        } else {
            FontWeight::Normal
        },
        color: if disabled { c.muted.mul_alpha(0.55) } else { c.text },
        align: TextAlign::Center,
    });
}

/// Draw a compact verdict badge pill (`.v.SUS`, `.v.UNUSUAL`, `.v.NEW`, `.v.APP`, `.v.WIN`, `.v.LOCAL`).
pub fn push_verdict_pill(
    shapes: &mut Vec<Shape>,
    x: f32,
    y: f32,
    verdict: Verdict,
    is_new: bool,
    c: &FrameColors,
) -> f32 {
    let (label, bg, fg) = match verdict {
        Verdict::Suspicious => ("SUS", c.red.with_alpha(0.16), c.red),
        Verdict::Unusual => ("UNUSUAL", c.amber.with_alpha(0.14), c.amber),
        _ if is_new => ("NEW", c.blue.with_alpha(0.15), c.blue),
        Verdict::App => ("APP", c.border.mul_alpha(0.65), c.text),
        Verdict::WindowsCommon => ("WIN", c.border.mul_alpha(0.55), c.muted),
        Verdict::Local => ("LOCAL", c.border.mul_alpha(0.45), c.muted),
    };
    let w = (label.len() as f32 * 6.2 + 12.0).clamp(32.0, 68.0);
    let h = 18.0;
    shapes.push(Shape::RoundRect {
        x,
        y,
        w,
        h,
        radius: 4.0,
        fill: Some(Brush::Solid(bg)),
        stroke: None,
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + w * 0.5, y + 12.5),
        text: label.to_string(),
        size: 9.5,
        weight: FontWeight::Bold,
        color: fg,
        align: TextAlign::Center,
    });
    w
}

/// Draw a small rounded identity tag pill (`.tagx`). Returns width consumed.
pub fn push_tag_pill(
    shapes: &mut Vec<Shape>,
    x: f32,
    y: f32,
    tag: &BadgeTag,
    c: &FrameColors,
) -> f32 {
    let (fg, border) = match tag.tone {
        TagTone::Red => (c.red, c.red.with_alpha(0.42)),
        TagTone::Blue => (c.blue, c.blue.with_alpha(0.38)),
        TagTone::Green => (c.green, c.green.with_alpha(0.40)),
        TagTone::Amber => (c.amber, c.amber.with_alpha(0.42)),
        TagTone::Muted => (c.muted, c.border),
    };
    let w = (approx_text_w(&tag.text, 10.0) + 14.0).max(32.0);
    let h = 19.0;
    shapes.push(Shape::RoundRect {
        x,
        y,
        w,
        h,
        radius: 9.5,
        fill: None,
        stroke: Some(Stroke::solid(border, 1.0)),
        blend: BlendMode::Normal,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + w * 0.5, y + 13.0),
        text: tag.text.clone(),
        size: 10.0,
        weight: FontWeight::Normal,
        color: fg,
        align: TextAlign::Center,
    });
    w
}

/// Draw a key-value row (`.kv`) with left muted key, right value, and bottom divider.
/// Returns the new Y coordinate below this row.
#[allow(clippy::too_many_arguments)]
pub fn push_kv_row(
    shapes: &mut Vec<Shape>,
    x: f32,
    y: f32,
    w: f32,
    key: &str,
    val: &str,
    val_color: Color,
    c: &FrameColors,
) -> f32 {
    let row_h = 26.0;
    let base_y = y + 17.0;
    let key_w = approx_text_w(key, 11.0);
    let avail_val_w = (w - key_w - 14.0).max(40.0);
    let max_chars = (avail_val_w / 6.2).max(6.0) as usize;

    shapes.push(Shape::Text {
        pos: Point::new(x, base_y),
        text: key.to_string(),
        size: 11.0,
        weight: FontWeight::Normal,
        color: c.muted,
        align: TextAlign::Left,
    });
    shapes.push(Shape::Text {
        pos: Point::new(x + w, base_y),
        text: truncate_text(val, max_chars),
        size: 11.0,
        weight: FontWeight::Normal,
        color: val_color,
        align: TextAlign::Right,
    });
    shapes.push(Shape::Line {
        from: Point::new(x, y + row_h),
        to: Point::new(x + w, y + row_h),
        color: c.border.mul_alpha(0.60),
        width: 1.0,
        dash: DashKind::Solid,
        blend: BlendMode::Normal,
    });
    y + row_h
}

/// Draw a toggle switch (`.sw` / `.sw.on`) inside `r` (typically 34×19 DIP).
pub fn push_toggle_switch(
    shapes: &mut Vec<Shape>,
    r: Rect,
    on: bool,
    hovered: bool,
    c: &FrameColors,
) {
    push_toggle_switch_anim(
        shapes,
        r,
        if on { 1.0 } else { 0.0 },
        if hovered { 1.0 } else { 0.0 },
        c,
    );
}

/// Animated variant of [`push_toggle_switch`] with continuous knob position `on_t` (`0.0..=1.0`)
/// and hover highlight `hover_t` (`0.0..=1.0`).
pub fn push_toggle_switch_anim(
    shapes: &mut Vec<Shape>,
    r: Rect,
    on_t: f32,
    hover_t: f32,
    c: &FrameColors,
) {
    let ot = on_t.clamp(0.0, 1.0);
    let ht = hover_t.clamp(0.0, 1.0);
    let off_track = Color::rgba8(255, 255, 255, lerp(0.13, 0.22, ht));
    let on_track = c.blue.with_alpha(lerp(0.55, 0.72, ht));
    let track = lerp_color(off_track, on_track, ot);
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
        radius: r.h * 0.5,
        fill: Some(Brush::Solid(track)),
        stroke: Some(Stroke::solid(c.border, 1.0)),
        blend: BlendMode::Normal,
    });
    let knob_r = ((r.h - 6.0) * 0.5).max(1.0);
    let cx_off = r.x + 3.0 + knob_r;
    let cx_on = r.x + r.w - 3.0 - knob_r;
    let cx = lerp(cx_off, cx_on, ot);
    let cy = r.y + r.h * 0.5;
    let knob_col = lerp_color(Color::rgb8(201, 214, 226), Color::rgb8(255, 255, 255), ot);
    shapes.push(Shape::Circle {
        center: Point::new(cx, cy),
        radius: knob_r,
        fill: Some(Brush::Solid(knob_col)),
        stroke: None,
        blend: BlendMode::Normal,
    });
}

/// Draw a horizontal range slider (`0..=100`) inside `r`, returning the track rect.
pub fn push_slider(
    shapes: &mut Vec<Shape>,
    r: Rect,
    value: i32,
    min: i32,
    max: i32,
    hovered: bool,
    c: &FrameColors,
) {
    let frac = if max > min {
        ((value - min) as f32 / (max - min) as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let track_h = 4.0;
    let track_y = r.y + (r.h - track_h) * 0.5;
    shapes.push(Shape::RoundRect {
        x: r.x,
        y: track_y,
        w: r.w,
        h: track_h,
        radius: 2.0,
        fill: Some(Brush::Solid(Color::rgba8(255, 255, 255, 0.12))),
        stroke: None,
        blend: BlendMode::Normal,
    });
    let fill_w = (r.w * frac).max(0.0);
    if fill_w > 0.5 {
        shapes.push(Shape::RoundRect {
            x: r.x,
            y: track_y,
            w: fill_w,
            h: track_h,
            radius: 2.0,
            fill: Some(Brush::Solid(c.blue)),
            stroke: None,
            blend: BlendMode::Normal,
        });
    }
    let knob_x = r.x + fill_w;
    let knob_y = r.y + r.h * 0.5;
    shapes.push(Shape::Circle {
        center: Point::new(knob_x, knob_y),
        radius: if hovered { 6.5 } else { 5.5 },
        fill: Some(Brush::Solid(Color::rgb8(240, 248, 255))),
        stroke: Some(Stroke::solid(c.blue, 1.5)),
        blend: BlendMode::Normal,
    });
}
