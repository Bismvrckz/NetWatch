//! Portable 2D shape vocabulary for NetWatch charts and panels.
//!
//! This module is intentionally pure Rust (zero `windows` / Direct2D / Win32 types).
//! Layout functions in `src/ui/layout/` turn plain data into a `Vec<Shape>`, and a
//! rendering backend (Direct2D on Windows, or SVG in `examples/layout_svg.rs`) draws them.

/// A 2D coordinate in device-independent pixels (DIP), origin at top-left.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Point {
    pub x: f32,
    pub y: f32,
}

impl Point {
    pub const fn new(x: f32, y: f32) -> Self {
        Self { x, y }
    }

    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite()
    }
}

/// Axis-aligned rectangle used for hit-testing and layout bounds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn contains(self, p: Point) -> bool {
        p.x >= self.x && p.x <= self.x + self.w && p.y >= self.y && p.y <= self.y + self.h
    }

    pub fn center(self) -> Point {
        Point::new(self.x + self.w * 0.5, self.y + self.h * 0.5)
    }

    pub fn is_finite(self) -> bool {
        self.x.is_finite() && self.y.is_finite() && self.w.is_finite() && self.h.is_finite()
    }
}

/// RGBA color with normalized floating-point channels (`0.0..=1.0`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Color {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Color {
    pub const fn rgba8(r: u8, g: u8, b: u8, a: f32) -> Self {
        Self {
            r: r as f32 / 255.0,
            g: g as f32 / 255.0,
            b: b as f32 / 255.0,
            a,
        }
    }

    pub const fn rgb8(r: u8, g: u8, b: u8) -> Self {
        Self::rgba8(r, g, b, 1.0)
    }

    pub const fn with_alpha(self, a: f32) -> Self {
        Self { a, ..self }
    }

    /// Scale alpha by `factor` (clamped to `0.0..=1.0`), useful for dimming non-hovered elements.
    pub fn mul_alpha(self, factor: f32) -> Self {
        Self {
            a: (self.a * factor).clamp(0.0, 1.0),
            ..self
        }
    }

    pub fn is_finite(self) -> bool {
        self.r.is_finite() && self.g.is_finite() && self.b.is_finite() && self.a.is_finite()
    }
}

/// How a shape blends onto the pixels underneath it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlendMode {
    /// Standard alpha compositing (`SOURCE_OVER`).
    Normal,
    /// Additive light blending (`D2D1_PRIMITIVE_BLEND_ADD` / Canvas `lighter`).
    /// Overlapping thin strokes accumulate brightness to create a soft glow.
    Additive,
}

/// Small fixed set of dash patterns used by NetWatch charts so backends can pre-create styles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DashKind {
    Solid,
    /// Horizontal/vertical chart grid lines (`[4, 6]`).
    Grid,
    /// Vertical drop lines under burst/alert markers (`[2, 3]`).
    Mark,
}

/// Horizontal text alignment relative to `Shape::Text::pos.x`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

/// Font weight for text shapes (maps to DirectWrite weights or SVG `font-weight`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FontWeight {
    Light,
    Normal,
    SemiBold,
    Bold,
}

/// A single color stop in a linear or radial gradient (`offset` in `0.0..=1.0`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GradientStop {
    pub offset: f32,
    pub color: Color,
}

impl GradientStop {
    pub const fn new(offset: f32, color: Color) -> Self {
        Self { offset, color }
    }

    pub fn is_finite(self) -> bool {
        self.offset.is_finite() && self.color.is_finite()
    }
}

/// Fill or stroke paint: solid color, linear gradient, or radial gradient.
#[derive(Debug, Clone, PartialEq)]
pub enum Brush {
    Solid(Color),
    LinearGradient {
        start: Point,
        end: Point,
        stops: Vec<GradientStop>,
    },
    RadialGradient {
        center: Point,
        radius: f32,
        stops: Vec<GradientStop>,
    },
}

impl Brush {
    pub fn is_finite(&self) -> bool {
        match self {
            Brush::Solid(c) => c.is_finite(),
            Brush::LinearGradient { start, end, stops } => {
                start.is_finite() && end.is_finite() && stops.iter().all(|s| s.is_finite())
            }
            Brush::RadialGradient {
                center,
                radius,
                stops,
            } => {
                center.is_finite()
                    && radius.is_finite()
                    && *radius >= 0.0
                    && stops.iter().all(|s| s.is_finite())
            }
        }
    }
}

/// Outline style attached to stroked shapes.
#[derive(Debug, Clone, PartialEq)]
pub struct Stroke {
    pub brush: Brush,
    pub width: f32,
    pub dash: DashKind,
    /// When `true`, the backend draws layered low-alpha wider strokes behind the line
    /// to imitate HTML Canvas `shadowBlur` without allocating an offscreen blur bitmap.
    pub glow_halo: bool,
}

impl Stroke {
    pub fn solid(color: Color, width: f32) -> Self {
        Self {
            brush: Brush::Solid(color),
            width,
            dash: DashKind::Solid,
            glow_halo: false,
        }
    }

    pub fn dashed(color: Color, width: f32, dash: DashKind) -> Self {
        Self {
            brush: Brush::Solid(color),
            width,
            dash,
            glow_halo: false,
        }
    }

    pub fn glow(color: Color, width: f32) -> Self {
        Self {
            brush: Brush::Solid(color),
            width,
            dash: DashKind::Solid,
            glow_halo: true,
        }
    }

    pub fn with_brush(brush: Brush, width: f32) -> Self {
        Self {
            brush,
            width,
            dash: DashKind::Solid,
            glow_halo: false,
        }
    }

    pub fn is_finite(&self) -> bool {
        self.brush.is_finite() && self.width.is_finite() && self.width >= 0.0
    }
}

/// A single cubic Bezier curve segment from the previous point to `end`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CubicSegment {
    pub c1: Point,
    pub c2: Point,
    pub end: Point,
}

impl CubicSegment {
    pub fn is_finite(self) -> bool {
        self.c1.is_finite() && self.c2.is_finite() && self.end.is_finite()
    }
}

/// Segment inside `Shape::Path`, starting from the path's `start` point.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PathSegment {
    LineTo(Point),
    CubicTo { c1: Point, c2: Point, end: Point },
}

impl From<CubicSegment> for PathSegment {
    fn from(seg: CubicSegment) -> Self {
        PathSegment::CubicTo {
            c1: seg.c1,
            c2: seg.c2,
            end: seg.end,
        }
    }
}

impl PathSegment {
    pub fn is_finite(self) -> bool {
        match self {
            PathSegment::LineTo(p) => p.is_finite(),
            PathSegment::CubicTo { c1, c2, end } => {
                c1.is_finite() && c2.is_finite() && end.is_finite()
            }
        }
    }
}

/// Platform-independent drawing primitive produced by all chart layouts.
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    Line {
        from: Point,
        to: Point,
        color: Color,
        width: f32,
        dash: DashKind,
        blend: BlendMode,
    },
    Polyline {
        points: Vec<Point>,
        stroke: Stroke,
        blend: BlendMode,
    },
    Path {
        start: Point,
        segments: Vec<PathSegment>,
        closed: bool,
        fill: Option<Brush>,
        stroke: Option<Stroke>,
        blend: BlendMode,
    },
    Rect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        fill: Option<Brush>,
        stroke: Option<Stroke>,
        blend: BlendMode,
    },
    RoundRect {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        fill: Option<Brush>,
        stroke: Option<Stroke>,
        blend: BlendMode,
    },
    Circle {
        center: Point,
        radius: f32,
        fill: Option<Brush>,
        stroke: Option<Stroke>,
        blend: BlendMode,
    },
    /// Point-anchored text. `pos.x` is anchored according to `align`, and `pos.y` is the
    /// text baseline (matching HTML Canvas `fillText` and SVG `<text>`).
    Text {
        pos: Point,
        text: String,
        size: f32,
        weight: FontWeight,
        color: Color,
        align: TextAlign,
    },
}

impl Shape {
    /// Returns `true` when every coordinate, dimension, and color channel is finite (no NaN/Inf).
    pub fn is_finite(&self) -> bool {
        match self {
            Shape::Line {
                from,
                to,
                color,
                width,
                ..
            } => from.is_finite() && to.is_finite() && color.is_finite() && width.is_finite(),
            Shape::Polyline { points, stroke, .. } => {
                points.iter().all(|p| p.is_finite()) && stroke.is_finite()
            }
            Shape::Path {
                start,
                segments,
                fill,
                stroke,
                ..
            } => {
                start.is_finite()
                    && segments.iter().all(|s| s.is_finite())
                    && fill.as_ref().is_none_or(Brush::is_finite)
                    && stroke.as_ref().is_none_or(Stroke::is_finite)
            }
            Shape::Rect {
                x,
                y,
                w,
                h,
                fill,
                stroke,
                ..
            } => {
                x.is_finite()
                    && y.is_finite()
                    && w.is_finite()
                    && h.is_finite()
                    && fill.as_ref().is_none_or(Brush::is_finite)
                    && stroke.as_ref().is_none_or(Stroke::is_finite)
            }
            Shape::RoundRect {
                x,
                y,
                w,
                h,
                radius,
                fill,
                stroke,
                ..
            } => {
                x.is_finite()
                    && y.is_finite()
                    && w.is_finite()
                    && h.is_finite()
                    && radius.is_finite()
                    && *radius >= 0.0
                    && fill.as_ref().is_none_or(Brush::is_finite)
                    && stroke.as_ref().is_none_or(Stroke::is_finite)
            }
            Shape::Circle {
                center,
                radius,
                fill,
                stroke,
                ..
            } => {
                center.is_finite()
                    && radius.is_finite()
                    && *radius >= 0.0
                    && fill.as_ref().is_none_or(Brush::is_finite)
                    && stroke.as_ref().is_none_or(Stroke::is_finite)
            }
            Shape::Text {
                pos, size, color, ..
            } => pos.is_finite() && size.is_finite() && *size > 0.0 && color.is_finite(),
        }
    }
}

/// Convenience check used by unit tests to ensure a layout never emits NaN or Inf values.
pub fn all_shapes_finite(shapes: &[Shape]) -> bool {
    shapes.iter().all(Shape::is_finite)
}

/// Convert a sequence of points into smooth Catmull-Rom → cubic Bezier segments.
///
/// Uses the exact tension formula from `design/mockup/index.html` (lines 400–402):
///   `c1 = p1 + (p - p0) / 6`
///   `c2 = p  - (p2 - p1) / 6`
///
/// Control point `y` values are clamped to `[y_min, y_max]` so sharp bursts never overshoot
/// past the chart's top or bottom bounds.
pub fn catmull_rom_to_beziers(
    pts: &[Point],
    y_min: f32,
    y_max: f32,
) -> Option<(Point, Vec<CubicSegment>)> {
    if pts.len() < 2 {
        return None;
    }
    let (lo, hi) = if y_min <= y_max {
        (y_min, y_max)
    } else {
        (y_max, y_min)
    };
    let mut segments = Vec::with_capacity(pts.len() - 1);
    for i in 1..pts.len() {
        let p0 = if i >= 2 { pts[i - 2] } else { pts[i - 1] };
        let p1 = pts[i - 1];
        let p = pts[i];
        let p2 = if i + 1 < pts.len() { pts[i + 1] } else { p };

        let c1 = Point {
            x: p1.x + (p.x - p0.x) / 6.0,
            y: (p1.y + (p.y - p0.y) / 6.0).clamp(lo, hi),
        };
        let c2 = Point {
            x: p.x - (p2.x - p1.x) / 6.0,
            y: (p.y - (p2.y - p1.y) / 6.0).clamp(lo, hi),
        };
        segments.push(CubicSegment { c1, c2, end: p });
    }
    Some((pts[0], segments))
}

/// Same as [`catmull_rom_to_beziers`], returning [`PathSegment`]s ready for `Shape::Path`.
pub fn catmull_rom_to_path(
    pts: &[Point],
    y_min: f32,
    y_max: f32,
) -> Option<(Point, Vec<PathSegment>)> {
    let (start, segs) = catmull_rom_to_beziers(pts, y_min, y_max)?;
    Some((start, segs.into_iter().map(PathSegment::from).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catmull_rom_endpoints_and_clamping() {
        let pts = [
            Point::new(0.0, 100.0),
            Point::new(10.0, 20.0),
            Point::new(20.0, 100.0),
            Point::new(30.0, 50.0),
        ];
        let (start, segs) = catmull_rom_to_beziers(&pts, 10.0, 110.0).expect("valid curve");
        assert_eq!(start, pts[0]);
        assert_eq!(segs.len(), pts.len() - 1);
        for (seg, expected_end) in segs.iter().zip(pts.iter().skip(1)) {
            assert_eq!(seg.end, *expected_end);
            assert!((10.0..=110.0).contains(&seg.c1.y));
            assert!((10.0..=110.0).contains(&seg.c2.y));
        }
    }

    #[test]
    fn catmull_rom_needs_at_least_two_points() {
        assert!(catmull_rom_to_beziers(&[], 0.0, 100.0).is_none());
        assert!(catmull_rom_to_beziers(&[Point::new(1.0, 2.0)], 0.0, 100.0).is_none());
    }

    #[test]
    fn finite_check_detects_nan_and_inf() {
        let ok = Shape::Circle {
            center: Point::new(10.0, 20.0),
            radius: 5.0,
            fill: Some(Brush::Solid(Color::rgb8(92, 200, 255))),
            stroke: None,
            blend: BlendMode::Additive,
        };
        assert!(ok.is_finite());

        let nan_shape = Shape::Line {
            from: Point::new(f32::NAN, 0.0),
            to: Point::new(10.0, 10.0),
            color: Color::rgb8(255, 255, 255),
            width: 1.0,
            dash: DashKind::Solid,
            blend: BlendMode::Normal,
        };
        assert!(!nan_shape.is_finite());

        let inf_shape = Shape::Circle {
            center: Point::new(0.0, 0.0),
            radius: f32::INFINITY,
            fill: None,
            stroke: None,
            blend: BlendMode::Normal,
        };
        assert!(!inf_shape.is_finite());
    }
}
