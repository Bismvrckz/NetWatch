//! Pure Rust chart layout modules (data -> `Vec<Shape>` + hit-test info).
//!
//! Nothing in this directory imports Win32 or Direct2D types, so every chart can be
//! unit-tested without a GPU or display and rendered by any 2D backend.

pub mod events;

/// Replace NaN/Inf with `0.0` so malformed input can never leak into shape geometry.
#[inline]
pub(crate) fn sanitize_f32(v: f32) -> f32 {
    if v.is_finite() { v } else { 0.0 }
}
