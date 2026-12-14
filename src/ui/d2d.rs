//! Direct2D + DirectWrite rendering backend for portable [`Shape`] lists.
//!
//! This module only runs inside the UI process (`netwatch.exe --ui`), never in the
//! core capture/tray process. Keeping all Direct2D/DirectWrite/WIC COM calls here
//! guarantees GPU drivers are never loaded into the always-running core process,
//! and keeps the rest of `src/ui/layout/` 100% portable pure Rust.
//!
//! Architecture:
//! - [`D2dRenderer`] holds the device-independent COM factories (`ID2D1Factory1`,
//!   `IDWriteFactory`), pre-built stroke styles, and a `IDWriteTextFormat` cache
//!   keyed by `(size, weight)`.
//! - [`TargetResources`] holds per-render-target objects (solid brush + cached
//!   linear/radial gradient brushes + optional `ID2D1DeviceContext` for additive
//!   blending). Both live HWND targets and offscreen WIC targets share this exact
//!   same drawing path.
//! - On `D2DERR_RECREATE_TARGET` (GPU driver reset, RDP switch, sleep/wake), the
//!   HWND target and its brushes are dropped and rebuilt automatically without
//!   recreating the device-independent factories.

use std::collections::HashMap;
use std::mem::ManuallyDrop;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use windows::Foundation::Numerics::{Matrix3x2, Vector2};
use windows::Win32::Foundation::{
    D2DERR_RECREATE_TARGET, GENERIC_WRITE, HWND, RECT, RPC_E_CHANGED_MODE,
};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D1_ALPHA_MODE_IGNORE, D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_BEZIER_SEGMENT, D2D1_COLOR_F,
    D2D1_COMPOSITE_MODE_SOURCE_OVER, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_BEGIN_HOLLOW,
    D2D1_FIGURE_END_CLOSED, D2D1_FIGURE_END_OPEN, D2D1_GRADIENT_STOP, D2D1_PIXEL_FORMAT,
    D2D_RECT_F, D2D_SIZE_F, D2D_SIZE_U,
};
use windows::Win32::Graphics::Direct2D::{
    CLSID_D2D1GaussianBlur, D2D1_ANTIALIAS_MODE_ALIASED, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
    D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
    D2D1_BITMAP_PROPERTIES,
    D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_ROUND, D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE,
    D2D1_DASH_STYLE_CUSTOM, D2D1_DASH_STYLE_SOLID,
    D2D1_DRAW_TEXT_OPTIONS_NONE, D2D1_ELLIPSE, D2D1_EXTEND_MODE_CLAMP,
    D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_FEATURE_LEVEL_DEFAULT, D2D1_GAMMA_2_2,
    D2D1_GAUSSIANBLUR_PROP_BORDER_MODE, D2D1_GAUSSIANBLUR_PROP_STANDARD_DEVIATION,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_INTERPOLATION_MODE_LINEAR, D2D1_LAYER_OPTIONS_NONE,
    D2D1_LAYER_PARAMETERS, D2D1_LINE_JOIN_ROUND, D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES,
    D2D1_PRESENT_OPTIONS_IMMEDIATELY, D2D1_PRIMITIVE_BLEND_ADD, D2D1_PRIMITIVE_BLEND_SOURCE_OVER,
    D2D1_PROPERTY_TYPE_ENUM, D2D1_PROPERTY_TYPE_FLOAT, D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT,
    D2D1_RENDER_TARGET_TYPE_HARDWARE, D2D1_RENDER_TARGET_TYPE_SOFTWARE,
    D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT,
    D2D1_STROKE_STYLE_PROPERTIES, D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE, D2D1CreateFactory,
    ID2D1Bitmap, ID2D1BitmapRenderTarget, ID2D1Brush, ID2D1DeviceContext, ID2D1Effect,
    ID2D1Factory, ID2D1Factory1, ID2D1Geometry, ID2D1HwndRenderTarget, ID2D1Layer,
    ID2D1LinearGradientBrush, ID2D1PathGeometry, ID2D1RadialGradientBrush, ID2D1RenderTarget,
    ID2D1SolidColorBrush, ID2D1StrokeStyle,
};
use windows::Win32::Graphics::DirectWrite::{
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT, DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_LIGHT,
    DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_LINE_METRICS,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER,
    DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_WORD_WRAPPING_NO_WRAP,
    DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat, IDWriteTextLayout,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Imaging::{
    CLSID_WICImagingFactory, GUID_ContainerFormatPng, GUID_WICPixelFormat32bppPBGRA,
    IWICBitmapFrameEncode, IWICImagingFactory, WICBitmapCacheOnLoad, WICBitmapDitherTypeNone,
    WICBitmapEncoderNoCache, WICBitmapPaletteTypeMedianCut, WICDecodeMetadataCacheOnLoad,
};
use windows::Win32::System::Com::StructuredStorage::IPropertyBag2;
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
    CoUninitialize,
};
use windows::Win32::UI::WindowsAndMessaging::GetClientRect;
use windows::core::{HSTRING, Interface, PCWSTR, w};

use crate::ui::shapes::{
    BlendMode, Brush, Color, DashKind, FontWeight, GradientStop, ImageAsset, PathSegment, Point,
    Rect, Shape, Stroke, TextAlign,
};

/// Embedded mockup PNG assets, decoded lazily via WIC inside the UI process only.
const LOGO_PNG_BYTES: &[u8] = include_bytes!("../../design/mockup/logo.png");
const EYE_BG_PNG_BYTES: &[u8] = include_bytes!("../../design/mockup/eye-bg.png");

/// CPU-side decoded premultiplied BGRA bitmap kept in `DeviceIndependent` so GPU target
/// recreation (`D2DERR_RECREATE_TARGET`) can re-upload bitmaps without re-decoding PNGs.
#[derive(Clone)]
struct DecodedImage {
    width: u32,
    height: u32,
    pbgra: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ImageKey {
    asset: ImageAsset,
    dark_theme: bool,
}

/// Default dark background color (`#0b1016`, matching `--bg` in `design/mockup/index.html`).
pub const DEFAULT_CLEAR_COLOR: Color = Color::rgb8(11, 16, 22);

/// Upper bound on cached gradient brushes per target so dynamic colors never grow unbounded.
const MAX_GRADIENT_CACHE: usize = 128;

/// Upper bound on cached pre-blurred bitmaps per target (each ~1.2 MB VRAM at half-res).
const MAX_BLUR_CACHE: usize = 6;

/// Quantize a bitmap-space Gaussian blur sigma (in pixels) into coarse tenths-of-a-pixel buckets
/// so live window resizing reuses pre-blurred bitmaps instead of running `CLSID_D2D1GaussianBlur`
/// on every panel on every resize step.
pub(crate) fn quantize_blur_sigma(local_sigma: f32) -> u32 {
    if !local_sigma.is_finite() || local_sigma <= 0.0 {
        return 0;
    }
    let clamped = local_sigma.clamp(0.1, 250.0);
    if clamped < 4.0 {
        ((clamped * 2.0).round() * 5.0).max(5.0) as u32
    } else {
        // Step by 3.0 px above sigma=4: visually identical to continuous sigma while reducing
        // the entire 960..1440 DIP resize range to just 3-4 cached GPU bitmaps.
        (((clamped / 3.0).round() * 3.0).max(3.0) * 10.0).round() as u32
    }
}

/// Pre-blurred bitmap baked once via `CreateCompatibleRenderTarget` + `CLSID_D2D1GaussianBlur`,
/// with normalized padding fractions so soft blur halos expand smoothly outside the source rect.
#[derive(Clone)]
struct CachedBlurredBitmap {
    bmp: ID2D1Bitmap,
    pad_u: f32,
    pad_v: f32,
}

/// Upper bound on hot cached `IDWriteTextLayout` objects before rotating into the warm bucket.
/// Keeping two generations prevents active on-screen labels from thrashing while bounding memory.
const MAX_TEXT_LAYOUTS_HOT: usize = 600;

/// Virtual layout box width used for all cached single-line `IDWriteTextLayout` objects.
const TEXT_BOX_W: f32 = 2000.0;

/// Cache key for `IDWriteTextFormat`, quantized to 0.1 DIP so minor float jitter reuses formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TextFormatKey {
    size_tenths: u32,
    weight: FontWeightKey,
    align: TextAlignKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TextAlignKey {
    Left,
    Center,
    Right,
}

impl From<TextAlign> for TextAlignKey {
    fn from(a: TextAlign) -> Self {
        match a {
            TextAlign::Left => Self::Left,
            TextAlign::Center => Self::Center,
            TextAlign::Right => Self::Right,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FontWeightKey {
    Light,
    Normal,
    SemiBold,
    Bold,
}

impl From<FontWeight> for FontWeightKey {
    fn from(w: FontWeight) -> Self {
        match w {
            FontWeight::Light => Self::Light,
            FontWeight::Normal => Self::Normal,
            FontWeight::SemiBold => Self::SemiBold,
            FontWeight::Bold => Self::Bold,
        }
    }
}

/// Exact bit-pattern key for gradient stops so brushes with identical stops are reused across
/// strokes/shapes (for example, all 62 fibres of an alert beam share one linear gradient brush
/// and simply move its start/end points).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
struct StopKey {
    offset: u32,
    r: u32,
    g: u32,
    b: u32,
    a: u32,
}

impl From<&GradientStop> for StopKey {
    fn from(s: &GradientStop) -> Self {
        Self {
            offset: s.offset.to_bits(),
            r: s.color.r.to_bits(),
            g: s.color.g.to_bits(),
            b: s.color.b.to_bits(),
            a: s.color.a.to_bits(),
        }
    }
}

/// Stack-allocated gradient stop key for up to 4 stops (avoids a heap `Vec` allocation per
/// gradient brush lookup when rendering hundreds of beam fibres every frame).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum GradientCacheKey {
    Small { len: u8, stops: [StopKey; 4] },
    Large(Vec<StopKey>),
}

impl GradientCacheKey {
    fn from_stops(stops: &[GradientStop]) -> Self {
        if stops.len() <= 4 {
            let mut arr = [StopKey::default(); 4];
            for (dst, src) in arr.iter_mut().zip(stops.iter()) {
                *dst = StopKey::from(src);
            }
            Self::Small {
                len: stops.len() as u8,
                stops: arr,
            }
        } else {
            Self::Large(stops.iter().map(StopKey::from).collect())
        }
    }
}

/// Device-independent Direct2D + DirectWrite resources.
///
/// Why separated from [`HwndTarget`]? When a GPU reset triggers `D2DERR_RECREATE_TARGET`,
/// these factories, stroke styles, and text formats remain valid and do not need to be rebuilt.
struct DeviceIndependent {
    d2d_factory: ID2D1Factory1,
    dwrite_factory: IDWriteFactory,
    text_formats: HashMap<TextFormatKey, IDWriteTextFormat>,
    /// Two-generation cache of shaped `IDWriteTextLayout` objects, nested by format key so
    /// lookups by `&str` perform zero heap allocation on cache hits.
    text_layouts_hot: HashMap<TextFormatKey, HashMap<String, IDWriteTextLayout>>,
    text_layouts_warm: HashMap<TextFormatKey, HashMap<String, IDWriteTextLayout>>,
    text_layouts_hot_count: usize,
    /// Ratio `baseline_y / font_size` measured once for Segoe UI so `DrawTextLayout` aligns to
    /// the exact baseline expected by `Shape::Text`.
    baseline_ratio: f32,
    stroke_solid: ID2D1StrokeStyle,
    stroke_grid: ID2D1StrokeStyle,
    stroke_mark: ID2D1StrokeStyle,
    /// Lazily decoded & color-tinted PNG assets (decoded via WIC only if `Shape::Image` is drawn).
    decoded_images: HashMap<ImageKey, DecodedImage>,
}

impl DeviceIndependent {
    fn new() -> Result<Self> {
        unsafe {
            let d2d_factory: ID2D1Factory1 =
                D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)
                    .context("D2D1CreateFactory(ID2D1Factory1) failed")?;

            let dwrite_factory: IDWriteFactory = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)
                .context("DWriteCreateFactory failed")?;

            // Round cap & join keep curved Bezier segments smooth without jagged elbows.
            let smooth_props = D2D1_STROKE_STYLE_PROPERTIES {
                startCap: D2D1_CAP_STYLE_ROUND,
                endCap: D2D1_CAP_STYLE_ROUND,
                dashCap: D2D1_CAP_STYLE_ROUND,
                lineJoin: D2D1_LINE_JOIN_ROUND,
                miterLimit: 10.0,
                dashStyle: D2D1_DASH_STYLE_SOLID,
                dashOffset: 0.0,
            };
            let stroke_solid = ID2D1Factory::CreateStrokeStyle(&d2d_factory, &smooth_props, None)
                .context("CreateStrokeStyle(solid) failed")?;

            let dash_props = D2D1_STROKE_STYLE_PROPERTIES {
                startCap: D2D1_CAP_STYLE_FLAT,
                endCap: D2D1_CAP_STYLE_FLAT,
                dashCap: D2D1_CAP_STYLE_FLAT,
                lineJoin: D2D1_LINE_JOIN_ROUND,
                miterLimit: 10.0,
                dashStyle: D2D1_DASH_STYLE_CUSTOM,
                dashOffset: 0.0,
            };
            let stroke_grid =
                ID2D1Factory::CreateStrokeStyle(&d2d_factory, &dash_props, Some(&[4.0, 6.0]))
                    .context("CreateStrokeStyle(grid) failed")?;
            let stroke_mark =
                ID2D1Factory::CreateStrokeStyle(&d2d_factory, &dash_props, Some(&[2.0, 3.0]))
                    .context("CreateStrokeStyle(mark) failed")?;

            let baseline_ratio = measure_segoe_baseline_ratio(&dwrite_factory);

            Ok(Self {
                d2d_factory,
                dwrite_factory,
                text_formats: HashMap::new(),
                text_layouts_hot: HashMap::new(),
                text_layouts_warm: HashMap::new(),
                text_layouts_hot_count: 0,
                baseline_ratio,
                stroke_solid,
                stroke_grid,
                stroke_mark,
                decoded_images: HashMap::new(),
            })
        }
    }

    fn decoded_image(&mut self, key: ImageKey) -> Option<&DecodedImage> {
        if !self.decoded_images.contains_key(&key) {
            let png = match key.asset {
                ImageAsset::Logo => LOGO_PNG_BYTES,
                ImageAsset::EyeBg => EYE_BG_PNG_BYTES,
            };
            let mut decoded = decode_png_wic(png).ok()?;
            tint_pbgra(&mut decoded.pbgra, key.asset, key.dark_theme);
            self.decoded_images.insert(key, decoded);
        }
        self.decoded_images.get(&key)
    }

    fn stroke_style(&self, dash: DashKind) -> &ID2D1StrokeStyle {
        match dash {
            DashKind::Solid => &self.stroke_solid,
            DashKind::Grid => &self.stroke_grid,
            DashKind::Mark => &self.stroke_mark,
        }
    }

    /// Return a cached `IDWriteTextFormat` for `(size, weight, align)`, creating it on first use.
    fn text_format(
        &mut self,
        size: f32,
        weight: FontWeight,
        align: TextAlign,
    ) -> Result<(TextFormatKey, f32, &IDWriteTextFormat)> {
        let safe_size = if size.is_finite() && size > 0.0 {
            size
        } else {
            12.0
        };
        let clamped_size = safe_size.clamp(4.0, 256.0);
        let key = TextFormatKey {
            size_tenths: (clamped_size * 10.0).round() as u32,
            weight: weight.into(),
            align: align.into(),
        };
        if !self.text_formats.contains_key(&key) {
            let fmt = create_text_format(
                &self.dwrite_factory,
                key.size_tenths as f32 / 10.0,
                weight,
                align,
            )?;
            self.text_formats.insert(key, fmt);
        }
        Ok((key, clamped_size, self.text_formats.get(&key).expect("just inserted")))
    }

    /// Return a cached shaped `IDWriteTextLayout` for `(size, weight, align, text)`.
    /// Layouts are position- and window-size-independent, so caching them removes DirectWrite
    /// font shaping and layout allocation from every live-resize and animation frame.
    fn text_layout(
        &mut self,
        size: f32,
        weight: FontWeight,
        align: TextAlign,
        text: &str,
        scratch_utf16: &mut Vec<u16>,
    ) -> Result<IDWriteTextLayout> {
        let (key, clamped_size, _) = self.text_format(size, weight, align)?;
        if let Some(layout) = self
            .text_layouts_hot
            .get(&key)
            .and_then(|bucket| bucket.get(text))
        {
            return Ok(layout.clone());
        }
        if let Some(layout) = self
            .text_layouts_warm
            .get_mut(&key)
            .and_then(|bucket| bucket.remove(text))
        {
            if self.text_layouts_hot_count >= MAX_TEXT_LAYOUTS_HOT {
                self.text_layouts_warm = std::mem::take(&mut self.text_layouts_hot);
                self.text_layouts_hot_count = 0;
            }
            self.text_layouts_hot
                .entry(key)
                .or_default()
                .insert(text.to_string(), layout.clone());
            self.text_layouts_hot_count += 1;
            return Ok(layout);
        }

        scratch_utf16.clear();
        scratch_utf16.extend(text.encode_utf16());
        let fmt = self.text_formats.get(&key).expect("format just ensured");
        let layout = unsafe {
            self.dwrite_factory
                .CreateTextLayout(scratch_utf16, fmt, TEXT_BOX_W, clamped_size * 2.0)
                .context("CreateTextLayout failed")?
        };
        if self.text_layouts_hot_count >= MAX_TEXT_LAYOUTS_HOT {
            self.text_layouts_warm = std::mem::take(&mut self.text_layouts_hot);
            self.text_layouts_hot_count = 0;
        }
        self.text_layouts_hot
            .entry(key)
            .or_default()
            .insert(text.to_string(), layout.clone());
        self.text_layouts_hot_count += 1;
        Ok(layout)
    }
}

/// Measure Segoe UI's baseline offset relative to font size once at startup.
/// Falls back to `1.05` if DirectWrite layout query fails for any reason.
fn measure_segoe_baseline_ratio(dwrite: &IDWriteFactory) -> f32 {
    let Ok(fmt) = create_text_format(dwrite, 100.0, FontWeight::Normal, TextAlign::Left) else {
        return 1.05;
    };
    let sample: Vec<u16> = "Hg".encode_utf16().collect();
    unsafe {
        let Ok(layout) = dwrite.CreateTextLayout(&sample, &fmt, 500.0, 500.0) else {
            return 1.05;
        };
        let mut metrics = [DWRITE_LINE_METRICS::default(); 1];
        let mut count = 0u32;
        if layout.GetLineMetrics(Some(&mut metrics), &mut count).is_ok() && count >= 1 {
            let ratio = metrics[0].baseline / 100.0;
            if ratio.is_finite() && (0.5..=1.5).contains(&ratio) {
                return ratio;
            }
        }
    }
    1.05
}

fn create_text_format(
    dwrite: &IDWriteFactory,
    size_dip: f32,
    weight: FontWeight,
    align: TextAlign,
) -> Result<IDWriteTextFormat> {
    let dw_weight: DWRITE_FONT_WEIGHT = match weight {
        FontWeight::Light => DWRITE_FONT_WEIGHT_LIGHT,
        FontWeight::Normal => DWRITE_FONT_WEIGHT_NORMAL,
        FontWeight::SemiBold => DWRITE_FONT_WEIGHT_SEMI_BOLD,
        FontWeight::Bold => DWRITE_FONT_WEIGHT_BOLD,
    };
    let dw_align = match align {
        TextAlign::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
        TextAlign::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
        TextAlign::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
    };
    unsafe {
        let fmt = dwrite
            .CreateTextFormat(
                w!("Segoe UI"),
                None,
                dw_weight,
                DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL,
                size_dip,
                w!("en-US"),
            )
            .context("CreateTextFormat failed")?;
        fmt.SetTextAlignment(dw_align)?;
        fmt.SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR)?;
        fmt.SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP)?;
        Ok(fmt)
    }
}

/// Resources tied to one `ID2D1RenderTarget` (either an HWND target or an offscreen WIC bitmap).
struct TargetResources {
    rt: ID2D1RenderTarget,
    /// `ID2D1DeviceContext` (Direct2D 1.1+) enables `D2D1_PRIMITIVE_BLEND_ADD` for additive glow
    /// and `CLSID_D2D1GaussianBlur` effects for frosted glass panels over the background eye.
    dc: Option<ID2D1DeviceContext>,
    blur_effect: Option<ID2D1Effect>,
    solid: ID2D1SolidColorBrush,
    linear_cache: HashMap<GradientCacheKey, ID2D1LinearGradientBrush>,
    radial_cache: HashMap<GradientCacheKey, ID2D1RadialGradientBrush>,
    bitmap_cache: HashMap<ImageKey, ID2D1Bitmap>,
    blurred_cache: HashMap<(ImageKey, u32), CachedBlurredBitmap>,
    /// Reusable Direct2D layer pool indexed by clip nesting depth (avoids per-panel layer alloc).
    layer_pool: Vec<ID2D1Layer>,
    /// Cached full-frame static base bitmap (`(base_key, pixel_size, bitmap)`) used by
    /// `D2dRenderer::draw_with_cached_base` so 30 fps Overview ambient motion blits the static
    /// chrome/Flow/Beams in ~0.02 ms and redraws only the dynamic overlay.
    cached_base: Option<(u64, (u32, u32), ID2D1Bitmap)>,
    /// Reusable compatible render target for the horizontally-scrolling Events/s curve strip
    /// (`(pixel_size, compat_rt, strip_resources)`), allocated once per window size.
    strip_target: Option<((u32, u32), ID2D1BitmapRenderTarget, Box<TargetResources>)>,
    /// Cached Events/s strip key matching the contents currently baked inside `strip_target`.
    cached_strip_key: Option<(u64, (u32, u32))>,
}

impl TargetResources {
    fn new(rt: ID2D1RenderTarget) -> Result<Self> {
        unsafe {
            rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);

            let dc = rt.cast::<ID2D1DeviceContext>().ok();
            let blur_effect = dc.as_ref().and_then(|ctx| {
                let eff = ctx.CreateEffect(&CLSID_D2D1GaussianBlur).ok()?;
                // 0 = D2D1_BORDER_MODE_SOFT so the blurred eye fades softly without hard edges.
                let border_mode = 0u32.to_le_bytes();
                let _ = eff.SetValue(
                    D2D1_GAUSSIANBLUR_PROP_BORDER_MODE.0 as u32,
                    D2D1_PROPERTY_TYPE_ENUM,
                    &border_mode,
                );
                Some(eff)
            });
            let white = D2D1_COLOR_F {
                r: 1.0,
                g: 1.0,
                b: 1.0,
                a: 1.0,
            };
            let solid = rt
                .CreateSolidColorBrush(&white, None)
                .context("CreateSolidColorBrush failed")?;

            Ok(Self {
                rt,
                dc,
                blur_effect,
                solid,
                linear_cache: HashMap::new(),
                radial_cache: HashMap::new(),
                bitmap_cache: HashMap::new(),
                blurred_cache: HashMap::new(),
                layer_pool: Vec::new(),
                cached_base: None,
                strip_target: None,
                cached_strip_key: None,
            })
        }
    }

    /// Return (or lazily bake) a pre-blurred `ID2D1Bitmap` for `(key, local_sigma)`.
    /// Baking once into a compatible render target turns every frosted glass panel from a full
    /// 1024x1024 GPU Gaussian blur + opacity layer switch into a single `DrawBitmap` call.
    fn resolve_blurred_bitmap(
        &mut self,
        indep: &mut DeviceIndependent,
        key: ImageKey,
        local_sigma: f32,
    ) -> Option<CachedBlurredBitmap> {
        let sigma_tenths = quantize_blur_sigma(local_sigma);
        if sigma_tenths == 0 {
            return None;
        }
        let cache_key = (key, sigma_tenths);
        if let Some(existing) = self.blurred_cache.get(&cache_key) {
            return Some(existing.clone());
        }
        if self.dc.is_none() {
            return None;
        }
        let bmp = self.resolve_bitmap(indep, key)?;
        let sigma = sigma_tenths as f32 / 10.0;

        let baked = unsafe {
            let bmp_size = bmp.GetSize();
            if bmp_size.width <= 0.0 || bmp_size.height <= 0.0 {
                return None;
            }
            // Heavy blur (sigma >= 6 px) removes all high-frequency detail, so half-res caching
            // looks identical while cutting GPU memory and first-bake cost by 4x.
            let bake_scale =
                if bmp_size.width > 512.0 && bmp_size.height > 512.0 && sigma >= 6.0 {
                    0.5_f32
                } else {
                    1.0_f32
                };
            let scaled_w = (bmp_size.width * bake_scale).round().max(1.0);
            let scaled_h = (bmp_size.height * bake_scale).round().max(1.0);
            let pad = (sigma * bake_scale * 2.5).ceil().clamp(4.0, 96.0);
            let out_w = (scaled_w + pad * 2.0).round().max(1.0) as u32;
            let out_h = (scaled_h + pad * 2.0).round().max(1.0) as u32;

            let pixel_fmt = D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            };
            let compat = self
                .rt
                .CreateCompatibleRenderTarget(
                    Some(&D2D_SIZE_F {
                        width: out_w as f32,
                        height: out_h as f32,
                    }),
                    Some(&D2D_SIZE_U {
                        width: out_w,
                        height: out_h,
                    }),
                    Some(&pixel_fmt),
                    D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE,
                )
                .ok()?;
            let compat_dc: ID2D1DeviceContext = compat.cast().ok()?;
            let eff = compat_dc.CreateEffect(&CLSID_D2D1GaussianBlur).ok()?;
            let border_mode = 0u32.to_le_bytes();
            let _ = eff.SetValue(
                D2D1_GAUSSIANBLUR_PROP_BORDER_MODE.0 as u32,
                D2D1_PROPERTY_TYPE_ENUM,
                &border_mode,
            );
            eff.SetInput(0, &bmp, true);
            let _ = eff.SetValue(
                D2D1_GAUSSIANBLUR_PROP_STANDARD_DEVIATION.0 as u32,
                D2D1_PROPERTY_TYPE_FLOAT,
                &sigma.to_le_bytes(),
            );
            let output = eff.GetOutput().ok()?;

            compat.BeginDraw();
            compat.Clear(Some(&D2D1_COLOR_F {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 0.0,
            }));
            let xform = Matrix3x2 {
                m11: bake_scale,
                m12: 0.0,
                m21: 0.0,
                m22: bake_scale,
                m31: pad,
                m32: pad,
            };
            compat.SetTransform(&xform);
            compat_dc.DrawImage(
                &output,
                None,
                None,
                D2D1_INTERPOLATION_MODE_LINEAR,
                D2D1_COMPOSITE_MODE_SOURCE_OVER,
            );
            compat.EndDraw(None, None).ok()?;
            let out_bmp = compat.GetBitmap().ok()?;
            CachedBlurredBitmap {
                bmp: out_bmp,
                pad_u: pad / scaled_w,
                pad_v: pad / scaled_h,
            }
        };

        if self.blurred_cache.len() >= MAX_BLUR_CACHE {
            self.blurred_cache.clear();
        }
        self.blurred_cache.insert(cache_key, baked.clone());
        Some(baked)
    }

    fn layer_for_depth(&mut self, depth: usize) -> Option<ID2D1Layer> {
        while self.layer_pool.len() <= depth {
            let layer = unsafe { self.rt.CreateLayer(None).ok()? };
            self.layer_pool.push(layer);
        }
        self.layer_pool.get(depth).cloned()
    }

    /// Return a cached `ID2D1Bitmap` uploaded to this render target, decoding via WIC on first use.
    fn resolve_bitmap(
        &mut self,
        indep: &mut DeviceIndependent,
        key: ImageKey,
    ) -> Option<ID2D1Bitmap> {
        if let Some(existing) = self.bitmap_cache.get(&key) {
            return Some(existing.clone());
        }
        let img = indep.decoded_image(key)?;
        let props = D2D1_BITMAP_PROPERTIES {
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
        };
        let size = D2D_SIZE_U {
            width: img.width,
            height: img.height,
        };
        let pitch = img.width.saturating_mul(4);
        let bmp = unsafe {
            self.rt
                .CreateBitmap(size, Some(img.pbgra.as_ptr().cast()), pitch, &props)
                .ok()?
        };
        self.bitmap_cache.insert(key, bmp.clone());
        Some(bmp)
    }

    /// Resolve a portable [`Brush`] into a Direct2D `ID2D1Brush`, reusing cached brushes where possible.
    fn resolve_brush(&mut self, brush: &Brush, scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>) -> Option<ID2D1Brush> {
        match brush {
            Brush::Solid(c) => unsafe {
                self.solid.SetColor(&to_d2d_color(*c));
                self.solid.cast().ok()
            },
            Brush::LinearGradient { start, end, stops } => {
                if stops.is_empty() {
                    return None;
                }
                if stops.len() == 1 {
                    unsafe {
                        self.solid.SetColor(&to_d2d_color(stops[0].color));
                        return self.solid.cast().ok();
                    }
                }
                let key = GradientCacheKey::from_stops(stops);
                if !self.linear_cache.contains_key(&key) {
                    if self.linear_cache.len() >= MAX_GRADIENT_CACHE {
                        self.linear_cache.clear();
                    }
                    let created = create_linear_brush(&self.rt, *start, *end, stops, scratch_stops).ok()?;
                    self.linear_cache.insert(key.clone(), created);
                }
                let lg = self.linear_cache.get(&key)?;
                unsafe {
                    lg.SetStartPoint(to_vec2(*start));
                    lg.SetEndPoint(to_vec2(*end));
                    lg.cast().ok()
                }
            }
            Brush::RadialGradient {
                center,
                radius,
                stops,
            } => {
                if stops.is_empty() || *radius <= 0.0 {
                    return None;
                }
                if stops.len() == 1 {
                    unsafe {
                        self.solid.SetColor(&to_d2d_color(stops[0].color));
                        return self.solid.cast().ok();
                    }
                }
                let key = GradientCacheKey::from_stops(stops);
                if !self.radial_cache.contains_key(&key) {
                    if self.radial_cache.len() >= MAX_GRADIENT_CACHE {
                        self.radial_cache.clear();
                    }
                    let created = create_radial_brush(&self.rt, *center, *radius, stops, scratch_stops).ok()?;
                    self.radial_cache.insert(key.clone(), created);
                }
                let rg = self.radial_cache.get(&key)?;
                unsafe {
                    rg.SetCenter(to_vec2(*center));
                    rg.SetGradientOriginOffset(Vector2 { x: 0.0, y: 0.0 });
                    rg.SetRadiusX(*radius);
                    rg.SetRadiusY(*radius);
                    rg.cast().ok()
                }
            }
        }
    }
}

fn fill_d2d_stops(stops: &[GradientStop], out: &mut Vec<D2D1_GRADIENT_STOP>) {
    out.clear();
    out.reserve(stops.len());
    for s in stops {
        out.push(D2D1_GRADIENT_STOP {
            position: s.offset.clamp(0.0, 1.0),
            color: to_d2d_color(s.color),
        });
    }
}

fn create_linear_brush(
    rt: &ID2D1RenderTarget,
    start: Point,
    end: Point,
    stops: &[GradientStop],
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
) -> Result<ID2D1LinearGradientBrush> {
    fill_d2d_stops(stops, scratch_stops);
    unsafe {
        let collection = rt
            .CreateGradientStopCollection(scratch_stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
            .context("CreateGradientStopCollection(linear) failed")?;
        let props = D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
            startPoint: to_vec2(start),
            endPoint: to_vec2(end),
        };
        rt.CreateLinearGradientBrush(&props, None, &collection)
            .context("CreateLinearGradientBrush failed")
    }
}

fn create_radial_brush(
    rt: &ID2D1RenderTarget,
    center: Point,
    radius: f32,
    stops: &[GradientStop],
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
) -> Result<ID2D1RadialGradientBrush> {
    fill_d2d_stops(stops, scratch_stops);
    unsafe {
        let collection = rt
            .CreateGradientStopCollection(scratch_stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
            .context("CreateGradientStopCollection(radial) failed")?;
        let props = D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES {
            center: to_vec2(center),
            gradientOriginOffset: Vector2 { x: 0.0, y: 0.0 },
            radiusX: radius,
            radiusY: radius,
        };
        rt.CreateRadialGradientBrush(&props, None, &collection)
            .context("CreateRadialGradientBrush failed")
    }
}

/// Live HWND target pairing `ID2D1HwndRenderTarget` with its cached brushes.
struct HwndTarget {
    hwnd: HWND,
    hwnd_rt: ID2D1HwndRenderTarget,
    resources: TargetResources,
    /// `true` if `CreateHwndRenderTarget` succeeded with hardware GPU acceleration;
    /// `false` if running on software WARP fallback.
    hardware_accelerated: bool,
    /// Last physical pixel size applied to `hwnd_rt` so redundant `Resize()` calls are skipped.
    pixel_size: (u32, u32),
}

/// Reusable scratch buffers kept across frames to avoid per-frame heap churn.
#[derive(Default)]
struct DrawScratch {
    utf16: Vec<u16>,
    points: Vec<Vector2>,
    stops: Vec<D2D1_GRADIENT_STOP>,
    /// Active clip stack: `true` = hardware axis-aligned clip, `false` = rounded `PushLayer`.
    clip_stack: Vec<bool>,
}

/// Specification for a GPU-cached horizontally scrolling strip (used for the Overview Events/s
/// glow-bundle curves so all 60+ additive Catmull-Rom fibres rasterize once per 1-second snapshot
/// and translate smoothly at 30 fps with sub-millisecond CPU).
pub struct ScrollingStripParams<F> {
    pub strip_key: u64,
    pub clip_rect: Rect,
    pub strip_size_dip: (f32, f32),
    pub draw_origin: Point,
    pub blend: BlendMode,
    pub build_strip: F,
}

/// Direct2D + DirectWrite renderer for `&[Shape]` slices.
///
/// Use [`D2dRenderer::attach`] to bind to a Win32 `HWND`, call [`D2dRenderer::draw`] on
/// `WM_PAINT`, [`D2dRenderer::resize`] on `WM_SIZE`, and [`D2dRenderer::set_dpi`] on
/// `WM_DPICHANGED`. For headless screenshots, use [`D2dRenderer::render_to_png`] or the
/// standalone [`render_png`] helper.
pub struct D2dRenderer {
    indep: DeviceIndependent,
    target: Option<HwndTarget>,
    dpi: f32,
    force_software: bool,
    clear_color: Color,
    scratch: DrawScratch,
    /// True once we have warned/noted that `ID2D1DeviceContext` was unavailable on a target.
    additive_fallback_reported: bool,
}

impl D2dRenderer {
    /// Create a hardware-accelerated Direct2D renderer (falls back to WARP automatically if no GPU).
    pub fn new() -> Result<Self> {
        Self::new_with_software(false)
    }

    /// Create a Direct2D renderer, optionally forcing software (WARP) rasterization.
    pub fn new_with_software(force_software: bool) -> Result<Self> {
        let indep = DeviceIndependent::new()?;
        Ok(Self {
            indep,
            target: None,
            dpi: 96.0,
            force_software,
            clear_color: DEFAULT_CLEAR_COLOR,
            scratch: DrawScratch::default(),
            additive_fallback_reported: false,
        })
    }

    /// Set the background color cleared at the start of every [`Self::draw`] call.
    pub fn set_clear_color(&mut self, color: Color) {
        self.clear_color = color;
    }

    /// Attach (or re-attach) the renderer to a Win32 window handle.
    pub fn attach(&mut self, hwnd: HWND) -> Result<()> {
        // Drop any previous HWND target first so GPU resources are released before creating new ones.
        self.target = None;
        let built = create_hwnd_target(&self.indep.d2d_factory, hwnd, self.dpi, self.force_software)?;
        if built.resources.dc.is_none() && !self.additive_fallback_reported {
            self.additive_fallback_reported = true;
            eprintln!(
                "netwatch::ui::d2d: ID2D1DeviceContext unavailable; falling back from Additive to Normal blend"
            );
        }
        self.target = Some(built);
        Ok(())
    }

    /// Release the HWND render target and its cached brushes while keeping the factories alive.
    pub fn detach(&mut self) {
        self.target = None;
    }

    /// Returns `true` if an HWND render target is currently attached.
    pub fn is_attached(&self) -> bool {
        self.target.is_some()
    }

    /// Returns `true` if the currently attached target supports `D2D1_PRIMITIVE_BLEND_ADD`.
    pub fn additive_supported(&self) -> bool {
        self.target
            .as_ref()
            .is_some_and(|t| t.resources.dc.is_some())
    }

    /// Returns `true` if the currently attached HWND target is hardware-accelerated (not WARP).
    pub fn is_hardware_accelerated(&self) -> bool {
        self.target
            .as_ref()
            .is_some_and(|t| t.hardware_accelerated)
    }

    /// Current client size of the attached target in device-independent pixels (DIP).
    pub fn target_size_dip(&self) -> Option<(f32, f32)> {
        self.target.as_ref().map(|t| {
            let sz = unsafe { t.resources.rt.GetSize() };
            (sz.width, sz.height)
        })
    }

    /// Resize the attached HWND render target (in physical pixels, as passed by `WM_SIZE`).
    pub fn resize(&mut self, width: u32, height: u32) -> Result<()> {
        if width == 0 || height == 0 {
            return Ok(());
        }
        let Some(target) = self.target.as_mut() else {
            return Ok(());
        };
        if target.pixel_size == (width, height) {
            return Ok(());
        }
        let hwnd = target.hwnd;
        let res = unsafe { target.hwnd_rt.Resize(&D2D_SIZE_U { width, height }) };
        match res {
            Ok(()) => {
                target.pixel_size = (width, height);
                target.resources.cached_base = None;
                target.resources.strip_target = None;
                target.resources.cached_strip_key = None;
                Ok(())
            }
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => self.attach(hwnd),
            Err(err) => Err(err).context("ID2D1HwndRenderTarget::Resize failed"),
        }
    }

    /// Drop any cached static base/strip bitmaps (e.g. when leaving Overview) so VRAM stays small.
    pub fn clear_base_cache(&mut self) {
        if let Some(target) = self.target.as_mut() {
            target.resources.cached_base = None;
            target.resources.strip_target = None;
            target.resources.cached_strip_key = None;
        }
    }

    /// Returns `true` if `base_key` already matches the cached static base bitmap for the current
    /// target size (callers can skip rebuilding static base shapes on cache hit).
    pub fn has_cached_base(&self, base_key: u64) -> bool {
        self.target.as_ref().is_some_and(|t| {
            t.resources
                .cached_base
                .as_ref()
                .is_some_and(|(k, sz, _)| *k == base_key && *sz == t.pixel_size)
        })
    }

    /// Draw a frame split into a cached static base layer, an optional GPU-cached scrolling strip
    /// (for the Overview Events/s curves), and a lightweight dynamic overlay.
    pub fn draw_overview_cached<FB, FS>(
        &mut self,
        base_key: u64,
        build_base: FB,
        strip: Option<ScrollingStripParams<FS>>,
        overlay_shapes: &[Shape],
    ) -> Result<()>
    where
        FB: FnOnce() -> Vec<Shape>,
        FS: FnOnce() -> Vec<Shape>,
    {
        let hwnd = self
            .target
            .as_ref()
            .ok_or_else(|| anyhow!("D2dRenderer::draw_overview_cached called before attach(hwnd)"))?
            .hwnd;

        let mut build_base_opt = Some(build_base);
        let mut built_base: Option<Vec<Shape>> = None;
        if !self.has_cached_base(base_key) {
            if let Some(f) = build_base_opt.take() {
                built_base = Some(f());
            }
        }

        let scale = (self.dpi / 96.0).max(0.5);
        let (strip_meta, mut build_strip_opt) = match strip {
            Some(s) => (
                Some((
                    s.strip_key,
                    s.clip_rect,
                    s.strip_size_dip,
                    (
                        (s.strip_size_dip.0 * scale).ceil().max(1.0) as u32,
                        (s.strip_size_dip.1 * scale).ceil().max(1.0) as u32,
                    ),
                    s.draw_origin,
                    s.blend,
                )),
                Some(s.build_strip),
            ),
            None => (None, None),
        };
        let mut built_strip: Option<Vec<Shape>> = None;
        if let Some((strip_key, _, _, strip_px, _, _)) = strip_meta {
            let strip_hit = self.target.as_ref().is_some_and(|t| {
                t.resources.cached_strip_key == Some((strip_key, strip_px))
                    && t.resources.strip_target.is_some()
            });
            if !strip_hit {
                if let Some(f) = build_strip_opt.take() {
                    built_strip = Some(f());
                }
            }
        }

        let res = {
            let target = self.target.as_mut().expect("target present");
            draw_frame_overview_cached(
                &mut self.indep,
                &mut target.resources,
                &mut self.scratch,
                self.clear_color,
                target.pixel_size,
                self.dpi,
                base_key,
                built_base.as_deref().unwrap_or(&[]),
                strip_meta,
                built_strip.as_deref().unwrap_or(&[]),
                overlay_shapes,
            )
        };

        match res {
            Ok(()) => Ok(()),
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => {
                self.attach(hwnd)?;
                if built_base.is_none() {
                    if let Some(f) = build_base_opt.take() {
                        built_base = Some(f());
                    }
                }
                if strip_meta.is_some() && built_strip.is_none() {
                    if let Some(f) = build_strip_opt.take() {
                        built_strip = Some(f());
                    }
                }
                let target = self.target.as_mut().expect("recreated target present");
                draw_frame_overview_cached(
                    &mut self.indep,
                    &mut target.resources,
                    &mut self.scratch,
                    self.clear_color,
                    target.pixel_size,
                    self.dpi,
                    base_key,
                    built_base.as_deref().unwrap_or(&[]),
                    strip_meta,
                    built_strip.as_deref().unwrap_or(&[]),
                    overlay_shapes,
                )
                .context("Direct2D overview cached draw failed after target recreation")
            }
            Err(err) => Err(err).context("Direct2D overview cached draw failed"),
        }
    }

    /// Draw a frame split into a cached static base layer and a lightweight dynamic overlay.
    ///
    /// On cache hit (`base_key` matches the cached GPU bitmap), `build_base` is NOT called at all:
    /// the static layer is blitted with a single 1:1 `DrawBitmap` and only `overlay_shapes` are
    /// rendered on top. On cache miss, `build_base()` is rendered directly onto the HWND target,
    /// copied to the reusable GPU bitmap via `CopyFromRenderTarget`, and `overlay_shapes` are
    /// drawn on top in the same `BeginDraw`/`EndDraw` pass.
    pub fn draw_with_cached_base<F>(
        &mut self,
        base_key: u64,
        build_base: F,
        overlay_shapes: &[Shape],
    ) -> Result<()>
    where
        F: FnOnce() -> Vec<Shape>,
    {
        let hwnd = self
            .target
            .as_ref()
            .ok_or_else(|| anyhow!("D2dRenderer::draw_with_cached_base called before attach(hwnd)"))?
            .hwnd;

        let mut build_opt = Some(build_base);
        let mut built_base: Option<Vec<Shape>> = None;
        if !self.has_cached_base(base_key) {
            if let Some(f) = build_opt.take() {
                built_base = Some(f());
            }
        }

        let res = {
            let target = self.target.as_mut().expect("target present");
            draw_frame_with_cached_base(
                &mut self.indep,
                &mut target.resources,
                &mut self.scratch,
                self.clear_color,
                target.pixel_size,
                self.dpi,
                base_key,
                built_base.as_deref().unwrap_or(&[]),
                overlay_shapes,
            )
        };

        match res {
            Ok(()) => Ok(()),
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => {
                self.attach(hwnd)?;
                if built_base.is_none() {
                    if let Some(f) = build_opt.take() {
                        built_base = Some(f());
                    }
                }
                let target = self.target.as_mut().expect("recreated target present");
                draw_frame_with_cached_base(
                    &mut self.indep,
                    &mut target.resources,
                    &mut self.scratch,
                    self.clear_color,
                    target.pixel_size,
                    self.dpi,
                    base_key,
                    built_base.as_deref().unwrap_or(&[]),
                    overlay_shapes,
                )
                .context("Direct2D cached-base draw failed after target recreation")
            }
            Err(err) => Err(err).context("Direct2D cached-base draw failed"),
        }
    }

    /// Update the render target DPI (e.g. from `GetDpiForWindow` or `WM_DPICHANGED`).
    pub fn set_dpi(&mut self, dpi: f32) {
        if !dpi.is_finite() || dpi <= 0.0 {
            return;
        }
        self.dpi = dpi;
        if let Some(target) = self.target.as_ref() {
            unsafe {
                target.hwnd_rt.SetDpi(dpi, dpi);
            }
        }
    }

    /// Draw a complete frame of portable [`Shape`] primitives to the attached HWND.
    ///
    /// Automatically recreates the HWND render target once if Direct2D reports
    /// `D2DERR_RECREATE_TARGET` (e.g. after a GPU driver reset or display switch).
    pub fn draw(&mut self, shapes: &[Shape]) -> Result<()> {
        let hwnd = self
            .target
            .as_ref()
            .ok_or_else(|| anyhow!("D2dRenderer::draw called before attach(hwnd)"))?
            .hwnd;

        let res = {
            let target = self.target.as_mut().expect("target present");
            draw_frame(
                &mut self.indep,
                &mut target.resources,
                &mut self.scratch,
                self.clear_color,
                shapes,
            )
        };

        match res {
            Ok(()) => Ok(()),
            Err(err) if err.code() == D2DERR_RECREATE_TARGET => {
                // Rebuild only the per-target GPU resources and retry the frame once.
                self.attach(hwnd)?;
                let target = self.target.as_mut().expect("recreated target present");
                draw_frame(
                    &mut self.indep,
                    &mut target.resources,
                    &mut self.scratch,
                    self.clear_color,
                    shapes,
                )
                .context("Direct2D draw failed after target recreation")
            }
            Err(err) => Err(err).context("Direct2D draw failed"),
        }
    }

    /// Render `shapes` offscreen into a PNG file via a WIC bitmap render target.
    ///
    /// - `size` is in device-independent pixels `(width_dip, height_dip)`.
    /// - `dpi` scales the bitmap pixel dimensions (`96.0` = 1:1 DIP to px; `144.0` = 1.5x).
    /// - Returns `Ok(additive_active)` indicating whether `D2D1_PRIMITIVE_BLEND_ADD` was used.
    pub fn render_to_png(
        &mut self,
        shapes: &[Shape],
        size: (u32, u32),
        dpi: f32,
        path: &Path,
    ) -> Result<bool> {
        let _com = ScopedCom::init()?;
        let safe_dpi = if dpi.is_finite() && dpi > 0.0 {
            dpi
        } else {
            96.0
        };
        let scale = safe_dpi / 96.0;
        let pixel_w = ((size.0.max(1) as f32) * scale).round().max(1.0) as u32;
        let pixel_h = ((size.1.max(1) as f32) * scale).round().max(1.0) as u32;

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create_dir_all({})", parent.display()))?;
            }
        }

        unsafe {
            let wic: IWICImagingFactory =
                CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)
                    .context("CoCreateInstance(CLSID_WICImagingFactory) failed")?;

            let bitmap = wic
                .CreateBitmap(
                    pixel_w,
                    pixel_h,
                    &GUID_WICPixelFormat32bppPBGRA,
                    WICBitmapCacheOnLoad,
                )
                .context("IWICImagingFactory::CreateBitmap failed")?;

            let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
                r#type: if self.force_software {
                    D2D1_RENDER_TARGET_TYPE_SOFTWARE
                } else {
                    D2D1_RENDER_TARGET_TYPE_DEFAULT
                },
                pixelFormat: D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                },
                dpiX: safe_dpi,
                dpiY: safe_dpi,
                usage: D2D1_RENDER_TARGET_USAGE_NONE,
                minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
            };

            let wic_rt = self
                .indep
                .d2d_factory
                .CreateWicBitmapRenderTarget(&bitmap, &rt_props)
                .context("CreateWicBitmapRenderTarget failed")?;

            let mut target_res = TargetResources::new(wic_rt)?;
            let additive_active = target_res.dc.is_some();
            if !additive_active && !self.additive_fallback_reported {
                self.additive_fallback_reported = true;
                eprintln!(
                    "netwatch::ui::d2d: WIC target lacks ID2D1DeviceContext; falling back to Normal blend"
                );
            }

            draw_frame(
                &mut self.indep,
                &mut target_res,
                &mut self.scratch,
                self.clear_color,
                shapes,
            )
            .context("draw_frame on WIC render target failed")?;

            // Drop the D2D target before encoding so all software/WIC flushes are complete.
            drop(target_res);

            let stream = wic.CreateStream().context("WIC CreateStream failed")?;
            let path_h = HSTRING::from(path.as_os_str());
            stream
                .InitializeFromFilename(PCWSTR(path_h.as_ptr()), GENERIC_WRITE.0)
                .with_context(|| format!("WIC InitializeFromFilename({}) failed", path.display()))?;

            let encoder = wic
                .CreateEncoder(&GUID_ContainerFormatPng, std::ptr::null())
                .context("WIC CreateEncoder(PNG) failed")?;
            encoder.Initialize(&stream, WICBitmapEncoderNoCache)?;

            let mut frame_opt: Option<IWICBitmapFrameEncode> = None;
            let mut props_opt: Option<IPropertyBag2> = None;
            encoder.CreateNewFrame(&mut frame_opt, &mut props_opt)?;
            let frame = frame_opt.ok_or_else(|| anyhow!("WIC CreateNewFrame returned None"))?;
            frame.Initialize(props_opt.as_ref())?;
            frame.SetSize(pixel_w, pixel_h)?;
            let mut fmt_guid = GUID_WICPixelFormat32bppPBGRA;
            frame.SetPixelFormat(&mut fmt_guid)?;
            frame.WriteSource(&bitmap, std::ptr::null())?;
            frame.Commit()?;
            encoder.Commit()?;

            Ok(additive_active)
        }
    }
}

/// Standalone convenience helper: render `shapes` offscreen to a PNG file via WIC + Direct2D.
///
/// `size` is in DIPs `(width, height)`. At `dpi = 96.0`, the PNG is `width × height` pixels.
/// For rendering several PNGs in a row, reuse a [`D2dRenderer`] via [`D2dRenderer::render_to_png`].
pub fn render_png(shapes: &[Shape], size: (u32, u32), dpi: f32, path: &Path) -> Result<()> {
    let mut renderer = D2dRenderer::new()?;
    let _ = renderer.render_to_png(shapes, size, dpi, path)?;
    Ok(())
}

// ============================================================================
// Internal target creation & COM lifetime guard
// ============================================================================

fn create_hwnd_target(
    factory: &ID2D1Factory1,
    hwnd: HWND,
    dpi: f32,
    force_software: bool,
) -> Result<HwndTarget> {
    unsafe {
        let mut rc = RECT::default();
        GetClientRect(hwnd, &mut rc).context("GetClientRect failed")?;
        let pixel_size = D2D_SIZE_U {
            width: (rc.right - rc.left).max(1) as u32,
            height: (rc.bottom - rc.top).max(1) as u32,
        };

        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: pixel_size,
            // Present immediately without stalling `WM_SIZE` or double-waiting with `DwmFlush()`;
            // DWM desktop composition on Windows 10/11 prevents tearing automatically.
            presentOptions: D2D1_PRESENT_OPTIONS_IMMEDIATELY,
        };

        // Try explicit hardware acceleration first so Auto effects mode can distinguish a real
        // GPU render target from a WARP software fallback without loading DXGI/D3D11 directly.
        let make_rt_props = |rt_type| D2D1_RENDER_TARGET_PROPERTIES {
            r#type: rt_type,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_IGNORE,
            },
            dpiX: dpi,
            dpiY: dpi,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };

        let (hwnd_rt, hardware_accelerated) = if force_software {
            let rt_props = make_rt_props(D2D1_RENDER_TARGET_TYPE_SOFTWARE);
            let rt = factory
                .CreateHwndRenderTarget(&rt_props, &hwnd_props)
                .context("CreateHwndRenderTarget(SOFTWARE) failed")?;
            (rt, false)
        } else {
            let hw_props = make_rt_props(D2D1_RENDER_TARGET_TYPE_HARDWARE);
            match factory.CreateHwndRenderTarget(&hw_props, &hwnd_props) {
                Ok(rt) => (rt, true),
                Err(_) => {
                    let sw_props = make_rt_props(D2D1_RENDER_TARGET_TYPE_SOFTWARE);
                    let rt = factory
                        .CreateHwndRenderTarget(&sw_props, &hwnd_props)
                        .context("CreateHwndRenderTarget(SOFTWARE fallback) failed")?;
                    (rt, false)
                }
            }
        };
        let base_rt: ID2D1RenderTarget = hwnd_rt.cast()?;
        let resources = TargetResources::new(base_rt)?;

        Ok(HwndTarget {
            hwnd,
            hwnd_rt,
            resources,
            hardware_accelerated,
            pixel_size: (pixel_size.width, pixel_size.height),
        })
    }
}

/// Ensures COM is initialized on the current thread for WIC without clobbering an existing apartment.
struct ScopedCom {
    should_uninit: bool,
}

impl ScopedCom {
    fn init() -> Result<Self> {
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            // Thread is already in an MTA apartment; WIC works fine, do not uninitialize it.
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(anyhow!("CoInitializeEx failed: {hr:?}"))
        }
    }
}

impl Drop for ScopedCom {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

// ============================================================================
// Core Shape -> Direct2D drawing engine
// ============================================================================

#[inline]
fn to_d2d_color(c: Color) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: c.r,
        g: c.g,
        b: c.b,
        a: c.a,
    }
}

#[inline]
fn to_vec2(p: Point) -> Vector2 {
    Vector2 { x: p.x, y: p.y }
}

/// Three-layer wider low-alpha strokes used when `Stroke::glow_halo == true`.
/// Mimics HTML Canvas `shadowBlur` without allocating an offscreen Gaussian blur bitmap.
const HALO_LAYERS: [(f32, f32); 3] = [(11.0, 0.045), (6.0, 0.085), (3.0, 0.16)];

fn halo_alpha_scale(base_alpha: f32) -> f32 {
    if base_alpha < 0.5 {
        (base_alpha * 2.0).clamp(0.0, 1.0)
    } else {
        1.0
    }
}

fn draw_frame(
    indep: &mut DeviceIndependent,
    res: &mut TargetResources,
    scratch: &mut DrawScratch,
    clear_color: Color,
    shapes: &[Shape],
) -> windows::core::Result<()> {
    unsafe {
        res.rt.BeginDraw();
        res.rt.SetTransform(&Matrix3x2::identity());
        res.rt.Clear(Some(&to_d2d_color(clear_color)));

        let mut current_blend = BlendMode::Normal;
        scratch.clip_stack.clear();
        if let Some(ctx) = &res.dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        for shape in shapes {
            draw_shape(indep, res, scratch, shape, &mut current_blend);
        }

        // Balance any unclosed clips before EndDraw so the target never faults.
        while let Some(axis_aligned) = scratch.clip_stack.pop() {
            if axis_aligned {
                res.rt.PopAxisAlignedClip();
            } else {
                res.rt.PopLayer();
            }
        }

        // Always restore SOURCE_OVER before EndDraw so the target stays in a clean state.
        if let Some(ctx) = &res.dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        res.rt.EndDraw(None, None)
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_frame_overview_cached(
    indep: &mut DeviceIndependent,
    res: &mut TargetResources,
    scratch: &mut DrawScratch,
    clear_color: Color,
    pixel_size: (u32, u32),
    dpi: f32,
    base_key: u64,
    base_shapes: &[Shape],
    strip_meta: Option<(u64, Rect, (f32, f32), (u32, u32), Point, BlendMode)>,
    strip_shapes: &[Shape],
    overlay_shapes: &[Shape],
) -> windows::core::Result<()> {
    // 1. Update the offscreen Events/s scrolling strip BEFORE BeginDraw on the main target
    //    (only runs once per 1-second snapshot when `strip_key` changes).
    let mut strip_bmp_to_draw: Option<(Rect, (f32, f32), Point, BlendMode, ID2D1Bitmap)> = None;
    if let Some((strip_key, clip_rect, strip_dip, strip_px, draw_origin, blend)) = strip_meta {
        let needs_rebake = res.cached_strip_key != Some((strip_key, strip_px))
            || res
                .strip_target
                .as_ref()
                .is_none_or(|(sz, _, _)| *sz != strip_px);
        if needs_rebake && strip_px.0 > 0 && strip_px.1 > 0 {
            let need_new_rt = res
                .strip_target
                .as_ref()
                .is_none_or(|(sz, _, _)| *sz != strip_px);
            if need_new_rt {
                let pixel_fmt = D2D1_PIXEL_FORMAT {
                    format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
                };
                if let Ok(compat) = unsafe {
                    res.rt.CreateCompatibleRenderTarget(
                        Some(&D2D_SIZE_F {
                            width: strip_dip.0,
                            height: strip_dip.1,
                        }),
                        Some(&D2D_SIZE_U {
                            width: strip_px.0,
                            height: strip_px.1,
                        }),
                        Some(&pixel_fmt),
                        D2D1_COMPATIBLE_RENDER_TARGET_OPTIONS_NONE,
                    )
                } {
                    if let Ok(base_rt) = compat.cast::<ID2D1RenderTarget>() {
                        if let Ok(strip_res) = TargetResources::new(base_rt) {
                            res.strip_target = Some((strip_px, compat, Box::new(strip_res)));
                        }
                    }
                }
            }
            if let Some((_, _, strip_res)) = res.strip_target.as_mut() {
                let transparent = Color::rgba8(0, 0, 0, 0.0);
                if draw_frame(indep, strip_res, scratch, transparent, strip_shapes).is_ok() {
                    res.cached_strip_key = Some((strip_key, strip_px));
                }
            }
        }
        if let Some((_, compat, _)) = res.strip_target.as_ref() {
            if let Ok(bmp) = unsafe { compat.GetBitmap() } {
                strip_bmp_to_draw = Some((clip_rect, strip_dip, draw_origin, blend, bmp));
            }
        }
    }

    let hit_bmp = res
        .cached_base
        .as_ref()
        .filter(|(k, sz, _)| *k == base_key && *sz == pixel_size)
        .map(|(_, _, b)| b.clone());

    unsafe {
        res.rt.BeginDraw();
        res.rt.SetTransform(&Matrix3x2::identity());

        let mut current_blend = BlendMode::Normal;
        scratch.clip_stack.clear();
        if let Some(ctx) = &res.dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        if let Some(bmp) = hit_bmp {
            let sz_dip = res.rt.GetSize();
            let dest = D2D_RECT_F {
                left: 0.0,
                top: 0.0,
                right: sz_dip.width,
                bottom: sz_dip.height,
            };
            res.rt.DrawBitmap(
                &bmp,
                Some(&dest),
                1.0,
                D2D1_BITMAP_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                None,
            );
        } else {
            res.rt.Clear(Some(&to_d2d_color(clear_color)));
            for shape in base_shapes {
                draw_shape(indep, res, scratch, shape, &mut current_blend);
            }
            while let Some(axis_aligned) = scratch.clip_stack.pop() {
                if axis_aligned {
                    res.rt.PopAxisAlignedClip();
                } else {
                    res.rt.PopLayer();
                }
            }
            if let Some(ctx) = &res.dc {
                ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
            }
            current_blend = BlendMode::Normal;

            if pixel_size.0 > 0 && pixel_size.1 > 0 && res.rt.Flush(None, None).is_ok() {
                let reuse_bmp = res
                    .cached_base
                    .as_ref()
                    .filter(|(_, sz, _)| *sz == pixel_size)
                    .map(|(_, _, b)| b.clone());
                let bmp_opt = reuse_bmp.or_else(|| {
                    let props = D2D1_BITMAP_PROPERTIES {
                        pixelFormat: D2D1_PIXEL_FORMAT {
                            format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            alphaMode: D2D1_ALPHA_MODE_IGNORE,
                        },
                        dpiX: dpi,
                        dpiY: dpi,
                    };
                    res.rt
                        .CreateBitmap(
                            D2D_SIZE_U {
                                width: pixel_size.0,
                                height: pixel_size.1,
                            },
                            None,
                            0,
                            &props,
                        )
                        .ok()
                });
                if let Some(bmp) = bmp_opt {
                    if bmp.CopyFromRenderTarget(None, &res.rt, None).is_ok() {
                        res.cached_base = Some((base_key, pixel_size, bmp));
                    }
                }
            }
        }

        // 2. Blit the cached Events/s scrolling strip clipped to plot_rect (hardware scissor).
        if let Some((clip_rect, strip_dip, draw_origin, blend, bmp)) = strip_bmp_to_draw {
            let clip = D2D_RECT_F {
                left: clip_rect.x,
                top: clip_rect.y,
                right: clip_rect.x + clip_rect.w,
                bottom: clip_rect.y + clip_rect.h,
            };
            res.rt.PushAxisAlignedClip(&clip, D2D1_ANTIALIAS_MODE_ALIASED);
            set_blend(res, blend, &mut current_blend);
            let dest = D2D_RECT_F {
                left: draw_origin.x,
                top: draw_origin.y,
                right: draw_origin.x + strip_dip.0,
                bottom: draw_origin.y + strip_dip.1,
            };
            res.rt.DrawBitmap(
                &bmp,
                Some(&dest),
                1.0,
                D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                None,
            );
            res.rt.PopAxisAlignedClip();
        }

        // 3. Draw lightweight dynamic overlay shapes (lost bands, marks, legend, pulses, hover).
        for shape in overlay_shapes {
            draw_shape(indep, res, scratch, shape, &mut current_blend);
        }
        while let Some(axis_aligned) = scratch.clip_stack.pop() {
            if axis_aligned {
                res.rt.PopAxisAlignedClip();
            } else {
                res.rt.PopLayer();
            }
        }
        if let Some(ctx) = &res.dc {
            ctx.SetPrimitiveBlend(D2D1_PRIMITIVE_BLEND_SOURCE_OVER);
        }

        res.rt.EndDraw(None, None)
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_frame_with_cached_base(
    indep: &mut DeviceIndependent,
    res: &mut TargetResources,
    scratch: &mut DrawScratch,
    clear_color: Color,
    pixel_size: (u32, u32),
    dpi: f32,
    base_key: u64,
    base_shapes: &[Shape],
    overlay_shapes: &[Shape],
) -> windows::core::Result<()> {
    draw_frame_overview_cached(
        indep,
        res,
        scratch,
        clear_color,
        pixel_size,
        dpi,
        base_key,
        base_shapes,
        None,
        &[],
        overlay_shapes,
    )
}

fn set_blend(res: &TargetResources, target: BlendMode, current: &mut BlendMode) {
    if *current == target {
        return;
    }
    if let Some(ctx) = &res.dc {
        let d2d_blend = match target {
            BlendMode::Normal => D2D1_PRIMITIVE_BLEND_SOURCE_OVER,
            BlendMode::Additive => D2D1_PRIMITIVE_BLEND_ADD,
        };
        unsafe {
            ctx.SetPrimitiveBlend(d2d_blend);
        }
    }
    *current = target;
}

fn draw_shape(
    indep: &mut DeviceIndependent,
    res: &mut TargetResources,
    scratch: &mut DrawScratch,
    shape: &Shape,
    current_blend: &mut BlendMode,
) {
    match shape {
        Shape::Line {
            from,
            to,
            color,
            width,
            dash,
            blend,
        } => {
            if *width <= 0.0 {
                return;
            }
            set_blend(res, *blend, current_blend);
            unsafe {
                res.solid.SetColor(&to_d2d_color(*color));
                res.rt.DrawLine(
                    to_vec2(*from),
                    to_vec2(*to),
                    &res.solid,
                    *width,
                    Some(indep.stroke_style(*dash)),
                );
            }
        }
        Shape::Polyline {
            points,
            stroke,
            blend,
        } => {
            if points.len() < 2 || stroke.width <= 0.0 {
                return;
            }
            set_blend(res, *blend, current_blend);
            // Build one PathGeometry rather than calling DrawLine per segment so translucent
            // additive polylines never double-blend at shared vertices.
            if let Some(geo) = build_polyline_geometry(&indep.d2d_factory, points, &mut scratch.points)
            {
                stroke_geometry(indep, res, &mut scratch.stops, &geo, stroke);
            }
        }
        Shape::Path {
            start,
            segments,
            closed,
            fill,
            stroke,
            blend,
        } => {
            if segments.is_empty() || (fill.is_none() && stroke.is_none()) {
                return;
            }
            set_blend(res, *blend, current_blend);
            if let Some(geo) = build_path_geometry(
                &indep.d2d_factory,
                *start,
                segments,
                *closed,
                fill.is_some(),
            ) {
                if let Some(fill_brush) = fill {
                    if let Some(d2d_brush) = res.resolve_brush(fill_brush, &mut scratch.stops) {
                        unsafe {
                            res.rt.FillGeometry(&geo, &d2d_brush, None);
                        }
                    }
                }
                if let Some(st) = stroke {
                    if st.width > 0.0 {
                        stroke_geometry(indep, res, &mut scratch.stops, &geo, st);
                    }
                }
            }
        }
        Shape::Rect {
            x,
            y,
            w,
            h,
            fill,
            stroke,
            blend,
        } => {
            if *w <= 0.0 || *h <= 0.0 {
                return;
            }
            set_blend(res, *blend, current_blend);
            let rect = D2D_RECT_F {
                left: *x,
                top: *y,
                right: x + w,
                bottom: y + h,
            };
            if let Some(fill_brush) = fill {
                if let Some(d2d_brush) = res.resolve_brush(fill_brush, &mut scratch.stops) {
                    unsafe {
                        res.rt.FillRectangle(&rect, &d2d_brush);
                    }
                }
            }
            if let Some(st) = stroke {
                if st.width > 0.0 {
                    stroke_rect(indep, res, &mut scratch.stops, &rect, st);
                }
            }
        }
        Shape::RoundRect {
            x,
            y,
            w,
            h,
            radius,
            fill,
            stroke,
            blend,
        } => {
            if *w <= 0.0 || *h <= 0.0 {
                return;
            }
            set_blend(res, *blend, current_blend);
            let r = radius.max(0.0).min(w.min(*h) * 0.5);
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: *x,
                    top: *y,
                    right: x + w,
                    bottom: y + h,
                },
                radiusX: r,
                radiusY: r,
            };
            if let Some(fill_brush) = fill {
                if let Some(d2d_brush) = res.resolve_brush(fill_brush, &mut scratch.stops) {
                    unsafe {
                        res.rt.FillRoundedRectangle(&rr, &d2d_brush);
                    }
                }
            }
            if let Some(st) = stroke {
                if st.width > 0.0 {
                    stroke_round_rect(indep, res, &mut scratch.stops, &rr, st);
                }
            }
        }
        Shape::Circle {
            center,
            radius,
            fill,
            stroke,
            blend,
        } => {
            if *radius <= 0.0 {
                return;
            }
            set_blend(res, *blend, current_blend);
            let ellipse = D2D1_ELLIPSE {
                point: to_vec2(*center),
                radiusX: *radius,
                radiusY: *radius,
            };
            if let Some(fill_brush) = fill {
                if let Some(d2d_brush) = res.resolve_brush(fill_brush, &mut scratch.stops) {
                    unsafe {
                        res.rt.FillEllipse(&ellipse, &d2d_brush);
                    }
                }
            }
            if let Some(st) = stroke {
                if st.width > 0.0 {
                    stroke_ellipse(indep, res, &mut scratch.stops, &ellipse, st);
                }
            }
        }
        Shape::Text {
            pos,
            text,
            size,
            weight,
            color,
            align,
        } => {
            if text.is_empty() || *size <= 0.0 {
                return;
            }
            // Text always renders with normal alpha compositing so labels remain legible.
            set_blend(res, BlendMode::Normal, current_blend);
            draw_text(indep, res, &mut scratch.utf16, *pos, text, *size, *weight, *color, *align);
        }
        Shape::Image {
            asset,
            rect,
            opacity,
            dark_theme,
            blur_sigma,
        } => {
            if rect.w <= 0.0 || rect.h <= 0.0 || *opacity <= 0.0 {
                return;
            }
            set_blend(res, BlendMode::Normal, current_blend);
            let key = ImageKey {
                asset: *asset,
                dark_theme: *dark_theme,
            };
            draw_image(indep, res, key, *rect, *opacity, *blur_sigma);
        }
        Shape::PushClipRoundRect { rect, radius } => {
            if rect.w <= 0.0 || rect.h <= 0.0 {
                return;
            }
            if *radius <= 0.01 {
                let bounds = D2D_RECT_F {
                    left: rect.x,
                    top: rect.y,
                    right: rect.x + rect.w,
                    bottom: rect.y + rect.h,
                };
                unsafe {
                    res.rt.PushAxisAlignedClip(&bounds, D2D1_ANTIALIAS_MODE_ALIASED);
                }
                scratch.clip_stack.push(true);
            } else {
                let layer_depth = scratch.clip_stack.iter().filter(|&&aa| !aa).count();
                if push_round_rect_clip(&indep.d2d_factory, res, layer_depth, *rect, *radius) {
                    scratch.clip_stack.push(false);
                }
            }
        }
        Shape::PopClip => {
            if let Some(axis_aligned) = scratch.clip_stack.pop() {
                unsafe {
                    if axis_aligned {
                        res.rt.PopAxisAlignedClip();
                    } else {
                        res.rt.PopLayer();
                    }
                }
            }
        }
    }
}

/// Decode an embedded PNG byte slice into 32bpp premultiplied BGRA via WIC.
fn decode_png_wic(bytes: &[u8]) -> Result<DecodedImage> {
    let _com = ScopedCom::init()?;
    unsafe {
        let wic: IWICImagingFactory =
            CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER)
                .context("CoCreateInstance(CLSID_WICImagingFactory) failed")?;
        let stream = wic.CreateStream().context("WIC CreateStream failed")?;
        stream
            .InitializeFromMemory(bytes)
            .context("WIC InitializeFromMemory failed")?;
        let decoder = wic
            .CreateDecoderFromStream(&stream, std::ptr::null(), WICDecodeMetadataCacheOnLoad)
            .context("WIC CreateDecoderFromStream failed")?;
        let frame = decoder.GetFrame(0).context("WIC GetFrame(0) failed")?;

        let mut width = 0u32;
        let mut height = 0u32;
        frame
            .GetSize(&mut width, &mut height)
            .context("WIC GetSize failed")?;
        if width == 0 || height == 0 {
            return Err(anyhow!("WIC decoded zero-sized image"));
        }

        let converter = wic
            .CreateFormatConverter()
            .context("WIC CreateFormatConverter failed")?;
        converter
            .Initialize(
                &frame,
                &GUID_WICPixelFormat32bppPBGRA,
                WICBitmapDitherTypeNone,
                None,
                0.0,
                WICBitmapPaletteTypeMedianCut,
            )
            .context("WIC FormatConverter::Initialize failed")?;

        let stride = width.saturating_mul(4);
        let mut pbgra = vec![0u8; stride.saturating_mul(height) as usize];
        converter
            .CopyPixels(std::ptr::null(), stride, &mut pbgra)
            .context("WIC CopyPixels failed")?;

        Ok(DecodedImage {
            width,
            height,
            pbgra,
        })
    }
}

/// Apply the exact CSS color filter chain from `design/mockup/index.html` to a PBGRA buffer:
/// - Dark `Logo`: `invert(1)` (black eye lines → crisp white, red star → glowing cyan)
/// - Dark `EyeBg`: `invert(1) sepia(1) hue-rotate(160deg) saturate(3) brightness(1.1)`
/// - Light `Logo`: original dark line art + red star (already crisp on light backgrounds)
/// - Light `EyeBg`: soft slate-blue tint so frosted white panels stay airy and readable.
fn tint_pbgra(pbgra: &mut [u8], asset: ImageAsset, dark_theme: bool) {
    if asset == ImageAsset::Logo && !dark_theme {
        return;
    }

    // Precomputed constants for W3C CSS `hue-rotate(160deg)`.
    let rad = 160.0_f32.to_radians();
    let (s, c) = rad.sin_cos();
    let hr00 = 0.213 + 0.787 * c - 0.213 * s;
    let hr01 = 0.715 - 0.715 * c - 0.715 * s;
    let hr02 = 0.072 - 0.072 * c + 0.928 * s;
    let hr10 = 0.213 - 0.213 * c + 0.143 * s;
    let hr11 = 0.715 + 0.285 * c + 0.140 * s;
    let hr12 = 0.072 - 0.072 * c - 0.283 * s;
    let hr20 = 0.213 - 0.213 * c - 0.787 * s;
    let hr21 = 0.715 - 0.715 * c + 0.715 * s;
    let hr22 = 0.072 + 0.928 * c + 0.072 * s;

    // W3C CSS `saturate(3.0)`.
    const SAT: f32 = 3.0;
    const S00: f32 = 0.213 + 0.787 * SAT;
    const S01: f32 = 0.715 - 0.715 * SAT;
    const S02: f32 = 0.072 - 0.072 * SAT;
    const S10: f32 = 0.213 - 0.213 * SAT;
    const S11: f32 = 0.715 + 0.285 * SAT;
    const S12: f32 = 0.072 - 0.072 * SAT;
    const S20: f32 = 0.213 - 0.213 * SAT;
    const S21: f32 = 0.715 - 0.715 * SAT;
    const S22: f32 = 0.072 + 0.928 * SAT;

    for px in pbgra.chunks_exact_mut(4) {
        let a_u8 = px[3];
        if a_u8 == 0 {
            continue;
        }
        let a = a_u8 as f32 / 255.0;
        // Un-premultiply before color matrix ops.
        let mut r = (px[2] as f32 / 255.0 / a).clamp(0.0, 1.0);
        let mut g = (px[1] as f32 / 255.0 / a).clamp(0.0, 1.0);
        let mut b = (px[0] as f32 / 255.0 / a).clamp(0.0, 1.0);

        match (asset, dark_theme) {
            (ImageAsset::Logo, true) => {
                // CSS `invert(1)` turns black lines white and the red center star bright cyan.
                r = 1.0 - r;
                g = 1.0 - g;
                b = 1.0 - b;
            }
            (ImageAsset::EyeBg, true) => {
                // 1. invert(1)
                let (ir, ig, ib) = (1.0 - r, 1.0 - g, 1.0 - b);
                // 2. sepia(1)
                let sr = (0.393 * ir + 0.769 * ig + 0.189 * ib).clamp(0.0, 1.0);
                let sg = (0.349 * ir + 0.686 * ig + 0.168 * ib).clamp(0.0, 1.0);
                let sb = (0.272 * ir + 0.534 * ig + 0.131 * ib).clamp(0.0, 1.0);
                // 3. hue-rotate(160deg)
                let hrr = (hr00 * sr + hr01 * sg + hr02 * sb).clamp(0.0, 1.0);
                let hrg = (hr10 * sr + hr11 * sg + hr12 * sb).clamp(0.0, 1.0);
                let hrb = (hr20 * sr + hr21 * sg + hr22 * sb).clamp(0.0, 1.0);
                // 4. saturate(3)
                let tr = (S00 * hrr + S01 * hrg + S02 * hrb).clamp(0.0, 1.0);
                let tg = (S10 * hrr + S11 * hrg + S12 * hrb).clamp(0.0, 1.0);
                let tb = (S20 * hrr + S21 * hrg + S22 * hrb).clamp(0.0, 1.0);
                // 5. brightness(1.1)
                r = (tr * 1.1).clamp(0.0, 1.0);
                g = (tg * 1.1).clamp(0.0, 1.0);
                b = (tb * 1.1).clamp(0.0, 1.0);
            }
            (ImageAsset::EyeBg, false) => {
                // Soft cool steel-blue watermark for light theme.
                let is_star = (r - g).max(0.0);
                r = 0.18 + is_star * 0.12;
                g = 0.44 + is_star * 0.16;
                b = 0.72 + is_star * 0.20;
            }
            (ImageAsset::Logo, false) => {}
        }

        // Re-premultiply back into BGRA order.
        px[2] = (r * a * 255.0).round().clamp(0.0, 255.0) as u8;
        px[1] = (g * a * 255.0).round().clamp(0.0, 255.0) as u8;
        px[0] = (b * a * 255.0).round().clamp(0.0, 255.0) as u8;
    }
}

fn push_round_rect_clip(
    factory: &ID2D1Factory1,
    res: &mut TargetResources,
    clip_depth: usize,
    rect: Rect,
    radius: f32,
) -> bool {
    let r = radius.max(0.0).min(rect.w.min(rect.h) * 0.5);
    let bounds = D2D_RECT_F {
        left: rect.x,
        top: rect.y,
        right: rect.x + rect.w,
        bottom: rect.y + rect.h,
    };
    let rr = D2D1_ROUNDED_RECT {
        rect: bounds,
        radiusX: r,
        radiusY: r,
    };
    let pooled_layer = res.layer_for_depth(clip_depth);
    unsafe {
        let Ok(geo) = factory.CreateRoundedRectangleGeometry(&rr) else {
            return false;
        };
        let Ok(mask): windows::core::Result<ID2D1Geometry> = geo.cast() else {
            return false;
        };
        let params = D2D1_LAYER_PARAMETERS {
            contentBounds: bounds,
            geometricMask: ManuallyDrop::new(Some(mask)),
            maskAntialiasMode: D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
            maskTransform: Matrix3x2::identity(),
            opacity: 1.0,
            opacityBrush: ManuallyDrop::new(None),
            layerOptions: D2D1_LAYER_OPTIONS_NONE,
        };
        res.rt.PushLayer(&params, pooled_layer.as_ref());
        // Drop the ManuallyDrop COM interface wrapper now that Direct2D has copied/ref-counted it.
        drop(ManuallyDrop::into_inner(params.geometricMask));
        drop(ManuallyDrop::into_inner(params.opacityBrush));
        true
    }
}

fn draw_image(
    indep: &mut DeviceIndependent,
    res: &mut TargetResources,
    key: ImageKey,
    rect: Rect,
    opacity: f32,
    blur_sigma: f32,
) {
    let Some(bmp) = res.resolve_bitmap(indep, key) else {
        return;
    };
    let opacity = opacity.clamp(0.0, 1.0);
    let dest = D2D_RECT_F {
        left: rect.x,
        top: rect.y,
        right: rect.x + rect.w,
        bottom: rect.y + rect.h,
    };

    if blur_sigma > 0.0 {
        let bmp_size = unsafe { bmp.GetSize() };
        if bmp_size.width > 0.0 && bmp_size.height > 0.0 {
            let sx = rect.w / bmp_size.width;
            // Convert desired blur radius in screen DIP into bitmap pixel space.
            let local_sigma = (blur_sigma / sx.max(0.05)).clamp(0.1, 250.0);

            // Fast path: draw a cached pre-blurred bitmap directly with native `opacity`
            // (zero per-frame Gaussian blur work and zero nested opacity `PushLayer`).
            if let Some(cached) = res.resolve_blurred_bitmap(indep, key, local_sigma) {
                let pad_x = cached.pad_u * rect.w;
                let pad_y = cached.pad_v * rect.h;
                let expanded_dest = D2D_RECT_F {
                    left: rect.x - pad_x,
                    top: rect.y - pad_y,
                    right: rect.x + rect.w + pad_x,
                    bottom: rect.y + rect.h + pad_y,
                };
                unsafe {
                    res.rt.DrawBitmap(
                        &cached.bmp,
                        Some(&expanded_dest),
                        opacity,
                        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                        None,
                    );
                }
                return;
            }

            // Fallback path if compatible render target creation is unavailable.
            if let (Some(dc), Some(blur)) = (&res.dc, &res.blur_effect) {
                unsafe {
                    let sy = rect.h / bmp_size.height;
                    blur.SetInput(0, &bmp, true);
                    let _ = blur.SetValue(
                        D2D1_GAUSSIANBLUR_PROP_STANDARD_DEVIATION.0 as u32,
                        D2D1_PROPERTY_TYPE_FLOAT,
                        &local_sigma.to_le_bytes(),
                    );
                    if let Ok(output) = blur.GetOutput() {
                        let need_opacity_layer = opacity < 0.999;
                        if need_opacity_layer {
                            let pad = blur_sigma * 3.0 + 16.0;
                            let params = D2D1_LAYER_PARAMETERS {
                                contentBounds: D2D_RECT_F {
                                    left: rect.x - pad,
                                    top: rect.y - pad,
                                    right: rect.x + rect.w + pad,
                                    bottom: rect.y + rect.h + pad,
                                },
                                geometricMask: ManuallyDrop::new(None),
                                maskAntialiasMode: D2D1_ANTIALIAS_MODE_PER_PRIMITIVE,
                                maskTransform: Matrix3x2::identity(),
                                opacity,
                                opacityBrush: ManuallyDrop::new(None),
                                layerOptions: D2D1_LAYER_OPTIONS_NONE,
                            };
                            res.rt.PushLayer(&params, None);
                            drop(ManuallyDrop::into_inner(params.geometricMask));
                            drop(ManuallyDrop::into_inner(params.opacityBrush));
                        }
                        let xform = Matrix3x2 {
                            m11: sx,
                            m12: 0.0,
                            m21: 0.0,
                            m22: sy,
                            m31: rect.x,
                            m32: rect.y,
                        };
                        res.rt.SetTransform(&xform);
                        dc.DrawImage(
                            &output,
                            None,
                            None,
                            D2D1_INTERPOLATION_MODE_LINEAR,
                            D2D1_COMPOSITE_MODE_SOURCE_OVER,
                        );
                        res.rt.SetTransform(&Matrix3x2::identity());
                        if need_opacity_layer {
                            res.rt.PopLayer();
                        }
                        return;
                    }
                }
            }
        }
    }

    // Unblurred path (or graceful fallback if ID2D1DeviceContext effects are unavailable).
    unsafe {
        res.rt.DrawBitmap(
            &bmp,
            Some(&dest),
            if blur_sigma > 0.0 {
                opacity * 0.65
            } else {
                opacity
            },
            D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
            None,
        );
    }
}

fn build_polyline_geometry(
    factory: &ID2D1Factory1,
    points: &[Point],
    scratch_pts: &mut Vec<Vector2>,
) -> Option<ID2D1PathGeometry> {
    scratch_pts.clear();
    scratch_pts.reserve(points.len().saturating_sub(1));
    for p in &points[1..] {
        scratch_pts.push(to_vec2(*p));
    }
    unsafe {
        let geo = factory.CreatePathGeometry().ok()?;
        let sink = geo.Open().ok()?;
        sink.BeginFigure(to_vec2(points[0]), D2D1_FIGURE_BEGIN_HOLLOW);
        sink.AddLines(scratch_pts);
        sink.EndFigure(D2D1_FIGURE_END_OPEN);
        sink.Close().ok()?;
        Some(geo.into())
    }
}

fn build_path_geometry(
    factory: &ID2D1Factory1,
    start: Point,
    segments: &[PathSegment],
    closed: bool,
    is_filled: bool,
) -> Option<ID2D1PathGeometry> {
    let fig_begin = if is_filled {
        D2D1_FIGURE_BEGIN_FILLED
    } else {
        D2D1_FIGURE_BEGIN_HOLLOW
    };
    let fig_end = if closed {
        D2D1_FIGURE_END_CLOSED
    } else {
        D2D1_FIGURE_END_OPEN
    };
    unsafe {
        let geo = factory.CreatePathGeometry().ok()?;
        let sink = geo.Open().ok()?;
        sink.BeginFigure(to_vec2(start), fig_begin);
        for seg in segments {
            match seg {
                PathSegment::LineTo(p) => sink.AddLine(to_vec2(*p)),
                PathSegment::CubicTo { c1, c2, end } => {
                    sink.AddBezier(&D2D1_BEZIER_SEGMENT {
                        point1: to_vec2(*c1),
                        point2: to_vec2(*c2),
                        point3: to_vec2(*end),
                    });
                }
            }
        }
        sink.EndFigure(fig_end);
        sink.Close().ok()?;
        Some(geo.into())
    }
}

fn stroke_geometry(
    indep: &DeviceIndependent,
    res: &mut TargetResources,
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
    geo: &ID2D1PathGeometry,
    stroke: &Stroke,
) {
    let style = indep.stroke_style(stroke.dash);
    if stroke.glow_halo {
        if let Brush::Solid(c) = stroke.brush {
            let scale = halo_alpha_scale(c.a);
            for (halo_w, halo_a) in HALO_LAYERS {
                unsafe {
                    res.solid.SetColor(&to_d2d_color(c.with_alpha(halo_a * scale)));
                    res.rt.DrawGeometry(geo, &res.solid, halo_w, Some(style));
                }
            }
        }
    }
    if let Some(brush) = res.resolve_brush(&stroke.brush, scratch_stops) {
        unsafe {
            res.rt.DrawGeometry(geo, &brush, stroke.width, Some(style));
        }
    }
}

fn stroke_rect(
    indep: &DeviceIndependent,
    res: &mut TargetResources,
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
    rect: &D2D_RECT_F,
    stroke: &Stroke,
) {
    let style = indep.stroke_style(stroke.dash);
    if stroke.glow_halo {
        if let Brush::Solid(c) = stroke.brush {
            let scale = halo_alpha_scale(c.a);
            for (halo_w, halo_a) in HALO_LAYERS {
                unsafe {
                    res.solid.SetColor(&to_d2d_color(c.with_alpha(halo_a * scale)));
                    res.rt.DrawRectangle(rect, &res.solid, halo_w, Some(style));
                }
            }
        }
    }
    if let Some(brush) = res.resolve_brush(&stroke.brush, scratch_stops) {
        unsafe {
            res.rt.DrawRectangle(rect, &brush, stroke.width, Some(style));
        }
    }
}

fn stroke_round_rect(
    indep: &DeviceIndependent,
    res: &mut TargetResources,
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
    rr: &D2D1_ROUNDED_RECT,
    stroke: &Stroke,
) {
    let style = indep.stroke_style(stroke.dash);
    if stroke.glow_halo {
        if let Brush::Solid(c) = stroke.brush {
            let scale = halo_alpha_scale(c.a);
            for (halo_w, halo_a) in HALO_LAYERS {
                unsafe {
                    res.solid.SetColor(&to_d2d_color(c.with_alpha(halo_a * scale)));
                    res.rt.DrawRoundedRectangle(rr, &res.solid, halo_w, Some(style));
                }
            }
        }
    }
    if let Some(brush) = res.resolve_brush(&stroke.brush, scratch_stops) {
        unsafe {
            res.rt.DrawRoundedRectangle(rr, &brush, stroke.width, Some(style));
        }
    }
}

fn stroke_ellipse(
    indep: &DeviceIndependent,
    res: &mut TargetResources,
    scratch_stops: &mut Vec<D2D1_GRADIENT_STOP>,
    ellipse: &D2D1_ELLIPSE,
    stroke: &Stroke,
) {
    let style = indep.stroke_style(stroke.dash);
    if stroke.glow_halo {
        if let Brush::Solid(c) = stroke.brush {
            let scale = halo_alpha_scale(c.a);
            for (halo_w, halo_a) in HALO_LAYERS {
                unsafe {
                    res.solid.SetColor(&to_d2d_color(c.with_alpha(halo_a * scale)));
                    res.rt.DrawEllipse(ellipse, &res.solid, halo_w, Some(style));
                }
            }
        }
    }
    if let Some(brush) = res.resolve_brush(&stroke.brush, scratch_stops) {
        unsafe {
            res.rt.DrawEllipse(ellipse, &brush, stroke.width, Some(style));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_text(
    indep: &mut DeviceIndependent,
    res: &TargetResources,
    scratch_utf16: &mut Vec<u16>,
    pos: Point,
    text: &str,
    size: f32,
    weight: FontWeight,
    color: Color,
    align: TextAlign,
) {
    let baseline_ratio = indep.baseline_ratio;
    let Ok(layout) = indep.text_layout(size, weight, align, text, scratch_utf16) else {
        return;
    };

    let left = match align {
        TextAlign::Left => pos.x,
        TextAlign::Center => pos.x - TEXT_BOX_W * 0.5,
        TextAlign::Right => pos.x - TEXT_BOX_W,
    };
    let top = pos.y - size * baseline_ratio;

    unsafe {
        res.solid.SetColor(&to_d2d_color(color));
        res.rt.DrawTextLayout(
            Vector2 { x: left, y: top },
            &layout,
            &res.solid,
            D2D1_DRAW_TEXT_OPTIONS_NONE,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::shapes::{GradientStop, PathSegment};

    #[test]
    fn render_png_draws_every_shape_variant_and_brush_type() {
        let shapes = vec![
            Shape::Rect {
                x: 8.0,
                y: 8.0,
                w: 184.0,
                h: 104.0,
                fill: Some(Brush::LinearGradient {
                    start: Point::new(8.0, 8.0),
                    end: Point::new(192.0, 112.0),
                    stops: vec![
                        GradientStop::new(0.0, Color::rgb8(23, 36, 52)),
                        GradientStop::new(1.0, Color::rgb8(11, 16, 22)),
                    ],
                }),
                stroke: Some(Stroke::dashed(Color::rgba8(160, 190, 220, 0.35), 1.0, DashKind::Grid)),
                blend: BlendMode::Normal,
            },
            Shape::RoundRect {
                x: 20.0,
                y: 20.0,
                w: 70.0,
                h: 36.0,
                radius: 8.0,
                fill: Some(Brush::Solid(Color::rgba8(60, 72, 86, 0.6))),
                stroke: Some(Stroke::glow(Color::rgb8(255, 77, 61), 1.5)),
                blend: BlendMode::Normal,
            },
            Shape::Line {
                from: Point::new(20.0, 80.0),
                to: Point::new(180.0, 80.0),
                color: Color::rgb8(92, 200, 255),
                width: 1.2,
                dash: DashKind::Mark,
                blend: BlendMode::Normal,
            },
            Shape::Polyline {
                points: vec![
                    Point::new(20.0, 95.0),
                    Point::new(80.0, 65.0),
                    Point::new(140.0, 88.0),
                    Point::new(180.0, 50.0),
                ],
                stroke: Stroke::glow(Color::rgb8(92, 200, 255), 1.3),
                blend: BlendMode::Additive,
            },
            Shape::Path {
                start: Point::new(105.0, 30.0),
                segments: vec![PathSegment::CubicTo {
                    c1: Point::new(130.0, 15.0),
                    c2: Point::new(155.0, 60.0),
                    end: Point::new(175.0, 35.0),
                }],
                closed: false,
                fill: None,
                stroke: Some(Stroke::with_brush(
                    Brush::LinearGradient {
                        start: Point::new(105.0, 30.0),
                        end: Point::new(175.0, 35.0),
                        stops: vec![
                            GradientStop::new(0.0, Color::rgba8(255, 181, 71, 0.1)),
                            GradientStop::new(1.0, Color::rgba8(255, 181, 71, 0.9)),
                        ],
                    },
                    2.0,
                )),
                blend: BlendMode::Additive,
            },
            Shape::Circle {
                center: Point::new(150.0, 60.0),
                radius: 18.0,
                fill: Some(Brush::RadialGradient {
                    center: Point::new(150.0, 60.0),
                    radius: 18.0,
                    stops: vec![
                        GradientStop::new(0.0, Color::rgba8(255, 255, 255, 0.9)),
                        GradientStop::new(1.0, Color::rgba8(92, 200, 255, 0.0)),
                    ],
                }),
                stroke: Some(Stroke::solid(Color::rgba8(92, 200, 255, 0.6), 1.0)),
                blend: BlendMode::Additive,
            },
            Shape::Text {
                pos: Point::new(55.0, 42.0),
                text: "NetWatch".into(),
                size: 11.0,
                weight: FontWeight::SemiBold,
                color: Color::rgb8(223, 232, 241),
                align: TextAlign::Center,
            },
        ];

        let out_path = std::env::temp_dir().join("netwatch_d2d_unit_test.png");
        let _ = std::fs::remove_file(&out_path);

        let mut renderer = D2dRenderer::new().expect("D2dRenderer::new");
        let additive = renderer
            .render_to_png(&shapes, (200, 120), 96.0, &out_path)
            .expect("render_to_png");
        assert!(additive, "Windows 10/11 WIC D2D target should support ID2D1DeviceContext");

        let bytes = std::fs::read(&out_path).expect("PNG written");
        // Verify PNG magic signature.
        assert!(bytes.len() > 100, "PNG should contain compressed image data");
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");

        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn text_format_cache_reuses_same_size_and_weight() {
        let mut renderer = D2dRenderer::new().expect("D2dRenderer::new");
        assert!(renderer.indep.text_format(11.0, FontWeight::Normal, TextAlign::Left).is_ok());
        assert!(renderer.indep.text_format(11.02, FontWeight::Normal, TextAlign::Left).is_ok());
        assert_eq!(renderer.indep.text_formats.len(), 1);

        assert!(renderer.indep.text_format(11.0, FontWeight::SemiBold, TextAlign::Left).is_ok());
        assert_eq!(renderer.indep.text_formats.len(), 2);

        let mut scratch = Vec::new();
        assert!(renderer
            .indep
            .text_layout(11.0, FontWeight::Normal, TextAlign::Left, "NetWatch", &mut scratch)
            .is_ok());
        assert!(renderer
            .indep
            .text_layout(11.02, FontWeight::Normal, TextAlign::Left, "NetWatch", &mut scratch)
            .is_ok());
        assert_eq!(renderer.indep.text_layouts_hot_count, 1);
    }

    #[test]
    fn standalone_render_png_respects_dpi_scaling() {
        let shapes = vec![Shape::Rect {
            x: 4.0,
            y: 4.0,
            w: 92.0,
            h: 52.0,
            fill: Some(Brush::Solid(Color::rgb8(92, 200, 255))),
            stroke: None,
            blend: BlendMode::Normal,
        }];
        let out_path = std::env::temp_dir().join("netwatch_d2d_dpi_test.png");
        let _ = std::fs::remove_file(&out_path);

        // 100x60 DIP at 144 DPI (150%) -> 150x90 physical pixels in the PNG IHDR header.
        render_png(&shapes, (100, 60), 144.0, &out_path).expect("render_png at 144 DPI");
        let bytes = std::fs::read(&out_path).expect("read PNG");
        assert!(bytes.len() >= 24);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let png_w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let png_h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        assert_eq!((png_w, png_h), (150, 90));

        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn render_png_draws_embedded_images_with_gaussian_blur_and_round_clip() {
        let panel = Rect::new(20.0, 20.0, 200.0, 120.0);
        let eye = Rect::new(-40.0, -40.0, 320.0, 320.0);
        let shapes = vec![
            Shape::Image {
                asset: ImageAsset::EyeBg,
                rect: eye,
                opacity: 0.55,
                dark_theme: true,
                blur_sigma: 0.0,
            },
            Shape::PushClipRoundRect {
                rect: panel,
                radius: 14.0,
            },
            Shape::Image {
                asset: ImageAsset::EyeBg,
                rect: eye,
                opacity: 0.55,
                dark_theme: true,
                blur_sigma: 14.0,
            },
            Shape::PopClip,
            Shape::RoundRect {
                x: panel.x,
                y: panel.y,
                w: panel.w,
                h: panel.h,
                radius: 14.0,
                fill: Some(Brush::Solid(Color::rgba8(30, 40, 52, 0.50))),
                stroke: Some(Stroke::solid(Color::rgba8(160, 190, 220, 0.14), 1.0)),
                blend: BlendMode::Normal,
            },
            Shape::Image {
                asset: ImageAsset::Logo,
                rect: Rect::new(8.0, 8.0, 28.0, 28.0),
                opacity: 1.0,
                dark_theme: true,
                blur_sigma: 0.0,
            },
        ];

        let out_path = std::env::temp_dir().join("netwatch_d2d_blur_image_test.png");
        let _ = std::fs::remove_file(&out_path);

        let mut renderer = D2dRenderer::new().expect("D2dRenderer::new");
        let additive = renderer
            .render_to_png(&shapes, (240, 160), 96.0, &out_path)
            .expect("render_to_png with Gaussian blur + WIC images");
        assert!(additive);
        let bytes = std::fs::read(&out_path).expect("PNG written");
        assert!(bytes.len() > 200);
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_file(&out_path);
    }

    #[test]
    fn quantize_blur_sigma_buckets_resize_range_into_few_cache_keys() {
        assert_eq!(quantize_blur_sigma(0.0), 0);
        assert_eq!(quantize_blur_sigma(-2.0), 0);
        assert_eq!(quantize_blur_sigma(f32::NAN), 0);
        // Across the entire 960..1440 DIP resize range (local_sigma ~13.4..20.0), only a few
        // quantized buckets should be produced so live resize stays cache-hot.
        let mut buckets = std::collections::HashSet::new();
        for step in 0..=40 {
            let sigma = 13.36 + (step as f32 / 40.0) * (20.03 - 13.36);
            buckets.insert(quantize_blur_sigma(sigma));
        }
        assert!(
            buckets.len() <= 4,
            "expected <= 4 blur cache buckets across resize range, got {}",
            buckets.len()
        );
    }
}
