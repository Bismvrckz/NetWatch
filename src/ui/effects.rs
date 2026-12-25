//! Automatic dashboard effects mode selection (V6).
//!
//! Decides between [`EffectsMode::Full`] (frosted Gaussian blur, background eye bitmap,
//! additive glow bundles, dense beam fibres) and [`EffectsMode::Simple`] (flat panels,
//! no blur, no additive glow, no background eye bitmap, fewer fibres) for Remote Desktop
//! sessions or systems without hardware Direct2D acceleration (WARP software fallback).

use windows::Win32::Foundation::HWND;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_REMOTESESSION, SPI_GETCLIENTAREAANIMATION,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
};
use windows::core::{BOOL, PCSTR, w};

use crate::config::DashboardEffects;

/// Effective visual quality mode applied by the UI layouts and window frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum EffectsMode {
    /// Full visual effects: frosted blur, background eye, additive glow, full fibre density.
    #[default]
    Full,
    /// Lightweight mode for RDP / software Direct2D (WARP): flat cards, no blur, no additive
    /// glow, no background eye bitmap, and fewer fibres.
    Simple,
}

impl EffectsMode {
    pub const fn is_simple(self) -> bool {
        matches!(self, EffectsMode::Simple)
    }
}

/// Pure selector mapping the user's `DashboardEffects` setting plus runtime capabilities
/// to an effective [`EffectsMode`].
///
/// - `Full` / `Simple` override auto-detection explicitly.
/// - `Auto` drops to `Simple` when running in a Remote Desktop session
///   (`GetSystemMetrics(SM_REMOTESESSION) != 0`) or when hardware Direct2D is unavailable
///   (WARP fallback).
pub const fn choose_effects(
    setting: DashboardEffects,
    remote_session: bool,
    hw_d2d_ok: bool,
) -> EffectsMode {
    match setting {
        DashboardEffects::Full => EffectsMode::Full,
        DashboardEffects::Simple => EffectsMode::Simple,
        DashboardEffects::Auto => {
            if remote_session || !hw_d2d_ok {
                EffectsMode::Simple
            } else {
                EffectsMode::Full
            }
        }
    }
}

/// Returns `true` when the current Windows session is a Remote Desktop (RDP) session.
pub fn is_remote_session() -> bool {
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

/// Returns `true` when Windows "Animation effects" (`SPI_GETCLIENTAREAANIMATION`) is enabled.
/// Defaults to `true` if the OS query fails so animations degrade gracefully.
pub fn system_animations_enabled() -> bool {
    let mut enabled: i32 = 1;
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&mut enabled as *mut i32).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
    };
    if ok.is_ok() {
        enabled != 0
    } else {
        true
    }
}

/// Pure selector: UI transitions animate only when both [`EffectsMode::Full`] is active AND
/// the Windows "Animation effects" system preference is enabled. Otherwise transitions are instant.
pub const fn animations_enabled(effects: EffectsMode, system_pref: bool) -> bool {
    !effects.is_simple() && system_pref
}

/// `NOTIFY_FOR_THIS_SESSION` constant for `WTSRegisterSessionNotification`.
const NOTIFY_FOR_THIS_SESSION: u32 = 0;

/// Subscribe `hwnd` to `WM_WTSSESSION_CHANGE` so Auto effects mode re-evaluates automatically
/// when the user connects or disconnects over Remote Desktop.
///
/// Why load `wtsapi32.dll` dynamically? The core and UI processes share one executable, so
/// dynamic lookup avoids adding a static `wtsapi32.dll` import to the always-running core.
pub fn register_wts_session_notification(hwnd: HWND) -> bool {
    type RegisterFn = unsafe extern "system" fn(HWND, u32) -> BOOL;
    unsafe {
        let Ok(module) = LoadLibraryExW(w!("wtsapi32.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else {
            return false;
        };
        let Some(proc) = GetProcAddress(module, PCSTR(c"WTSRegisterSessionNotification".as_ptr().cast())) else {
            return false;
        };
        let func: RegisterFn = std::mem::transmute(proc);
        func(hwnd, NOTIFY_FOR_THIS_SESSION).as_bool()
    }
}

/// Unsubscribe `hwnd` from `WM_WTSSESSION_CHANGE` during `WM_DESTROY`.
pub fn unregister_wts_session_notification(hwnd: HWND) {
    type UnregisterFn = unsafe extern "system" fn(HWND) -> BOOL;
    unsafe {
        let Ok(module) = LoadLibraryExW(w!("wtsapi32.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else {
            return;
        };
        let Some(proc) = GetProcAddress(module, PCSTR(c"WTSUnRegisterSessionNotification".as_ptr().cast())) else {
            return;
        };
        let func: UnregisterFn = std::mem::transmute(proc);
        let _ = func(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_picks_full_only_when_local_and_hw_d2d_ok() {
        assert_eq!(
            choose_effects(DashboardEffects::Auto, false, true),
            EffectsMode::Full
        );
        assert_eq!(
            choose_effects(DashboardEffects::Auto, true, true),
            EffectsMode::Simple
        );
        assert_eq!(
            choose_effects(DashboardEffects::Auto, false, false),
            EffectsMode::Simple
        );
        assert_eq!(
            choose_effects(DashboardEffects::Auto, true, false),
            EffectsMode::Simple
        );
    }

    #[test]
    fn explicit_full_and_simple_override_environment_flags() {
        for remote in [false, true] {
            for hw_ok in [false, true] {
                assert_eq!(
                    choose_effects(DashboardEffects::Full, remote, hw_ok),
                    EffectsMode::Full
                );
                assert_eq!(
                    choose_effects(DashboardEffects::Simple, remote, hw_ok),
                    EffectsMode::Simple
                );
            }
        }
    }

    #[test]
    fn animations_require_full_effects_and_system_preference() {
        assert!(animations_enabled(EffectsMode::Full, true));
        assert!(!animations_enabled(EffectsMode::Full, false));
        assert!(!animations_enabled(EffectsMode::Simple, true));
        assert!(!animations_enabled(EffectsMode::Simple, false));
    }
}
