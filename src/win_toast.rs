//! Native Windows WinRT toast notifications for the core process (U4a).
//!
//! Design goals:
//! - **Small core memory footprint:** `WinToastSender::new_lazy` performs zero WinRT or COM work.
//!   All WinRT activation (`XmlDocument`, `ToastNotificationManager`, `ToastNotifier`) happens
//!   lazily on the first alert that actually triggers a toast.
//! - **No Start Menu shortcut required:** On Windows 10/11, unpackaged desktop apps can register
//!   an AppUserModelID directly under `HKCU\Software\Classes\AppUserModelId\<id>` with
//!   `DisplayName` and `IconUri`, and bind the process via `SetCurrentProcessExplicitAppUserModelID`.
//! - **In-process activation:** Because the NetWatch core process runs continuously in the tray,
//!   we hook `ToastNotification::Activated` in-process instead of installing a COM out-of-proc
//!   activator CLSID.
//! - **Never drop alerts:** Any registration or WinRT failure returns `Err(...)` so `tray_host`
//!   immediately falls back to the Win32 tray balloon notification and logs which path was used.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crossbeam_channel::Sender;
use windows::core::{HSTRING, IInspectable, Interface, PCWSTR};
use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{
    ToastActivatedEventArgs, ToastNotification, ToastNotificationManager, ToastNotifier,
};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};
use windows::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;

use crate::config::LanguageSetting;
use crate::core_ipc::IpcControl;
use crate::model::{ConnEvent, ConnectionKey};
use crate::notify::{
    ToastAction, ToastActivation, parse_toast_activation, render_toast_xml, toast_group_and_tag,
};

/// AppUserModelID registered under `HKCU\Software\Classes\AppUserModelId\` for NetWatch toasts.
pub const APP_USER_MODEL_ID: &str = "NetWatch.Monitor";

/// Display name shown in the Windows toast header and Action Center.
pub const APP_DISPLAY_NAME: &str = "NetWatch";

/// PNG logo embedded in the binary and written lazily to `<data_dir>\netwatch-toast.png`.
const TOAST_ICON_BYTES: &[u8] = include_bytes!("../assets/netwatch-256.png");
const TOAST_ICON_FILENAME: &str = "netwatch-toast.png";

/// Maximum number of recent toast payloads remembered for in-process click/button callbacks.
const MAX_STORED_PAYLOADS: usize = 64;
/// Maximum number of active `ToastNotification` handles kept alive so `Activated` callbacks stay wired.
const MAX_ACTIVE_TOASTS: usize = 32;

/// Data remembered per shown toast so clicking the body, "Open", or "Trust app" can act safely.
#[derive(Debug, Clone)]
struct ToastPayload {
    connection_key: Option<ConnectionKey>,
    trust_target: Option<(String, String)>,
}

#[derive(Default)]
struct PayloadStore {
    next_id: u64,
    order: VecDeque<u64>,
    map: HashMap<u64, ToastPayload>,
}

impl PayloadStore {
    fn insert(&mut self, payload: ToastPayload) -> u64 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.map.insert(id, payload);
        self.order.push_back(id);
        while self.order.len() > MAX_STORED_PAYLOADS {
            if let Some(old) = self.order.pop_front() {
                self.map.remove(&old);
            }
        }
        id
    }

    fn get(&self, id: u64) -> Option<ToastPayload> {
        self.map.get(&id).cloned()
    }
}

/// Bind this process to `APP_USER_MODEL_ID` early in core startup.
///
/// Why here and not inside a Start Menu `.lnk` shortcut?
/// Windows links an unpackaged desktop process's toast notifications and Action Center header
/// to its explicit AppUserModelID. Calling `SetCurrentProcessExplicitAppUserModelID` in core
/// (a lightweight `shell32.dll` call that does not load WinRT or Direct2D) lets Windows match
/// our toasts against `HKCU\Software\Classes\AppUserModelId\NetWatch.Monitor` without requiring
/// an installer or Start Menu shortcut.
pub fn set_process_aumid() -> bool {
    set_process_aumid_custom(APP_USER_MODEL_ID)
}

/// Bind this process to a custom AppUserModelID (also used by the toast test harness).
pub fn set_process_aumid_custom(aumid: &str) -> bool {
    let wide = to_wide_nul(aumid);
    unsafe { SetCurrentProcessExplicitAppUserModelID(PCWSTR(wide.as_ptr())).is_ok() }
}

/// Write the embedded NetWatch PNG icon into `data_dir` (if missing or outdated) so Windows
/// Action Center and `<image placement="appLogoOverride">` can load it from disk.
pub fn ensure_toast_icon(data_dir: &Path) -> Option<PathBuf> {
    if fs::create_dir_all(data_dir).is_err() {
        return None;
    }
    let path = data_dir.join(TOAST_ICON_FILENAME);
    let already_ok = fs::metadata(&path)
        .map(|m| m.len() == TOAST_ICON_BYTES.len() as u64)
        .unwrap_or(false);
    if !already_ok && fs::write(&path, TOAST_ICON_BYTES).is_err() {
        return None;
    }
    Some(path)
}

/// Convert a local Windows path (`C:\ProgramData\NetWatch\netwatch-toast.png`) into a properly
/// encoded `file:///` URI for the `ToastGeneric` `<image src="...">` attribute.
pub fn file_path_to_uri(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches('/');
    let mut out = String::with_capacity(trimmed.len() + 12);
    out.push_str("file:///");
    for ch in trimmed.chars() {
        match ch {
            ' ' => out.push_str("%20"),
            '#' => out.push_str("%23"),
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            _ => out.push(ch),
        }
    }
    out
}

/// Register an unpackaged AppUserModelID under `HKCU\Software\Classes\AppUserModelId\<aumid>`
/// with `DisplayName`, `IconUri`, and `IconBackgroundColor`.
///
/// Why HKCU registry instead of a Start Menu shortcut?
/// On Windows 10 (1903+) and Windows 11, registering `Software\Classes\AppUserModelId\<id>`
/// under `HKCU` gives an unpackaged desktop app a proper name and icon in Windows toasts and
/// Action Center without creating Start Menu shortcuts or requiring MSIX packaging.
/// Note: when running elevated under a different admin account, `HKCU` refers to the elevated
/// user's hive; if toast creation fails on a given Windows build, callers fall back to balloons.
pub fn register_aumid_hkcu(
    aumid: &str,
    display_name: &str,
    icon_path: Option<&Path>,
) -> Result<(), String> {
    let subkey = format!(r"Software\Classes\AppUserModelId\{aumid}");
    let subkey_wide = to_wide_nul(&subkey);

    let mut hkey = HKEY::default();
    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_wide.as_ptr()),
            None,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegCreateKeyExW({subkey}) failed: {:?}", rc));
    }

    let write_res = (|| -> Result<(), String> {
        set_reg_sz(hkey, "DisplayName", display_name)?;
        set_reg_sz(hkey, "IconBackgroundColor", "0")?;
        if let Some(icon) = icon_path {
            let icon_str = icon.to_string_lossy();
            set_reg_sz(hkey, "IconUri", &icon_str)?;
        }
        Ok(())
    })();

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    write_res
}

/// Remove a previously registered `HKCU\Software\Classes\AppUserModelId\<aumid>` key.
/// Used by test harnesses to leave the registry clean after verifying a real toast.
pub fn unregister_aumid_hkcu(aumid: &str) {
    let subkey = format!(r"Software\Classes\AppUserModelId\{aumid}");
    let subkey_wide = to_wide_nul(&subkey);
    unsafe {
        let _ = RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(subkey_wide.as_ptr()));
    }
}

fn set_reg_sz(hkey: HKEY, name: &str, value: &str) -> Result<(), String> {
    let name_wide = to_wide_nul(name);
    let value_wide = to_wide_nul(value);
    let bytes = unsafe {
        std::slice::from_raw_parts(value_wide.as_ptr().cast::<u8>(), value_wide.len() * 2)
    };
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(name_wide.as_ptr()),
            None,
            REG_SZ,
            Some(bytes),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("RegSetValueExW({name}) failed: {:?}", rc));
    }
    Ok(())
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Active notification backend reported once to logs so the owner can see which path is in use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastBackend {
    NativeWinRt,
    BalloonFallback,
}

enum NotifierState {
    /// No alert has fired yet — WinRT has not been touched (zero memory overhead).
    Uninitialized,
    /// Native WinRT notifier is active.
    Ready {
        notifier: ToastNotifier,
        icon_uri: Option<String>,
        /// Keeps active `ToastNotification` objects alive per tag so in-process `Activated`
        /// handlers fire reliably while the toast sits in Action Center, and drops replaced ones.
        active_by_tag: HashMap<String, ToastNotification>,
        tag_order: VecDeque<String>,
    },
    /// WinRT init failed on this Windows build/session; caller should fall back to tray balloons.
    Failed,
}

/// Lazy native Windows toast sender for the core process.
pub struct WinToastSender {
    aumid: String,
    data_dir: PathBuf,
    ipc_tx: Sender<IpcControl>,
    agg_tx: Sender<ConnEvent>,
    payloads: Arc<Mutex<PayloadStore>>,
    state: NotifierState,
    com_initialized: bool,
    logged_backend: Option<ToastBackend>,
}

impl WinToastSender {
    /// Create a lazy sender without initializing COM/WinRT, writing files, or touching the registry.
    pub fn new_lazy(
        data_dir: PathBuf,
        ipc_tx: Sender<IpcControl>,
        agg_tx: Sender<ConnEvent>,
    ) -> Self {
        Self::new_lazy_with_aumid(APP_USER_MODEL_ID.to_string(), data_dir, ipc_tx, agg_tx)
    }

    /// Create a lazy sender with a custom AppUserModelID (useful for isolated tests/examples).
    pub fn new_lazy_with_aumid(
        aumid: String,
        data_dir: PathBuf,
        ipc_tx: Sender<IpcControl>,
        agg_tx: Sender<ConnEvent>,
    ) -> Self {
        Self {
            aumid,
            data_dir,
            ipc_tx,
            agg_tx,
            payloads: Arc::new(Mutex::new(PayloadStore::default())),
            state: NotifierState::Uninitialized,
            com_initialized: false,
            logged_backend: None,
        }
    }

    /// Show a scheduled [`ToastAction`] as a native Windows toast.
    ///
    /// Returns `Ok(())` on success, or `Err(reason)` if native WinRT toasts are unavailable so
    /// the caller can immediately fall back to the Win32 tray balloon.
    pub fn show(
        &mut self,
        action: &ToastAction,
        lang: LanguageSetting,
        time_hhmm: &str,
    ) -> Result<(), String> {
        self.ensure_initialized()?;

        let payload = match action {
            ToastAction::Alert(kind) => ToastPayload {
                connection_key: kind.connection_key().cloned(),
                trust_target: kind
                    .trust_target()
                    .map(|(p, s)| (p.to_string(), s.to_string())),
            },
            ToastAction::Summary { .. } => ToastPayload {
                connection_key: None,
                trust_target: None,
            },
        };

        let token = self
            .payloads
            .lock()
            .map_err(|_| "toast payload lock poisoned".to_string())?
            .insert(payload);

        let NotifierState::Ready {
            notifier,
            icon_uri,
            active_by_tag,
            tag_order,
        } = &mut self.state
        else {
            return Err("native toast notifier unavailable".to_string());
        };

        let xml = render_toast_xml(action, lang, time_hhmm, icon_uri.as_deref(), token);
        let doc = XmlDocument::new().map_err(|e| format!("XmlDocument::new: {e}"))?;
        doc.LoadXml(&HSTRING::from(xml))
            .map_err(|e| format!("XmlDocument::LoadXml: {e}"))?;

        let toast = ToastNotification::CreateToastNotification(&doc)
            .map_err(|e| format!("CreateToastNotification: {e}"))?;

        let (group, tag) = toast_group_and_tag(action);
        let _ = toast.SetGroup(&HSTRING::from(group.as_str()));
        let _ = toast.SetTag(&HSTRING::from(tag.as_str()));

        // Wire in-process Activated event (core is always running, no COM activator needed).
        let payloads_cb = Arc::clone(&self.payloads);
        let ipc_cb = self.ipc_tx.clone();
        let agg_cb = self.agg_tx.clone();
        let handler = TypedEventHandler::<ToastNotification, IInspectable>::new(
            move |_sender, args_ref| {
                let raw_args = args_ref
                    .as_ref()
                    .and_then(|insp| insp.cast::<ToastActivatedEventArgs>().ok())
                    .and_then(|ta| ta.Arguments().ok())
                    .map(|h| h.to_string_lossy())
                    .unwrap_or_default();

                dispatch_activation(&raw_args, &payloads_cb, &ipc_cb, &agg_cb);
                Ok(())
            },
        );
        toast
            .Activated(&handler)
            .map_err(|e| format!("ToastNotification::Activated: {e}"))?;

        notifier
            .Show(&toast)
            .map_err(|e| format!("ToastNotifier::Show: {e}"))?;

        // Track active toast by tag so repeated alerts for the same process replace cleanly.
        if active_by_tag.insert(tag.clone(), toast).is_none() {
            tag_order.push_back(tag);
            while tag_order.len() > MAX_ACTIVE_TOASTS {
                if let Some(old_tag) = tag_order.pop_front() {
                    active_by_tag.remove(&old_tag);
                }
            }
        }

        Ok(())
    }

    /// Record once (to capture log + stderr) which notification path is active.
    pub fn record_backend_once(&mut self, backend: ToastBackend, detail: &str) {
        if self.logged_backend == Some(backend) {
            return;
        }
        self.logged_backend = Some(backend);
        let msg = match backend {
            ToastBackend::NativeWinRt => format!("Notifications: using native Windows toasts ({detail})"),
            ToastBackend::BalloonFallback => {
                format!("Notifications: falling back to tray balloons ({detail})")
            }
        };
        eprintln!("{msg}");
        let _ = self.agg_tx.send(ConnEvent::LogCapture {
            event: "notifications".to_string(),
            message: msg,
        });
    }

    fn ensure_initialized(&mut self) -> Result<(), String> {
        match self.state {
            NotifierState::Ready { .. } => return Ok(()),
            NotifierState::Failed => {
                return Err("native WinRT toast init previously failed".to_string());
            }
            NotifierState::Uninitialized => {}
        }

        // Ensure COM is initialized on the tray thread before calling WinRT APIs.
        // `CoInitializeEx` returns `S_OK` / `S_FALSE` when initialized; `RPC_E_CHANGED_MODE`
        // means another apartment is already active on this thread (still usable for WinRT).
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr.is_ok() {
            self.com_initialized = true;
        }

        let icon_path = ensure_toast_icon(&self.data_dir);
        let icon_uri = icon_path.as_deref().map(file_path_to_uri);

        // Register AUMID in HKCU so Windows shows "NetWatch" + our icon without a Start Menu shortcut.
        if let Err(err) = register_aumid_hkcu(&self.aumid, APP_DISPLAY_NAME, icon_path.as_deref()) {
            self.state = NotifierState::Failed;
            return Err(err);
        }

        let notifier =
            match ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(&self.aumid)) {
                Ok(n) => n,
                Err(err) => {
                    self.state = NotifierState::Failed;
                    return Err(format!("CreateToastNotifierWithId failed: {err}"));
                }
            };

        self.state = NotifierState::Ready {
            notifier,
            icon_uri,
            active_by_tag: HashMap::new(),
            tag_order: VecDeque::new(),
        };
        Ok(())
    }
}

impl Drop for WinToastSender {
    fn drop(&mut self) {
        // Drop WinRT COM interfaces before calling `CoUninitialize`.
        self.state = NotifierState::Uninitialized;
        if self.com_initialized {
            unsafe {
                CoUninitialize();
            }
            self.com_initialized = false;
        }
    }
}

/// Dispatch a parsed toast activation (`open:<id>` or `trust:<id>`) to core IPC / aggregator.
fn dispatch_activation(
    raw_args: &str,
    payloads: &Arc<Mutex<PayloadStore>>,
    ipc_tx: &Sender<IpcControl>,
    agg_tx: &Sender<ConnEvent>,
) {
    let Some(act) = parse_toast_activation(raw_args) else {
        // Fallback: clicking a toast with empty arguments still opens Connections.
        let _ = ipc_tx.send(IpcControl::OpenConnections(None));
        return;
    };

    let stored = payloads.lock().ok().and_then(|s| match act {
        ToastActivation::Open(id) | ToastActivation::Trust(id) => s.get(id),
    });

    match act {
        ToastActivation::Open(_) => {
            let key = stored.and_then(|p| p.connection_key);
            let _ = ipc_tx.send(IpcControl::OpenConnections(key));
        }
        ToastActivation::Trust(_) => {
            if let Some((path, signer)) = stored.and_then(|p| p.trust_target) {
                let _ = agg_tx.send(ConnEvent::TrustProcess { path, signer });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Proto;
    use crossbeam_channel::unbounded;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn file_path_to_uri_converts_backslashes_and_escapes_spaces() {
        let p = Path::new(r"C:\Program Data\NetWatch #1\netwatch-toast.png");
        assert_eq!(
            file_path_to_uri(p),
            "file:///C:/Program%20Data/NetWatch%20%231/netwatch-toast.png"
        );
    }

    #[test]
    fn dispatch_activation_routes_open_and_trust_actions_to_channels() {
        let (ipc_tx, ipc_rx) = unbounded();
        let (agg_tx, agg_rx) = unbounded();
        let payloads = Arc::new(Mutex::new(PayloadStore::default()));

        let key = ConnectionKey {
            pid: 4242,
            proto: Proto::Tcp,
            local_addr: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)),
            local_port: 55000,
            remote_addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
            remote_port: 4444,
        };
        let id = payloads.lock().unwrap().insert(ToastPayload {
            connection_key: Some(key.clone()),
            trust_target: Some((r"C:\Apps\tool.exe".to_string(), "Vendor Inc.".to_string())),
        });

        dispatch_activation(&format!("open:{id}"), &payloads, &ipc_tx, &agg_tx);
        match ipc_rx.try_recv().expect("expected OpenConnections") {
            IpcControl::OpenConnections(Some(got)) => assert_eq!(got, key),
            other => panic!("unexpected ipc control: {other:?}"),
        }

        dispatch_activation(&format!("trust:{id}"), &payloads, &ipc_tx, &agg_tx);
        match agg_rx.try_recv().expect("expected TrustProcess") {
            ConnEvent::TrustProcess { path, signer } => {
                assert_eq!(path, r"C:\Apps\tool.exe");
                assert_eq!(signer, "Vendor Inc.");
            }
            other => panic!("unexpected agg event: {other:?}"),
        }
    }
}
