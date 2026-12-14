//! Minimal data-source abstraction so the UI window works identically with:
//! - the real elevated core process over named pipe (`PipeDataSource`), and
//! - offline demo data (`examples/ui_preview.rs`, no pipe and no admin required).

use crate::config::SettingsConfig;
use crate::ipc::pipe::ClientConnection;
use crate::ipc::protocol::{CoreToUi, SnapshotDto, UiToCore, WhitelistDto};
use crate::logger::LogEntry;
use crate::model::ConnectionKey;

/// Incoming UI update delivered by a [`UiDataSource`].
#[derive(Debug, Clone)]
pub enum UiEvent {
    Snapshot(SnapshotDto),
    SettingsChanged(SettingsConfig),
    WhitelistChanged(WhitelistDto),
    LogResult {
        entries: Vec<LogEntry>,
        truncated: bool,
    },
    Focus,
    FocusConnection(Option<ConnectionKey>),
    Shutdown,
    Disconnected,
}

/// Source of snapshots and sink for user commands consumed by `ui::window`.
pub trait UiDataSource {
    /// Drain any pending events without blocking the Win32 UI thread.
    fn poll(&mut self) -> Vec<UiEvent>;

    /// Send a command from the UI. Returns `false` if the transport disconnected.
    fn send(&mut self, cmd: UiToCore) -> bool;
}

/// Production data source backed by the named pipe client connected to `netwatch.exe` core.
pub struct PipeDataSource {
    conn: Option<ClientConnection>,
}

impl PipeDataSource {
    pub fn new(conn: ClientConnection) -> Self {
        Self { conn: Some(conn) }
    }
}

impl UiDataSource for PipeDataSource {
    fn poll(&mut self) -> Vec<UiEvent> {
        let mut events = Vec::new();
        let Some(conn) = &self.conn else {
            return events;
        };

        let mut drop_conn = false;
        while let Some(res) = conn.try_recv() {
            match res {
                Ok(CoreToUi::Snapshot(snap)) => events.push(UiEvent::Snapshot(snap)),
                Ok(CoreToUi::SettingsChanged(cfg)) => events.push(UiEvent::SettingsChanged(cfg)),
                Ok(CoreToUi::WhitelistChanged(wl)) => events.push(UiEvent::WhitelistChanged(wl)),
                Ok(CoreToUi::Focus) => events.push(UiEvent::Focus),
                Ok(CoreToUi::FocusConnection(key)) => events.push(UiEvent::FocusConnection(key)),
                Ok(CoreToUi::Shutdown) => {
                    events.push(UiEvent::Shutdown);
                    drop_conn = true;
                    break;
                }
                Ok(CoreToUi::LogResult { entries, truncated }) => {
                    events.push(UiEvent::LogResult { entries, truncated });
                }
                Ok(CoreToUi::Alert(_)) => {}
                Err(_) => {
                    events.push(UiEvent::Disconnected);
                    drop_conn = true;
                    break;
                }
            }
        }
        if drop_conn {
            self.conn.take();
        }
        events
    }

    fn send(&mut self, cmd: UiToCore) -> bool {
        let Some(conn) = &self.conn else {
            return false;
        };
        let ok = conn.send(&cmd).is_ok();
        if !ok || matches!(cmd, UiToCore::Bye) {
            self.conn.take();
        }
        ok
    }
}
