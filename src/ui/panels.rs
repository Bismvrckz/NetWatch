//! Compatibility re-exports for Connections tab chrome (moved to `src/ui/tabs/connections.rs` in V2).

pub use crate::ui::tabs::connections::{
    ConnectionsFilterState, ConnectionsHit, ConnectionsLayout, ConnectionsLayoutInput,
    DirectionFilter, VerdictFilter, count_verdicts, filter_connection_indices,
    format_connection_details, hit_test_connections, layout_connections_tab,
    push_connections_table_preview,
};
