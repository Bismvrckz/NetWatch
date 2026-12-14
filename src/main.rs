#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use anyhow::Result;

use netwatch::cli::{parse_launch_mode, LaunchMode};
use netwatch::core_app::run_core_process;
use netwatch::ui::app::run_ui_process;

fn main() -> Result<()> {
    match parse_launch_mode(std::env::args()) {
        LaunchMode::Core { autostart } => run_core_process(autostart),
        LaunchMode::Ui => run_ui_process(),
    }
}
