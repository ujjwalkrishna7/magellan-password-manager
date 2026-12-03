#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod config;
#[cfg(debug_assertions)]
mod debug;
mod icons;
mod lockui;
mod logo;
mod net;
mod passkeys;
mod pixel;
mod platform;
mod server;
mod theme;
mod tools;
mod tray;
mod views;
mod widgets;

use eframe::egui;
use std::sync::Arc;

/// `--minimized`: start hidden in the system tray (used by "start with Windows").
pub fn started_minimized() -> bool {
    std::env::args().skip(1).any(|a| a == "--minimized")
}

/// Command-line modes used by the installer; they run without opening a window and return the
/// process exit code, or `None` for a normal launch.
fn cli_mode() -> Option<i32> {
    let arg = std::env::args().nth(1)?;
    let report = |r: Result<String, String>| match r {
        Ok(m) => {
            println!("{m}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    };
    match arg.as_str() {
        "--refresh-integration" => Some(report(platform::refresh_integration())),
        "--uninstall-integration" => {
            platform::uninstall_native_host();
            Some(0)
        }
        "--quit" => Some(if tray::quit_existing() { 0 } else { 1 }),
        "--version" | "-V" => {
            println!("Magellan {}", env!("CARGO_PKG_VERSION"));
            Some(0)
        }
        _ => None,
    }
}

fn main() -> eframe::Result {
    if let Some(code) = cli_mode() {
        std::process::exit(code);
    }
    let dir = magellan_core::ipc::data_dir();
    let _ = std::fs::create_dir_all(&dir);

    // Single instance: a second copy would fight over the IPC endpoint and the vault file.
    let lock_file = std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(dir.join("instance.lock"));
    match lock_file {
        Ok(f) => {
            if f.try_lock().is_err() {
                if !tray::wake_existing() {
                    let _ = rfd::MessageDialog::new().set_title("Magellan").set_description("Magellan is already running.").show();
                }
                return Ok(());
            }
            Box::leak(Box::new(f)); // hold the lock for the life of the process
        }
        Err(_) => { /* cannot create a lock file: continue without single-instance protection */ }
    }

    let cfg = config::Config::load();
    let shared = Arc::new(server::Shared::default());
    if let Err(e) = server::start(shared.clone(), dir.clone()) {
        eprintln!("browser integration unavailable: {e}");
    }
    // After an app update, bring the on-disk extension folder up to date (no-op if never set up).
    platform::refresh_stale_extension();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_visible(!started_minimized())
            .with_inner_size(initial_size())
            .with_min_inner_size([860.0, 540.0])
            .with_title(app::WINDOW_TITLE)
            .with_icon(std::sync::Arc::new(logo::icon_data(256))),
        ..Default::default()
    };
    let result = eframe::run_native(app::WINDOW_TITLE, options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, cfg, shared)))));
    magellan_core::ipc::remove_endpoint(&dir);
    result
}

/// Default window size (1120x720); debug builds can override it with MAGELLAN_DEBUG_SIZE=WxH.
fn initial_size() -> [f32; 2] {
    #[cfg(debug_assertions)]
    if let Some(s) = debug::window_size() {
        return s;
    }
    [1120.0, 720.0]
}
