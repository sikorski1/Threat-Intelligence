//! Linux platform backend:
//! - Universal desktop-agnostic toggle IPC over a per-user Unix domain socket
//!   (`$XDG_RUNTIME_DIR/threat-intelligence.sock`, so any X11/Wayland/GNOME/KDE/Hyprland/Sway
//!   user can bind a shortcut to `Threat-Intelligence --toggle`)
//! - Cross-platform GPUI window sizing & show/hide hooks (ready for optional X11/Wayland
//!   layer-shell positioning, StatusNotifierItem tray, and WGSL/wgpu aura effects in Round 2)

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use async_channel::Sender;
use gpui_kit::{ForegroundExecutor, Window, px, size};

use super::{HotkeySpec, PlatformEvent};

pub(super) struct LinuxPlatformHandle {
    socket_path: PathBuf,
    running: Arc<AtomicBool>,
}

impl Drop for LinuxPlatformHandle {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn ipc_socket_path() -> PathBuf {
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR")
        && !runtime_dir.trim().is_empty()
    {
        return PathBuf::from(runtime_dir).join("threat-intelligence.sock");
    }
    let user = std::env::var("USER").unwrap_or_else(|_| "default".into());
    std::env::temp_dir().join(format!("threat-intelligence-{user}.sock"))
}

/// Sends a control command (`toggle`, `new`, `quit`) to an already-running Linux instance.
/// Returns `Ok(true)` if an existing instance handled it, `Ok(false)` if none is running.
pub(super) fn send_cli_command(command: &str) -> Result<bool, String> {
    let path = ipc_socket_path();
    let Ok(mut stream) = UnixStream::connect(&path) else {
        return Ok(false);
    };
    stream
        .write_all(format!("{command}\n").as_bytes())
        .map_err(|err| format!("Could not send command to running instance: {err}"))?;
    Ok(true)
}

pub(super) fn install(
    hotkey: &HotkeySpec,
    _icon_png: &'static [u8],
    tx: Sender<PlatformEvent>,
) -> LinuxPlatformHandle {
    let socket_path = ipc_socket_path();
    let _ = std::fs::remove_file(&socket_path);

    let running = Arc::new(AtomicBool::new(true));
    let running_bg = running.clone();
    let path_bg = socket_path.clone();

    match UnixListener::bind(&socket_path) {
        Ok(listener) => {
            eprintln!(
                "Threat Intelligence Linux IPC ready at {} — bind your desktop shortcut ({}) to `Threat-Intelligence --toggle`.",
                socket_path.display(),
                hotkey.display_label()
            );
            thread::spawn(move || {
                for stream in listener.incoming() {
                    if !running_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        continue;
                    };
                    let mut line = String::new();
                    if BufReader::new(stream).read_line(&mut line).is_ok() {
                        let event = match line.trim() {
                            "toggle" => Some(PlatformEvent::ToggleHud),
                            "new" => Some(PlatformEvent::NewLookup),
                            "quit" => Some(PlatformEvent::Quit),
                            _ => None,
                        };
                        if let Some(ev) = event {
                            let _ = tx.try_send(ev);
                        }
                    }
                }
                let _ = std::fs::remove_file(&path_bg);
            });
        }
        Err(err) => {
            eprintln!(
                "Could not bind Linux IPC socket at {}: {err}",
                socket_path.display()
            );
        }
    }

    LinuxPlatformHandle {
        socket_path,
        running,
    }
}

pub(super) fn configure_hud_window(_window: &Window) {
    // GPUI handles transparent floating windows on X11/Wayland via WindowOptions.
    // Round 2 can optionally hook zwlr-layer-shell or StatusNotifierItem tray here.
}

pub(super) fn position_bottom_right(
    window: &mut Window,
    _executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    _margin: f32,
) {
    window.resize(size(px(width), px(height)));
}

pub(super) fn resize_bottom_right(
    window: &mut Window,
    _executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    _margin: f32,
) {
    window.resize(size(px(width), px(height)));
}

pub(super) fn max_hud_height(_window: &Window) -> f32 {
    600.0
}

pub(super) fn show_hud_window(
    window: &mut Window,
    _executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    _margin: f32,
) {
    window.resize(size(px(width), px(height)));
    window.activate_window();
}

pub(super) fn hide_hud_window(window: &Window) {
    window.minimize_window();
}
