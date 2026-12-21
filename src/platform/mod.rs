//! Platform integration: global hotkey parsing/registration, menu bar agent,
//! and bottom-right floating HUD window choreography on macOS.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
mod metal_aura;

use gpui_kit::{ForegroundExecutor, Window};

/// Uniform block uploaded to the macOS Metal aura fragment shader (`aura_shader.metal`).
/// 16-byte aligned (`float4`-only) to match Metal's `constant AuraUniforms` layout exactly.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AuraUniforms {
    /// `(window_w, window_h, pulse_count, radius)`
    pub viewport: [f32; 4],
    /// `(box_center_x, box_center_y, box_half_x, box_half_y)` in logical window coords
    pub box_geom: [f32; 4],
    /// `(send_age, complete_age, attention_age, 0.0)` — `1000.0` when inactive
    pub ages: [f32; 4],
    /// Primary theme RGB (electric cyan) + padding
    pub color_rgb: [f32; 4],
    /// Completion/attention RGB (risk color on report, crimson on error) + padding
    pub event_rgb: [f32; 4],
    /// Up to 12 live keystroke pulses: `(origin_x_rel_center, origin_y_rel_center, age_sec, seed)`
    pub pulses: [[f32; 4]; 12],
}

impl Default for AuraUniforms {
    fn default() -> Self {
        Self {
            viewport: [0.0, 0.0, 0.0, 10.0],
            box_geom: [0.0; 4],
            ages: [1000.0, 1000.0, 1000.0, 0.0],
            color_rgb: [0.184, 0.871, 0.945, 1.0], // #2FDEF1
            event_rgb: [0.184, 0.871, 0.945, 1.0],
            pulses: [[0.0, 0.0, 1000.0, 0.0]; 12],
        }
    }
}

/// Renders one Metal fragment shader frame behind `GPUIView`, or clears once and stays
/// 0% GPU at idle when `active` is false.
pub fn render_aura(window: &Window, uniforms: &AuraUniforms, active: bool) {
    #[cfg(target_os = "macos")]
    metal_aura::render(window, uniforms, active);
    #[cfg(not(target_os = "macos"))]
    let _ = (window, uniforms, active);
}

/// Events pushed from native OS triggers (global shortcut, menu bar item) into GPUI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformEvent {
    ToggleHud,
    NewLookup,
    Quit,
}

/// Modifier flags for the global HUD shortcut.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Modifiers {
    pub ctrl: bool,
    pub shift: bool,
    pub opt: bool,
    pub cmd: bool,
}

impl Modifiers {
    pub fn any(self) -> bool {
        self.ctrl || self.shift || self.opt || self.cmd
    }
}

/// Parsed global hotkey specification (loaded from `HOTKEY` env var or defaulted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotkeySpec {
    pub modifiers: Modifiers,
    pub key: String,
    pub mac_keycode: u32,
}

pub const DEFAULT_HOTKEY: &str = "ctrl+shift+t";

impl HotkeySpec {
    /// Loads the hotkey from `HOTKEY` in the environment, falling back to `ctrl+shift+t`.
    pub fn from_env() -> Self {
        match std::env::var("HOTKEY") {
            Ok(raw) if !raw.trim().is_empty() => match Self::parse(&raw) {
                Ok(spec) => spec,
                Err(err) => {
                    eprintln!("Invalid HOTKEY={raw:?} ({err}); falling back to {DEFAULT_HOTKEY}.");
                    Self::parse(DEFAULT_HOTKEY).expect("default hotkey must parse")
                }
            },
            _ => Self::parse(DEFAULT_HOTKEY).expect("default hotkey must parse"),
        }
    }

    /// Parses a chord like `ctrl+shift+t`, `opt+space`, or `cmd+shift+k`.
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut modifiers = Modifiers::default();
        let mut key: Option<String> = None;

        for part in input
            .split(|c| c == '+' || c == '-' || c == ' ')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let lower = part.to_ascii_lowercase();
            match lower.as_str() {
                "ctrl" | "control" | "⌃" => modifiers.ctrl = true,
                "shift" | "⇧" => modifiers.shift = true,
                "opt" | "option" | "alt" | "⌥" => modifiers.opt = true,
                "cmd" | "command" | "super" | "meta" | "⌘" => modifiers.cmd = true,
                _ => {
                    if key.is_some() {
                        return Err(format!("multiple keys specified ({part})"));
                    }
                    key = Some(lower);
                }
            }
        }

        if !modifiers.any() {
            return Err("hotkey must include at least one modifier (ctrl, shift, opt, cmd)".into());
        }

        let key = key.ok_or_else(|| "missing key name".to_string())?;
        let mac_keycode = key_name_to_mac_keycode(&key)
            .ok_or_else(|| format!("unsupported key name {key:?}"))?;

        Ok(Self {
            modifiers,
            key,
            mac_keycode,
        })
    }

    /// Clear, unambiguous shortcut label, e.g. `ctrl+shift+t` or `opt+space`.
    pub fn display_label(&self) -> String {
        let mut parts: Vec<&str> = Vec::new();
        if self.modifiers.ctrl {
            parts.push("ctrl");
        }
        if self.modifiers.opt {
            parts.push("opt");
        }
        if self.modifiers.shift {
            parts.push("shift");
        }
        if self.modifiers.cmd {
            parts.push("cmd");
        }
        let key_str = match self.key.as_str() {
            "escape" | "esc" => "esc",
            "return" | "enter" => "enter",
            other => other,
        };
        parts.push(key_str);
        parts.join("+")
    }
}

fn key_name_to_mac_keycode(key: &str) -> Option<u32> {
    Some(match key {
        "a" => 0x00,
        "s" => 0x01,
        "d" => 0x02,
        "f" => 0x03,
        "h" => 0x04,
        "g" => 0x05,
        "z" => 0x06,
        "x" => 0x07,
        "c" => 0x08,
        "v" => 0x09,
        "b" => 0x0B,
        "q" => 0x0C,
        "w" => 0x0D,
        "e" => 0x0E,
        "r" => 0x0F,
        "y" => 0x10,
        "t" => 0x11,
        "1" => 0x12,
        "2" => 0x13,
        "3" => 0x14,
        "4" => 0x15,
        "6" => 0x16,
        "5" => 0x17,
        "=" => 0x18,
        "9" => 0x19,
        "7" => 0x1A,
        "-" => 0x1B,
        "8" => 0x1C,
        "0" => 0x1D,
        "]" => 0x1E,
        "o" => 0x1F,
        "u" => 0x20,
        "[" => 0x21,
        "i" => 0x22,
        "p" => 0x23,
        "return" | "enter" => 0x24,
        "l" => 0x25,
        "j" => 0x26,
        "'" => 0x27,
        "k" => 0x28,
        ";" => 0x29,
        "\\" => 0x2A,
        "," => 0x2B,
        "/" => 0x2C,
        "n" => 0x2D,
        "m" => 0x2E,
        "." => 0x2F,
        "tab" => 0x30,
        "space" => 0x31,
        "`" => 0x32,
        "escape" | "esc" => 0x35,
        "f1" => 0x7A,
        "f2" => 0x78,
        "f3" => 0x63,
        "f4" => 0x76,
        "f5" => 0x60,
        "f6" => 0x61,
        "f7" => 0x62,
        "f8" => 0x64,
        "f9" => 0x65,
        "f10" => 0x6D,
        "f11" => 0x67,
        "f12" => 0x6F,
        _ => return None,
    })
}

/// Guard keeping the OS tray / hotkey / IPC listener alive for the process lifetime.
pub struct PlatformGuard {
    #[cfg(target_os = "macos")]
    _inner: macos::MacPlatformHandle,
    #[cfg(target_os = "linux")]
    _inner: linux::LinuxPlatformHandle,
}

/// Handles `--toggle`, `--new`, and `--quit` CLI flags for Linux desktop shortcut binding.
/// Returns `true` if the command was delivered to an existing instance and this process should exit.
pub fn try_handle_cli_ipc() -> bool {
    let arg = std::env::args().nth(1);
    let command = match arg.as_deref() {
        Some("--toggle") => "toggle",
        Some("--new") => "new",
        Some("--quit") => "quit",
        _ => return false,
    };

    #[cfg(target_os = "linux")]
    {
        match linux::send_cli_command(command) {
            Ok(true) => return true,
            Ok(false) => {
                if command == "quit" {
                    return true;
                }
                // No instance running yet: fall through and launch the HUD normally.
                return false;
            }
            Err(err) => {
                eprintln!("{err}");
                return true;
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = command;
        false
    }
}

/// Installs the OS menu bar item / global hotkey (macOS) or Unix-socket toggle IPC (Linux).
/// Returns a guard that must be kept alive and a channel of OS-triggered events.
pub fn install(
    hotkey: &HotkeySpec,
    icon_png: &'static [u8],
) -> (PlatformGuard, async_channel::Receiver<PlatformEvent>) {
    let (tx, rx) = async_channel::unbounded();
    #[cfg(target_os = "macos")]
    let _inner = macos::install(hotkey, icon_png, tx);
    #[cfg(target_os = "linux")]
    let _inner = linux::install(hotkey, icon_png, tx);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (hotkey, icon_png, tx);
    (
        PlatformGuard {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            _inner,
        },
        rx,
    )
}

/// Configures the GPUI window as a shadow-free transparent floating HUD that stays over
/// fullscreen Spaces and does not auto-hide on deactivate behind our back.
pub fn configure_hud_window(window: &Window) {
    #[cfg(target_os = "macos")]
    macos::configure_hud_window(window);
    #[cfg(target_os = "linux")]
    linux::configure_hud_window(window);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = window;
}

/// Positions and resizes the HUD anchored to the bottom-right of the screen under the cursor.
/// Deferred onto GPUI's foreground executor on macOS so AppKit's `setFrameSize:` never collides
/// re-entrantly with an active `&mut Window` borrow.
pub fn position_bottom_right(
    window: &mut Window,
    executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    margin: f32,
) {
    #[cfg(target_os = "macos")]
    macos::position_bottom_right(window, executor, width as f64, height as f64, margin as f64);
    #[cfg(target_os = "linux")]
    linux::position_bottom_right(window, executor, width, height, margin);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (window, executor, width, height, margin);
}

/// Resizes the HUD while keeping its bottom-right anchor pinned on its current screen.
pub fn resize_bottom_right(
    window: &mut Window,
    executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    margin: f32,
) {
    #[cfg(target_os = "macos")]
    macos::resize_bottom_right(window, executor, width as f64, height as f64, margin as f64);
    #[cfg(target_os = "linux")]
    linux::resize_bottom_right(window, executor, width, height, margin);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (window, executor, width, height, margin);
}

/// Returns the maximum comfortable HUD height (70% of the active screen's visible height).
pub fn max_hud_height(window: &Window) -> f32 {
    #[cfg(target_os = "macos")]
    {
        macos::max_hud_height(window) as f32
    }
    #[cfg(target_os = "linux")]
    {
        linux::max_hud_height(window)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = window;
        600.0
    }
}

/// Shows the HUD on the active screen and brings it to front with keyboard focus.
pub fn show_hud_window(
    window: &mut Window,
    executor: &ForegroundExecutor,
    width: f32,
    height: f32,
    margin: f32,
) {
    #[cfg(target_os = "macos")]
    macos::show_hud_window(window, executor, width as f64, height as f64, margin as f64);
    #[cfg(target_os = "linux")]
    linux::show_hud_window(window, executor, width, height, margin);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = (window, executor, width, height, margin);
}

/// Hides the HUD window without destroying GPUI state or dropping the last report.
pub fn hide_hud_window(window: &Window) {
    #[cfg(target_os = "macos")]
    macos::hide_hud_window(window);
    #[cfg(target_os = "linux")]
    linux::hide_hud_window(window);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let _ = window;
}

/// Sets native window alpha (`0.0..=1.0`) to prevent stale-buffer flashes on show.
pub fn set_hud_alpha(window: &Window, alpha: f32) {
    #[cfg(target_os = "macos")]
    macos::set_hud_alpha(window, alpha as f64);
    #[cfg(not(target_os = "macos"))]
    let _ = (window, alpha);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_custom_hotkeys() {
        let def = HotkeySpec::parse(DEFAULT_HOTKEY).unwrap();
        assert!(def.modifiers.ctrl && def.modifiers.shift);
        assert!(!def.modifiers.cmd && !def.modifiers.opt);
        assert_eq!(def.mac_keycode, 0x11);
        assert_eq!(def.display_label(), "ctrl+shift+t");

        let opt_space = HotkeySpec::parse("opt+space").unwrap();
        assert!(opt_space.modifiers.opt);
        assert_eq!(opt_space.mac_keycode, 0x31);
        assert_eq!(opt_space.display_label(), "opt+space");

        let cmd_shift = HotkeySpec::parse("cmd+shift+k").unwrap();
        assert!(cmd_shift.modifiers.cmd && cmd_shift.modifiers.shift);
        assert_eq!(cmd_shift.display_label(), "shift+cmd+k");
    }

    #[test]
    fn rejects_invalid_hotkeys() {
        assert!(HotkeySpec::parse("t").is_err());
        assert!(HotkeySpec::parse("ctrl+").is_err());
        assert!(HotkeySpec::parse("ctrl+unknownkey").is_err());
    }
}
