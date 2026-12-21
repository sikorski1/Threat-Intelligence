mod ai;
mod core;
mod intelligence;
mod platform;
mod ui;

use gpui_kit::{
    ActivationPolicy, AnyWindowHandle, AppContext as _, Bounds, Styled as _,
    WindowBackgroundAppearance, WindowBounds, WindowKind, WindowOptions, point, px, size,
    transparent_black,
};

use platform::{HotkeySpec, PlatformEvent};
use ui::hud::{COLLAPSED_HEIGHT, Hud, WINDOW_WIDTH};
use ui::theme::APP_ICON_PNG;

fn main() {
    if let Err(error) = dotenvy::dotenv()
        && !error.not_found()
    {
        eprintln!("Could not load .env. Check its format.");
    }

    if platform::try_handle_cli_ipc() {
        return;
    }

    let hotkey = HotkeySpec::from_env();
    let hotkey_label = hotkey.display_label();

    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            // Run as a macOS menu bar agent (no Dock icon) so the HUD can float cleanly
            // over fullscreen Spaces without forcing Space switches.
            cx.set_activation_policy(ActivationPolicy::Accessory);
            gpui_kit::init(cx);
            ui::theme::load_fonts(cx);
            ui::theme::apply(cx);

            let (platform_guard, platform_rx) = platform::install(&hotkey, APP_ICON_PNG);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                    point(px(0.0), px(0.0)),
                    size(px(WINDOW_WIDTH), px(COLLAPSED_HEIGHT)),
                ))),
                titlebar: None,
                focus: true,
                show: true,
                kind: WindowKind::Floating,
                is_movable: false,
                is_resizable: false,
                is_minimizable: false,
                window_background: WindowBackgroundAppearance::Transparent,
                ..Default::default()
            };

            let mut hud_entity = None;
            let window_handle: AnyWindowHandle = cx
                .open_window(options, |window, cx| {
                    let view = cx.new(|cx| Hud::new(hotkey_label.clone(), window, cx));
                    hud_entity = Some(view.clone());
                    // Override gpui-component's RootPlugin opaque background so the window
                    // surround is 100% transparent around the floating HUD shapes.
                    cx.new(|cx| {
                        gpui_kit::base::Root::new(view, window, cx).bg(transparent_black())
                    })
                })
                .expect("Failed to open the Threat Intelligence HUD")
                .into();
            let hud_entity = hud_entity.expect("Hud view built");

            cx.activate(true);
            let _ = window_handle.update(cx, |_, window, cx| {
                hud_entity.update(cx, |hud, cx| hud.activate_initial(window, cx));
            });

            // Reactive OS event bridge: zero polling, wakes only on global hotkey / menu bar click.
            cx.spawn(async move |cx| {
                let _guard = platform_guard;
                while let Ok(event) = platform_rx.recv().await {
                    match event {
                        PlatformEvent::ToggleHud => {
                            let _ = window_handle.update(cx, |_, window, cx| {
                                hud_entity.update(cx, |hud, cx| {
                                    hud.toggle_visibility(window, cx);
                                });
                            });
                        }
                        PlatformEvent::NewLookup => {
                            let _ = window_handle.update(cx, |_, window, cx| {
                                hud_entity.update(cx, |hud, cx| {
                                    hud.show_new_lookup(window, cx);
                                });
                            });
                        }
                        PlatformEvent::Quit => {
                            let _ = cx.update(|cx| cx.quit());
                            break;
                        }
                    }
                }
            })
            .detach();
        });
}
