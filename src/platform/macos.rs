//! macOS native integration:
//! - Menu bar status item (`NSStatusBar`) with Toggle / New Lookup / Quit menu
//! - Global hotkey via Carbon `RegisterEventHotKey` (no Accessibility permission needed)
//! - Floating, transparent, click-through-outside HUD `NSWindow` anchored bottom-right

use std::ffi::c_void;
use std::ptr;
use std::sync::OnceLock;

use async_channel::Sender;
use gpui_kit::{ForegroundExecutor, Window};
use objc2::rc::Retained;
use objc2::{AnyThread, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSColor, NSEvent, NSImage, NSMenu, NSMenuItem, NSPopUpMenuWindowLevel, NSScreen,
    NSStatusBar, NSStatusItem, NSVariableStatusItemLength, NSView, NSWindow,
    NSWindowAnimationBehavior, NSWindowCollectionBehavior, NSWindowStyleMask,
};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSData, NSObject, NSObjectProtocol, NSString};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

use super::{HotkeySpec, PlatformEvent};

static EVENT_TX: OnceLock<Sender<PlatformEvent>> = OnceLock::new();

pub(super) struct MacPlatformHandle {
    _status_item: Retained<NSStatusItem>,
    _menu_target: Retained<StatusMenuTarget>,
    _hotkey_ref: *mut c_void,
}

struct MenuTargetIvars;

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = MenuTargetIvars]
    struct StatusMenuTarget;

    unsafe impl NSObjectProtocol for StatusMenuTarget {}

    impl StatusMenuTarget {
        #[unsafe(method(onToggleHud:))]
        fn on_toggle_hud(&self, _sender: *mut NSObject) {
            if let Some(tx) = EVENT_TX.get() {
                let _ = tx.try_send(PlatformEvent::ToggleHud);
            }
        }

        #[unsafe(method(onNewLookup:))]
        fn on_new_lookup(&self, _sender: *mut NSObject) {
            if let Some(tx) = EVENT_TX.get() {
                let _ = tx.try_send(PlatformEvent::NewLookup);
            }
        }

        #[unsafe(method(onQuit:))]
        fn on_quit(&self, _sender: *mut NSObject) {
            if let Some(tx) = EVENT_TX.get() {
                let _ = tx.try_send(PlatformEvent::Quit);
            }
        }
    }
);

impl StatusMenuTarget {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(MenuTargetIvars);
        unsafe { msg_send![super(this), init] }
    }
}

pub(super) fn install(
    hotkey: &HotkeySpec,
    icon_png: &'static [u8],
    tx: Sender<PlatformEvent>,
) -> MacPlatformHandle {
    let _ = EVENT_TX.set(tx);
    let mtm = MainThreadMarker::new().expect("macOS platform install must run on main thread");

    let status_bar = NSStatusBar::systemStatusBar();
    let status_item = status_bar.statusItemWithLength(NSVariableStatusItemLength);

    if let Some(button) = status_item.button(mtm) {
        let data = NSData::with_bytes(icon_png);
        if let Some(image) = NSImage::initWithData(NSImage::alloc(), &data) {
            image.setSize(CGSize::new(18.0, 18.0));
            button.setImage(Some(&image));
        } else {
            let title = NSString::from_str("TI");
            button.setTitle(&title);
        }
        let tooltip = NSString::from_str(&format!(
            "Threat Intelligence ({})",
            hotkey.display_label()
        ));
        button.setToolTip(Some(&tooltip));
    }

    let menu_target = StatusMenuTarget::new(mtm);
    let menu = NSMenu::new(mtm);

    unsafe {
        let toggle_title = NSString::from_str(&format!("Toggle HUD   {}", hotkey.display_label()));
        let empty = NSString::from_str("");
        let toggle_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &toggle_title,
            Some(sel!(onToggleHud:)),
            &empty,
        );
        toggle_item.setTarget(Some(&menu_target));
        menu.addItem(&toggle_item);

        let new_title = NSString::from_str("New Lookup");
        let new_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &new_title,
            Some(sel!(onNewLookup:)),
            &empty,
        );
        new_item.setTarget(Some(&menu_target));
        menu.addItem(&new_item);

        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let quit_title = NSString::from_str("Quit Threat Intelligence");
        let q_key = NSString::from_str("q");
        let quit_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &quit_title,
            Some(sel!(onQuit:)),
            &q_key,
        );
        quit_item.setTarget(Some(&menu_target));
        menu.addItem(&quit_item);
    }

    status_item.setMenu(Some(&menu));

    let hotkey_ref = register_global_hotkey(hotkey);

    MacPlatformHandle {
        _status_item: status_item,
        _menu_target: menu_target,
        _hotkey_ref: hotkey_ref,
    }
}

// ---------------------------------------------------------------------------
// Carbon RegisterEventHotKey (zero Accessibility permission required)
// ---------------------------------------------------------------------------

#[repr(C)]
struct EventTypeSpec {
    event_class: u32,
    event_kind: u32,
}

#[repr(C)]
struct EventHotKeyID {
    signature: u32,
    id: u32,
}

type EventHandlerProcPtr =
    unsafe extern "C" fn(next_handler: *mut c_void, event: *mut c_void, user_data: *mut c_void) -> i32;

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn GetApplicationEventTarget() -> *mut c_void;
    fn InstallEventHandler(
        in_target: *mut c_void,
        in_handler: EventHandlerProcPtr,
        in_num_types: u32,
        in_list: *const EventTypeSpec,
        in_user_data: *mut c_void,
        out_ref: *mut *mut c_void,
    ) -> i32;
    fn RegisterEventHotKey(
        in_hot_key_code: u32,
        in_hot_key_modifiers: u32,
        in_hot_key_id: EventHotKeyID,
        in_target: *mut c_void,
        in_options: u32,
        out_ref: *mut *mut c_void,
    ) -> i32;
}

unsafe extern "C" fn hotkey_handler(
    _next: *mut c_void,
    _event: *mut c_void,
    _user_data: *mut c_void,
) -> i32 {
    if let Some(tx) = EVENT_TX.get() {
        let _ = tx.try_send(PlatformEvent::ToggleHud);
    }
    0
}

fn register_global_hotkey(spec: &HotkeySpec) -> *mut c_void {
    const K_EVENT_CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
    const K_EVENT_HOT_KEY_PRESSED: u32 = 5;
    const CMD_KEY: u32 = 1 << 8;
    const SHIFT_KEY: u32 = 1 << 9;
    const OPTION_KEY: u32 = 1 << 11;
    const CONTROL_KEY: u32 = 1 << 12;

    let mut mods = 0u32;
    if spec.modifiers.cmd {
        mods |= CMD_KEY;
    }
    if spec.modifiers.shift {
        mods |= SHIFT_KEY;
    }
    if spec.modifiers.opt {
        mods |= OPTION_KEY;
    }
    if spec.modifiers.ctrl {
        mods |= CONTROL_KEY;
    }

    let event_type = EventTypeSpec {
        event_class: K_EVENT_CLASS_KEYBOARD,
        event_kind: K_EVENT_HOT_KEY_PRESSED,
    };
    let hotkey_id = EventHotKeyID {
        signature: u32::from_be_bytes(*b"THIN"),
        id: 1,
    };

    unsafe {
        let target = GetApplicationEventTarget();
        let mut handler_ref: *mut c_void = ptr::null_mut();
        let status = InstallEventHandler(
            target,
            hotkey_handler,
            1,
            &event_type,
            ptr::null_mut(),
            &mut handler_ref,
        );
        if status != 0 {
            eprintln!("InstallEventHandler failed with OSStatus {status}");
            return ptr::null_mut();
        }

        let mut hotkey_ref: *mut c_void = ptr::null_mut();
        let reg_status = RegisterEventHotKey(
            spec.mac_keycode,
            mods,
            hotkey_id,
            target,
            0,
            &mut hotkey_ref,
        );
        if reg_status != 0 {
            eprintln!(
                "RegisterEventHotKey({}) failed with OSStatus {reg_status} (another app may own this shortcut).",
                spec.display_label()
            );
            return ptr::null_mut();
        }
        eprintln!(
            "Threat Intelligence HUD ready — press {} (or click the menu bar icon).",
            spec.display_label()
        );
        hotkey_ref
    }
}

// ---------------------------------------------------------------------------
// NSWindow helpers for the bottom-right floating HUD
// ---------------------------------------------------------------------------

fn ns_view_and_window(window: &Window) -> Option<(*mut NSView, Retained<NSWindow>)> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return None;
    };
    let view_ptr = appkit.ns_view.as_ptr().cast::<NSView>();
    let ns_window = unsafe { (&*view_ptr).window() }?;
    Some((view_ptr, ns_window))
}

fn ns_window_from_gpui(window: &Window) -> Option<Retained<NSWindow>> {
    ns_view_and_window(window).map(|(_, w)| w)
}

fn ensure_key_and_first_responder(view_ptr: *mut NSView, ns_window: &NSWindow) {
    unsafe {
        let _: () = msg_send![ns_window, setBecomesKeyOnlyIfNeeded: false];
        let _ = ns_window.makeFirstResponder(Some(&*view_ptr));
    }
}

fn screen_for_cursor(mtm: MainThreadMarker) -> Option<Retained<NSScreen>> {
    let mouse = NSEvent::mouseLocation();
    let screens = NSScreen::screens(mtm);
    for screen in screens.iter() {
        let frame = screen.frame();
        let in_x = mouse.x >= frame.origin.x && mouse.x <= frame.origin.x + frame.size.width;
        let in_y = mouse.y >= frame.origin.y && mouse.y <= frame.origin.y + frame.size.height;
        if in_x && in_y {
            return Some(screen);
        }
    }
    NSScreen::mainScreen(mtm)
}

fn bottom_right_rect(visible: CGRect, width: f64, height: f64, margin: f64) -> CGRect {
    let x = visible.origin.x + (visible.size.width - width - margin).max(0.0);
    let y = visible.origin.y + margin;
    CGRect::new(CGPoint::new(x, y), CGSize::new(width, height))
}

pub(super) fn configure_hud_window(window: &Window) {
    let Some((view_ptr, ns_window)) = ns_view_and_window(window) else {
        return;
    };

    // Borderless panel (WITHOUT NonactivatingPanel) removes macOS's default window chrome
    // while allowing full keyboard focus and typing inside GPUIView.
    let target_mask = NSWindowStyleMask::Borderless;
    if ns_window.styleMask() != target_mask {
        ns_window.setStyleMask(target_mask);
    }

    // Transparent, shadowless overlay so our GPUI container owns the exact shadow & glow.
    ns_window.setOpaque(false);
    ns_window.setBackgroundColor(Some(&NSColor::clearColor()));
    ns_window.setHasShadow(false);

    // Stay above normal & fullscreen windows across every Space, out of Cmd+Tab / Expose.
    ns_window.setLevel(NSPopUpMenuWindowLevel);
    ns_window.setCollectionBehavior(
        NSWindowCollectionBehavior::CanJoinAllSpaces
            | NSWindowCollectionBehavior::FullScreenAuxiliary
            | NSWindowCollectionBehavior::IgnoresCycle,
    );
    ns_window.setAnimationBehavior(NSWindowAnimationBehavior::None);

    // Crucial for NSPanel: we decide when to auto-hide (only when Idle, never while reading a report).
    ns_window.setHidesOnDeactivate(false);

    // Changing styleMask resets firstResponder; restore GPUIView immediately so keys work!
    ensure_key_and_first_responder(view_ptr, &ns_window);
}

pub(super) fn position_bottom_right(
    window: &Window,
    executor: &ForegroundExecutor,
    width: f64,
    height: f64,
    margin: f64,
) {
    let Some((_, ns_window)) = ns_view_and_window(window) else {
        return;
    };
    executor
        .spawn(async move {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let Some(screen) = screen_for_cursor(mtm) else {
                return;
            };
            let rect = bottom_right_rect(screen.visibleFrame(), width, height, margin);
            ns_window.setFrame_display_animate(rect, true, false);
        })
        .detach();
}

pub(super) fn resize_bottom_right(
    window: &Window,
    executor: &ForegroundExecutor,
    width: f64,
    height: f64,
    margin: f64,
) {
    let Some((view_ptr, ns_window)) = ns_view_and_window(window) else {
        return;
    };
    let view_addr = view_ptr as usize;
    // Deferring onto GPUI's main-thread foreground executor ensures `setFrame_display_animate`
    // runs AFTER the current `&mut Window` borrow exits, so GPUI's `set_frame_size` resize
    // callback updates `window.viewport_size` synchronously instead of being dropped.
    executor
        .spawn(async move {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let screen = ns_window.screen().or_else(|| screen_for_cursor(mtm));
            let Some(screen) = screen else {
                return;
            };
            let rect = bottom_right_rect(screen.visibleFrame(), width, height, margin);
            ns_window.setFrame_display_animate(rect, true, false);
            ensure_key_and_first_responder(view_addr as *mut NSView, &ns_window);
        })
        .detach();
}

pub(super) fn max_hud_height(window: &Window) -> f64 {
    let Some(mtm) = MainThreadMarker::new() else {
        return 600.0;
    };
    let screen = ns_window_from_gpui(window)
        .and_then(|w| w.screen())
        .or_else(|| screen_for_cursor(mtm));
    let visible_h = screen.map(|s| s.visibleFrame().size.height).unwrap_or(900.0);
    (visible_h * 0.70).clamp(380.0, 680.0)
}

pub(super) fn show_hud_window(
    window: &Window,
    executor: &ForegroundExecutor,
    width: f64,
    height: f64,
    margin: f64,
) {
    configure_hud_window(window);
    let Some((view_ptr, ns_window)) = ns_view_and_window(window) else {
        return;
    };
    let view_addr = view_ptr as usize;
    // Immediately keep alpha at 0 until the first reveal frame paints cleanly.
    ns_window.setAlphaValue(0.0);
    executor
        .spawn(async move {
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            if let Some(screen) = screen_for_cursor(mtm) {
                let rect = bottom_right_rect(screen.visibleFrame(), width, height, margin);
                ns_window.setFrame_display_animate(rect, true, false);
            }
            let app = NSApplication::sharedApplication(mtm);
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
            ns_window.makeKeyAndOrderFront(None);
            ensure_key_and_first_responder(view_addr as *mut NSView, &ns_window);
        })
        .detach();
}

pub(super) fn hide_hud_window(window: &Window) {
    let Some(ns_window) = ns_window_from_gpui(window) else {
        return;
    };
    ns_window.setAlphaValue(0.0);
    ns_window.orderOut(None);
}

pub(super) fn set_hud_alpha(window: &Window, alpha: f64) {
    let Some(ns_window) = ns_window_from_gpui(window) else {
        return;
    };
    ns_window.setAlphaValue(alpha.clamp(0.0, 1.0));
}
