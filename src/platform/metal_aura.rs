//! Native macOS Metal fragment-shader layer (`CAMetalLayer` subview positioned directly
//! behind `GPUIView`) that renders smooth per-pixel SDF + Perlin-noise perimeter aurora effects
//! at Retina 120fps with zero idle GPU cost.

use std::cell::RefCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{self, NonNull};

use gpui_kit::Window;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{MainThreadOnly, define_class, msg_send};
use objc2_app_kit::{NSAutoresizingMaskOptions, NSView, NSWindow, NSWindowOrderingMode};
use objc2_core_foundation::{CGPoint, CGRect, CGSize};
use objc2_foundation::{MainThreadMarker, NSObjectProtocol, NSString};
use objc2_metal::{
    MTLClearColor, MTLCommandBuffer, MTLCommandEncoder, MTLCommandQueue,
    MTLCreateSystemDefaultDevice, MTLDevice, MTLDrawable, MTLLibrary, MTLLoadAction,
    MTLPixelFormat, MTLPrimitiveType, MTLRenderCommandEncoder, MTLRenderPassDescriptor,
    MTLRenderPipelineDescriptor, MTLRenderPipelineState, MTLStoreAction,
};
use objc2_quartz_core::{CAMetalDrawable, CAMetalLayer};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

use super::AuraUniforms;

const AURA_SHADER_MSL: &str = include_str!("aura_shader.metal");

struct AuraViewIvars;

define_class!(
    #[unsafe(super(NSView))]
    #[thread_kind = MainThreadOnly]
    #[ivars = AuraViewIvars]
    struct AuraMetalView;

    unsafe impl NSObjectProtocol for AuraMetalView {}

    impl AuraMetalView {
        // Completely click-through: never intercept mouse events from GPUIView or apps behind.
        #[unsafe(method(hitTest:))]
        fn hit_test(&self, _point: CGPoint) -> *mut NSView {
            ptr::null_mut()
        }
    }
);

impl AuraMetalView {
    fn new(mtm: MainThreadMarker, frame: CGRect) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(AuraViewIvars);
        unsafe { msg_send![super(this), initWithFrame: frame] }
    }
}

struct MetalAuraState {
    _view: Retained<AuraMetalView>,
    layer: Retained<CAMetalLayer>,
    queue: Retained<ProtocolObject<dyn MTLCommandQueue>>,
    pipeline: Retained<ProtocolObject<dyn MTLRenderPipelineState>>,
    window_addr: usize,
    last_drawable_w: u32,
    last_drawable_h: u32,
    is_cleared: bool,
}

thread_local! {
    static AURA_STATE: RefCell<Option<MetalAuraState>> = const { RefCell::new(None) };
}

fn ns_window_from_gpui(window: &Window) -> Option<Retained<NSWindow>> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    let RawWindowHandle::AppKit(appkit) = handle.as_raw() else {
        return None;
    };
    let view_ptr = appkit.ns_view.as_ptr().cast::<NSView>();
    unsafe { (&*view_ptr).window() }
}

fn init_for_window(ns_window: &NSWindow, mtm: MainThreadMarker) -> Option<MetalAuraState> {
    let device = MTLCreateSystemDefaultDevice()?;
    let queue = device.newCommandQueue()?;

    let source = NSString::from_str(AURA_SHADER_MSL);
    let library = match device.newLibraryWithSource_options_error(&source, None) {
        Ok(lib) => lib,
        Err(err) => {
            eprintln!("Metal aura shader compilation failed: {err:?}");
            return None;
        }
    };

    let vert_name = NSString::from_str("aura_vertex");
    let frag_name = NSString::from_str("aura_fragment");
    let vert_fn = library.newFunctionWithName(&vert_name)?;
    let frag_fn = library.newFunctionWithName(&frag_name)?;

    let desc = MTLRenderPipelineDescriptor::new();
    desc.setVertexFunction(Some(&vert_fn));
    desc.setFragmentFunction(Some(&frag_fn));
    let color_att = unsafe { desc.colorAttachments().objectAtIndexedSubscript(0) };
    color_att.setPixelFormat(MTLPixelFormat::BGRA8Unorm);

    let pipeline = match device.newRenderPipelineStateWithDescriptor_error(&desc) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("Metal aura pipeline creation failed: {err:?}");
            return None;
        }
    };

    let content_view = ns_window.contentView()?;
    let bounds = content_view.bounds();

    let layer = CAMetalLayer::new();
    layer.setDevice(Some(&device));
    layer.setPixelFormat(MTLPixelFormat::BGRA8Unorm);
    layer.setFramebufferOnly(true);
    layer.setOpaque(false);
    let scale = ns_window.backingScaleFactor().max(1.0);
    layer.setContentsScale(scale);

    let aura_view = AuraMetalView::new(mtm, bounds);
    aura_view.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    aura_view.setLayer(Some(&layer));
    aura_view.setWantsLayer(true);

    // Mount directly BELOW GPUIView inside contentView so the shader radiates behind the HUD.
    content_view.addSubview_positioned_relativeTo(
        &aura_view,
        NSWindowOrderingMode::Below,
        None,
    );

    let window_addr = ns_window as *const NSWindow as usize;

    Some(MetalAuraState {
        _view: aura_view,
        layer,
        queue,
        pipeline,
        window_addr,
        last_drawable_w: 0,
        last_drawable_h: 0,
        is_cleared: true,
    })
}

/// Renders one Metal fragment shader frame behind `GPUIView`, or clears once and does
/// zero GPU work while idle (`active == false`).
pub(super) fn render(window: &Window, uniforms: &AuraUniforms, active: bool) {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let Some(ns_window) = ns_window_from_gpui(window) else {
        return;
    };
    let window_addr = Retained::as_ptr(&ns_window) as usize;

    AURA_STATE.with(|cell| {
        let mut slot = cell.borrow_mut();

        // Lazily initialize once for the HUD window.
        let needs_init = match slot.as_ref() {
            Some(s) => s.window_addr != window_addr,
            None => true,
        };
        if needs_init {
            if !active {
                return;
            }
            *slot = init_for_window(&ns_window, mtm);
        }

        let Some(state) = slot.as_mut() else {
            return;
        };

        // Zero idle GPU cost: once cleared, emit zero Metal command buffers until active again.
        if !active && state.is_cleared {
            return;
        }

        let Some(content_view) = ns_window.contentView() else {
            return;
        };
        let bounds = content_view.bounds();
        if bounds.size.width < 2.0 || bounds.size.height < 2.0 {
            return;
        }
        state._view.setFrame(bounds);
        state.layer.setFrame(bounds);

        let scale = ns_window.backingScaleFactor().max(1.0);
        let draw_w = (bounds.size.width * scale).round().max(1.0) as u32;
        let draw_h = (bounds.size.height * scale).round().max(1.0) as u32;
        if draw_w != state.last_drawable_w || draw_h != state.last_drawable_h {
            state.layer.setContentsScale(scale);
            state
                .layer
                .setDrawableSize(CGSize::new(draw_w as f64, draw_h as f64));
            state.last_drawable_w = draw_w;
            state.last_drawable_h = draw_h;
        }

        let Some(drawable) = state.layer.nextDrawable() else {
            return;
        };
        let Some(cmd_buf) = state.queue.commandBuffer() else {
            return;
        };

        let pass = MTLRenderPassDescriptor::new();
        let color_att = unsafe { pass.colorAttachments().objectAtIndexedSubscript(0) };
        let tex = drawable.texture();
        color_att.setTexture(Some(&tex));
        color_att.setLoadAction(MTLLoadAction::Clear);
        color_att.setStoreAction(MTLStoreAction::Store);
        color_att.setClearColor(MTLClearColor {
            red: 0.0,
            green: 0.0,
            blue: 0.0,
            alpha: 0.0,
        });

        let Some(encoder) = cmd_buf.renderCommandEncoderWithDescriptor(&pass) else {
            return;
        };

        if active {
            encoder.setRenderPipelineState(&state.pipeline);
            unsafe {
                let bytes = NonNull::from(uniforms).cast::<c_void>();
                encoder.setFragmentBytes_length_atIndex(bytes, size_of::<AuraUniforms>(), 0);
                encoder.drawPrimitives_vertexStart_vertexCount(MTLPrimitiveType::Triangle, 0, 3);
            }
            state.is_cleared = false;
        } else {
            // Clear-only pass: erases the last active frame cleanly and goes completely idle.
            state.is_cleared = true;
        }

        encoder.endEncoding();
        let mtl_drawable: &ProtocolObject<dyn MTLDrawable> = ProtocolObject::from_ref(&*drawable);
        cmd_buf.presentDrawable(mtl_drawable);
        cmd_buf.commit();
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metal_aura_shader_compiles_and_builds_pipeline() {
        let Some(device) = MTLCreateSystemDefaultDevice() else {
            return;
        };
        let source = NSString::from_str(AURA_SHADER_MSL);
        let library = device
            .newLibraryWithSource_options_error(&source, None)
            .expect("aura_shader.metal must compile cleanly in Metal");
        let vert_fn = library
            .newFunctionWithName(&NSString::from_str("aura_vertex"))
            .expect("aura_vertex function missing");
        let frag_fn = library
            .newFunctionWithName(&NSString::from_str("aura_fragment"))
            .expect("aura_fragment function missing");

        let desc = MTLRenderPipelineDescriptor::new();
        desc.setVertexFunction(Some(&vert_fn));
        desc.setFragmentFunction(Some(&frag_fn));
        let color_att = unsafe { desc.colorAttachments().objectAtIndexedSubscript(0) };
        color_att.setPixelFormat(MTLPixelFormat::BGRA8Unorm);

        device
            .newRenderPipelineStateWithDescriptor_error(&desc)
            .expect("Metal aura pipeline must link cleanly");
    }
}
