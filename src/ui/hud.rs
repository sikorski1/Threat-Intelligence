//! Bottom-right floating developer HUD:
//! - Right-to-left circular logo reveal unfurling a monospace terminal input bar
//! - Caret-anchored GPU-painted keystroke droplets, submit wave, scanning beam & verdict ripple
//! - Clipboard ghost indicator suggestion (`Tab` fill / `Enter` scan)
//! - Inline processing status on the compact bar (no premature vertical jump)
//! - Smooth upward drawer expansion for the scrollable terminal report
//! - Preserves last report in memory across hide/show; double-Esc collapses then hides

use std::rc::Rc;
use std::time::{Duration, Instant};

use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{Icon, IconName, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AppContext as _, BoxShadow, ClipboardItem, Context, Div, Entity, FocusHandle, Focusable,
    FontWeight, Hsla, InteractiveElement, IntoElement, KeyDownEvent, ParentElement, Render,
    SharedString, StatefulInteractiveElement, Styled, Subscription, Task, Window, div, img, point,
    px, rgb,
};

use super::components::{caption, ellipsize_middle, kbd, kind_pill, mono};
use super::effects::{AuraTargetRect, EffectsEngine};
use super::report;
use super::theme::{FONT_MONO, app_icon, colors, text};
use crate::core::analysis::{self, IndicatorKind, PipelineStep, Report};
use crate::platform;

/// Layered bottom-right HUD geometry matching the sketch:
/// - A prominent circular icon (`58×58`) sits on top (highest z-order) of the bottom-left junction
/// - Bottom input rectangle (`46px` tall) extends rightward from behind the circle's center
/// - Top report rectangle rises directly above the input rectangle, aligned with the circle's center
pub const CIRCLE_SIZE: f32 = 58.0;
pub const CIRCLE_RADIUS: f32 = CIRCLE_SIZE * 0.5;
pub const INPUT_HEIGHT: f32 = 46.0;
pub const INPUT_BOTTOM_OFFSET: f32 = (CIRCLE_SIZE - INPUT_HEIGHT) * 0.5; // 6px overhang top & bottom
pub const HUD_WIDTH: f32 = 460.0;
pub const RECT_WIDTH: f32 = HUD_WIDTH - CIRCLE_RADIUS; // 431px
/// Generous transparent outer gutter (`44px`, matching t3code's perimeter spread) so the
/// crisp expanding send ring (40px reach) and warped keystroke ripples never clip at window edges.
pub const HUD_PADDING: f32 = 44.0;
pub const WINDOW_WIDTH: f32 = HUD_WIDTH + HUD_PADDING * 2.0;
pub const COLLAPSED_HEIGHT: f32 = CIRCLE_SIZE + HUD_PADDING * 2.0;
const VALIDATION_EXTRA: f32 = 30.0;
const ERROR_PANEL_HEIGHT: f32 = 284.0;
pub const SCREEN_MARGIN: f32 = 4.0;

const REVEAL_DURATION: Duration = Duration::from_millis(340);
const DRAWER_DURATION: Duration = Duration::from_millis(260);
const AUTO_HIDE_GRACE: Duration = Duration::from_millis(280);
const HISTORY_LIMIT: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StepStatus {
    Pending,
    Running,
    Done,
    Failed,
}

struct StepView {
    step: PipelineStep,
    status: StepStatus,
    elapsed_ms: Option<u64>,
}

struct Run {
    indicator: String,
    kind: IndicatorKind,
    steps: Vec<StepView>,
    started: Instant,
}

impl Run {
    fn active_step(&self) -> Option<(usize, &StepView)> {
        self.steps
            .iter()
            .enumerate()
            .find(|(_, s)| s.status == StepStatus::Running)
    }

    fn failed_step(&self) -> Option<&StepView> {
        self.steps.iter().find(|s| s.status == StepStatus::Failed)
    }
}

enum Phase {
    Idle,
    Loading(Run),
    Done(Rc<Report>),
    Failed { run: Run, message: String },
}

pub(crate) struct Hud {
    focus_handle: FocusHandle,
    input: Entity<InputState>,
    hotkey_label: SharedString,
    visible: bool,
    shown_at: Instant,
    reveal_started: Option<Instant>,
    drawer_started: Option<Instant>,
    detected: Option<IndicatorKind>,
    clipboard_hint: Option<(String, IndicatorKind)>,
    validation: Option<SharedString>,
    phase: Phase,
    task: Option<Task<Option<()>>>,
    last_query: Option<String>,
    history: Vec<String>,
    history_cursor: Option<usize>,
    suppress_change_fx: bool,
    copied_until: Option<Instant>,
    effects: EffectsEngine,
    _subscriptions: Vec<Subscription>,
}

impl Focusable for Hud {
    fn focus_handle(&self, _cx: &gpui_kit::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Hud {
    pub fn new(hotkey_label: String, window: &mut Window, cx: &mut Context<Self>) -> Self {
        platform::configure_hud_window(window);
        platform::position_bottom_right(
            window,
            cx.foreground_executor(),
            WINDOW_WIDTH,
            COLLAPSED_HEIGHT,
            SCREEN_MARGIN,
        );

        let focus_handle = cx.focus_handle();
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(""));

        let input_sub = cx.subscribe_in(&input, window, Self::on_input_event);
        let activation_sub = cx.observe_window_activation(window, Self::on_window_activation);

        let mut hud = Self {
            focus_handle,
            input,
            hotkey_label: hotkey_label.into(),
            visible: true,
            shown_at: Instant::now(),
            reveal_started: Some(Instant::now()),
            drawer_started: None,
            detected: None,
            clipboard_hint: None,
            validation: None,
            phase: Phase::Idle,
            task: None,
            last_query: None,
            history: Vec::new(),
            history_cursor: None,
            suppress_change_fx: false,
            copied_until: None,
            effects: EffectsEngine::new(),
            _subscriptions: vec![input_sub, activation_sub],
        };

        hud.refresh_clipboard_hint(cx);
        hud.focus_input(window, cx);
        hud
    }

    /// Ensures the initial window becomes key, restores GPUIView as firstResponder, and focuses input.
    pub fn activate_initial(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let target_h = self.desired_window_height(window);
        platform::show_hud_window(
            window,
            cx.foreground_executor(),
            WINDOW_WIDTH,
            target_h,
            SCREEN_MARGIN,
        );
        self.focus_input(window, cx);
        cx.notify();
    }

    // -----------------------------------------------------------------------
    // Window visibility & bottom-right sizing
    // -----------------------------------------------------------------------

    pub fn toggle_visibility(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.visible {
            self.hide(window, cx);
        } else {
            self.show(window, cx);
        }
    }

    pub fn show(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let now = Instant::now();
        self.visible = true;
        self.shown_at = now;
        self.reveal_started = Some(now);
        if self.is_expanded() {
            self.drawer_started = Some(now);
        }

        let target_h = self.desired_window_height(window);
        platform::show_hud_window(
            window,
            cx.foreground_executor(),
            WINDOW_WIDTH,
            target_h,
            SCREEN_MARGIN,
        );

        if matches!(self.phase, Phase::Idle) {
            self.refresh_clipboard_hint(cx);
            self.focus_input(window, cx);
        } else {
            window.focus(&self.focus_handle, cx);
        }
        cx.notify();
    }

    pub fn show_new_lookup(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.collapse_to_idle(window, cx);
        if !self.visible {
            self.show(window, cx);
        } else {
            let target_h = self.desired_window_height(window);
            platform::show_hud_window(
                window,
                cx.foreground_executor(),
                WINDOW_WIDTH,
                target_h,
                SCREEN_MARGIN,
            );
            self.focus_input(window, cx);
        }
    }

    pub fn hide(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.visible {
            return;
        }
        self.visible = false;
        self.reveal_started = None;
        self.effects.clear_transient();
        platform::render_aura(window, &platform::AuraUniforms::default(), false);
        platform::hide_hud_window(window);
        cx.notify();
    }

    fn on_window_activation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.visible || window.is_window_active() {
            return;
        }
        // Grace period prevents a momentary activation race immediately after summoning.
        if self.shown_at.elapsed() < AUTO_HIDE_GRACE {
            return;
        }
        // Auto-hide on click-away only when Idle; stay pinned while loading or reading a report.
        if matches!(self.phase, Phase::Idle) {
            self.hide(window, cx);
        }
    }

    fn is_loading(&self) -> bool {
        matches!(self.phase, Phase::Loading(_))
    }

    fn is_expanded(&self) -> bool {
        matches!(self.phase, Phase::Done(_) | Phase::Failed { .. })
    }

    fn desired_window_height(&self, window: &Window) -> f32 {
        match &self.phase {
            Phase::Idle => {
                if self.validation.is_some() {
                    COLLAPSED_HEIGHT + VALIDATION_EXTRA
                } else {
                    COLLAPSED_HEIGHT
                }
            }
            Phase::Loading(_) => COLLAPSED_HEIGHT,
            Phase::Failed { .. } => ERROR_PANEL_HEIGHT,
            Phase::Done(_) => platform::max_hud_height(window),
        }
    }

    fn sync_window_height(&self, window: &mut Window, cx: &Context<Self>) {
        if self.visible {
            platform::resize_bottom_right(
                window,
                cx.foreground_executor(),
                WINDOW_WIDTH,
                self.desired_window_height(window),
                SCREEN_MARGIN,
            );
        }
    }

    fn focus_input(&self, window: &mut Window, cx: &mut Context<Self>) {
        self.input.update(cx, |state, cx| state.focus(window, cx));
    }

    // -----------------------------------------------------------------------
    // Clipboard & input handling
    // -----------------------------------------------------------------------

    fn refresh_clipboard_hint(&mut self, cx: &mut Context<Self>) {
        self.clipboard_hint = cx
            .read_from_clipboard()
            .and_then(|item| item.text())
            .and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.len() > 160 || trimmed.contains('\n') {
                    return None;
                }
                let kind = IndicatorKind::detect(trimmed);
                (kind != IndicatorKind::Unknown).then(|| (trimmed.to_string(), kind))
            });
    }

    fn set_input_value_quiet(&mut self, value: &str, window: &mut Window, cx: &mut Context<Self>) {
        self.suppress_change_fx = true;
        self.input
            .update(cx, |state, cx| state.set_value(value, window, cx));
        self.suppress_change_fx = false;
    }

    fn on_input_event(
        &mut self,
        state: &Entity<InputState>,
        event: &InputEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            InputEvent::Change => {
                let raw = state.read(cx).value();
                let trimmed = raw.trim();
                self.detected = (!trimmed.is_empty()).then(|| IndicatorKind::detect(trimmed));
                let had_validation = self.validation.take().is_some();
                if had_validation {
                    self.sync_window_height(window, cx);
                }

                if !self.suppress_change_fx {
                    self.history_cursor = None;
                    let origin = self.nearest_edge_to_caret(state, cx);
                    self.effects.stroke(origin);
                }
                cx.notify();
            }
            InputEvent::PressEnter { .. } => self.analyze(window, cx),
            _ => {}
        }
    }

    /// Computes the point on the input rectangle's nearest edge relative to its center,
    /// matching `nearestEdgeToCaret()` in `iwoplaza/t3code`'s `ComposerEffects.tsx`.
    /// Uses `InputState::cursor()` character index + `JetBrains Mono` glyph advance so
    /// there is zero 1-frame layout lag on the first keystroke.
    fn nearest_edge_to_caret(&self, state: &Entity<InputState>, cx: &Context<Self>) -> [f32; 2] {
        let s = state.read(cx);
        let hx = RECT_WIDTH * 0.5;
        let hy = INPUT_HEIGHT * 0.5;
        // Inside the 431px input rect: 38px circle clearance + 16px `>` prompt = 54px.
        let caret_in_rect_x = (54.0 + s.cursor() as f32 * 7.5).clamp(54.0, RECT_WIDTH - 80.0);
        let x = (caret_in_rect_x - hx).clamp(-hx, hx);
        // Single-line input is vertically centered; bias cleanly to the top edge (`-hy`)
        // so ripples emanate above the input bar just like t3code's top-line typing.
        [x, -hy]
    }

    fn accept_clipboard_hint(&mut self, run_now: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some((text, kind)) = self.clipboard_hint.take() else {
            return;
        };
        self.set_input_value_quiet(&text, window, cx);
        self.detected = Some(kind);
        self.validation = None;
        self.effects.stroke([0.0, -INPUT_HEIGHT * 0.5]);
        if run_now {
            self.start(text, window, cx);
        } else {
            self.focus_input(window, cx);
            cx.notify();
        }
    }

    fn cycle_history(&mut self, backwards: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.history.is_empty() || !matches!(self.phase, Phase::Idle) {
            return;
        }
        let next = match (self.history_cursor, backwards) {
            (None, true) => Some(self.history.len() - 1),
            (None, false) => return,
            (Some(0), true) => Some(0),
            (Some(idx), true) => Some(idx - 1),
            (Some(idx), false) if idx + 1 < self.history.len() => Some(idx + 1),
            (Some(_), false) => None,
        };
        self.history_cursor = next;
        match next {
            Some(idx) => {
                let query = self.history[idx].clone();
                self.detected = Some(IndicatorKind::detect(&query));
                self.set_input_value_quiet(&query, window, cx);
            }
            None => {
                self.detected = None;
                self.set_input_value_quiet("", window, cx);
            }
        }
        cx.notify();
    }

    // -----------------------------------------------------------------------
    // Analysis pipeline & state transitions
    // -----------------------------------------------------------------------

    fn analyze(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_loading() {
            return;
        }
        let raw = self.input.read(cx).value().trim().to_string();
        if raw.is_empty() {
            if self.clipboard_hint.is_some() {
                self.accept_clipboard_hint(true, window, cx);
                return;
            }
            self.validation = Some("enter an IP, domain, hash, CVE, or package@version".into());
            self.sync_window_height(window, cx);
            cx.notify();
            return;
        }
        self.start(raw, window, cx);
    }

    fn start(&mut self, raw: String, window: &mut Window, cx: &mut Context<Self>) {
        let kind = IndicatorKind::detect(&raw);
        if kind == IndicatorKind::Unknown {
            self.validation = Some(
                "unrecognized format — try IP, domain, MD5/SHA, CVE-YYYY-NNNN, or pkg@ver".into(),
            );
            self.effects.attention(colors::critical());
            self.sync_window_height(window, cx);
            cx.notify();
            return;
        }

        // Record in session history (deduplicated at tail).
        if self.history.last().map(String::as_str) != Some(raw.as_str()) {
            self.history.retain(|item| item != &raw);
            self.history.push(raw.clone());
            if self.history.len() > HISTORY_LIMIT {
                self.history.remove(0);
            }
        }
        self.history_cursor = None;

        let pipeline = analysis::pipeline(kind);
        self.validation = None;
        self.clipboard_hint = None;
        self.detected = Some(kind);
        self.copied_until = None;
        self.last_query = Some(raw.clone());
        self.drawer_started = None;

        self.effects.send();

        self.phase = Phase::Loading(Run {
            indicator: raw.clone(),
            kind,
            steps: pipeline
                .into_iter()
                .enumerate()
                .map(|(i, step)| StepView {
                    step,
                    status: match i {
                        0 => StepStatus::Done,
                        1 => StepStatus::Running,
                        _ => StepStatus::Pending,
                    },
                    elapsed_ms: (i == 0).then_some(0),
                })
                .collect(),
            started: Instant::now(),
        });

        // Stay strictly compact bar height during loading.
        self.sync_window_height(window, cx);
        window.focus(&self.focus_handle, cx);

        let window_handle = window.window_handle();
        self.task = Some(cx.spawn(async move |this, cx| {
            let executor = cx.background_executor().clone();
            let result = analysis::run(raw, kind, executor, || {
                let _ = this.update(cx, |this, cx| {
                    if let Phase::Loading(run) = &mut this.phase {
                        if let Some(step) = run.steps.get_mut(1) {
                            step.status = StepStatus::Done;
                            step.elapsed_ms = Some(run.started.elapsed().as_millis() as u64);
                        }
                        if let Some(step) = run.steps.get_mut(2) {
                            step.status = StepStatus::Running;
                        }
                    }
                    cx.notify();
                });
            })
            .await;

            let _ = window_handle.update(cx, |_, window, cx| {
                let _ = this.update(cx, |this, cx| {
                    match result {
                        Ok(report) => {
                            let risk_color = colors::risk(report.risk);
                            this.phase = Phase::Done(Rc::new(report));
                            this.drawer_started = Some(Instant::now());
                            this.sync_window_height(window, cx);
                            this.effects.complete(risk_color);
                        }
                        Err(message) => {
                            if let Phase::Loading(mut run) =
                                std::mem::replace(&mut this.phase, Phase::Idle)
                            {
                                if let Some(step) = run
                                    .steps
                                    .iter_mut()
                                    .find(|step| step.status == StepStatus::Running)
                                {
                                    step.status = StepStatus::Failed;
                                }
                                this.phase = Phase::Failed { run, message };
                                this.drawer_started = Some(Instant::now());
                                this.sync_window_height(window, cx);
                                this.effects.attention(colors::critical());
                            }
                        }
                    }
                    cx.notify();
                });
            });
            Some(())
        }));
        cx.notify();
    }

    fn cancel_loading(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.phase = Phase::Idle;
        self.sync_window_height(window, cx);
        self.focus_input(window, cx);
        cx.notify();
    }

    fn collapse_to_idle(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.task = None;
        self.effects.clear_transient();
        self.phase = Phase::Idle;
        self.drawer_started = None;
        self.detected = None;
        self.validation = None;
        self.copied_until = None;
        self.history_cursor = None;
        self.set_input_value_quiet("", window, cx);
        self.refresh_clipboard_hint(cx);
        self.sync_window_height(window, cx);
        self.focus_input(window, cx);
        cx.notify();
    }

    fn rerun(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(query) = self.last_query.clone() {
            self.start(query, window, cx);
        }
    }

    fn copy_report(&mut self, cx: &mut Context<Self>) {
        if let Phase::Done(report) = &self.phase {
            cx.write_to_clipboard(ClipboardItem::new_string(report.to_markdown()));
            self.copied_until = Some(Instant::now() + Duration::from_secs(2));
            self.effects.send();
            cx.notify();
        }
    }

    fn open_primary_source(&self, cx: &mut Context<Self>) {
        if let Phase::Done(report) = &self.phase
            && let Some(src) = report.sources.first()
        {
            cx.open_url(&src.url);
        }
    }

    fn handle_escape(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match &self.phase {
            Phase::Loading(_) => self.cancel_loading(window, cx),
            Phase::Done(_) | Phase::Failed { .. } => {
                // First Esc collapses the report/error drawer back to the empty input bar.
                self.collapse_to_idle(window, cx);
            }
            Phase::Idle => {
                // Second Esc (while in compact input bar) hides the HUD.
                self.hide(window, cx);
            }
        }
    }

    fn on_capture_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = event.keystroke.modifiers;
        let cmd = mods.platform;

        if key == "escape" && !cmd && !mods.control && !mods.alt {
            self.handle_escape(window, cx);
            cx.stop_propagation();
            return;
        }

        if cmd && key == "q" {
            cx.quit();
            cx.stop_propagation();
            return;
        }

        if cmd && key == "k" {
            self.collapse_to_idle(window, cx);
            cx.stop_propagation();
            return;
        }

        if cmd && mods.shift && key == "c" && matches!(self.phase, Phase::Done(_)) {
            self.copy_report(cx);
            cx.stop_propagation();
            return;
        }

        if cmd && key == "r" && self.last_query.is_some() && !self.is_loading() {
            self.rerun(window, cx);
            cx.stop_propagation();
            return;
        }

        if cmd && key == "o" && matches!(self.phase, Phase::Done(_)) {
            self.open_primary_source(cx);
            cx.stop_propagation();
            return;
        }

        if cmd && key == "e" {
            let on = self.effects.toggle();
            if on {
                self.effects.stroke([0.0, -INPUT_HEIGHT * 0.5]);
            }
            cx.notify();
            cx.stop_propagation();
            return;
        }

        if matches!(self.phase, Phase::Idle) && !cmd && !mods.control && !mods.alt {
            let input_empty = self.input.read(cx).value().trim().is_empty();
            if key == "tab" && input_empty && self.clipboard_hint.is_some() {
                self.accept_clipboard_hint(false, window, cx);
                cx.stop_propagation();
                return;
            }
            if key == "up" && (input_empty || self.history_cursor.is_some()) {
                self.cycle_history(true, window, cx);
                cx.stop_propagation();
                return;
            }
            if key == "down" && self.history_cursor.is_some() {
                self.cycle_history(false, window, cx);
                cx.stop_propagation();
            }
        }
    }

    // -----------------------------------------------------------------------
    // Animation progress helpers
    // -----------------------------------------------------------------------

    fn reveal_progress(&self, now: Instant) -> f32 {
        let Some(started) = self.reveal_started else {
            return 1.0;
        };
        let raw = (now.saturating_duration_since(started).as_secs_f32()
            / REVEAL_DURATION.as_secs_f32())
        .clamp(0.0, 1.0);
        // Smooth quartic ease-out (snappy launch, velvety settle).
        let inv = 1.0 - raw;
        1.0 - inv * inv * inv * inv
    }

    fn drawer_progress(&self, now: Instant) -> f32 {
        let Some(started) = self.drawer_started else {
            return 1.0;
        };
        let raw = (now.saturating_duration_since(started).as_secs_f32()
            / DRAWER_DURATION.as_secs_f32())
        .clamp(0.0, 1.0);
        let inv = 1.0 - raw;
        1.0 - inv * inv * inv
    }

    // -----------------------------------------------------------------------
    // Rendering
    // -----------------------------------------------------------------------

    fn logo_ring_color(&self) -> Hsla {
        match &self.phase {
            Phase::Idle => {
                if matches!(self.detected, Some(k) if k != IndicatorKind::Unknown) {
                    colors::accent()
                } else {
                    colors::border_strong()
                }
            }
            Phase::Loading(_) => colors::accent(),
            Phase::Done(report) => colors::risk(report.risk),
            Phase::Failed { .. } => colors::critical(),
        }
    }

    fn render_logo_badge(&self, now: Instant, circle_left: f32, cx: &mut Context<Self>) -> impl IntoElement {
        let ring_color = self.logo_ring_color();
        let pulse_opacity = match &self.phase {
            Phase::Loading(run) => {
                let phase = now.saturating_duration_since(run.started).as_secs_f32() * 4.5;
                0.45 + 0.50 * (0.5 + 0.5 * phase.sin())
            }
            _ => 0.85,
        };

        div()
            .id("hud-logo")
            .absolute()
            .left(px(circle_left))
            .bottom_0()
            .size(px(CIRCLE_SIZE))
            .rounded_full()
            .p(px(2.5))
            .bg(colors::bg())
            .border_2()
            .border_color(ring_color.opacity(pulse_opacity))
            .shadow(Self::circle_shadow(ring_color))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .on_click(cx.listener(|this, _, window, cx| {
                if matches!(this.phase, Phase::Idle) {
                    this.focus_input(window, cx);
                } else if !this.is_loading() {
                    this.collapse_to_idle(window, cx);
                }
            }))
            .child(img(app_icon()).size(px(CIRCLE_SIZE - 8.0)).rounded_full())
    }

    fn render_fx_button(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let on = self.effects.is_enabled();
        div()
            .id("hud-fx-toggle")
            .flex_none()
            .px(px(5.0))
            .py(px(2.0))
            .rounded(px(4.0))
            .cursor_pointer()
            .bg(if on {
                colors::accent().opacity(0.10)
            } else {
                colors::raised().opacity(0.6)
            })
            .border_1()
            .border_color(if on {
                colors::accent().opacity(0.32)
            } else {
                colors::border()
            })
            .hover(|el| el.border_color(colors::accent()))
            .on_click(cx.listener(|this, _, _, cx| {
                let enabled = this.effects.toggle();
                if enabled {
                    this.effects.stroke([0.0, -INPUT_HEIGHT * 0.5]);
                }
                cx.notify();
            }))
            .child(
                mono("fx")
                    .text_size(px(9.5))
                    .line_height(px(12.0))
                    .text_color(if on {
                        colors::accent()
                    } else {
                        colors::text_muted()
                    }),
            )
    }

    fn render_bar_contents(
        &self,
        now: Instant,
        reveal_t: f32,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let content_opacity = ((reveal_t - 0.22) / 0.78).clamp(0.0, 1.0);

        match &self.phase {
            Phase::Idle => {
                let empty = self.input.read(cx).value().trim().is_empty();
                let show_clip = empty && self.clipboard_hint.is_some();

                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .gap_2()
                    .opacity(content_opacity)
                    .child(
                        mono(">")
                            .flex_none()
                            .text_size(px(13.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(colors::accent()),
                    )
                    .child(
                        div()
                            .relative()
                            .flex_1()
                            .min_w_0()
                            .h(px(30.0))
                            .flex()
                            .items_center()
                            .when(show_clip, |el| {
                                let Some((clip_text, clip_kind)) = self.clipboard_hint.as_ref()
                                else {
                                    return el;
                                };
                                el.child(
                                    h_flex()
                                        .absolute()
                                        .inset_0()
                                        .items_center()
                                        .justify_between()
                                        .gap_1p5()
                                        .pl(px(2.0))
                                        .child(
                                            mono(ellipsize_middle(clip_text, 20))
                                                .flex_1()
                                                .min_w_0()
                                                .text_size(px(text::BODY))
                                                .text_color(colors::text_muted())
                                                .overflow_hidden()
                                                .text_ellipsis(),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_none()
                                                .items_center()
                                                .gap_1()
                                                .child(kind_pill(*clip_kind))
                                                .child(kbd("tab"))
                                                .child(kbd("↵")),
                                        ),
                                )
                            })
                            .when(empty && !show_clip, |el| {
                                el.child(
                                    h_flex()
                                        .absolute()
                                        .inset_0()
                                        .items_center()
                                        .justify_between()
                                        .gap_1p5()
                                        .pl(px(2.0))
                                        .child(
                                            mono("ip · domain · hash · cve · pkg")
                                                .flex_1()
                                                .min_w_0()
                                                .text_size(px(text::SMALL))
                                                .text_color(colors::text_muted().opacity(0.8))
                                                .overflow_hidden()
                                                .text_ellipsis(),
                                        )
                                        .child(kbd(self.hotkey_label.clone())),
                                )
                            })
                            .child(
                                Input::new(&self.input)
                                    .w_full()
                                    .px_0()
                                    .appearance(false)
                                    .bordered(false)
                                    .focus_bordered(false)
                                    .font_family(FONT_MONO)
                                    .text_size(px(text::BODY)),
                            ),
                    )
                    .when(!empty, |el| {
                        el.child(
                            h_flex()
                                .flex_none()
                                .items_center()
                                .gap_1()
                                .when_some(self.detected, |row, kind| row.child(kind_pill(kind)))
                                .child(
                                    div()
                                        .id("hud-submit-hint")
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.analyze(window, cx)
                                        }))
                                        .child(kbd("↵")),
                                ),
                        )
                    })
                    .child(self.render_fx_button(cx))
            }

            Phase::Loading(run) => {
                let total = run.steps.len().saturating_sub(1).max(1);
                let (step_idx, step_label) = match run.active_step() {
                    Some((i, s)) => (
                        i.max(1),
                        format!(
                            "{} · {}",
                            s.step.label.to_ascii_lowercase(),
                            s.step.source.to_ascii_lowercase()
                        ),
                    ),
                    None => (total, "finalizing report".to_string()),
                };
                let elapsed = now.saturating_duration_since(run.started).as_secs_f32();
                let dots = match ((elapsed * 3.0) as usize) % 4 {
                    0 => "",
                    1 => ".",
                    2 => "..",
                    _ => "...",
                };

                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .opacity(content_opacity)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap(px(1.0))
                            .child(
                                h_flex()
                                    .items_center()
                                    .gap_1p5()
                                    .min_w_0()
                                    .child(
                                        mono(ellipsize_middle(&run.indicator, 24))
                                            .text_size(px(text::BODY))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(colors::text())
                                            .overflow_hidden()
                                            .text_ellipsis(),
                                    )
                                    .child(kind_pill(run.kind)),
                            )
                            .child(
                                h_flex()
                                    .min_w_0()
                                    .items_center()
                                    .gap_1p5()
                                    .child(
                                        mono(format!("[{step_idx}/{total}] {step_label}{dots}"))
                                            .flex_1()
                                            .min_w_0()
                                            .text_size(px(text::CAPTION))
                                            .text_color(colors::accent())
                                            .overflow_hidden()
                                            .text_ellipsis(),
                                    )
                                    .child(caption(format!("{elapsed:.1}s"))),
                            ),
                    )
                    .child(
                        div()
                            .id("hud-cancel")
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.cancel_loading(window, cx)
                            }))
                            .child(kbd("esc")),
                    )
            }

            Phase::Done(_) | Phase::Failed { .. } => {
                let is_done = matches!(self.phase, Phase::Done(_));
                h_flex()
                    .flex_1()
                    .min_w_0()
                    .items_center()
                    .justify_between()
                    .gap_1p5()
                    .opacity(content_opacity)
                    .child(
                        h_flex()
                            .items_center()
                            .gap_2()
                            .child(
                                h_flex()
                                    .id("hud-bar-new")
                                    .items_center()
                                    .gap_1()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.collapse_to_idle(window, cx)
                                    }))
                                    .child(kbd("⌘K"))
                                    .child(caption("new")),
                            )
                            .when(is_done, |row| {
                                row.child(
                                    h_flex()
                                        .id("hud-bar-copy")
                                        .items_center()
                                        .gap_1()
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.copy_report(cx)
                                        }))
                                        .child(kbd("⌘⇧C"))
                                        .child(caption("copy")),
                                )
                            })
                            .child(
                                h_flex()
                                    .id("hud-bar-rerun")
                                    .items_center()
                                    .gap_1()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.rerun(window, cx)
                                    }))
                                    .child(kbd("⌘R"))
                                    .child(caption("rerun")),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_none()
                            .items_center()
                            .gap_1p5()
                            .child(self.render_fx_button(cx))
                            .child(
                                div()
                                    .id("hud-bar-esc")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.handle_escape(window, cx)
                                    }))
                                    .child(kbd("esc")),
                            ),
                    )
            }
        }
    }

    fn render_report_toolbar(&self, now: Instant, cx: &mut Context<Self>) -> Div {
        let copied = self.copied_until.is_some_and(|until| now < until);

        let icon_btn = |id: &'static str, icon: IconName, label: &'static str, active: bool| {
            h_flex()
                .id(id)
                .items_center()
                .gap_1()
                .px_1p5()
                .py(px(2.0))
                .rounded(px(5.0))
                .bg(if active {
                    colors::accent().opacity(0.16)
                } else {
                    colors::raised().opacity(0.75)
                })
                .border_1()
                .border_color(if active {
                    colors::accent().opacity(0.45)
                } else {
                    colors::border()
                })
                .cursor_pointer()
                .hover(|el| el.border_color(colors::accent()))
                .child(
                    Icon::new(icon)
                        .size(px(11.0))
                        .text_color(if active {
                            colors::accent()
                        } else {
                            colors::text_secondary()
                        }),
                )
                .child(
                    mono(label)
                        .text_size(px(9.5))
                        .text_color(if active {
                            colors::accent()
                        } else {
                            colors::text_secondary()
                        }),
                )
        };

        h_flex()
            .items_center()
            .gap_1()
            .child(
                icon_btn(
                    "hud-copy-md",
                    if copied {
                        IconName::Check
                    } else {
                        IconName::Copy
                    },
                    if copied { "copied" } else { "md" },
                    copied,
                )
                .on_click(cx.listener(|this, _, _, cx| this.copy_report(cx))),
            )
            .child(
                icon_btn("hud-rerun-top", IconName::RefreshCw, "run", false)
                    .on_click(cx.listener(|this, _, window, cx| this.rerun(window, cx))),
            )
            .child(
                icon_btn("hud-collapse-top", IconName::Close, "esc", false)
                    .on_click(cx.listener(|this, _, window, cx| this.collapse_to_idle(window, cx))),
            )
    }

    fn render_failed_drawer(&self, run: &Run, message: &str, cx: &mut Context<Self>) -> Div {
        let failed_source = run
            .failed_step()
            .map(|s| s.step.source)
            .unwrap_or("Analysis");

        v_flex()
            .w_full()
            .flex_1()
            .min_h_0()
            .p_3p5()
            .gap_2p5()
            .bg(colors::surface().opacity(0.96))
            .child(
                h_flex()
                    .w_full()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        h_flex()
                            .items_center()
                            .gap_1p5()
                            .child(
                                Icon::new(IconName::TriangleAlert)
                                    .size(px(14.0))
                                    .text_color(colors::critical()),
                            )
                            .child(
                                mono(format!("{} failed", failed_source.to_ascii_lowercase()))
                                    .text_size(px(text::TITLE))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(colors::critical()),
                            ),
                    )
                    .child(caption(ellipsize_middle(&run.indicator, 22))),
            )
            .child(
                div()
                    .id("hud-err-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scrollbar()
                    .child(
                        mono(message.to_string())
                            .text_size(px(text::SMALL))
                            .text_color(colors::text_secondary()),
                    ),
            )
            .child(
                h_flex()
                    .items_center()
                    .gap_2()
                    .child(
                        h_flex()
                            .id("hud-retry-err")
                            .items_center()
                            .gap_1p5()
                            .px_2p5()
                            .py_1()
                            .rounded(px(6.0))
                            .bg(colors::accent().opacity(0.16))
                            .border_1()
                            .border_color(colors::accent().opacity(0.45))
                            .cursor_pointer()
                            .hover(|el| el.bg(colors::accent().opacity(0.24)))
                            .on_click(cx.listener(|this, _, window, cx| this.rerun(window, cx)))
                            .child(
                                Icon::new(IconName::RefreshCw)
                                    .size(px(11.0))
                                    .text_color(colors::accent()),
                            )
                            .child(
                                mono("retry")
                                    .text_size(px(text::CAPTION))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(colors::accent()),
                            ),
                    )
                    .child(
                        div()
                            .id("hud-clear-err")
                            .px_2()
                            .py_1()
                            .rounded(px(6.0))
                            .cursor_pointer()
                            .hover(|el| el.bg(colors::raised()))
                            .on_click(cx.listener(|this, _, window, cx| {
                                this.collapse_to_idle(window, cx)
                            }))
                            .child(caption("clear")),
                    ),
            )
    }

    fn circle_shadow(ring_color: Hsla) -> Vec<BoxShadow> {
        vec![
            BoxShadow {
                color: Hsla::from(rgb(0x000000)).opacity(0.62),
                offset: point(px(0.0), px(4.0)),
                blur_radius: px(14.0),
                spread_radius: px(-1.0),
                inset: false,
            },
            BoxShadow {
                color: ring_color.opacity(0.22),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(12.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    }

    fn hud_shadow() -> Vec<BoxShadow> {
        vec![
            BoxShadow {
                color: Hsla::from(rgb(0x000000)).opacity(0.55),
                offset: point(px(0.0), px(8.0)),
                blur_radius: px(20.0),
                spread_radius: px(-2.0),
                inset: false,
            },
            BoxShadow {
                color: colors::accent().opacity(0.08),
                offset: point(px(0.0), px(0.0)),
                blur_radius: px(12.0),
                spread_radius: px(0.0),
                inset: false,
            },
        ]
    }
}

impl Render for Hud {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let now = Instant::now();
        let reveal_t = self.reveal_progress(now);
        let drawer_t = self.drawer_progress(now);
        let fx_active = self.effects.prune_and_is_active(now);
        let copied_active = self.copied_until.is_some_and(|until| now < until);
        if !copied_active && self.copied_until.is_some() {
            self.copied_until = None;
        }

        // Zero-idle-cost loop: only request next frame while actively animating or loading.
        if self.visible {
            // Smoothly fade native window alpha in over the very first ~60ms of reveal
            // so macOS never flashes a stale frame when re-opening.
            let win_alpha = match self.reveal_started {
                Some(started) => (now.saturating_duration_since(started).as_secs_f32() / 0.065)
                    .clamp(0.0, 1.0),
                None => 1.0,
            };
            platform::set_hud_alpha(window, win_alpha);
        }

        if self.visible
            && (reveal_t < 1.0 || drawer_t < 1.0 || fx_active || self.is_loading() || copied_active)
        {
            window.request_animation_frame();
        } else {
            if reveal_t >= 1.0 {
                self.reveal_started = None;
            }
            if drawer_t >= 1.0 {
                self.drawer_started = None;
            }
        }

        // Right-to-left choreography matching the sketch:
        // - Circular icon glides from right edge (`HUD_WIDTH - CIRCLE_SIZE`) to `left = 0`
        // - Input rectangle unfurls behind it from right edge (`0 -> RECT_WIDTH`) with no outer frame
        // - Top report rectangle rises directly above the input rectangle, aligned at `left = CIRCLE_RADIUS`
        // - Circular icon is painted LAST so it sits cleanly on top of the bottom-left junction
        let expanded = self.is_expanded();
        let effective_reveal = if expanded { 1.0 } else { reveal_t };
        let circle_left = (HUD_WIDTH - CIRCLE_SIZE) * (1.0 - effective_reveal);
        let input_rect_w = if expanded {
            RECT_WIDTH
        } else {
            (RECT_WIDTH * effective_reveal).clamp(0.0, RECT_WIDTH)
        };

        let border_color = match &self.phase {
            Phase::Done(report) => colors::risk(report.risk).opacity(0.45),
            Phase::Failed { .. } => colors::critical().opacity(0.5),
            Phase::Loading(_) => colors::accent().opacity(0.48),
            Phase::Idle => {
                if self.validation.is_some() {
                    colors::critical().opacity(0.5)
                } else if matches!(self.detected, Some(k) if k != IndicatorKind::Unknown) {
                    colors::accent().opacity(0.45)
                } else {
                    colors::border_strong().opacity(0.85)
                }
            }
        };

        // Use live viewport size so the Metal shader & HUD stay 100% locked pixel-for-pixel.
        let viewport = window.viewport_size();
        let viewport_w = f32::from(viewport.width).max(WINDOW_WIDTH);
        let viewport_h = f32::from(viewport.height).max(COLLAPSED_HEIGHT);
        let stage_h = (viewport_h - HUD_PADDING * 2.0).max(CIRCLE_SIZE);
        let drawer_bottom = INPUT_BOTTOM_OFFSET + INPUT_HEIGHT;
        let max_drawer_h = (stage_h - drawer_bottom).max(0.0);
        let animated_drawer_h = max_drawer_h * drawer_t;

        // Upload exact box geometry & ages to the native Metal shader (1:1 with ComposerEffects.tsx).
        let stage_bottom_y = viewport_h - HUD_PADDING;
        let input_bottom_y = stage_bottom_y - INPUT_BOTTOM_OFFSET;
        let input_top_y = input_bottom_y - INPUT_HEIGHT;
        let input_left_x = HUD_PADDING + (HUD_WIDTH - input_rect_w);
        let aura_target = if expanded {
            let total_h = animated_drawer_h + INPUT_HEIGHT;
            let top_y = input_top_y - animated_drawer_h;
            AuraTargetRect {
                window_w: viewport_w,
                window_h: viewport_h,
                center_x: HUD_PADDING + CIRCLE_RADIUS + RECT_WIDTH * 0.5,
                center_y: top_y + total_h * 0.5,
                half_x: RECT_WIDTH * 0.5,
                half_y: total_h * 0.5,
                radius: 10.0,
            }
        } else {
            AuraTargetRect {
                window_w: viewport_w,
                window_h: viewport_h,
                center_x: input_left_x + input_rect_w * 0.5,
                center_y: input_top_y + INPUT_HEIGHT * 0.5,
                half_x: input_rect_w * 0.5,
                half_y: INPUT_HEIGHT * 0.5,
                radius: 10.0,
            }
        };
        let metal_active = self.visible && self.effects.is_enabled() && fx_active;
        let uniforms = self.effects.build_uniforms(now, aura_target);
        platform::render_aura(window, &uniforms, metal_active);

        // Layer 1: Top report / error rectangle (aligned with circle center on the left, flush above input).
        let top_rect: Option<Div> = if expanded && animated_drawer_h > 4.0 {
            let drawer_content: Div = match &self.phase {
                Phase::Done(report) => {
                    let report = report.clone();
                    let toolbar = self.render_report_toolbar(now, cx);
                    v_flex()
                        .w_full()
                        .flex_1()
                        .min_h_0()
                        .pb(px(4.0))
                        .opacity(drawer_t)
                        .child(report::render_header(&report, toolbar))
                        .child(
                            div()
                                .id("hud-report-scroll")
                                .flex_1()
                                .min_h_0()
                                .overflow_y_scrollbar()
                                .child(report::render_body(&report)),
                        )
                }
                Phase::Failed { run, message } => self
                    .render_failed_drawer(run, message, cx)
                    .pb(px(6.0))
                    .opacity(drawer_t),
                _ => v_flex(),
            };

            Some(
                v_flex()
                    .absolute()
                    .right_0()
                    .bottom(px(drawer_bottom))
                    .w(px(RECT_WIDTH))
                    .h(px(animated_drawer_h))
                    .rounded_t(px(10.0))
                    .overflow_hidden()
                    .bg(colors::bg().opacity(0.97))
                    .border_1()
                    .border_b_0()
                    .border_color(border_color)
                    .shadow(Self::hud_shadow())
                    .child(drawer_content),
            )
        } else if !expanded {
            self.validation.clone().map(|msg| {
                h_flex()
                    .absolute()
                    .right_0()
                    .bottom(px(drawer_bottom + 4.0))
                    .w(px(RECT_WIDTH))
                    .px_3()
                    .py_1()
                    .rounded(px(7.0))
                    .bg(colors::bg().opacity(0.97))
                    .border_1()
                    .border_color(colors::critical().opacity(0.55))
                    .gap_1p5()
                    .items_center()
                    .child(
                        Icon::new(IconName::CircleAlert)
                            .size(px(12.0))
                            .text_color(colors::critical()),
                    )
                    .child(
                        mono(msg)
                            .text_size(px(text::CAPTION))
                            .text_color(colors::critical()),
                    )
            })
        } else {
            None
        };

        // Layer 2: Bottom input / inline status rectangle (tucked cleanly behind the circular icon).
        // The outer `input_rect` acts as a smooth right-to-left reveal mask (`0 -> RECT_WIDTH`),
        // while the inner row stays fixed at full `RECT_WIDTH` so text & badges NEVER squish or overlap!
        let show_input_rect = input_rect_w > 6.0;
        let input_rect = show_input_rect.then(|| {
            div()
                .id("hud-input-rect")
                .absolute()
                .right_0()
                .bottom(px(INPUT_BOTTOM_OFFSET))
                .w(px(input_rect_w))
                .h(px(INPUT_HEIGHT))
                .overflow_hidden()
                .bg(colors::bg().opacity(0.97))
                .when(!expanded, |el| el.rounded_r(px(10.0)).rounded_l(px(6.0)))
                .when(expanded, |el| el.rounded_b(px(10.0)))
                .border_1()
                .border_color(border_color)
                .shadow(Self::hud_shadow())
                .on_mouse_down(
                    gpui_kit::MouseButton::Left,
                    cx.listener(|this, _, window, cx| {
                        if matches!(this.phase, Phase::Idle) {
                            this.focus_input(window, cx);
                        }
                    }),
                )
                .child(
                    h_flex()
                        .w(px(RECT_WIDTH))
                        .h(px(INPUT_HEIGHT))
                        .pl(px(38.0))
                        .pr(px(10.0))
                        .gap_2()
                        .items_center()
                        .child(self.render_bar_contents(now, effective_reveal, cx)),
                )
        });

        // Full-window transparent flex container anchored strictly to bottom-right.
        // The native Metal SDF + Perlin shader renders cleanly on the CAMetalLayer behind GPUIView.
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .items_end()
            .justify_end()
            .p(px(HUD_PADDING))
            .font_family(FONT_MONO)
            .text_color(colors::text())
            .track_focus(&self.focus_handle)
            .capture_key_down(cx.listener(Self::on_capture_key_down))
            .child(
                div()
                    .relative()
                    .w(px(HUD_WIDTH))
                    .h(px(stage_h))
                    .children(top_rect)
                    .children(input_rect)
                    // Layer 3: Circular icon sits LAST (highest z-order) on top of both rectangles.
                    .child(self.render_logo_badge(now, circle_left, cx)),
            )
    }
}
