//! Event-driven, zero-idle-cost effect engine faithfully matching `iwoplaza/t3code`
//! (`ComposerEffects.tsx`, branch `typegpu-subtle-ui-effects`), backed by our native
//! macOS Metal fragment shader (`src/platform/aura_shader.metal`).
//!
//! Triggers (all one-shot, zero continuous blur while running or idle):
//! - `stroke(origin_rel)` — crisp 1.5px Perlin-warped outline ripple + subtle 0.09 edge glow nearest caret
//! - `send()`             — crisp expanding outline ring + 4px border flash on Enter (clears typing pulses)
//! - `complete(color)`    — twin tight comets from top-center down both sides, meeting at bottom-center
//! - `attention(color)`   — 3 calm top-edge breaths on validation warning or analysis error

use std::time::{Duration, Instant};

use gpui_kit::Hsla;

use super::theme::colors;
use crate::platform::AuraUniforms;

const NEVER: f32 = 1000.0;
const PULSE_SLOTS: usize = 12;
const GLOW_SECONDS: f32 = 0.55;
const SEND_SECONDS: f32 = 0.50;
const COMPLETE_SECONDS: f32 = 1.50;
const ATTENTION_TOTAL_SECONDS: f32 = 0.75 * 3.0;

#[derive(Clone, Copy)]
struct KeystrokePulse {
    /// Point on the input rectangle's nearest edge relative to its center `(x, y)`.
    origin: [f32; 2],
    started: Instant,
    seed: f32,
}

/// Geometry of the active HUD shell in logical window coordinates.
#[derive(Clone, Copy)]
pub struct AuraTargetRect {
    pub window_w: f32,
    pub window_h: f32,
    pub center_x: f32,
    pub center_y: f32,
    pub half_x: f32,
    pub half_y: f32,
    pub radius: f32,
}

/// Manages active transient shader effects with zero idle GPU work at rest.
pub struct EffectsEngine {
    enabled: bool,
    rng: u32,
    pulses: Vec<KeystrokePulse>,
    send_at: Option<Instant>,
    complete_at: Option<(Instant, [f32; 3])>,
    attention_at: Option<(Instant, [f32; 3])>,
}

impl EffectsEngine {
    pub fn new() -> Self {
        Self {
            enabled: true,
            rng: 0x1337_CAFE,
            pulses: Vec::with_capacity(PULSE_SLOTS),
            send_at: None,
            complete_at: None,
            attention_at: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn toggle(&mut self) -> bool {
        self.enabled = !self.enabled;
        if !self.enabled {
            self.clear_transient();
        }
        self.enabled
    }

    pub fn clear_transient(&mut self) {
        self.pulses.clear();
        self.send_at = None;
        self.complete_at = None;
        self.attention_at = None;
    }

    /// Emits a crisp keystroke ripple + whisper-subtle glow at `origin_rel` (nearest edge to caret).
    pub fn stroke(&mut self, origin_rel: [f32; 2]) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        self.prune(now);
        if self.pulses.len() >= PULSE_SLOTS {
            self.pulses.remove(0);
        }
        self.rng = self.rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let seed = ((self.rng >> 8) as f32 / ((1u32 << 24) as f32)) * 256.0;
        self.pulses.push(KeystrokePulse {
            origin: origin_rel,
            started: now,
            seed,
        });
    }

    /// Emits the crisp send shockwave ring and clears lingering keystroke pulses (matching t3code).
    pub fn send(&mut self) {
        if !self.enabled {
            return;
        }
        self.pulses.clear();
        self.send_at = Some(Instant::now());
    }

    /// Emits the twin completion comets running from top-center around both sides to bottom-center.
    pub fn complete(&mut self, color: Hsla) {
        if !self.enabled {
            return;
        }
        self.complete_at = Some((Instant::now(), hsla_to_rgb(color)));
    }

    /// Emits 3 calm top-edge attention breaths (used on validation warning or failed analysis).
    pub fn attention(&mut self, color: Hsla) {
        if !self.enabled {
            return;
        }
        self.attention_at = Some((Instant::now(), hsla_to_rgb(color)));
    }

    /// Removes expired effects and reports whether the GPU shader needs another frame.
    pub fn prune_and_is_active(&mut self, now: Instant) -> bool {
        self.prune(now);
        if !self.enabled {
            return false;
        }
        !self.pulses.is_empty()
            || self.send_at.is_some()
            || self.complete_at.is_some()
            || self.attention_at.is_some()
    }

    fn prune(&mut self, now: Instant) {
        let glow_dur = Duration::from_secs_f32(GLOW_SECONDS);
        let send_dur = Duration::from_secs_f32(SEND_SECONDS);
        let complete_dur = Duration::from_secs_f32(COMPLETE_SECONDS);
        let attention_dur = Duration::from_secs_f32(ATTENTION_TOTAL_SECONDS);

        self.pulses
            .retain(|p| now.saturating_duration_since(p.started) < glow_dur);
        if self
            .send_at
            .is_some_and(|s| now.saturating_duration_since(s) >= send_dur)
        {
            self.send_at = None;
        }
        if self
            .complete_at
            .is_some_and(|(s, _)| now.saturating_duration_since(s) >= complete_dur)
        {
            self.complete_at = None;
        }
        if self
            .attention_at
            .is_some_and(|(s, _)| now.saturating_duration_since(s) >= attention_dur)
        {
            self.attention_at = None;
        }
    }

    /// Packs live effect state into a zero-allocation 16-byte-aligned Metal uniform struct.
    pub fn build_uniforms(&self, now: Instant, target: AuraTargetRect) -> AuraUniforms {
        let mut u = AuraUniforms::default();
        let count = self.pulses.len().min(PULSE_SLOTS);
        u.viewport = [target.window_w, target.window_h, count as f32, target.radius];
        u.box_geom = [target.center_x, target.center_y, target.half_x, target.half_y];

        let send_age = self
            .send_at
            .map(|s| now.saturating_duration_since(s).as_secs_f32())
            .unwrap_or(NEVER);
        let (complete_age, complete_rgb) = match self.complete_at {
            Some((s, rgb)) => (now.saturating_duration_since(s).as_secs_f32(), Some(rgb)),
            None => (NEVER, None),
        };
        let (attention_age, attention_rgb) = match self.attention_at {
            Some((s, rgb)) => (now.saturating_duration_since(s).as_secs_f32(), Some(rgb)),
            None => (NEVER, None),
        };
        u.ages = [send_age, complete_age, attention_age, 0.0];

        let accent = hsla_to_rgb(colors::accent());
        u.color_rgb = [accent[0], accent[1], accent[2], 1.0];
        let ev = complete_rgb.or(attention_rgb).unwrap_or(accent);
        u.event_rgb = [ev[0], ev[1], ev[2], 1.0];

        for (i, p) in self.pulses.iter().take(PULSE_SLOTS).enumerate() {
            let age = now.saturating_duration_since(p.started).as_secs_f32();
            u.pulses[i] = [p.origin[0], p.origin[1], age, p.seed];
        }

        u
    }
}

fn hsla_to_rgb(hsla: Hsla) -> [f32; 3] {
    let rgba = hsla.to_rgb();
    [rgba.r, rgba.g, rgba.b]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effects_are_zero_cost_at_idle_and_prune_after_duration() {
        let mut engine = EffectsEngine::new();
        let now = Instant::now();
        assert!(!engine.prune_and_is_active(now));

        engine.stroke([-120.0, -23.0]);
        assert!(engine.prune_and_is_active(Instant::now()));

        let later = Instant::now() + Duration::from_secs_f32(GLOW_SECONDS + 0.05);
        assert!(!engine.prune_and_is_active(later));
    }

    #[test]
    fn send_clears_keystrokes_and_toggle_clears_all() {
        let mut engine = EffectsEngine::new();
        engine.stroke([0.0, -23.0]);
        engine.send();
        assert!(engine.pulses.is_empty());
        assert!(engine.prune_and_is_active(Instant::now()));

        assert!(!engine.toggle());
        assert!(!engine.prune_and_is_active(Instant::now()));
    }

    #[test]
    fn uniforms_match_metal_float4_alignment() {
        assert_eq!(std::mem::size_of::<AuraUniforms>() % 16, 0);
        assert_eq!(std::mem::size_of::<AuraUniforms>(), (5 + PULSE_SLOTS) * 16);
    }
}
