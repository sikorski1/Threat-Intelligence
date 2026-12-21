#include <metal_stdlib>
using namespace metal;

struct VertexOut {
    float4 position [[position]];
    float2 uv;
};

// Full-screen triangle (3 vertices, zero vertex buffer overhead).
vertex VertexOut aura_vertex(uint vid [[vertex_id]]) {
    float2 pos[3] = {
        float2(-1.0, -1.0),
        float2( 3.0, -1.0),
        float2(-1.0,  3.0)
    };
    VertexOut out;
    out.position = float4(pos[vid], 0.0, 1.0);
    // uv: (0,0) at top-left, (1,1) at bottom-right (matching GPUI logical coordinates).
    out.uv = float2(pos[vid].x * 0.5 + 0.5, 0.5 - pos[vid].y * 0.5);
    return out;
}

// Faithful MSL port of iwoplaza/t3code `ComposerEffects.tsx` (`typegpu-subtle-ui-effects`).
// Tuned for crisp, subtle, low-blur perimeter feedback that never muddies the UI.
constant float TAU = 6.28318530718;
constant int   PULSE_SLOTS = 12;
constant float PULSE_SECONDS = 0.35;
constant float PULSE_SPEED = 60.0;
constant float PULSE_STRENGTH = 0.30;
constant float PULSE_REACH = 80.0;
constant float GLOW_SECONDS = 0.55;
constant float GLOW_RADIUS = 22.0;
constant float GLOW_STRENGTH = 0.09;
constant float PULSE_WARP = 32.0;
constant float PULSE_WARP_FREQUENCY = 4.0;
constant float PULSE_DRIFT = 3.0;
constant float PULSE_HUE_SHIFT = 0.7;
constant float SEND_SECONDS = 0.50;
constant float COMPLETE_SECONDS = 1.50;
constant float ATTENTION_PULSE_SECONDS = 0.75;
constant float ATTENTION_PULSES = 3.0;
constant float MAX_WARP = 1.5;

struct AuraUniforms {
    // (window_w, window_h, pulse_count, radius)
    float4 viewport;
    // Active HUD shell rect in logical window coords: (box_center_x, box_center_y, box_half_x, box_half_y)
    float4 box_geom;
    // (send_age, complete_age, attention_age, unused) — 1e3 when inactive
    float4 ages;
    // Primary theme RGB (electric cyan) + padding
    float4 color_rgb;
    // Complete / attention override RGB (risk color on complete, crimson on error) + padding
    float4 event_rgb;
    // Up to 12 active keystroke pulses: (origin_x_rel_center, origin_y_rel_center, age_sec, seed)
    float4 pulses[12];
};

// Exact signed distance to a rounded box centered at the origin (`@typegpu/sdf` sdRoundedBox2d).
float sdRoundedBox2d(float2 p, float2 b, float r) {
    float2 q = abs(p) - b + float2(r);
    return length(max(q, 0.0)) + min(max(q.x, q.y), 0.0) - r;
}

// Rotates a colour around the grey axis, shifting hue while preserving luminance.
float3 hueRotate(float3 color, float angle) {
    float3 axis = float3(0.57735027);
    float c = cos(angle);
    float3 parallel = axis * (dot(axis, color) * (1.0 - c));
    float3 turned = color * c + cross(axis, color) * sin(angle);
    return saturate(turned + parallel);
}

float gaussian(float x, float width) {
    float t = x / width;
    return exp(-t * t);
}

// Smooth 3D gradient Perlin noise (quintic fade, matching `@typegpu/noise` perlin3d).
float3 grad3(float3 p) {
    float3 q = float3(
        dot(p, float3(127.1, 311.7, 74.7)),
        dot(p, float3(269.5, 183.3, 246.1)),
        dot(p, float3(113.5, 271.9, 124.6))
    );
    return normalize(fract(sin(q) * 43758.5453123) * 2.0 - 1.0);
}

float perlin3d(float3 p) {
    float3 i = floor(p);
    float3 f = fract(p);
    float3 u = f * f * f * (f * (f * 6.0 - 15.0) + 10.0);

    float n000 = dot(grad3(i + float3(0.0, 0.0, 0.0)), f - float3(0.0, 0.0, 0.0));
    float n100 = dot(grad3(i + float3(1.0, 0.0, 0.0)), f - float3(1.0, 0.0, 0.0));
    float n010 = dot(grad3(i + float3(0.0, 1.0, 0.0)), f - float3(0.0, 1.0, 0.0));
    float n110 = dot(grad3(i + float3(1.0, 1.0, 0.0)), f - float3(1.0, 1.0, 0.0));
    float n001 = dot(grad3(i + float3(0.0, 0.0, 1.0)), f - float3(0.0, 0.0, 1.0));
    float n101 = dot(grad3(i + float3(1.0, 0.0, 1.0)), f - float3(1.0, 0.0, 1.0));
    float n011 = dot(grad3(i + float3(0.0, 1.0, 1.0)), f - float3(0.0, 1.0, 1.0));
    float n111 = dot(grad3(i + float3(1.0, 1.0, 1.0)), f - float3(1.0, 1.0, 1.0));

    float nx00 = mix(n000, n100, u.x);
    float nx10 = mix(n010, n110, u.x);
    float nx01 = mix(n001, n101, u.x);
    float nx11 = mix(n011, n111, u.x);

    float nxy0 = mix(nx00, nx10, u.y);
    float nxy1 = mix(nx01, nx11, u.y);

    return mix(nxy0, nxy1, u.z);
}

// Single keystroke ripple + subtle lingering edge glow (1:1 port of strokePulse).
float strokePulse(float2 p, float outside, float2 warpAt, float2 origin, float age, float seed) {
    if (age >= GLOW_SECONDS) {
        return 0.0;
    }
    float2 q = p - origin;
    float glowT = age / GLOW_SECONDS;
    float glow = GLOW_STRENGTH * gaussian(length(q), GLOW_RADIUS) * (1.0 - glowT) * (1.0 - glowT);
    if (age >= PULSE_SECONDS) {
        return glow;
    }
    float t = age / PULSE_SECONDS;
    float ringWidth = 1.5 + age * 4.0;
    float reachWidth = PULSE_REACH * (0.4 + t);
    float maxBend = MAX_WARP * (1.0 + age * PULSE_WARP);
    float alongEdge = sqrt(max(dot(q, q) - outside * outside, 0.0));
    if (abs(outside - age * PULSE_SPEED) > maxBend + 3.0 * ringWidth || alongEdge > 3.0 * reachWidth) {
        return glow;
    }
    float fade = (1.0 - t) * (1.0 - t) * (1.0 - t);
    float z = seed + age * PULSE_DRIFT;
    float warp = perlin3d(float3(warpAt, z))
               + 0.5 * perlin3d(float3(warpAt * 2.3, z * 1.7 + 19.0));
    float offset = age * PULSE_SPEED + warp * (1.0 + age * PULSE_WARP);
    float ring = gaussian(outside - offset, ringWidth);
    float reach = gaussian(alongEdge, reachWidth);
    return glow + PULSE_STRENGTH * ring * reach * fade;
}

fragment float4 aura_fragment(VertexOut in [[stage_in]], constant AuraUniforms &u [[buffer(0)]]) {
    float2 winSize = u.viewport.xy;
    int pulseCount = int(u.viewport.z + 0.5);
    float radius = u.viewport.w;

    float2 boxCenter = u.box_geom.xy;
    float2 boxHalf = u.box_geom.zw;
    if (boxHalf.x < 4.0 || boxHalf.y < 4.0) {
        return float4(0.0);
    }

    float2 px = in.uv * winSize;
    float2 p = px - boxCenter;
    float dist = sdRoundedBox2d(p, boxHalf, radius);
    if (dist < -3.0) {
        return float4(0.0);
    }

    float outside = max(dist, 0.0);
    // Fades smoothly just inside the border so the glow never sits on text.
    float rim = smoothstep(-3.0, 1.0, dist);

    // Position around the perimeter: 0 at top centre, +-0.5 at bottom centre.
    float around = atan2(p.x / boxHalf.x, -p.y / boxHalf.y) / TAU;
    float perimeter = 4.0 * (boxHalf.x + boxHalf.y) - (8.0 - TAU) * radius;

    // 1. Typing: crisp noise-warped outline ripple + whisper-subtle glow nearest the caret.
    float2 warpAt = float2(cos(around * TAU), sin(around * TAU)) * PULSE_WARP_FREQUENCY;
    float pulses = 0.0;
    for (int i = 0; i < PULSE_SLOTS; ++i) {
        if (i >= pulseCount) break;
        float4 slot = u.pulses[i];
        pulses += strokePulse(p, outside, warpAt, slot.xy, slot.z, slot.w);
    }
    float strokeA = pulses * rim;

    // 2. Send shockwave: one crisp ring leaves the composer and dissolves.
    float sendAge = u.ages.x;
    float sendA = 0.0;
    if (sendAge < SEND_SECONDS) {
        float sendT = saturate(sendAge / SEND_SECONDS);
        float sendFade = (1.0 - sendT) * (1.0 - sendT);
        float sendRing = gaussian(outside - sendAge * 80.0, 1.5 + sendAge * 6.0) * sendFade;
        float sendFlash = exp(-outside / 4.0) * exp(-sendAge * 12.0);
        sendA = (0.8 * sendRing + 0.6 * sendFlash) * rim;
    }

    // 3. Report complete: two tight comets run from top centre down both sides and meet at bottom.
    float completeAge = u.ages.y;
    float completeA = 0.0;
    if (completeAge < COMPLETE_SECONDS) {
        float head = 0.5 * smoothstep(0.0, 0.9, completeAge);
        float behind = (head - abs(around)) * perimeter;
        float trail = behind > 0.0 ? exp(-behind / 90.0) : 0.0;
        float comet = gaussian(behind, 14.0) + 0.45 * trail;
        float completeFade = 1.0 - smoothstep(0.8, COMPLETE_SECONDS, completeAge);
        completeA = comet * exp(-outside / 5.0) * completeFade * rim;
    }

    // 4. Attention / error: a crisp light on the top edge breathes gently 3 times.
    float attentionAge = u.ages.z;
    float attentionA = 0.0;
    if (attentionAge < ATTENTION_PULSE_SECONDS * ATTENTION_PULSES) {
        float pulsePhase = attentionAge / ATTENTION_PULSE_SECONDS;
        float breath = sin(fract(pulsePhase) * 3.14159265);
        float pulse = pulsePhase < ATTENTION_PULSES ? (breath * breath) : 0.0;
        float topEdge = gaussian(around * perimeter, perimeter * 0.12);
        attentionA = 0.8 * pulse * topEdge * exp(-outside / 10.0) * rim;
    }

    // Faintest edges of each keystroke ripple shift softly in hue, preserving brightness.
    float3 baseColor = u.color_rgb.rgb;
    float3 eventColor = u.event_rgb.rgb;
    float strokeHue = PULSE_HUE_SHIFT * (1.0 - min(strokeA / PULSE_STRENGTH, 1.0));
    float3 strokeColor = hueRotate(baseColor, strokeHue);

    float eventA = completeA + attentionA;
    float total = strokeA + sendA + eventA;
    float alpha = min(total, 1.0);
    float3 mixed = strokeColor * strokeA + baseColor * sendA + eventColor * eventA;
    float3 rgb = mixed * (alpha / max(total, 1e-4));

    // Premultiplied alpha output matching CAMetalLayer compositing.
    return float4(rgb, alpha);
}
