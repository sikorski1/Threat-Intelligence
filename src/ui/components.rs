//! Compact terminal-HUD presentational building blocks shared across the HUD and report.

use gpui_kit::component::h_flex;
use gpui_kit::{Div, FontWeight, Hsla, IntoElement, ParentElement, SharedString, Styled, div, px};

use super::theme::{FONT_MONO, colors, text};
use crate::core::analysis::IndicatorKind;

/// Compact terminal-style section heading with accent dot and `//` marker.
pub fn section_label(title: &'static str, accent: Hsla) -> Div {
    h_flex()
        .gap_1p5()
        .items_center()
        .child(div().size(px(5.0)).rounded_full().bg(accent))
        .child(
            mono(format!("// {title}"))
                .text_size(px(text::CAPTION))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(colors::text_secondary()),
        )
}

/// Hairline horizontal divider.
pub fn divider() -> Div {
    div().h(px(1.0)).w_full().bg(colors::border().opacity(0.75))
}

/// Compact monospace badge with tinted background, e.g. `IPv4`, `HIGH 78`.
pub fn pill(label: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .flex_none()
        .px(px(6.0))
        .py(px(1.5))
        .rounded(px(5.0))
        .bg(color.opacity(0.12))
        .border_1()
        .border_color(color.opacity(0.32))
        .font_family(FONT_MONO)
        .text_color(color)
        .text_size(px(10.0))
        .line_height(px(13.0))
        .font_weight(FontWeight::SEMIBOLD)
        .child(label.into())
}

/// Detected indicator kind badge.
pub fn kind_pill(kind: IndicatorKind) -> Div {
    let color = if kind == IndicatorKind::Unknown {
        colors::text_muted()
    } else {
        colors::accent()
    };
    pill(kind.label(), color)
}

/// Micro keyboard-shortcut badge (`⇥`, `↵`, `⌘K`, `esc`).
pub fn kbd(label: impl Into<SharedString>) -> Div {
    div()
        .flex_none()
        .px(px(5.0))
        .py(px(1.0))
        .rounded(px(4.0))
        .bg(colors::raised().opacity(0.85))
        .border_1()
        .border_color(colors::border_strong().opacity(0.75))
        .font_family(FONT_MONO)
        .text_size(px(9.5))
        .line_height(px(13.0))
        .text_color(colors::text_secondary())
        .child(label.into())
}

/// Monospace text block (`JetBrains Mono`).
pub fn mono(value: impl Into<SharedString>) -> Div {
    div().font_family(FONT_MONO).child(value.into())
}

/// Shortens long values like SHA-256 hashes for compact display.
pub fn ellipsize_middle(value: &str, max: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= max || max < 5 {
        return value.to_string();
    }
    let keep = (max - 1) / 2;
    let head: String = chars[..keep].iter().collect();
    let tail: String = chars[chars.len() - keep..].iter().collect();
    format!("{head}…{tail}")
}

/// Secondary muted monospace caption.
pub fn caption(value: impl Into<SharedString>) -> impl IntoElement {
    mono(value)
        .text_size(px(text::CAPTION))
        .text_color(colors::text_muted())
}

#[cfg(test)]
mod tests {
    use super::ellipsize_middle;

    #[test]
    fn ellipsizes_long_values() {
        assert_eq!(ellipsize_middle("short", 10), "short");
        let hash = "44d88612fea8a8f36de82e1278abb02f";
        let out = ellipsize_middle(hash, 15);
        assert_eq!(out, "44d8861…8abb02f");
        assert_eq!(out.chars().count(), 15);
    }
}
