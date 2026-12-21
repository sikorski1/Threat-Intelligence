//! Single-column terminal-HUD threat report designed for the compact bottom-right drawer.

use gpui_kit::component::{Icon, IconName, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Div, FontWeight, Hsla, InteractiveElement, IntoElement, ParentElement,
    StatefulInteractiveElement, Styled, div, px, relative,
};

use super::components::{caption, divider, ellipsize_middle, kind_pill, mono, pill, section_label};
use super::theme::{FONT_MONO, colors, text};
use crate::core::analysis::Report;
use crate::core::risk::RiskLevel;

/// Sticky header at the top of the expanded report drawer:
/// indicator + kind + risk pill + score + 4-segment scale + compact toolbar.
pub fn render_header(report: &Report, toolbar: impl IntoElement) -> Div {
    let risk_color = colors::risk(report.risk);
    let score_label = match report.score {
        Some(score) => format!("{} {score}/100", report.risk.label().to_uppercase()),
        None => report.risk.label().to_uppercase(),
    };

    v_flex()
        .w_full()
        .flex_none()
        .px_3p5()
        .pt_3()
        .pb_2p5()
        .gap_2()
        .bg(colors::surface().opacity(0.96))
        .border_b_1()
        .border_color(colors::border().opacity(0.85))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .gap_1p5()
                        .child(
                            mono(ellipsize_middle(&report.indicator, 26))
                                .text_size(px(text::TITLE))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(colors::text())
                                .overflow_hidden()
                                .text_ellipsis(),
                        )
                        .child(kind_pill(report.kind)),
                )
                .child(pill(score_label, risk_color)),
        )
        .child(risk_meter(report.risk))
        .child(
            h_flex()
                .w_full()
                .items_center()
                .justify_between()
                .gap_2()
                .child(caption(format!(
                    "conf:{} · {:.1}s",
                    report.confidence.label().to_ascii_lowercase(),
                    report.elapsed_ms as f32 / 1000.0
                )))
                .child(toolbar),
        )
}

/// Scrollable vertical body of the report: verdict, summary, findings, evidence,
/// hypotheses/gaps, recommendations, and external source links.
pub fn render_body(report: &Report) -> Div {
    v_flex()
        .w_full()
        .px_3p5()
        .py_3()
        .gap_3p5()
        .font_family(FONT_MONO)
        .child(verdict_and_summary(report))
        .when(!report.findings.is_empty(), |el| {
            el.child(divider()).child(findings_section(report))
        })
        .child(divider())
        .child(evidence_section(report))
        .when(!report.hypotheses.is_empty() || !report.gaps.is_empty(), |el| {
            el.child(divider()).child(hypotheses_and_gaps_section(report))
        })
        .when(!report.recommendations.is_empty(), |el| {
            el.child(divider()).child(recommendations_section(report))
        })
        .when(!report.sources.is_empty(), |el| {
            el.child(divider()).child(sources_section(report))
        })
}

/// Compact 4-segment Low → Critical scale in the app-icon cyan → crimson ramp.
fn risk_meter(level: RiskLevel) -> Div {
    let current = level.rank();
    h_flex()
        .w_full()
        .gap_1()
        .children(RiskLevel::SCALE.iter().map(|&segment| {
            let active = current.is_some_and(|c| segment.rank().is_some_and(|r| r <= c));
            let is_current = segment == level;
            let color = colors::risk(segment);
            v_flex()
                .flex_1()
                .gap(px(3.0))
                .child(
                    div()
                        .h(px(4.0))
                        .rounded(px(2.0))
                        .bg(if active { color } else { colors::raised() }),
                )
                .child(
                    mono(segment.label().to_ascii_lowercase())
                        .text_size(px(9.5))
                        .text_color(if is_current {
                            color
                        } else {
                            colors::text_muted()
                        })
                        .when(is_current, |el| el.font_weight(FontWeight::SEMIBOLD)),
                )
        }))
}

fn verdict_and_summary(report: &Report) -> Div {
    let risk_color = colors::risk(report.risk);
    v_flex()
        .w_full()
        .gap_2()
        .when(!report.verdict.trim().is_empty(), |el| {
            el.child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .rounded(px(6.0))
                    .bg(risk_color.opacity(0.08))
                    .border_l_2()
                    .border_color(risk_color)
                    .text_size(px(text::BODY))
                    .line_height(relative(1.45))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(colors::text())
                    .child(report.verdict.clone()),
            )
        })
        .when(!report.summary.trim().is_empty(), |el| {
            el.child(
                div()
                    .text_size(px(text::SMALL))
                    .line_height(relative(1.55))
                    .text_color(colors::text_secondary())
                    .child(report.summary.clone()),
            )
        })
}

fn findings_section(report: &Report) -> Div {
    v_flex()
        .w_full()
        .gap_2()
        .child(section_label("FINDINGS", colors::high()))
        .child(v_flex().gap_2().children(report.findings.iter().map(|f| {
            let color = colors::risk(f.severity);
            h_flex()
                .w_full()
                .items_start()
                .gap_2()
                .child(
                    div()
                        .mt(px(5.5))
                        .size(px(6.0))
                        .flex_none()
                        .rounded_full()
                        .bg(color),
                )
                .child(
                    v_flex()
                        .flex_1()
                        .min_w_0()
                        .gap(px(2.0))
                        .child(
                            h_flex()
                                .w_full()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_size(px(text::SMALL))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(colors::text())
                                        .child(f.title.clone()),
                                )
                                .child(
                                    mono(f.severity.label().to_ascii_lowercase())
                                        .flex_none()
                                        .text_size(px(9.5))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(color),
                                ),
                        )
                        .child(
                            div()
                                .text_size(px(text::CAPTION))
                                .line_height(relative(1.45))
                                .text_color(colors::text_secondary())
                                .child(f.detail.clone()),
                        ),
                )
        })))
}

fn ruled_item(color: Hsla, statement: String, footer: Option<AnyElement>) -> Div {
    v_flex()
        .gap(px(2.0))
        .pl_2p5()
        .border_l_2()
        .border_color(color.opacity(0.8))
        .child(
            div()
                .text_size(px(text::SMALL))
                .line_height(relative(1.45))
                .text_color(colors::text())
                .child(statement),
        )
        .children(footer)
}

fn evidence_section(report: &Report) -> Div {
    v_flex()
        .w_full()
        .gap_2()
        .child(section_label("VERIFIED EVIDENCE", colors::accent()))
        .when(report.evidence.is_empty(), |el| el.child(caption("none")))
        .child(v_flex().gap_2().children(report.evidence.iter().map(|e| {
            ruled_item(
                colors::accent(),
                e.statement.clone(),
                Some(
                    mono(format!("src: {}", e.source))
                        .text_size(px(9.5))
                        .text_color(colors::text_muted())
                        .into_any_element(),
                ),
            )
        })))
}

fn hypotheses_and_gaps_section(report: &Report) -> Div {
    v_flex()
        .w_full()
        .gap_2p5()
        .when(!report.hypotheses.is_empty(), |el| {
            el.child(
                v_flex()
                    .gap_2()
                    .child(section_label("HYPOTHESES", colors::hypothesis()))
                    .children(
                        report
                            .hypotheses
                            .iter()
                            .map(|h| ruled_item(colors::hypothesis(), h.clone(), None)),
                    ),
            )
        })
        .when(!report.gaps.is_empty(), |el| {
            el.child(
                v_flex()
                    .gap_1p5()
                    .child(section_label("GAPS", colors::medium()))
                    .children(report.gaps.iter().map(|g| {
                        h_flex()
                            .items_start()
                            .gap_1p5()
                            .text_size(px(text::CAPTION))
                            .line_height(relative(1.45))
                            .text_color(colors::text_secondary())
                            .child(mono("-").flex_none().text_color(colors::medium()))
                            .child(div().flex_1().min_w_0().child(g.clone()))
                    })),
            )
        })
}

fn recommendations_section(report: &Report) -> Div {
    v_flex()
        .w_full()
        .gap_2()
        .child(section_label("NEXT ACTIONS", colors::accent()))
        .child(v_flex().gap_1p5().children(
            report.recommendations.iter().enumerate().map(|(i, r)| {
                h_flex()
                    .items_start()
                    .gap_2()
                    .child(
                        mono(format!("{:02}.", i + 1))
                            .flex_none()
                            .text_size(px(text::CAPTION))
                            .text_color(colors::accent()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_size(px(text::SMALL))
                            .line_height(relative(1.45))
                            .text_color(colors::text())
                            .child(r.clone()),
                    )
            }),
        ))
}

fn sources_section(report: &Report) -> Div {
    h_flex()
        .w_full()
        .flex_wrap()
        .items_center()
        .gap_1p5()
        .child(caption("sources:"))
        .children(report.sources.iter().enumerate().map(|(i, s)| {
            let url = s.url.clone();
            h_flex()
                .id(("hud-source", i))
                .gap_1()
                .px_2()
                .py(px(2.0))
                .rounded(px(5.0))
                .bg(colors::raised())
                .border_1()
                .border_color(colors::border())
                .cursor_pointer()
                .hover(|el| el.border_color(colors::accent()))
                .on_click(move |_, _, cx| cx.open_url(&url))
                .child(
                    mono(s.name.clone())
                        .text_size(px(text::CAPTION))
                        .text_color(colors::text_secondary()),
                )
                .child(
                    Icon::new(IconName::ExternalLink)
                        .size(px(11.0))
                        .text_color(colors::accent()),
                )
        }))
}
