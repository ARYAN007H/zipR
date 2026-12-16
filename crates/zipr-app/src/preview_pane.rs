use gpui::{
    App, HighlightStyle, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, StyledText, div, px,
};
use syntect::easy::HighlightLines;
use syntect::highlighting::{Theme, ThemeSet};
use syntect::parsing::SyntaxSet;
use zipr_core::{PreviewKind, VfsEntry, format_hex_lines, human_size};

use crate::theme::ZiprPalette;

pub struct SyntaxHighlightEngine {
    ps: SyntaxSet,
    theme: Theme,
}

impl Default for SyntaxHighlightEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl SyntaxHighlightEngine {
    pub fn new() -> Self {
        let ps = SyntaxSet::load_defaults_newlines();
        let ts = ThemeSet::load_defaults();
        let theme = ts
            .themes
            .get("base16-ocean.dark")
            .cloned()
            .unwrap_or_else(|| ts.themes.values().next().expect("theme").clone());
        Self { ps, theme }
    }

    pub fn highlight_runs(
        &self,
        lang: &str,
        text: &str,
    ) -> (String, Vec<(std::ops::Range<usize>, HighlightStyle)>) {
        let syntax = self
            .ps
            .find_syntax_by_name(lang)
            .or_else(|| self.ps.find_syntax_by_extension(&lang.to_ascii_lowercase()))
            .unwrap_or_else(|| self.ps.find_syntax_plain_text());
        let mut h = HighlightLines::new(syntax, &self.theme);
        let mut full = String::with_capacity(text.len());
        let mut runs = Vec::new();

        for line in text.lines().take(500) {
            let line_with_nl = format!("{line}\n");
            if let Ok(segments) = h.highlight_line(&line_with_nl, &self.ps) {
                for (style, seg) in segments {
                    let start = full.len();
                    full.push_str(seg);
                    let end = full.len();
                    let c = style.foreground;
                    let color = gpui::rgba(
                        ((c.r as u32) << 24)
                            | ((c.g as u32) << 16)
                            | ((c.b as u32) << 8)
                            | (c.a as u32),
                    );
                    runs.push((
                        start..end,
                        HighlightStyle {
                            color: Some(color.into()),
                            ..Default::default()
                        },
                    ));
                }
            } else {
                full.push_str(&line_with_nl);
            }
        }
        (full, runs)
    }
}

pub fn render_preview_panel(
    entry: Option<&VfsEntry>,
    preview: Option<&PreviewKind>,
    highlighter: &SyntaxHighlightEngine,
    on_dive_nested: impl Fn(&VfsEntry, &mut App) + 'static,
) -> impl IntoElement {
    let header_title = entry
        .map(|e| format!("{} ({})", e.name, human_size(e.size)))
        .unwrap_or_else(|| "Instant Preview".into());

    let mut container = div()
        .flex()
        .flex_col()
        .size_full()
        .bg(ZiprPalette::panel_bg())
        .border_l_1()
        .border_color(ZiprPalette::border_subtle())
        .child(
            div()
                .px_3()
                .py_2()
                .border_b_1()
                .border_color(ZiprPalette::border_subtle())
                .text_sm()
                .text_color(ZiprPalette::text_primary())
                .child(header_title),
        );

    let body = match preview {
        Some(PreviewKind::Code {
            language,
            text,
            line_count,
            truncated,
        }) => {
            let (full, runs) = highlighter.highlight_runs(language, text);
            div()
                .flex()
                .flex_col()
                .p_3()
                .gap_2()
                .overflow_hidden()
                .child(
                    div()
                        .text_xs()
                        .text_color(ZiprPalette::accent_cyan())
                        .child(format!(
                            "{language} • {line_count} lines{}",
                            if *truncated { " (preview capped)" } else { "" }
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(ZiprPalette::text_primary())
                        .child(StyledText::new(SharedString::from(full)).with_highlights(runs)),
                )
                .into_any_element()
        }
        Some(PreviewKind::Markdown { raw, .. }) => div()
            .p_3()
            .text_xs()
            .text_color(ZiprPalette::text_primary())
            .child(raw.clone())
            .into_any_element(),
        Some(PreviewKind::HexDump {
            total_size,
            slice,
            executable,
        }) => {
            let lines = format_hex_lines(&slice[..slice.len().min(2048)], 0).join("\n");
            let mut panel = div().flex().flex_col().p_3().gap_2();
            if let Some(exe) = executable {
                panel = panel.child(
                    div()
                        .px_2()
                        .py_1()
                        .rounded(px(4.0))
                        .bg(ZiprPalette::elevated_bg())
                        .text_xs()
                        .text_color(ZiprPalette::accent_amber())
                        .child(format!(
                            "{} • {} {}-bit {} • sections={:?}",
                            exe.kind, exe.arch, exe.bits, exe.endianness, exe.section_count
                        )),
                );
            }
            panel
                .child(
                    div()
                        .text_xs()
                        .text_color(ZiprPalette::text_muted())
                        .child(format!("Binary Hex View ({} total)", human_size(*total_size))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(ZiprPalette::text_primary())
                        .child(lines),
                )
                .into_any_element()
        }
        Some(PreviewKind::NestedArchiveHint { extension, bytes }) => {
            let entry_clone = entry.cloned();
            div()
                .flex()
                .flex_col()
                .p_4()
                .gap_3()
                .child(
                    div()
                        .text_sm()
                        .text_color(ZiprPalette::text_primary())
                        .child(format!(
                            "Nested Archive (.{extension}) — {}",
                            human_size(bytes.len() as u64)
                        )),
                )
                .child(
                    div()
                        .id("dive-nested-btn")
                        .px_3()
                        .py_1p5()
                        .rounded(px(6.0))
                        .bg(ZiprPalette::accent_amber())
                        .text_xs()
                        .text_color(ZiprPalette::canvas_bg())
                        .cursor_pointer()
                        .on_click(move |_, _, cx| {
                            if let Some(ref e) = entry_clone {
                                on_dive_nested(e, cx);
                            }
                        })
                        .child("Mount Nested Archive in VFS"),
                )
                .into_any_element()
        }
        Some(PreviewKind::Image { mime, bytes }) => div()
            .flex()
            .flex_col()
            .p_3()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(ZiprPalette::accent_cyan())
                    .child(format!("Image Preview • {mime} ({})", human_size(bytes.len() as u64))),
            )
            .into_any_element(),
        Some(PreviewKind::Encrypted) => div()
            .p_4()
            .text_sm()
            .text_color(ZiprPalette::accent_amber())
            .child("Encrypted entry — unlock with archive password to preview")
            .into_any_element(),
        Some(PreviewKind::Directory { path }) => div()
            .p_4()
            .text_sm()
            .text_color(ZiprPalette::text_muted())
            .child(format!("Directory: {path}"))
            .into_any_element(),
        None => div()
            .p_4()
            .text_sm()
            .text_color(ZiprPalette::text_muted())
            .child("Select any file in the archive list for instant syntax, image, or hex preview.")
            .into_any_element(),
    };

    container = container.child(body);
    container
}
