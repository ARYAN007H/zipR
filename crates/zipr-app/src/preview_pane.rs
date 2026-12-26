use gpui::{
    App, HighlightStyle, InteractiveElement, IntoElement, ParentElement, SharedString,
    StatefulInteractiveElement, Styled, StyledText, div, px,
};
use syntect::easy::HighlightLines;
use syntect::highlighting::{Theme, ThemeSet};
use syntect::parsing::SyntaxSet;
use zipr_core::{PreviewKind, VfsEntry, format_hex_lines, human_size};

use crate::theme::ZiprPalette;

/// Maximum single-line byte length passed to `syntect` regex highlighting.
pub const MAX_HIGHLIGHT_LINE_BYTES: usize = 4 * 1024;
const MAX_HIGHLIGHT_LINES: usize = 500;

/// Returns whether a line is short enough to pass safely through `syntect`.
#[inline]
pub fn should_highlight_line(line: &str) -> bool {
    line.len() <= MAX_HIGHLIGHT_LINE_BYTES
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighlightCacheKey {
    pub mount_generation: u64,
    pub entry_id: u64,
    pub preview_generation: u64,
    pub preview_len: usize,
}

#[derive(Clone)]
pub struct CachedHighlights {
    pub key: HighlightCacheKey,
    pub text: SharedString,
    pub runs: Vec<(std::ops::Range<usize>, HighlightStyle)>,
}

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

        for line in text.lines().take(MAX_HIGHLIGHT_LINES) {
            if !should_highlight_line(line) {
                full.push_str(line);
                full.push('\n');
                continue;
            }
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
    cached_highlights: Option<&CachedHighlights>,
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
            let (full, runs) = if let Some(cached) = cached_highlights {
                (cached.text.clone(), cached.runs.clone())
            } else {
                let (raw, runs) = highlighter.highlight_runs(language, text);
                (SharedString::from(raw), runs)
            };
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
                        .child(StyledText::new(full).with_highlights(runs)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlight_line_length_guard_respects_limit_and_utf8() {
        assert!(should_highlight_line(&"a".repeat(MAX_HIGHLIGHT_LINE_BYTES)));
        assert!(!should_highlight_line(
            &"a".repeat(MAX_HIGHLIGHT_LINE_BYTES + 1)
        ));
        assert!(should_highlight_line(
            &"é".repeat(MAX_HIGHLIGHT_LINE_BYTES / 2)
        ));
        assert!(!should_highlight_line(
            &"é".repeat(MAX_HIGHLIGHT_LINE_BYTES / 2 + 1)
        ));
    }

    #[test]
    fn highlight_runs_skips_lines_above_4kib_and_highlights_following_lines() {
        let engine = SyntaxHighlightEngine::new();
        let long_line = "x".repeat(MAX_HIGHLIGHT_LINE_BYTES + 128);
        let input = format!("{long_line}\nconst answer = 42;\n");
        let (full, runs) = engine.highlight_runs("JavaScript", &input);

        assert_eq!(full, input);
        assert!(!runs.is_empty());
        let long_end = long_line.len() + 1;
        for (range, _) in &runs {
            assert!(range.start <= range.end && range.end <= full.len());
            assert!(full.is_char_boundary(range.start));
            assert!(full.is_char_boundary(range.end));
            assert!(
                range.start >= long_end,
                "expected long line bytes 0..{long_end} to skip syntect, got {range:?}"
            );
        }
    }
}
