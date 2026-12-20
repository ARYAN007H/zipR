use std::path::PathBuf;

use gpui::{
    App, Context, FocusHandle, Focusable, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Render, StatefulInteractiveElement, Styled, Window, div, px, uniform_list,
};
use gpui_component::resizable::{h_resizable, resizable_panel};
use zipr_codecs::run_live_benchmark;
use zipr_core::{ArchiveSource, ExtractOptions, FormatId, FormatSupport, human_size};

use crate::preview_pane::{SyntaxHighlightEngine, render_preview_panel};
use crate::state::{SortColumn, WorkbenchModel};
use crate::theme::ZiprPalette;

pub struct ZiprWorkbench {
    model: WorkbenchModel,
    highlighter: SyntaxHighlightEngine,
    focus_handle: FocusHandle,
}

impl ZiprWorkbench {
    pub fn new(initial_path: Option<PathBuf>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut model = WorkbenchModel::new();
        if let Some(p) = initial_path {
            match ArchiveSource::open_file(&p) {
                Ok(src) => match model.open_source(src) {
                    Ok(()) => model.status_banner = format!("Mounted {}", p.display()),
                    Err(e) => {
                        model.status_banner = format!("Failed to mount {}: {e}", p.display())
                    }
                },
                Err(e) => model.status_banner = format!("Failed to open {}: {e}", p.display()),
            }
        }
        Self {
            model,
            highlighter: SyntaxHighlightEngine::new(),
            focus_handle: cx.focus_handle(),
        }
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        if key == "k" && (event.keystroke.modifiers.platform || event.keystroke.modifiers.control) {
            self.model.command_palette_open = !self.model.command_palette_open;
            cx.notify();
        } else if key == "backspace"
            && !event.keystroke.modifiers.control
            && !event.keystroke.modifiers.alt
            && !event.keystroke.modifiers.platform
        {
            if !self.model.current_dir.is_empty() {
                let parent = self
                    .model
                    .current_dir
                    .rsplit_once('/')
                    .map(|(p, _)| p.to_string())
                    .unwrap_or_default();
                self.model.current_dir = parent;
                self.model.refresh_rows();
                self.model.select_first_visible();
                cx.notify();
            }
        }
    }

    fn run_quick_extract(&mut self, cx: &mut Context<Self>) {
        if let Some(container) = self.model.active_container() {
            let dest = std::env::temp_dir().join("zipr_extract_out");
            let opts = ExtractOptions::new(&dest);
            match container.extract_to(&opts, None) {
                Ok(s) => {
                    self.model.status_banner = format!(
                        "Extracted {} files ({}) in {} ms to {}",
                        s.files_extracted,
                        human_size(s.bytes_written),
                        s.elapsed_ms,
                        dest.display()
                    );
                }
                Err(e) => {
                    self.model.status_banner = format!("Extract failed: {e}");
                }
            }
            cx.notify();
        }
    }

    fn run_benchmark_panel(&mut self, cx: &mut Context<Self>) {
        if let Ok(rows) = run_live_benchmark(4 * 1024 * 1024) {
            self.model.benchmark_rows = rows;
            self.model.status_banner = "Live 4 MiB SIMD codec benchmark completed".into();
            cx.notify();
        }
    }
}

impl Focusable for ZiprWorkbench {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl Render for ZiprWorkbench {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let visible = self.model.visible_entries();
        let row_count = visible.len();
        let selected_id = self.model.selected_entry_id;
        let selected_entry = visible.iter().find(|e| Some(e.id) == selected_id).cloned();
        let breadcrumbs = self.model.breadcrumbs();

        let this_entity = cx.entity().clone();
        let visible_for_list = visible.clone();

        let file_table = div()
            .flex()
            .flex_col()
            .size_full()
            .bg(ZiprPalette::canvas_bg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_3()
                    .py_2()
                    .bg(ZiprPalette::panel_bg())
                    .border_b_1()
                    .border_color(ZiprPalette::border_subtle())
                    .text_xs()
                    .text_color(ZiprPalette::text_muted())
                    .child("NAME")
                    .child(
                        div()
                            .flex()
                            .gap_6()
                            .child(
                                div()
                                    .id("sort-size")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.model.sort_col = SortColumn::Size;
                                        this.model.sort_asc = !this.model.sort_asc;
                                        this.model.refresh_rows();
                                        cx.notify();
                                    }))
                                    .child("SIZE"),
                            )
                            .child("PACKED")
                            .child("CODEC"),
                    ),
            )
            .child(
                uniform_list(
                    "zipr-entries-list",
                    row_count,
                    move |range, _window, _cx| {
                        range
                            .map(|ix| {
                                let entry = &visible_for_list[ix];
                                let is_sel = Some(entry.id) == selected_id;
                                let entry_click = entry.clone();
                                let ent_id = entry.id;
                                let entity_handle = this_entity.clone();
                                div()
                                    .id(("entry-row", ix))
                                    .flex()
                                    .items_center()
                                    .justify_between()
                                    .px_3()
                                    .h(px(28.0))
                                    .bg(if is_sel {
                                        ZiprPalette::row_selected()
                                    } else {
                                        ZiprPalette::canvas_bg()
                                    })
                                    .border_b_1()
                                    .border_color(ZiprPalette::border_subtle())
                                    .cursor_pointer()
                                    .on_click(move |ev, _, app| {
                                        entity_handle.update(app, |wb, cx| {
                                            if ev.click_count() >= 2 {
                                                let _ = wb.model.dive_into_entry(&entry_click);
                                            } else {
                                                wb.model.select_entry(ent_id);
                                            }
                                            cx.notify();
                                        });
                                    })
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(if entry.is_dir {
                                                ZiprPalette::accent_amber()
                                            } else {
                                                ZiprPalette::text_primary()
                                            })
                                            .child(if entry.is_dir {
                                                format!("📁 {}", entry.name)
                                            } else {
                                                entry.name.clone()
                                            }),
                                    )
                                    .child(
                                        div()
                                            .flex()
                                            .gap_6()
                                            .text_xs()
                                            .text_color(ZiprPalette::text_muted())
                                            .child(if entry.is_dir {
                                                "—".into()
                                            } else {
                                                human_size(entry.size)
                                            })
                                            .child(if entry.is_dir {
                                                "DIR".into()
                                            } else {
                                                human_size(entry.packed_size)
                                            })
                                            .child(entry.codec.label()),
                                    )
                            })
                            .collect()
                    },
                )
                .size_full(),
            );

        let dive_entity = cx.entity().clone();
        let preview_panel = render_preview_panel(
            selected_entry.as_ref(),
            self.model.preview.as_ref(),
            &self.highlighter,
            move |entry, app| {
                let cloned = entry.clone();
                dive_entity.update(app, |wb, cx| {
                    let _ = wb.model.dive_into_entry(&cloned);
                    cx.notify();
                });
            },
        );

        let top_bar = div()
            .flex()
            .items_center()
            .justify_between()
            .px_4()
            .py_2()
            .bg(ZiprPalette::elevated_bg())
            .border_b_1()
            .border_color(ZiprPalette::border_subtle())
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .text_color(ZiprPalette::accent_amber())
                            .child("zipR"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .children(breadcrumbs.into_iter().map(|(depth, name, fmt)| {
                                div()
                                    .id(("crumb", depth))
                                    .px_2()
                                    .py_0p5()
                                    .rounded(px(4.0))
                                    .bg(ZiprPalette::panel_bg())
                                    .text_xs()
                                    .text_color(ZiprPalette::text_primary())
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.model.pop_breadcrumb(depth);
                                        cx.notify();
                                    }))
                                    .child(format!("{name} [{}]", fmt.descriptor().name))
                            })),
                    ),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .id("btn-extract")
                            .px_3()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::accent_amber())
                            .text_xs()
                            .text_color(ZiprPalette::canvas_bg())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.run_quick_extract(cx)))
                            .child("Extract Parallel"),
                    )
                    .child(
                        div()
                            .id("btn-bench")
                            .px_3()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_primary())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.run_benchmark_panel(cx)))
                            .child("Run Benchmark"),
                    ),
            );

        let all_formats = FormatId::all();
        let full_formats = all_formats
            .iter()
            .filter(|f| f.support() == FormatSupport::Full)
            .count();
        let extract_only_formats = all_formats
            .iter()
            .filter(|f| f.support() == FormatSupport::ExtractOnly)
            .count();
        let identify_only_formats = all_formats
            .iter()
            .filter(|f| f.support() == FormatSupport::IdentifyOnly)
            .count();

        let status_bar = div()
            .flex()
            .items_center()
            .justify_between()
            .px_4()
            .py_1p5()
            .bg(ZiprPalette::panel_bg())
            .border_t_1()
            .border_color(ZiprPalette::border_subtle())
            .text_xs()
            .text_color(ZiprPalette::text_muted())
            .child(self.model.status_banner.clone())
            .child(format!(
                "{} extractable ({} packable) · {} identify-only",
                full_formats + extract_only_formats,
                full_formats,
                identify_only_formats
            ));

        div()
            .flex()
            .flex_col()
            .size_full()
            .track_focus(&self.focus_handle)
            .on_key_down(cx.listener(Self::handle_key_down))
            .bg(ZiprPalette::canvas_bg())
            .child(top_bar)
            .child(
                div().flex_1().overflow_hidden().child(
                    h_resizable("zipr-main-split")
                        .child(resizable_panel().child(file_table))
                        .child(resizable_panel().size(px(460.0)).child(preview_panel)),
                ),
            )
            .child(status_bar)
    }
}
