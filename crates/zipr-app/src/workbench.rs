use std::path::PathBuf;

use gpui::{
    App, Context, FocusHandle, Focusable, InteractiveElement, IntoElement, KeyDownEvent,
    ParentElement, Render, SharedString, StatefulInteractiveElement, Styled, Window, div, px,
    uniform_list,
};
use gpui_component::resizable::{h_resizable, resizable_panel};
use zeroize::Zeroize;
use zipr_codecs::run_live_benchmark;
use zipr_core::{
    ArchiveSource, ExtractOptions, FormatId, FormatSupport, IntegrationConfig, PreviewKind,
    VfsEntry, ZIPR_VERSION, classify_preview, human_size,
};
use zipr_formats::ZiprRegistry;

use crate::preview_pane::{
    CachedHighlights, HighlightCacheKey, SyntaxHighlightEngine, render_preview_panel,
};
use crate::state::{ExtractSelection, SortColumn, WorkbenchModel};
use crate::theme::ZiprPalette;

pub struct ZiprWorkbench {
    model: WorkbenchModel,
    highlighter: SyntaxHighlightEngine,
    focus_handle: FocusHandle,
}

impl ZiprWorkbench {
    pub fn new(initial_path: Option<PathBuf>, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut model = WorkbenchModel::new();
        model.init_integration_state();
        if let Some(p) = initial_path {
            match ArchiveSource::open_file(&p) {
                Ok(src) => {
                    model.source_path = Some(p.clone());
                    match model.open_source_no_preview(src) {
                        Ok(()) => {
                            model.status_banner = format!("Mounted {}", p.display());
                        }
                        Err(zipr_core::ZiprError::PasswordRequired) => {
                            model.password_modal_open = true;
                            model.status_banner =
                                format!("Password required to unlock {}", p.display());
                        }
                        Err(zipr_core::ZiprError::InvalidPassword) => {
                            model.password_modal_open = true;
                            model.status_banner = format!("Invalid password for {}", p.display());
                        }
                        Err(e) => {
                            model.source_path = None;
                            model.status_banner = format!("Failed to mount {}: {e}", p.display());
                        }
                    }
                }
                Err(e) => model.status_banner = format!("Failed to open {}: {e}", p.display()),
            }
        }
        let mut wb = Self {
            model,
            highlighter: SyntaxHighlightEngine::new(),
            focus_handle: cx.focus_handle(),
        };
        if wb.model.mount_stack.is_some() {
            wb.select_first_visible_async(cx);
        }
        wb
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        let cmd = mods.platform || mods.control;

        if self.model.password_modal_open {
            if key == "escape" {
                self.model.password_draft.zeroize();
                self.model.password_modal_open = false;
                cx.notify();
                return;
            }
            if key == "enter" {
                self.apply_password_async(cx);
                return;
            }
            if key == "backspace" {
                self.model.password_draft.pop();
                cx.notify();
                return;
            }
            if !cmd
                && !mods.alt
                && let Some(ch) = event.keystroke.key_char.as_deref()
                && !ch.is_empty()
                && !ch.chars().any(char::is_control)
            {
                self.model.password_draft.push_str(ch);
                cx.notify();
            }
            return;
        }
        if self.model.setup_modal_open {
            if key == "escape" {
                self.model.setup_modal_open = false;
                cx.notify();
            }
            return;
        }
        if key == "k" && cmd {
            self.model.command_palette_open = !self.model.command_palette_open;
            if self.model.command_palette_open {
                self.model.search_focused = false;
            }
            cx.notify();
            return;
        }
        if key == "a" && cmd && !self.model.search_focused {
            self.model.select_all_visible();
            cx.notify();
            return;
        }
        if key == "f" && cmd {
            self.model.search_focused = true;
            self.model.command_palette_open = false;
            cx.notify();
            return;
        }
        if key == "escape" {
            if self.model.command_palette_open {
                self.model.command_palette_open = false;
                cx.notify();
            } else if self.model.is_busy && self.model.is_cancellable {
                self.model.request_cancel();
                cx.notify();
            } else if self.model.is_busy {
                self.model.status_banner =
                    "Current operation cannot be cancelled; please wait…".into();
                cx.notify();
            } else if self.model.search_focused || !self.model.search_query.is_empty() {
                self.model.search_focused = false;
                self.model.search_query.clear();
                self.model.refresh_rows();
                cx.notify();
            } else if !self.model.selected_ids.is_empty() {
                self.model.clear_selection();
                cx.notify();
            }
            return;
        }
        if self.model.search_focused && !cmd && !mods.alt {
            if key == "backspace" {
                self.model.search_query.pop();
                self.model.refresh_rows();
                cx.notify();
                return;
            }
            if key == "enter" {
                self.model.search_focused = false;
                self.select_first_visible_async(cx);
                return;
            }
            if let Some(ch) = event.keystroke.key_char.as_deref()
                && !ch.is_empty()
                && !ch.chars().any(char::is_control)
            {
                self.model.search_query.push_str(ch);
                self.model.refresh_rows();
                cx.notify();
                return;
            }
        }
        if key == "backspace"
            && !cmd
            && !mods.alt
            && !self.model.command_palette_open
            && !self.model.current_dir.is_empty()
        {
            let parent = self
                .model
                .current_dir
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default();
            self.model.enter_directory_no_preview(&parent);
            self.select_first_visible_async(cx);
        }
    }

    fn select_first_visible_async(&mut self, cx: &mut Context<Self>) {
        if let Some(id) = self.model.filtered_entries.first().map(|e| e.id) {
            self.select_entry_async(id, cx);
        } else {
            self.model.selected_entry_id = None;
            self.model.preview = None;
            self.model.cached_highlights = None;
            self.model.preview_generation = self.model.preview_generation.wrapping_add(1);
            cx.notify();
        }
    }

    fn apply_password_async(&mut self, cx: &mut Context<Self>) {
        if self.model.mount_stack.is_none() && (self.model.is_busy || self.model.is_mounting) {
            self.model.status_banner = "Wait for the current operation to finish".into();
            cx.notify();
            return;
        }
        let has_password = self.model.set_password_from_draft();
        if self.model.mount_stack.is_some() {
            if let Some(id) = self.model.selected_entry_id {
                self.select_entry_async(id, cx);
            } else {
                cx.notify();
            }
            return;
        }
        if !has_password {
            cx.notify();
            return;
        }
        let Some(path) = self.model.source_path.clone() else {
            cx.notify();
            return;
        };
        let password = self.model.password.clone();
        let mount_gen = self.model.mount_generation;
        self.model.is_mounting = true;
        self.model.status_banner = format!("Unlocking {}…", path.display());
        cx.notify();

        cx.spawn(async move |this, cx| {
            let path_bg = path.clone();
            let res = cx
                .background_executor()
                .spawn(async move {
                    let src = ArchiveSource::open_file(&path_bg)?;
                    let reg = ZiprRegistry::default();
                    reg.open_source(src, password.as_deref())
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_mounting = false;
                if wb.model.mount_generation != mount_gen {
                    cx.notify();
                    return;
                }
                match res {
                    Ok(container) => {
                        wb.model.mount_loaded_root_no_preview(container);
                        wb.model.status_banner = format!("Mounted {}", path.display());
                        wb.select_first_visible_async(cx);
                    }
                    Err(zipr_core::ZiprError::PasswordRequired) => {
                        wb.model.password_modal_open = true;
                        wb.model.status_banner =
                            format!("Password required to unlock {}", path.display());
                        cx.notify();
                    }
                    Err(zipr_core::ZiprError::InvalidPassword) => {
                        wb.model.password_modal_open = true;
                        wb.model.status_banner = format!("Invalid password for {}", path.display());
                        cx.notify();
                    }
                    Err(e) => {
                        wb.model.status_banner = format!("Failed to mount {}: {e}", path.display());
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn clear_password_async(&mut self, cx: &mut Context<Self>) {
        self.model.clear_password_state();
        if self.model.mount_stack.is_some()
            && let Some(id) = self.model.selected_entry_id
        {
            self.select_entry_async(id, cx);
        } else {
            cx.notify();
        }
    }

    fn select_entry_async(&mut self, entry_id: u64, cx: &mut Context<Self>) {
        self.model.selected_entry_id = Some(entry_id);
        self.model.preview = None;
        self.model.cached_highlights = None;
        self.model.preview_generation = self.model.preview_generation.wrapping_add(1);
        let preview_gen = self.model.preview_generation;
        let mount_gen = self.model.mount_generation;
        let Some(container) = self.model.active_container() else {
            cx.notify();
            return;
        };
        let entry = container
            .entries()
            .iter()
            .chain(self.model.virtual_dirs.iter())
            .find(|e| e.id == entry_id)
            .cloned();
        let Some(entry) = entry else {
            cx.notify();
            return;
        };
        if entry.is_dir {
            self.model.preview = Some(PreviewKind::Directory { path: entry.path });
            cx.notify();
            return;
        }
        let password = self.model.password.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    const MAX_PREVIEW: usize = 256 * 1024;
                    match container.read_entry_bytes(entry.id, password.as_deref(), Some(MAX_PREVIEW))
                    {
                        Ok(bytes) => Ok(classify_preview(&entry.name, entry.size, &bytes, MAX_PREVIEW)),
                        Err(
                            zipr_core::ZiprError::PasswordRequired
                            | zipr_core::ZiprError::InvalidPassword,
                        ) => Ok(PreviewKind::Encrypted),
                        Err(e) => Err(e.to_string()),
                    }
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                if wb.model.mount_generation == mount_gen
                    && wb.model.preview_generation == preview_gen
                    && wb.model.selected_entry_id == Some(entry_id)
                {
                    match result {
                        Ok(preview) => wb.model.preview = Some(preview),
                        Err(msg) => {
                            wb.model.status_banner = format!("Preview error: {msg}");
                            wb.model.preview = None;
                        }
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn dive_into_entry_async(&mut self, entry: VfsEntry, cx: &mut Context<Self>) {
        if entry.is_dir {
            self.model.enter_directory_no_preview(&entry.path);
            self.select_first_visible_async(cx);
            return;
        }
        if self.model.is_busy || self.model.is_mounting {
            self.model.status_banner = "Wait for the current operation to finish".into();
            cx.notify();
            return;
        }
        if entry.size > crate::state::MAX_NESTED_ARCHIVE_DIVE_BYTES {
            self.model.status_banner = format!(
                "Nested archive '{}' ({}) exceeds {} MiB in-memory dive limit; extract it to disk to open",
                entry.name,
                zipr_core::human_size(entry.size),
                crate::state::MAX_NESTED_ARCHIVE_DIVE_BYTES / (1024 * 1024)
            );
            cx.notify();
            return;
        }
        let Some(container) = self.model.active_container() else {
            return;
        };
        let password = self.model.password.clone();
        let mount_gen = self.model.mount_generation;
        self.model.is_mounting = true;
        self.model.status_banner = format!("Opening nested archive {}…", entry.name);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move {
                    let max_dive = crate::state::MAX_NESTED_ARCHIVE_DIVE_BYTES as usize;
                    let bytes = container.read_entry_bytes(
                        entry.id,
                        password.as_deref(),
                        Some(max_dive),
                    )?;
                    let reg = ZiprRegistry::default();
                    reg.open_source(
                        ArchiveSource::from_bytes(entry.name.clone(), bytes),
                        password.as_deref(),
                    )
                    .map(|c| (entry.name, c))
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_mounting = false;
                if wb.model.mount_generation != mount_gen {
                    cx.notify();
                    return;
                }
                match res {
                    Ok((name, child)) => {
                        wb.model.mount_loaded_child_no_preview(child);
                        wb.model.status_banner = format!("Mounted nested {name}");
                        wb.select_first_visible_async(cx);
                    }
                    Err(e) => {
                        wb.model.status_banner = format!("Cannot open nested entry: {e}");
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn run_quick_extract(&mut self, cx: &mut Context<Self>) {
        if self.model.is_busy || self.model.is_mounting {
            return;
        }
        let Some(container) = self.model.active_container() else {
            return;
        };
        let selected_ids = match self.model.selected_extract_ids() {
            ExtractSelection::All => None,
            ExtractSelection::Entries(ids) => Some(ids),
            ExtractSelection::Empty => {
                self.model.status_banner =
                    "No extractable files in current selection (clear selection to extract all)"
                        .into();
                cx.notify();
                return;
            }
        };
        let dest = self.model.default_extract_dir();
        let selected_count = selected_ids.as_ref().map(Vec::len);
        let cancel_flag = self.model.begin_cancel_token();
        let mut opts = ExtractOptions::new(&dest);
        opts.conflict = self.model.conflict_policy;
        opts.password = self.model.password.clone();
        opts.selected_ids = selected_ids;
        opts.cancel_flag = cancel_flag;
        self.model.is_busy = true;
        self.model.is_cancellable = true;
        self.model.status_banner = match selected_count {
            Some(n) => format!("Extracting {n} selected entries to {}…", dest.display()),
            None => format!("Extracting to {}…", dest.display()),
        };
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { container.extract_to(&opts, None).map(|s| (s, dest)) })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_busy = false;
                wb.model.is_cancellable = false;
                match result {
                    Ok((s, out_dir)) => {
                        wb.model.status_banner = format!(
                            "Extracted {} files ({}, {} skipped) in {} ms to {}",
                            s.files_extracted,
                            human_size(s.bytes_written),
                            s.skipped,
                            s.elapsed_ms,
                            out_dir.display()
                        );
                    }
                    Err(e) => {
                        wb.model.status_banner = format!("Extract failed: {e}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn run_verify_panel(&mut self, cx: &mut Context<Self>) {
        if self.model.is_busy || self.model.is_mounting {
            return;
        }
        let Some(container) = self.model.active_container() else {
            return;
        };
        let password = self.model.password.clone();
        self.model.is_busy = true;
        self.model.is_cancellable = false;
        self.model.status_banner =
            "Verifying archive integrity (zero-disk, cannot cancel)…".into();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let t0 = std::time::Instant::now();
            let result = cx
                .background_executor()
                .spawn(async move {
                    container
                        .verify_all(password.as_deref())
                        .map(|(f, b)| (f, b, t0.elapsed().as_millis()))
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_busy = false;
                wb.model.is_cancellable = false;
                match result {
                    Ok((files, bytes, ms)) => {
                        wb.model.status_banner = format!(
                            "Verified {files} files ({}) — 0 checksum errors in {ms} ms",
                            human_size(bytes)
                        );
                    }
                    Err(e) => {
                        wb.model.status_banner = format!("Verification failed: {e}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn run_benchmark_panel(&mut self, cx: &mut Context<Self>) {
        if self.model.is_busy || self.model.is_mounting {
            return;
        }
        self.model.is_busy = true;
        self.model.is_cancellable = false;
        self.model.status_banner =
            "Running 4 MiB SIMD codec benchmark (cannot cancel)…".into();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { run_live_benchmark(4 * 1024 * 1024) })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_busy = false;
                wb.model.is_cancellable = false;
                match result {
                    Ok(rows) => {
                        wb.model.benchmark_rows = rows;
                        wb.model.status_banner = "Live 4 MiB SIMD codec benchmark completed".into();
                    }
                    Err(e) => {
                        wb.model.status_banner = format!("Benchmark failed: {e}");
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn open_setup_modal(&mut self, cx: &mut Context<Self>) {
        self.model.command_palette_open = false;
        self.model.search_focused = false;
        self.model.setup_modal_open = true;
        cx.notify();
        self.refresh_integration_status_async(cx);
    }

    fn refresh_integration_status_async(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let status = cx
                .background_executor()
                .spawn(async move { zipr_core::integration_status() })
                .await;
            let _ = this.update(cx, |wb, cx| {
                if !wb.model.is_busy {
                    wb.model.setup_status = Some(status);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn apply_integration_async(&mut self, cx: &mut Context<Self>) {
        if self.model.is_busy || self.model.is_mounting {
            return;
        }
        let opts = self.model.setup_options.clone();
        if !opts.context_menu
            && !opts.file_associations
            && !opts.add_to_path
            && !opts.desktop_entry
        {
            self.model.setup_feedback = Some(
                "Select at least one integration option to enable, or click Remove integration."
                    .into(),
            );
            cx.notify();
            return;
        }
        self.model.is_busy = true;
        self.model.is_cancellable = false;
        self.model.setup_feedback = None;
        self.model.status_banner = "Applying system integration…".into();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let report = zipr_core::apply_integration(&opts).map_err(|e| e.to_string())?;
                    let cfg = WorkbenchModel::integration_config(true, &opts);
                    let save_err = cfg.save().err().map(|e| e.to_string());
                    Ok::<_, String>((report, save_err))
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_busy = false;
                wb.model.is_cancellable = false;
                wb.model.apply_integration_outcome(result);
                cx.notify();
            });
        })
        .detach();
    }

    fn remove_integration_async(&mut self, cx: &mut Context<Self>) {
        if self.model.is_busy || self.model.is_mounting {
            return;
        }
        self.model.is_busy = true;
        self.model.is_cancellable = false;
        self.model.setup_feedback = None;
        self.model.status_banner = "Removing system integration…".into();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    let report = zipr_core::remove_integration().map_err(|e| e.to_string())?;
                    let cfg = IntegrationConfig {
                        prompted: true,
                        version: ZIPR_VERSION.to_string(),
                        context_menu: false,
                        file_associations: false,
                        add_to_path: false,
                        desktop_entry: false,
                    };
                    let save_err = cfg.save().err().map(|e| e.to_string());
                    Ok::<_, String>((report, save_err))
                })
                .await;
            let _ = this.update(cx, |wb, cx| {
                wb.model.is_busy = false;
                wb.model.is_cancellable = false;
                wb.model.remove_integration_outcome(result);
                cx.notify();
            });
        })
        .detach();
    }

    fn dismiss_integration_prompt(&mut self, cx: &mut Context<Self>) {
        let was_prompted = self.model.setup_prompted;
        self.model.setup_modal_open = false;
        let mut cfg = IntegrationConfig::load();
        cfg.prompted = true;
        cfg.version = ZIPR_VERSION.to_string();
        match cfg.save() {
            Ok(()) => {
                self.model.setup_prompted = true;
                if !was_prompted {
                    self.model.status_banner =
                        "System integration skipped — open Setup anytime to enable".into();
                }
            }
            Err(e) => {
                self.model.status_banner = format!("Could not save integration preference: {e}");
            }
        }
        cx.notify();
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
        let search_display = if self.model.search_query.is_empty() {
            if self.model.search_focused {
                "Type to filter…".to_string()
            } else {
                "Filter entries (Cmd/Ctrl+F)".to_string()
            }
        } else {
            self.model.search_query.clone()
        };
        let conflict_label = self.model.conflict_policy_label();

        let this_entity = cx.entity().clone();
        let visible_for_list = visible.clone();
        let multi_selected = self.model.selected_ids.clone();
        let multi_count = multi_selected.len();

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
                    .py_1p5()
                    .bg(ZiprPalette::panel_bg())
                    .border_b_1()
                    .border_color(ZiprPalette::border_subtle())
                    .text_xs()
                    .text_color(ZiprPalette::text_muted())
                    .child(
                        div()
                            .id("search-box")
                            .px_2()
                            .py_0p5()
                            .rounded(px(4.0))
                            .bg(ZiprPalette::canvas_bg())
                            .border_1()
                            .border_color(if self.model.search_focused {
                                ZiprPalette::accent_amber()
                            } else {
                                ZiprPalette::border_subtle()
                            })
                            .text_xs()
                            .text_color(if self.model.search_query.is_empty() {
                                ZiprPalette::text_muted()
                            } else {
                                ZiprPalette::text_primary()
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.model.search_focused = true;
                                cx.notify();
                            }))
                            .child(search_display),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(
                                div()
                                    .id("hdr-name")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.model.sort_asc = if this.model.sort_col == SortColumn::Name {
                                            !this.model.sort_asc
                                        } else {
                                            true
                                        };
                                        this.model.sort_col = SortColumn::Name;
                                        this.model.refresh_rows();
                                        cx.notify();
                                    }))
                                    .child("NAME"),
                            )
                            .child(
                                div()
                                    .id("hdr-size")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.model.sort_asc = if this.model.sort_col == SortColumn::Size {
                                            !this.model.sort_asc
                                        } else {
                                            false
                                        };
                                        this.model.sort_col = SortColumn::Size;
                                        this.model.refresh_rows();
                                        cx.notify();
                                    }))
                                    .child("SIZE"),
                            )
                            .child(
                                div()
                                    .id("hdr-packed")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.model.sort_asc =
                                            if this.model.sort_col == SortColumn::Packed {
                                                !this.model.sort_asc
                                            } else {
                                                false
                                            };
                                        this.model.sort_col = SortColumn::Packed;
                                        this.model.refresh_rows();
                                        cx.notify();
                                    }))
                                    .child("PACKED"),
                            )
                            .child(
                                div()
                                    .id("hdr-codec")
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.model.sort_asc =
                                            if this.model.sort_col == SortColumn::Codec {
                                                !this.model.sort_asc
                                            } else {
                                                true
                                            };
                                        this.model.sort_col = SortColumn::Codec;
                                        this.model.refresh_rows();
                                        cx.notify();
                                    }))
                                    .child("CODEC"),
                            ),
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
                                let is_sel = Some(entry.id) == selected_id
                                    || multi_selected.contains(&entry.id);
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
                                        let mods = ev.modifiers();
                                        let multi = mods.platform || mods.control;
                                        entity_handle.update(app, |wb, cx| {
                                            if ev.click_count() >= 2 {
                                                wb.dive_into_entry_async(entry_click.clone(), cx);
                                            } else if multi {
                                                wb.model.toggle_select_id(ent_id);
                                                wb.select_entry_async(ent_id, cx);
                                            } else {
                                                wb.model.clear_selection();
                                                wb.select_entry_async(ent_id, cx);
                                            }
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
                                                format!("[DIR] {}", entry.name)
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

        let cache_key = match (self.model.selected_entry_id, self.model.preview.as_ref()) {
            (Some(entry_id), Some(PreviewKind::Code { text, .. })) => Some(HighlightCacheKey {
                mount_generation: self.model.mount_generation,
                entry_id,
                preview_generation: self.model.preview_generation,
                preview_len: text.len(),
            }),
            _ => None,
        };
        if let (Some(key), Some(PreviewKind::Code { language, text, .. })) =
            (cache_key.as_ref(), self.model.preview.as_ref())
        {
            let cache_hit = self
                .model
                .cached_highlights
                .as_ref()
                .is_some_and(|c| &c.key == key);
            if !cache_hit {
                let (full, runs) = self.highlighter.highlight_runs(language, text);
                self.model.cached_highlights = Some(CachedHighlights {
                    key: key.clone(),
                    text: SharedString::from(full),
                    runs,
                });
            }
        } else {
            self.model.cached_highlights = None;
        }

        let dive_entity = cx.entity().clone();
        let preview_panel = render_preview_panel(
            selected_entry.as_ref(),
            self.model.preview.as_ref(),
            self.model.cached_highlights.as_ref(),
            &self.highlighter,
            move |entry, app| {
                let cloned = entry.clone();
                dive_entity.update(app, |wb, cx| {
                    wb.dive_into_entry_async(cloned.clone(), cx);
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
                                        this.model.pop_breadcrumb_no_preview(depth);
                                        this.select_first_visible_async(cx);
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
                            .id("btn-conflict")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_primary())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.model.cycle_conflict_policy();
                                cx.notify();
                            }))
                            .child(format!("Conflicts: {conflict_label}")),
                    )
                    .child(
                        div()
                            .id("btn-verify")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_primary())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.run_verify_panel(cx)))
                            .child("Verify"),
                    )
                    .child(if self.model.is_busy && self.model.is_cancellable {
                        div()
                            .id("btn-cancel")
                            .px_3()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::accent_amber())
                            .text_xs()
                            .text_color(ZiprPalette::accent_amber())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.model.request_cancel();
                                cx.notify();
                            }))
                            .child("Cancel")
                    } else if self.model.is_busy {
                        div()
                            .id("btn-running")
                            .px_3()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_muted())
                            .child("Running…")
                    } else {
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
                            .child(if multi_count > 1 {
                                format!("Extract ({multi_count})")
                            } else {
                                "Extract".into()
                            })
                    })
                    .child(
                        div()
                            .id("btn-bench")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_primary())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.run_benchmark_panel(cx)))
                            .child("Benchmark"),
                    )
                    .child(
                        div()
                            .id("btn-setup")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(if self.model.setup_modal_open {
                                ZiprPalette::accent_amber()
                            } else {
                                ZiprPalette::border_subtle()
                            })
                            .text_xs()
                            .text_color(if self.model.setup_modal_open {
                                ZiprPalette::accent_amber()
                            } else {
                                ZiprPalette::text_primary()
                            })
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                if this.model.setup_modal_open {
                                    this.model.setup_modal_open = false;
                                    cx.notify();
                                } else {
                                    this.open_setup_modal(cx);
                                }
                            }))
                            .child("Setup"),
                    )
                    .child(
                        div()
                            .id("btn-palette")
                            .px_2()
                            .py_1()
                            .rounded(px(5.0))
                            .bg(ZiprPalette::panel_bg())
                            .border_1()
                            .border_color(ZiprPalette::border_subtle())
                            .text_xs()
                            .text_color(ZiprPalette::text_muted())
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.model.command_palette_open = !this.model.command_palette_open;
                                if this.model.command_palette_open {
                                    this.model.setup_modal_open = false;
                                    this.model.search_focused = false;
                                }
                                cx.notify();
                            }))
                            .child("Commands"),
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
            .child(
                div()
                    .text_color(
                        if self.model.status_banner.starts_with("Verified")
                            || self.model.status_banner.starts_with("Extracted")
                            || (self.model.status_banner.starts_with("Integration applied")
                                && !self.model.status_banner.contains("warning"))
                            || (self.model.status_banner.starts_with("Integration removed")
                                && !self.model.status_banner.contains("warning"))
                        {
                            ZiprPalette::success_green()
                        } else {
                            ZiprPalette::text_muted()
                        },
                    )
                    .child(self.model.status_banner.clone()),
            )
            .child(if multi_count > 0 {
                format!(
                    "{multi_count} selected · {} extractable ({} packable) · {} identify-only",
                    full_formats + extract_only_formats,
                    full_formats,
                    identify_only_formats
                )
            } else {
                format!(
                    "{} extractable ({} packable) · {} identify-only",
                    full_formats + extract_only_formats,
                    full_formats,
                    identify_only_formats
                )
            });

        let mut root = div()
            .relative()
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
            .child(status_bar);

        if self.model.command_palette_open {
            let palette_item = |id: &'static str, label: String, on_click: Box<dyn Fn(&mut ZiprWorkbench, &mut Context<ZiprWorkbench>)>| {
                div()
                    .id(id)
                    .px_3()
                    .py_2()
                    .rounded(px(4.0))
                    .text_xs()
                    .text_color(ZiprPalette::text_primary())
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.model.command_palette_open = false;
                        on_click(this, cx);
                        cx.notify();
                    }))
                    .child(label)
            };
            let extract_dest = self.model.default_extract_dir().display().to_string();
            let palette_modal = div()
                .flex()
                .flex_col()
                .gap_1()
                .p_3()
                .w(px(420.0))
                .rounded(px(8.0))
                .bg(ZiprPalette::elevated_bg())
                .border_1()
                .border_color(ZiprPalette::border_subtle())
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .items_center()
                        .pb_2()
                        .border_b_1()
                        .border_color(ZiprPalette::border_subtle())
                        .child(
                            div()
                                .text_xs()
                                .text_color(ZiprPalette::accent_amber())
                                .child("Command Palette (Esc to close)"),
                        ),
                )
                .child(palette_item(
                    "cmd-extract",
                    format!("Extract archive to {extract_dest}"),
                    Box::new(|this, cx| this.run_quick_extract(cx)),
                ))
                .child(palette_item(
                    "cmd-verify",
                    "Verify archive integrity (zero-disk)".into(),
                    Box::new(|this, cx| this.run_verify_panel(cx)),
                ))
                .child(palette_item(
                    "cmd-conflict",
                    format!("Cycle conflict policy (current: {conflict_label})"),
                    Box::new(|this, _cx| this.model.cycle_conflict_policy()),
                ))
                .child(palette_item(
                    "cmd-search",
                    "Filter entries (Cmd/Ctrl+F)".into(),
                    Box::new(|this, _cx| this.model.search_focused = true),
                ))
                .child(palette_item(
                    "cmd-clear-search",
                    "Clear entry filter".into(),
                    Box::new(|this, _cx| {
                        this.model.search_query.clear();
                        this.model.search_focused = false;
                        this.model.refresh_rows();
                    }),
                ))
                .child(palette_item(
                    "cmd-password",
                    if self.model.password.is_some() {
                        "Update or clear archive password…".into()
                    } else {
                        "Enter archive password…".into()
                    },
                    Box::new(|this, _cx| {
                        this.model.password_draft.zeroize();
                        this.model.command_palette_open = false;
                        this.model.password_modal_open = true;
                        this.model.search_focused = false;
                    }),
                ))
                .child(palette_item(
                    "cmd-select-all",
                    "Select all visible entries (Cmd/Ctrl+A)".into(),
                    Box::new(|this, _cx| this.model.select_all_visible()),
                ))
                .child(palette_item(
                    "cmd-bench",
                    "Run 4 MiB SIMD codec benchmark".into(),
                    Box::new(|this, cx| this.run_benchmark_panel(cx)),
                ))
                .child(palette_item(
                    "cmd-setup",
                    "System integration & permissions…".into(),
                    Box::new(|this, cx| this.open_setup_modal(cx)),
                ));

            root = root.child(
                div()
                    .absolute()
                    .top(px(64.0))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(palette_modal),
            );
        }

        if self.model.setup_modal_open {
            let opt_context = self.model.setup_options.context_menu;
            let opt_assoc = self.model.setup_options.file_associations;
            let opt_path = self.model.setup_options.add_to_path;
            let opt_desktop = self.model.setup_options.desktop_entry;
            let setup_prompted = self.model.setup_prompted;
            let setup_busy = self.model.is_busy || self.model.is_mounting;
            let has_active = self.model.has_active_integration();
            let feedback = self.model.setup_feedback.clone();
            let status_summary = self.model.setup_status.as_ref().map(|s| {
                let flag = |on: bool| if on { "on" } else { "off" };
                let cli_state = if s.cli_path.is_some() {
                    "detected"
                } else {
                    "not found"
                };
                let gui_state = if s.gui_path.is_some() {
                    "detected"
                } else {
                    "not found"
                };
                let mut tip_lines = Vec::new();
                if s.platform == "macos"
                    && !s.details.iter().any(|d| d.contains("System Settings"))
                {
                    tip_lines.push(
                        "macOS tip: Enable Quick Actions in System Settings → Privacy & Security → Extensions → Finder."
                            .to_string(),
                    );
                } else if s.platform == "windows"
                    && !s
                        .details
                        .iter()
                        .any(|d| d.contains("Default Apps") || d.contains("Show more options"))
                {
                    tip_lines.push(
                        "Windows 11 tip: Check \"Show more options\" (Shift+F10) or Settings → Default Apps."
                            .to_string(),
                    );
                }
                for detail in s.details.iter().take(6) {
                    tip_lines.push(detail.clone());
                }
                if s.details.len() > 6 {
                    tip_lines.push(format!("… and {} more", s.details.len() - 6));
                }
                (
                    format!(
                        "Platform: {} · CLI: {cli_state} · GUI: {gui_state}",
                        s.platform
                    ),
                    format!(
                        "Active: menu={} · assoc={} · PATH={} · desktop={}",
                        flag(s.context_menu),
                        flag(s.file_associations),
                        flag(s.in_path),
                        flag(s.desktop_entry),
                    ),
                    tip_lines,
                )
            });

            let setup_toggle_row = |id: &'static str,
                                    title: &'static str,
                                    description: &'static str,
                                    enabled: bool,
                                    on_toggle: Box<dyn Fn(&mut ZiprWorkbench)>| {
                div()
                    .id(id)
                    .flex()
                    .items_center()
                    .gap_3()
                    .px_3()
                    .py_2()
                    .rounded(px(6.0))
                    .bg(ZiprPalette::panel_bg())
                    .border_1()
                    .border_color(if enabled {
                        ZiprPalette::accent_amber()
                    } else {
                        ZiprPalette::border_subtle()
                    })
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        on_toggle(this);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_xs()
                            .text_color(if enabled {
                                ZiprPalette::accent_amber()
                            } else {
                                ZiprPalette::text_muted()
                            })
                            .child(if enabled { "[✓]" } else { "[ ]" }),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(ZiprPalette::text_primary())
                                    .child(title),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(ZiprPalette::text_muted())
                                    .child(description),
                            ),
                    )
            };

            let toggle_context = setup_toggle_row(
                "setup-toggle-context-menu",
                "Right-click context menu",
                "Explorer / Finder Quick Actions / Dolphin, Nemo, Nautilus, Caja",
                opt_context,
                Box::new(|this| {
                    this.model.setup_options.context_menu = !this.model.setup_options.context_menu;
                }),
            );
            let toggle_assoc = setup_toggle_row(
                "setup-toggle-file-assoc",
                "Open archive files with zipR",
                ".zipr, .zip, .7z, .rar, .tar.*, and supported disk images",
                opt_assoc,
                Box::new(|this| {
                    this.model.setup_options.file_associations =
                        !this.model.setup_options.file_associations;
                }),
            );
            let toggle_path = setup_toggle_row(
                "setup-toggle-path",
                "Add zipr CLI to PATH",
                "Run zipr from your terminal using per-user PATH configuration",
                opt_path,
                Box::new(|this| {
                    this.model.setup_options.add_to_path = !this.model.setup_options.add_to_path;
                }),
            );
            let toggle_desktop = setup_toggle_row(
                "setup-toggle-desktop",
                "Desktop entry & MIME icon",
                "Linux application launcher and icon (auto-skipped where N/A)",
                opt_desktop,
                Box::new(|this| {
                    this.model.setup_options.desktop_entry =
                        !this.model.setup_options.desktop_entry;
                }),
            );

            let mut setup_modal = div()
                .flex()
                .flex_col()
                .gap_3()
                .p_4()
                .w(px(560.0))
                .rounded(px(8.0))
                .bg(ZiprPalette::elevated_bg())
                .border_1()
                .border_color(ZiprPalette::border_subtle())
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .pb_2()
                        .border_b_1()
                        .border_color(ZiprPalette::border_subtle())
                        .child(
                            div()
                                .text_sm()
                                .text_color(ZiprPalette::accent_amber())
                                .child("Set up zipR on your system"),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(ZiprPalette::text_muted())
                                .child(
                                    "Per-user integration — no admin or sudo required (Esc to dismiss)",
                                ),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(toggle_context)
                        .child(toggle_assoc)
                        .child(toggle_path)
                        .child(toggle_desktop),
                );

            let mut note_lines = Vec::new();
            if let Some((platform_line, flags_line, tip_lines)) = status_summary {
                note_lines = tip_lines;
                setup_modal = setup_modal.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .px_3()
                        .py_2()
                        .rounded(px(6.0))
                        .bg(ZiprPalette::panel_bg())
                        .border_1()
                        .border_color(ZiprPalette::border_subtle())
                        .overflow_hidden()
                        .child(
                            div()
                                .text_xs()
                                .text_color(ZiprPalette::text_primary())
                                .child(platform_line),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(ZiprPalette::text_muted())
                                .child(flags_line),
                        ),
                );
            }

            if feedback.is_some() || !note_lines.is_empty() {
                let mut tips_box = div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .px_3()
                    .py_2()
                    .rounded(px(6.0))
                    .bg(ZiprPalette::canvas_bg())
                    .border_1()
                    .border_color(ZiprPalette::border_subtle())
                    .overflow_hidden();
                if let Some(msg) = feedback {
                    let is_clean_success = (msg.starts_with("Integration applied")
                        || msg.starts_with("Integration removed"))
                        && !msg.contains("[warn]");
                    tips_box = tips_box.child(
                        div()
                            .text_xs()
                            .text_color(if is_clean_success {
                                ZiprPalette::success_green()
                            } else {
                                ZiprPalette::accent_amber()
                            })
                            .child(msg),
                    );
                }
                for line in note_lines {
                    tips_box = tips_box.child(
                        div()
                            .text_xs()
                            .text_color(ZiprPalette::text_muted())
                            .child(line),
                    );
                }
                setup_modal = setup_modal.child(tips_box);
            }

            let mut left_actions = div().flex().items_center().gap_2();
            if has_active {
                left_actions = left_actions.child(if setup_busy {
                    div()
                        .id("setup-remove-busy")
                        .px_2()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(ZiprPalette::panel_bg())
                        .border_1()
                        .border_color(ZiprPalette::border_subtle())
                        .text_xs()
                        .text_color(ZiprPalette::text_muted())
                        .child("Remove integration")
                } else {
                    div()
                        .id("setup-remove")
                        .px_2()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(ZiprPalette::panel_bg())
                        .border_1()
                        .border_color(ZiprPalette::border_subtle())
                        .text_xs()
                        .text_color(ZiprPalette::accent_amber())
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.remove_integration_async(cx)))
                        .child("Remove integration")
                });
            }

            let right_actions = div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    div()
                        .id("setup-dismiss")
                        .px_3()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(ZiprPalette::panel_bg())
                        .border_1()
                        .border_color(ZiprPalette::border_subtle())
                        .text_xs()
                        .text_color(ZiprPalette::text_muted())
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.dismiss_integration_prompt(cx)))
                        .child(if setup_prompted { "Close" } else { "Not now" }),
                )
                .child(if setup_busy {
                    div()
                        .id("setup-apply-busy")
                        .px_3()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(ZiprPalette::panel_bg())
                        .border_1()
                        .border_color(ZiprPalette::border_subtle())
                        .text_xs()
                        .text_color(ZiprPalette::text_muted())
                        .child("Applying…")
                } else {
                    div()
                        .id("setup-apply")
                        .px_3()
                        .py_1()
                        .rounded(px(5.0))
                        .bg(ZiprPalette::accent_amber())
                        .text_xs()
                        .text_color(ZiprPalette::canvas_bg())
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.apply_integration_async(cx)))
                        .child("Enable selected")
                });

            setup_modal = setup_modal.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(left_actions)
                    .child(right_actions),
            );

            root = root.child(
                div()
                    .absolute()
                    .top(px(64.0))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(setup_modal),
            );
        }

        if self.model.password_modal_open {
            let masked = if self.model.password_draft.is_empty() {
                "Type password and press Enter (empty clears)".to_string()
            } else {
                "•".repeat(self.model.password_draft.chars().count())
            };
            let pw_modal = div()
                .flex()
                .flex_col()
                .gap_2()
                .p_4()
                .w(px(380.0))
                .rounded(px(8.0))
                .bg(ZiprPalette::elevated_bg())
                .border_1()
                .border_color(ZiprPalette::border_subtle())
                .child(
                    div()
                        .text_xs()
                        .text_color(ZiprPalette::accent_amber())
                        .child("Archive Password (Esc to cancel)"),
                )
                .child(
                    div()
                        .px_2()
                        .py_1p5()
                        .rounded(px(4.0))
                        .bg(ZiprPalette::canvas_bg())
                        .border_1()
                        .border_color(ZiprPalette::accent_amber())
                        .text_xs()
                        .text_color(if self.model.password_draft.is_empty() {
                            ZiprPalette::text_muted()
                        } else {
                            ZiprPalette::text_primary()
                        })
                        .child(masked),
                )
                .child(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            div()
                                .id("pw-clear")
                                .px_2()
                                .py_1()
                                .rounded(px(4.0))
                                .bg(ZiprPalette::panel_bg())
                                .border_1()
                                .border_color(ZiprPalette::border_subtle())
                                .text_xs()
                                .text_color(ZiprPalette::text_muted())
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.clear_password_async(cx);
                                }))
                                .child("Clear"),
                        )
                        .child(
                            div()
                                .id("pw-apply")
                                .px_3()
                                .py_1()
                                .rounded(px(4.0))
                                .bg(ZiprPalette::accent_amber())
                                .text_xs()
                                .text_color(ZiprPalette::canvas_bg())
                                .cursor_pointer()
                                .on_click(cx.listener(|this, _, _, cx| {
                                    this.apply_password_async(cx);
                                }))
                                .child("Apply"),
                        ),
                );

            root = root.child(
                div()
                    .absolute()
                    .top(px(96.0))
                    .left_0()
                    .right_0()
                    .flex()
                    .justify_center()
                    .child(pw_modal),
            );
        }

        root
    }
}
