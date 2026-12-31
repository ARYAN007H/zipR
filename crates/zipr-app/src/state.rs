use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroize;
use zipr_codecs::CodecBenchRow;
use zipr_core::{
    ArchiveContainer, ArchiveSource, ConflictPolicy, FormatId, IntegrationConfig,
    IntegrationOptions, IntegrationReport, IntegrationStatus, PreviewKind, VfsEntry,
    VfsMountStack, ZIPR_VERSION,
};
use zipr_formats::ZiprRegistry;

use crate::preview_pane::CachedHighlights;

/// Maximum nested archive size allowed for in-memory GUI dive inspection (128 MiB).
pub const MAX_NESTED_ARCHIVE_DIVE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    Packed,
    Codec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractSelection {
    /// No entries are selected; extract the entire archive.
    All,
    /// Extract only these concrete container entry IDs.
    Entries(Vec<u64>),
    /// Selection contains no extractable concrete container entries.
    Empty,
}

fn archive_stem(name: &str) -> &str {
    const COMPOUND_EXTS: &[&str] = &[
        ".tar.gz",
        ".tar.xz",
        ".tar.zst",
        ".tar.bz2",
        ".tar.lz4",
        ".tar.lzma",
        ".tar.br",
    ];
    let lower = name.to_ascii_lowercase();
    if let Some(ext) = COMPOUND_EXTS.iter().find(|ext| lower.ends_with(**ext)) {
        let stem = &name[..name.len() - ext.len()];
        if !stem.is_empty() {
            return stem;
        }
    }
    let stem = Path::new(name)
        .file_stem()
        .and_then(|st| st.to_str())
        .unwrap_or("");
    if stem.is_empty() { "extracted" } else { stem }
}

fn sanitize_extract_folder_name(raw: &str) -> String {
    let leaf = raw
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .next_back()
        .unwrap_or("");
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return "nested_extracted".to_string();
    }
    let mut sanitized_leaf: String = leaf
        .chars()
        .map(|c| {
            if c == '\0'
                || c < '\x20'
                || c == '\x7F'
                || ('\u{202A}'..='\u{202E}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
                || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                '_'
            } else {
                c
            }
        })
        .collect();
    while sanitized_leaf.ends_with([' ', '.']) {
        sanitized_leaf.pop();
    }
    if sanitized_leaf.is_empty() || sanitized_leaf == "." || sanitized_leaf == ".." {
        return "nested_extracted".to_string();
    }
    let mut cleaned = archive_stem(&sanitized_leaf).to_string();
    while cleaned.ends_with([' ', '.']) {
        cleaned.pop();
    }
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return "nested_extracted".to_string();
    }
    if zipr_core::is_windows_reserved_segment(&cleaned) {
        cleaned.push_str("_extracted");
    }
    cleaned
}

fn synthesize_virtual_dirs(entries: &[VfsEntry]) -> Vec<VfsEntry> {
    let explicit_dirs: HashSet<String> = entries
        .iter()
        .filter(|e| e.is_dir)
        .map(|e| e.path.trim_end_matches('/').to_string())
        .collect();

    let mut stats: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for e in entries {
        let mut cur = e.parent.trim_end_matches('/');
        while !cur.is_empty() {
            if !explicit_dirs.contains(cur) {
                let slot = stats.entry(cur.to_string()).or_insert((0, 0));
                if !e.is_dir {
                    slot.0 = slot.0.saturating_add(e.size);
                    slot.1 = slot.1.saturating_add(e.packed_size);
                }
            }
            match cur.rfind('/') {
                Some(pos) => cur = &cur[..pos],
                None => break,
            }
        }
    }

    stats
        .into_iter()
        .enumerate()
        .map(|(idx, (path, (size, packed)))| {
            let mut v = VfsEntry::from_raw_path(u64::MAX - idx as u64, &path, true);
            v.size = size;
            v.packed_size = packed;
            v
        })
        .collect()
}

pub struct WorkbenchModel {
    pub registry: ZiprRegistry,
    pub mount_stack: Option<VfsMountStack>,
    pub virtual_dirs: Vec<VfsEntry>,
    pub current_dir: String,
    pub search_query: String,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub filtered_entries: Vec<VfsEntry>,
    pub selected_entry_id: Option<u64>,
    pub selected_ids: HashSet<u64>,
    pub preview: Option<PreviewKind>,
    pub cached_highlights: Option<CachedHighlights>,
    pub mount_generation: u64,
    pub preview_generation: u64,
    pub password: Option<String>,
    pub password_modal_open: bool,
    pub password_draft: String,
    pub status_banner: String,
    pub command_palette_open: bool,
    pub search_focused: bool,
    pub is_busy: bool,
    pub is_cancellable: bool,
    pub is_mounting: bool,
    pub cancel_flag: Arc<AtomicBool>,
    pub conflict_policy: ConflictPolicy,
    pub source_path: Option<PathBuf>,
    pub benchmark_rows: Vec<CodecBenchRow>,
    pub setup_modal_open: bool,
    pub setup_options: IntegrationOptions,
    pub setup_status: Option<IntegrationStatus>,
    pub setup_prompted: bool,
    pub setup_feedback: Option<String>,
}

impl Default for WorkbenchModel {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkbenchModel {
    pub fn new() -> Self {
        Self {
            registry: ZiprRegistry::default(),
            mount_stack: None,
            virtual_dirs: Vec::new(),
            current_dir: String::new(),
            search_query: String::new(),
            sort_col: SortColumn::Name,
            sort_asc: true,
            filtered_entries: Vec::new(),
            selected_entry_id: None,
            selected_ids: HashSet::new(),
            preview: None,
            cached_highlights: None,
            mount_generation: 0,
            preview_generation: 0,
            password: None,
            password_modal_open: false,
            password_draft: String::new(),
            status_banner: "Ready — drop or open any archive, disk image, or installer".into(),
            command_palette_open: false,
            search_focused: false,
            is_busy: false,
            is_cancellable: false,
            is_mounting: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            conflict_policy: ConflictPolicy::Skip,
            source_path: None,
            benchmark_rows: Vec::new(),
            setup_modal_open: false,
            setup_options: IntegrationOptions::default(),
            setup_status: None,
            setup_prompted: false,
            setup_feedback: None,
        }
    }

    /// Loads persisted integration preferences and live OS status into the model.
    /// Kept out of `WorkbenchModel::new()` so headless tests never touch user config or registry.
    pub fn init_integration_state(&mut self) {
        let cfg = IntegrationConfig::load();
        let status = zipr_core::integration_status();
        self.apply_loaded_integration_state(cfg, status);
    }

    /// Applies a loaded `IntegrationConfig` and live `IntegrationStatus` snapshot without I/O.
    pub fn apply_loaded_integration_state(
        &mut self,
        cfg: IntegrationConfig,
        status: IntegrationStatus,
    ) {
        self.setup_prompted = cfg.prompted;
        if !cfg.prompted {
            self.setup_options = IntegrationOptions::default();
            self.setup_modal_open = true;
        } else {
            self.setup_options = IntegrationOptions {
                context_menu: cfg.context_menu,
                file_associations: cfg.file_associations,
                add_to_path: cfg.add_to_path,
                desktop_entry: cfg.desktop_entry,
            };
        }
        self.setup_status = Some(status);
    }

    /// Builds a persisted `IntegrationConfig` snapshot for the current crate version.
    pub fn integration_config(prompted: bool, opts: &IntegrationOptions) -> IntegrationConfig {
        IntegrationConfig {
            prompted,
            version: ZIPR_VERSION.to_string(),
            context_menu: opts.context_menu,
            file_associations: opts.file_associations,
            add_to_path: opts.add_to_path,
            desktop_entry: opts.desktop_entry,
        }
    }

    /// Returns whether any detected OS integration flag is currently active.
    pub fn has_active_integration(&self) -> bool {
        self.setup_status.as_ref().is_some_and(|s| {
            s.context_menu || s.file_associations || s.desktop_entry || s.in_path
        })
    }

    fn format_integration_feedback(
        verb: &str,
        report: &IntegrationReport,
        save_err: Option<&str>,
    ) -> (String, String) {
        let action_count = report.actions.len();
        let warning_count = report.warnings.len() + usize::from(save_err.is_some());
        let noun = if action_count == 1 { "step" } else { "steps" };
        let summary = if warning_count == 0 {
            format!("{verb} ({action_count} {noun})")
        } else {
            let warn_noun = if warning_count == 1 {
                "warning"
            } else {
                "warnings"
            };
            format!("{verb} ({action_count} {noun}, {warning_count} {warn_noun})")
        };

        let mut lines = vec![summary.clone()];
        for action in report.actions.iter().take(6) {
            lines.push(format!("[ok] {action}"));
        }
        if action_count > 6 {
            lines.push(format!("[ok] … and {} more", action_count - 6));
        }
        for warning in &report.warnings {
            lines.push(format!("[warn] {warning}"));
        }
        if let Some(err) = save_err {
            lines.push(format!("[warn] Failed to save config: {err}"));
        }
        (summary, lines.join("\n"))
    }

    /// Updates model state from the result of a background `apply_integration` call.
    pub fn apply_integration_outcome(
        &mut self,
        result: std::result::Result<(IntegrationReport, Option<String>), String>,
    ) {
        match result {
            Ok((report, save_err)) => {
                self.setup_status = Some(report.status.clone());
                if save_err.is_none() {
                    self.setup_prompted = true;
                }
                let (banner, feedback) = Self::format_integration_feedback(
                    "Integration applied",
                    &report,
                    save_err.as_deref(),
                );
                self.status_banner = banner;
                self.setup_feedback = Some(feedback);
            }
            Err(err) => {
                let msg = format!("Integration failed: {err}");
                self.status_banner = msg.clone();
                self.setup_feedback = Some(msg);
            }
        }
    }

    /// Updates model state from the result of a background `remove_integration` call.
    pub fn remove_integration_outcome(
        &mut self,
        result: std::result::Result<(IntegrationReport, Option<String>), String>,
    ) {
        match result {
            Ok((report, save_err)) => {
                self.setup_status = Some(report.status.clone());
                self.setup_options = IntegrationOptions {
                    context_menu: false,
                    file_associations: false,
                    add_to_path: false,
                    desktop_entry: false,
                };
                if save_err.is_none() {
                    self.setup_prompted = true;
                }
                let (banner, feedback) = Self::format_integration_feedback(
                    "Integration removed",
                    &report,
                    save_err.as_deref(),
                );
                self.status_banner = banner;
                self.setup_feedback = Some(feedback);
            }
            Err(err) => {
                let msg = format!("Removal failed: {err}");
                self.status_banner = msg.clone();
                self.setup_feedback = Some(msg);
            }
        }
    }

    fn rebuild_virtual_dirs(&mut self) {
        self.virtual_dirs = self
            .mount_stack
            .as_ref()
            .map(|s| synthesize_virtual_dirs(s.current().entries()))
            .unwrap_or_default();
    }

    fn clear_preview_state(&mut self) {
        self.selected_entry_id = None;
        self.preview = None;
        self.cached_highlights = None;
        self.preview_generation = self.preview_generation.wrapping_add(1);
    }

    pub fn mount_loaded_root_no_preview(&mut self, container: Arc<dyn ArchiveContainer>) {
        self.mount_stack = Some(VfsMountStack::new(container));
        self.mount_generation = self.mount_generation.wrapping_add(1);
        self.current_dir.clear();
        self.search_query.clear();
        self.search_focused = false;
        self.selected_ids.clear();
        self.clear_preview_state();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
    }

    pub fn open_source_no_preview(&mut self, source: ArchiveSource) -> zipr_core::Result<()> {
        let container = self.registry.open_source(source, self.password.as_deref())?;
        self.mount_loaded_root_no_preview(container);
        Ok(())
    }

    #[cfg(test)]
    pub fn open_source(&mut self, source: ArchiveSource) -> zipr_core::Result<()> {
        self.open_source_no_preview(source)?;
        self.select_first_visible();
        Ok(())
    }

    pub fn enter_directory_no_preview(&mut self, dir_path: &str) {
        self.mount_generation = self.mount_generation.wrapping_add(1);
        self.current_dir = dir_path.trim_end_matches('/').to_string();
        self.search_query.clear();
        self.search_focused = false;
        self.selected_ids.clear();
        self.clear_preview_state();
        self.refresh_rows();
    }

    #[cfg(test)]
    pub fn dive_into_entry(&mut self, entry: &VfsEntry) -> zipr_core::Result<()> {
        if entry.is_dir {
            self.enter_directory_no_preview(&entry.path);
            self.select_first_visible();
            return Ok(());
        }
        if entry.size > MAX_NESTED_ARCHIVE_DIVE_BYTES {
            let msg = format!(
                "Nested archive '{}' ({}) exceeds {} MiB in-memory dive limit; extract it to disk to open",
                entry.name,
                zipr_core::human_size(entry.size),
                MAX_NESTED_ARCHIVE_DIVE_BYTES / (1024 * 1024)
            );
            self.status_banner = msg.clone();
            return Err(zipr_core::ZiprError::CorruptHeader(msg));
        }
        let Some(stack) = &self.mount_stack else {
            return Ok(());
        };
        let bytes = stack.current().read_entry_bytes(
            entry.id,
            self.password.as_deref(),
            Some(MAX_NESTED_ARCHIVE_DIVE_BYTES as usize),
        )?;
        let child = self.registry.open_source(
            ArchiveSource::from_bytes(entry.name.clone(), bytes),
            self.password.as_deref(),
        )?;
        self.mount_loaded_child(child);
        Ok(())
    }

    pub fn pop_breadcrumb_no_preview(&mut self, depth: usize) {
        if let Some(stack) = &mut self.mount_stack {
            stack.pop_to(depth);
            self.mount_generation = self.mount_generation.wrapping_add(1);
            self.current_dir.clear();
            self.search_query.clear();
            self.search_focused = false;
            self.selected_ids.clear();
            self.clear_preview_state();
            self.rebuild_virtual_dirs();
            self.refresh_rows();
        }
    }

    #[cfg(test)]
    pub fn pop_breadcrumb(&mut self, depth: usize) {
        if self.mount_stack.is_some() {
            self.pop_breadcrumb_no_preview(depth);
            self.select_first_visible();
        }
    }

    pub fn refresh_rows(&mut self) {
        let Some(stack) = &self.mount_stack else {
            self.filtered_entries.clear();
            return;
        };
        let entries = stack.current().entries();
        let q = self.search_query.trim().to_ascii_lowercase();
        let cur = self.current_dir.trim_end_matches('/');
        let mut items: Vec<VfsEntry> = entries
            .iter()
            .chain(self.virtual_dirs.iter())
            .filter(|e| {
                if !q.is_empty() {
                    return e.path.to_ascii_lowercase().contains(&q);
                }
                e.parent.trim_end_matches('/') == cur
            })
            .cloned()
            .collect();

        let asc = self.sort_asc;
        let col = self.sort_col;
        items.sort_by(|ea, eb| {
            let dir_ord = eb.is_dir.cmp(&ea.is_dir);
            if dir_ord != std::cmp::Ordering::Equal {
                return dir_ord;
            }
            let ord = match col {
                SortColumn::Name => ea.name.to_ascii_lowercase().cmp(&eb.name.to_ascii_lowercase()),
                SortColumn::Size => ea.size.cmp(&eb.size),
                SortColumn::Packed => ea.packed_size.cmp(&eb.packed_size),
                SortColumn::Codec => ea.codec.label().cmp(eb.codec.label()),
            };
            if asc { ord } else { ord.reverse() }
        });

        self.filtered_entries = items;
    }

    #[cfg(test)]
    pub fn select_first_visible(&mut self) {
        if let Some(e) = self.filtered_entries.first().cloned() {
            self.select_entry(e.id);
        } else {
            self.clear_preview_state();
        }
    }

    #[cfg(test)]
    pub fn select_entry(&mut self, entry_id: u64) {
        self.selected_entry_id = Some(entry_id);
        self.cached_highlights = None;
        self.preview_generation = self.preview_generation.wrapping_add(1);
        let Some(stack) = &self.mount_stack else {
            self.preview = None;
            return;
        };
        let container = stack.current().clone();
        let entry = container
            .entries()
            .iter()
            .chain(self.virtual_dirs.iter())
            .find(|e| e.id == entry_id)
            .cloned();
        let Some(entry) = entry else {
            self.preview = None;
            return;
        };
        if entry.is_dir {
            self.preview = Some(PreviewKind::Directory { path: entry.path });
            return;
        }
        const MAX_PREVIEW: usize = 256 * 1024;
        match container.read_entry_bytes(entry.id, self.password.as_deref(), Some(MAX_PREVIEW)) {
            Ok(bytes) => {
                self.preview = Some(zipr_core::classify_preview(
                    &entry.name,
                    entry.size,
                    &bytes,
                    MAX_PREVIEW,
                ));
            }
            Err(zipr_core::ZiprError::PasswordRequired | zipr_core::ZiprError::InvalidPassword) => {
                self.preview = Some(PreviewKind::Encrypted);
            }
            Err(e) => {
                self.status_banner = format!("Preview error: {e}");
                self.preview = None;
            }
        }
    }

    pub fn toggle_select_id(&mut self, entry_id: u64) {
        if !self.selected_ids.insert(entry_id) {
            self.selected_ids.remove(&entry_id);
        }
    }

    #[cfg(test)]
    pub fn toggle_select_entry(&mut self, entry_id: u64) {
        self.toggle_select_id(entry_id);
        self.select_entry(entry_id);
    }

    pub fn select_all_visible(&mut self) {
        self.selected_ids = self.filtered_entries.iter().map(|e| e.id).collect();
        if let Some(first) = self.filtered_entries.first() {
            self.selected_entry_id = Some(first.id);
        }
        self.status_banner = format!("Selected {} entries", self.selected_ids.len());
    }

    pub fn clear_selection(&mut self) {
        self.selected_ids.clear();
    }

    /// Resolves `selected_ids` into concrete container entry IDs for extraction.
    ///
    /// Synthesized virtual directories are expanded to their descendant concrete entries, and
    /// selecting only unmatched/phantom entries yields `ExtractSelection::Empty` instead of
    /// falling back to extracting the whole archive.
    pub fn selected_extract_ids(&self) -> ExtractSelection {
        if self.selected_ids.is_empty() {
            return ExtractSelection::All;
        }
        let Some(stack) = &self.mount_stack else {
            return ExtractSelection::Empty;
        };
        let entries = stack.current().entries();
        let virtual_prefixes: Vec<String> = self
            .virtual_dirs
            .iter()
            .filter(|v| self.selected_ids.contains(&v.id))
            .filter_map(|v| {
                let p = v.path.trim_end_matches('/');
                (!p.is_empty()).then(|| format!("{p}/"))
            })
            .collect();

        let mut ids = BTreeSet::new();
        for e in entries {
            if self.selected_ids.contains(&e.id)
                || virtual_prefixes
                    .iter()
                    .any(|prefix| e.path.starts_with(prefix.as_str()))
            {
                ids.insert(e.id);
            }
        }
        if ids.is_empty() {
            ExtractSelection::Empty
        } else {
            ExtractSelection::Entries(ids.into_iter().collect())
        }
    }

    /// Allocates a fresh cooperative cancellation token for a new background extraction job.
    pub fn begin_cancel_token(&mut self) -> Arc<AtomicBool> {
        let token = Arc::new(AtomicBool::new(false));
        self.cancel_flag = token.clone();
        token
    }

    /// Signals any active cancellable background job to stop cleanly at its next checkpoint.
    pub fn request_cancel(&mut self) {
        if self.is_busy && !self.is_cancellable {
            return;
        }
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.status_banner = "Cancellation requested…".into();
    }

    /// Moves and zeroizes `password_draft` into `password`, returning whether a non-empty password is active.
    pub fn set_password_from_draft(&mut self) -> bool {
        let mut next = std::mem::take(&mut self.password_draft);
        self.password_draft.zeroize();
        if let Some(mut old) = self.password.take() {
            old.zeroize();
        }
        if next.is_empty() {
            next.zeroize();
            self.password = None;
        } else {
            self.password = Some(next);
        }
        self.password_modal_open = false;
        self.cached_highlights = None;
        self.preview_generation = self.preview_generation.wrapping_add(1);
        self.status_banner = if self.password.is_some() {
            "Password set for current session".into()
        } else {
            "Password cleared".into()
        };
        self.password.is_some()
    }

    /// Zeroizes and clears `password_draft` and `password`, closing the modal.
    pub fn clear_password_state(&mut self) {
        self.password_draft.zeroize();
        if let Some(mut old) = self.password.take() {
            old.zeroize();
        }
        self.password_modal_open = false;
        self.cached_highlights = None;
        self.preview_generation = self.preview_generation.wrapping_add(1);
        self.status_banner = "Password cleared".into();
    }

    /// Applies the password from `password_draft` (zeroizing and clearing the draft), remounting
    /// `source_path` when locked at startup or refreshing the active preview.
    #[cfg(test)]
    pub fn apply_password_draft(&mut self) {
        let has_password = self.set_password_from_draft();
        if self.mount_stack.is_none() {
            if has_password
                && let Some(path) = self.source_path.clone()
            {
                match ArchiveSource::open_file(&path).and_then(|src| self.open_source(src)) {
                    Ok(()) => {
                        self.status_banner = format!("Mounted {}", path.display());
                    }
                    Err(zipr_core::ZiprError::PasswordRequired) => {
                        self.password_modal_open = true;
                        self.status_banner =
                            format!("Password required to unlock {}", path.display());
                    }
                    Err(zipr_core::ZiprError::InvalidPassword) => {
                        self.password_modal_open = true;
                        self.status_banner = format!("Invalid password for {}", path.display());
                    }
                    Err(e) => {
                        self.status_banner = format!("Failed to mount {}: {e}", path.display());
                    }
                }
            }
            return;
        }
        if let Some(id) = self.selected_entry_id {
            self.select_entry(id);
        }
    }

    #[cfg(test)]
    pub fn clear_password(&mut self) {
        self.clear_password_state();
        if let Some(id) = self.selected_entry_id {
            self.select_entry(id);
        }
    }

    pub fn cycle_conflict_policy(&mut self) {
        self.conflict_policy = match self.conflict_policy {
            ConflictPolicy::Skip => ConflictPolicy::Overwrite,
            ConflictPolicy::Overwrite => ConflictPolicy::Rename,
            ConflictPolicy::Rename => ConflictPolicy::Skip,
        };
        self.status_banner = format!("Conflict policy: {}", self.conflict_policy_label());
    }

    pub fn conflict_policy_label(&self) -> &'static str {
        match self.conflict_policy {
            ConflictPolicy::Skip => "Skip",
            ConflictPolicy::Overwrite => "Overwrite",
            ConflictPolicy::Rename => "Rename",
        }
    }

    /// Computes a safe default extraction folder adjacent to the mounted archive
    /// (`<parent>/<stem>`), appending `_extracted` on collision with `source_path` and deriving
    /// a sanitized single-component name from the active container on nested mounts.
    pub fn default_extract_dir(&self) -> PathBuf {
        let parent = self
            .source_path
            .as_ref()
            .and_then(|src| src.parent().filter(|p| !p.as_os_str().is_empty()))
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if self.source_path.is_some() {
                    PathBuf::from(".")
                } else {
                    std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir())
                }
            });

        let nested_name = self.mount_stack.as_ref().and_then(|stack| {
            let crumbs = stack.breadcrumbs();
            (crumbs.len() > 1)
                .then(|| crumbs.last().map(|(_, name, _)| name.clone()))
                .flatten()
        });

        if let Some(name) = nested_name {
            let folder = sanitize_extract_folder_name(&name);
            let candidate = parent.join(&folder);
            let collides = self.source_path.as_ref().is_some_and(|src| {
                candidate == *src || src.file_name() == Some(OsStr::new(&folder))
            });
            return if collides {
                parent.join(format!("{folder}_extracted"))
            } else {
                candidate
            };
        }

        if let Some(ref src) = self.source_path {
            let name = src
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive");
            let stem = archive_stem(name);
            let candidate = parent.join(stem);
            if candidate == *src || src.file_name() == Some(OsStr::new(stem)) {
                return parent.join(format!("{stem}_extracted"));
            }
            return candidate;
        }

        parent.join("zipr_extracted")
    }

    pub fn mount_loaded_child_no_preview(&mut self, child: Arc<dyn ArchiveContainer>) {
        if let Some(stack) = &mut self.mount_stack {
            stack.push(child);
        }
        self.mount_generation = self.mount_generation.wrapping_add(1);
        self.current_dir.clear();
        self.search_query.clear();
        self.search_focused = false;
        self.selected_ids.clear();
        self.clear_preview_state();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
    }

    #[cfg(test)]
    pub fn mount_loaded_child(&mut self, child: Arc<dyn ArchiveContainer>) {
        self.mount_loaded_child_no_preview(child);
        self.select_first_visible();
    }

    pub fn visible_entries(&self) -> Vec<VfsEntry> {
        self.filtered_entries.clone()
    }

    pub fn breadcrumbs(&self) -> Vec<(usize, String, FormatId)> {
        self.mount_stack
            .as_ref()
            .map(|s| s.breadcrumbs())
            .unwrap_or_default()
    }

    pub fn active_container(&self) -> Option<Arc<dyn ArchiveContainer>> {
        self.mount_stack.as_ref().map(|s| s.current().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zipr_format::{ZiprInputFile, ZiprPackOptions, encode_zipr_bytes};

    #[test]
    fn workbench_model_opens_filters_and_previews() {
        let bytes = encode_zipr_bytes(
            &[
                ZiprInputFile {
                    vfs_path: "src/main.rs".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: b"fn main() { println!(\"zipR\"); }".to_vec(),
                },
                ZiprInputFile {
                    vfs_path: "README.md".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: b"# zipR\nFast archive workbench.".to_vec(),
                },
            ],
            &ZiprPackOptions::default(),
        )
        .unwrap();

        let mut model = WorkbenchModel::new();
        model
            .open_source(ArchiveSource::from_bytes("demo.zipr", bytes))
            .unwrap();
        let root_items = model.visible_entries();
        assert_eq!(root_items.len(), 2); // synthesized src/ dir + README.md
        let src_dir = root_items.iter().find(|e| e.name == "src" && e.is_dir).unwrap().clone();
        model.dive_into_entry(&src_dir).unwrap();
        assert_eq!(model.visible_entries().len(), 1);
        assert_eq!(model.visible_entries()[0].name, "main.rs");

        model.search_query = "main.rs".into();
        model.refresh_rows();
        assert_eq!(model.visible_entries().len(), 1);
        model.select_first_visible();
        assert!(matches!(model.preview, Some(PreviewKind::Code { .. })));
    }

    #[test]
    fn conflict_policy_cycles_and_default_extract_dir_avoids_temp_hardcode() {
        let mut model = WorkbenchModel::new();
        assert_eq!(model.conflict_policy, ConflictPolicy::Skip);
        model.cycle_conflict_policy();
        assert_eq!(model.conflict_policy, ConflictPolicy::Overwrite);
        model.cycle_conflict_policy();
        assert_eq!(model.conflict_policy, ConflictPolicy::Rename);
        model.cycle_conflict_policy();
        assert_eq!(model.conflict_policy, ConflictPolicy::Skip);

        model.source_path = Some(PathBuf::from("/tmp/samples/release.tar.gz"));
        assert_eq!(
            model.default_extract_dir(),
            PathBuf::from("/tmp/samples/release")
        );
        model.source_path = Some(PathBuf::from("/tmp/samples/photos.zip"));
        assert_eq!(
            model.default_extract_dir(),
            PathBuf::from("/tmp/samples/photos")
        );
        model.source_path = Some(PathBuf::from("/tmp/backup"));
        assert_eq!(
            model.default_extract_dir(),
            PathBuf::from("/tmp/backup_extracted")
        );
        model.source_path = Some(PathBuf::from("backup"));
        assert_eq!(
            model.default_extract_dir(),
            PathBuf::from("./backup_extracted")
        );

        let outer_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "placeholder.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: b"outer".to_vec(),
            }],
            &ZiprPackOptions::default(),
        )
        .unwrap();
        let inner_bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "inner.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: b"inner".to_vec(),
            }],
            &ZiprPackOptions::default(),
        )
        .unwrap();
        let registry = ZiprRegistry::default();
        for (nested_name, expected) in [
            ("inner.tar.gz", "/tmp/samples/inner"),
            ("../../evil/payload.zip", "/tmp/samples/payload"),
            ("..\\..\\win.zip", "/tmp/samples/win"),
            ("..", "/tmp/samples/nested_extracted"),
            ("CON.zip", "/tmp/samples/CON_extracted"),
            ("bad:name\0.zip", "/tmp/samples/bad_name_"),
        ] {
            let mut nested_model = WorkbenchModel::new();
            nested_model.source_path = Some(PathBuf::from("/tmp/samples/outer.zip"));
            nested_model
                .open_source(ArchiveSource::from_bytes("outer.zip", outer_bytes.clone()))
                .unwrap();
            let child = registry
                .open_source(
                    ArchiveSource::from_bytes(nested_name, inner_bytes.clone()),
                    None,
                )
                .unwrap();
            nested_model.mount_loaded_child(child);
            assert_eq!(
                nested_model.default_extract_dir(),
                PathBuf::from(expected),
                "nested name {nested_name:?}"
            );
        }

        // Nested archive matching extensionless outer source_path still avoids collision.
        let mut collide_model = WorkbenchModel::new();
        collide_model.source_path = Some(PathBuf::from("/tmp/backup"));
        collide_model
            .open_source(ArchiveSource::from_bytes("backup", outer_bytes.clone()))
            .unwrap();
        let child = registry
            .open_source(
                ArchiveSource::from_bytes("backup.zip", inner_bytes.clone()),
                None,
            )
            .unwrap();
        collide_model.mount_loaded_child(child);
        assert_eq!(
            collide_model.default_extract_dir(),
            PathBuf::from("/tmp/backup_extracted")
        );

        // Nested archive with no source_path falls back to current_dir.
        let mut mem_model = WorkbenchModel::new();
        mem_model
            .open_source(ArchiveSource::from_bytes("outer.zip", outer_bytes))
            .unwrap();
        let child = registry
            .open_source(ArchiveSource::from_bytes("inner.tar.gz", inner_bytes), None)
            .unwrap();
        mem_model.mount_loaded_child(child);
        assert_eq!(
            mem_model.default_extract_dir(),
            std::env::current_dir()
                .unwrap_or_else(|_| std::env::temp_dir())
                .join("inner")
        );
    }

    #[test]
    fn multiselect_cancel_token_and_password_state_work_cleanly() {
        let bytes = encode_zipr_bytes(
            &[
                ZiprInputFile {
                    vfs_path: "sub/a.txt".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: b"alpha".to_vec(),
                },
                ZiprInputFile {
                    vfs_path: "b.txt".into(),
                    is_dir: false,
                    modified_unix: None,
                    permissions: None,
                    data: b"beta".to_vec(),
                },
            ],
            &ZiprPackOptions::default(),
        )
        .unwrap();

        let mut model = WorkbenchModel::new();
        model
            .open_source(ArchiveSource::from_bytes("ms.zipr", bytes))
            .unwrap();

        let container = model.active_container().unwrap();
        let a_id = container
            .entries()
            .iter()
            .find(|e| e.path == "sub/a.txt")
            .unwrap()
            .id;
        let b_id = container
            .entries()
            .iter()
            .find(|e| e.path == "b.txt")
            .unwrap()
            .id;

        // Nothing selected -> extract whole archive.
        assert_eq!(model.selected_extract_ids(), ExtractSelection::All);

        // Select all at root (`sub` virtual dir + `b.txt`); virtual dir expands to `sub/a.txt`.
        model.select_all_visible();
        assert_eq!(model.selected_ids.len(), 2);
        let mut expected_all = vec![a_id, b_id];
        expected_all.sort_unstable();
        assert_eq!(
            model.selected_extract_ids(),
            ExtractSelection::Entries(expected_all)
        );

        // Deselect `b.txt`: virtual-dir-only selection extracts `sub/a.txt`, never whole archive.
        model.toggle_select_entry(b_id);
        assert_eq!(
            model.selected_extract_ids(),
            ExtractSelection::Entries(vec![a_id])
        );

        // Unmatched/phantom ID selection never falls back to ExtractSelection::All.
        model.clear_selection();
        model.selected_ids.insert(u64::MAX - 99);
        assert_eq!(model.selected_extract_ids(), ExtractSelection::Empty);

        model.clear_selection();
        assert!(model.selected_ids.is_empty());
        assert_eq!(model.selected_extract_ids(), ExtractSelection::All);

        // Directory dive clears stale search query and selection.
        let sub_dir = model
            .visible_entries()
            .into_iter()
            .find(|e| e.name == "sub" && e.is_dir)
            .unwrap();
        model.search_query = "b.txt".into();
        model.selected_ids.insert(b_id);
        model.dive_into_entry(&sub_dir).unwrap();
        assert!(model.search_query.is_empty());
        assert!(model.selected_ids.is_empty());
        assert_eq!(model.visible_entries().len(), 1);
        assert_eq!(model.visible_entries()[0].name, "a.txt");

        // Cooperative cancel token ignores non-cancellable busy jobs and flips for cancellable ones.
        let tok1 = model.begin_cancel_token();
        assert!(!tok1.load(Ordering::Relaxed));
        model.is_busy = true;
        model.is_cancellable = false;
        model.status_banner = "Verifying…".into();
        model.request_cancel();
        assert!(!tok1.load(Ordering::Relaxed));
        assert_eq!(model.status_banner, "Verifying…");

        model.is_cancellable = true;
        model.request_cancel();
        assert!(tok1.load(Ordering::Relaxed));
        model.is_busy = false;
        model.is_cancellable = false;
        let tok2 = model.begin_cancel_token();
        assert!(!tok2.load(Ordering::Relaxed));

        // Password draft applies and clears without retaining draft text.
        model.password_draft = "hunter2".into();
        model.apply_password_draft();
        assert_eq!(model.password.as_deref(), Some("hunter2"));
        assert!(model.password_draft.is_empty());
        model.clear_password();
        assert!(model.password.is_none());
    }

    struct TempArchive(PathBuf);

    impl Drop for TempArchive {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn header_encrypted_archive_remounts_on_apply_password_draft() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp = TempArchive(std::env::temp_dir().join(format!(
            "zipr_app_enc_{}_{unique}.zipr",
            std::process::id()
        )));
        let opts = ZiprPackOptions {
            password: Some("secret-pw".into()),
            kdf_m_cost_kib: 4096,
            kdf_t_cost: 1,
            kdf_p_cost: 1,
            ..Default::default()
        };
        let bytes = encode_zipr_bytes(
            &[ZiprInputFile {
                vfs_path: "secret.txt".into(),
                is_dir: false,
                modified_unix: None,
                permissions: None,
                data: b"top secret".to_vec(),
            }],
            &opts,
        )
        .unwrap();
        std::fs::write(&temp.0, bytes).unwrap();

        let mut model = WorkbenchModel::new();
        model.source_path = Some(temp.0.clone());
        let src = ArchiveSource::open_file(&temp.0).unwrap();
        assert!(matches!(
            model.open_source(src),
            Err(zipr_core::ZiprError::PasswordRequired)
        ));
        assert!(model.mount_stack.is_none());

        // Wrong password keeps modal open and preserves source_path.
        model.password_draft = "wrong".into();
        model.apply_password_draft();
        assert!(model.mount_stack.is_none());
        assert!(model.password_modal_open);
        assert!(model.password_draft.is_empty());
        assert_eq!(model.source_path.as_deref(), Some(temp.0.as_path()));
        assert!(model.status_banner.contains("Invalid password"));

        // Empty draft clears password without reopening modal or dropping source_path.
        model.password_draft.clear();
        model.apply_password_draft();
        assert!(model.password.is_none());
        assert!(model.mount_stack.is_none());
        assert!(!model.password_modal_open);
        assert_eq!(model.source_path.as_deref(), Some(temp.0.as_path()));
        assert_eq!(model.status_banner, "Password cleared");

        // Correct password remounts source_path and previews entry.
        model.password_draft = "secret-pw".into();
        model.apply_password_draft();
        assert!(model.mount_stack.is_some());
        assert!(!model.password_modal_open);
        assert!(model.password_draft.is_empty());
        assert_eq!(model.visible_entries().len(), 1);
        assert_eq!(model.visible_entries()[0].name, "secret.txt");
    }

    #[test]
    fn nested_archive_dive_rejects_entries_above_128_mib_cap() {
        let mut model = WorkbenchModel::new();
        let mut huge = VfsEntry::from_raw_path(0, "huge.zip", false);
        huge.size = MAX_NESTED_ARCHIVE_DIVE_BYTES + 1;
        let err = model.dive_into_entry(&huge).unwrap_err();
        assert!(err.to_string().contains("128 MiB"), "unexpected error: {err}");
        assert!(model.status_banner.contains("128 MiB"));
    }

    fn sample_integration_status(active: bool) -> IntegrationStatus {
        IntegrationStatus {
            platform: "linux",
            context_menu: active,
            file_associations: false,
            desktop_entry: active,
            in_path: false,
            cli_path: Some(PathBuf::from("/usr/local/bin/zipr")),
            gui_path: Some(PathBuf::from("/usr/local/bin/zipr-gui")),
            details: vec!["Desktop entry: ~/.local/share/applications/zipr.desktop".into()],
        }
    }

    #[test]
    fn integration_state_defaults_are_headless_safe_and_transitions_work() {
        let mut model = WorkbenchModel::new();
        assert!(!model.setup_modal_open);
        assert!(!model.setup_prompted);
        assert!(model.setup_status.is_none());
        assert!(model.setup_feedback.is_none());
        assert_eq!(model.setup_options, IntegrationOptions::default());
        assert!(!model.has_active_integration());

        // Toggling each option flag works independently.
        model.setup_options.context_menu = false;
        model.setup_options.file_associations = false;
        model.setup_options.add_to_path = true;
        model.setup_options.desktop_entry = false;
        let cfg = WorkbenchModel::integration_config(true, &model.setup_options);
        assert!(cfg.prompted);
        assert_eq!(cfg.version, ZIPR_VERSION);
        assert!(!cfg.context_menu);
        assert!(!cfg.file_associations);
        assert!(cfg.add_to_path);
        assert!(!cfg.desktop_entry);

        // Unprompted config opens modal with all options seeded to true.
        model.apply_loaded_integration_state(
            IntegrationConfig::default(),
            sample_integration_status(false),
        );
        assert!(model.setup_modal_open);
        assert!(!model.setup_prompted);
        assert_eq!(model.setup_options, IntegrationOptions::default());
        assert!(!model.has_active_integration());

        // Prompted config preserves saved option flags without reopening modal.
        model.setup_modal_open = false;
        model.apply_loaded_integration_state(cfg, sample_integration_status(true));
        assert!(!model.setup_modal_open);
        assert!(model.setup_prompted);
        assert!(!model.setup_options.context_menu);
        assert!(!model.setup_options.file_associations);
        assert!(model.setup_options.add_to_path);
        assert!(!model.setup_options.desktop_entry);
        assert!(model.has_active_integration());

        // Apply outcome with warning and save error preserves prompted flag and surfaces notes.
        model.setup_prompted = false;
        let warn_report = IntegrationReport {
            actions: vec!["Wrote zipr.desktop".into()],
            warnings: vec!["optional tool 'xdg-mime' not found; skipped".into()],
            status: sample_integration_status(true),
        };
        model.apply_integration_outcome(Ok((warn_report, Some("read-only".into()))));
        assert!(!model.setup_prompted);
        assert!(model.status_banner.starts_with("Integration applied"));
        assert!(model.status_banner.contains("2 warnings"));
        let fb = model.setup_feedback.as_deref().unwrap();
        assert!(fb.contains("Wrote zipr.desktop"));
        assert!(fb.contains("[warn] optional tool 'xdg-mime' not found; skipped"));
        assert!(fb.contains("read-only"));

        // Clean apply sets prompted = true and clears warning count.
        let clean_report = IntegrationReport {
            actions: vec!["Wrote zipr.desktop".into()],
            warnings: Vec::new(),
            status: sample_integration_status(true),
        };
        model.apply_integration_outcome(Ok((clean_report, None)));
        assert!(model.setup_prompted);
        assert_eq!(model.status_banner, "Integration applied (1 step)");

        // Hard error surfaces inside feedback and status banner.
        model.apply_integration_outcome(Err("permission denied".into()));
        assert_eq!(model.status_banner, "Integration failed: permission denied");
        assert_eq!(
            model.setup_feedback.as_deref(),
            Some("Integration failed: permission denied")
        );

        // Clean remove clears option flags and updates status.
        model.setup_options = IntegrationOptions::default();
        let rm_report = IntegrationReport {
            actions: vec!["Removed zipr.desktop".into()],
            warnings: Vec::new(),
            status: sample_integration_status(false),
        };
        model.remove_integration_outcome(Ok((rm_report, None)));
        assert!(model.setup_prompted);
        assert!(!model.has_active_integration());
        assert_eq!(
            model.setup_options,
            IntegrationOptions {
                context_menu: false,
                file_associations: false,
                add_to_path: false,
                desktop_entry: false,
            }
        );
        assert_eq!(model.status_banner, "Integration removed (1 step)");

        // Remove error surfaces inside feedback and status banner.
        model.remove_integration_outcome(Err("registry busy".into()));
        assert_eq!(model.status_banner, "Removal failed: registry busy");
        assert_eq!(
            model.setup_feedback.as_deref(),
            Some("Removal failed: registry busy")
        );
    }
}
