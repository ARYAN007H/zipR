use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zipr_codecs::CodecBenchRow;
use zipr_core::{
    ArchiveContainer, ArchiveSource, ConflictPolicy, FormatId, PreviewKind, VfsEntry,
    VfsMountStack, classify_preview,
};
use zipr_formats::ZiprRegistry;

/// Maximum nested archive size allowed for in-memory GUI dive inspection (128 MiB).
pub const MAX_NESTED_ARCHIVE_DIVE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    Packed,
    Codec,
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
    pub password: Option<String>,
    pub password_modal_open: bool,
    pub password_draft: String,
    pub status_banner: String,
    pub command_palette_open: bool,
    pub search_focused: bool,
    pub is_busy: bool,
    pub cancel_flag: Arc<AtomicBool>,
    pub conflict_policy: ConflictPolicy,
    pub source_path: Option<PathBuf>,
    pub benchmark_rows: Vec<CodecBenchRow>,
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
            password: None,
            password_modal_open: false,
            password_draft: String::new(),
            status_banner: "Ready — drop or open any archive, disk image, or installer".into(),
            command_palette_open: false,
            search_focused: false,
            is_busy: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            conflict_policy: ConflictPolicy::Skip,
            source_path: None,
            benchmark_rows: Vec::new(),
        }
    }

    fn rebuild_virtual_dirs(&mut self) {
        self.virtual_dirs = self
            .mount_stack
            .as_ref()
            .map(|s| synthesize_virtual_dirs(s.current().entries()))
            .unwrap_or_default();
    }

    pub fn open_source(&mut self, source: ArchiveSource) -> zipr_core::Result<()> {
        let container = self.registry.open_source(source, self.password.as_deref())?;
        self.mount_stack = Some(VfsMountStack::new(container));
        self.current_dir.clear();
        self.search_query.clear();
        self.selected_ids.clear();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    #[cfg(test)]
    pub fn dive_into_entry(&mut self, entry: &VfsEntry) -> zipr_core::Result<()> {
        if entry.is_dir {
            self.current_dir = entry.path.trim_end_matches('/').to_string();
            self.selected_ids.clear();
            self.refresh_rows();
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
        if let Some(stack) = &mut self.mount_stack {
            stack.push(child);
        }
        self.current_dir.clear();
        self.search_query.clear();
        self.selected_ids.clear();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    pub fn pop_breadcrumb(&mut self, depth: usize) {
        if let Some(stack) = &mut self.mount_stack {
            stack.pop_to(depth);
            self.current_dir.clear();
            self.selected_ids.clear();
            self.rebuild_virtual_dirs();
            self.refresh_rows();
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

    pub fn select_first_visible(&mut self) {
        if let Some(e) = self.filtered_entries.first().cloned() {
            self.select_entry(e.id);
        } else {
            self.selected_entry_id = None;
            self.preview = None;
        }
    }

    pub fn select_entry(&mut self, entry_id: u64) {
        self.selected_entry_id = Some(entry_id);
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
                self.preview = Some(classify_preview(&entry.name, entry.size, &bytes, MAX_PREVIEW));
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


    pub fn toggle_select_entry(&mut self, entry_id: u64) {
        if !self.selected_ids.insert(entry_id) {
            self.selected_ids.remove(&entry_id);
        }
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

    /// Returns concrete container entry IDs when multi-selection (>1 or explicit subset) is active,
    /// filtering out synthesized virtual directories so extraction never targets phantom IDs.
    pub fn selected_extract_ids(&self) -> Option<Vec<u64>> {
        if self.selected_ids.is_empty() {
            return None;
        }
        let container = self.mount_stack.as_ref()?.current();
        let valid_ids: HashSet<u64> = container.entries().iter().map(|e| e.id).collect();
        let mut ids: Vec<u64> = self
            .selected_ids
            .iter()
            .copied()
            .filter(|id| valid_ids.contains(id))
            .collect();
        ids.sort_unstable();
        (!ids.is_empty()).then_some(ids)
    }

    /// Allocates a fresh cooperative cancellation token for a new background extraction job.
    pub fn begin_cancel_token(&mut self) -> Arc<AtomicBool> {
        let token = Arc::new(AtomicBool::new(false));
        self.cancel_flag = token.clone();
        token
    }

    /// Signals any active background extraction to stop cleanly at its next checkpoint.
    pub fn request_cancel(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.status_banner = "Cancellation requested…".into();
    }

    /// Applies the password from `password_draft` (zeroizing and clearing the draft) and refreshes the active preview.
    pub fn apply_password_draft(&mut self) {
        use zeroize::Zeroize;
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
        self.status_banner = if self.password.is_some() {
            "Password set for current session".into()
        } else {
            "Password cleared".into()
        };
        if let Some(id) = self.selected_entry_id {
            self.select_entry(id);
        }
    }

    pub fn clear_password(&mut self) {
        use zeroize::Zeroize;
        self.password_draft.zeroize();
        if let Some(mut old) = self.password.take() {
            old.zeroize();
        }
        self.password_modal_open = false;
        self.status_banner = "Password cleared".into();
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
    /// (`<parent>/<stem>`) instead of a hardcoded temp directory.
    pub fn default_extract_dir(&self) -> PathBuf {
        if let Some(ref src) = self.source_path {
            let parent = src
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let name = src
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive");
            let lower = name.to_ascii_lowercase();
            let stem = [
                ".tar.gz", ".tar.xz", ".tar.zst", ".tar.bz2", ".tar.lz4", ".tar.lzma", ".tar.br",
            ]
            .iter()
            .find(|ext| lower.ends_with(*ext))
            .map(|ext| &name[..name.len() - ext.len()])
            .or_else(|| src.file_stem().and_then(|st| st.to_str()))
            .filter(|st| !st.is_empty())
            .unwrap_or("extracted");
            return parent.join(stem);
        }
        std::env::current_dir()
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("zipr_extracted")
    }

    pub fn mount_loaded_child(&mut self, child: Arc<dyn ArchiveContainer>) {
        if let Some(stack) = &mut self.mount_stack {
            stack.push(child);
        }
        self.current_dir.clear();
        self.search_query.clear();
        self.selected_ids.clear();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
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

        // Select all at root (includes synthesized `sub` dir + `b.txt`); extract IDs omit virtual dir.
        model.select_all_visible();
        assert_eq!(model.selected_ids.len(), 2);
        let extract_ids = model.selected_extract_ids().unwrap();
        assert_eq!(extract_ids.len(), 1);

        let b_id = extract_ids[0];
        model.toggle_select_entry(b_id);
        assert!(model.selected_extract_ids().is_none());
        model.clear_selection();
        assert!(model.selected_ids.is_empty());

        // Cooperative cancel token flips cleanly and resets on next job.
        let tok1 = model.begin_cancel_token();
        assert!(!tok1.load(Ordering::Relaxed));
        model.request_cancel();
        assert!(tok1.load(Ordering::Relaxed));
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

    #[test]
    fn nested_archive_dive_rejects_entries_above_128_mib_cap() {
        let mut model = WorkbenchModel::new();
        let mut huge = VfsEntry::from_raw_path(0, "huge.zip", false);
        huge.size = MAX_NESTED_ARCHIVE_DIVE_BYTES + 1;
        let err = model.dive_into_entry(&huge).unwrap_err();
        assert!(err.to_string().contains("128 MiB"), "unexpected error: {err}");
        assert!(model.status_banner.contains("128 MiB"));
    }
}
