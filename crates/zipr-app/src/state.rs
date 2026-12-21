use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use zipr_codecs::CodecBenchRow;
use zipr_core::{
    ArchiveContainer, ArchiveSource, ConflictPolicy, FormatId, PreviewKind, VfsEntry,
    VfsMountStack, classify_preview,
};
use zipr_formats::ZiprRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Size,
    Packed,
    Ratio,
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
    pub preview: Option<PreviewKind>,
    pub password: Option<String>,
    pub status_banner: String,
    pub command_palette_open: bool,
    pub search_focused: bool,
    pub is_busy: bool,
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
            preview: None,
            password: None,
            status_banner: "Ready — drop or open any archive, disk image, or installer".into(),
            command_palette_open: false,
            search_focused: false,
            is_busy: false,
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
        self.rebuild_virtual_dirs();
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    pub fn dive_into_entry(&mut self, entry: &VfsEntry) -> zipr_core::Result<()> {
        if entry.is_dir {
            self.current_dir = entry.path.trim_end_matches('/').to_string();
            self.refresh_rows();
            self.select_first_visible();
            return Ok(());
        }
        let Some(stack) = &self.mount_stack else {
            return Ok(());
        };
        let bytes =
            stack
                .current()
                .read_entry_bytes(entry.id, self.password.as_deref(), None)?;
        let child = self.registry.open_source(
            ArchiveSource::from_bytes(entry.name.clone(), bytes),
            self.password.as_deref(),
        )?;
        if let Some(stack) = &mut self.mount_stack {
            stack.push(child);
        }
        self.current_dir.clear();
        self.search_query.clear();
        self.rebuild_virtual_dirs();
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    pub fn pop_breadcrumb(&mut self, depth: usize) {
        if let Some(stack) = &mut self.mount_stack {
            stack.pop_to(depth);
            self.current_dir.clear();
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
                SortColumn::Ratio => ea
                    .compression_ratio()
                    .partial_cmp(&eb.compression_ratio())
                    .unwrap_or(std::cmp::Ordering::Equal),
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
}
