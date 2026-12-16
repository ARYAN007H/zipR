use std::sync::Arc;

use zipr_codecs::CodecBenchRow;
use zipr_core::{
    ArchiveContainer, ArchiveSource, FormatId, PreviewKind, VfsEntry, VfsMountStack,
    classify_preview,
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

pub struct WorkbenchModel {
    pub registry: ZiprRegistry,
    pub mount_stack: Option<VfsMountStack>,
    pub current_dir: String,
    pub search_query: String,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub filtered_indices: Vec<usize>,
    pub selected_entry_id: Option<u64>,
    pub preview: Option<PreviewKind>,
    pub password: Option<String>,
    pub status_banner: String,
    pub command_palette_open: bool,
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
            current_dir: String::new(),
            search_query: String::new(),
            sort_col: SortColumn::Name,
            sort_asc: true,
            filtered_indices: Vec::new(),
            selected_entry_id: None,
            preview: None,
            password: None,
            status_banner: "Ready — drop or open any archive, disk image, or installer".into(),
            command_palette_open: false,
            benchmark_rows: Vec::new(),
        }
    }

    pub fn open_source(&mut self, source: ArchiveSource) -> zipr_core::Result<()> {
        let container = self.registry.open_source(source, self.password.as_deref())?;
        self.mount_stack = Some(VfsMountStack::new(container));
        self.current_dir.clear();
        self.search_query.clear();
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    pub fn dive_into_entry(&mut self, entry: &VfsEntry) -> zipr_core::Result<()> {
        if entry.is_dir {
            self.current_dir = entry.path.clone();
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
        self.refresh_rows();
        self.select_first_visible();
        Ok(())
    }

    pub fn pop_breadcrumb(&mut self, depth: usize) {
        if let Some(stack) = &mut self.mount_stack {
            stack.pop_to(depth);
            self.current_dir.clear();
            self.refresh_rows();
            self.select_first_visible();
        }
    }

    pub fn refresh_rows(&mut self) {
        let Some(stack) = &self.mount_stack else {
            self.filtered_indices.clear();
            return;
        };
        let entries = stack.current().entries();
        let q = self.search_query.trim().to_ascii_lowercase();
        let mut indices: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                if !q.is_empty() {
                    return e.path.to_ascii_lowercase().contains(&q);
                }
                e.parent == self.current_dir
            })
            .map(|(i, _)| i)
            .collect();

        let asc = self.sort_asc;
        let col = self.sort_col;
        indices.sort_by(|&a, &b| {
            let ea = &entries[a];
            let eb = &entries[b];
            // Directories first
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

        self.filtered_indices = indices;
    }

    pub fn select_first_visible(&mut self) {
        if let Some(&idx) = self.filtered_indices.first()
            && let Some(stack) = &self.mount_stack
            && let Some(e) = stack.current().entries().get(idx)
        {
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
        let Some(entry) = container.entries().iter().find(|e| e.id == entry_id).cloned() else {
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

    pub fn visible_entries(&self) -> Vec<VfsEntry> {
        let Some(stack) = &self.mount_stack else {
            return Vec::new();
        };
        let all = stack.current().entries();
        self.filtered_indices
            .iter()
            .filter_map(|&i| all.get(i).cloned())
            .collect()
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
        assert_eq!(model.visible_entries().len(), 1); // README.md at root
        model.search_query = "main.rs".into();
        model.refresh_rows();
        assert_eq!(model.visible_entries().len(), 1);
        model.select_first_visible();
        assert!(matches!(model.preview, Some(PreviewKind::Code { .. })));
    }
}
