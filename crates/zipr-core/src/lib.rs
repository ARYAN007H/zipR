pub mod error;
pub mod format;
pub mod preview;
pub mod vfs;

pub use error::{Result, ZiprError};
pub use format::{CodecId, FormatCategory, FormatDescriptor, FormatId};
pub use preview::{PreviewKind, classify_preview, format_hex_lines, inspect_executable};
pub use vfs::{
    ArchiveContainer, ArchiveSource, ArchiveStats, ConflictPolicy, ExtractOptions, ExtractSummary,
    ProgressUpdate, SolidBlockCache, VfsEntry, VfsMountStack, human_size, normalize_vfs_path,
    prepare_extract_targets, read_to_end_capped, sanitize_extract_path, unique_rename_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn path_traversal_blocked() {
        let root = Path::new("/tmp/zipr_dest");
        assert!(sanitize_extract_path(root, "../etc/passwd").is_err());
        assert!(sanitize_extract_path(root, "foo/../../secret").is_err());
        assert!(sanitize_extract_path(root, "/abs/path").is_err());
        assert!(sanitize_extract_path(root, "bad\0name").is_err());
        let ok = sanitize_extract_path(root, "./src\\main.rs").unwrap();
        assert_eq!(ok, Path::new("/tmp/zipr_dest/src/main.rs"));
    }

    #[test]
    fn format_registry_covers_parity_list() {
        let all = FormatId::all();
        assert!(all.len() >= 55);
        assert!(all.contains(&FormatId::Zipr));
        assert!(all.contains(&FormatId::SevenZ));
        assert!(all.contains(&FormatId::Rar5));
        assert!(all.contains(&FormatId::Ntfs));
        assert!(all.contains(&FormatId::SquashFs));
    }

    #[test]
    fn preview_classifier_handles_code_image_hex() {
        let code = classify_preview("main.rs", 22, b"fn main() { println!(\"hi\"); }", 1024);
        assert!(matches!(code, PreviewKind::Code { language, .. } if language == "Rust"));

        let png = classify_preview("icon.png", 12, b"\x89PNG\r\n\x1a\n1234", 1024);
        assert!(matches!(png, PreviewKind::Image { mime, .. } if mime == "image/png"));

        let bin = classify_preview("blob.bin", 8, b"\x00\x01\x02\xfe\xff\x7f\x00\x10", 1024);
        assert!(matches!(bin, PreviewKind::HexDump { .. }));
    }

    #[test]
    fn solid_cache_evicts_by_byte_budget() {
        let cache = SolidBlockCache::new(8, 100);
        cache.insert(1, 0, std::sync::Arc::new(vec![1u8; 60]));
        cache.insert(1, 1, std::sync::Arc::new(vec![2u8; 60]));
        assert!(cache.get(1, 0).is_none());
        assert!(cache.get(1, 1).is_some());
    }

    #[test]
    fn normalize_vfs_path_and_traversal_edge_cases() {
        assert_eq!(normalize_vfs_path("./a\\b//c/./file.txt"), "a/b/c/file.txt");
        assert_eq!(normalize_vfs_path("/leading/slash/dir/"), "leading/slash/dir");
        assert_eq!(normalize_vfs_path("."), "");
        assert_eq!(normalize_vfs_path("clean/sub/item.rs"), "clean/sub/item.rs");

        let root = Path::new("/tmp/zipr_dest");
        assert!(sanitize_extract_path(root, "a\\..\\..\\evil").is_err());
        assert!(sanitize_extract_path(root, "dir/sub\0file").is_err());
        assert!(sanitize_extract_path(root, "././").is_err());

        let tmp = tempfile::tempdir().unwrap();
        let entries = vec![
            VfsEntry::from_raw_path(0, "keep/alpha.txt", false),
            VfsEntry::from_raw_path(1, "skip/beta.txt", false),
            VfsEntry::from_raw_path(2, "keep/dir", true),
        ];
        let mut opts = ExtractOptions::new(tmp.path());
        opts.selected_ids = Some(vec![0, 2]);
        let (targets, _dirs) = prepare_extract_targets(&entries, &opts).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].0.id, 0);
        assert!(tmp.path().join("keep/dir").is_dir());
        assert!(!tmp.path().join("skip").exists());

        let traversal_entry = [VfsEntry::from_raw_path(0, "ok/../escape.txt", false)];
        assert!(prepare_extract_targets(&traversal_entry, &ExtractOptions::new(tmp.path())).is_err());
    }
}
