pub mod error;
pub mod format;
pub mod preview;
pub mod vfs;

pub use error::{Result, ZiprError};
pub use format::{CodecId, FormatCategory, FormatDescriptor, FormatId, FormatSupport};
pub use preview::{PreviewKind, classify_preview, format_hex_lines, inspect_executable};
pub use vfs::{
    ArchiveContainer, ArchiveSource, ArchiveStats, ConflictPolicy, ExtractOptions, ExtractSummary,
    ProgressUpdate, SolidBlockCache, VfsEntry, VfsMountStack, has_duplicate_target_paths,
    has_unsafe_path_chars, human_size, is_clean_rel_vfs, is_windows_reserved_segment,
    normalize_vfs_path, open_or_replace_safe_file, open_target_for_policy, prepare_extract_targets,
    read_to_end_capped, sanitize_extract_path, sanitize_extract_path_with_windows_rules,
    set_file_permissions_safe, unique_rename_path, verify_existing_dir_not_symlink,
    write_archive_slice_to_file, write_safe_file,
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
    fn format_capability_tiers_partition_all_formats() {
        let all = FormatId::all();
        assert_eq!(all.len(), 59);

        let mut full = 0usize;
        let mut extract_only = 0usize;
        let mut identify_only = 0usize;
        for &fmt in all {
            let d = fmt.descriptor();
            assert_eq!(d.support, fmt.support());
            assert_eq!(d.can_read, d.support != FormatSupport::IdentifyOnly);
            assert_eq!(d.can_write, d.support == FormatSupport::Full);
            match d.support {
                FormatSupport::Full => full += 1,
                FormatSupport::ExtractOnly => extract_only += 1,
                FormatSupport::IdentifyOnly => identify_only += 1,
            }
        }
        assert_eq!(full, 6);
        assert_eq!(extract_only, 34);
        assert_eq!(identify_only, 19);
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

    #[test]
    fn blocks_bidi_controls_windows_reserved_and_collisions() {
        let root = Path::new("/tmp/zipr_sec");
        for bad in [
            "safe\u{202E}gpj.exe",
            "dir/\u{2066}hidden.txt",
            "esc\x1b[31mred.txt",
            "line\nbreak.txt",
        ] {
            assert!(sanitize_extract_path(root, bad).is_err(), "must reject {bad:?}");
        }

        // Windows-only device-name / ADS / drive-prefix rules must be enforced on every OS.
        for bad in [
            "CON",
            "sub/NUL.txt",
            "dir/COM1 ",
            "LPT9.",
            "AUX.log",
            "C:\\Windows\\System32\\cmd.exe",
            "report.txt:hidden_stream",
        ] {
            assert!(
                sanitize_extract_path_with_windows_rules(root, bad, true).is_err(),
                "must reject Windows-unsafe {bad:?}"
            );
        }

        // 4-byte non-ASCII stems must not panic while probing COM/LPT prefixes.
        assert!(!is_windows_reserved_segment("ABÖ"));
        // A `..` substring is not traversal; only exact `..` segments are.
        assert!(sanitize_extract_path(root, "a..b.txt").is_ok());
        assert!(is_clean_rel_vfs("a..b.txt"));

        #[cfg(unix)]
        {
            // Windows reserved names and colon-bearing timestamps are legal POSIX filenames.
            for ok in ["aux.c", "src/con.h", "nested/nul", "logs/2026-12-19T12:00:00.log"] {
                assert!(
                    sanitize_extract_path(root, ok).is_ok(),
                    "unix must allow {ok:?}"
                );
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let collide = [
            VfsEntry::from_raw_path(0, "pkg/item", true),
            VfsEntry::from_raw_path(1, "pkg/item", false),
        ];
        assert!(prepare_extract_targets(&collide, &ExtractOptions::new(tmp.path())).is_err());

        let mut sym = VfsEntry::from_raw_path(0, "evil_link", false);
        sym.is_symlink = true;
        sym.symlink_target = Some("/etc/passwd".into());
        let sym_entries = [sym];
        let (targets, _) =
            prepare_extract_targets(&sym_entries, &ExtractOptions::new(tmp.path())).unwrap();
        assert!(targets.is_empty(), "symlinks must never be queued for creation");
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_dir_and_file_overwrite_attacks() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.txt"), b"top-secret").unwrap();

        let dest = tmp.path().join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        symlink(&outside, dest.join("escape_dir")).unwrap();
        symlink(outside.join("secret.txt"), dest.join("escape_file.txt")).unwrap();

        let entries_dir_attack = [VfsEntry::from_raw_path(0, "escape_dir/pwned.txt", false)];
        assert!(
            prepare_extract_targets(&entries_dir_attack, &ExtractOptions::new(&dest)).is_err(),
            "writing through pre-existing symlink dir must fail"
        );
        assert!(!outside.join("pwned.txt").exists());

        assert!(
            write_safe_file(&dest.join("escape_file.txt"), b"overwritten").is_err(),
            "overwriting pre-existing symlink file must fail"
        );
        assert_eq!(std::fs::read(outside.join("secret.txt")).unwrap(), b"top-secret");
    }
}
