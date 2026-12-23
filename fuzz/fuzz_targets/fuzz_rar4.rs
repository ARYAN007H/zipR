#![no_main]

use std::io;

use libfuzzer_sys::fuzz_target;
use zipr_core::{ArchiveContainer, ArchiveSource, BombLimits};
use zipr_rar::Rar4Container;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let src = ArchiveSource::from_bytes("fuzz.rar", data.to_vec());
    if let Ok(container) = Rar4Container::open(src) {
        let limits = BombLimits {
            max_total_bytes: Some(4096),
            max_total_files: Some(8),
            max_compression_ratio: Some(100.0),
            ratio_check_min_bytes: 1024,
            reject_overlapping_entries: true,
        };
        for entry in container.entries().iter().take(8) {
            let _ = container.read_entry_bytes(entry.id, None, Some(4096));
            let _ = container.read_entry_bytes(entry.id, Some("fuzzpass"), Some(4096));
            let _ = container.write_entry_to(entry.id, None, &limits, None, &mut io::sink());
        }
    }
});
