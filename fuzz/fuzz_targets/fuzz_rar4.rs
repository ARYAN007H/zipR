#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_core::{ArchiveContainer, ArchiveSource};
use zipr_rar::Rar4Container;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let src = ArchiveSource::from_bytes("fuzz.rar", data.to_vec());
    if let Ok(container) = Rar4Container::open(src) {
        for entry in container.entries().iter().take(8) {
            let _ = container.read_entry_bytes(entry.id, None, Some(4096));
            let _ = container.read_entry_bytes(entry.id, Some("fuzzpass"), Some(4096));
        }
    }
});
