#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_core::ArchiveSource;
use zipr_formats::ZiprRegistry;

const NAMES: &[&str] = &[
    "fuzz.zip",
    "fuzz.7z",
    "fuzz.tar",
    "fuzz.tar.gz",
    "fuzz.tar.zst",
    "fuzz.tar.xz",
    "fuzz.tar.bz2",
    "fuzz.gz",
    "fuzz.xz",
    "fuzz.bz2",
    "fuzz.zst",
    "fuzz.br",
    "fuzz.lz4",
];

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 2 * 1024 * 1024 {
        return;
    }
    let name = NAMES[data[0] as usize % NAMES.len()];
    let reg = ZiprRegistry::default();
    let src = ArchiveSource::from_bytes(name, data[1..].to_vec());
    if let Ok(container) = reg.open_source(src, None) {
        for entry in container.entries().iter().take(4) {
            let _ = container.read_entry_bytes(entry.id, None, Some(4096));
        }
    }
    let src_pw = ArchiveSource::from_bytes(name, data[1..].to_vec());
    if let Ok(container) = reg.open_source(src_pw, Some("fuzzpass")) {
        for entry in container.entries().iter().take(2) {
            let _ = container.read_entry_bytes(entry.id, Some("fuzzpass"), Some(4096));
        }
    }
});
