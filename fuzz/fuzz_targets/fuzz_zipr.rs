#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_core::{ArchiveContainer, ArchiveSource};
use zipr_format::ZiprContainer;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let src = ArchiveSource::from_bytes("fuzz.zipr", data.to_vec());
    if let Ok(container) = ZiprContainer::open_with_password(src, Some("pw")) {
        let _ = container.verify_all(Some("pw"));
        for entry in container.entries().iter().take(4) {
            let _ = container.read_entry_bytes(entry.id, Some("pw"), Some(4096));
        }
    }
});
