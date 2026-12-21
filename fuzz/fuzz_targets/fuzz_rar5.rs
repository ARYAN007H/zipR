#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_core::ArchiveSource;
use zipr_rar::open_rar_with_password;

fuzz_target!(|data: &[u8]| {
    if data.len() > 2 * 1024 * 1024 {
        return;
    }
    let src = ArchiveSource::from_bytes("fuzz.rar", data.to_vec());
    if let Ok(container) = open_rar_with_password(src, Some("pw")) {
        for entry in container.entries().iter().take(4) {
            let _ = container.read_entry_bytes(entry.id, Some("pw"), Some(4096));
        }
    }
});
