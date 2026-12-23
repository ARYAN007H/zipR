#![no_main]

use libfuzzer_sys::fuzz_target;
use zipr_core::ArchiveSource;
use zipr_formats::ZiprRegistry;

const NAMES: &[&str] = &[
    "fuzz.iso",
    "fuzz.simg",
    "fuzz.vhd",
    "fuzz.vhdx",
    "fuzz.qcow2",
    "fuzz.vdi",
    "fuzz.vmdk",
    "fuzz.dmg",
    "fuzz.hfs",
    "fuzz.apfs",
    "fuzz.ntfs",
    "fuzz.sqfs",
    "fuzz.ext4",
    "fuzz.cramfs",
    "fuzz.udf",
    "fuzz.super",
    "fuzz.avb",
    "fuzz.fd",
    "fuzz.lvm",
    "fuzz.img",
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
});
