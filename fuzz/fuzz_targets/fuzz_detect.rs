#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = zipr_formats::detect_format(data, Some("input.bin"));
    let _ = zipr_formats::detect_format(data, Some("archive.tar.gz"));
    let _ = zipr_formats::detect_format(data, None);
});
