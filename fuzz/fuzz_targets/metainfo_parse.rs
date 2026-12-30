#![no_main]

use btchk::metainfo::parse_metainfo;
use btchk::paths::is_unsafe_path_component;
use libfuzzer_sys::fuzz_target;

// Beyond never panicking: when validation accepts input, the geometry
// invariants it promises must actually hold. These assertions make the
// target a regression alarm if validation is ever weakened.
fuzz_target!(|data: &[u8]| {
    let Ok(meta) = parse_metainfo(data) else {
        return;
    };
    assert!(
        meta.total_length.checked_add(meta.piece_length).is_some(),
        "accepted torrent overflows piece arithmetic"
    );
    assert_eq!(
        meta.piece_hashes.len() as u64,
        meta.total_length.div_ceil(meta.piece_length),
        "accepted torrent has inconsistent piece count"
    );
    assert!(!meta.files.is_empty(), "accepted torrent has no files");
    for file in &meta.files {
        for component in &file.components {
            assert!(
                !is_unsafe_path_component(component),
                "accepted torrent carries unsafe path component {component:?}"
            );
        }
    }
});
