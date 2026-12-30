#![no_main]

use btchk::merkle::{layer_matches_root, piece_width};
use btchk::metainfo::{TorrentVersion, parse_metainfo};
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
    assert!(!meta.files.is_empty(), "accepted torrent has no files");
    match meta.version {
        TorrentVersion::V1 => {
            assert_eq!(
                meta.piece_hashes.len() as u64,
                meta.total_length.div_ceil(meta.piece_length),
                "accepted torrent has inconsistent piece count"
            );
        }
        TorrentVersion::V2 => {
            // v2 piece length must be a power of two >= 16 KiB, every
            // non-empty file carries a pieces root, and big files carry
            // exactly their piece count of layer hashes that combine to
            // the root - all validated at parse time, re-asserted here.
            assert!(meta.piece_length.is_power_of_two());
            assert!(meta.piece_length >= 16384);
            let width = piece_width(meta.piece_length);
            for file in &meta.files {
                if file.length > 0 {
                    assert!(file.pieces_root.is_some(), "v2 file without pieces root");
                }
                if file.length > meta.piece_length {
                    let layer = file.piece_layer.as_ref().expect("big file carries layer");
                    assert_eq!(
                        layer.len() as u64,
                        file.length.div_ceil(meta.piece_length),
                        "layer hash count mismatch"
                    );
                    assert!(
                        layer_matches_root(layer, &file.pieces_root.unwrap(), width),
                        "accepted inconsistent piece layer"
                    );
                } else {
                    assert!(file.piece_layer.is_none());
                }
            }
        }
    }
    for file in &meta.files {
        for component in &file.components {
            assert!(
                !is_unsafe_path_component(component),
                "accepted torrent carries unsafe path component {component:?}"
            );
        }
    }
});
