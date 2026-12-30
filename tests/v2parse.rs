//! v2 metainfo parsing: structural acceptance, spec-ordered rejection
//! and piece-layer consistency validation.

mod common;

use btchk::bencode;
use btchk::metainfo::{EntryKind, TorrentVersion, parse_metainfo};
use common::{BVal, V2Entry, encode, tree_insert, tree_sort, v2_file_hashes, v2_leaf, v2_torrent};

fn parse(raw: &[u8]) -> Result<btchk::metainfo::MetaInfo, btchk::BtchkError> {
    parse_metainfo(raw)
}

fn hand_built(
    tree: Vec<(Vec<u8>, BVal)>,
    extra_info: Vec<(Vec<u8>, BVal)>,
    layers: Option<Vec<(Vec<u8>, BVal)>>,
) -> Vec<u8> {
    let mut tree = tree;
    tree_sort(&mut tree);
    let mut info = vec![
        (b"file tree".to_vec(), BVal::D(tree)),
        (b"meta version".to_vec(), BVal::I(2)),
        (b"name".to_vec(), BVal::s("test")),
        (b"piece length".to_vec(), BVal::I(16384)),
    ];
    info.extend(extra_info);
    info.sort_by(|a, b| a.0.cmp(&b.0));
    let mut top = vec![(b"info".to_vec(), BVal::D(info))];
    if let Some(mut layers) = layers {
        layers.sort_by(|a, b| a.0.cmp(&b.0));
        top.push((b"piece layers".to_vec(), BVal::D(layers)));
    }
    top.sort_by(|a, b| a.0.cmp(&b.0));
    encode(&BVal::D(top))
}

#[test]
fn rooted_multi_file_strips_shared_root() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["root", "a.bin"], vec![1u8; 100]),
            V2Entry::file(&["root", "sub", "b.bin"], vec![2u8; 200]),
        ],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    assert_eq!(meta.version, TorrentVersion::V2);
    assert_eq!(meta.v2_root.as_deref(), Some("root"));
    assert!(meta.multi_file);
    assert_eq!(meta.files[0].components, ["a.bin"]);
    assert_eq!(meta.files[1].components, ["sub", "b.bin"]);
    assert_eq!(meta.total_length, 300);
    assert!(meta.files.iter().all(|f| f.kind == EntryKind::Payload));
}

#[test]
fn single_file_at_top_stays_unrooted() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["file.bin"], vec![7u8; 50])],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    assert_eq!(meta.v2_root, None);
    assert!(!meta.multi_file);
    assert_eq!(meta.files[0].components, ["file.bin"]);
}

#[test]
fn rootless_multi_file_is_unrooted() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["a.bin"], vec![1u8; 10]),
            V2Entry::file(&["b.bin"], vec![2u8; 10]),
        ],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    assert_eq!(meta.v2_root, None);
    assert!(meta.multi_file);
}

#[test]
fn nested_single_file_is_rooted() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["dir", "deep", "file.bin"], vec![3u8; 10])],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    assert_eq!(meta.v2_root.as_deref(), Some("dir"));
    assert_eq!(meta.files[0].components, ["deep", "file.bin"]);
}

#[test]
fn big_file_carries_validated_piece_layer() {
    let dir = common::tmpdir();
    let content = vec![9u8; 40000]; // 3 pieces at 16 KiB
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["big.bin"], content)],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    let layer = meta.files[0].piece_layer.as_ref().expect("layer present");
    assert_eq!(layer.len(), 3);
    assert!(meta.files[0].pieces_root.is_some());
}

#[test]
fn small_file_has_no_piece_layer() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["small.bin"], vec![1u8; 100])],
        16384,
    );
    let meta = parse(&torrent.raw).unwrap();
    assert!(meta.files[0].piece_layer.is_none());
    assert!(meta.files[0].pieces_root.is_some());
}

#[test]
fn hybrid_passes_through_as_v1() {
    // v1 inventory plus v2 markers: v1 semantics win by design
    let pieces = vec![0u8; 20];
    let mut info = vec![
        (
            b"file tree".to_vec(),
            BVal::D(vec![(b"x".to_vec(), v2_leaf(5, None))]),
        ),
        (b"length".to_vec(), BVal::I(5)),
        (b"meta version".to_vec(), BVal::I(2)),
        (b"name".to_vec(), BVal::s("test")),
        (b"piece length".to_vec(), BVal::I(16384)),
        (b"pieces".to_vec(), BVal::S(pieces)),
    ];
    info.sort_by(|a, b| a.0.cmp(&b.0));
    let raw = encode(&BVal::D(vec![(b"info".to_vec(), BVal::D(info))]));
    let meta = parse(&raw).unwrap();
    assert_eq!(meta.version, TorrentVersion::V1);
}

#[test]
fn rejects_newer_meta_version_before_other_validation() {
    // meta version 3 with garbage everywhere else: version error must win
    let raw = hand_built(vec![], vec![(b"meta version".to_vec(), BVal::I(3))], None);
    // hand_built already sets meta version 2; duplicate keys make the
    // result decoder-dependent, so build manually instead
    let _ = raw;
    let mut info = vec![
        (b"meta version".to_vec(), BVal::I(3)),
        (b"name".to_vec(), BVal::s("test")),
        (b"piece length".to_vec(), BVal::I(16384)),
    ];
    info.sort_by(|a, b| a.0.cmp(&b.0));
    let raw = encode(&BVal::D(vec![(b"info".to_vec(), BVal::D(info))]));
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("meta version 3"), "got: {err}");
}

#[test]
fn rejects_structural_violations() {
    let piece = BVal::I(16384);
    let version = BVal::I(2);
    type Cases = Vec<(&'static str, Vec<(Vec<u8>, BVal)>)>;
    let cases: Cases = vec![
        // piece length not a power of two
        (
            "power of two",
            vec![(b"piece length".to_vec(), BVal::I(24576))],
        ),
        // piece length below the 16 KiB block size
        (
            "at least 16384",
            vec![(b"piece length".to_vec(), BVal::I(8192))],
        ),
    ];
    for (expected, overrides) in cases {
        let mut info = vec![
            (
                b"file tree".to_vec(),
                BVal::D(vec![(b"f".to_vec(), v2_leaf(1, Some([0u8; 32])))]),
            ),
            (b"meta version".to_vec(), version.clone()),
            (b"name".to_vec(), BVal::s("t")),
        ];
        info.extend(overrides);
        info.sort_by(|a, b| a.0.cmp(&b.0));
        let raw = encode(&BVal::D(vec![(b"info".to_vec(), BVal::D(info))]));
        let err = parse(&raw).unwrap_err().to_string();
        assert!(err.contains(expected), "expected '{expected}' in: {err}");
    }
    let _ = piece;
}

#[test]
fn rejects_tree_structure_violations() {
    // root itself is a file: tree dict contains the leaf marker directly
    let raw = hand_built(
        vec![(
            b"".to_vec(),
            BVal::D(vec![(b"length".to_vec(), BVal::I(1))]),
        )],
        vec![],
        None,
    );
    assert!(parse(&raw).is_err());

    // leaf with sibling entries
    let mut bad_leaf = vec![
        (
            b"".to_vec(),
            BVal::D(vec![
                (b"length".to_vec(), BVal::I(1)),
                (b"pieces root".to_vec(), BVal::S(vec![0u8; 32])),
            ]),
        ),
        (b"sibling".to_vec(), BVal::D(vec![])),
    ];
    bad_leaf.sort_by(|a, b| a.0.cmp(&b.0));
    let raw = hand_built(vec![(b"f".to_vec(), BVal::D(bad_leaf))], vec![], None);
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("sibling"), "got: {err}");

    // empty directory
    let raw = hand_built(vec![(b"emptydir".to_vec(), BVal::D(vec![]))], vec![], None);
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("empty directory"), "got: {err}");

    // pieces root wrong length
    let leaf = BVal::D(vec![(
        b"".to_vec(),
        BVal::D(vec![
            (b"length".to_vec(), BVal::I(10)),
            (b"pieces root".to_vec(), BVal::S(vec![0u8; 16])),
        ]),
    )]);
    let raw = hand_built(vec![(b"f".to_vec(), leaf)], vec![], None);
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("32 bytes"), "got: {err}");

    // non-empty file without pieces root
    let raw = hand_built(vec![(b"f".to_vec(), v2_leaf(10, None))], vec![], None);
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("pieces root"), "got: {err}");
}

#[test]
fn rejects_piece_layer_violations() {
    let content = vec![5u8; 40000];
    let (root, layer) = v2_file_hashes(&content, 16384);
    let leaf = v2_leaf(content.len(), Some(root));
    let tree = vec![(b"big.bin".to_vec(), leaf)];

    // missing piece layers entirely
    let raw = hand_built(tree.clone(), vec![], None);
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("piece layers"), "got: {err}");

    // wrong hash count: two instead of three
    let mut short = Vec::new();
    for hash in &layer[..2] {
        short.extend_from_slice(hash);
    }
    let raw = hand_built(
        tree.clone(),
        vec![],
        Some(vec![(root.to_vec(), BVal::S(short))]),
    );
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("required"), "got: {err}");

    // right count but inconsistent with the pieces root: one hash corrupted
    let mut bad = layer.clone();
    bad[1][0] ^= 0xff;
    let mut concat = Vec::new();
    for hash in &bad {
        concat.extend_from_slice(hash);
    }
    let raw = hand_built(
        tree.clone(),
        vec![],
        Some(vec![(root.to_vec(), BVal::S(concat))]),
    );
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("combine"), "got: {err}");

    // keyed under the wrong pieces root: lookup misses
    let mut concat = Vec::new();
    for hash in &layer {
        concat.extend_from_slice(hash);
    }
    let raw = hand_built(tree, vec![], Some(vec![(vec![9u8; 32], BVal::S(concat))]));
    let err = parse(&raw).unwrap_err().to_string();
    assert!(err.contains("missing from"), "got: {err}");
}

#[test]
fn accepts_zero_length_file_without_pieces_root() {
    let raw = hand_built(
        vec![(b"empty.bin".to_vec(), v2_leaf(0, None))],
        vec![],
        None,
    );
    let meta = parse(&raw).unwrap();
    assert_eq!(meta.files[0].length, 0);
    assert!(meta.files[0].pieces_root.is_none());
}

#[test]
fn tree_components_validate_like_v1() {
    // dot-dot components must be rejected exactly as in v1 paths
    let mut tree = Vec::new();
    tree_insert(&mut tree, &["..".to_string()], v2_leaf(1, Some([0u8; 32])));
    let raw = hand_built(tree, vec![], None);
    assert!(parse(&raw).is_err());
}

#[test]
fn bencode_roundtrip_sanity() {
    // guard the test harness itself: the builder output must decode
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["f.bin"], vec![1u8; 10])],
        16384,
    );
    assert!(bencode::decode(&torrent.raw).is_ok());
}

/// The fuzz corpus seeds must actually be what their names claim -
/// regression test born from the hybrid-decoy seed that silently
/// contained no v2 material at all.
mod seed_verification {
    use btchk::metainfo::{TorrentVersion, parse_metainfo};
    use std::path::Path;

    fn seed(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/corpus/metainfo_parse")
            .join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("seed {name}: {e}"))
    }

    #[test]
    fn valid_v2_seeds_actually_parse_as_v2() {
        for name in [
            "valid-v2-single-small",
            "valid-v2-single-big",
            "valid-v2-multi-rooted",
            "valid-v2-rootless",
            "valid-v2-empty-file",
        ] {
            let meta = parse_metainfo(&seed(name))
                .unwrap_or_else(|e| panic!("seed {name} must parse: {e}"));
            assert_eq!(meta.version, TorrentVersion::V2, "seed {name}");
        }
    }

    #[test]
    fn big_file_seed_actually_carries_a_layer() {
        let meta = parse_metainfo(&seed("valid-v2-single-big")).unwrap();
        assert!(
            meta.files[0].piece_layer.is_some(),
            "seed must exercise the piece-layer path"
        );
    }

    #[test]
    fn malformed_v2_seeds_actually_reject() {
        for name in [
            "malformed-v2-layer-inconsistent",
            "malformed-v2-nonpow2-piece",
            "malformed-v2-version3",
            "malformed-v2-no-layers",
        ] {
            assert!(
                parse_metainfo(&seed(name)).is_err(),
                "seed {name} must be rejected"
            );
        }
    }

    #[test]
    fn inconsistent_seed_fails_for_the_right_reason() {
        let err = parse_metainfo(&seed("malformed-v2-layer-inconsistent"))
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("combine"),
            "seed must fail at consistency validation, got: {err}"
        );
    }

    #[test]
    fn hybrid_seed_actually_carries_v2_markers_but_parses_v1() {
        let raw = seed("hybrid-v2-shaped");
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("meta version"), "hybrid seed lacks v2 keys");
        assert!(text.contains("file tree"), "hybrid seed lacks v2 keys");
        let meta = parse_metainfo(&raw).unwrap();
        assert_eq!(meta.version, TorrentVersion::V1);
    }
}
