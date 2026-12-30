//! v2 payload layout resolution: tree-authoritative paths, rooted
//! stripping and scan-root gating for orphan-scan safety.

mod common;

use btchk::metainfo::parse_metainfo;
use btchk::model::build_context;
use common::{V2Entry, v2_torrent};

fn context(
    raw: &[u8],
    torrent_path: &std::path::Path,
    alt: Option<&std::path::Path>,
) -> btchk::model::TorrentContext {
    let meta = parse_metainfo(raw).unwrap();
    build_context(meta, torrent_path, alt).unwrap()
}

#[test]
fn rooted_tree_resolves_inside_root_dir() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["root", "a.bin"], vec![1u8; 10]),
            V2Entry::file(&["root", "sub", "b.bin"], vec![2u8; 10]),
        ],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path().join("root"));
    assert_eq!(ctx.scan_root, Some(dir.path().join("root")));
    assert_eq!(
        ctx.files[0].declared_path,
        dir.path().join("root").join("a.bin")
    );
    assert_eq!(
        ctx.files[1].declared_path,
        dir.path().join("root").join("sub").join("b.bin")
    );
}

#[test]
fn rootless_tree_resolves_against_parent_without_scan_root() {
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
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path());
    // cross-deletion guard: scanning the parent would flag sibling
    // downloads, so orphan mode must stay unavailable
    assert_eq!(ctx.scan_root, None);
    assert_eq!(ctx.files[0].declared_path, dir.path().join("a.bin"));
}

#[test]
fn single_file_resolves_by_tree_filename_not_torrent_name() {
    let dir = common::tmpdir();
    // torrent name says "test" but the tree filename is authoritative
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["real.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.files[0].declared_path, dir.path().join("real.bin"));
    assert_eq!(ctx.scan_root, None);
}

#[test]
fn alt_path_replaces_root_for_rooted_trees() {
    let dir = common::tmpdir();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["root", "a.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, Some(&elsewhere));
    assert_eq!(ctx.root, elsewhere);
    assert_eq!(ctx.files[0].declared_path, elsewhere.join("a.bin"));
}

#[test]
fn nested_single_file_scans_its_dedicated_dir() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["iso", "image.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path().join("iso"));
    assert_eq!(ctx.scan_root, Some(dir.path().join("iso")));
    assert_eq!(
        ctx.files[0].declared_path,
        dir.path().join("iso").join("image.bin")
    );
}

#[test]
fn verification_is_guarded_until_engine_integration() {
    use btchk::verify::{VerificationOptions, verify_prepared};
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["f.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    let mut reporter = btchk::progress::SinkReporter;
    let err = verify_prepared(&ctx, &VerificationOptions::default(), &mut reporter).unwrap_err();
    assert!(
        err.to_string().contains("not yet implemented"),
        "got: {err}"
    );
}
