//! v2 payload layout resolution following the libtorrent model: the
//! torrent name is the root directory and tree paths are relative to
//! it. Only a single file at the tree root resolves as a bare file.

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
fn multi_file_tree_resolves_under_torrent_name() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["a.bin"], vec![1u8; 10]),
            V2Entry::file(&["sub", "b.bin"], vec![2u8; 10]),
        ],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path().join("test"));
    assert_eq!(ctx.scan_root, Some(dir.path().join("test")));
    assert_eq!(
        ctx.files[0].declared_path,
        dir.path().join("test").join("a.bin")
    );
    assert_eq!(
        ctx.files[1].declared_path,
        dir.path().join("test").join("sub").join("b.bin")
    );
}

#[test]
fn tree_directory_components_resolve_below_the_name_root() {
    // a tree shaped {outer: {file}} resolves as <name>/outer/file:
    // directories inside the tree are plain subdirectories, never the
    // root itself - libtorrent resolves the same way
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["outer", "a.bin"], vec![1u8; 10]),
            V2Entry::file(&["outer", "b.bin"], vec![2u8; 10]),
        ],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path().join("test"));
    assert_eq!(
        ctx.files[0].declared_path,
        dir.path().join("test").join("outer").join("a.bin")
    );
}

#[test]
fn single_file_at_tree_root_resolves_bare() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["real.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    // the tree filename is authoritative, not the torrent name
    assert_eq!(ctx.files[0].declared_path, dir.path().join("real.bin"));
    assert_eq!(ctx.scan_root, None);
}

#[test]
fn nested_single_file_resolves_under_name() {
    let dir = common::tmpdir();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[V2Entry::file(&["iso", "image.bin"], vec![1u8; 10])],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, None);
    assert_eq!(ctx.root, dir.path().join("test"));
    assert_eq!(ctx.scan_root, Some(dir.path().join("test")));
    assert_eq!(
        ctx.files[0].declared_path,
        dir.path().join("test").join("iso").join("image.bin")
    );
}

#[test]
fn alt_path_replaces_root_for_multifile_trees() {
    let dir = common::tmpdir();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let (torrent, _) = v2_torrent(
        dir.path(),
        "test",
        &[
            V2Entry::file(&["a.bin"], vec![1u8; 10]),
            V2Entry::file(&["b.bin"], vec![2u8; 10]),
        ],
        16384,
    );
    let ctx = context(&torrent.raw, &torrent.torrent, Some(&elsewhere));
    assert_eq!(ctx.root, elsewhere);
    assert_eq!(ctx.files[0].declared_path, elsewhere.join("a.bin"));
}

#[test]
fn valid_v2_content_verifies_end_to_end() {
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
    let report = verify_prepared(&ctx, &VerificationOptions::default(), &mut reporter).unwrap();
    assert!(report.success);
    assert_eq!(report.pieces_verified, 1);
}
