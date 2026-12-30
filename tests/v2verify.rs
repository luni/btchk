//! End-to-end v2 verification: correct content passes, corruption is
//! localized to the right pieces, boundary geometries exercise the
//! width trap, and repair/mutation flags carry over from v1.

mod common;

use common::{V2Entry, btchk, tmpdir, v2_torrent};

fn corrupt(path: &std::path::Path, offset: u64, bytes: &[u8]) {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(bytes).unwrap();
}

#[test]
fn small_file_verifies_and_corruption_fails() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![7u8; 5000];
    let (torrent, paths) = v2_torrent(dir, "test", &[V2Entry::file(&["f.bin"], content)], 16384);

    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 0, "correct content must verify: {}", out.stderr);

    corrupt(&paths[0], 100, &[0xaa; 50]);
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(out.stdout.contains("Hash mismatch"), "got: {}", out.stdout);
}

#[test]
fn big_file_piece_localization() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // 3 pieces at 16 KiB: corruption in the middle piece must localize
    // to piece 1 exactly, not 0 or 2
    let content = vec![3u8; 40000];
    let (torrent, paths) = v2_torrent(dir, "test", &[V2Entry::file(&["big.bin"], content)], 16384);
    corrupt(&paths[0], 16384 + 100, &[0xff; 32]);

    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--continue-on-error".as_ref(),
        ],
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stdout.contains("mismatch at piece 1"),
        "got: {}",
        out.stdout
    );
    assert!(!out.stdout.contains("mismatch at piece 0"));
    assert!(!out.stdout.contains("mismatch at piece 2"));
}

#[test]
fn boundary_geometries_verify() {
    // THE width trap: piece-width vs file-width padding. Wrong width in
    // either direction produces a different root, so green here means
    // the geometry plumbing is right.
    let pl = 16384;
    for (name, size) in [
        ("single-block", 100usize),
        ("exact-block", 16384),
        ("block-plus-one", 16385),
        ("exact-piece-minus-one", pl - 1),
        ("exact-piece", pl),
        ("piece-plus-one", pl + 1),
        ("two-pieces-exact", 2 * pl),
        ("two-pieces-plus-one", 2 * pl + 1),
    ] {
        let tmp = tmpdir();
        let dir = tmp.path();
        // varied content: position-dependent bytes catch feed-order bugs
        let content: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let (torrent, _) = v2_torrent(dir, "test", &[V2Entry::file(&["f.bin"], content)], pl);
        let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
        assert_eq!(
            out.code, 0,
            "{name} size {size} must verify: {}",
            out.stderr
        );
    }
}

#[test]
fn multi_piece_file_verifies_across_all_engines() {
    for mode in ["buffered", "parallel", "mmap", "direct"] {
        let tmp = tmpdir();
        let dir = tmp.path();
        if !common::mode_supported(dir, mode) {
            continue;
        }
        let content: Vec<u8> = (0..70000).map(|i| (i % 253) as u8).collect();
        let (torrent, _) = v2_torrent(dir, "test", &[V2Entry::file(&["f.bin"], content)], 16384);
        let out = btchk(
            dir,
            [
                torrent.torrent.as_os_str(),
                "--no-progress".as_ref(),
                "--io-mode".as_ref(),
                mode.as_ref(),
            ],
        );
        assert_eq!(out.code, 0, "engine {mode} must verify v2: {}", out.stderr);
    }
}

#[test]
fn rooted_multi_file_mixed_sizes() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let big: Vec<u8> = (0..50000).map(|i| (i % 241) as u8).collect();
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[
            V2Entry::file(&["root", "small.bin"], vec![1u8; 100]),
            V2Entry::file(&["root", "big.bin"], big),
            V2Entry::file(&["root", "empty.bin"], vec![]),
            V2Entry::file(&["root", "sub", "mid.bin"], vec![9u8; 17000]),
        ],
        16384,
    );
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(
        out.code, 0,
        "mixed tree must verify: {} {}",
        out.stdout, out.stderr
    );
}

#[test]
fn flat_multi_file_tree_verifies() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[
            V2Entry::file(&["a.bin"], vec![1u8; 1000]),
            V2Entry::file(&["b.bin"], vec![2u8; 2000]),
        ],
        16384,
    );
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(
        out.code, 0,
        "flat multi-file tree must verify: {}",
        out.stderr
    );
}

#[test]
fn empty_file_only_torrent_verifies() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = v2_torrent(dir, "test", &[V2Entry::file(&["empty.bin"], vec![])], 16384);
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(
        out.code, 0,
        "empty-only must verify trivially: {}",
        out.stderr
    );
}

#[test]
fn missing_file_reports_and_fails() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![5u8; 1000];
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[V2Entry::missing(&["gone.bin"], content)],
        16384,
    );
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--no-progress".as_ref()]);
    assert_eq!(out.code, 1);
    assert!(
        out.stdout.contains("missing"),
        "got: {}{}",
        out.stdout,
        out.stderr
    );
}

#[test]
fn zero_repair_overwrites_dirty_preallocation() {
    let tmp = tmpdir();
    let dir = tmp.path();
    // payload genuinely is zeros: a correct zero-filled file verifies,
    // and a dirty one repairs
    let content = vec![0u8; 20000];
    let (torrent, paths) = v2_torrent(dir, "test", &[V2Entry::file(&["z.bin"], content)], 16384);
    corrupt(&paths[0], 100, &[0x55; 64]);
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--overwrite-empty-pieces".as_ref(),
        ],
    );
    assert_eq!(
        out.code, 0,
        "repair must succeed: {}{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("successfully overwritten"),
        "got: {}",
        out.stdout
    );
    // the file on disk is zeros again
    assert!(std::fs::read(&paths[0]).unwrap().iter().all(|&b| b == 0));
}

#[test]
fn mark_incomplete_renames_corrupted_v2_file() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![8u8; 3000];
    let (torrent, paths) = v2_torrent(dir, "test", &[V2Entry::file(&["m.bin"], content)], 16384);
    corrupt(&paths[0], 10, &[0x11; 20]);
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--mark-incomplete".as_ref(),
        ],
    );
    assert_eq!(out.code, 1);
    assert!(dir.join("incomplete.m.bin").exists(), "file must be marked");
}

#[test]
fn json_carries_piece_indices_for_v2() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![4u8; 40000];
    let (torrent, paths) = v2_torrent(dir, "test", &[V2Entry::file(&["big.bin"], content)], 16384);
    corrupt(&paths[0], 20000, &[0xee; 16]);
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--json".as_ref(),
            "--continue-on-error".as_ref(),
        ],
    );
    assert_eq!(out.code, 1);
    let doc: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(doc["result"]["mismatched_pieces"], serde_json::json!([1]));
}

#[test]
fn batch_mode_verifies_v2_torrents() {
    // batch resolves each torrent's payload beside the torrent file:
    // rooted v2 trees look for their root directory right there
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[V2Entry::file(&["root", "f.bin"], vec![1u8; 1000])],
        16384,
    );
    // the builder writes test.torrent beside the root/ tree already;
    // batch just needs the directory as positional
    assert!(torrent.torrent.exists());
    let out = btchk(
        dir,
        [
            "--batch".as_ref(),
            dir.as_os_str(),
            "--no-progress".as_ref(),
        ],
    );
    assert_eq!(
        out.code, 0,
        "batch must verify v2: {}{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("batch: 1/1 verified"),
        "got: {}",
        out.stdout
    );
}

#[test]
fn orphan_scan_works_for_rooted_v2() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[V2Entry::file(&["root", "f.bin"], vec![1u8; 100])],
        16384,
    );
    // plant an orphan inside the payload root (the torrent name dir)
    std::fs::write(dir.join("test").join("stray.bin"), b"stray").unwrap();
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--list-orphans".as_ref(),
        ],
    );
    assert!(
        out.stdout.contains("stray.bin"),
        "orphan must be found: {}",
        out.stdout
    );
}

#[test]
fn orphan_scan_refused_for_bare_single_file_v2() {
    // same rule as v1: a bare single file has no dedicated directory to
    // scan, and scanning its parent would flag unrelated siblings
    let tmp = tmpdir();
    let dir = tmp.path();
    let (torrent, _) = v2_torrent(
        dir,
        "test",
        &[V2Entry::file(&["loose.bin"], vec![1u8; 100])],
        16384,
    );
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--list-orphans".as_ref(),
        ],
    );
    assert_eq!(out.code, 1);
    assert!(
        out.stdout.contains("dedicated root directory"),
        "got: {}",
        out.stdout
    );
}

#[test]
fn zero_repair_correct_for_nonfinal_small_file() {
    // Regression test: a small file's piece is globally non-final when
    // more files follow, so the grid geometry reports a full piece
    // length - but the zero-repair reference must hash the file's REAL
    // byte count or the comparison silently never triggers.
    let tmp = tmpdir();
    let dir = tmp.path();
    let zeros_content = vec![0u8; 5000];
    let (torrent, paths) = v2_torrent(
        dir,
        "test",
        &[
            V2Entry::file(&["root", "azeros.bin"], zeros_content),
            V2Entry::file(&["root", "zother.bin"], vec![3u8; 1000]),
        ],
        16384,
    );
    corrupt(&paths[0], 100, &[0x77; 32]);
    let out = btchk(
        dir,
        [
            torrent.torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--overwrite-empty-pieces".as_ref(),
        ],
    );
    assert_eq!(
        out.code, 0,
        "repair must trigger and verify: {}{}",
        out.stdout, out.stderr
    );
    assert!(
        out.stdout.contains("successfully overwritten"),
        "got: {}",
        out.stdout
    );
}

#[test]
fn json_reports_format_version_and_piece_count() {
    let tmp = tmpdir();
    let dir = tmp.path();
    let content = vec![6u8; 40000];
    let (torrent, _) = v2_torrent(dir, "test", &[V2Entry::file(&["f.bin"], content)], 16384);
    let out = btchk(dir, [torrent.torrent.as_os_str(), "--json".as_ref()]);
    assert_eq!(out.code, 0);
    let doc: serde_json::Value = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(doc["torrent"]["format_version"], 2);
    assert_eq!(doc["torrent"]["pieces"], 3);
    assert_eq!(doc["result"]["pieces"]["verified"], 3);
}
