//! `--json` machine-readable output: schema shape, success and failure
//! documents, unicode handling and the human-output suppression contract.

mod common;

use common::{PIECE, btchk, single_file, tmpdir};

fn parse(outcome: &common::Outcome) -> serde_json::Value {
    serde_json::from_str(&outcome.stdout)
        .unwrap_or_else(|e| panic!("stdout is not valid json: {e}\nstdout: {}", outcome.stdout))
}

#[test]
fn json_success_document_shape() {
    let dir = tmpdir();
    single_file(dir.path(), "file.bin", &vec![7u8; 100_000], PIECE);
    let outcome = btchk(dir.path(), ["test.torrent", "--json"]);
    assert_eq!(outcome.code, 0, "stderr: {}", outcome.stderr);
    let doc = parse(&outcome);
    assert_eq!(doc["schema"], 1);
    assert_eq!(doc["tool"]["name"], "btchk");
    assert!(doc["tool"]["version"].is_string());
    let expected_pieces = 100_000usize.div_ceil(PIECE);
    assert_eq!(doc["torrent"]["pieces"], expected_pieces);
    assert_eq!(doc["result"]["success"], true);
    assert_eq!(doc["result"]["pieces"]["verified"], expected_pieces);
    assert_eq!(doc["result"]["pieces"]["total"], expected_pieces);
    assert_eq!(doc["result"]["mismatched_pieces"], serde_json::json!([]));
    // orphans absent outside orphan mode
    assert!(doc["result"]["orphans"].is_null());
    assert!(doc["error"].is_null());
}

#[test]
fn json_corruption_reports_piece_indices() {
    let dir = tmpdir();
    let content = vec![9u8; 100_000];
    let (_, path) = single_file(dir.path(), "file.bin", &content, PIECE);
    // corrupt the second piece (PIECE is 64 KiB in test fixtures)
    let mut corrupted = content.clone();
    corrupted[PIECE + 10] ^= 0xff;
    std::fs::write(&path, &corrupted).unwrap();
    let outcome = btchk(
        dir.path(),
        ["test.torrent", "--json", "--continue-on-error"],
    );
    assert_eq!(outcome.code, 1);
    let doc = parse(&outcome);
    assert_eq!(doc["result"]["success"], false);
    assert_eq!(doc["result"]["mismatched_pieces"], serde_json::json!([1]));
    assert_eq!(doc["result"]["pieces"]["mismatched"], 1);
}

#[test]
fn json_missing_file_documented() {
    let dir = tmpdir();
    let (_, path) = single_file(dir.path(), "file.bin", &vec![1u8; 100_000], PIECE);
    std::fs::remove_file(&path).unwrap();
    let outcome = btchk(
        dir.path(),
        ["test.torrent", "--json", "--continue-on-error"],
    );
    assert_eq!(outcome.code, 1);
    let doc = parse(&outcome);
    let missing = doc["result"]["files"]["missing"].as_array().unwrap();
    assert_eq!(missing.len(), 1);
    assert!(missing[0].as_str().unwrap().ends_with("file.bin"));
}

#[test]
fn json_malformed_torrent_is_error_document() {
    let dir = tmpdir();
    std::fs::write(dir.path().join("bad.torrent"), b"garbage").unwrap();
    let outcome = btchk(dir.path(), ["bad.torrent", "--json"]);
    assert_eq!(outcome.code, 1);
    let doc = parse(&outcome);
    assert!(doc["error"]["message"].is_string());
    assert!(doc["result"].is_null());
    assert!(doc["torrent"].is_null());
}

#[test]
fn json_missing_torrent_is_error_document() {
    let dir = tmpdir();
    let outcome = btchk(dir.path(), ["nope.torrent", "--json"]);
    assert_eq!(outcome.code, 1);
    let doc = parse(&outcome);
    assert!(
        doc["error"]["message"]
            .as_str()
            .unwrap()
            .contains("nope.torrent")
    );
}

#[test]
fn json_suppresses_human_stdout() {
    let dir = tmpdir();
    single_file(dir.path(), "file.bin", &vec![7u8; 100_000], PIECE);
    let outcome = btchk(dir.path(), ["test.torrent", "--json"]);
    assert!(!outcome.stdout.contains("Verification successful"));
    // the io resolution diagnostic stays on stderr
    assert!(
        outcome.stderr.contains("io: reader="),
        "stderr: {}",
        outcome.stderr
    );
}

// linux-only: APFS (macOS) rejects invalid-UTF8 byte sequences at file
// creation, and Windows has no raw-bytes filename concept at all - the
// premise only exists on filesystems with arbitrary-byte filenames
#[cfg(target_os = "linux")]
#[test]
fn json_non_utf8_orphan_filename_does_not_crash() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tmpdir();
    common::multi_file(
        dir.path(),
        "data",
        &[common::MultiEntry::file(&["sub", "a.bin"], vec![5u8; 1000])],
        PIECE,
    );
    // non-UTF8 orphan name inside the payload tree
    let root = dir.path().join("data");
    let raw = std::ffi::OsStr::from_bytes(b"orphan-\xff\xfe.bin");
    std::fs::write(root.join(raw), b"x").unwrap();
    let outcome = btchk(dir.path(), ["test.torrent", "--json", "--list-orphans"]);
    assert_eq!(outcome.code, 0, "stderr: {}", outcome.stderr);
    let doc = parse(&outcome);
    // deliberate conservative design: unidentifiable (non-UTF8) names are
    // ambiguous, never deletable - and must survive json serialization lossily
    let ambiguous = doc["result"]["orphans"]["ambiguous"].as_array().unwrap();
    assert_eq!(
        ambiguous.len(),
        1,
        "non-UTF8 orphan must appear lossily in ambiguous: {ambiguous:?}"
    );
    assert_eq!(doc["result"]["orphans"]["complete"], true);
    assert_eq!(doc["result"]["dry_run"], false);
}

#[test]
fn json_dry_run_delete_is_attributed() {
    let dir = tmpdir();
    common::multi_file(
        dir.path(),
        "data",
        &[common::MultiEntry::file(&["a.bin"], vec![5u8; 1000])],
        PIECE,
    );
    std::fs::write(dir.path().join("data").join("stray.bin"), b"x").unwrap();
    let outcome = btchk(
        dir.path(),
        ["test.torrent", "--json", "--delete-orphans", "--dry-run"],
    );
    assert_eq!(outcome.code, 0, "stderr: {}", outcome.stderr);
    let doc = parse(&outcome);
    assert_eq!(doc["result"]["dry_run"], true);
    assert_eq!(doc["result"]["orphans"]["deleted"], 1);
    // nothing actually deleted
    assert!(dir.path().join("data").join("stray.bin").exists());
}
