//! Merkle tree correctness against the independent python reference
//! (scripts/v2_reference.py, vectors committed in tests/fixtures).
//! Two implementations agreeing across 300 geometries is the correctness
//! evidence for the spec's padding rules - the trap-laden part of BEP52.

use btchk::merkle::{MerkleHasher, file_width, layer_matches_root, piece_width, zero_piece_root};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn content(size: usize) -> Vec<u8> {
    // must match the reference generator exactly
    (0..size).map(|i| ((i * 7 + size) % 256) as u8).collect()
}

struct Vector {
    size: usize,
    piece_length: u64,
    file_root: [u8; 32],
    pieces: Vec<[u8; 32]>,
    zero_piece_root: [u8; 32],
}

fn vectors() -> Vec<Vector> {
    let data: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/v2vectors.json")).unwrap();
    data.as_array()
        .unwrap()
        .iter()
        .map(|e| Vector {
            size: e["size"].as_u64().unwrap() as usize,
            piece_length: e["piece_length"].as_u64().unwrap(),
            file_root: unhex(e["file_root"].as_str().unwrap()).try_into().unwrap(),
            pieces: e["pieces"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| unhex(p.as_str().unwrap()).try_into().unwrap())
                .collect(),
            zero_piece_root: unhex(e["zero_piece_root"].as_str().unwrap())
                .try_into()
                .unwrap(),
        })
        .collect()
}

#[test]
fn piece_roots_match_python_reference() {
    for v in vectors() {
        let data = content(v.size);
        let width = piece_width(v.piece_length);
        let mut offset = 0;
        for (i, expected) in v.pieces.iter().enumerate() {
            let end = (offset + v.piece_length as usize).min(data.len());
            let mut hasher = MerkleHasher::new();
            hasher.feed(&data[offset..end]);
            let root = hasher.finish(width);
            assert_eq!(
                &root, expected,
                "piece {i} size {} piece_length {}",
                v.size, v.piece_length
            );
            offset = end;
        }
    }
}

#[test]
fn file_roots_match_python_reference() {
    for v in vectors() {
        let data = content(v.size);
        let mut hasher = MerkleHasher::new();
        hasher.feed(&data);
        let root = hasher.finish(file_width(v.size as u64));
        assert_eq!(
            root, v.file_root,
            "file root size {} piece_length {}",
            v.size, v.piece_length
        );
    }
}

#[test]
fn zero_piece_roots_match_python_reference() {
    for v in vectors() {
        assert_eq!(
            zero_piece_root(piece_width(v.piece_length)),
            v.zero_piece_root,
            "zero piece root piece_length {}",
            v.piece_length
        );
    }
}

#[test]
fn piece_layers_combine_to_file_root() {
    // spec self-consistency: every big-file vector's piece hashes must
    // combine up to the file root through layer_matches_root
    for v in vectors() {
        if v.size as u64 <= v.piece_length {
            continue;
        }
        assert!(
            layer_matches_root(&v.pieces, &v.file_root, piece_width(v.piece_length)),
            "layer consistency size {} piece_length {}",
            v.size,
            v.piece_length
        );
    }
}

#[test]
fn streaming_feed_split_is_irrelevant() {
    // feeding the same bytes in odd-size chunks must yield identical roots
    // 50_000 bytes fits one 64 KiB piece (4 leaf slots)
    let data = content(50_000);
    for chunk in [1, 7, 4096, 16384, 16385, 50_000] {
        let mut hasher = MerkleHasher::new();
        for part in data.chunks(chunk) {
            hasher.feed(part);
        }
        let root = hasher.finish(piece_width(65536));
        let mut reference = MerkleHasher::new();
        reference.feed(&data);
        assert_eq!(root, reference.finish(piece_width(65536)), "chunk {chunk}");
    }
}
