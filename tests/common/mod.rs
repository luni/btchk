//! Shared helpers for integration tests: bencode encoding, torrent builders
//! and running the compiled `btchk` binary in a temporary directory.
//!
//! Compiled into every test binary; not all helpers are used by each.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha1::{Digest, Sha1};

pub const PIECE: usize = 16384;

#[derive(Debug, Clone)]
pub enum BVal {
    I(i64),
    S(Vec<u8>),
    L(Vec<BVal>),
    D(Vec<(Vec<u8>, BVal)>),
}

impl BVal {
    pub fn s(text: &str) -> Self {
        Self::S(text.as_bytes().to_vec())
    }
}

pub fn encode(value: &BVal) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_into(value: &BVal, out: &mut Vec<u8>) {
    match value {
        BVal::I(v) => out.extend_from_slice(format!("i{v}e").as_bytes()),
        BVal::S(bytes) => {
            out.extend_from_slice(format!("{}:", bytes.len()).as_bytes());
            out.extend_from_slice(bytes);
        }
        BVal::L(items) => {
            out.push(b'l');
            for item in items {
                encode_into(item, out);
            }
            out.push(b'e');
        }
        BVal::D(pairs) => {
            out.push(b'd');
            for (key, value) in pairs {
                encode_into(&BVal::S(key.clone()), out);
                encode_into(value, out);
            }
            out.push(b'e');
        }
    }
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().into()
}

fn pieces_for(data: &[u8], piece_length: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in data.chunks(piece_length.max(1)) {
        out.extend_from_slice(&sha1(chunk));
    }
    out
}

fn info_dict(
    name: &str,
    piece_length: usize,
    extra: Vec<(Vec<u8>, BVal)>,
    pieces: Vec<u8>,
) -> BVal {
    let mut pairs = vec![
        (b"name".to_vec(), BVal::s(name)),
        (b"piece length".to_vec(), BVal::I(piece_length as i64)),
        (b"pieces".to_vec(), BVal::S(pieces)),
    ];
    pairs.extend(extra);
    BVal::D(pairs)
}

fn write_torrent(dir: &Path, file_name: &str, info: BVal) -> PathBuf {
    let path = dir.join(file_name);
    fs::write(&path, encode(&BVal::D(vec![(b"info".to_vec(), info)]))).unwrap();
    path
}

/// Single-file torrent plus its payload file. Returns (torrent, payload).
pub fn single_file(
    dir: &Path,
    name: &str,
    content: &[u8],
    piece_length: usize,
) -> (PathBuf, PathBuf) {
    let payload = dir.join(name);
    fs::write(&payload, content).unwrap();
    let info = info_dict(
        name,
        piece_length,
        vec![(b"length".to_vec(), BVal::I(content.len() as i64))],
        pieces_for(content, piece_length),
    );
    (write_torrent(dir, "test.torrent", info), payload)
}

/// Single-file torrent without writing the payload.
#[allow(dead_code)]
/// Probe whether an I/O mode works on this filesystem: O_DIRECT may be
/// unsupported on tmpfs and is Linux-only by design, so engine-matrix
/// tests must detect support at runtime rather than assume the platform.
pub fn mode_supported(dir: &Path, mode: &str) -> bool {
    let (torrent, _) = single_file(dir, "probe.bin", b"probe-data", 16384);
    let out = btchk(
        dir,
        [
            torrent.as_os_str(),
            "--no-progress".as_ref(),
            "--io-mode".as_ref(),
            mode.as_ref(),
        ],
    );
    if !out.ok() && out.stdout.contains("not supported") {
        return false;
    }
    out.ok()
}

pub fn single_file_torrent_only(
    dir: &Path,
    name: &str,
    len: usize,
    piece_length: usize,
) -> PathBuf {
    let info = info_dict(
        name,
        piece_length,
        vec![(b"length".to_vec(), BVal::I(len as i64))],
        vec![0u8; 20 * len.div_ceil(piece_length)],
    );
    write_torrent(dir, "test.torrent", info)
}

pub struct MultiEntry {
    pub components: Vec<String>,
    pub content: Vec<u8>,
    /// BEP47 padding: contributes zeros to pieces; file is never read.
    pub padding: bool,
    /// Write the file to disk (false for padding or intentionally missing).
    pub write: bool,
}

impl MultiEntry {
    pub fn file(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            padding: false,
            write: true,
        }
    }

    #[allow(dead_code)]
    pub fn padding(components: &[&str], len: usize) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content: vec![0; len],
            padding: true,
            write: false,
        }
    }

    pub fn missing(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            padding: false,
            write: false,
        }
    }
}

/// Multi-file torrent rooted at `dir/<root>`. Returns (torrent, root dir).
pub fn multi_file(
    dir: &Path,
    root: &str,
    entries: &[MultiEntry],
    piece_length: usize,
) -> (PathBuf, PathBuf) {
    let root_dir = dir.join(root);
    let mut stream = Vec::new();
    let mut files = Vec::new();
    for entry in entries {
        if entry.padding {
            stream.extend_from_slice(&vec![0u8; entry.content.len()]);
        } else {
            stream.extend_from_slice(&entry.content);
        }
        let mut file_pairs = vec![
            (b"length".to_vec(), BVal::I(entry.content.len() as i64)),
            (
                b"path".to_vec(),
                BVal::L(entry.components.iter().map(|c| BVal::s(c)).collect()),
            ),
        ];
        if entry.padding {
            file_pairs.push((b"attr".to_vec(), BVal::s("p")));
        }
        files.push(BVal::D(file_pairs));
        if entry.write {
            let path = entry
                .components
                .iter()
                .fold(root_dir.clone(), |p, c| p.join(c));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &entry.content).unwrap();
        }
    }
    let info = info_dict(
        root,
        piece_length,
        vec![(b"files".to_vec(), BVal::L(files))],
        pieces_for(&stream, piece_length),
    );
    (write_torrent(dir, "test.torrent", info), root_dir)
}

/// v2 torrent entry: payload file at tree path with content.
pub struct V2Entry {
    pub components: Vec<String>,
    pub content: Vec<u8>,
    pub write: bool,
}

impl V2Entry {
    pub fn file(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            write: true,
        }
    }

    #[allow(dead_code)]
    pub fn missing(components: &[&str], content: Vec<u8>) -> Self {
        Self {
            components: components.iter().map(|s| s.to_string()).collect(),
            content,
            write: false,
        }
    }
}

/// Merkle hashes for one v2 file: the pieces root over the file's own
/// padded width, plus piece-width subtree roots per piece for files
/// larger than one piece. Uses the crate's cross-validated merkle
/// implementation - parsing tests validate structure, not merkle math.
pub fn v2_file_hashes(content: &[u8], piece_length: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    use btchk::merkle::{MerkleHasher, file_width, piece_width};
    let width = piece_width(piece_length as u64);
    let mut layer = Vec::new();
    for chunk in content.chunks(piece_length) {
        let mut hasher = MerkleHasher::new();
        hasher.feed(chunk);
        layer.push(hasher.finish(width));
    }
    let mut hasher = MerkleHasher::new();
    hasher.feed(content);
    let root = hasher.finish(file_width(content.len() as u64));
    (root, layer)
}

pub fn v2_leaf(length: usize, pieces_root: Option<[u8; 32]>) -> BVal {
    let mut leaf = vec![(b"length".to_vec(), BVal::I(length as i64))];
    if let Some(root) = pieces_root {
        leaf.push((b"pieces root".to_vec(), BVal::S(root.to_vec())));
    }
    BVal::D(vec![(b"".to_vec(), BVal::D(leaf))])
}

/// Insert a file leaf into the nested file-tree structure.
pub fn tree_insert(node: &mut Vec<(Vec<u8>, BVal)>, components: &[String], leaf: BVal) {
    let key = components[0].as_bytes().to_vec();
    if components.len() == 1 {
        node.push((key, leaf));
        return;
    }
    if let Some((_, existing)) = node.iter_mut().find(|(k, _)| *k == key) {
        if let BVal::D(children) = existing {
            tree_insert(children, &components[1..], leaf);
            return;
        }
        panic!("tree structure conflict in test builder");
    }
    let mut children = Vec::new();
    tree_insert(&mut children, &components[1..], leaf);
    node.push((key, BVal::D(children)));
}

/// Sort a tree recursively into canonical bencode key order.
pub fn tree_sort(node: &mut [(Vec<u8>, BVal)]) {
    node.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, value) in node.iter_mut() {
        if let BVal::D(children) = value {
            tree_sort(children);
        }
    }
}

/// Where v2 payloads resolve: under the torrent name for everything
/// except a single file sitting at the tree root, matching the
/// libtorrent layout model btchk implements.
fn payload_base(dir: &Path, name: &str, entries: &[V2Entry]) -> PathBuf {
    let bare_single = entries.len() == 1 && entries[0].components.len() == 1;
    if bare_single {
        dir.to_path_buf()
    } else {
        dir.join(name)
    }
}

pub struct V2Torrent {
    pub torrent: PathBuf,
    /// Info pairs plus top-level extras, exposed for mutation tests.
    pub raw: Vec<u8>,
}

/// Build a pure v2 torrent plus payload files. The tree is shaped
/// exactly by the entry components - callers control rooted/rootless
/// layout by sharing or not sharing leading components.
pub fn v2_torrent(
    dir: &Path,
    name: &str,
    entries: &[V2Entry],
    piece_length: usize,
) -> (V2Torrent, Vec<PathBuf>) {
    let mut tree: Vec<(Vec<u8>, BVal)> = Vec::new();
    let mut layers: Vec<(Vec<u8>, BVal)> = Vec::new();
    let mut paths = Vec::new();
    for entry in entries {
        let (root, layer) = if entry.content.is_empty() {
            (None, Vec::new())
        } else {
            let (root, layer) = v2_file_hashes(&entry.content, piece_length);
            (Some(root), layer)
        };
        tree_insert(
            &mut tree,
            &entry.components,
            v2_leaf(entry.content.len(), root),
        );
        if entry.content.len() > piece_length {
            let mut concat = Vec::new();
            for hash in &layer {
                concat.extend_from_slice(hash);
            }
            layers.push((root.unwrap().to_vec(), BVal::S(concat)));
        }
        if entry.write {
            let path = entry
                .components
                .iter()
                .fold(payload_base(dir, name, entries), |p, c| p.join(c));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &entry.content).unwrap();
            paths.push(path);
        }
    }
    tree_sort(&mut tree);
    layers.sort_by(|a, b| a.0.cmp(&b.0));
    let info = BVal::D(vec![
        (b"file tree".to_vec(), BVal::D(tree)),
        (b"meta version".to_vec(), BVal::I(2)),
        (b"name".to_vec(), BVal::s(name)),
        (b"piece length".to_vec(), BVal::I(piece_length as i64)),
    ]);
    let mut top = vec![(b"info".to_vec(), info)];
    if !layers.is_empty() {
        top.push((b"piece layers".to_vec(), BVal::D(layers)));
    }
    let raw = encode(&BVal::D(top));
    let path = dir.join("test.torrent");
    fs::write(&path, &raw).unwrap();
    (V2Torrent { torrent: path, raw }, paths)
}

pub struct Outcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Outcome {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
}

/// Run `btchk` with `cwd` as the working directory.
pub fn btchk<I, S>(cwd: &Path, args: I) -> Outcome
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let output = Command::new(env!("CARGO_BIN_EXE_btchk"))
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("failed to run btchk");
    Outcome {
        code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

pub fn tmpdir() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

pub fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}
