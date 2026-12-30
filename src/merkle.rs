//! BEP52 SHA-256 merkle trees for BitTorrent v2 verification.
//!
//! Spec rules implemented here:
//! - leaves are SHA-256 of 16 KiB blocks; the final block may be shorter
//! - padding leaves beyond end-of-file are 32 literal zero bytes
//!   (not hashes of zeros)
//! - a piece subtree always spans piece_length/16KiB leaf slots (itself a
//!   power of two): real blocks first, zero leaves for the rest - piece
//!   width divides the file's padded power-of-two leaf count evenly, so
//!   this shape is uniform regardless of piece position
//! - small files (no piece layer) root over their own padded leaf width
//!   instead of piece width - THE correctness trap of the format

use sha2::{Digest as _, Sha256};

pub const BLOCK_SIZE: usize = 16384;
pub const HASH_LEN: usize = 32;
pub type Hash = [u8; HASH_LEN];

const ZERO_LEAF: Hash = [0u8; HASH_LEN];

fn sha256(data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// Combine one tree layer pairwise upward to a single root.
/// `nodes.len()` must be a power of two.
fn combine(mut nodes: Vec<Hash>) -> Hash {
    while nodes.len() > 1 {
        nodes = nodes
            .chunks_exact(2)
            .map(|pair| {
                let mut both = [0u8; HASH_LEN * 2];
                both[..HASH_LEN].copy_from_slice(&pair[0]);
                both[HASH_LEN..].copy_from_slice(&pair[1]);
                sha256(&both)
            })
            .collect();
    }
    nodes[0]
}

/// Smallest power of two >= n (n >= 1).
pub fn padded_pow2(n: usize) -> usize {
    n.next_power_of_two()
}

/// Streaming merkle hasher for piece content. Feed the piece's actual
/// bytes, then finish with the leaf width the tree must span: padding
/// leaves up to that width are zero-filled per spec.
pub struct MerkleHasher {
    block: Vec<u8>,
    leaves: Vec<Hash>,
}

impl MerkleHasher {
    pub fn new() -> Self {
        Self {
            block: Vec::with_capacity(BLOCK_SIZE),
            leaves: Vec::new(),
        }
    }

    pub fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let room = BLOCK_SIZE - self.block.len();
            let take = room.min(data.len());
            self.block.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.block.len() == BLOCK_SIZE {
                self.leaves.push(sha256(&self.block));
                self.block.clear();
            }
        }
    }

    /// Nothing fed yet counts as nothing: hashing zero bytes yields the
    /// zero-width tree of padding leaves, used for synthetic zero pieces.
    fn flush_partial(&mut self) {
        if !self.block.is_empty() {
            self.leaves.push(sha256(&self.block));
            self.block.clear();
        }
    }

    /// Root of the tree padded with zero leaves up to `width` leaf slots.
    /// Width must be a power of two and at least the number of real leaves.
    pub fn finish(&mut self, width: usize) -> Hash {
        self.flush_partial();
        debug_assert!(width.is_power_of_two(), "tree width must be a power of two");
        debug_assert!(
            self.leaves.len() <= width,
            "fed {} blocks but width is {width}",
            self.leaves.len()
        );
        let mut nodes = std::mem::take(&mut self.leaves);
        nodes.resize(width, ZERO_LEAF);
        combine(nodes)
    }

    pub fn reset(&mut self) {
        self.block.clear();
        self.leaves.clear();
    }
}

impl Default for MerkleHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Leaf width of a full piece: piece_length / 16 KiB. Always a power of
/// two since both are (piece length >= 16 KiB enforced at parse).
pub fn piece_width(piece_length: u64) -> usize {
    (piece_length / BLOCK_SIZE as u64) as usize
}

/// Leaf width of a file's own tree: its block count padded to a power of
/// two. Differs from piece width for files smaller than one piece.
pub fn file_width(length: u64) -> usize {
    let blocks = length.div_ceil(BLOCK_SIZE as u64).max(1) as usize;
    padded_pow2(blocks)
}

/// Root of a synthetic all-zero piece of the given width: the padding
/// node used when combining piece layers toward the pieces root, and the
/// reference hash for zero-piece repair. Computed directly rather than
/// streamed - the tree over identical zero leaves collapses by level.
pub fn zero_piece_root(width: usize) -> Hash {
    debug_assert!(width.is_power_of_two());
    let mut node = ZERO_LEAF;
    let mut level = width;
    while level > 1 {
        let mut both = [0u8; HASH_LEN * 2];
        both[..HASH_LEN].copy_from_slice(&node);
        both[HASH_LEN..].copy_from_slice(&node);
        node = sha256(&both);
        level /= 2;
    }
    node
}

/// Parse-time consistency check: piece-layer hashes must combine up to
/// the pieces root. Missing siblings are synthetic zero-piece roots of
/// the torrent's piece width - the layer omits hashes that cover
/// exclusively beyond-EOF data per spec. The pad target padded_pow2(len)
/// provably equals the file tree's piece-slot count: real entries are
/// ceil(len/piece_length) and the slot count pow2(blocks)/piece_width
/// is the same power of two by ceil/power-of-two division algebra.
pub fn layer_matches_root(layer: &[Hash], root: &Hash, piece_width: usize) -> bool {
    if layer.is_empty() {
        return false;
    }
    let width = padded_pow2(layer.len());
    let zero = zero_piece_root(piece_width);
    let mut nodes = layer.to_vec();
    nodes.resize(width, zero);
    combine(nodes) == *root
}
