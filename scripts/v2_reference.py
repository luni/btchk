#!/usr/bin/env python3
"""Independent BEP52 merkle-tree reference implementation.

Exists to cross-check the Rust implementation in src/merkle.rs: two
independently written implementations agreeing on hundreds of geometries
is the correctness evidence, since the python-legacy oracle predates v2
support entirely.

Spec rules encoded here (BEP52):
- leaves are SHA-256 of 16 KiB blocks; the final block may be shorter
- the tree is binary; leaves beyond end-of-file are 32 literal ZERO BYTES
  (not hashes of zeros)
- the file's leaf sequence is padded to a power of two
- a piece subtree always spans piece_length/16KiB leaf slots (itself a
  power of two), real blocks first, zero leaves for the rest
- files larger than the piece length carry a piece layer: the piece-width
  subtree hashes for subtrees covering any real data, in order
- the pieces root combines the full padded tree; equivalently the piece
  layer hashes padded with synthetic zero-piece roots combine to it
"""

import hashlib
import math
import sys

BLOCK = 16384
ZERO_LEAF = bytes(32)


def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_count(length):
    return max(1, math.ceil(length / BLOCK)) if length else 0


def padded_pow2(n):
    p = 1
    while p < n:
        p *= 2
    return p


def leaves(data):
    out = []
    for off in range(0, len(data), BLOCK):
        out.append(sha256(data[off:off + BLOCK]))
    return out


def combine(nodes):
    """Combine one tree layer upward; len(nodes) must be a power of two."""
    while len(nodes) > 1:
        nodes = [sha256(nodes[i] + nodes[i + 1]) for i in range(0, len(nodes), 2)]
    return nodes[0]


def file_root(data):
    """Root of a file's full merkle tree (width = its own padded leaf count)."""
    lv = leaves(data)
    if not lv:
        raise ValueError("empty files carry no pieces root")
    width = padded_pow2(len(lv))
    lv.extend([ZERO_LEAF] * (width - len(lv)))
    return combine(lv)


def piece_width_blocks(piece_length):
    assert piece_length % BLOCK == 0 or piece_length >= BLOCK
    return piece_length // BLOCK


def piece_root(data, piece_length):
    """Root of one piece's full-width subtree: real blocks then zero leaves
    up to piece width. `data` is the piece's actual content (possibly short)."""
    width = piece_width_blocks(piece_length)
    lv = leaves(data)
    assert len(lv) <= width, f"piece data {len(data)} exceeds width {width}"
    lv.extend([ZERO_LEAF] * (width - len(lv)))
    return combine(lv)


def zero_piece_root(piece_length):
    """Root of an all-zero piece - the synthetic padding node for combining
    piece layers toward the pieces root."""
    return piece_root(b"", piece_length)


def piece_layer(data, piece_length):
    """Concatenated piece hashes for a file: one per piece covering real data."""
    out = []
    for off in range(0, len(data), piece_length):
        out.append(piece_root(data[off:off + piece_length], piece_length))
    return b"".join(out)


def check_layer_consistency(layer_hashes, root, piece_length):
    """Verify piece-layer hashes combine up to the pieces root (metadata
    self-consistency): pad with synthetic zero-piece roots to a power of two."""
    nodes = [layer_hashes[i:i + 32] for i in range(0, len(layer_hashes), 32)]
    width = padded_pow2(len(nodes)) if nodes else 1
    zero = zero_piece_root(piece_length)
    nodes.extend([zero] * (width - len(nodes)))
    return combine(nodes) == root


def main():
    # emit test vectors: deterministic content per size, hex-encoded roots
    import json
    out = []
    piece_lengths = [16384, 32768, 65536, 262144]
    sizes = [0, 1, 100, 16383, 16384, 16385, 32768, 40000, 65536, 65537,
             100000, 131072, 200000, 262144, 300000, 524288]
    # randomized geometries: the boundary list above pins the traps,
    # randomness sweeps the space between them
    import random
    rng = random.Random(20240521)
    sizes += [rng.randrange(1, 400000) for _ in range(60)]
    for pl in piece_lengths:
        for size in sizes:
            if size == 0:
                continue
            data = bytes((i * 7 + size) % 256 for i in range(size))
            entry = {
                "size": size,
                "piece_length": pl,
                "file_root": file_root(data).hex(),
                "pieces": [piece_root(data[o:o + pl], pl).hex()
                           for o in range(0, len(data), pl)],
                "zero_piece_root": zero_piece_root(pl).hex(),
            }
            if len(data) > pl:
                layer = piece_layer(data, pl)
                entry["layer_consistent"] = check_layer_consistency(
                    layer, bytes.fromhex(entry["file_root"]), pl)
            out.append(entry)
    json.dump(out, open(sys.argv[1] if len(sys.argv) > 1 else "/dev/stdout", "w"))


if __name__ == "__main__":
    main()
