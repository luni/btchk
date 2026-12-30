#!/usr/bin/env python3
"""Generate the committed seed corpus for the cargo-fuzz targets.

Seeds mix valid torrents (deep structural coverage) with near-valid
malformed inputs that steer mutations toward validation edges. Kept
small: libfuzzer mutates compact inputs faster, and piece-hash bulk
adds no structural coverage.
"""

import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "fuzz" / "corpus"


def enc(x):
    if isinstance(x, int):
        return b"i%de" % x
    if isinstance(x, bytes):
        return str(len(x)).encode() + b":" + x
    if isinstance(x, list):
        return b"l" + b"".join(enc(i) for i in x) + b"e"
    if isinstance(x, dict):
        return b"d" + b"".join(enc(k) + enc(v) for k, v in sorted(x.items())) + b"e"
    raise TypeError(x)


def torrent(info, extras=None):
    root = {b"info": info, b"announce": b"http://x/"}
    if extras:
        root.update(extras)
    return enc(root)


def single(name, size, piece_len=16384):
    pieces = b"".join(
        hashlib.sha1(bytes([i])).digest() for i in range(-(-size // piece_len)) or [0]
    )
    if size == 0:
        pieces = b""
    return {
        b"name": name,
        b"piece length": piece_len,
        b"length": size,
        b"pieces": pieces.ljust(-(-size // piece_len) * 20 if size else 0, b"\0"),
    }


def multi(name, files, piece_len=16384):
    total = sum(length for _, length, *rest in files)
    count = -(-total // piece_len) if total else 0
    pieces = bytes(count * 20)
    entries = []
    for spec in files:
        path, length = spec[0], spec[1]
        entry = {b"length": length, b"path": [c.encode() if isinstance(c, str) else c for c in path]}
        if len(spec) > 2 and spec[2] == "p":
            entry[b"attr"] = b"p"
        entries.append(entry)
    return {b"name": name, b"piece length": piece_len, b"files": entries, b"pieces": pieces}


def write(target, name, data):
    d = ROOT / target
    d.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(data)


def wipe_own_seeds(target, names):
    """Remove only the seeds this script writes.

    Never wipe the whole corpus directory: fuzzing sessions grow it with
    coverage-distinct units, and regenerating seeds must not destroy that
    accumulated coverage.
    """
    for name in names:
        path = ROOT / target / name
        if path.exists():
            path.unlink()


def main():

    # --- metainfo_parse seeds: full torrents, valid and near-valid ---
    m = [
        ("valid-single", torrent(single(b"file.bin", 100_000))),
        ("valid-single-empty", torrent(single(b"empty.bin", 0))),
        ("valid-single-1byte", torrent(single(b"x", 1))),
        ("valid-multi", torrent(multi(b"root", [(["a", "b.bin"], 50_000), (["c.bin"], 20_000)]))),
        ("valid-multi-padding", torrent(multi(b"root", [
            (["data.bin"], 16_000),
            (["_____padding_file_0"], 384, "p"),
            (["more.bin"], 100),
        ]))),
        ("valid-unicode-name", torrent(single("dta-üñí-文件.bin".encode(), 1000))),
        ("valid-deep-multi", torrent(multi(b"root", [(["a", "b", "c", "d", "e.bin"], 100)]))),
        ("valid-large-piece-length", torrent(single(b"big.bin", 1000, piece_len=1 << 24))),
        ("valid-many-files", torrent(multi(b"root", [([f"f{i}.bin"], 100) for i in range(50)]))),
        # hybrid carries v1 inventory AND v2 keys: the parser's v2_only
        # detection must not reject it, verification flows through v1
        ("hybrid-v2-shaped", torrent(
            single(b"file.bin", 1000)
            | {b"meta version": 2, b"file tree": {b"file.bin": {b"": {b"length": 1000}}}},
        )),
        ("malformed-truncated", torrent(single(b"file.bin", 1000))[:-10]),
        ("malformed-huge-length", torrent({
            b"name": b"x",
            b"piece length": 2,
            b"length": 2**64 - 1,
            b"pieces": b"\0" * 20,
        })),
        ("malformed-conflicting-paths", torrent(multi(b"root", [(["a"], 10), (["a", "b"], 10)]))),
        ("malformed-dup-keys", b"d4:infod4:name1:x4:name1:yee"),
        ("malformed-negative-length", torrent({
            b"name": b"x", b"piece length": 16384, b"length": -5, b"pieces": b"\0" * 20,
        })),
        ("malformed-unsafe-path", torrent(multi(b"root", [(["..", "evil"], 10)]))),
        ("malformed-both-length-files", torrent({
            b"name": b"x", b"piece length": 16384, b"length": 5,
            b"files": [{b"length": 5, b"path": [b"x"]}], b"pieces": b"\0" * 20,
        })),
        ("malformed-pieces-not-multiple", torrent({
            b"name": b"x", b"piece length": 16384, b"length": 5, b"pieces": b"\0" * 21,
        })),
        ("malformed-v2-only", torrent({
            b"name": b"x", b"meta version": 2, b"file tree": {},
        })),
    ]
    wipe_own_seeds("metainfo_parse", [name for name, _ in m])
    for name, data in m:
        write("metainfo_parse", name, data)

    # --- bencode_decode seeds: structural shapes, valid and broken ---
    b = [
        ("int", b"i42e"),
        ("int-negative", b"i-17e"),
        ("bytes", b"5:hello"),
        ("bytes-empty", b"0:"),
        ("list", b"li1ei2e1:xe"),
        ("dict", b"d1:ai1e1:b2:xye"),
        ("nested-deep-valid", b"l" * 100 + b"i1e" + b"e" * 100),
        ("nested-too-deep", b"l" * 200 + b"i1e" + b"e" * 200),
        ("dict-nested", b"d1:ad1:bd1:ci3eeee"),
        ("malformed-truncated-int", b"i42"),
        ("malformed-leading-zero", b"i042e"),
        ("malformed-neg-zero", b"i-0e"),
        ("malformed-overflow-int", b"i99999999999999999999999e"),
        ("malformed-huge-bytes-len", b"99999999999999999999:x"),
        ("malformed-dup-key", b"d1:ai1e1:ai2ee"),
        ("malformed-trailing", b"i1eX"),
        ("malformed-bad-key-type", b"di1e1:x1e"),
        ("torrent-shaped", torrent(single(b"f.bin", 1000))),
        ("binary-garbage", bytes(range(256))),
        ("empty", b""),
    ]
    wipe_own_seeds("bencode_decode", [name for name, _ in b])
    for name, data in b:
        write("bencode_decode", name, data)

    counts = {t.name: len(list(t.iterdir())) for t in ROOT.iterdir()}
    print("seed corpus written:", counts)


if __name__ == "__main__":
    main()
