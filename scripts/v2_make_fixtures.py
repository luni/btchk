#!/usr/bin/env python3
"""Generate the committed libtorrent fixture set for tests/v2libtorrent.rs.

Run inside the uv venv with libtorrent: fixtures capture real production
merkle trees and layouts so the suite validates against the reference
implementation without needing it at test time."""
import os
import sys

import libtorrent as lt

OUT = "/home/stefan/github/btchk/tests/fixtures/v2libtorrent"


def varied(size):
    return bytes((i * 7 + size) % 256 for i in range(size))


def write_case(name, files, piece_size):
    """Write one fixture: download-layout payloads plus the torrent."""
    casedir = os.path.join(OUT, name)
    os.makedirs(casedir, exist_ok=True)
    # clean prior content deterministically
    for root, dirs, fnames in os.walk(casedir, topdown=False):
        for fn in fnames:
            os.unlink(os.path.join(root, fn))
        for d in dirs:
            os.rmdir(os.path.join(root, d))

    create_dir = os.path.join(casedir, "_create")
    for rel, content in files:
        path = os.path.join(create_dir, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(content)

    fs = lt.file_storage()
    for rel, content in files:
        fs.add_file(rel, len(content))
    ct = lt.create_torrent(fs, piece_size, lt.create_torrent_flags_t.v2_only)
    ct.set_creator("btchk-fixture")
    lt.set_piece_hashes(ct, create_dir)
    data = lt.bencode(ct.generate())

    # place payloads where libtorrent's own file_path() resolves them
    ti = lt.torrent_info(data)
    contents = {rel: content for rel, content in files}
    for i in range(ti.num_files()):
        fp = ti.files().file_path(i)
        if "/.pad/" in fp or fp.startswith(".pad/"):
            continue
        match = next((rel for rel in contents
                      if fp.endswith(rel) or os.path.basename(fp) == os.path.basename(rel)), None)
        assert match, f"cannot map {fp}"
        target = os.path.join(casedir, fp)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "wb") as f:
            f.write(contents[match])

    with open(os.path.join(casedir, "test.torrent"), "wb") as f:
        f.write(data)

    # drop the creation layout - fixtures keep only the download layout
    import shutil
    shutil.rmtree(create_dir)
    print(f"  {name}: written")


cases = [
    ("small-single", [("file.bin", varied(5000))], 16384),
    ("big-multipiece", [("big.bin", varied(100000))], 16384),
    ("exact-two-pieces", [("big.bin", varied(32768))], 16384),
    ("larger-piece-length", [("big.bin", varied(150000))], 65536),
    ("multi-mixed", [
        ("payload_root/small.bin", varied(100)),
        ("payload_root/big.bin", varied(50000)),
        ("payload_root/sub/nested.bin", varied(17000)),
    ], 16384),
    ("nested-single", [("payload_root/sub/file.bin", varied(4000))], 16384),
    ("empty-plus-data", [
        ("payload_root/empty.bin", b""),
        ("payload_root/data.bin", varied(3000)),
    ], 16384),
]

for name, files, pl in cases:
    write_case(name, files, pl)
print("fixture set complete")
