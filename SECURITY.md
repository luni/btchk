# Security policy

Report suspected vulnerabilities privately through the "Report a vulnerability" button on the repository's Security tab, or by mail to lunix@mirkx.org. Please do not open public issues for undisclosed security problems.

btchk parses untrusted `.torrent` metadata and can rename, overwrite or delete payload files depending on the flags given. The interesting attack surface is a maliciously crafted manifest: path escapes, symlink tricks, ambiguous paths. Crashes, wrong verification results and unintended file operations caused by malformed input are in scope. Weaknesses of the torrent format itself (SHA-1 piece hashes) are inherent and out of scope - verify only manifests you trust.

The bencode/metainfo parser is fuzzed continuously: weekly time-boxed
cargo-fuzz runs in CI with a committed seed corpus, both for panic-freedom
and for the validation invariants accepted manifests must satisfy.

Only the latest release is supported.
