#![no_main]

use libfuzzer_sys::fuzz_target;

// Pure structural invariant: decoding arbitrary bytes must never panic,
// overflow or recurse unchecked. All validation failures belong in the
// error type, not in implicit panics.
fuzz_target!(|data: &[u8]| {
    let _ = btchk::bencode::decode(data);
});
