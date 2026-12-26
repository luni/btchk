//! `--generate-completions` parsing interaction: the flag must work without
//! the otherwise required positional, and missing positionals must remain
//! usage errors (exit 2) for backwards compatibility.

mod common;

use common::{tmpdir, torsum};

#[test]
fn completions_generate_without_positional() {
    let dir = tmpdir();
    for shell in ["bash", "zsh", "fish", "powershell", "elvish"] {
        let outcome = torsum(dir.path(), ["--generate-completions", shell]);
        assert_eq!(
            outcome.code, 0,
            "{shell} completions failed: stderr={}",
            outcome.stderr
        );
        assert!(
            outcome.stdout.contains("torsum"),
            "{shell} completions do not mention the binary name"
        );
    }
}

#[test]
fn missing_positional_is_usage_error() {
    let dir = tmpdir();
    let outcome = torsum(dir.path(), Vec::<&str>::new());
    assert_eq!(
        outcome.code, 2,
        "expected usage error for missing positional, got code={} stdout={}",
        outcome.code,
        outcome.stdout
    );
    assert!(outcome.stderr.contains("<TORRENT_FILE>"));
}

#[test]
fn invalid_shell_is_usage_error() {
    let dir = tmpdir();
    let outcome = torsum(dir.path(), ["--generate-completions", "ksh"]);
    assert_eq!(outcome.code, 2);
}
