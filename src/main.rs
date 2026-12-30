use std::process::ExitCode;

use clap::Parser;

use btchk::cli::Cli;
use btchk::progress::{BarReporter, PlainReporter, Reporter, SinkReporter};
use btchk::{jsonout, verify};

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(shell) = cli.generate_completions {
        use clap::CommandFactory;
        let mut cmd = Cli::command();
        let name = cmd.get_name().to_string();
        clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
        return ExitCode::SUCCESS;
    }
    run(cli)
}

fn run(cli: Cli) -> ExitCode {
    let json = cli.json;
    let batch = cli.batch;
    let cli = cli.into_options();

    if cli.options.delete_orphans && !cli.options.list_orphans {
        eprintln!("Warning: --delete-orphans implies --list-orphans");
    }
    if batch {
        return run_batch(&cli, json);
    }

    let (success, doc) = verify_one(
        &cli.torrent_file,
        cli.path.as_deref(),
        &cli.options,
        cli.no_progress,
        json,
    );
    if json {
        jsonout::print(&doc);
    }
    exit_for(success)
}

/// Batch mode: the positional is the directory to scan for `*.torrent`
/// files. Each torrent verifies independently in its own directory;
/// failures are isolated per torrent and aggregate into the exit code.
fn run_batch(cli: &btchk::cli::CliOptions, json: bool) -> ExitCode {
    let dir = &cli.torrent_file;
    if !dir.is_dir() {
        let msg = format!("Batch path '{}' is not a directory", dir.display());
        eprintln!("Error: {msg}");
        if json {
            jsonout::print(&jsonout::error_document(&msg));
        }
        return ExitCode::from(1);
    }
    let mut torrents = Vec::new();
    match std::fs::read_dir(dir) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        let path = entry.path();
                        // Uppercase extensions exist in the wild (Windows),
                        // so match case-insensitively.
                        let is_torrent = path
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("torrent"));
                        if is_torrent && path.is_file() {
                            torrents.push(path);
                        }
                    }
                    Err(e) => {
                        // A silently dropped entry could hide a torrent the
                        // caller expects verified; surface it instead.
                        eprintln!("Warning: Failed to read entry in '{}': {e}", dir.display());
                    }
                }
            }
        }
        Err(e) => {
            let msg = format!("Cannot read batch directory '{}': {e}", dir.display());
            eprintln!("Error: {msg}");
            if json {
                jsonout::print(&jsonout::error_document(&msg));
            }
            return ExitCode::from(1);
        }
    }
    torrents.sort();
    if torrents.is_empty() {
        let msg = format!("No torrent files found in '{}'", dir.display());
        eprintln!("Error: {msg}");
        if json {
            jsonout::print(&jsonout::error_document(&msg));
        }
        return ExitCode::from(1);
    }

    let mut docs = Vec::new();
    let mut ok_count = 0usize;
    for torrent in &torrents {
        if !json {
            println!("== {}", torrent.display());
        }
        let (success, doc) = verify_one(torrent, None, &cli.options, cli.no_progress, json);
        if success {
            ok_count += 1;
        }
        docs.push(doc);
    }
    if json {
        jsonout::print(&jsonout::batch_document(dir, docs));
    } else {
        println!("batch: {ok_count}/{} verified", torrents.len());
    }
    exit_for(ok_count == torrents.len())
}

fn exit_for(success: bool) -> ExitCode {
    if success {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Verify one torrent, emitting human output. Returns success plus the
/// machine-readable document; the caller decides when to print it.
fn verify_one(
    torrent_file: &std::path::Path,
    path: Option<&std::path::Path>,
    options: &btchk::verify::VerificationOptions,
    no_progress: bool,
    json: bool,
) -> (bool, jsonout::Document) {
    if !torrent_file.exists() {
        let msg = format!("Torrent file '{}' not found", torrent_file.display());
        eprintln!("Error: {msg}");
        return (false, jsonout::error_document_for(Some(torrent_file), &msg));
    }
    let orphan_mode = options.list_orphans || options.delete_orphans;

    let ctx = match verify::prepare(torrent_file, path) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            return (
                false,
                jsonout::error_document_for(Some(torrent_file), &e.to_string()),
            );
        }
    };

    let mut reporter: Box<dyn Reporter> = if json {
        Box::new(SinkReporter)
    } else if orphan_mode || no_progress {
        Box::new(PlainReporter::new())
    } else {
        // Byte-slicing a multi-byte UTF-8 name mid-character would
        // panic, so truncate by chars instead.
        let truncated: String = ctx.meta.name.chars().take(30).collect();
        let desc = format!("Verifying {truncated}");
        Box::new(BarReporter::new(ctx.meta.display_length, &desc))
    };

    let outcome = verify::verify_prepared(&ctx, options, reporter.as_mut());
    match outcome {
        Ok(report) => {
            let success = report.success;
            let doc =
                jsonout::verification_document(torrent_file, &ctx.meta, &report, options.dry_run);
            if success {
                if !orphan_mode && !json {
                    println!("Verification successful");
                }
            } else {
                eprintln!("Verification failed");
            }
            (success, doc)
        }
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            (
                false,
                jsonout::error_document_for(Some(torrent_file), &e.to_string()),
            )
        }
    }
}
