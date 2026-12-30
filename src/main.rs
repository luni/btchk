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
    let cli = cli.into_options();

    if !cli.torrent_file.exists() {
        let msg = format!("Torrent file '{}' not found", cli.torrent_file.display());
        eprintln!("Error: {msg}");
        if json {
            jsonout::print(&jsonout::error_document(&msg));
        }
        return ExitCode::from(1);
    }
    if cli.options.delete_orphans && !cli.options.list_orphans {
        eprintln!("Warning: --delete-orphans implies --list-orphans");
    }

    let orphan_mode = cli.options.list_orphans || cli.options.delete_orphans;

    let ctx = match verify::prepare(&cli.torrent_file, cli.path.as_deref()) {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            if json {
                jsonout::print(&jsonout::error_document(&e.to_string()));
            }
            return ExitCode::from(1);
        }
    };

    let mut reporter: Box<dyn Reporter> = if json {
        Box::new(SinkReporter)
    } else if orphan_mode || cli.no_progress {
        Box::new(PlainReporter::new())
    } else {
        // Byte-slicing a multi-byte UTF-8 name mid-character would
        // panic, so truncate by chars instead.
        let truncated: String = ctx.meta.name.chars().take(30).collect();
        let desc = format!("Verifying {truncated}");
        Box::new(BarReporter::new(ctx.meta.display_length, &desc))
    };

    let outcome = verify::verify_prepared(&ctx, &cli.options, reporter.as_mut());
    if json {
        match &outcome {
            Ok(report) => jsonout::print(&jsonout::verification_document(
                &cli.torrent_file,
                &ctx.meta,
                report,
            )),
            Err(e) => jsonout::print(&jsonout::error_document(&e.to_string())),
        }
    }
    match outcome {
        Ok(report) if report.success => {
            if !orphan_mode && !json {
                println!("Verification successful");
            }
            ExitCode::SUCCESS
        }
        Ok(_) => {
            eprintln!("Verification failed");
            ExitCode::from(1)
        }
        Err(e) => {
            eprintln!("Error: {e}");
            eprintln!("Verification failed");
            ExitCode::from(1)
        }
    }
}
