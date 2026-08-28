//! ca-trust builds the system TLS CA trust store by running p11-kit's
//! `trust extract` and atomically swapping the `live` symlink. It does no
//! certificate parsing of its own.

mod check;
mod digest;
mod extract;
mod generate;
mod p11config;
mod paths;
mod store;
mod tmpdir;

use std::path::PathBuf;
use std::process::ExitCode;

use lexopt::prelude::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
ca-trust builds the system TLS CA trust store

USAGE:
    ca-trust generate [--root DIR] [--force] [--dry-run] [--keep N]
    ca-trust check    [--root DIR] [--strict]

COMMANDS:
    generate    Extract anchors via p11-kit and atomically repoint `live`.
                Requires root for the live system; run unprivileged only with
                --root pointing at a staged tree you own.
    check       Verify `live` is complete; --strict also checks for staleness.

OPTIONS:
    --root DIR  Treat DIR as `/` for sources and dest (default `/`).
    --force     Regenerate and swap even if output already matches `live`.
    --dry-run   Compute the output id and report; write nothing.
    --keep N    Retain N previous store dirs for rollback (default 1).
    --strict    (check) Recompute output and fail on drift.
    -h, --help  Show this help.
    -V, --version
                Print version and exit.
";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ca-trust: {e}");
            ExitCode::FAILURE
        }
    }
}

enum Command {
    Generate(generate::Options),
    Check(check::Options),
    Version,
}

fn run() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let cmd = match parse_args()? {
        Some(cmd) => cmd,
        None => {
            print!("{USAGE}");
            return Ok(ExitCode::SUCCESS);
        }
    };

    match cmd {
        Command::Version => {
            println!("ca-trust {VERSION}");
            Ok(ExitCode::SUCCESS)
        }
        Command::Generate(opts) => {
            let outcome = generate::run(&opts)?;
            report_generate(&outcome);
            Ok(ExitCode::SUCCESS)
        }
        Command::Check(opts) => {
            let outcome = check::run(&opts)?;
            match outcome {
                check::CheckOutcome::Ok { id } => {
                    println!("ok: live -> store-{id}");
                    Ok(ExitCode::SUCCESS)
                }
                check::CheckOutcome::Stale { live, computed } => {
                    eprintln!("stale: live is store-{live}, sources would produce store-{computed}");
                    Ok(ExitCode::FAILURE)
                }
            }
        }
    }
}

fn report_generate(outcome: &generate::Outcome) {
    match outcome {
        generate::Outcome::DryRun { id, would_swap } => {
            if *would_swap {
                println!("dry-run: would swap live -> store-{id}");
            } else {
                println!("dry-run: already live (store-{id}), no swap");
            }
        }
        generate::Outcome::Unchanged { id } => {
            println!("unchanged: live already store-{id}");
        }
        generate::Outcome::Swapped { id, newly_built } => {
            if *newly_built {
                println!("swapped: live -> store-{id} (newly built)");
            } else {
                println!("swapped: live -> store-{id} (existing store)");
            }
        }
    }
}

/// `None` means help was requested or no args were given.
fn parse_args() -> Result<Option<Command>, lexopt::Error> {
    let mut parser = lexopt::Parser::from_env();

    let sub = match parser.next()? {
        Some(Value(v)) => v,
        Some(Long("help")) | Some(Short('h')) | None => return Ok(None),
        Some(Long("version")) | Some(Short('V')) => return Ok(Some(Command::Version)),
        Some(arg) => return Err(arg.unexpected()),
    };

    let mut root = PathBuf::from("/");
    let mut force = false;
    let mut dry_run = false;
    let mut keep: usize = 1;
    let mut strict = false;

    while let Some(arg) = parser.next()? {
        match arg {
            Long("root") => root = parser.value()?.into(),
            Long("force") => force = true,
            Long("dry-run") => dry_run = true,
            Long("keep") => keep = parser.value()?.parse()?,
            Long("strict") => strict = true,
            Long("help") | Short('h') => return Ok(None),
            Long("version") | Short('V') => return Ok(Some(Command::Version)),
            other => return Err(other.unexpected()),
        }
    }

    match sub.to_string_lossy().as_ref() {
        "generate" => Ok(Some(Command::Generate(generate::Options {
            root,
            force,
            dry_run,
            keep,
        }))),
        "check" => Ok(Some(Command::Check(check::Options { root, strict }))),
        other => Err(lexopt::Error::Custom(
            format!("unknown command `{other}` (expected generate|check)").into(),
        )),
    }
}
