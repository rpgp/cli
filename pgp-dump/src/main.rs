//! Shows what is inside OpenPGP data.

mod tui;

use std::{
    io::{self, BufWriter, IsTerminal, Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use anstream::{AutoStream, ColorChoice};
use anyhow::{Context, Result};
use clap::Parser;
use pgp_dump::{Secrets, SessionKey, TextOptions, split_blocks, write_block, write_json};

/// The width of the output when it does not go to a terminal.
const DEFAULT_WIDTH: usize = 120;

/// Show what is inside OpenPGP data: keys, signatures and messages, armored or not
///
/// Prints one block per packet. The first line sums the packet up, and the fields below it add
/// what the summary leaves out.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// The file to read, or standard input if there is none
    file: Option<PathBuf>,

    /// Show the bytes of every field next to it
    #[arg(short = 'x', long)]
    hex: bool,

    /// Show every field, with long values in full
    #[arg(short, long)]
    full: bool,

    /// Show the parts of multiprecision integers (MPIs), and all of their digits
    #[arg(short, long)]
    mpis: bool,

    /// Show where packets start
    #[arg(long)]
    offsets: bool,

    /// Print JSON that holds every byte of the packet bodies, as `pgp-json` defines it
    #[arg(short, long, conflicts_with_all = ["hex", "full", "mpis", "interactive"])]
    json: bool,

    /// Browse the packets in the terminal, where `?` lists the keys
    #[arg(short, long, conflicts_with = "full")]
    interactive: bool,

    /// Decrypt data with a session key, such as the one from `gpg --show-session-key`
    #[arg(short = 'k', long, value_name = "[CIPHER:]HEX")]
    session_key: Option<SessionKey>,

    /// Ask for the password of a message or a secret key, and decrypt it
    #[arg(short, long)]
    password: bool,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of a pipe has seen enough, for example `head`.
        Err(err) if is_broken_pipe(&err) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pgp-dump: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<()> {
    let input = read_input(&args)?;
    let blocks = split_blocks(&input);
    if blocks.is_empty() {
        // Git gives up on a whole diff if this fails for a single file.
        eprintln!("pgp-dump: the input is empty");
        return Ok(());
    }

    let password = args
        .password
        .then(|| rpassword::prompt_password("Password: "));
    let secrets = Secrets {
        session_key: args.session_key,
        password: password
            .transpose()
            .context("cannot ask for the password")?,
    };

    if args.interactive {
        let blocks = blocks.into_iter();
        let roots = blocks.map(|block| block.into_node(&secrets));
        return Ok(tui::run(&roots.collect::<Vec<_>>(), args.hex, args.mpis)?);
    }

    let stdout = io::stdout();
    if args.json {
        let mut out = BufWriter::new(stdout.lock());
        for block in &blocks {
            write_json(&mut out, block, &secrets, args.offsets)?;
        }
        out.flush()?;
        return Ok(());
    }

    let width = if stdout.is_terminal() {
        crossterm::terminal::size().map_or(DEFAULT_WIDTH, |(columns, _)| columns.into())
    } else {
        DEFAULT_WIDTH
    };
    let options = TextOptions {
        hex: args.hex,
        full: args.full,
        mpis: args.mpis,
        offsets: args.offsets,
        color: AutoStream::choice(&stdout) != ColorChoice::Never,
        width,
        secrets: &secrets,
    };
    let mut out = BufWriter::new(stdout.lock());
    for (index, block) in blocks.iter().enumerate() {
        if index > 0 {
            writeln!(out)?;
        }
        write_block(&mut out, block, &options)?;
    }
    out.flush()?;
    Ok(())
}

fn read_input(args: &Args) -> Result<Vec<u8>> {
    if let Some(file) = &args.file
        && file.as_os_str() != "-"
    {
        return std::fs::read(file).with_context(|| format!("cannot read {}", file.display()));
    }
    let mut input = Vec::new();
    let mut stdin = io::stdin().lock();
    if stdin.is_terminal() {
        eprintln!("Paste OpenPGP data, then press Ctrl-D:");
    }
    stdin
        .read_to_end(&mut input)
        .context("cannot read the input")?;
    Ok(input)
}

fn is_broken_pipe(err: &anyhow::Error) -> bool {
    let err = err.downcast_ref::<io::Error>();
    err.is_some_and(|err| err.kind() == io::ErrorKind::BrokenPipe)
}
