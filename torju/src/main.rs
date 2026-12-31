//! Torju: guards the services of a Linux server that are exposed to the network.

mod agent;
mod allow;
mod btf;
mod check;
mod command;
mod config;
mod event;
mod files;
mod guard;
mod kernel;
mod limiter;
mod loader;
mod losses;
mod marks;
mod mounts;
mod numbers;
mod output;
mod paths;
mod policy;
mod preemption;
mod processes;
mod review;
mod services;
mod state;
mod tries;
mod units;
mod watch;

use std::{path::PathBuf, process::ExitCode};

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::config::DEFAULT_PATH;

#[derive(Parser)]
#[command(
    version,
    about = "Guards web servers, PHP and other services, with everything they start"
)]
struct Cli {
    /// Configuration file
    #[arg(short, long, global = true, value_name = "FILE", default_value = DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Guard services until interrupted, printing events as JSON lines
    Run,
    /// Check the configuration, or a file before it is installed
    Check {
        /// The file to check, instead of the configuration
        file: Option<PathBuf>,
    },
}

/// `torju.service` does not start the agent again after this status.
const EXIT_LSM_INACTIVE: u8 = 78;

fn main() -> ExitCode {
    let Err(error) = run() else {
        return ExitCode::SUCCESS;
    };
    // The error can contain names from the configuration.
    eprintln!("Error: {}", output::printable(&format!("{error:#}")));
    if error.is::<loader::LsmInactive>() {
        ExitCode::from(EXIT_LSM_INACTIVE)
    } else {
        ExitCode::FAILURE
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run => agent::run(&cli.config),
        Command::Check { file } => check::run(&file.unwrap_or(cli.config)),
    }
}
