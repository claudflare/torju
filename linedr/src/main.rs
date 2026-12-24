//! LinEDR: a light eBPF-based EDR for Linux that blocks by default.

mod agent;
mod btf;
mod config;
mod event;
mod policy;

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::{config::Config, policy::Policy};

#[derive(Parser)]
#[command(
    version,
    about = "A light eBPF-based EDR for Linux that blocks by default"
)]
struct Cli {
    /// Configuration file [default: /etc/linedr/config.toml, if it exists]
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Protect this machine until interrupted, printing events as JSON lines
    Run,
    /// Validate the configuration and print the resulting rules
    Check,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;
    let policy = Policy::compile(&config)?;
    match cli.command {
        Command::Run => agent::run(&config, &policy),
        Command::Check => {
            for (path, action, name) in policy.describe() {
                println!(
                    "{:<6} {path}  ({name})",
                    format!("{action:?}").to_lowercase()
                );
            }
            Ok(())
        }
    }
}
