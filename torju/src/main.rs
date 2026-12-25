//! Torju: a light eBPF-based EDR for Linux that blocks by default.

mod agent;
mod btf;
mod config;
mod event;
mod marks;
mod output;
mod policy;
mod services;

use std::{io::Write as _, path::PathBuf};

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};

use crate::{
    config::Config,
    policy::{Finding, Policy},
};

#[derive(Parser)]
#[command(
    version,
    about = "A light eBPF-based EDR for Linux that blocks by default"
)]
struct Cli {
    /// Configuration file [default: /etc/torju/config.toml, if it exists]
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
    let policy = Policy::compile(&config);
    match cli.command {
        Command::Run => agent::run(&config, &policy),
        Command::Check => check(&policy),
    }
}

fn check(policy: &Policy) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    for (path, action, name) in policy.describe() {
        let action = format!("{action:?}").to_lowercase();
        writeln!(stdout, "{action:<6} {path}  ({name})")?;
    }
    for (action, name) in policy.describe_services() {
        let action = format!("{action:?}").to_lowercase();
        writeln!(stdout, "{action:<6} programs started by services  ({name})")?;
    }
    for finding in policy.findings() {
        eprintln!("{finding}");
    }
    let is_problem = |finding: &Finding| matches!(finding, Finding::Problem(_));
    ensure!(
        !policy.findings().iter().any(is_problem),
        "the configuration has problems"
    );
    Ok(())
}
