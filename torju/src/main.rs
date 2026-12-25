//! Torju: a light eBPF-based EDR for Linux that blocks by default.

mod agent;
mod btf;
mod config;
mod event;
mod files;
mod limiter;
mod marks;
mod mounts;
mod output;
mod policy;
mod preemption;
mod processes;
mod services;
mod tries;

use std::{collections::BTreeMap, io::Write as _, path::PathBuf, process::ExitCode};

use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use torju_common::CLASS_SERVICE;

use crate::{
    config::Config,
    output::printable,
    policy::{Finding, Policy, SERVICE_FILES_RULE},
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

/// `torju.service` does not start the agent again after this status.
const EXIT_LSM_INACTIVE: u8 = 78;

fn main() -> ExitCode {
    let Err(error) = run() else {
        return ExitCode::SUCCESS;
    };
    eprintln!("Error: {error:?}");
    if error.is::<agent::LsmInactive>() {
        ExitCode::from(EXIT_LSM_INACTIVE)
    } else {
        ExitCode::FAILURE
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;
    let policy = Policy::compile(&config);
    match cli.command {
        Command::Run => agent::run(&config, &policy),
        Command::Check => check(&config, &policy),
    }
}

fn check(config: &Config, policy: &Policy) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    for (path, action, name) in policy.describe() {
        let action = format!("{action:?}").to_lowercase();
        writeln!(stdout, "{action:<6} {path}  ({name})")?;
    }
    let restrictions = policy.restrictions();
    if !restrictions.programs.is_empty() {
        writeln!(
            stdout,
            "\nServices on this machine, and rules for what they start or change:"
        )?;
        for (program, &class) in &restrictions.found {
            if class == CLASS_SERVICE {
                writeln!(stdout, "service {program}")?;
            } else {
                let limit = format!("{:?}", policy.app_action_limit()).to_lowercase();
                writeln!(stdout, "app     {program}  (at most: {limit})")?;
            }
        }
        if restrictions.found.is_empty() {
            writeln!(stdout, "none found")?;
        }
        let programs: BTreeMap<_, _> = restrictions.marks.iter().rev().cloned().collect();
        for (path, value) in programs {
            if let Some((action, name)) = policy.service_rule(value) {
                let action = format!("{action:?}").to_lowercase();
                writeln!(stdout, "{action:<7} {path}  ({name})")?;
            }
        }
        if let Some((action, files)) = policy.service_files() {
            let action = format!("{action:?}").to_lowercase();
            for path in files.describe() {
                writeln!(stdout, "{action:<7} {path}  ({SERVICE_FILES_RULE})")?;
            }
        }
    }
    // The agent looks this up itself, and again when files change.
    let files = policy.service_files().map(|(_, files)| files.check());
    let runtimes = marks::check_callers(&config.builtin.trusted_runtimes);
    let findings = policy.findings().iter().chain(files.iter().flatten());
    let mut problems = 0;
    for finding in findings.chain(&runtimes) {
        eprintln!("{}", printable(&finding.to_string()));
        problems += u32::from(matches!(finding, Finding::Problem(_)));
    }
    if preemption::can_skip_checks() {
        eprintln!("note: {}", agent::SKIPPED_CHECKS);
    }
    ensure!(problems == 0, "the configuration has problems");
    Ok(())
}
