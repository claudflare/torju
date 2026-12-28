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
mod symbols;
mod tries;
mod watcher;

use std::{collections::BTreeMap, io::Write, path::PathBuf, process::ExitCode};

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
const EXIT_NEEDS_REBOOT: u8 = 78;

fn main() -> ExitCode {
    let Err(error) = run() else {
        return ExitCode::SUCCESS;
    };
    eprintln!("Error: {error:?}");
    if error.is::<agent::LsmInactive>() || error.is::<agent::CannotAttach>() {
        ExitCode::from(EXIT_NEEDS_REBOOT)
    } else {
        ExitCode::FAILURE
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;
    let policy = Policy::compile(&config);
    match cli.command {
        Command::Run => agent::run(&config, policy),
        Command::Check => check(&config, &policy),
    }
}

/// Prints what applies to which path. Others may have chosen the name of a file.
fn print_rules(policy: &Policy, output: &mut impl Write) -> Result<()> {
    for (path, action, name) in policy.describe() {
        let action = format!("{action:?}").to_lowercase();
        let (path, name) = (printable(&path), printable(name));
        writeln!(output, "{action:<6} {path}  ({name})")?;
    }
    let restrictions = policy.restrictions();
    if !restrictions.programs.is_empty() {
        writeln!(
            output,
            "\nServices on this machine, and rules for what they start or change:"
        )?;
        for (program, &class) in &restrictions.found {
            let program = printable(program);
            if class == CLASS_SERVICE {
                writeln!(output, "service {program}")?;
            } else {
                let limit = format!("{:?}", policy.app_action_limit()).to_lowercase();
                writeln!(output, "app     {program}  (at most: {limit})")?;
            }
        }
        if restrictions.found.is_empty() {
            writeln!(output, "none found")?;
        }
        let programs: BTreeMap<_, _> = restrictions.marks.iter().rev().cloned().collect();
        for (path, value) in programs {
            if let Some((action, name)) = policy.service_rule(value) {
                let action = format!("{action:?}").to_lowercase();
                let path = printable(&path);
                writeln!(output, "{action:<7} {path}  ({name})")?;
            }
        }
        if let Some((action, files)) = policy.service_files() {
            let action = format!("{action:?}").to_lowercase();
            for path in files.describe() {
                let path = printable(&path);
                writeln!(output, "{action:<7} {path}  ({SERVICE_FILES_RULE})")?;
            }
        }
    }
    Ok(())
}

fn check(config: &Config, policy: &Policy) -> Result<()> {
    print_rules(policy, &mut std::io::stdout().lock())?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_change_the_list_of_rules() {
        let config = r#"
            [services]
            files = ["/srv/a\u001b[2J\nallow  /b"]
            [[rule]]
            name = "c\u001b[2J\nallow  /d"
            path = "/opt/e\u001b[2J\nallow  /f"
            action = "block"
        "#;
        let policy = Policy::compile(&toml::from_str(config).unwrap());
        let mut output = Vec::new();
        print_rules(&policy, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        let is_control = |char: char| char.is_control() && char != '\n';
        assert!(!output.contains(is_control), "{output:?}");
        assert!(!output.contains("\nallow"), "{output:?}");
        assert_eq!(output.matches("allow  /").count(), 3, "{output:?}");
    }
}
