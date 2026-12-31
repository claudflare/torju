//! `torju check`: finds problems before the agent does.

use std::{collections::BTreeSet, io::Write, path::Path};

use anyhow::Result;

use crate::{
    allow::Place,
    config::{COPY_NAME, Config, DEFAULT_PATH, STATE_DIRECTORY},
    files::{FilePolicy, Places},
    guard::ROOT,
    loader,
    mounts::Mounts,
    output::printable,
    preemption,
    review::{self, Machine, review},
    services::Lists,
    state::{self, Units},
    units::{self, short_name},
};

/// Fails if the agent would reject the file. Everything else is a warning.
pub fn run(path: &Path) -> Result<()> {
    let mut warnings = Vec::new();
    let file = state::read(path)?;
    let directory = Path::new(STATE_DIRECTORY);
    let copy = state::read_copy(&directory.join(COPY_NAME)).unwrap_or_else(|error| {
        warnings.push(format!(
            "this was not compared with the last valid configuration: {error:#}"
        ));
        None
    });
    let names = state::names(Some(&file), copy.as_ref());
    let units = match units::ask(names.iter().map(String::as_str)) {
        Ok(units) => Some(units),
        Err(error) => {
            warnings.push(format!(
                "the names of the services were not checked, so the agent may still reject this \
                 file, for example if two names are the same service: {error:#}"
            ));
            None
        }
    };
    // Without systemd, only the agent decides whether a name is a typo.
    let previous = copy.as_ref().filter(|_| units.is_some());
    let (config, notes) = state::accept(&file, previous, units.as_ref())?;
    warnings.extend(notes);
    let units: Units = units
        .unwrap_or_default()
        .into_values()
        .map(|unit| (unit.id.clone(), unit))
        .collect();
    warnings.extend(review::unknown_services(&config, &units, &mut None));
    let lists = Lists::look_up(ROOT);
    warnings.extend(lists.warnings.iter().cloned());
    let mut machine = Machine {
        lists: &lists,
        files: &FilePolicy::new(ROOT),
        mounts: &mut Mounts::default(),
        trusted_uid: ROOT,
    };
    let mut all = Vec::new();
    for (name, service) in &config.services {
        let found = review(name, Some(service), units.get(name), &mut machine);
        warnings.extend(found.warnings);
        all.push((name, found.rules));
    }
    let programs = all
        .iter()
        .flat_map(|(_, rules)| rules.programs.iter().cloned());
    let programs: BTreeSet<Place> = programs.collect();
    for (name, rules) in &mut all {
        warnings.extend(review::protect_programs(name, rules, &programs));
    }
    let writable = all
        .iter()
        .flat_map(|(_, rules)| rules.writable.iter().cloned());
    let writable = writable.collect();
    let refused = machine.files.left_out(&Places { programs, writable });
    for (name, rules) in &mut all {
        warnings.extend(review::refuse_programs(name, rules, &refused));
    }
    if path == Path::new(DEFAULT_PATH) {
        warnings.extend(review::read_problems(
            &directory.join(review::PROBLEMS_FILE),
        ));
    }
    if preemption::can_skip_checks() {
        warnings.push(loader::SKIPPED_CHECKS.to_owned());
    }
    if units::has_old_control_groups() {
        warnings.push(units::OLD_CONTROL_GROUPS.to_owned());
    }

    print(&config, &lists.web, &mut std::io::stdout().lock())?;
    let mut shown = BTreeSet::new();
    for warning in warnings {
        if shown.insert(warning.clone()) {
            eprintln!("warning: {}", printable(&warning));
        }
    }
    Ok(())
}

/// Prints what the configuration means. Others may have chosen the name of a file.
fn print(config: &Config, web: &BTreeSet<String>, output: &mut impl Write) -> Result<()> {
    writeln!(output, "The configuration is valid.")?;
    for (name, service) in &config.services {
        writeln!(
            output,
            "{:<8} {}  (allowed programs: {}, files: {})",
            service.mode.name(),
            printable(short_name(name)),
            service.allow.len(),
            service.allow_write.len()
        )?;
    }
    for program in web {
        let program = printable(program);
        writeln!(
            output,
            "{:<8} {program}  (web server or PHP, wherever it starts)",
            "basic"
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_change_the_output() {
        let config = Config::parse("[service.nginx]\nmode = \"learn\"").unwrap();
        let web = BTreeSet::from(["/opt/a\u{1b}[2J\nenforce  x".to_owned()]);
        let mut output = Vec::new();
        print(&config, &web, &mut output).unwrap();
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.lines().count(), 3, "{output:?}");
        assert!(!output.contains('\u{1b}'));
        assert!(output.contains("learn    nginx  (allowed programs: 0"));
    }
}
