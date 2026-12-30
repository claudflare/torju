//! Reads the configuration, and decides what to use if something is wrong with it.
//!
//! A mistake must never silently weaken the protection. So a file that cannot be used
//! changes nothing, and the agent keeps a copy of the last one that could.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::fd::AsRawFd as _,
    path::Path,
    time::{Duration, SystemTime},
};

use anyhow::{Context as _, Result, anyhow, ensure};

use crate::{
    config::{Config, Mode, Service, check_name},
    units::{Unit, short_name},
};

/// What systemd says about the units in the configuration. `None` if it cannot be asked.
pub type Units = BTreeMap<String, Unit>;

const COPY_HEADER: &str = "\
# The last valid configuration of Torju, with the real names of the services. Torju uses it
# if /etc/torju/config.toml cannot be used. Changes here have no effect.
";

/// The last line of the copy. Without it, a copy that was cut after a comment or a section
/// would look valid.
const COPY_END: &str = "# This is the end of the file.\n";

/// The configuration to use.
#[derive(Debug, PartialEq, Eq)]
pub struct Decision {
    /// With the real names of the units.
    pub config: Config,
    pub source: Source,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    File,
    Copy,
    Defaults,
}

/// The text of a file, or why it cannot be read.
pub type Text = Result<String, io::ErrorKind>;

/// Reads the text of a file for [`parse`].
pub fn text(path: &Path) -> Text {
    fs::read_to_string(path).map_err(|error| error.kind())
}

/// If nobody has written to a file for this long, it is complete. This is only for filesystems that
/// cannot tell whether someone has it open. It is also how long to wait before trying again to read
/// a file that someone is still writing.
pub const SETTLED: Duration = Duration::from_secs(2);

/// The error of [`complete_text`] for a file that someone is still writing.
pub const INCOMPLETE: io::ErrorKind = io::ErrorKind::ResourceBusy;

/// The same as [`text`], but [`INCOMPLETE`] for as long as someone has the file open for writing.
/// If the filesystem cannot tell, that is so until nobody has written to it for [`SETTLED`].
pub fn complete_text(path: &Path) -> Text {
    let read = || {
        let mut file = File::open(path)?;
        // The lease ends with the file. Until then, whoever wants to write to it has to wait.
        match lease(&file) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return Err(INCOMPLETE.into());
            }
            // Only for files of the own user, and not on each filesystem.
            Err(_) => {
                let metadata = file.metadata()?;
                let age = SystemTime::now().duration_since(metadata.modified()?);
                // The time can be in the future.
                if metadata.is_file() && age.is_ok_and(|age| age < SETTLED) {
                    return Err(INCOMPLETE.into());
                }
            }
        }
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        Ok(text)
    };
    read().map_err(|error: io::Error| error.kind())
}

/// Takes a lease for reading. The kernel refuses it with `EAGAIN` if the file is open for writing.
fn lease(file: &File) -> io::Result<()> {
    // `fcntl.h` only defines it with `_GNU_SOURCE`, and the libc crate does not.
    const F_SETSIG: libc::c_int = 10;
    let set = |command, value: libc::c_int| {
        // SAFETY: both commands take a number, and the file is open.
        match unsafe { libc::fcntl(file.as_raw_fd(), command, value) } {
            -1 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    };
    // This is how the kernel says that someone wants to write. The usual signal, SIGIO, would end
    // the agent, and this one is ignored.
    set(F_SETSIG, libc::SIGURG)?;
    set(libc::F_SETLEASE, libc::F_RDLCK)
}

/// Reads a file, which must exist.
pub fn read(path: &Path) -> Result<Config> {
    parse(path, &text(path))
}

/// The same with a text that was read before.
pub fn parse(path: &Path, text: &Text) -> Result<Config> {
    let shown = path.display();
    match text {
        Ok(text) => Config::parse(text).with_context(|| format!("{shown} is not valid")),
        Err(io::ErrorKind::NotFound) => Err(anyhow!("{shown} is missing")),
        Err(kind) if *kind == INCOMPLETE => Err(anyhow!("{shown} is still being written")),
        Err(kind) => Err(io::Error::from(*kind)).with_context(|| format!("cannot read {shown}")),
    }
}

/// Reads the copy. `Ok(None)` if there is none yet.
pub fn read_copy(path: &Path) -> Result<Option<Config>> {
    if matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound) {
        return Ok(None);
    }
    let config = read(path)?;
    let is_complete = fs::read_to_string(path).is_ok_and(|text| text.ends_with(COPY_END));
    ensure!(is_complete, "{} is not complete", path.display());
    Ok(Some(config))
}

/// All names that systemd has to be asked about before [`decide`].
pub fn names(file: Option<&Config>, copy: Option<&Config>) -> BTreeSet<String> {
    let configs = file.into_iter().chain(copy);
    let names = configs.flat_map(|config| config.services.keys());
    names.cloned().collect()
}

/// Decides what to use when the agent starts.
pub fn decide(
    file: Result<Config>,
    copy: Result<Option<Config>>,
    units: Option<&Units>,
) -> Decision {
    let mut warnings = Vec::new();
    let copy = copy.unwrap_or_else(|error| {
        warnings.push(format!("the last valid configuration is lost: {error:#}"));
        None
    });
    let error = match file.and_then(|file| accept(&file, copy.as_ref(), units)) {
        Ok((config, notes)) => {
            warnings.extend(notes);
            return Decision {
                config,
                source: Source::File,
                warnings,
            };
        }
        Err(error) => error,
    };
    let (config, source, used) = match copy {
        Some(copy) => (
            merge(&copy, units),
            Source::Copy,
            "the last valid configuration",
        ),
        None => (
            Config::default(),
            Source::Defaults,
            "the built-in defaults, because there is no valid configuration yet",
        ),
    };
    warnings.insert(0, format!("{error:#}. Using {used}"));
    Decision {
        config,
        source,
        warnings,
    }
}

/// Checks a file against the configuration that was valid before it. Returns it with the
/// real names of the units, and what is worth a warning.
pub fn accept(
    file: &Config,
    previous: Option<&Config>,
    units: Option<&Units>,
) -> Result<(Config, Vec<String>)> {
    let config = with_real_names(file, units)?;
    let mut warnings = Vec::new();
    let Some(previous) = previous else {
        return Ok((config, warnings));
    };
    // An alias may have appeared since.
    let previous = merge(previous, units);
    let is_enforced = |(_, service): &(&String, &Service)| service.mode == Mode::Enforce;
    let gone: Vec<&String> = previous
        .services
        .iter()
        .filter(is_enforced)
        .map(|(name, _)| name)
        .filter(|name| !config.services.contains_key(*name))
        .collect();
    let new: Vec<&String> = config
        .services
        .keys()
        .filter(|name| !previous.services.contains_key(*name))
        // If systemd cannot say, it can be a typo.
        .filter(|name| is_missing(units, name).unwrap_or(true))
        .collect();
    for gone in gone {
        let exists = !is_missing(units, gone).unwrap_or(false);
        let gone = short_name(gone);
        if exists && let Some(new) = closest(gone, &new) {
            let doubt = if units.is_some() {
                "does not exist"
            } else {
                "is new, and systemd cannot be asked about it"
            };
            return Err(anyhow!(
                "the section of the enforced service {gone:?} is gone, and {new:?} {doubt}. This \
                 is probably a typo. To stop guarding {gone:?}, remove its section without \
                 adding {new:?}"
            ));
        }
        warnings.push(format!(
            "{gone:?} is no longer enforced: its section is gone from the configuration"
        ));
    }
    Ok((config, warnings))
}

/// Whether a unit does not exist, if systemd could say.
fn is_missing(units: Option<&Units>, name: &str) -> Option<bool> {
    let units = units?;
    let mut all = units.iter();
    let unit = units.get(name).or_else(|| {
        // The name in an older configuration may be the real one of a unit that was asked
        // about by another name.
        all.find(|(_, unit)| unit.id == name).map(|(_, unit)| unit)
    });
    unit.map(|unit| unit.is_missing)
}

/// The real name of a unit, which it keeps if systemd does not know it.
fn real_name(units: Option<&Units>, name: &str) -> String {
    let unit = units.and_then(|units| units.get(name));
    match unit {
        Some(unit) if !unit.is_missing && !unit.id.is_empty() => unit.id.clone(),
        _ => name.to_owned(),
    }
}

fn with_real_names(config: &Config, units: Option<&Units>) -> Result<Config> {
    let mut written = BTreeMap::new();
    let mut services = BTreeMap::new();
    for (name, service) in &config.services {
        let real = real_name(units, name);
        check_name(&real).with_context(|| format!("[service.{:?}]", short_name(name)))?;
        if let Some(other) = written.insert(real.clone(), name) {
            ensure!(
                false,
                "two sections are for the service {:?}: {:?} and {:?}",
                short_name(&real),
                short_name(other),
                short_name(name)
            );
        }
        services.insert(real, service.clone());
    }
    Ok(Config { services })
}

/// Applies real names to the copy, which must stay usable: if two of its sections are for
/// the same unit now, both have to allow something.
fn merge(copy: &Config, units: Option<&Units>) -> Config {
    let mut services: BTreeMap<String, Service> = BTreeMap::new();
    for (name, service) in &copy.services {
        let real = real_name(units, name);
        // The agent must not be restricted, whatever it is called.
        if check_name(&real).is_err() {
            continue;
        }
        let common = |a: &BTreeSet<String>, b: &BTreeSet<String>| a & b;
        services
            .entry(real)
            .and_modify(|other| {
                other.mode = other.mode.max(service.mode);
                other.allow = common(&other.allow, &service.allow);
                other.allow_write = common(&other.allow_write, &service.allow_write);
            })
            .or_insert_with(|| service.clone());
    }
    Config { services }
}

/// The same for the configuration in use, if no other can replace it. Two of its sections
/// can be for the same unit now, but its policy must stay the same.
pub fn keep(config: &Config, units: Option<&Units>) -> Config {
    let mut services = BTreeMap::new();
    for (name, service) in &config.services {
        let real = real_name(units, name);
        let is_free = !config.services.contains_key(&real) && !services.contains_key(&real);
        let name = if is_free && check_name(&real).is_ok() {
            real
        } else {
            name.clone()
        };
        services.insert(name, service.clone());
    }
    Config { services }
}

/// The name that is most like `name`, if there is any.
fn closest<'a>(name: &str, names: &[&'a String]) -> Option<&'a str> {
    let names = names.iter().map(|name| short_name(name));
    names.min_by_key(|other| distance(name, other))
}

/// A unit that someone may have meant by `name`, from a list of existing ones.
pub fn suggestion<'a>(name: &str, existing: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let name = short_name(name);
    // Short names must be more similar, or anything would fit.
    let max = (name.len() / 3).clamp(1, 3);
    existing
        .map(short_name)
        .map(|other| (distance(name, other), other))
        .filter(|&(distance, _)| distance <= max)
        .min()
        .map(|(_, other)| other)
}

/// How many characters have to be added, removed, replaced or swapped with the next one.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![(0..=b.len()).collect::<Vec<usize>>()];
    for i in 1..=a.len() {
        let mut row = vec![i];
        for j in 1..=b.len() {
            let replaced = rows[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
            let mut best = replaced.min(rows[i - 1][j] + 1).min(row[j - 1] + 1);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(rows[i - 2][j - 2] + 1);
            }
            row.push(best);
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

/// Keeps a configuration for the case that a later one cannot be used.
pub fn write_copy(path: &Path, config: &Config) -> Result<()> {
    let text = format!("{COPY_HEADER}{}{COPY_END}", config.to_text()?);
    if fs::read_to_string(path).is_ok_and(|current| current == text) {
        return Ok(());
    }
    write(path, &text).with_context(|| format!("cannot write {}", path.display()))
}

/// Replaces a file as a whole: after a crash, there is either the old or the new one.
pub fn write(path: &Path, text: &str) -> io::Result<()> {
    let directory = path.parent().unwrap_or(Path::new("/"));
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".new");
    let temporary = directory.join(name);
    // One that is left over from a crash.
    match fs::remove_file(&temporary) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let result = File::create_new(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, path))
        // The new name must be on the disk too.
        .and_then(|()| File::open(directory)?.sync_all());
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{paths::tests::Machine, units::full_name};

    fn config(sections: &[(&str, &str, &[&str])]) -> Config {
        let sections = sections.iter().map(|(name, mode, allow)| {
            format!("[service.{name:?}]\nmode = {mode:?}\nallow = {allow:?}\n")
        });
        Config::parse(&format!("#\n{}", sections.collect::<String>())).unwrap()
    }

    /// Units with their aliases. Those that start with `-` do not exist.
    fn units(list: &[&[&str]]) -> Units {
        let mut units = Units::new();
        for names in list {
            for name in *names {
                let unit = Unit {
                    id: full_name(names[0].trim_start_matches('-')),
                    is_missing: name.starts_with('-'),
                    ..Unit::default()
                };
                units.insert(full_name(name.trim_start_matches('-')), unit);
            }
        }
        units
    }

    fn error(result: Result<(Config, Vec<String>)>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    #[test]
    fn two_names_of_one_unit_reject_the_file() {
        let file = config(&[("ssh", "off", &[]), ("sshd", "off", &[])]);
        let known = units(&[&["ssh", "sshd"]]);
        assert!(error(accept(&file, None, Some(&known))).contains("two sections"));
        // On Ubuntu 24.04, the alias can be missing.
        let known = units(&[&["ssh"], &["-sshd"]]);
        assert!(accept(&file, None, Some(&known)).is_ok());
        assert!(accept(&file, None, None).is_ok());
    }

    #[test]
    fn aliases_become_real_names() {
        let file = config(&[("httpd", "enforce", &["/bin/sh"])]);
        let known = units(&[&["apache2", "httpd"]]);
        let (found, warnings) = accept(&file, None, Some(&known)).unwrap();
        assert_eq!(found, config(&[("apache2", "enforce", &["/bin/sh"])]));
        assert_eq!(warnings, Vec::<String>::new());
        // The copy has the real name, so nothing is gone.
        let (_, warnings) = accept(&file, Some(&found), Some(&known)).unwrap();
        assert_eq!(warnings, Vec::<String>::new());
        let own = units(&[&["torju", "guard"]]);
        let file = config(&[("guard", "learn", &[])]);
        assert!(error(accept(&file, None, Some(&own))).contains("its own service"));
    }

    #[test]
    fn a_likely_typo_rejects_the_file() {
        let previous = config(&[("nginx", "enforce", &[])]);
        let file = config(&[("ngnix", "enforce", &[])]);
        let known = units(&[&["nginx"], &["-ngnix"]]);
        let message = error(accept(&file, Some(&previous), Some(&known)));
        assert!(message.contains("probably a typo"), "{message}");
        // An alias that appears is no typo.
        let previous_alias = config(&[("sshd", "enforce", &[])]);
        let known = units(&[&["ssh", "sshd"]]);
        let (found, warnings) =
            accept(&previous_alias, Some(&previous_alias), Some(&known)).unwrap();
        assert!(found.services.contains_key("ssh.service") && warnings.is_empty());
        // Without systemd, a new name counts as unknown and an old one as existing.
        assert!(accept(&file, Some(&previous), None).is_err());
    }

    #[test]
    fn a_section_that_is_gone_for_another_reason_is_a_warning() {
        let previous = config(&[("nginx", "enforce", &[]), ("other", "basic", &[])]);
        for (file, known) in [
            // Nothing new.
            (config(&[]), units(&[&["nginx"]])),
            // The new one exists.
            (
                config(&[("app", "enforce", &[])]),
                units(&[&["nginx"], &["app"]]),
            ),
            // The old one does not exist any more.
            (
                config(&[("ngnix", "enforce", &[])]),
                units(&[&["-nginx"], &["-ngnix"]]),
            ),
        ] {
            let (_, warnings) = accept(&file, Some(&previous), Some(&known)).unwrap();
            assert_eq!(warnings.len(), 1, "{file:?}");
            assert!(warnings[0].contains("\"nginx\" is no longer enforced"));
        }
        // An unknown name that was there before is not a typo now.
        let previous = config(&[("nginx", "enforce", &[]), ("later", "learn", &[])]);
        let file = config(&[("later", "learn", &[])]);
        let known = units(&[&["nginx"], &["-later"]]);
        assert!(accept(&file, Some(&previous), Some(&known)).is_ok());
    }

    #[test]
    fn a_file_that_cannot_be_used_is_replaced_by_the_copy_or_the_defaults() {
        let bad = || Config::parse("x");
        let copy = config(&[("nginx", "enforce", &[])]);
        let found = decide(bad(), Ok(Some(copy.clone())), None);
        assert_eq!((&found.config, found.source), (&copy, Source::Copy));
        assert!(found.warnings[0].ends_with("Using the last valid configuration"));

        let found = decide(bad(), Ok(None), None);
        assert_eq!(found.source, Source::Defaults);
        assert!(found.warnings[0].contains("the built-in defaults"));

        // A damaged copy is reported too.
        let found = decide(bad(), Err(anyhow!("damaged")), None);
        assert_eq!(found.source, Source::Defaults);
        assert_eq!(found.warnings.len(), 2);

        // A valid file always wins.
        let file = config(&[("nginx", "learn", &[])]);
        let found = decide(Ok(file.clone()), Ok(Some(copy)), None);
        assert_eq!((found.config, found.source), (file, Source::File));
        assert_eq!(found.warnings, Vec::<String>::new());
    }

    #[test]
    fn sections_of_the_copy_that_became_the_same_unit_are_merged() {
        let copy = config(&[
            ("ssh", "basic", &["/bin/a", "/bin/b"]),
            ("sshd", "enforce", &["/bin/b", "/bin/c"]),
        ]);
        let known = units(&[&["ssh", "sshd"]]);
        let found = decide(Err(anyhow!("x")), Ok(Some(copy)), Some(&known));
        assert_eq!(found.config, config(&[("ssh", "enforce", &["/bin/b"])]));
    }

    #[test]
    fn the_configuration_in_use_stays_when_names_become_the_same() {
        let current = config(&[("ssh", "basic", &[]), ("sshd", "enforce", &["/bin/b"])]);
        let known = units(&[&["ssh", "sshd"]]);
        assert_eq!(keep(&current, Some(&known)), current);
        // One that gets a real name is still used.
        let current = config(&[("httpd", "enforce", &[])]);
        let known = units(&[&["apache2", "httpd"]]);
        let expected = config(&[("apache2", "enforce", &[])]);
        assert_eq!(keep(&current, Some(&known)), expected);
        assert_eq!(keep(&current, None), current);
    }

    #[test]
    fn close_names_are_suggested() {
        let existing = ["nginx.service", "php8.4-fpm.service", "cron.service"];
        let find = |name| suggestion(name, existing.into_iter());
        assert_eq!(find("ngnix.service"), Some("nginx"));
        assert_eq!(find("php8.3-fpm"), Some("php8.4-fpm"));
        assert_eq!(find("corn"), Some("cron"));
        assert_eq!(find("postgresql"), None);
        assert_eq!(find("x"), None);
    }

    #[test]
    fn a_file_is_not_read_while_someone_can_write_to_it() {
        let machine = Machine::new("state-writing");
        let path = machine.0.join("config.toml");
        let found = || complete_text(&path);
        assert_eq!(found(), Err(io::ErrorKind::NotFound));
        let mut first = File::create(&path).unwrap();
        first.write_all(b"a").unwrap();
        let second = File::options().append(true).open(&path).unwrap();
        for _ in 0..2 {
            assert_eq!(found(), Err(INCOMPLETE));
        }
        drop(first);
        assert_eq!(found(), Err(INCOMPLETE), "one of two writers is left");
        drop(second);
        assert_eq!(found().as_deref(), Ok("a"));
        // Reading it does not keep others from writing.
        let _reader = File::open(&path).unwrap();
        assert_eq!(found().as_deref(), Ok("a"));
        fs::write(&path, "b").unwrap();
        assert_eq!(found().as_deref(), Ok("b"));
        let error = parse(&path, &Err(INCOMPLETE)).unwrap_err();
        assert!(error.to_string().ends_with("is still being written"));
        // A directory cannot be read, and nobody writes to it.
        assert_eq!(complete_text(&machine.0), Err(io::ErrorKind::IsADirectory));
    }

    #[test]
    fn writers_only_wait_while_the_file_is_read() {
        let machine = Machine::new("state-lease");
        let path = machine.0.join("config.toml");
        fs::write(&path, "x").unwrap();
        let end = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..2000 {
                    fs::write(&path, "x").unwrap();
                }
                end.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            // A signal for a broken lease would end this process.
            while !end.load(std::sync::atomic::Ordering::Relaxed) {
                let text = complete_text(&path);
                assert!(
                    matches!(text.as_deref(), Ok("x") | Err(&INCOMPLETE)),
                    "{text:?}"
                );
            }
        });
    }

    #[test]
    fn files_are_replaced_as_a_whole() {
        let machine = Machine::new("state-write");
        let path = machine.0.join("config.toml");
        assert_eq!(read_copy(&path).unwrap(), None);
        assert!(format!("{:#}", read(&path).unwrap_err()).contains("is missing"));
        // Left over from a crash.
        machine.file("config.toml.new");
        let first = config(&[("nginx", "enforce", &["/bin/sh"])]);
        write_copy(&path, &first).unwrap();
        assert_eq!(read_copy(&path).unwrap(), Some(first.clone()));
        let is_same = |path: &Path| {
            use std::os::unix::fs::MetadataExt as _;
            fs::metadata(path).unwrap().ino()
        };
        let before = is_same(&path);
        write_copy(&path, &first).unwrap();
        assert_eq!(is_same(&path), before);
        write_copy(&path, &Config::default()).unwrap();
        assert_eq!(read_copy(&path).unwrap(), Some(Config::default()));
        assert_eq!(fs::read_dir(&machine.0).unwrap().count(), 1);
        let text = fs::read_to_string(&path).unwrap();
        for len in 0..text.len() {
            fs::write(&path, &text[..len]).unwrap();
            assert!(read_copy(&path).is_err(), "cut after {len} bytes");
        }
    }
}
