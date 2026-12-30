//! The configuration file format.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use torju_common::{MODE_BASIC, MODE_ENFORCE, MODE_LEARN, MODE_OFF};

use crate::{
    paths::validate,
    units::{full_name, short_name},
};

pub const DIRECTORY: &str = "/etc/torju";
pub const DEFAULT_PATH: &str = "/etc/torju/config.toml";

/// Where Torju keeps its own files.
pub const STATE_DIRECTORY: &str = "/var/lib/torju";

/// Name of the last valid configuration in there.
pub const COPY_NAME: &str = "config.toml";

/// The unit of the agent. If it were guarded, the agent could not run `systemctl` or write
/// its files.
const OWN_UNIT: &str = "torju.service";

/// Longest name of a unit.
const MAX_NAME: usize = 255;

/// Services with a section. Half of what the kernel's `UNITS` has room for.
const MAX_SERVICES: usize = 512;

/// Programs and files that are allowed, for all services. The kernel's `ALLOWED_PROGRAMS` and
/// `ALLOWED_FILES` have room for more than twice as many, because a change needs it twice, and
/// for the own programs. Each program is protected too, with the directories above it, which
/// takes several entries of `PROTECTED_INODES`.
const MAX_PROGRAMS: usize = 1000;
const MAX_FILES: usize = 250;

/// The top level of files for version 0.3 and older.
const OLD_KEYS: &[&str] = &["builtin", "services", "rule"];

/// How a service is guarded, ordered by strictness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Not at all.
    Off,
    /// Everything is allowed, but reported.
    Learn,
    /// Blocks what is almost always an attack, and reports the rest.
    Basic,
    /// Blocks everything that is not on the allowlist.
    Enforce,
}

impl Mode {
    /// One of the `MODE_*` constants.
    pub fn for_kernel(self) -> u32 {
        match self {
            Self::Off => MODE_OFF,
            Self::Learn => MODE_LEARN,
            Self::Basic => MODE_BASIC,
            Self::Enforce => MODE_ENFORCE,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Learn => "learn",
            Self::Basic => "basic",
            Self::Enforce => "enforce",
        }
    }
}

/// The section of a service.
// Unknown fields are errors everywhere: a typo must not silently weaken the protection.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Service {
    pub mode: Mode,
    /// Programs that it may start.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allow: BTreeSet<String>,
    /// Protected files and directories that it may change.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub allow_write: BTreeSet<String>,
}

/// Everything that is in the file. The names of the services have their suffix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub services: BTreeMap<String, Service>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct File {
    service: BTreeMap<String, Service>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            !text.is_empty(),
            "the file is empty. If that is intended, put a comment in it"
        );
        let table: toml::Table = toml::from_str(text).map_err(|error| in_one_line(&error, text))?;
        if let Some(key) = OLD_KEYS.iter().find(|&&key| table.contains_key(key)) {
            bail!(
                "\"{key}\" belongs to a file for Torju 0.3, which later versions cannot use. They \
                 guard services instead of the whole machine: \
                 https://github.com/clsouto/torju#configuration"
            );
        }
        let file: File = toml::from_str(text).map_err(|error| in_one_line(&error, text))?;
        let mut services = BTreeMap::new();
        for (name, service) in file.service {
            let full = full_name(&name);
            check_name(&full)?;
            service
                .check()
                .with_context(|| format!("[service.{name:?}]"))?;
            ensure!(
                services.insert(full, service).is_none(),
                "two sections are for the service {:?}",
                short_name(&name)
            );
        }
        let config = Self { services };
        config.check_size()?;
        Ok(config)
    }

    /// The same as a file, with full names.
    pub fn to_text(&self) -> Result<String> {
        let file = File {
            service: self.services.clone(),
        };
        toml::to_string(&file).context("cannot write the configuration")
    }

    fn check_size(&self) -> Result<()> {
        let count = |list: fn(&Service) -> usize| self.services.values().map(list).sum::<usize>();
        for (count, max, what) in [
            (self.services.len(), MAX_SERVICES, "services"),
            (count(|s| s.allow.len()), MAX_PROGRAMS, "allowed programs"),
            (
                count(|s| s.allow_write.len()),
                MAX_FILES,
                "entries in allow-write",
            ),
        ] {
            ensure!(count <= max, "there are {count} {what}, at most {max} fit");
        }
        Ok(())
    }
}

impl Service {
    fn check(&self) -> Result<()> {
        for path in &self.allow {
            validate(path)?;
            ensure!(
                !path.ends_with('/'),
                "allow: {path:?} is a directory, only programs can be allowed"
            );
        }
        for path in &self.allow_write {
            validate(path)?;
            let path = path.trim_end_matches('/');
            ensure!(!path.is_empty(), "allow-write: \"/\" cannot be allowed");
            for own in [DIRECTORY, STATE_DIRECTORY] {
                ensure!(
                    !is_in(path, own),
                    "allow-write: a service that can change {path} could lift its own restrictions"
                );
            }
        }
        Ok(())
    }
}

/// The errors of this library have several lines, which are hard to read in a log.
fn in_one_line(error: &toml::de::Error, text: &str) -> anyhow::Error {
    let message = error.message().trim().replace('\n', ", ");
    let start = error.span().and_then(|span| text.get(..span.start));
    match start {
        Some(before) => anyhow!("line {}: {message}", before.matches('\n').count() + 1),
        None => anyhow!(message),
    }
}

/// Whether `path` is `directory`, or something in it.
pub fn is_in(path: &str, directory: &str) -> bool {
    path.strip_prefix(directory)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Refuses names that are not possible, and the one of the agent.
pub fn check_name(name: &str) -> Result<()> {
    let short = short_name(name);
    ensure!(!short.is_empty(), "a service has no name");
    ensure!(
        name.len() <= MAX_NAME,
        "{short:?} is too long for the name of a service"
    );
    let is_valid = |c: char| c.is_ascii_alphanumeric() || ":-_.\\@".contains(c);
    ensure!(
        short.chars().all(is_valid) && !short.starts_with('@'),
        "{short:?} is not a valid name for a service"
    );
    ensure!(
        name != OWN_UNIT,
        "Torju cannot guard its own service: it could not work any more"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn error(text: &str) -> String {
        format!("{:#}", Config::parse(text).unwrap_err())
    }

    #[test]
    fn a_file_with_only_a_comment_means_the_defaults() {
        assert_eq!(Config::parse("# x\n").unwrap(), Config::default());
        let shipped = include_str!("../../dist/config.toml");
        assert_eq!(Config::parse(shipped).unwrap(), Config::default());
    }

    #[test]
    fn a_service_is_read() {
        let config = Config::parse(
            r#"
            [service."php8.4-fpm"]
            mode = "enforce"
            allow = ["/usr/bin/sh", "/usr/sbin/sendmail"]

            [service.control-panel]
            mode = "learn"
            allow-write = ["/etc/cron.d/"]
            "#,
        )
        .unwrap();
        let php = &config.services["php8.4-fpm.service"];
        assert_eq!((php.mode, php.allow.len()), (Mode::Enforce, 2));
        let panel = &config.services["control-panel.service"];
        assert_eq!(panel.allow_write, ["/etc/cron.d/".to_owned()].into());
        // What is written can be read again.
        let text = config.to_text().unwrap();
        assert_eq!(Config::parse(&text).unwrap(), config);
        let empty = Config::default().to_text().unwrap();
        assert!(Config::parse(&format!("#\n{empty}")).is_ok());
    }

    #[test]
    fn mistakes_reject_the_whole_file() {
        let mode = "mode = \"basic\"\n";
        for (text, expected) in [
            ("", "is empty"),
            ("[service.x]\n", "missing field `mode`"),
            ("[service.x]\nmode = \"blok\"", "unknown variant"),
            ("[service.x]\nmode = \"basic\"\nallwo = []", "unknown field"),
            ("[srevice.x]\nmode = \"basic\"", "unknown field"),
            ("# x\nx = ", "line 2: "),
        ] {
            assert!(error(text).contains(expected), "{text}: {}", error(text));
        }
        for (list, expected) in [
            ("allow = [\"bin/sh\"]", "not an absolute path"),
            ("allow = [\"/usr/bin/*\"]", "wildcard"),
            ("allow = [\"/usr/bin/\"]", "is a directory"),
            ("allow-write = [\"/etc/../etc/cron.d\"]", "must not contain"),
            ("allow-write = [\"/\"]", "cannot be allowed"),
            ("allow-write = [\"/etc/torju/\"]", "its own restrictions"),
            (
                "allow-write = [\"/var/lib/torju/x\"]",
                "its own restrictions",
            ),
        ] {
            let text = format!("[service.x]\n{mode}{list}");
            assert!(error(&text).contains(expected), "{text}: {}", error(&text));
        }
        let allowed = format!("[service.x]\n{mode}allow-write = [\"/etc/torju-other\"]");
        assert!(Config::parse(&allowed).is_ok());
    }

    #[test]
    fn names_are_checked() {
        let section = |name: &str| format!("[service.{name:?}]\nmode = \"off\"\n");
        let long = "a".repeat(MAX_NAME - ".service".len());
        for name in ["getty@tty1", "a\\x2db", &long] {
            assert!(Config::parse(&section(name)).is_ok(), "{name}");
        }
        for name in ["", ".service", "a/b", "a b", "ä", &(long + "a")] {
            assert!(Config::parse(&section(name)).is_err(), "{name}");
        }
        for name in ["torju", "torju.service"] {
            assert!(error(&section(name)).contains("its own service"), "{name}");
        }
        let twice = section("nginx") + &section("nginx.service");
        assert!(error(&twice).contains("two sections"));
    }

    #[test]
    fn files_of_older_versions_get_a_message_of_their_own() {
        for text in [
            "[builtin]\nmemfd = \"off\"",
            "[services]\nprograms = []",
            "[[rule]]\nname = \"x\"",
            // A mix of both.
            "[builtin]\n[service.x]\nmode = \"basic\"",
        ] {
            assert!(error(text).contains("Torju 0.3"), "{text}");
        }
    }

    #[test]
    fn there_is_a_limit_that_fits_into_the_kernel_side() {
        let list: Vec<String> = (0..=MAX_PROGRAMS).map(|i| format!("/bin/{i}")).collect();
        let text = format!("[service.x]\nmode = \"basic\"\nallow = {list:?}");
        assert!(error(&text).contains("allowed programs"));
    }
}
