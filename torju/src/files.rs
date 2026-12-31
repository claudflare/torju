//! Decides which files services must not change on this machine.
//!
//! These are the files that let an attacker come back, or become root later, those of Torju,
//! and the programs that services may start.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
};

use anyhow::{Error, Result, ensure};
use torju_common::{
    INODE_HAS_ALLOWED, INODE_IS_LOCKED, INODE_IS_PROGRAM, INODE_PROTECTED, NAME_OF_LINK,
    NAME_OF_PROGRAM, NAME_PROTECTED,
};

use crate::{
    allow::{MAX_NAME, Place},
    config::is_in,
    paths::{is_not_found, resolve, split},
};

/// Files with one of these names are protected in any directory.
const NAMES: &[&str] = &["authorized_keys", "authorized_keys2"];

/// Files, and directories with everything in them.
const PATHS: &[&str] = &[
    "/etc/ssh",
    "/etc/crontab",
    "/etc/anacrontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron",
    "/var/spool/at",
    "/etc/systemd",
    "/run/systemd/system",
    "/usr/lib/systemd",
    "/usr/local/lib/systemd",
    "/lib/systemd",
    "/etc/init.d",
    "/etc/rc.d",
    "/etc/rc.local",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/environment",
    "/etc/profile",
    "/etc/profile.d",
    "/etc/bash.bashrc",
    "/etc/bashrc",
];

/// Where services cannot delete or empty anything either: this could lift their
/// restrictions.
const LOCKED: &[&str] = &[crate::config::DIRECTORY, crate::config::STATE_DIRECTORY];

/// Half of what the kernel's `PROTECTED_INODES` and `PROTECTED_NAMES` maps have room
/// for, because replaced files can still be there.
const MAX_INODES: usize = 4096;
const MAX_NAMES: usize = 4096;

/// What to protect on this machine.
#[derive(Debug)]
pub struct FilePolicy {
    /// Absolute paths, without a final `/`, and the `INODE_*` flags of what they lead to.
    paths: Vec<(String, u32)>,
    /// Symbolic links are only followed if they belong to this user.
    trusted_uid: u32,
}

/// Where the file or directory of one entry is at the moment.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Protected {
    /// Files or directories, which may not exist, and their `NAME_*` flags.
    pub entries: BTreeMap<Place, u32>,
    /// The files and directories that exist, and their `INODE_*` flags. An entry is not
    /// enough if something is mounted there, because that has another name or none. Paths of
    /// directories end with `/`.
    pub existing: BTreeMap<String, u32>,
    /// The directories above the entries, which must stay in place.
    pub leading: BTreeSet<String>,
    /// Paths that are not protected, and why.
    pub problems: BTreeMap<String, String>,
    /// Why this is incomplete, if something could not be read. This may change, and
    /// a service may have caused it.
    pub failure: Option<String>,
}

/// What services may start and change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Places {
    pub programs: BTreeSet<Place>,
    pub writable: BTreeSet<Writable>,
}

impl Places {
    pub fn is_subset(&self, other: &Self) -> bool {
        self.programs.is_subset(&other.programs) && self.writable.is_subset(&other.writable)
    }
}

/// Something that a service may change.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Writable {
    /// This file, or this directory with everything in it. Directories end with `/`.
    Whole(String),
    /// What has this name now or later.
    Named(Place),
}

impl FilePolicy {
    pub fn new(trusted_uid: u32) -> Self {
        Self::of(PATHS, LOCKED, trusted_uid)
    }

    fn of(paths: &[&str], locked: &[&str], trusted_uid: u32) -> Self {
        let with = |paths: &[&str], flags| {
            let paths = paths.iter().map(|&path| (path.to_owned(), flags));
            paths.collect::<Vec<_>>()
        };
        let mut all = with(locked, INODE_PROTECTED | INODE_IS_LOCKED);
        all.extend(with(paths, INODE_PROTECTED));
        Self {
            paths: all,
            trusted_uid,
        }
    }

    /// Names of files that are protected in any directory.
    pub fn names(&self) -> &'static [&'static str] {
        NAMES
    }

    /// Looks up the paths, by which the results are named. Links are followed each time,
    /// because they may have changed. `groups` is what services may start and change. If there is
    /// not enough room, the last ones are left out.
    pub fn locate(&self, groups: &[&Places]) -> Vec<(String, Protected)> {
        let mut limit = Limit::default();
        let mut located = Vec::new();
        for (path, flags) in &self.paths {
            located.push((
                path.clone(),
                limit.apply(path, self.locate_path(path, *flags)),
            ));
        }
        // In several groups, the first counts.
        let mut seen = HashSet::new();
        for places in groups {
            for program in &places.programs {
                let name = program.to_string();
                if !seen.insert(name.clone()) {
                    continue;
                }
                let mut protected = Protected::default();
                protected.add_entry(program.clone(), NAME_PROTECTED | NAME_OF_PROGRAM);
                protected.add_existing(&name, INODE_PROTECTED | INODE_IS_PROGRAM);
                located.push((name.clone(), limit.apply(&name, protected)));
            }
            for writable in &places.writable {
                let mut protected = Protected::default();
                let (label, path) = match writable {
                    Writable::Whole(path) => (format!("allow-write {path}"), path),
                    Writable::Named(place) => (format!("allow-write in {place}"), &place.directory),
                };
                if !seen.insert(label.clone()) {
                    continue;
                }
                protected.existing.insert(path.clone(), INODE_HAS_ALLOWED);
                located.push((label, limit.apply(path, protected)));
            }
        }
        located
    }

    /// Which of these programs [`Self::locate`] leaves out, and why.
    pub fn left_out(&self, places: &Places) -> BTreeMap<Place, Option<String>> {
        let located: BTreeMap<String, Protected> = self.locate(&[places]).into_iter().collect();
        let problem = |program: &Place| {
            let problems = &located.get(&program.to_string())?.problems;
            problems.values().next().cloned()
        };
        let programs = places.programs.iter();
        programs
            .filter_map(|program| Some((program.clone(), Some(problem(program)?))))
            .collect()
    }

    fn locate_path(&self, path: &str, flags: u32) -> Protected {
        let mut result = Protected::default();
        // The name itself, which could be a link that a service replaces.
        let (parent, name) = split(path);
        if let Ok(parent) = resolve(&parent, self.trusted_uid) {
            result.add_entry(place(parent.path, name), NAME_PROTECTED);
        }
        // What it leads to.
        let target = match resolve(path, self.trusted_uid) {
            Ok(target) => target,
            Err(error) => {
                result.add_error(path, &error);
                return result;
            }
        };
        let (parent, name) = split(&target.path);
        result.add_entry(place(parent, name), NAME_PROTECTED);
        result.add_existing(&target.path, flags);
        // A service could make a link on the way lead elsewhere.
        for link in target.links.iter().filter_map(|link| link.to_str()) {
            let (parent, name) = split(link);
            result.add_entry(place(parent, name), NAME_PROTECTED | NAME_OF_LINK);
        }
        result
    }

    /// What an entry of `allow-write` stands for at the moment.
    pub fn writable(&self, path: &str) -> Result<BTreeSet<Writable>> {
        let target = resolve(path.trim_end_matches('/'), self.trusted_uid)?;
        let is_own = |own: &&str| {
            resolve(own, self.trusted_uid).is_ok_and(|own| is_in(&target.path, &own.path))
        };
        ensure!(!LOCKED.iter().any(is_own), "it belongs to Torju");
        let (directory, name) = split(&target.path);
        ensure!(
            name.len() <= MAX_NAME,
            "its name is longer than {MAX_NAME} bytes"
        );
        // Something that is mounted there has another name or none.
        let whole = match kind(&target.path)? {
            Kind::Directory => Some(target.path.clone() + "/"),
            Kind::Other => Some(target.path.clone()),
            Kind::Missing => None,
        };
        let mut result: BTreeSet<_> = whole.into_iter().map(Writable::Whole).collect();
        result.insert(Writable::Named(place(directory, name)));
        Ok(result)
    }

    /// Why allowing a change of this path has no effect, if that is so.
    pub fn no_effect(&self, path: &str) -> Option<String> {
        let real = |path: &str| {
            let path = path.trim_end_matches('/');
            resolve(path, self.trusted_uid).map_or_else(|_| path.to_owned(), |found| found.path)
        };
        let path = real(path);
        if NAMES.contains(&split(&path).1) {
            return None;
        }
        let mut below = None;
        for (listed, _) in &self.paths {
            let protected = real(listed);
            if is_in(&path, &protected) {
                return None;
            }
            if is_in(&protected, &path) {
                below.get_or_insert(listed);
            }
        }
        // What is closest to a file decides, and that is the entry for the other one.
        Some(below.map_or_else(
            || "Torju does not protect it".to_owned(),
            |below| {
                format!(
                    "Torju protects only some of what is in it, such as {below}. Name that instead"
                )
            },
        ))
    }
}

fn place(directory: String, name: &str) -> Place {
    Place {
        directory,
        name: name.to_owned(),
    }
}

/// Counts what goes into the maps of the kernel side.
#[derive(Default)]
struct Limit {
    inodes: HashSet<String>,
    names: usize,
}

impl Limit {
    /// Without this, one entry could take the place of all the others.
    fn apply(&mut self, path: &str, protected: Protected) -> Protected {
        let parents = protected.entries.keys().map(|place| &place.directory);
        let paths = protected.existing.keys().chain(&protected.leading);
        let new: Vec<String> = paths.chain(parents).cloned().collect();
        let count = new.iter().filter(|path| !self.inodes.contains(*path));
        if self.inodes.len() + count.count() > MAX_INODES
            || self.names + protected.entries.len() > MAX_NAMES
        {
            let text = "there are too many files and directories above them";
            let problems = BTreeMap::from([(path.to_owned(), text.to_owned())]);
            return Protected {
                problems,
                ..Protected::default()
            };
        }
        self.inodes.extend(new);
        self.names += protected.entries.len();
        protected
    }
}

impl Protected {
    /// Without the directory, there is nothing to protect yet. Protecting its own
    /// name instead could stop a service from creating something harmless.
    fn add_entry(&mut self, place: Place, flags: u32) {
        let Place { directory, name } = &place;
        match kind(directory) {
            Ok(Kind::Directory) if !name.is_empty() => {}
            Ok(_) => return,
            Err(error) => {
                self.add_error(directory, &error.into());
                return;
            }
        }
        if name.len() > MAX_NAME {
            let text = format!("its name is longer than {MAX_NAME} bytes");
            self.problems.insert(place.to_string(), text);
            return;
        }
        let mut leading = directory.as_str();
        while let Some((above, _)) = leading.trim_end_matches('/').rsplit_once('/') {
            self.leading.insert(leading.to_owned());
            leading = &leading[..=above.len()];
        }
        *self.entries.entry(place).or_default() |= flags;
    }

    fn add_existing(&mut self, path: &str, flags: u32) {
        match kind(path) {
            Ok(Kind::Directory) => {
                self.existing.insert(format!("{path}/"), flags);
            }
            Ok(Kind::Other) => {
                self.existing.insert(path.to_owned(), flags);
            }
            Ok(Kind::Missing) => {}
            Err(error) => self.add_error(path, &error.into()),
        }
    }

    fn add_error(&mut self, path: &str, error: &Error) {
        let text = format!("{error:#}");
        if error.is::<io::Error>() {
            self.failure = Some(text);
        } else {
            self.problems.insert(path.to_owned(), text);
        }
    }
}

enum Kind {
    Directory,
    Other,
    Missing,
}

fn kind(path: &str) -> io::Result<Kind> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Kind::Directory),
        Ok(_) => Ok(Kind::Other),
        Err(error) if is_not_found(&error) => Ok(Kind::Missing),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::tests::Machine;

    /// A policy for these names in the machine.
    fn policy(machine: &Machine, names: &[&str]) -> FilePolicy {
        let paths: Vec<String> = names.iter().map(|name| machine.path(name)).collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        FilePolicy::of(&paths, &[], machine.uid())
    }

    fn locate(policy: &FilePolicy) -> Vec<(String, Protected)> {
        policy.locate(&[])
    }

    fn merged(policy: &FilePolicy) -> Protected {
        let mut result = Protected::default();
        for (_, mut protected) in locate(policy) {
            assert_eq!(protected.failure, None);
            result.entries.append(&mut protected.entries);
            result.existing.append(&mut protected.existing);
            result.leading.append(&mut protected.leading);
            result.problems.append(&mut protected.problems);
        }
        result
    }

    /// Looks up these names. The results are relative to the machine again.
    fn found(machine: &Machine, names: &[&str]) -> (Vec<String>, Vec<String>) {
        let found = merged(&policy(machine, names));
        assert!(found.problems.is_empty(), "{:?}", found.problems);
        let relative = |path: String| path.strip_prefix(&machine.path("")).unwrap().to_owned();
        let entries = found
            .entries
            .keys()
            .map(|place| relative(place.to_string()));
        let existing = found.existing.into_keys().map(relative);
        (entries.collect(), existing.collect())
    }

    #[test]
    fn files_do_not_have_to_exist() {
        let machine = Machine::new("files-missing");
        machine.dir("etc/cron.d");
        let (entries, existing) = found(
            &machine,
            &["etc/cron.d", "etc/ld.so.preload", "none/systemd"],
        );
        assert_eq!(entries, ["etc/cron.d", "etc/ld.so.preload"]);
        assert_eq!(existing, ["etc/cron.d/"]);
    }

    #[test]
    fn links_and_their_targets_are_protected() {
        let machine = Machine::new("files-links");
        machine.dir("usr/lib/systemd");
        machine.dir("etc");
        machine.file("usr/passwd");
        machine.link("lib", "usr/lib");
        machine.link("etc/passwd", "../usr/passwd");
        let (entries, existing) =
            found(&machine, &["lib/systemd", "usr/lib/systemd", "etc/passwd"]);
        // The first one is the link to `usr/lib`.
        assert_eq!(
            entries,
            ["lib", "etc/passwd", "usr/passwd", "usr/lib/systemd"]
        );
        assert_eq!(existing, ["usr/lib/systemd/", "usr/passwd"]);

        let entries = merged(&policy(&machine, &["lib/systemd"])).entries;
        let flags = |dir: &str, name| {
            let dir = if dir.is_empty() {
                machine.path("")
            } else {
                machine.path(dir)
            };
            entries[&place(dir, name)]
        };
        assert_eq!(flags("", "lib"), NAME_PROTECTED | NAME_OF_LINK);
        assert_eq!(flags("usr/lib/", "systemd"), NAME_PROTECTED);
    }

    #[test]
    fn links_to_long_names_are_a_problem() {
        let machine = Machine::new("files-long");
        let long = "a".repeat(MAX_NAME + 1);
        machine.file(&long);
        machine.link("link", &long);
        let found = merged(&policy(&machine, &["link"]));
        assert_eq!(found.entries.len(), 1);
        assert_eq!(found.problems.len(), 1);
    }

    #[test]
    fn directories_above_an_entry_stay_in_place() {
        let machine = Machine::new("files-leading");
        machine.dir("a/b");
        let leading = merged(&policy(&machine, &["a/b/c"])).leading;
        for (name, expected) in [("a/b/", true), ("a/", true), ("", true), ("a/b/c/", false)] {
            assert_eq!(leading.contains(&machine.path(name)), expected, "{name}");
        }
        assert!(!leading.contains("/"));
    }

    #[test]
    fn an_entry_that_does_not_fit_leaves_the_others_alone() {
        let machine = Machine::new("files-many");
        let deep = |i| format!("{i}/{}", "d/".repeat(40));
        let mut names: Vec<String> = (0..120).map(|i| deep(i) + "x").collect();
        for i in 0..120 {
            machine.dir(&deep(i));
        }
        names.push("last".to_owned());
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let located = locate(&policy(&machine, &names));
        let fits = |i: usize| located[i].1.problems.is_empty() && !located[i].1.entries.is_empty();
        assert!(fits(0) && fits(90) && !fits(110) && fits(120));
        let inodes = located.iter().flat_map(|(_, found)| &found.leading);
        assert!(inodes.collect::<HashSet<_>>().len() <= MAX_INODES);
    }

    #[test]
    fn what_is_in_use_comes_first() {
        let machine = Machine::new("files-in-use");
        let places = |first: usize, last_name: &str| {
            let deep = |i| machine.path(&format!("{i:03}/{}", "d/".repeat(40)));
            let programs = (first..first + 60).map(|i| place(deep(i), "x"));
            let last = place(machine.path(""), last_name);
            let programs: BTreeSet<Place> = programs.chain([last]).collect();
            for program in &programs {
                fs::create_dir_all(&program.directory).unwrap();
            }
            // More than there is room for after the last program that fits.
            let own = |i| machine.path(&format!("writable-{last_name}/{i}/"));
            let writable = (0..60).map(|i| Writable::Named(place(own(i), "x")));
            let writable = writable.collect();
            Places { programs, writable }
        };
        let policy = policy(&machine, &[]);
        let (old, new) = (places(100, "old"), places(0, "new"));
        assert!(policy.left_out(&old).is_empty() && policy.left_out(&new).is_empty());
        let located = policy.locate(&[&old, &new]);
        let left_out: Vec<&String> = located
            .iter()
            .filter(|(_, found)| !found.problems.is_empty())
            .map(|(name, _)| name)
            .collect();
        assert!(!left_out.is_empty());
        let is_old = |name: &str| {
            name.contains("writable-old") || old.programs.iter().any(|old| old.to_string() == name)
        };
        assert!(
            located
                .iter()
                .any(|(name, _)| name.contains("writable-old"))
        );
        assert!(!left_out.iter().any(|name| is_old(name)), "{left_out:?}");
    }

    #[test]
    fn a_failed_lookup_is_not_a_missing_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let machine = Machine::new("files-failure");
        machine.dir("a/b");
        let policy = policy(&machine, &["a/b/c"]);
        assert_eq!(locate(&policy)[0].1.failure, None);
        let set_mode = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(machine.path("a"), mode).unwrap();
        };
        set_mode(0);
        let failure = locate(&policy)[0].1.failure.clone();
        let is_root = fs::read_dir(machine.path("a")).is_ok();
        set_mode(0o755);
        assert!(failure.is_some() || is_root);
    }

    #[test]
    fn links_of_others_are_a_problem() {
        let machine = Machine::new("files-others");
        machine.file("file");
        machine.link("link", "file");
        let mut policy = policy(&machine, &["link"]);
        assert!(merged(&policy).problems.is_empty());
        policy.trusted_uid += 1;
        let found = merged(&policy);
        assert_eq!(found.problems.len(), 1);
        // The link itself is still protected.
        assert_eq!(found.entries.len(), 1);
    }

    #[test]
    fn the_built_in_list_has_no_problems() {
        for name in NAMES.iter().chain(PATHS).chain(LOCKED) {
            assert!(split(&format!("/{name}")).1.len() <= MAX_NAME);
            assert!(!name.ends_with('/'));
        }
        let found = merged(&FilePolicy::new(0));
        assert_eq!(found.problems, BTreeMap::new());
        assert!(found.existing.contains_key("/etc/passwd"));
    }

    #[test]
    fn allowed_programs_are_protected() {
        let machine = Machine::new("files-programs");
        let program = machine.file("bin/app");
        let place = place(machine.path("bin/"), "app");
        let policy = policy(&machine, &[]);
        let places = Places {
            programs: [place.clone()].into(),
            ..Places::default()
        };
        let located = policy.locate(&[&places, &places]);
        let [(name, found)] = &located[..] else {
            panic!("one entry");
        };
        assert_eq!(*name, program);
        assert_eq!(found.entries[&place], NAME_PROTECTED | NAME_OF_PROGRAM);
        assert_eq!(found.existing[&program], INODE_PROTECTED | INODE_IS_PROGRAM);
        assert!(found.leading.contains(&machine.path("bin/")));
    }

    #[test]
    fn what_can_be_written_is_found_through_links() {
        let machine = Machine::new("files-writable");
        machine.dir("etc/cron.d");
        machine.link("cron", "etc/cron.d");
        let policy = policy(&machine, &["etc/cron.d"]);
        let directory = Writable::Whole(machine.path("etc/cron.d/"));
        let named = |name: &str| {
            let (directory, name) = split(name);
            Writable::Named(place(machine.path(&directory[1..]), name))
        };
        assert_eq!(
            policy.writable(&machine.path("cron/")).unwrap(),
            [directory, named("/etc/cron.d")].into()
        );
        assert_eq!(
            policy.writable(&machine.path("etc/cron.d/new")).unwrap(),
            [named("/etc/cron.d/new")].into()
        );
        for (path, expected) in [
            ("cron", true),
            ("etc", false),
            ("etc/cron.d/x", true),
            ("etc/cron", false),
            ("home/.ssh/authorized_keys", true),
        ] {
            assert_eq!(
                policy.no_effect(&machine.path(path)).is_none(),
                expected,
                "{path}"
            );
        }
        // The files of Torju, also through a link.
        let own = FilePolicy::new(0);
        assert!(own.writable("/etc/torju/config.toml").is_err());
        assert!(own.writable("/etc/../etc/torju").is_err());
    }
}
