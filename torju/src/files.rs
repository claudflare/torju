//! Decides which files services must not change on this machine.
//!
//! These are the files that let an attacker come back, or become root later.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
    path::Path,
};

use anyhow::{Error, Result, ensure};
use torju_common::{FILE_NAME_LEN, NAME_OF_LINK, NAME_PROTECTED};

use crate::{
    config::Services,
    policy::{Finding, resolve, validate},
};

const MAX_ENTRIES: usize = 256;

/// Half of what the kernel's `PROTECTED_INODES` and `PROTECTED_NAMES` maps have room
/// for, because replaced files can still be there.
const MAX_INODES: usize = 2048;
const MAX_NAMES: usize = 1024;

/// The configured list.
#[derive(Debug, Default)]
pub struct FilePolicy {
    /// Names of files that are protected in any directory.
    names: Vec<String>,
    /// Absolute paths, without a final `/`.
    paths: Vec<String>,
    /// Symbolic links are only followed if they belong to this user.
    trusted_uid: u32,
}

/// Where the file or directory of one entry is at the moment.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Protected {
    /// Files or directories, which may not exist, as the directory that contains
    /// them and their name. The value is `NAME_*`. Paths of directories end with `/`.
    pub entries: BTreeMap<(String, String), u32>,
    /// The files and directories that exist. An entry is not enough if something is
    /// mounted there, because that has another name or none.
    pub existing: BTreeSet<String>,
    /// The directories above the entries, which must stay in place.
    pub leading: BTreeSet<String>,
    /// Paths that are not protected, and why.
    pub problems: BTreeMap<String, String>,
    /// Why this is incomplete, if something could not be read. This may change, and
    /// a service may have caused it.
    pub failure: Option<String>,
}

impl FilePolicy {
    pub fn new(list: &[String], trusted_uid: u32, findings: &mut Vec<Finding>) -> Self {
        let mut policy = Self {
            trusted_uid,
            ..Self::default()
        };
        let mut problem = |text| {
            let text = format!("[services] files: {text}");
            findings.push(Finding::Problem(text));
        };
        for text in list.iter().take(MAX_ENTRIES) {
            if let Err(error) = policy.add(text) {
                problem(format!("{error:#}"));
            }
        }
        if list.len() > MAX_ENTRIES {
            problem(format!("only the first {MAX_ENTRIES} entries are used"));
        }
        if list.is_empty() {
            let text = "[services] files is empty".to_owned();
            findings.push(Finding::Note(text));
        }
        policy
    }

    fn add(&mut self, text: &str) -> Result<()> {
        if !text.contains('/') {
            check_name(text)?;
            // Applies the same rules to a name as to a path.
            validate(&format!("/{text}"))?;
            self.names.push(text.to_owned());
            return Ok(());
        }
        validate(text)?;
        let path = text.strip_suffix('/').unwrap_or(text);
        let (_, name) = split(path);
        check_name(name)?;
        self.paths.push(path.to_owned());
        Ok(())
    }

    /// Names of files that are protected in any directory.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Looks up the paths. Links are followed each time, because they may have
    /// changed.
    pub fn locate(&self) -> Vec<(&str, Protected)> {
        let mut inodes = HashSet::new();
        let mut names = 0;
        let mut located = Vec::new();
        for path in &self.paths {
            let mut protected = self.locate_path(path);
            let parents = protected.entries.keys().map(|(parent, _)| parent);
            let paths = protected.existing.iter().chain(&protected.leading);
            let new: Vec<String> = paths.chain(parents).cloned().collect();
            let count = new.iter().filter(|path| !inodes.contains(*path)).count();
            // Without this, one entry could take the place of all the others.
            if inodes.len() + count > MAX_INODES || names + protected.entries.len() > MAX_NAMES {
                let text = "there are too many entries and directories above them";
                protected = Protected::default();
                protected.problems.insert(path.clone(), text.to_owned());
            } else {
                inodes.extend(new);
                names += protected.entries.len();
            }
            located.push((path.as_str(), protected));
        }
        located
    }

    fn locate_path(&self, path: &str) -> Protected {
        let mut result = Protected::default();
        // The name itself, which could be a link that a service replaces.
        let (parent, name) = split(path);
        if let Ok(parent) = resolve(&parent, self.trusted_uid) {
            result.add_entry(parent.path, name, NAME_PROTECTED);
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
        result.add_entry(parent, name, NAME_PROTECTED);
        match kind(&target.path) {
            Ok(Kind::Directory) => {
                result.existing.insert(target.path + "/");
            }
            Ok(Kind::Other) => {
                result.existing.insert(target.path);
            }
            Ok(Kind::Missing) => {}
            Err(error) => result.add_error(path, &error.into()),
        }
        // A service could make a link on the way lead elsewhere.
        for link in target.links.iter().filter_map(|link| link.to_str()) {
            let (parent, name) = split(link);
            result.add_entry(parent, name, NAME_OF_LINK);
        }
        result
    }

    /// Reports entries that have no effect, or that may be a typo. Few machines have
    /// all the defaults.
    pub fn check(&self) -> Vec<Finding> {
        let problems = self.locate().into_iter().flat_map(|(path, protected)| {
            let failure = protected.failure.map(|error| (path.to_owned(), error));
            protected.problems.into_iter().chain(failure)
        });
        let problems = problems.map(|(path, error)| {
            let text = format!("[services] files: {path} is not protected: {error}");
            Finding::Problem(text)
        });
        let default = Services::default().files;
        let is_default = |path: &&String| {
            let mut default = default.iter();
            default.any(|entry| entry.strip_suffix('/').unwrap_or(entry) == path.as_str())
        };
        let notes = self.paths.iter().filter(|path| !is_default(path));
        let notes = notes.filter_map(|path| {
            let parent = Path::new(path).parent()?;
            let text = if !parent.exists() {
                "is not protected as long as its directory does not exist"
            } else if fs::symlink_metadata(path).is_err() {
                "does not exist yet"
            } else {
                return None;
            };
            let text = format!("[services] files: {path} {text}");
            Some(Finding::Note(text))
        });
        problems.chain(notes).collect()
    }

    /// The list, for display.
    pub fn describe(&self) -> impl Iterator<Item = String> {
        let names = self.names.iter().map(|name| format!("*/{name}"));
        names.chain(self.paths.iter().cloned())
    }
}

impl Protected {
    /// Without the directory, there is nothing to protect yet. Protecting its own
    /// name instead could stop a service from creating something harmless.
    fn add_entry(&mut self, parent: String, name: &str, value: u32) {
        match kind(&parent) {
            Ok(Kind::Directory) if !name.is_empty() => {}
            Ok(_) => return,
            Err(error) => {
                self.add_error(&parent, &error.into());
                return;
            }
        }
        // The names in the configuration were checked, but links can lead to others.
        if let Err(error) = check_name(name) {
            self.problems
                .insert(format!("{parent}{name}"), error.to_string());
            return;
        }
        let mut leading = parent.as_str();
        while let Some((above, _)) = leading.trim_end_matches('/').rsplit_once('/') {
            self.leading.insert(leading.to_owned());
            leading = &leading[..=above.len()];
        }
        let entry = self.entries.entry((parent, name.to_owned()));
        let strictest = entry.or_insert(value);
        *strictest = value.max(*strictest);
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
        Err(error) => match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => Ok(Kind::Missing),
            _ => Err(error),
        },
    }
}

/// The directory, with a final `/`, and the name of an absolute path.
fn split(path: &str) -> (String, &str) {
    let (parent, name) = path.rsplit_once('/').unwrap_or_default();
    (format!("{parent}/"), name)
}

fn check_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "an entry does not name a file");
    // The kernel side cuts longer names, so one of this length would be ambiguous.
    ensure!(
        name.len() < FILE_NAME_LEN - 1,
        "{name} is too long, names can have {} bytes",
        FILE_NAME_LEN - 2
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        os::unix::fs::{MetadataExt as _, symlink},
        path::PathBuf,
    };

    use super::*;

    struct Machine(PathBuf);

    impl Machine {
        fn new(name: &str) -> Self {
            let name = format!("torju-files-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }

        fn policy(&self, names: &[&str]) -> FilePolicy {
            let list: Vec<String> = names.iter().map(|name| self.path(name)).collect();
            let mut findings = Vec::new();
            let uid = fs::metadata(&self.0).unwrap().uid();
            let policy = FilePolicy::new(&list, uid, &mut findings);
            assert_eq!(findings, []);
            policy
        }

        /// Looks up these names. Entries and directories are relative to the
        /// machine again.
        fn locate(&self, names: &[&str]) -> (Vec<(String, String)>, Vec<String>) {
            let found = merged(&self.policy(names));
            assert!(found.problems.is_empty(), "{:?}", found.problems);
            let relative = |path: &String| path.strip_prefix(&self.path("")).unwrap().to_owned();
            let entries = found.entries.iter();
            (
                entries
                    .map(|((dir, name), _)| (relative(dir), name.clone()))
                    .collect(),
                found.existing.iter().map(relative).collect(),
            )
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn merged(policy: &FilePolicy) -> Protected {
        let mut result = Protected::default();
        for (_, mut protected) in policy.locate() {
            assert_eq!(protected.failure, None);
            result.entries.append(&mut protected.entries);
            result.existing.append(&mut protected.existing);
            result.leading.append(&mut protected.leading);
            result.problems.append(&mut protected.problems);
        }
        result
    }

    fn entry(directory: &str, name: &str) -> (String, String) {
        (directory.to_owned(), name.to_owned())
    }

    #[test]
    fn files_do_not_have_to_exist() {
        let machine = Machine::new("missing");
        fs::create_dir_all(machine.path("etc/cron.d")).unwrap();
        let found = machine.locate(&["etc/cron.d/", "etc/ld.so.preload", "none/systemd/"]);
        let entries = vec![entry("etc/", "cron.d"), entry("etc/", "ld.so.preload")];
        assert_eq!(found, (entries, vec!["etc/cron.d/".to_owned()]));
    }

    #[test]
    fn links_and_their_targets_are_protected() {
        let machine = Machine::new("links");
        fs::create_dir_all(machine.path("usr/lib/systemd")).unwrap();
        fs::create_dir_all(machine.path("etc")).unwrap();
        fs::write(machine.path("usr/passwd"), "").unwrap();
        symlink("usr/lib", machine.path("lib")).unwrap();
        symlink("../usr/passwd", machine.path("etc/passwd")).unwrap();
        let found = machine.locate(&["lib/systemd/", "usr/lib/systemd/", "etc/passwd"]);
        let entries = vec![
            // The link to `usr/lib`.
            entry("", "lib"),
            entry("etc/", "passwd"),
            entry("usr/", "passwd"),
            entry("usr/lib/", "systemd"),
        ];
        let existing = ["usr/lib/systemd/", "usr/passwd"].map(str::to_owned);
        assert_eq!(found, (entries, existing.to_vec()));

        let entries = merged(&machine.policy(&["lib/systemd/"])).entries;
        let value = |dir, name: &str| entries[&(machine.path(dir), name.to_owned())];
        assert_eq!(value("", "lib"), NAME_OF_LINK);
        assert_eq!(value("usr/lib/", "systemd"), NAME_PROTECTED);
    }

    #[test]
    fn links_to_long_names_are_a_problem() {
        let machine = Machine::new("long");
        let long = "a".repeat(FILE_NAME_LEN + 6);
        fs::write(machine.path(&long), "").unwrap();
        symlink(&long, machine.path("link")).unwrap();
        let policy = machine.policy(&["link"]);
        let names = merged(&policy).entries.into_keys().map(|(_, name)| name);
        assert_eq!(names.collect::<Vec<_>>(), ["link"]);
        assert!(matches!(policy.check()[..], [Finding::Problem(_)]));
    }

    #[test]
    fn directories_above_an_entry_stay_in_place() {
        let machine = Machine::new("leading");
        fs::create_dir_all(machine.path("a/b")).unwrap();
        let leading = merged(&machine.policy(&["a/b/c"])).leading;
        for (name, expected) in [("a/b/", true), ("a/", true), ("", true), ("a/b/c/", false)] {
            assert_eq!(leading.contains(&machine.path(name)), expected, "{name}");
        }
        assert!(!leading.contains("/"));
    }

    #[test]
    fn an_entry_that_does_not_fit_leaves_the_others_alone() {
        let machine = Machine::new("many");
        let deep = |i| format!("{i}/{}", "d/".repeat(20));
        let mut names: Vec<String> = (0..120).map(|i| deep(i) + "x").collect();
        for i in 0..120 {
            fs::create_dir_all(machine.path(&deep(i))).unwrap();
        }
        names.push("last".to_owned());
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let policy = machine.policy(&names);
        let located = policy.locate();
        let fits = |i: usize| located[i].1.problems.is_empty() && !located[i].1.entries.is_empty();
        assert!(fits(0) && fits(90) && !fits(110) && fits(120));
        let inodes = located.iter().flat_map(|(_, found)| &found.leading);
        assert!(inodes.collect::<HashSet<_>>().len() <= MAX_INODES);
        assert!(
            policy
                .check()
                .iter()
                .any(|f| matches!(f, Finding::Problem(_)))
        );
    }

    #[test]
    fn a_failed_lookup_is_not_a_missing_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let machine = Machine::new("failure");
        fs::create_dir_all(machine.path("a/b")).unwrap();
        let policy = machine.policy(&["a/b/c"]);
        assert_eq!(policy.locate()[0].1.failure, None);
        let set_mode = |mode| {
            let mode = fs::Permissions::from_mode(mode);
            fs::set_permissions(machine.path("a"), mode).unwrap();
        };
        set_mode(0);
        let failure = policy.locate()[0].1.failure.clone();
        let is_root = fs::read_dir(machine.path("a")).is_ok();
        set_mode(0o755);
        assert!(failure.is_some() || is_root);
    }

    #[test]
    fn entries_without_effect_are_reported() {
        let machine = Machine::new("findings");
        fs::write(machine.path("file"), "").unwrap();
        symlink("file", machine.path("link")).unwrap();
        assert_eq!(machine.policy(&["file", "link"]).check(), []);
        let findings = machine.policy(&["typo", "none/file"]).check();
        assert!(matches!(findings[..], [Finding::Note(_), Finding::Note(_)]));
        // Someone else's link.
        let mut policy = machine.policy(&["link"]);
        policy.trusted_uid += 1;
        assert!(matches!(policy.check()[..], [Finding::Problem(_)]));
        // The link itself is still protected.
        assert_eq!(merged(&policy).entries.len(), 1);

        let mut findings = Vec::new();
        let policy = FilePolicy::new(&Services::default().files, 0, &mut findings);
        let is_note = |finding: &Finding| matches!(finding, Finding::Note(_));
        assert!(!policy.check().iter().any(is_note));
        assert_eq!(findings, []);
    }

    #[test]
    fn invalid_entries_are_skipped_and_reported() {
        let long = "a".repeat(FILE_NAME_LEN - 1);
        for bad in [
            "", "/", ".", "..", "a*", "/etc/*/x", "etc/x", "/a/../b", &long,
        ] {
            let mut findings = Vec::new();
            let list = [bad.to_owned(), "authorized_keys".to_owned()];
            let policy = FilePolicy::new(&list, 0, &mut findings);
            assert_eq!(findings.len(), 1, "{bad:?}");
            assert_eq!(policy.names(), ["authorized_keys"]);
            assert!(policy.paths.is_empty(), "{bad:?}");
        }
        let mut findings = Vec::new();
        FilePolicy::new(&["a".repeat(FILE_NAME_LEN - 2)], 0, &mut findings);
        assert_eq!(findings, []);
    }
}
