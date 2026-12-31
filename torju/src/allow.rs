//! Decides whether a program can be allowed, and explains how to fix it if not.
//!
//! The kernel side checks owners and permissions again at each start. This finds out the
//! same in advance, and where the program really is.

use std::{
    collections::BTreeSet,
    fmt, fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use anyhow::Result;
use rustix::fs::getxattr_query;
use torju_common::FILE_NAME_LEN;

use crate::{
    mounts::Mounts,
    paths::{Resolved, resolve_in, split},
    services::WORLD_WRITABLE_DIRS,
};

/// Longest name of a file that the kernel side can match exactly. It cuts names to
/// `FILE_NAME_LEN` with the final NUL, so one more byte would be ambiguous.
pub const MAX_NAME: usize = FILE_NAME_LEN - 2;

/// Where a program really is. The kernel side recognises it by this.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Place {
    /// Ends with `/`.
    pub directory: String,
    pub name: String,
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.directory, self.name)
    }
}

/// Why a program is not allowed at the moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub reason: String,
    /// What to do about it. Can be empty.
    pub fix: String,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.reason)?;
        if !self.fix.is_empty() {
            write!(f, ". {}", self.fix)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Inspection {
    /// `None` if it cannot be found out, or if others than root decide where it is. With
    /// a place, the program is allowed as soon as there is no reason left to refuse it,
    /// because the kernel side checks that itself.
    pub place: Option<Place>,
    pub refusal: Option<Refusal>,
    /// A change in one of these can change the result. Some may not exist.
    pub directories: BTreeSet<PathBuf>,
}

/// Looks up a program that a service may start. `root` is the root directory of the paths,
/// without a final `/`.
pub fn inspect(root: &str, path: &str, trusted_uid: u32, mounts: &mut Mounts) -> Inspection {
    let mut directories = BTreeSet::new();
    let mut add = |path: &Path| {
        directories.extend(path.ancestors().skip(1).map(Path::to_owned));
    };
    add(Path::new(&format!("{root}{path}")));
    let root = if root.is_empty() { "/" } else { root };
    let found = resolve_in(Path::new(root), path, trusted_uid);
    if let Ok(found) = &found {
        add(Path::new(&found.path));
        found.links.iter().for_each(|link| add(link));
    }
    let (place, refusal) = judge(path, found, trusted_uid, mounts);
    Inspection {
        place,
        refusal,
        directories,
    }
}

/// The first two fields of an [`Inspection`].
fn judge(
    path: &str,
    found: Result<Resolved>,
    trusted_uid: u32,
    mounts: &mut Mounts,
) -> (Option<Place>, Option<Refusal>) {
    let refused = |place, reason: String, fix: &str| {
        let fix = fix.to_owned();
        (place, Some(Refusal { reason, fix }))
    };
    let found = match found {
        Ok(found) => found,
        Err(error) => return refused(None, format!("{path}: {error:#}"), ""),
    };
    // Whoever can replace a link decides which program is allowed.
    let mut links = found.links.iter().filter_map(|link| link.to_str());
    if let Some(refusal) = links.find_map(|link| who_can_change(&split(link).0, trusted_uid)) {
        return refused(None, refusal.reason, &refusal.fix);
    }
    let (directory, name) = split(&found.path);
    if name.len() > MAX_NAME {
        let reason = format!(
            "the name of {} is longer than {MAX_NAME} bytes, so it cannot be told apart from \
             others",
            found.path
        );
        return refused(None, reason, "Rename the program");
    }
    let place = Place {
        directory,
        name: name.to_owned(),
    };
    if found.is_missing {
        // It can be missing for a moment, while it is replaced.
        let reason = format!("{} does not exist", found.path);
        return refused(Some(place), reason, "");
    }
    if fs::metadata(&found.path).is_ok_and(|metadata| metadata.is_dir()) {
        let reason = format!("{} is a directory", found.path);
        return refused(None, reason, "Only programs can be allowed");
    }
    let refusal = who_can_change(&found.path, trusted_uid).or_else(|| {
        let (point, user) = mounts.fuse_of_others(&found.path)?;
        Some(Refusal {
            reason: format!("{} decides what is in {point}", user_name(user)),
            fix: "An attacker could replace this program. Move it to another filesystem".into(),
        })
    });
    (Some(place), refusal)
}

/// Says who else than root can change a file or a directory above it, and what to do about
/// it. `path` must not contain links.
pub fn who_can_change(path: &str, trusted_uid: u32) -> Option<Refusal> {
    let path = Path::new(path.trim_end_matches('/'));
    let mut all: Vec<&Path> = path.ancestors().collect();
    all.reverse();
    all.into_iter()
        .filter(|path| !path.as_os_str().is_empty())
        .find_map(|path| {
            let metadata = fs::symlink_metadata(path).ok()?;
            let found = found_problem(path, &metadata, trusted_uid)?;
            Some(found)
        })
}

fn found_problem(path: &Path, metadata: &fs::Metadata, trusted_uid: u32) -> Option<Refusal> {
    let shown = path.display();
    let refusal = |who: &str, fix: String| {
        Some(Refusal {
            reason: format!("{who} can change {shown}"),
            fix: format!("An attacker could replace this program. {fix}"),
        })
    };
    let mode = metadata.mode();
    let with_slash = format!("{shown}/");
    if WORLD_WRITABLE_DIRS.contains(&with_slash.as_str()) {
        let fix = "Move it to a directory of root".to_owned();
        return refusal("every user", fix);
    }
    if metadata.uid() != trusted_uid && metadata.uid() != 0 {
        let all = if metadata.is_dir() { "-R " } else { "" };
        let fix = format!("Make root own it: chown {all}root: {shown}");
        return refusal(&user_name(metadata.uid()), fix);
    }
    if mode & 0o002 != 0 {
        return refusal("every user", format!("Prevent that: chmod o-w {shown}"));
    }
    if mode & 0o020 != 0 {
        // With an access control list, these bits are the most that it gives to anyone.
        if getxattr_query(path, "system.posix_acl_access").is_ok_and(|len| len > 0) {
            let fix = format!("Remove the list: setfacl -b {shown}");
            return refusal("someone in the access control list", fix);
        }
        let group = name_of(metadata.gid(), "/etc/group");
        let fix = format!("Prevent that: chmod g-w {shown}");
        return refusal(&format!("group {group}"), fix);
    }
    None
}

fn user_name(id: u32) -> String {
    format!("user {}", name_of(id, "/etc/passwd"))
}

/// Looks up a user or group. Users that only a directory service knows are shown by number.
fn name_of(id: u32, file: &str) -> String {
    let text = fs::read_to_string(file).unwrap_or_default();
    let id = id.to_string();
    let name = text.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        (fields.nth(1)? == id).then(|| format!("{name:?}"))
    });
    name.unwrap_or(id)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::paths::tests::Machine;

    fn set_mode(path: &str, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Checks only a part of the path, because the tests do not run as root in a directory
    /// of root.
    fn problem(path: &str) -> Option<Refusal> {
        let metadata = fs::symlink_metadata(path).unwrap();
        found_problem(Path::new(path), &metadata, metadata.uid())
    }

    #[test]
    fn programs_of_the_system_can_be_allowed() {
        let found = inspect("", "/bin/sh", 0, &mut Mounts::default());
        assert_eq!(found.refusal, None);
        let place = found.place.unwrap();
        let real = fs::canonicalize("/bin/sh").unwrap();
        assert_eq!(place.to_string(), real.to_str().unwrap());
    }

    #[test]
    fn the_reason_names_who_can_change_it_and_the_fix() {
        let machine = Machine::new("allow-who");
        let file = machine.file("app");
        set_mode(&file, 0o755);
        assert_eq!(problem(&file), None);
        for (mode, who, fix) in [
            (0o775, "group ", "chmod g-w"),
            (0o757, "every user", "chmod o-w"),
        ] {
            set_mode(&file, mode);
            let refusal = problem(&file).unwrap();
            assert!(refusal.reason.starts_with(who), "{refusal}");
            assert!(refusal.fix.contains(fix), "{refusal}");
        }
        let owner = fs::metadata(&file).unwrap().uid();
        if owner != 0 {
            let refusal = who_can_change(&file, 0).unwrap();
            // The first directory from the top decides: the one for temporary files.
            assert!(refusal.reason.ends_with("/tmp"), "{refusal}");
            let metadata = fs::metadata(&file).unwrap();
            let refusal = found_problem(Path::new(&file), &metadata, 0).unwrap();
            assert!(refusal.fix.contains("chown root: /"), "{refusal}");
        }
    }

    #[test]
    fn missing_programs_have_a_place() {
        let found = inspect("", "/usr/bin/no-such-program", 0, &mut Mounts::default());
        assert!(found.place.is_some());
        assert!(found.refusal.unwrap().reason.contains("does not exist"));
    }

    #[test]
    fn long_names_are_refused() {
        let allowed = |len: usize| {
            let path = format!("/usr/bin/{}", "a".repeat(len));
            let found = inspect("", &path, 0, &mut Mounts::default());
            (found.place.is_some(), found.refusal.unwrap().reason)
        };
        assert!(allowed(62).0);
        let (has_place, reason) = allowed(63);
        assert!(!has_place && reason.contains("longer than 62 bytes"));
    }

    #[test]
    fn directories_and_links_of_others_are_refused() {
        let found = inspect("", "/usr/bin", 0, &mut Mounts::default());
        assert!(found.place.is_none());
        let machine = Machine::new("allow-link");
        // It leads to a program of root, but anyone who can replace the link decides.
        let link = machine.link("sh", "/bin/sh");
        let found = inspect("", &link, machine.uid(), &mut Mounts::default());
        assert!(found.place.is_none());
        assert!(found.refusal.is_some());
    }

    #[test]
    fn paths_can_be_in_another_root_directory() {
        let machine = Machine::new("allow-root");
        let app = machine.file("bin/app");
        machine.link("current", "/bin/app");
        let root = machine.0.to_str().unwrap();
        let found = inspect(root, "/bin/app", machine.uid(), &mut Mounts::default());
        assert_eq!(found.place.unwrap().to_string(), app);
    }

    #[test]
    fn users_are_shown_by_name() {
        assert_eq!(name_of(0, "/etc/passwd"), "\"root\"");
        assert_eq!(name_of(4_000_000_000, "/etc/passwd"), "4000000000");
    }
}
