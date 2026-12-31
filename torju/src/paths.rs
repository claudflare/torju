//! Paths in the configuration and in the built-in lists, and what they lead to.

use std::{
    collections::VecDeque,
    ffi::OsString,
    fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context as _, Result, ensure};
use torju_common::RULE_PATH_LEN;

/// Same limit as the kernel.
const MAX_SYMLINKS: usize = 40;

/// Encodes a path as the bytes a program's path must start with to match.
///
/// Directories end with `/` and match everything below them. Programs include
/// the terminating NUL, so that `/usr/bin/nc` does not match `/usr/bin/ncat`. A final `*`
/// matches any ending.
pub fn pattern(path: &str) -> Result<Vec<u8>> {
    let pattern = if let Some(prefix) = path.strip_suffix('*') {
        prefix.as_bytes().to_vec()
    } else if path.ends_with('/') {
        path.as_bytes().to_vec()
    } else {
        [path.as_bytes(), b"\0"].concat()
    };
    ensure!(
        pattern.len() <= RULE_PATH_LEN,
        "{path} is too long, at most {RULE_PATH_LEN} bytes are supported"
    );
    Ok(pattern)
}

/// Checks a path that someone has written.
pub fn validate(path: &str) -> Result<()> {
    ensure!(path.starts_with('/'), "{path:?} is not an absolute path");
    ensure!(!path.contains('\0'), "{path:?} contains a NUL byte");
    ensure!(
        path.trim() == path,
        "{path:?} starts or ends with white space"
    );
    ensure!(
        !path.contains(['*', '?']),
        "{path:?} contains a wildcard, which is not supported"
    );
    ensure!(
        !path.contains("//") && !path.split('/').any(|part| part == "." || part == ".."),
        "{path:?} must not contain \"//\", \".\" or \"..\""
    );
    Ok(())
}

#[derive(Debug)]
pub struct Resolved {
    /// As the host sees it, without links.
    pub path: String,
    pub is_missing: bool,
    /// The symbolic links on the way.
    pub links: Vec<PathBuf>,
}

/// Resolves the symbolic links in `path`, as far as it exists, keeping the
/// trailing `/` of directories.
///
/// Links that do not belong to `trusted_uid` are refused. Otherwise their owner
/// could make an entry apply to a file of their choice.
pub fn resolve(path: &str, trusted_uid: u32) -> Result<Resolved> {
    resolve_in(Path::new("/"), path, trusted_uid)
}

/// The same for a process whose root directory is `root`, which must not contain links.
pub fn resolve_in(root: &Path, path: &str, trusted_uid: u32) -> Result<Resolved> {
    let mut resolved = root.to_owned();
    let mut is_missing = false;
    let mut links = Vec::new();
    let mut pending: VecDeque<OsString> = names(Path::new(path)).collect();

    while let Some(name) = pending.pop_front() {
        if name == ".." {
            if resolved != root {
                resolved.pop();
            }
            continue;
        }
        let next = resolved.join(&name);
        if is_missing {
            resolved = next;
            continue;
        }
        match fs::symlink_metadata(&next) {
            Ok(metadata) if metadata.is_symlink() => {
                ensure!(
                    metadata.uid() == trusted_uid,
                    "{} is a symbolic link that does not belong to root",
                    next.display()
                );
                ensure!(links.len() < MAX_SYMLINKS, "too many symbolic links");
                let target = fs::read_link(&next)?;
                links.push(next);
                if target.is_absolute() {
                    resolved = root.to_owned();
                }
                for name in names(&target).collect::<Vec<_>>().into_iter().rev() {
                    pending.push_front(name);
                }
            }
            Ok(_) => resolved = next,
            Err(error) if is_not_found(&error) => {
                is_missing = true;
                resolved = next;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot access {}", next.display()));
            }
        }
    }

    if path.ends_with('/') && resolved != Path::new("/") {
        resolved.as_mut_os_string().push("/");
    }
    let path = resolved
        .into_os_string()
        .into_string()
        .map_err(|path| anyhow::anyhow!("{path:?} is not valid UTF-8"))?;
    Ok(Resolved {
        path,
        is_missing,
        links,
    })
}

/// Names in a path, including `..` but not `/` or `.`.
fn names(path: &Path) -> impl Iterator<Item = OsString> {
    path.components().filter_map(|component| match component {
        Component::Normal(name) => Some(name.to_owned()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    })
}

/// The directory, with a final `/`, and the name of an absolute path.
pub fn split(path: &str) -> (String, &str) {
    let (parent, name) = path.rsplit_once('/').unwrap_or_default();
    (format!("{parent}/"), name)
}

/// Whether there is nothing with this path.
pub fn is_not_found(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    )
}

#[cfg(test)]
pub mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    /// A directory that is removed when dropped.
    pub struct Machine(pub PathBuf);

    impl Machine {
        pub fn new(name: &str) -> Self {
            let name = format!("torju-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }

        /// Creates an empty file, with the directories above it.
        pub fn file(&self, name: &str) -> String {
            let path = self.path(name);
            fs::create_dir_all(Path::new(&path).parent().unwrap()).unwrap();
            fs::write(&path, "").unwrap();
            path
        }

        pub fn dir(&self, name: &str) -> String {
            fs::create_dir_all(self.path(name)).unwrap();
            self.path(name)
        }

        pub fn link(&self, name: &str, target: &str) -> String {
            symlink(target, self.path(name)).unwrap();
            self.path(name)
        }

        /// Owner of what the test creates.
        pub fn uid(&self) -> u32 {
            fs::metadata(&self.0).unwrap().uid()
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn links_are_followed_as_far_as_they_exist() {
        let machine = Machine::new("resolve");
        let program = machine.file("releases/2/bin/app");
        machine.link("current", "releases/2");
        machine.link("dangling", "none/x");
        let resolve = |path: &str| resolve(&machine.path(path), machine.uid()).unwrap();
        let found = resolve("current/bin/app");
        assert_eq!((found.path, found.is_missing), (program, false));
        assert_eq!(found.links, [machine.0.join("current")]);
        assert_eq!(
            resolve("current/bin/").path,
            machine.path("releases/2/bin/")
        );
        assert_eq!(
            resolve("current/bin/../x").path,
            machine.path("releases/2/x")
        );
        let missing = resolve("dangling/y");
        assert_eq!(
            (missing.path, missing.is_missing),
            (machine.path("none/x/y"), true)
        );
        assert!(resolve("releases/2/bin/app/x").is_missing);
    }

    #[test]
    fn links_of_others_and_loops_are_refused() {
        let machine = Machine::new("loop");
        let link = machine.link("link", "/etc");
        assert!(resolve(&link, machine.uid() + 1).is_err());
        machine.link("a", "b");
        machine.link("b", "a");
        assert!(resolve(&machine.path("a"), machine.uid()).is_err());
    }

    #[test]
    fn links_do_not_leave_the_root_directory() {
        let machine = Machine::new("root");
        let shell = machine.file("usr/bin/dash");
        machine.link("bin", "/usr/bin");
        machine.link("usr/bin/sh", "../../../../../../bin/dash");
        let found = resolve_in(&machine.0, "/bin/sh", machine.uid()).unwrap();
        assert_eq!(found.path, shell);
    }

    #[test]
    fn patterns_tell_programs_directories_and_prefixes_apart() {
        assert_eq!(pattern("/usr/bin/nc").unwrap(), b"/usr/bin/nc\0");
        assert_eq!(pattern("/tmp/").unwrap(), b"/tmp/");
        assert_eq!(pattern("/bin/php-fpm*").unwrap(), b"/bin/php-fpm");
        assert!(pattern(&"a".repeat(RULE_PATH_LEN)).is_err());
        assert!(pattern(&"a".repeat(RULE_PATH_LEN - 1)).is_ok());
    }

    #[test]
    fn unusual_paths_are_refused() {
        for bad in [
            "", "x", "a/b", "/a//b", "/a/./b", "/a/../b", "/a/*", "/a?", " /a", "/a ", "/a\0",
        ] {
            assert!(validate(bad).is_err(), "{bad:?}");
        }
        for good in ["/", "/a", "/a/", "/a b/c", "/a/..b"] {
            assert!(validate(good).is_ok(), "{good:?}");
        }
    }
}
