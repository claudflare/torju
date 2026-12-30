//! Notices changes on the machine, so that nothing has to be looked up regularly.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::{self, DirEntry, File},
    mem::MaybeUninit,
    os::{
        fd::{AsFd as _, OwnedFd},
        unix::fs::{DirEntryExt as _, MetadataExt as _},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result};
use rustix::{
    event::{PollFd, PollFlags},
    fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
    io::Errno,
};

/// systemd replaces some directories in here each time it reads the unit files again.
const SYSTEMD: &str = "/run/systemd";

/// How the names of these directories start.
const GENERATOR: &[u8] = b"generator";

const MASK: WatchFlags = WatchFlags::CREATE
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::MOVED_TO)
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::ATTRIB)
    .union(WatchFlags::ONLYDIR);

/// Events after which a file is complete.
const COMPLETE: ReadFlags = ReadFlags::CLOSE_WRITE
    .union(ReadFlags::MOVED_TO)
    .union(ReadFlags::MOVED_FROM)
    .union(ReadFlags::DELETE);

/// Events that are handled before anything else runs again. A service can cause them without a
/// pause.
const MAX_EVENTS_PER_TURN: usize = 4096;

/// What may have changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub config: bool,
    /// systemd has read the unit files again.
    pub units: bool,
    /// Something in the watched directories, or a mount.
    pub files: bool,
}

impl Changes {
    pub const ALL: Self = Self {
        config: true,
        units: true,
        files: true,
    };

    pub fn add(&mut self, other: Self) {
        self.config |= other.config;
        self.units |= other.units;
        self.files |= other.files;
    }
}

pub struct Watcher {
    inotify: OwnedFd,
    /// The kernel reports a change of the mounts for this file.
    mounts: File,
    config: PathBuf,
    systemd: PathBuf,
    /// Watched directories, with the number of the watch.
    fixed: BTreeMap<PathBuf, i32>,
    files: BTreeMap<PathBuf, i32>,
    /// `/run/systemd` when systemd was asked the last time.
    generation: Option<Generation>,
    /// What has to be read again, because its directory was not watched before.
    unwatched: Changes,
}

/// The time of the last change in `/run/systemd`, and the inode numbers of the directories
/// that systemd replaces. The time alone is not exact enough.
type Generation = (i64, i64, BTreeSet<u64>);

impl Watcher {
    /// `config` is the path of the configuration file.
    pub fn new(config: &Path) -> Result<Self> {
        Self::with(config, Path::new(SYSTEMD))
    }

    fn with(config: &Path, systemd: &Path) -> Result<Self> {
        let inotify = inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)
            .context("cannot use inotify")?;
        let mounts = File::open("/proc/self/mountinfo").context("cannot read the mounts")?;
        let mut watcher = Self {
            inotify,
            mounts,
            config: config.to_owned(),
            systemd: systemd.to_owned(),
            fixed: BTreeMap::new(),
            files: BTreeMap::new(),
            generation: None,
            unwatched: Changes::default(),
        };
        watcher.watch_fixed();
        watcher.unwatched = Changes::default();
        Ok(watcher)
    }

    /// Watches these directories, instead of those of the last call. Returns whether there
    /// are others now: something can have changed there before.
    pub fn set(&mut self, directories: &BTreeSet<PathBuf>) -> bool {
        let known: HashSet<i32> = self.files.values().copied().collect();
        let mut files = BTreeMap::new();
        for path in directories {
            // One that does not exist yet appears in the closest one above that does.
            for path in path.ancestors() {
                if files.contains_key(path) {
                    break;
                }
                if let Ok(watch) = inotify::add_watch(&self.inotify, path, MASK) {
                    files.insert(path.to_owned(), watch);
                    break;
                }
            }
        }
        self.files = files;
        self.watch_fixed();
        let current: HashSet<i32> = self.files.values().copied().collect();
        let fixed: HashSet<i32> = self.fixed.values().copied().collect();
        for &watch in known.difference(&current) {
            if !fixed.contains(&watch) {
                // This fails if the directory is gone.
                let _ = inotify::remove_watch(&self.inotify, watch);
            }
        }
        !current.is_subset(&known)
    }

    /// Watches the directories that never change, once they exist.
    fn watch_fixed(&mut self) {
        let config = match self.config.parent() {
            Some(directory) if !directory.as_os_str().is_empty() => directory.to_owned(),
            _ => PathBuf::from("."),
        };
        for path in [config, self.systemd.clone()] {
            // The directory itself can have been replaced.
            match inotify::add_watch(&self.inotify, &path, MASK) {
                Ok(watch) => {
                    if self.fixed.insert(path, watch) != Some(watch) {
                        self.unwatched.config = true;
                        self.unwatched.units = true;
                    }
                }
                Err(_) => {
                    self.fixed.remove(&path);
                }
            }
        }
    }

    /// Notes that the files have to be looked up again.
    pub fn set_unwatched(&mut self) {
        self.unwatched.files = true;
    }

    /// What can have changed before [`Self::set`] started to watch it.
    pub fn take_unwatched(&mut self) -> Changes {
        std::mem::take(&mut self.unwatched)
    }

    /// Which of [`Self::poll_fds`] is for the mounts.
    pub const MOUNTS: usize = 1;

    /// What to wait for, before [`Self::read`].
    pub fn poll_fds(&self) -> [PollFd<'_>; 2] {
        [
            PollFd::new(&self.inotify, PollFlags::IN),
            PollFd::new(&self.mounts, PollFlags::PRI),
        ]
    }

    /// Returns what has changed since the last call. `mounts` tells whether polling has
    /// reported a change of the mounts.
    pub fn read(&mut self, mounts: bool) -> Changes {
        let mut changes = Changes {
            files: mounts,
            ..Changes::default()
        };
        let mut gone = HashSet::new();
        let mut buffer = [const { MaybeUninit::uninit() }; 8192];
        let mut reader = inotify::Reader::new(self.inotify.as_fd(), &mut buffer);
        let mut count = 0;
        // What is in the buffer already would be lost.
        while count < MAX_EVENTS_PER_TURN || !reader.is_buffer_empty() {
            count += 1;
            let event = match reader.next() {
                Ok(event) => event,
                Err(Errno::INTR) => continue,
                Err(_) => break,
            };
            if event.events().contains(ReadFlags::QUEUE_OVERFLOW) {
                changes = Changes::ALL;
                continue;
            }
            let watch = event.wd();
            if event.events().contains(ReadFlags::IGNORED) {
                gone.insert(watch);
                changes.files = true;
                continue;
            }
            let name = event.file_name().unwrap_or_default().to_bytes();
            let is_in = |directory: Option<&Path>| {
                directory.is_some_and(|path| self.fixed.get(path) == Some(&watch))
            };
            let config = self.config.file_name().unwrap_or_default();
            if name == config.as_encoded_bytes()
                && is_in(self.config.parent())
                && (event.events().intersects(COMPLETE) || !is_new_file(&self.config))
            {
                changes.config = true;
            }
            if name.starts_with(GENERATOR) && is_in(Some(&self.systemd)) {
                changes.units = true;
            }
            if self.files.values().any(|&other| other == watch) {
                changes.files = true;
            }
        }
        if !gone.is_empty() {
            self.fixed.retain(|_, watch| !gone.contains(watch));
            self.files.retain(|_, watch| !gone.contains(watch));
        }
        self.watch_fixed();
        changes.add(self.take_unwatched());
        if changes.units && !self.has_reloaded() {
            changes.units = false;
        }
        changes
    }

    /// Whether systemd may have read the unit files since [`Self::set_asked`].
    ///
    /// That takes a while, and systemd answers once it is done. So the rest of what inotify
    /// reports about it is no reason to ask again.
    pub fn has_reloaded(&self) -> bool {
        self.generation.is_none() || self.generation != self.current_generation()
    }

    /// Notes that systemd has answered just now.
    pub fn set_asked(&mut self) {
        self.generation = self.current_generation();
    }

    fn current_generation(&self) -> Option<Generation> {
        let metadata = fs::metadata(&self.systemd).ok()?;
        let entries = fs::read_dir(&self.systemd).ok()?.flatten();
        let is_generator =
            |entry: &DirEntry| entry.file_name().as_encoded_bytes().starts_with(GENERATOR);
        let inodes = entries.filter(is_generator).map(|entry| entry.ino());
        Some((metadata.mtime(), metadata.mtime_nsec(), inodes.collect()))
    }
}

/// Whether someone may have just created this file, and will write to it. Links and
/// directories are complete once they exist.
fn is_new_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_file() && metadata.nlink() == 1)
}

#[cfg(test)]
mod tests {
    use rustix::event::poll;

    use super::*;
    use crate::paths::tests::Machine;

    const NOTHING: Changes = Changes {
        config: false,
        units: false,
        files: false,
    };

    struct Setup {
        machine: Machine,
        watcher: Watcher,
    }

    impl Setup {
        fn new(name: &str) -> Self {
            let machine = Machine::new(name);
            for directory in ["etc", "run", "a", "b"] {
                fs::create_dir(machine.0.join(directory)).unwrap();
            }
            let config = machine.0.join("etc/config.toml");
            let mut watcher = Watcher::with(&config, &machine.0.join("run")).unwrap();
            watcher.set_asked();
            Self { machine, watcher }
        }

        fn path(&self, path: &str) -> PathBuf {
            self.machine.0.join(path)
        }

        fn set(&mut self, directories: &[&str]) -> bool {
            let directories = directories.iter().map(|path| self.path(path)).collect();
            self.watcher.set(&directories)
        }

        fn is_waiting(&self) -> bool {
            let mut fds = self.watcher.poll_fds();
            poll(&mut fds, Some(&Default::default())).unwrap() > 0
        }
    }

    #[test]
    fn a_new_configuration_is_noticed() {
        let mut setup = Setup::new("watch-config");
        assert!(!setup.is_waiting());
        fs::write(setup.path("etc/other"), "x").unwrap();
        assert_eq!(setup.watcher.read(false), NOTHING);
        fs::write(setup.path("etc/other"), "x").unwrap();
        fs::rename(setup.path("etc/other"), setup.path("etc/config.toml")).unwrap();
        assert!(setup.is_waiting());
        assert!(setup.watcher.read(false).config);
        fs::remove_file(setup.path("etc/config.toml")).unwrap();
        assert!(setup.watcher.read(false).config);
        // It only counts once it is complete.
        let file = File::create(setup.path("etc/config.toml")).unwrap();
        assert!(!setup.watcher.read(false).config);
        drop(file);
        assert!(setup.watcher.read(false).config);
        // What is never written to is complete at once.
        fs::remove_file(setup.path("etc/config.toml")).unwrap();
        setup.watcher.read(false);
        fs::create_dir(setup.path("etc/config.toml")).unwrap();
        assert!(setup.watcher.read(false).config);
        fs::remove_dir(setup.path("etc/config.toml")).unwrap();
        fs::write(setup.path("etc/other"), "x").unwrap();
        setup.watcher.read(false);
        fs::hard_link(setup.path("etc/other"), setup.path("etc/config.toml")).unwrap();
        assert!(setup.watcher.read(false).config);
        // The directory is replaced.
        fs::rename(setup.path("etc"), setup.path("old")).unwrap();
        fs::create_dir(setup.path("etc")).unwrap();
        assert!(setup.watcher.read(false).config);
        fs::write(setup.path("etc/config.toml"), "x").unwrap();
        assert!(setup.watcher.read(false).config);
    }

    #[test]
    fn each_reload_of_systemd_counts_once() {
        let mut setup = Setup::new("watch-units");
        fs::create_dir(setup.path("run/generator")).unwrap();
        assert!(setup.watcher.read(false).units);
        // It goes on until systemd answers.
        fs::create_dir(setup.path("run/generator.late")).unwrap();
        setup.watcher.set_asked();
        assert_eq!(setup.watcher.read(false), NOTHING);
        assert!(!setup.watcher.has_reloaded());
        fs::remove_dir(setup.path("run/generator.late")).unwrap();
        assert!(setup.watcher.read(false).units);
        // Units that start do not matter.
        setup.watcher.set_asked();
        fs::create_dir(setup.path("run/units")).unwrap();
        assert_eq!(setup.watcher.read(false), NOTHING);
    }

    #[test]
    fn watched_directories_can_change() {
        let mut setup = Setup::new("watch-files");
        assert!(setup.set(&["a"]));
        assert!(!setup.set(&["a", "a/missing/one"]));
        // It is noticed at each step.
        fs::create_dir(setup.path("a/missing")).unwrap();
        assert!(setup.watcher.read(false).files);
        assert!(setup.set(&["a", "a/missing/one"]));
        fs::create_dir(setup.path("a/missing/one")).unwrap();
        assert!(setup.watcher.read(false).files);
        assert!(!setup.set(&["a"]));
        setup.watcher.read(false);
        fs::write(setup.path("a/x"), "").unwrap();
        fs::write(setup.path("b/x"), "").unwrap();
        assert!(setup.watcher.read(false).files);
        assert!(setup.set(&["b"]));
        setup.watcher.read(false);
        fs::write(setup.path("a/x"), "").unwrap();
        assert!(!setup.watcher.read(false).files);
        // One that is replaced is another directory.
        fs::remove_dir_all(setup.path("b")).unwrap();
        assert!(setup.watcher.read(false).files);
        fs::create_dir(setup.path("b")).unwrap();
        assert!(setup.set(&["b"]));
        // The configuration is still watched if its directory was one of these.
        assert!(!setup.set(&["etc"]) || !setup.set(&["etc"]));
        setup.set(&[]);
        fs::write(setup.path("etc/config.toml"), "").unwrap();
        assert!(setup.watcher.read(false).config);
    }
}
