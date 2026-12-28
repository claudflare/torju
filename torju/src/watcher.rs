//! Notices at once when a trusted runtime is replaced.
//!
//! The agent looks for replaced files every two seconds. That is too late for a package
//! manager that updates itself and then goes on with the new program: the scripts of the
//! next packages would be blocked, such as the one that prepares a new kernel for the next
//! boot.

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    io,
    mem::MaybeUninit,
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::ffi::OsStrExt as _,
    },
    path::{Path, PathBuf},
};

use rustix::{
    fs::inotify::{self, CreateFlags, ReadFlags, WatchFlags},
    io::Errno,
};

pub struct Watcher {
    inotify: OwnedFd,
    /// Directories that contain a trusted runtime, or could.
    directories: Vec<PathBuf>,
    /// The names of the runtimes, in any of the directories.
    names: HashSet<OsString>,
}

impl Watcher {
    pub fn new(programs: &[PathBuf]) -> io::Result<Self> {
        let programs = programs.iter().filter(|program| program.is_absolute());
        let mut directories: Vec<_> = programs.clone().filter_map(|path| path.parent()).collect();
        directories.sort_unstable();
        directories.dedup();
        let watcher = Self {
            inotify: inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC)?,
            directories: directories.into_iter().map(Path::to_owned).collect(),
            names: programs
                .filter_map(|path| Some(path.file_name()?.to_owned()))
                .collect(),
        };
        watcher.follow_directories();
        Ok(watcher)
    }

    /// Watches the directories that exist now. This changes nothing for those that are
    /// watched already.
    pub fn follow_directories(&self) {
        for directory in &self.directories {
            let events = WatchFlags::CREATE | WatchFlags::MOVED_TO | WatchFlags::ONLYDIR;
            // Most runtimes are not on this machine. The regular lookup covers the others.
            let _ = inotify::add_watch(&self.inotify, directory, events);
        }
    }

    /// Whether one of the programs may have been replaced since the last call.
    pub fn has_changes(&mut self) -> bool {
        let mut buffer = [MaybeUninit::uninit(); 4096];
        let mut reader = inotify::Reader::new(&self.inotify, &mut buffer);
        let mut found = false;
        loop {
            match reader.next() {
                Ok(event) => {
                    let name = event
                        .file_name()
                        .map(|name| OsStr::from_bytes(name.to_bytes()));
                    found |= name.is_some_and(|name| self.names.contains(name))
                        || event.events().contains(ReadFlags::QUEUE_OVERFLOW);
                }
                Err(Errno::INTR) => {}
                Err(_) => return found,
            }
        }
    }
}

impl AsFd for Watcher {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inotify.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn only_replaced_programs_count() {
        let name = format!("torju-watcher-{}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let write = |name: &str| fs::write(dir.join(name), "").unwrap();
        let paths = [dir.join("bin/runtime"), dir.join("later/runtime")];
        write("bin/runtime");
        let mut watcher = Watcher::new(&paths).unwrap();
        assert!(!watcher.has_changes());

        write("bin/runtime.new");
        assert!(!watcher.has_changes());
        fs::rename(dir.join("bin/runtime.new"), &paths[0]).unwrap();
        assert!(watcher.has_changes());
        assert!(!watcher.has_changes());

        // A directory that did not exist at the start.
        fs::create_dir(dir.join("later")).unwrap();
        watcher.follow_directories();
        write("later/runtime");
        assert!(watcher.has_changes());
        fs::remove_dir_all(&dir).unwrap();
    }
}
