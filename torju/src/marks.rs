//! Tells the kernel side which files and directories have a special role.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    os::fd::OwnedFd,
    path::PathBuf,
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf, Pod,
    maps::{self, MapData, MapError},
};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, open, openat, statat},
    io::Errno,
};
use torju_common::{
    DIR_HAS_NAMES, DIR_LEADS_TO_PROTECTED, FILE_NAME_LEN, FileName, InodeAddress, LAUNCHES,
    NAME_PROTECTED,
};

use crate::{
    allow::Place,
    files::{FilePolicy, Places, Protected},
    kernel::Kernel,
    output::Output,
    tries::is_missing,
};

/// What it means for a program if its file cannot be opened.
const ONLY_BY_PATH: &str = "can only be matched by path";

/// Device and inode number, as `stat` returns them.
pub type FileId = (u64, u64);

/// Files to mark, with their value. The file can only be missing if it has a mark.
type Wanted<V> = HashMap<FileId, (Option<OwnedFd>, V)>;

/// A file that exists. It is only open if the caller needed that.
pub type Found = (FileId, Option<OwnedFd>);

/// A map keyed by inode address, and the files it has entries for.
struct Marks<V: Pod> {
    map: maps::HashMap<MapData, InodeAddress, V>,
    marked: HashMap<FileId, Mark<V>>,
}

struct Mark<V> {
    /// Must stay open for as long as the map has an entry for `inode`: this is
    /// what prevents the kernel from using the address for another inode.
    file: OwnedFd,
    inode: InodeAddress,
    value: V,
}

impl<V> Mark<V> {
    fn is_current(&self, id: &FileId) -> bool {
        is_current(&self.file, id)
    }
}

/// Whether `id` still stands for this file. As long as the file is open, its inode number is
/// not used again, but btrfs reuses the device number of a deleted subvolume.
pub fn is_current(file: &OwnedFd, id: &FileId) -> bool {
    fstat(file).is_ok_and(|stat| file_id(&stat) == *id)
}

impl<V: Pod + PartialEq> Marks<V> {
    fn new(ebpf: &mut Ebpf, name: &str) -> Result<Self> {
        let map = ebpf
            .take_map(name)
            .with_context(|| format!("no {name} map"))?;
        Ok(Self {
            map: maps::HashMap::try_from(map)?,
            marked: HashMap::new(),
        })
    }

    /// Whether this file has a mark already, and so does not have to be opened again.
    /// Security tools such as Falco report each time that `/etc/shadow` is opened.
    fn has(&self, id: &FileId) -> bool {
        self.marked.get(id).is_some_and(|mark| mark.is_current(id))
    }

    /// Makes `wanted` the only marked files. They may have been replaced since
    /// the last call, for example by a package upgrade. If a mark cannot be changed, the
    /// next call tries again.
    fn set(&mut self, mut wanted: Wanted<V>, kernel: &mut Kernel) -> Result<()> {
        let map = &mut self.map;
        let mut result = Ok(());
        self.marked.retain(|id, mark| {
            if let Some((file, value)) = wanted.remove(id) {
                // Another file has the same ID now. If this failed, closing the old one
                // would leave a dangling address.
                if file.is_some()
                    && !mark.is_current(id)
                    && is_removed(map.remove(&mark.inode), &mut result)
                {
                    wanted.insert(*id, (file, value));
                    return false;
                }
                if value != mark.value {
                    match map.insert(&mark.inode, &value, 0) {
                        Ok(()) => mark.value = value,
                        Err(error) => keep_first(&mut result, error, "cannot change a mark"),
                    }
                }
                return true;
            }
            // The same goes for this.
            !is_removed(map.remove(&mark.inode), &mut result)
        });
        for (id, (file, value)) in wanted {
            let Some(file) = file else {
                continue;
            };
            let inode = kernel.inode(&file)?;
            self.map
                .insert(&inode, &value, 0)
                .context("cannot store an inode")?;
            let mark = Mark { file, inode, value };
            self.marked.insert(id, mark);
        }
        result
    }
}

/// Whether an entry is gone. Otherwise, this keeps the error if it is the first one.
pub fn is_removed(removed: Result<(), MapError>, result: &mut Result<()>) -> bool {
    match removed {
        Err(error) if !is_missing(&error) => {
            keep_first(result, error, "cannot remove an entry");
            false
        }
        _ => true,
    }
}

fn keep_first(result: &mut Result<()>, error: MapError, text: &'static str) {
    if result.is_ok() {
        *result = Err(error).context(text);
    }
}

/// Files and directories that services must not change.
struct FileMarks {
    inodes: Marks<u32>,
    map: maps::HashMap<MapData, FileName, u32>,
    names: HashMap<FileName, u32>,
    /// What the last successful lookup of each path gave.
    located: HashMap<String, Located>,
}

/// The files of an entry of the [`FilePolicy`].
#[derive(Clone, Default)]
struct Located {
    /// With their `INODE_*` and `DIR_*` flags.
    inodes: Vec<(FileId, u32)>,
    /// The directory that contains it, the name in there, and its `NAME_*` flags.
    names: Vec<(FileId, String, u32)>,
    /// Why this is incomplete, if it is.
    problem: Option<String>,
}

impl FileMarks {
    fn new(ebpf: &mut Ebpf) -> Result<Self> {
        let map = ebpf
            .take_map("PROTECTED_NAMES")
            .context("no PROTECTED_NAMES map")?;
        Ok(Self {
            inodes: Marks::new(ebpf, "PROTECTED_INODES")?,
            map: maps::HashMap::try_from(map)?,
            names: HashMap::new(),
            located: HashMap::new(),
        })
    }

    /// Makes these the only protected files. `inodes` must include the directories of
    /// `entries`, which come with a name and its `NAME_*` flags.
    fn set(
        &mut self,
        inodes: Wanted<u32>,
        entries: &[(FileId, String, u32)],
        anywhere: &[&str],
        kernel: &mut Kernel,
    ) -> Result<()> {
        // The other names must not depend on whether this works.
        let mut result = self.inodes.set(inodes, kernel);
        let anywhere = anywhere.iter();
        let mut wanted: HashMap<FileName, u32> = anywhere
            .map(|name| (file_name(0, name), NAME_PROTECTED))
            .collect();
        for (directory, name, flags) in entries {
            if let Some(mark) = self.inodes.marked.get(directory) {
                *wanted.entry(file_name(mark.inode, name)).or_default() |= flags;
            }
        }
        // Remove first, to make room. Try again later if this fails.
        let map = &mut self.map;
        self.names.retain(|name, _| {
            wanted.contains_key(name) || !is_removed(map.remove(name), &mut result)
        });
        for (name, value) in wanted {
            if self.names.get(&name) != Some(&value) {
                self.map
                    .insert(&name, &value, 0)
                    .context("cannot add a protected file")?;
                self.names.insert(name, value);
            }
        }
        result
    }

    /// Whether the kernel side has everything that belongs to an entry.
    fn has_all(&self, located: &Located) -> bool {
        let mark = |id: FileId| {
            let mark = self.inodes.marked.get(&id);
            mark.filter(|mark| mark.is_current(&id))
        };
        let has_inode =
            |&(id, flags): &(FileId, u32)| mark(id).is_some_and(|mark| mark.value & flags == flags);
        let has_name = |(directory, name, flags): &(FileId, String, u32)| {
            let value = mark(*directory)
                .and_then(|directory| self.names.get(&file_name(directory.inode, name)));
            value.is_some_and(|value| value & flags == *flags)
        };
        located.inodes.iter().all(has_inode) && located.names.iter().all(has_name)
    }
}

fn file_name(directory: InodeAddress, name: &str) -> FileName {
    FileName {
        directory,
        name: padded(name),
    }
}

/// `name` must be shorter than `FILE_NAME_LEN`.
pub fn padded(name: &str) -> [u8; FILE_NAME_LEN] {
    let mut padded = [0; FILE_NAME_LEN];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    padded
}

/// Marks on the writable directories, on tools and shells, on the programs that systemd
/// uses to start others, and on the files that services must not change.
pub struct AllMarks {
    writable: Marks<u32>,
    service_programs: Marks<u32>,
    executors: Marks<u32>,
    files: FileMarks,
    /// Directories that contain or lead to protected files: a change there can add or
    /// replace one.
    pub directories: BTreeSet<PathBuf>,
    /// Paths already reported, to do it only once.
    reported: HashSet<String>,
}

impl AllMarks {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self> {
        Ok(Self {
            writable: Marks::new(ebpf, "MARKED")?,
            service_programs: Marks::new(ebpf, "SERVICE_MARKED")?,
            executors: Marks::new(ebpf, "EXECUTORS")?,
            files: FileMarks::new(ebpf)?,
            directories: BTreeSet::new(),
            reported: HashSet::new(),
        })
    }

    /// Updates the marks of programs and writable directories to match what is currently on
    /// disk. The values are `RULE_*`.
    pub fn refresh(
        &mut self,
        kernel: &mut Kernel,
        writable: impl IntoIterator<Item = (String, u32)>,
        programs: impl IntoIterator<Item = (String, u32)>,
        output: &mut Output,
    ) -> Result<()> {
        let writable = open_first(&self.writable, writable, &mut self.reported, output);
        let writable = self.writable.set(writable, kernel);
        let programs = open_first(&self.service_programs, programs, &mut self.reported, output);
        let programs = self.service_programs.set(programs, kernel);
        // One that fails must not stop the other.
        writable.and(programs)
    }

    /// Adds the program that systemd uses to start others. After an upgrade, systemd goes on
    /// with the one it has open, until it is told to use the new one. So none is removed,
    /// but there is only room for a few.
    pub fn add_executor(&mut self, kernel: &mut Kernel, path: &str) -> Result<()> {
        const MAX_EXECUTORS: usize = 15;
        let (id, file) = match find(path, |id| !self.executors.has(id)) {
            Ok((id, Some(file))) => (id, file),
            // On most systems, `/lib` is a link to the other path.
            Ok((_, None)) | Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => return Ok(()),
            Err(error) => return Err(error).with_context(|| format!("cannot open {path}")),
        };
        ensure!(
            self.executors.marked.len() < MAX_EXECUTORS,
            "systemd was upgraded too often since Torju has started. Start it again"
        );
        let inode = kernel.inode(&file)?;
        self.executors
            .map
            .insert(&inode, &LAUNCHES, 0)
            .context("cannot store an inode")?;
        let mark = Mark {
            file,
            inode,
            value: LAUNCHES,
        };
        self.executors.marked.insert(id, mark);
        Ok(())
    }

    /// Updates the marks on what services must not change. `in_use` is what they may start and
    /// change now, and `new` is what they may after this. If there is no room for both, some of the
    /// new ones are left out, and `is_last` is false if that is tried again without the old ones.
    pub fn refresh_files(
        &mut self,
        kernel: &mut Kernel,
        files: &FilePolicy,
        in_use: &Places,
        new: &Places,
        is_last: bool,
        output: &mut Output,
    ) -> Result<()> {
        let started: HashSet<String> = in_use.programs.iter().map(Place::to_string).collect();
        let mut wanted: Wanted<u32> = HashMap::new();
        let mut names = Vec::new();
        let mut current = HashMap::new();
        self.directories.clear();
        let mut report = |path: &str, text: String| {
            if is_last {
                report(&mut self.reported, output, path, &text);
            }
        };
        for (path, protected) in files.locate(&[in_use, new]) {
            for (path, problem) in &protected.problems {
                report(path, format!("is not protected: {problem}"));
            }
            let problem = protected.problems.values().next().cloned();
            let directories = protected.entries.keys().map(|place| &place.directory);
            let directories = directories.chain(&protected.leading);
            self.directories.extend(directories.map(PathBuf::from));
            let previous = self.files.located.remove(&path);
            let is_marked = |id: &FileId| self.files.inodes.has(id);
            let (mut located, failure) =
                open_protected(protected, previous.as_ref(), is_marked, &mut wanted);
            located.problem = problem.or_else(|| failure.clone());
            if let Some(failure) = failure {
                // A service can cause this, for example with a filesystem that only it
                // can read. That must not remove a protection.
                let text = format!("cannot be looked up, its protection stays the same: {failure}");
                report(&path, text);
                located = previous.unwrap_or(located);
            } else if located.problem.is_some()
                && started.contains(&path)
                && let Some(previous) = previous
            {
                // Services may still start it until the next rules apply. The kernel's maps have
                // room for twice as many.
                located = Located {
                    problem: located.problem,
                    ..previous
                };
            }
            for &(id, flags) in &located.inodes {
                wanted.entry(id).or_insert((None, 0)).1 |= flags;
            }
            names.extend(located.names.iter().cloned());
            current.insert(path, located);
        }
        self.files.located = current;
        // Files that were opened, but not used after a failure.
        wanted.retain(|_, (_, flags)| *flags != 0);
        self.files.set(wanted, &names, files.names(), kernel)
    }

    /// Whether [`Self::refresh_files`] has left something out.
    pub fn is_incomplete(&self) -> bool {
        let mut located = self.files.located.values();
        located.any(|located| located.problem.is_some())
    }

    /// Which of these programs a service could change or replace after
    /// [`Self::refresh_files`], and why. There is no reason if the directory does not exist.
    /// `failure` is what the call has returned.
    pub fn unprotected(
        &self,
        programs: &BTreeSet<Place>,
        failure: Option<&str>,
    ) -> BTreeMap<Place, Option<String>> {
        let reason = |program: &Place| {
            let located = self.files.located.get(&program.to_string());
            let Some(located) = located else {
                return Some(None);
            };
            if let Some(problem) = &located.problem {
                return Some(Some(problem.clone()));
            }
            if !self.files.has_all(located) {
                let failure = failure.unwrap_or("the kernel side does not have it");
                return Some(Some(failure.to_owned()));
            }
            located.names.is_empty().then_some(None)
        };
        let programs = programs.iter();
        programs
            .filter_map(|program| Some((program.clone(), reason(program)?)))
            .collect()
    }
}

/// Opens the files that do not have a mark yet. If one has several paths, the first
/// decides. Reports those that cannot be looked up.
fn open_first(
    marks: &Marks<u32>,
    paths: impl IntoIterator<Item = (String, u32)>,
    reported: &mut HashSet<String>,
    output: &mut Output,
) -> Wanted<u32> {
    let mut wanted = HashMap::new();
    for (path, value) in paths {
        match find(&path, |id| !marks.has(id)) {
            Ok((id, file)) => {
                wanted.entry(id).or_insert((file, value));
            }
            // It was replaced just now. The next refresh will find it.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::ISDIR | Errno::LOOP) => {}
            Err(error) => {
                let text = format!("{ONLY_BY_PATH}: {error}");
                report(reported, output, &path, &text);
            }
        }
    }
    wanted
}

fn report(reported: &mut HashSet<String>, output: &mut Output, path: &str, text: &str) {
    if reported.insert(path.to_owned()) {
        output.log(format_args!("{path} {text}"));
    }
}

/// Looks up the files of an entry. Those without a mark are kept open in `opened`. Also
/// returns why the result is incomplete, if it is.
fn open_protected(
    protected: Protected,
    previous: Option<&Located>,
    is_marked: impl Fn(&FileId) -> bool,
    opened: &mut Wanted<u32>,
) -> (Located, Option<String>) {
    let mut located = Located::default();
    let mut failure = protected.failure;
    // After a failure, the previous result is used, so other files are not needed.
    let previous = previous.filter(|_| failure.is_some());
    let is_used =
        |id: &FileId| previous.is_none_or(|p| p.inodes.iter().any(|(known, _)| known == id));
    let mut open = |path: &str, flags| match find(path, |id| !is_marked(id) && is_used(id)) {
        Ok((id, file)) => {
            if file.is_some() {
                opened.entry(id).or_insert((None, 0)).0 = file;
            }
            located.inodes.push((id, flags));
            Some(id)
        }
        // It was replaced just now. The next refresh will find it.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::ISDIR | Errno::LOOP) => None,
        Err(error) => {
            failure = Some(error.to_string());
            None
        }
    };
    for (path, &flags) in &protected.existing {
        open(path, flags);
    }
    for path in &protected.leading {
        open(path, DIR_LEADS_TO_PROTECTED);
    }
    let mut names = Vec::new();
    for (place, flags) in protected.entries {
        if let Some(id) = open(&place.directory, DIR_HAS_NAMES) {
            names.push((id, place.name, flags));
        }
    }
    located.names = names;
    (located, failure)
}

/// Looks up a file or, if `path` ends with `/`, a directory, and opens it if it is
/// `needed`. Fails if any part of the path is a symbolic link, since the path is supposed
/// to be resolved.
///
/// The directories above are opened each time, so that none of them can become a link in
/// between. `openat2` could do this in one call, but systemd's `RestrictSUIDSGID=`
/// prevents its use. `O_PATH` needs no read permission.
pub fn find(path: &str, needed: impl FnOnce(&FileId) -> bool) -> rustix::io::Result<Found> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = flags | OFlags::DIRECTORY;
    let is_directory = path.ends_with('/');
    let mut names = path.split('/').filter(|name| !name.is_empty());
    // The root directory is not in another one, but it contains itself as `.`.
    let last = names.next_back().unwrap_or(".");
    let mut parent = open("/", directory, Mode::empty())?;
    for name in names {
        parent = openat(&parent, name, directory, Mode::empty())?;
    }

    let id_of = |stat: Stat| match FileType::from_raw_mode(stat.st_mode) {
        FileType::Symlink => Err(Errno::LOOP),
        kind if is_directory && !kind.is_dir() => Err(Errno::NOTDIR),
        // Otherwise, a rule for a program would cover everything in this directory.
        kind if !is_directory && kind.is_dir() => Err(Errno::ISDIR),
        _ => Ok(file_id(&stat)),
    };
    let id = id_of(statat(&parent, last, AtFlags::SYMLINK_NOFOLLOW)?)?;
    if !needed(&id) {
        return Ok((id, None));
    }
    let flags = if is_directory { directory } else { flags };
    let file = openat(&parent, last, flags, Mode::empty())?;
    // It may have been replaced since.
    let id = id_of(fstat(&file)?)?;
    Ok((id, Some(file)))
}

fn file_id(stat: &Stat) -> FileId {
    (stat.st_dev, stat.st_ino)
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt as _, symlink},
    };

    use rustix::fs::stat;
    use torju_common::INODE_PROTECTED;

    use super::*;
    use crate::paths::tests::Machine;

    fn id_of(path: &str) -> rustix::io::Result<FileId> {
        stat(path).map(|stat| file_id(&stat))
    }

    /// Looks up a file that has no mark yet, which opens it.
    fn found(path: &str) -> (FileId, OwnedFd) {
        let (id, file) = find(path, |_| true).unwrap();
        (id, file.unwrap())
    }

    /// Looks it up again while `id` has a mark. Returns whether it was opened.
    fn is_opened(path: &str, id: FileId) -> bool {
        find(path, |other| *other != id).unwrap().1.is_some()
    }

    #[test]
    fn only_replaced_files_are_opened_again() {
        let machine = Machine::new("marks-replaced");
        let (file, dir) = (machine.path("dir/file"), machine.path("dir/"));
        fs::create_dir(&dir).unwrap();
        fs::write(&file, "old").unwrap();
        let (file_id, _file) = found(&file);
        let (dir_id, _dir) = found(&dir);

        fs::write(&file, "changed").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!is_opened(&file, file_id));
        assert!(!is_opened(&dir, dir_id));

        // The old file is still open, so its inode number is not free.
        for _ in 0..50 {
            fs::remove_file(&file).unwrap();
            assert_eq!(find(&file, |_| true).unwrap_err(), Errno::NOENT);
            fs::write(&file, "new").unwrap();
            assert!(is_opened(&file, file_id));
        }
        fs::rename(&dir, machine.path("old")).unwrap();
        assert_eq!(find(&file, |_| true).unwrap_err(), Errno::NOENT);
        fs::create_dir(&dir).unwrap();
        fs::write(&file, "new").unwrap();
        assert!(is_opened(&dir, dir_id));
        assert!(is_opened(&file, file_id));
        // The same one is back.
        fs::remove_dir_all(&dir).unwrap();
        fs::rename(machine.path("old"), &dir).unwrap();
        assert!(!is_opened(&dir, dir_id));
    }

    #[test]
    fn a_file_that_is_replaced_during_the_lookup_is_noticed() {
        let machine = Machine::new("marks-race");
        let file = machine.path("file");
        let replace = |make: &dyn Fn()| {
            fs::write(&file, "old").unwrap();
            // This is called between looking at the file and opening it.
            let found = find(&file, |_| {
                fs::rename(&file, machine.path("old")).unwrap();
                make();
                true
            });
            let current = id_of(&file).ok();
            let _ = fs::remove_file(&file);
            (found.map(|(id, _)| id), current)
        };
        let (found, _) = replace(&|| symlink("old", &file).unwrap());
        assert_eq!(found, Err(Errno::LOOP));
        let (found, _) = replace(&|| {});
        assert_eq!(found, Err(Errno::NOENT));
        let (found, current) = replace(&|| fs::write(&file, "new").unwrap());
        assert_eq!(found.ok(), current);
    }

    #[test]
    fn a_mark_is_only_current_for_the_id_of_its_file() {
        let machine = Machine::new("marks-current");
        let path = machine.path("file");
        fs::write(&path, "").unwrap();
        let (id, file) = found(&path);
        let mark = Mark {
            file,
            inode: 1,
            value: (),
        };
        assert!(mark.is_current(&id));
        // As after deleting a subvolume, whose files then have no device.
        assert!(!mark.is_current(&(0, id.1)));
        fs::remove_file(&path).unwrap();
        assert!(mark.is_current(&id));
    }

    #[test]
    fn links_are_refused_even_if_they_lead_to_a_marked_file() {
        let machine = Machine::new("marks-links");
        fs::create_dir(machine.path("dir")).unwrap();
        fs::write(machine.path("dir/file"), "").unwrap();
        symlink("dir", machine.path("link")).unwrap();
        symlink("file", machine.path("dir/link")).unwrap();
        for path in ["dir/link", "link/file", "link/", "link", "dir/file/"] {
            for needed in [true, false] {
                let error = find(&machine.path(path), |_| needed).unwrap_err();
                assert!(matches!(error, Errno::LOOP | Errno::NOTDIR), "{path}");
            }
        }
    }

    #[test]
    fn the_end_of_a_path_tells_what_it_stands_for() {
        let machine = Machine::new("marks-kinds");
        fs::create_dir(machine.path("dir")).unwrap();
        fs::write(machine.path("file"), "").unwrap();
        for needed in [true, false] {
            let kind = |path: &str| find(&machine.path(path), |_| needed).map(drop);
            assert_eq!(kind("dir/"), Ok(()));
            assert_eq!(kind("file"), Ok(()));
            // A rule for a program must not cover what is in a directory.
            assert_eq!(kind("dir"), Err(Errno::ISDIR));
            assert_eq!(kind("file/"), Err(Errno::NOTDIR));
        }
    }

    #[test]
    fn a_path_and_an_open_file_have_the_same_id() {
        // They are on different filesystems.
        for path in ["/", "/etc/", "/etc/passwd", "/proc/", "/dev/null"] {
            let (id, file) = found(path);
            assert_eq!(id, id_of(path).unwrap(), "{path}");
            assert_eq!(id, file_id(&fstat(&file).unwrap()), "{path}");
            assert!(!is_opened(path, id), "{path}");
        }
    }

    #[test]
    fn after_a_failure_only_files_that_were_found_before_are_opened() {
        let machine = Machine::new("marks-failure");
        fs::write(machine.path("old"), "").unwrap();
        fs::write(machine.path("new"), "").unwrap();
        let (old, _file) = found(&machine.path("old"));
        let (new, _file) = found(&machine.path("new"));
        let previous = Located {
            inodes: vec![(old, INODE_PROTECTED)],
            ..Located::default()
        };
        let open = |failure: Option<&str>, previous, is_marked: bool| {
            let protected = Protected {
                existing: ["old", "new"]
                    .map(|name| (machine.path(name), INODE_PROTECTED))
                    .into(),
                failure: failure.map(str::to_owned),
                ..Protected::default()
            };
            let mut opened = HashMap::new();
            let (located, result) = open_protected(protected, previous, |_| is_marked, &mut opened);
            assert_eq!(result.as_deref(), failure);
            assert_eq!(located.inodes.len(), 2);
            assert!(opened.values().all(|(file, _)| file.is_some()));
            let mut ids: Vec<FileId> = opened.into_keys().collect();
            ids.sort_unstable();
            ids
        };
        let mut both = vec![old, new];
        both.sort_unstable();
        assert_eq!(open(None, Some(&previous), false), both);
        assert_eq!(open(Some("failed"), None, false), both);
        assert_eq!(open(Some("failed"), Some(&previous), false), [old]);
        assert_eq!(open(None, Some(&previous), true), []);
    }
}
