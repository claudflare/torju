//! Tells the kernel side which files and directories have a special role.

use std::{
    collections::{HashMap, HashSet},
    io,
    os::fd::{AsRawFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf, Pod,
    maps::{self, Array, MapData, MapError},
    programs::{Lsm, lsm::LsmLinkId},
};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, open, openat, stat, statat},
    io::Errno,
};
use torju_common::{
    ACTION_BLOCK, DIR_HAS_NAMES, DIR_LEADS_TO_PROTECTED, FILE_NAME_LEN, FileName, INODE_PROTECTED,
    InodeAddress, NAME_PROTECTED, RuleValue,
};

use crate::{
    config::{Builtin, Config},
    files::{FilePolicy, Protected},
    output::Output,
    policy::{self, Finding, Policy},
    services::Restrictions,
    tries::is_missing,
};

const IDENTIFY_HOOK: &str = "file_fcntl";

/// Capacity of the kernel's `TRUSTED_CALLERS` map.
const MAX_CALLERS: usize = 64;

/// What it means for a rule if its file cannot be opened.
const ONLY_BY_PATH: &str = "can only be matched by path";

/// Device and inode number, as `stat` returns them.
type FileId = (u64, u64);

/// Files to mark, with their value. The file can only be missing if it has a mark.
type Wanted<V> = HashMap<FileId, (Option<OwnedFd>, V)>;

/// A file that exists. It is only open if the caller needed that.
type Found = (FileId, Option<OwnedFd>);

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
    /// Whether `id` still stands for this file. As long as the file is open, its inode
    /// number is not used again, but btrfs reuses the device number of a deleted subvolume.
    fn is_current(&self, id: &FileId) -> bool {
        fstat(&self.file).is_ok_and(|stat| file_id(&stat) == *id)
    }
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
    fn set(&mut self, mut wanted: Wanted<V>, ebpf: &mut Ebpf, cookie: u64) -> Result<()> {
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
        if wanted.is_empty() {
            return result;
        }
        let mut identifier = Identifier::attach(ebpf, cookie)?;
        for (id, (file, value)) in wanted {
            let Some(file) = file else {
                continue;
            };
            let inode = identifier.inode(&file)?;
            self.map
                .insert(&inode, &value, 0)
                .context("cannot store an inode")?;
            let mark = Mark { file, inode, value };
            self.marked.insert(id, mark);
        }
        result
    }
}

/// Whether the mark is gone. Otherwise, this keeps the error if it is the first one.
fn is_removed(removed: Result<(), MapError>, result: &mut Result<()>) -> bool {
    match removed {
        Err(error) if !is_missing(&error) => {
            keep_first(result, error, "cannot remove a mark");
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

/// The files of an entry of the `files` list.
#[derive(Clone, Default)]
struct Located {
    /// With their `INODE_*` and `DIR_*` flags.
    inodes: Vec<(FileId, u32)>,
    /// The directory that contains it, the name in there, and its `NAME_*` value.
    names: Vec<(FileId, String, u32)>,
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
    /// `entries`, which come with a name and its `NAME_*` value.
    fn set(
        &mut self,
        inodes: Wanted<u32>,
        entries: &[(FileId, String, u32)],
        anywhere: &[String],
        ebpf: &mut Ebpf,
        cookie: u64,
    ) -> Result<()> {
        // The other names must not depend on whether this works.
        let mut result = self.inodes.set(inodes, ebpf, cookie);
        let anywhere = anywhere.iter();
        let mut wanted: HashMap<FileName, u32> = anywhere
            .map(|name| (file_name(0, name), NAME_PROTECTED))
            .collect();
        for (directory, name, value) in entries {
            if let Some(mark) = self.inodes.marked.get(directory) {
                wanted.insert(file_name(mark.inode, name), *value);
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
}

/// `name` must be shorter than `FILE_NAME_LEN`.
fn file_name(directory: InodeAddress, name: &str) -> FileName {
    let mut padded = [0; FILE_NAME_LEN];
    padded[..name.len()].copy_from_slice(name.as_bytes());
    FileName {
        directory,
        name: padded,
    }
}

/// Finds the kernel address of inodes, with the help of the `file_fcntl`
/// program. It is only attached for the lifetime of this value.
pub struct Identifier<'a> {
    ebpf: &'a mut Ebpf,
    link: Option<LsmLinkId>,
    cookie: u64,
}

impl<'a> Identifier<'a> {
    pub fn attach(ebpf: &'a mut Ebpf, cookie: u64) -> Result<Self> {
        let link = program(ebpf)?
            .attach()
            .context("cannot attach the program that identifies inodes")?;
        Ok(Self {
            ebpf,
            link: Some(link),
            cookie,
        })
    }

    pub fn inode(&mut self, file: &impl AsRawFd) -> Result<InodeAddress> {
        let map = self
            .ebpf
            .map_mut("IDENTIFIED_INODE")
            .context("no IDENTIFIED_INODE map")?;
        let mut identified: Array<_, InodeAddress> = Array::try_from(map)?;
        identified.set(0, &0, 0)?;
        // SAFETY: F_GETFD ignores its argument, which only the program reads.
        let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD, self.cookie) };
        if result < 0 {
            return Err(io::Error::last_os_error()).context("cannot identify an inode");
        }
        let inode = identified.get(&0, 0)?;
        ensure!(inode != 0, "the kernel did not identify an inode");
        Ok(inode)
    }
}

impl Drop for Identifier<'_> {
    fn drop(&mut self) {
        if let Some(link) = self.link.take()
            && let Ok(program) = program(self.ebpf)
        {
            let _ = program.detach(link);
        }
    }
}

fn program(ebpf: &mut Ebpf) -> Result<&mut Lsm> {
    Ok(ebpf
        .program_mut(IDENTIFY_HOOK)
        .context("no file_fcntl program")?
        .try_into()?)
}

/// Marks on the directories and programs named by a rule, on trusted callers, and
/// on the files that services must not change.
pub struct AllMarks {
    named: Marks<RuleValue>,
    service_programs: Marks<RuleValue>,
    callers: Marks<u32>,
    /// Where the trusted callers were found.
    runtimes: HashMap<PathBuf, Runtime>,
    files: FileMarks,
    /// Essential programs with the directories that contain them, which are never
    /// blocked.
    essential: HashMap<&'static Path, Vec<FileId>>,
    /// Paths already reported, to do it only once.
    reported: HashSet<String>,
    cookie: u64,
}

impl AllMarks {
    /// `cookie` is the value given to the `IDENTIFY_COOKIE` global.
    pub fn new(ebpf: &mut Ebpf, cookie: u64) -> Result<Self> {
        Ok(Self {
            named: Marks::new(ebpf, "MARKED")?,
            service_programs: Marks::new(ebpf, "SERVICE_MARKED")?,
            callers: Marks::new(ebpf, "TRUSTED_CALLERS")?,
            runtimes: HashMap::new(),
            files: FileMarks::new(ebpf)?,
            essential: HashMap::new(),
            reported: HashSet::new(),
            cookie,
        })
    }

    /// Updates the marks to match the files currently on disk.
    pub fn refresh(
        &mut self,
        ebpf: &mut Ebpf,
        config: &Config,
        policy: &Policy,
        restrictions: Restrictions,
        output: &mut Output,
    ) -> Result<()> {
        self.look_up_essential();
        let named = self.open_strictest(policy.marked_paths(), output);
        let named = self.named.set(named, ebpf, self.cookie);

        let service_programs = self.open_first(restrictions.marks, output);
        let service_programs = self
            .service_programs
            .set(service_programs, ebpf, self.cookie);

        let callers = self.refresh_callers(ebpf, config, output);

        let files = match policy.service_files() {
            Some((_, files)) => self.refresh_files(ebpf, files, output),
            None => Ok(()),
        };
        // One that fails must not stop the others.
        named.and(service_programs).and(callers).and(files)
    }

    /// The part of `refresh` for the trusted runtimes.
    pub fn refresh_callers(
        &mut self,
        ebpf: &mut Ebpf,
        config: &Config,
        output: &mut Output,
    ) -> Result<()> {
        let Callers {
            mut wanted,
            found,
            findings,
        } = {
            let needed = |id: &FileId| !self.callers.has(id);
            open_callers(&config.builtin.trusted_runtimes, needed)
        };
        for finding in findings {
            let text = finding.to_string();
            if !self.reported.contains(&text) && output.log(format_args!("{text}")) {
                self.reported.insert(text);
            }
        }
        self.runtimes = follow_runtimes(&self.runtimes, found);
        for previous in self
            .runtimes
            .values()
            .filter_map(|runtime| runtime.previous)
        {
            let mark = self.callers.marked.get(&previous);
            if wanted.len() < MAX_CALLERS && mark.is_some_and(|mark| is_unchanged(mark, &previous))
            {
                wanted.entry(previous).or_insert((None, 1));
            }
        }
        self.callers.set(wanted, ebpf, self.cookie)
    }

    fn refresh_files(
        &mut self,
        ebpf: &mut Ebpf,
        files: &FilePolicy,
        output: &mut Output,
    ) -> Result<()> {
        let mut wanted: Wanted<u32> = HashMap::new();
        let mut names = Vec::new();
        for (path, protected) in files.locate() {
            for (path, problem) in &protected.problems {
                self.report(output, path, &format!("is not protected: {problem}"));
            }
            let previous = self.files.located.get(path);
            let is_marked = |id: &FileId| self.files.inodes.has(id);
            let (located, failure) = open_protected(protected, previous, is_marked, &mut wanted);
            if let Some(failure) = failure {
                // A service can cause this, for example with a filesystem that only it
                // can read. That must not remove a protection.
                let text = format!("cannot be looked up, its protection stays the same: {failure}");
                self.report(output, path, &text);
                let previous = self.files.located.get(path).cloned();
                self.files
                    .located
                    .insert(path.to_owned(), previous.unwrap_or(located));
            } else {
                self.files.located.insert(path.to_owned(), located);
            }
            let located = &self.files.located[path];
            for &(id, flags) in &located.inodes {
                wanted.entry(id).or_insert((None, 0)).1 |= flags;
            }
            names.extend(located.names.iter().cloned());
        }
        // Files that were opened, but not used after a failure.
        wanted.retain(|_, (_, flags)| *flags != 0);
        self.files
            .set(wanted, &names, files.names(), ebpf, self.cookie)
    }

    /// An upgrade can replace essential programs too, and a rule that leads to one must not
    /// block the new one. This does not open them.
    fn look_up_essential(&mut self) {
        for program in policy::essential_programs() {
            match with_parents(program) {
                Ok(ids) => {
                    self.essential.insert(program, ids);
                }
                Err(error) => {
                    // Otherwise, it is better to keep what is known.
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) {
                        self.essential.remove(program);
                    }
                }
            }
        }
    }

    /// Opens the files that have a rule. The same file can have several paths, to
    /// which the strictest rule applies.
    fn open_strictest(
        &mut self,
        paths: impl Iterator<Item = (String, RuleValue)>,
        output: &mut Output,
    ) -> Wanted<RuleValue> {
        let mut wanted: Wanted<RuleValue> = HashMap::new();
        for (path, value) in paths {
            let is_spared = |id: &FileId| {
                value.action == ACTION_BLOCK && self.essential.values().any(|ids| ids.contains(id))
            };
            let found = find(&path, |id| !self.named.has(id) && !is_spared(id));
            let is_spared = found.as_ref().is_ok_and(|(id, _)| is_spared(id));
            let Some((id, file)) = self.check(found, &path, output) else {
                continue;
            };
            if is_spared {
                self.report(
                    output,
                    &path,
                    "is essential or contains essential programs, not blocking it",
                );
                continue;
            }
            if wanted
                .get(&id)
                .is_none_or(|(_, other)| other.action < value.action)
            {
                wanted.insert(id, (file, value));
            }
        }
        wanted
    }

    /// Like `open_strictest`, but the first path of a file decides.
    fn open_first(
        &mut self,
        paths: Vec<(String, RuleValue)>,
        output: &mut Output,
    ) -> Wanted<RuleValue> {
        let mut wanted = HashMap::new();
        for (path, value) in paths {
            let found = find(&path, |id| !self.service_programs.has(id));
            if let Some((id, file)) = self.check(found, &path, output) {
                wanted.entry(id).or_insert((file, value));
            }
        }
        wanted
    }

    /// Reports it if the file of a rule could not be looked up.
    fn check(
        &mut self,
        found: rustix::io::Result<Found>,
        path: &str,
        output: &mut Output,
    ) -> Option<Found> {
        match found {
            Ok(found) => Some(found),
            // It was replaced just now. The next refresh will find it. If it does not fit
            // the rule, the policy reports that.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::ISDIR | Errno::LOOP) => None,
            Err(error) => {
                let text = format!("{ONLY_BY_PATH}: {error}");
                self.report(output, path, &text);
                None
            }
        }
    }

    fn report(&mut self, output: &mut Output, path: &str, text: &str) {
        if self.reported.insert(path.to_owned()) {
            output.log(format_args!("{path} {text}"));
        }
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
    for path in &protected.existing {
        open(path, INODE_PROTECTED);
    }
    for path in &protected.leading {
        open(path, DIR_LEADS_TO_PROTECTED);
    }
    let mut names = Vec::new();
    for ((directory, name), value) in protected.entries {
        if let Some(id) = open(&directory, DIR_HAS_NAMES) {
            names.push((id, name, value));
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
fn find(path: &str, needed: impl FnOnce(&FileId) -> bool) -> rustix::io::Result<Found> {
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

/// A trusted runtime that is on this machine.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Runtime {
    current: FileId,
    /// The program that it replaced. A process can still run it, such as a package manager
    /// that has just updated itself and has other packages to finish.
    previous: Option<FileId>,
}

/// Remembers the programs that were replaced. Those that are gone or that others can now
/// modify are not in `found`.
fn follow_runtimes(
    known: &HashMap<PathBuf, Runtime>,
    found: HashMap<PathBuf, FileId>,
) -> HashMap<PathBuf, Runtime> {
    let follow = |(path, current): (PathBuf, FileId)| {
        let previous = known.get(&path).and_then(|runtime| {
            if runtime.current == current {
                runtime.previous
            } else {
                Some(runtime.current)
            }
        });
        (path, Runtime { current, previous })
    };
    found.into_iter().map(follow).collect()
}

/// Whether a program that was replaced is still the same file, and only root can modify it.
fn is_unchanged(mark: &Mark<u32>, id: &FileId) -> bool {
    fstat(&mark.file).is_ok_and(|stat| file_id(&stat) == *id && only_root_can_modify(&stat))
}

/// What is wrong with the list of trusted runtimes.
pub fn check_callers(paths: &[PathBuf]) -> Vec<Finding> {
    open_callers(paths, |_| false).findings
}

/// The trusted runtimes that are on this machine.
struct Callers {
    wanted: Wanted<u32>,
    found: HashMap<PathBuf, FileId>,
    findings: Vec<Finding>,
}

/// Looks up the trusted runtimes that are on this machine, and opens those that are
/// `needed`.
fn open_callers(paths: &[PathBuf], needed: impl Fn(&FileId) -> bool) -> Callers {
    let default = Builtin::default().trusted_runtimes;
    let mut callers: Wanted<u32> = HashMap::new();
    let mut found = HashMap::new();
    let mut findings = Vec::new();
    // The policy reports the others.
    for path in paths.iter().filter(|path| path.is_absolute()) {
        let name = path.display();
        match open_caller(path, |id| needed(id) && callers.len() < MAX_CALLERS) {
            Some((_, _, false)) => findings.push(Finding::Problem(format!(
                "trusted-runtimes: {name} is ignored, because others than root can modify it"
            ))),
            Some((id, file, true)) => {
                if callers.len() < MAX_CALLERS || callers.contains_key(&id) {
                    callers.entry(id).or_insert((file, 1));
                    found.insert(path.clone(), id);
                } else {
                    findings.push(Finding::Problem(format!(
                        "trusted-runtimes: {name} is ignored, because there are more than \
                         {MAX_CALLERS}"
                    )));
                }
            }
            None if !default.contains(path) => findings.push(Finding::Note(format!(
                "trusted-runtimes: {name} is not on this machine"
            ))),
            None => {}
        }
    }
    Callers {
        wanted: callers,
        found,
        findings,
    }
}

fn only_root_can_modify(stat: &Stat) -> bool {
    FileType::from_raw_mode(stat.st_mode).is_file() && stat.st_uid == 0 && stat.st_mode & 0o022 == 0
}

/// Looks up a program, and tells whether only root can modify it. Opens it if that is so
/// and it is `needed`.
fn open_caller(
    path: &Path,
    needed: impl FnOnce(&FileId) -> bool,
) -> Option<(FileId, Option<OwnedFd>, bool)> {
    if !path.is_absolute() {
        return None;
    }
    let found = stat(path).ok()?;
    let id = file_id(&found);
    if !only_root_can_modify(&found) || !needed(&id) {
        return Some((id, None, only_root_can_modify(&found)));
    }
    let file = open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?;
    // It may have been replaced since.
    let found = fstat(&file).ok()?;
    Some((file_id(&found), Some(file), only_root_can_modify(&found)))
}

/// The file that `program` leads to, and the directories that contain it.
fn with_parents(program: &Path) -> io::Result<Vec<FileId>> {
    let program = program.canonicalize()?;
    program.ancestors().map(|path| Ok(id_of(path)?)).collect()
}

fn id_of(path: &Path) -> rustix::io::Result<FileId> {
    stat(path).map(|stat| file_id(&stat))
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

    use super::*;

    /// A directory that is removed when dropped.
    struct Machine(PathBuf);

    impl Machine {
        fn new(name: &str) -> Self {
            let name = format!("torju-marks-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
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
        let machine = Machine::new("replaced");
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
        let machine = Machine::new("race");
        let file = machine.path("file");
        let replace = |make: &dyn Fn()| {
            fs::write(&file, "old").unwrap();
            // This is called between looking at the file and opening it.
            let found = find(&file, |_| {
                fs::rename(&file, machine.path("old")).unwrap();
                make();
                true
            });
            let current = id_of(Path::new(&file)).ok();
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
        let machine = Machine::new("current");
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
        let machine = Machine::new("links");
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
        let machine = Machine::new("kinds");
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
            assert_eq!(id, id_of(Path::new(path)).unwrap(), "{path}");
            assert_eq!(id, file_id(&fstat(&file).unwrap()), "{path}");
            assert!(!is_opened(path, id), "{path}");
        }
    }

    #[test]
    fn after_a_failure_only_files_that_were_found_before_are_opened() {
        let machine = Machine::new("failure");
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
                existing: ["old", "new"].map(|name| machine.path(name)).into(),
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

    #[test]
    fn only_trusted_runtimes_are_opened() {
        // It belongs to root, unlike the files of this test.
        let program = Path::new("/bin/sh").canonicalize().unwrap();
        let (id, file, is_trusted) = open_caller(&program, |_| true).unwrap();
        assert!(is_trusted && file.is_some());
        let (same, file, is_trusted) = open_caller(&program, |other| *other != id).unwrap();
        assert!(is_trusted && file.is_none() && same == id);

        let machine = Machine::new("callers");
        let other = machine.path("runtime");
        fs::write(&other, "").unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o777)).unwrap();
        let (_, file, is_trusted) = open_caller(Path::new(&other), |_| true).unwrap();
        assert!(!is_trusted && file.is_none());

        // The same program twice.
        let callers = open_callers(&[program.clone(), program.clone()], |_| true);
        assert_eq!(callers.findings, []);
        assert!(callers.wanted.len() == 1 && callers.wanted[&id].0.is_some());
        assert_eq!(callers.found, HashMap::from([(program, id)]));
    }

    #[test]
    fn the_program_that_a_runtime_replaced_is_remembered() {
        let path = PathBuf::from("/sbin/apk");
        let follow = |known: &HashMap<_, _>, inode: Option<u64>| {
            let found = inode.map(|inode| (path.clone(), (1, inode)));
            follow_runtimes(known, found.into_iter().collect())
        };
        let runtime = |current, previous: Option<u64>| Runtime {
            current: (1, current),
            previous: previous.map(|inode| (1, inode)),
        };
        let first = follow(&HashMap::new(), Some(1));
        assert_eq!(first[&path], runtime(1, None));
        let second = follow(&first, Some(2));
        assert_eq!(second[&path], runtime(2, Some(1)));
        assert_eq!(follow(&second, Some(2)), second);
        // Only the last one.
        assert_eq!(follow(&second, Some(3))[&path], runtime(3, Some(2)));
        assert_eq!(follow(&second, None), HashMap::new());
    }
}
