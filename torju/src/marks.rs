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
    maps::{self, Array, MapData},
    programs::{Lsm, lsm::LsmLinkId},
};
use rustix::{
    fs::{FileType, Mode, OFlags, Stat, fstat, open, openat},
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

/// A map keyed by inode address, and the files it has entries for.
struct Marks<V: Pod> {
    map: maps::HashMap<MapData, InodeAddress, V>,
    marked: HashMap<FileId, Mark<V>>,
}

struct Mark<V> {
    /// Must stay open for as long as the map has an entry for `inode`: this is
    /// what prevents the kernel from using the address for another inode.
    _file: OwnedFd,
    inode: InodeAddress,
    value: V,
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

    /// Makes `wanted` the only marked files. They may have been replaced since
    /// the last call, for example by a package upgrade.
    fn set(&mut self, mut wanted: Wanted<V>, ebpf: &mut Ebpf, cookie: u64) -> Result<()> {
        let map = &mut self.map;
        self.marked.retain(|id, mark| {
            if let Some((_, value)) = wanted.remove(id) {
                if value != mark.value && map.insert(&mark.inode, &value, 0).is_ok() {
                    mark.value = value;
                }
                return true;
            }
            // If this failed, closing the file would leave a dangling address.
            map.remove(&mark.inode).is_err()
        });
        if wanted.is_empty() {
            return Ok(());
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
            let mark = Mark {
                _file: file,
                inode,
                value,
            };
            self.marked.insert(id, mark);
        }
        Ok(())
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
        let result = self.inodes.set(inodes, ebpf, cookie);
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
        self.names
            .retain(|name, _| wanted.contains_key(name) || map.remove(name).is_err());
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
    files: FileMarks,
    /// Essential programs and the directories that contain them, which are never
    /// blocked.
    essential: HashSet<FileId>,
    /// Paths already reported, to do it only once.
    reported: HashSet<String>,
    cookie: u64,
}

impl AllMarks {
    /// `cookie` is the value given to the `IDENTIFY_COOKIE` global.
    pub fn new(ebpf: &mut Ebpf, cookie: u64) -> Result<Self> {
        let essential = policy::essential_programs()
            .flat_map(|program| {
                let with_parents = program.ancestors();
                with_parents.filter_map(id_of).collect::<Vec<_>>()
            })
            .collect();
        Ok(Self {
            named: Marks::new(ebpf, "MARKED")?,
            service_programs: Marks::new(ebpf, "SERVICE_MARKED")?,
            callers: Marks::new(ebpf, "TRUSTED_CALLERS")?,
            files: FileMarks::new(ebpf)?,
            essential,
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
        let named = self.open_strictest(policy.marked_paths(), output);
        let named = self.named.set(named, ebpf, self.cookie);

        let service_programs = self.open_first(restrictions.marks, output);
        let service_programs = self
            .service_programs
            .set(service_programs, ebpf, self.cookie);

        let (callers, findings) = open_callers(&config.builtin.trusted_runtimes);
        for finding in findings {
            let text = finding.to_string();
            if !self.reported.contains(&text) && output.log(format_args!("{text}")) {
                self.reported.insert(text);
            }
        }
        let callers = self.callers.set(callers, ebpf, self.cookie);

        let files = match policy.service_files() {
            Some((_, files)) => self.refresh_files(ebpf, files, output),
            None => Ok(()),
        };
        // One that fails must not stop the others.
        named.and(service_programs).and(callers).and(files)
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
            let (located, failure) = open_protected(protected, &mut wanted);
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

    /// Opens the files that have a rule. The same file can have several paths, to
    /// which the strictest rule applies.
    fn open_strictest(
        &mut self,
        paths: impl Iterator<Item = (String, RuleValue)>,
        output: &mut Output,
    ) -> Wanted<RuleValue> {
        let mut wanted: Wanted<RuleValue> = HashMap::new();
        for (path, value) in paths {
            let Some((id, file)) = self.open(&path, ONLY_BY_PATH, output) else {
                continue;
            };
            if value.action == ACTION_BLOCK && self.essential.contains(&id) {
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
                wanted.insert(id, (Some(file), value));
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
            if let Some((id, file)) = self.open(&path, ONLY_BY_PATH, output) {
                wanted.entry(id).or_insert((Some(file), value));
            }
        }
        wanted
    }

    /// Opens a file, or reports that it `failed`.
    fn open(&mut self, path: &str, failed: &str, output: &mut Output) -> Option<(FileId, OwnedFd)> {
        match open_marked(path) {
            Ok(opened) => Some(opened),
            // It was replaced just now. The next refresh will find it.
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => None,
            Err(error) => {
                let text = format!("{failed}: {error}");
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

/// Opens the files of an entry, and keeps them in `opened`. Also returns why the result
/// is incomplete, if it is.
fn open_protected(protected: Protected, opened: &mut Wanted<u32>) -> (Located, Option<String>) {
    let mut located = Located::default();
    let mut failure = protected.failure;
    let mut open = |path: &str, flags| match open_marked(path) {
        Ok((id, file)) => {
            opened.entry(id).or_insert((None, 0)).0 = Some(file);
            located.inodes.push((id, flags));
            Some(id)
        }
        // It was replaced just now. The next refresh will find it.
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => None,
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

/// Opens a file or, if `path` ends with `/`, a directory. Fails if any part of
/// the path is a symbolic link, since the path is supposed to be resolved.
///
/// `openat2` could do this in one call, but systemd's `RestrictSUIDSGID=`
/// prevents its use. `O_PATH` needs no read permission.
fn open_marked(path: &str) -> rustix::io::Result<(FileId, OwnedFd)> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = open("/", flags | OFlags::DIRECTORY, Mode::empty())?;
    let mut names = path.split('/').filter(|name| !name.is_empty()).peekable();
    while let Some(name) = names.next() {
        let is_directory = names.peek().is_some() || path.ends_with('/');
        let kind = if is_directory {
            OFlags::DIRECTORY
        } else {
            OFlags::empty()
        };
        file = openat(&file, name, flags | kind, Mode::empty())?;
    }
    let stat = fstat(&file)?;
    if FileType::from_raw_mode(stat.st_mode).is_symlink() {
        return Err(Errno::LOOP);
    }
    Ok((file_id(&stat), file))
}

/// What is wrong with the list of trusted runtimes.
pub fn check_callers(paths: &[PathBuf]) -> Vec<Finding> {
    open_callers(paths).1
}

/// Opens the trusted runtimes that are on this machine.
fn open_callers(paths: &[PathBuf]) -> (Wanted<u32>, Vec<Finding>) {
    let default = Builtin::default().trusted_runtimes;
    let mut callers: Wanted<u32> = HashMap::new();
    let mut findings = Vec::new();
    // The policy reports the others.
    for path in paths.iter().filter(|path| path.is_absolute()) {
        let name = path.display();
        match open_caller(path) {
            Some((_, _, false)) => findings.push(Finding::Problem(format!(
                "trusted-runtimes: {name} is ignored, because others than root can modify it"
            ))),
            Some((id, file, true)) => {
                if callers.len() < MAX_CALLERS || callers.contains_key(&id) {
                    callers.insert(id, (Some(file), 1));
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
    (callers, findings)
}

/// Opens a program, and tells whether only root can modify it.
fn open_caller(path: &Path) -> Option<(FileId, OwnedFd, bool)> {
    if !path.is_absolute() {
        return None;
    }
    let file = open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).ok()?;
    let stat = fstat(&file).ok()?;
    let trusted = FileType::from_raw_mode(stat.st_mode).is_file()
        && stat.st_uid == 0
        && stat.st_mode & 0o022 == 0;
    Some((file_id(&stat), file, trusted))
}

fn id_of(path: &Path) -> Option<FileId> {
    rustix::fs::stat(path).ok().map(|stat| file_id(&stat))
}

fn file_id(stat: &Stat) -> FileId {
    (stat.st_dev, stat.st_ino)
}
