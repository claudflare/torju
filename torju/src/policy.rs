//! What each service may do, and how the kernel side gets to know it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    os::fd::OwnedFd,
    rc::Rc,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use aya::{
    Ebpf,
    maps::{HashMap as KernelMap, MapData},
};
use torju_common::{Allowed, FILE_NAME_LEN, InodeAddress, MODE_NONE, ServiceNumber, ServiceState};

use crate::{
    allow::Place,
    files::Writable,
    kernel::Kernel,
    marks::{FileId, find, is_current, is_removed, padded},
};

/// A check that has read the old policy of a service is long over after this.
const OLD_RULES_KEPT: Duration = Duration::from_secs(1);

/// What applies to a service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rules {
    /// `MODE_*`.
    pub mode: u32,
    /// Whether systemd could not say what the unit starts.
    pub is_unknown: bool,
    /// Why nothing can be allowed for it, if it is never guarded as a whole.
    pub never_guarded: Option<&'static str>,
    /// What it may start.
    pub programs: BTreeSet<Place>,
    /// What the configuration or `ExecStart=` lets it start, but Torju cannot protect from changes.
    pub unprotected: BTreeSet<Place>,
    /// What it may change.
    pub writable: BTreeSet<Writable>,
}

/// The rules that the kernel side uses.
///
/// The rules of a service are under a new number before the service is switched to it, with
/// one change of a map. So the start of a program is checked with either all of the old rules or all of
/// the new. A change of a file is not: the kernel side reads the mode again for the answer, so it can
/// apply the new one to what it has found with the old rules.
pub struct Policies {
    states: KernelMap<MapData, ServiceNumber, ServiceState>,
    programs: KernelMap<MapData, Allowed, u32>,
    files: KernelMap<MapData, Allowed, u32>,
    current: BTreeMap<ServiceNumber, Applied>,
    /// Rules that are not used any more, and since when.
    old: Vec<(Instant, Vec<Entry>)>,
    last_policy: u32,
}

struct Applied {
    state: ServiceState,
    entries: Vec<Entry>,
}

/// An entry of `ALLOWED_PROGRAMS` or `ALLOWED_FILES`.
#[derive(Clone)]
struct Entry {
    target: Target,
    /// Must stay open for as long as the kernel side has the entry: this is what prevents
    /// the kernel from using the address for another file.
    file: Rc<OwnedFd>,
    inode: InodeAddress,
    /// `None` before it is added.
    key: Option<Allowed>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    is_program: bool,
    file: FileId,
    name: String,
}

impl Policies {
    pub fn new(ebpf: &mut Ebpf) -> Result<Self> {
        let mut take = |name: &str| {
            ebpf.take_map(name)
                .with_context(|| format!("no {name} map"))
        };
        Ok(Self {
            states: KernelMap::try_from(take("STATES")?)?,
            programs: KernelMap::try_from(take("ALLOWED_PROGRAMS")?)?,
            files: KernelMap::try_from(take("ALLOWED_FILES")?)?,
            current: BTreeMap::new(),
            old: Vec::new(),
            last_policy: 0,
        })
    }

    /// Makes `wanted` the rules of these services. If anything fails, all of them keep
    /// their old ones.
    pub fn set(
        &mut self,
        kernel: &mut Kernel,
        wanted: &BTreeMap<ServiceNumber, Rules>,
    ) -> Result<()> {
        self.remove_old();
        let mut known = HashMap::new();
        for entry in self.current.values().flat_map(|applied| &applied.entries) {
            known.insert(entry.target.file, (Rc::clone(&entry.file), entry.inode));
        }
        let mut changed = BTreeMap::new();
        for (&service, rules) in wanted {
            let mut entries = Vec::new();
            for (path, name, is_program) in rules.paths() {
                let needed = |id: &FileId| {
                    let known = known.get(id);
                    known.is_none_or(|(file, _)| !is_current(file, id))
                };
                // It was replaced just now, or does not exist yet. The next call finds it.
                let Ok((id, file)) = find(path, needed) else {
                    continue;
                };
                if let Some(file) = file {
                    let inode = kernel.inode(&file)?;
                    known.insert(id, (Rc::new(file), inode));
                }
                let (file, inode) = known[&id].clone();
                let target = Target {
                    is_program,
                    file: id,
                    name: name.to_owned(),
                };
                entries.push(Entry {
                    target,
                    file,
                    inode,
                    key: None,
                });
            }
            entries.sort_by(|a, b| a.target.cmp(&b.target));
            entries.dedup_by(|a, b| a.target == b.target);
            let state = ServiceState {
                mode: rules.mode,
                is_unknown: rules.is_unknown.into(),
                policy: 0,
            };
            if !self.is_current(service, state, &entries) {
                changed.insert(service, (state, entries));
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        self.switch(changed)
    }

    /// Whether the service has these rules already.
    fn is_current(&self, service: ServiceNumber, state: ServiceState, entries: &[Entry]) -> bool {
        let Some(applied) = self.current.get(&service) else {
            return state.mode == MODE_NONE && entries.is_empty();
        };
        let policy = applied.state.policy;
        applied.state == ServiceState { policy, ..state }
            && applied.entries.len() == entries.len()
            && applied.entries.iter().zip(entries).all(|(old, new)| {
                // A directory on btrfs can have the ID of a deleted one.
                old.target == new.target && old.inode == new.inode
            })
    }

    fn switch(
        &mut self,
        changed: BTreeMap<ServiceNumber, (ServiceState, Vec<Entry>)>,
    ) -> Result<()> {
        self.last_policy += 1;
        let policy = self.last_policy;
        let mut prepared: BTreeMap<ServiceNumber, Applied> = BTreeMap::new();
        let mut result = Ok(());
        'prepare: for (service, (state, entries)) in changed {
            let state = ServiceState { policy, ..state };
            let applied = prepared.entry(service).or_insert(Applied {
                state,
                entries: Vec::new(),
            });
            for mut entry in entries {
                let key = Allowed {
                    service,
                    policy,
                    directory: entry.inode,
                    name: padded(&entry.target.name),
                };
                result = self
                    .map(&entry)
                    .insert(&key, &1, 0)
                    .context("cannot add an allowed program or file");
                if result.is_err() {
                    break 'prepare;
                }
                entry.key = Some(key);
                applied.entries.push(entry);
            }
        }

        let mut switched = Vec::new();
        if result.is_ok() {
            for (&service, applied) in &prepared {
                result = self
                    .states
                    .insert(&service, &applied.state, 0)
                    .context("cannot change the rules of a service");
                if result.is_err() {
                    break;
                }
                switched.push(service);
            }
        }
        if result.is_err() {
            for service in switched {
                let previous = self.current.get(&service).map(|applied| applied.state);
                // This replaces an entry, which does not need room in the map. If it fails
                // nevertheless, the service has its new rules, so they must stay.
                if self
                    .states
                    .insert(&service, &previous.unwrap_or_default(), 0)
                    .is_err()
                    && let Some(applied) = prepared.remove(&service)
                {
                    let old = self.current.insert(service, applied);
                    self.retire(old);
                }
            }
            for applied in prepared.into_values() {
                self.retire(Some(applied));
            }
            return result;
        }
        for (service, applied) in prepared {
            let old = self.current.insert(service, applied);
            self.retire(old);
        }
        Ok(())
    }

    /// Forgets a service that no process belongs to.
    pub fn remove(&mut self, service: ServiceNumber) -> Result<()> {
        let mut result = Ok(());
        if is_removed(self.states.remove(&service), &mut result) {
            let old = self.current.remove(&service);
            self.retire(old);
        }
        result
    }

    fn retire(&mut self, old: Option<Applied>) {
        if let Some(applied) = old {
            self.old.push((Instant::now(), applied.entries));
        }
    }

    /// Removes the rules that no check uses any more. Returns whether some are left.
    pub fn remove_old(&mut self) -> bool {
        let old = std::mem::take(&mut self.old);
        for (since, mut entries) in old {
            if since.elapsed() >= OLD_RULES_KEPT {
                entries.retain(|entry| {
                    let Some(key) = entry.key else {
                        return false;
                    };
                    // Try again later if this fails.
                    !is_removed(self.map(entry).remove(&key), &mut Ok(()))
                });
            }
            if !entries.is_empty() {
                self.old.push((since, entries));
            }
        }
        !self.old.is_empty()
    }

    fn map(&mut self, entry: &Entry) -> &mut KernelMap<MapData, Allowed, u32> {
        if entry.target.is_program {
            &mut self.programs
        } else {
            &mut self.files
        }
    }
}

impl Rules {
    /// The file or directory of each entry, the name in it, which can be empty, and whether
    /// it is a program.
    fn paths(&self) -> impl Iterator<Item = (&str, &str, bool)> {
        let programs = self.programs.iter();
        let programs = programs.map(|place| (place.directory.as_str(), place.name.as_str(), true));
        let writable = self.writable.iter().map(|writable| match writable {
            Writable::Whole(path) => (path.as_str(), "", false),
            Writable::Named(place) => (place.directory.as_str(), place.name.as_str(), false),
        });
        programs.chain(writable).filter(|(_, name, _)| {
            // Longer ones are refused before this.
            name.len() < FILE_NAME_LEN
        })
    }
}
