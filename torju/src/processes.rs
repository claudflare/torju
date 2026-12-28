//! Finds the services that were already running when the agent started.
//!
//! The kernel side follows services from the moment they are executed, so it
//! only needs help with those that started earlier.

use std::{
    collections::HashMap,
    fs::{self, File},
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf,
    maps::{Array, MapData},
    programs::Lsm,
};
use rustix::process::{Pid, getpgid};
use torju_common::{
    CLASS_APP, CLASS_SERVICE, InodeAddress, SCAN_ADDED, SCAN_FAILED, SCAN_UNCHANGED, TaskScan,
};

use crate::{marks::Identifier, services::Restrictions};

const HOOK: &str = "task_getpgid";

/// How often to look for processes and threads that were created in the meantime. Only
/// services that keep creating them very quickly need more than a few attempts.
const MAX_ATTEMPTS: usize = 100;

/// Number of running processes that were added, by class.
#[derive(Default)]
pub struct Found {
    pub services: usize,
    pub apps: usize,
    /// Whether some may be missing, because new ones kept appearing.
    pub incomplete: bool,
}

/// Restricts the running services and applications, and everything they started.
pub fn add_running(ebpf: &mut Ebpf, cookie: u64, services: &Restrictions) -> Result<Found> {
    if services.programs.is_empty() {
        return Ok(Found::default());
    }
    // This also tells the kernel side which thread is the agent.
    let mut identifier = Identifier::attach(ebpf, cookie)?;
    identifier.inode(&File::open("/proc/self/stat")?)?;
    // Open until the end, so that the addresses stay valid.
    let files: Vec<(File, u32)> = services
        .found
        .iter()
        .filter_map(|(path, &class)| Some((File::open(path).ok()?, class)))
        .collect();
    let executables = files
        .iter()
        .map(|(file, class)| Ok((identifier.inode(file)?, *class)))
        .collect::<Result<_>>()?;
    drop(identifier);

    let program: &mut Lsm = ebpf
        .program_mut(HOOK)
        .context("no task_getpgid program")?
        .try_into()?;
    let link = program
        .attach()
        .context("cannot attach the program that adds processes")?;
    let map = ebpf.map_mut("TASK_SCAN").context("no TASK_SCAN map")?;
    let mut scanner = Scanner {
        map: Array::try_from(map)?,
        services,
        executables,
        processes: HashMap::new(),
    };
    let found = scanner.add_all();

    let program: &mut Lsm = ebpf
        .program_mut(HOOK)
        .context("no task_getpgid program")?
        .try_into()?;
    program.detach(link)?;
    found
}

struct Scanner<'a> {
    map: Array<&'a mut MapData, TaskScan>,
    services: &'a Restrictions,
    /// Class of the services on this machine, by inode.
    executables: HashMap<InodeAddress, u32>,
    /// The processes seen so far, by id.
    processes: HashMap<i32, Process>,
}

struct Process {
    parent: i32,
    /// Class of the program itself or of an ancestor, or zero.
    class: u32,
    /// The last time it was listed.
    pass: usize,
}

impl Scanner<'_> {
    fn add_all(&mut self) -> Result<Found> {
        ensure!(
            fs::read("/proc/1/stat").is_ok(),
            "/proc hides the processes of others, probably because of hidepid="
        );
        // Children of a process that was added are followed. Those that were created
        // between listing and adding their parent are not, so look again until there
        // are none.
        let mut found = HashMap::new();
        let mut incomplete = true;
        for pass in 0..MAX_ATTEMPTS {
            if !self.add_new(pass, &mut found)? {
                incomplete = false;
                break;
            }
        }
        let count = |class| found.values().filter(|&&found| found == class).count();
        Ok(Found {
            services: count(CLASS_SERVICE),
            apps: count(CLASS_APP),
            incomplete,
        })
    }

    /// Adds the processes that were not seen before and are a service or descend from
    /// one. Returns whether there were any that the kernel side did not know.
    ///
    /// This has to be faster than new ones appear. So each is added as soon as it is
    /// read, and only once: programs that are executed from now on are followed.
    fn add_new(&mut self, pass: usize, found: &mut HashMap<i32, u32>) -> Result<bool> {
        let mut added = false;
        let mut others = Vec::new();
        for entry in fs::read_dir("/proc").context("cannot list processes")? {
            let name = entry?.file_name();
            let Some(pid) = name.to_str().and_then(|name| name.parse::<i32>().ok()) else {
                continue;
            };
            if let Some(process) = self.processes.get_mut(&pid) {
                process.pass = pass;
                continue;
            }
            let Ok(stat) = fs::read(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some((comm, parent)) = parse_stat(&stat) else {
                continue;
            };
            let executable = self.scan(pid, 0)?.executable;
            // A process can change its name, and a file can be replaced by an
            // upgrade or be in a container. So check both.
            let by_file = self.executables.get(&executable).copied().unwrap_or(0);
            // Everything descends from PID 1, so its name is not enough.
            let by_name = if pid == 1 {
                0
            } else {
                self.services.class_of_name(comm)
            };
            // Parents are usually listed first.
            let inherited = self.processes.get(&parent).map_or(0, |parent| parent.class);
            let class = by_file.max(by_name).max(inherited);
            let process = Process {
                parent,
                class,
                pass,
            };
            self.processes.insert(pid, process);
            if class != 0 {
                added |= self.add_threads(pid, class)?;
                found.insert(pid, class);
            }
            if class != CLASS_SERVICE {
                others.push(pid);
            }
        }
        // The IDs of the others can be used again.
        self.processes.retain(|_, process| process.pass == pass);

        for pid in others {
            let class = self.class_with_ancestors(pid);
            if let Some(process) = self.processes.get_mut(&pid)
                && process.class < class
            {
                process.class = class;
                added |= self.add_threads(pid, class)?;
                found.insert(pid, class);
            }
        }
        Ok(added)
    }

    /// The strictest class of a process and its ancestors.
    fn class_with_ancestors(&self, pid: i32) -> u32 {
        let mut class = 0;
        let mut current = pid;
        // Bounded, in case processes changed while they were listed.
        for _ in 0..self.processes.len() {
            let Some(process) = self.processes.get(&current) else {
                break;
            };
            class = class.max(process.class);
            current = process.parent;
        }
        class
    }

    /// Returns whether any thread of the process was not restricted before.
    fn add_threads(&mut self, pid: i32, class: u32) -> Result<bool> {
        let mut any_added = false;
        // A thread that is not restricted yet can create others too.
        for _ in 0..MAX_ATTEMPTS {
            // Errors only mean that the process or thread has ended.
            let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
                break;
            };
            let mut added = false;
            for thread in threads.flatten() {
                let id = thread.file_name().to_str().and_then(|id| id.parse().ok());
                if let Some(id) = id {
                    let outcome = self.scan(id, class)?.outcome;
                    ensure!(outcome != SCAN_FAILED, "there are too many threads");
                    added |= outcome == SCAN_ADDED;
                }
            }
            if !added {
                break;
            }
            any_added = true;
        }
        Ok(any_added)
    }

    /// Asks the kernel side about a thread, and to restrict it unless `class` is
    /// zero.
    fn scan(&mut self, thread: i32, class: u32) -> Result<TaskScan> {
        let request = TaskScan {
            executable: 0,
            restrict: class,
            outcome: SCAN_UNCHANGED,
        };
        self.map.set(0, &request, 0)?;
        // The call itself is the message to the kernel side. It fails if the
        // thread has ended.
        let _ = Pid::from_raw(thread).map(|id| getpgid(Some(id)));
        Ok(self.map.get(&0, 0)?)
    }
}

/// Name and parent from `/proc/PID/stat`: `PID (NAME) STATE PARENT ...`. The
/// name can contain spaces and parentheses.
fn parse_stat(stat: &[u8]) -> Option<(&[u8], i32)> {
    let start = stat.iter().position(|&b| b == b'(')? + 1;
    let end = stat.iter().rposition(|&b| b == b')')?;
    let comm = stat.get(start..end)?;
    let rest = std::str::from_utf8(stat.get(end + 1..)?).ok()?;
    let parent = rest.split_whitespace().nth(1)?.parse().ok()?;
    Some((comm, parent))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_a_misleading_name() {
        let stat = b"42 (a) S 1 (b) R 7 42 42 0";
        assert_eq!(parse_stat(stat), Some((&b"a) S 1 (b"[..], 7)));
        assert_eq!(parse_stat(b"42 (nginx"), None);
        assert_eq!(parse_stat(b")("), None);
    }
}
