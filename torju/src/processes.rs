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
use torju_common::{CLASS_APP, CLASS_SERVICE, InodeAddress, TaskScan};

use crate::{marks::Identifier, services::Restrictions};

const HOOK: &str = "task_getpgid";

/// Number of running processes that were added, by class.
#[derive(Default)]
pub struct Found {
    pub services: usize,
    pub apps: usize,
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
}

impl Scanner<'_> {
    fn add_all(&mut self) -> Result<Found> {
        // Children of a process that was added are followed. The second pass
        // finds those that were created between listing and adding their parent.
        let mut found = HashMap::new();
        for _ in 0..2 {
            for (pid, class) in self.service_processes()? {
                self.add_threads(pid, class)?;
                found.insert(pid, class);
            }
        }
        let count = |class| found.values().filter(|&&found| found == class).count();
        Ok(Found {
            services: count(CLASS_SERVICE),
            apps: count(CLASS_APP),
        })
    }

    fn add_threads(&mut self, pid: i32, class: u32) -> Result<()> {
        // Errors only mean that the process or thread has ended.
        let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
            return Ok(());
        };
        for thread in threads.flatten() {
            let id = thread.file_name().to_str().and_then(|id| id.parse().ok());
            if let Some(id) = id {
                let scan = self.scan(id, class)?;
                ensure!(scan.failed == 0, "there are too many threads");
            }
        }
        Ok(())
    }

    /// Asks the kernel side about a thread, and to restrict it unless `class` is
    /// zero.
    fn scan(&mut self, thread: i32, class: u32) -> Result<TaskScan> {
        let request = TaskScan {
            executable: 0,
            restrict: class,
            failed: 0,
        };
        self.map.set(0, &request, 0)?;
        // The call itself is the message to the kernel side. It fails if the
        // thread has ended.
        let _ = Pid::from_raw(thread).map(|id| getpgid(Some(id)));
        Ok(self.map.get(&0, 0)?)
    }

    /// Processes that are a service or descend from one, with their class.
    fn service_processes(&mut self) -> Result<Vec<(i32, u32)>> {
        let mut parents = HashMap::new();
        let mut found = HashMap::new();
        for entry in fs::read_dir("/proc").context("cannot list processes")? {
            let name = entry?.file_name();
            let Some(pid) = name.to_str().and_then(|name| name.parse::<i32>().ok()) else {
                continue;
            };
            let Ok(stat) = fs::read(format!("/proc/{pid}/stat")) else {
                continue;
            };
            if let Some((comm, parent)) = parse_stat(&stat) {
                parents.insert(pid, parent);
                let executable = self.scan(pid, 0)?.executable;
                // A process can change its name, and a file can be replaced by an
                // upgrade or be in a container. So check both.
                let by_file = self.executables.get(&executable).copied().unwrap_or(0);
                let class = by_file.max(self.services.class_of_name(comm));
                found.insert(pid, class);
            }
        }

        ensure!(
            parents.contains_key(&1),
            "/proc hides the processes of others, probably because of hidepid="
        );

        // The strictest class of a process and its ancestors.
        let class_of = |pid: i32| {
            let mut class = 0;
            let mut current = pid;
            // Bounded, in case processes changed while they were listed.
            for _ in 0..parents.len() {
                class = class.max(found.get(&current).copied().unwrap_or(0));
                match parents.get(&current) {
                    Some(&parent) => current = parent,
                    None => break,
                }
            }
            class
        };
        Ok(parents
            .keys()
            .map(|&pid| (pid, class_of(pid)))
            .filter(|&(_, class)| class != 0)
            .collect())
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
