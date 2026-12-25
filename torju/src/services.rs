//! Finds the services that were already running when the agent started.
//!
//! The kernel side follows services from the moment they are executed, so it
//! only needs help with those that started earlier.

use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
};

use anyhow::{Context as _, Result};
use aya::{Ebpf, programs::Lsm};
use rustix::process::{Pid, getpgid};

use crate::{marks::Identifier, policy::Policy};

const HOOK: &str = "task_getpgid";

/// Restricts the running services and everything they started. Returns the
/// number of processes found.
pub fn add_running(ebpf: &mut Ebpf, cookie: u64, policy: &Policy) -> Result<usize> {
    if policy.services().next().is_none() {
        return Ok(0);
    }
    // Tells the kernel side which thread is the agent.
    Identifier::attach(ebpf, cookie)?.inode(&File::open("/proc/self/stat")?)?;

    let program: &mut Lsm = ebpf
        .program_mut(HOOK)
        .context("no task_getpgid program")?
        .try_into()?;
    let link = program
        .attach()
        .context("cannot attach the program that adds processes")?;

    // Children of a process that was added are followed. The second pass finds
    // those that were created between listing and adding their parent.
    let mut found = HashSet::new();
    for _ in 0..2 {
        for pid in service_processes(policy)? {
            add_threads(pid);
            found.insert(pid);
        }
    }

    program.detach(link)?;
    Ok(found.len())
}

fn add_threads(pid: i32) {
    // Errors only mean that the process or thread has ended.
    let Ok(threads) = fs::read_dir(format!("/proc/{pid}/task")) else {
        return;
    };
    for thread in threads.flatten() {
        let id = thread.file_name().to_str().and_then(|id| id.parse().ok());
        if let Some(id) = id.and_then(Pid::from_raw) {
            // The call itself is the message to the kernel side.
            let _ = getpgid(Some(id));
        }
    }
}

/// Processes that are a service, or descend from one.
fn service_processes(policy: &Policy) -> Result<Vec<i32>> {
    let mut parents = HashMap::new();
    let mut services = HashSet::new();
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
            if policy.is_service_name(comm) {
                services.insert(pid);
            }
        }
    }

    let descends_from_service = |&pid: &i32| {
        let mut current = pid;
        // Bounded, in case processes changed while they were listed.
        for _ in 0..parents.len() {
            if services.contains(&current) {
                return true;
            }
            match parents.get(&current) {
                Some(&parent) => current = parent,
                None => break,
            }
        }
        false
    };
    Ok(parents
        .keys()
        .copied()
        .filter(descends_from_service)
        .collect())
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
