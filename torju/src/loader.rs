//! Gets the eBPF programs into the kernel.

use anyhow::{Context as _, Result, bail, ensure};
use aya::{
    Btf, Ebpf, EbpfLoader,
    programs::{BtfTracePoint, Program, tp_btf::BtfTracePointLinkId},
};

use crate::{btf, output::Output};

/// Programs that stay attached. Those that forget threads must come before
/// those that remember them, and new processes must be followed before any
/// program can be matched.
pub const HOOKS: &[&str] = &[
    "task_free",
    "sched_process_exit",
    "task_alloc",
    "bprm_committed_creds",
    "bprm_check_security",
];

/// Only needed while services that are already running are added.
const FORK_HOOK: &str = "sched_process_fork";

/// Programs that protect files, and the allowed programs among them.
const FILE_HOOKS: &[&str] = &[
    "file_open",
    "inode_create",
    "inode_mkdir",
    "inode_mknod",
    "inode_rmdir",
    "inode_unlink",
    "inode_symlink",
    "inode_link",
    "inode_rename",
    "sb_mount",
    "move_mount",
    "inode_setattr",
];

/// Those of the above that have one more argument since Linux 7.4, or since 6.9 for the last
/// one, and how many they have without it.
const IDMAP_HOOKS: &[(&str, usize)] = &[
    ("inode_create", 3),
    ("inode_mkdir", 3),
    ("inode_mknod", 4),
    ("inode_symlink", 3),
    ("inode_link", 3),
    ("inode_setattr", 2),
];

/// Ends the name of the programs for these hooks that expect this argument.
const IDMAP_SUFFIX: &str = "_idmap";

pub const SKIPPED_CHECKS: &str = "this kernel can skip checks when many programs run at the \
     same time, because it is fully preemptible and older than 6.1.54. Update it, or start it \
     with preempt=voluntary if it supports that";

const ACTIVE_LSMS: &str = "/sys/kernel/security/lsm";

pub fn check_bpf_lsm_is_active(output: &mut Output) -> Result<()> {
    let active = std::fs::read_to_string(ACTIVE_LSMS).unwrap_or_default();
    let active = active.trim();
    if active.is_empty() {
        output.log(format_args!(
            "cannot read {ACTIVE_LSMS}, assuming that the BPF LSM is active"
        ));
        return Ok(());
    }
    if !active.split(',').any(|lsm| lsm == "bpf") {
        return Err(LsmInactive::new(active).into());
    }
    Ok(())
}

/// The kernel does not use the BPF LSM. Only a reboot can change that.
#[derive(Debug)]
pub struct LsmInactive {
    /// The value for the kernel parameter `lsm`.
    wanted: String,
}

impl LsmInactive {
    fn new(active: &str) -> Self {
        let mut wanted: Vec<_> = active.split(',').collect();
        // Older kernels do not list this one even if it is on. Leaving it out would
        // turn it off, and a kernel with an IMA policy would then refuse to boot.
        if !wanted.contains(&"integrity") {
            wanted.push("integrity");
        }
        wanted.push("bpf");
        Self {
            wanted: wanted.join(","),
        }
    }
}

impl std::fmt::Display for LsmInactive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the BPF LSM is not active, so nothing could be blocked.\n\
             Add this to the kernel command line and reboot: lsm={}",
            self.wanted
        )
    }
}

impl std::error::Error for LsmInactive {}

/// Upper limit for the number of threads. The kernel derives `threads-max` from the
/// amount of memory, so that a map of this size takes less than 0.1% of it. If someone
/// has raised it, `pid_max` can be lower, and each thread needs an ID.
fn max_threads() -> u32 {
    let read = |name| {
        let limit = std::fs::read_to_string(format!("/proc/sys/kernel/{name}")).ok()?;
        limit.trim().parse::<u32>().ok()
    };
    let limits = ["threads-max", "pid_max"].into_iter().filter_map(read);
    // The kernel checks its limit a moment before it counts a new thread.
    limits.min().unwrap_or(32768).saturating_add(1024)
}

/// Creates the maps. `cookie` is for [`crate::kernel::Kernel`].
pub fn load_maps(cookie: u64) -> Result<Ebpf> {
    let offsets = btf::kernel_offsets()?;
    let mut loader = EbpfLoader::new();
    loader.override_global("IDENTIFY_COOKIE", &cookie, true);
    loader.map_max_entries("SERVICE_TASKS", max_threads());
    for (name, offset) in &offsets {
        loader.override_global(name, offset, true);
    }
    loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/torju-ebpf"
        )))
        .context("cannot create the eBPF maps, is torju root and the BPF LSM active?")
}

/// Hands the programs that `wanted` selects to the kernel, which verifies them.
fn load_programs(ebpf: &mut Ebpf, wanted: impl Fn(&str) -> bool) -> Result<()> {
    let btf = Btf::from_sys_fs().context("cannot load the kernel's BTF")?;
    for (name, program) in ebpf.programs_mut().filter(|(name, _)| wanted(name)) {
        let loaded = match program {
            Program::BtfTracePoint(program) => program.load(name, &btf),
            Program::Lsm(program) => program.load(hook_of(name), &btf),
            _ => bail!("{name} has an unexpected type"),
        };
        loaded.with_context(|| format!("the kernel rejected the {name} program"))?;
    }
    Ok(())
}

/// The LSM hook or tracepoint that a program is for.
fn hook_of(program: &str) -> &str {
    program.strip_suffix(IDMAP_SUFFIX).unwrap_or(program)
}

/// Attaches these programs, in this order.
pub fn attach_programs(ebpf: &mut Ebpf, names: &[&str]) -> Result<()> {
    for name in names {
        let program = ebpf
            .program_mut(name)
            .with_context(|| format!("no {name} program"))?;
        let attached = match program {
            Program::BtfTracePoint(program) => program.attach().map(drop),
            Program::Lsm(program) => program.attach().map(drop),
            _ => bail!("{name} has an unexpected type"),
        };
        attached.with_context(|| format!("cannot attach the {name} program"))?;
    }
    Ok(())
}

/// The programs for `FILE_HOOKS` that fit the arguments which the running kernel passes.
fn file_programs() -> Result<Vec<String>> {
    let hooks: Vec<&str> = IDMAP_HOOKS.iter().map(|&(hook, _)| hook).collect();
    let counts = btf::hook_arguments(&hooks)?;
    let mut programs: Vec<String> = FILE_HOOKS.iter().map(|&hook| hook.to_owned()).collect();
    for (&(hook, usual), count) in IDMAP_HOOKS.iter().zip(counts) {
        if count == usual {
            continue;
        }
        ensure!(count == usual + 1, "{hook} has {count} arguments");
        for program in programs.iter_mut().filter(|program| *program == hook) {
            program.push_str(IDMAP_SUFFIX);
        }
    }
    Ok(programs)
}

/// Loads the programs that are always needed.
pub fn load_usual_programs(ebpf: &mut Ebpf) -> Result<()> {
    load_programs(ebpf, |name| !FILE_HOOKS.contains(&hook_of(name)))
}

/// Attaches the program that is only needed while running processes are added.
pub fn attach_fork(ebpf: &mut Ebpf) -> Result<BtfTracePointLinkId> {
    fork_program(ebpf)?
        .attach()
        .context("cannot attach the program that follows new processes")
}

pub fn detach_fork(ebpf: &mut Ebpf, link: BtfTracePointLinkId) -> Result<()> {
    Ok(fork_program(ebpf)?.detach(link)?)
}

fn fork_program(ebpf: &mut Ebpf) -> Result<&mut BtfTracePoint> {
    Ok(ebpf
        .program_mut(FORK_HOOK)
        .context("no program for new processes")?
        .try_into()?)
}

/// Starts all the programs for `FILE_HOOKS`, or none. The other protections do not
/// need them, and must work without.
pub fn protect_files(ebpf: &mut Ebpf) -> Result<()> {
    let programs = file_programs()?;
    let programs: Vec<&str> = programs.iter().map(String::as_str).collect();
    let result = load_programs(ebpf, |name| programs.contains(&name))
        .and_then(|()| attach_programs(ebpf, &programs));
    if result.is_err() {
        for name in programs {
            if let Some(Program::Lsm(program)) = ebpf.program_mut(name) {
                // This fails for those that were not loaded.
                let _ = program.unload();
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wanted_lsms_keep_integrity() {
        let wanted = |active| LsmInactive::new(active).wanted;
        assert_eq!(wanted("lockdown,yama"), "lockdown,yama,integrity,bpf");
        assert_eq!(wanted("integrity,yama"), "integrity,yama,bpf");
    }
}
