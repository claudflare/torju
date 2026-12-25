//! Loads the eBPF program and reports what it sees until told to stop.

use std::{
    fs::File,
    io::Read as _,
    os::unix::net::UnixDatagram,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail};
use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{MapData, PerCpuArray, RingBuf},
    programs::Program,
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Resource, Rlimit, getrlimit, setrlimit},
};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use torju_common::{ACTION_NONE, RuleValue};

use crate::{
    btf,
    config::Config,
    event,
    marks::AllMarks,
    mounts::Mounts,
    output::Output,
    policy::{Policy, kernel_action},
    processes::{self, Found},
    tries::Trie,
};

/// Programs that stay attached. Those that forget threads must come before
/// those that remember them, and new processes must be followed before any
/// program can be matched.
const HOOKS: &[&str] = &[
    "task_free",
    "sched_process_exit",
    "task_alloc",
    "bprm_committed_creds",
    "bprm_check_security",
];

/// Programs that are only attached if services must not change some files.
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
];

const ACTIVE_LSMS: &str = "/sys/kernel/security/lsm";

/// How often housekeeping runs.
const TICK: Duration = Duration::from_secs(2);

/// Events handled before housekeeping runs again. Without a limit, a user who
/// causes a steady stream of events could keep the agent from doing it.
const MAX_EVENTS_PER_TURN: usize = 1024;

pub fn run(config: &Config, policy: &Policy) -> Result<()> {
    let mut output = Output::new().context("cannot start the output thread")?;
    check_bpf_lsm_is_active(&mut output)?;
    for finding in policy.findings() {
        output.log(format_args!("{finding}"));
    }

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .context("cannot install signal handlers")?;
    }
    // Closing the terminal must not end the protection. The flag is not used:
    // handling the signal is enough to ignore it.
    signal_hook::flag::register(SIGHUP, Arc::default())
        .context("cannot install signal handlers")?;

    // The agent keeps the files of rules open. The usual limit is meant for
    // programs that use select(2).
    let files = getrlimit(Resource::Nofile);
    let files = Rlimit {
        current: files.maximum,
        ..files
    };
    if let Err(error) = setrlimit(Resource::Nofile, files) {
        output.log(format_args!(
            "cannot raise the limit on open files: {error}"
        ));
    }

    let cookie = random().context("cannot get random data")?;
    let mut ebpf = load_maps(policy, cookie)?;
    load_programs(&mut ebpf, |name| !FILE_HOOKS.contains(&name))?;
    let mut rules = Trie::new(&mut ebpf, "RULES")?;
    rules.set(policy.kernel_rules().collect())?;
    let mut lists = Lists {
        services: Trie::new(&mut ebpf, "SERVICES")?,
        service_rules: Trie::new(&mut ebpf, "SERVICE_RULES")?,
        marks: AllMarks::new(&mut ebpf, cookie)?,
    };
    // Most rules work without the marks, so carry on if some cannot be set.
    if let Err(error) = lists.refresh(&mut ebpf, config, policy, &mut output) {
        output.log(format_args!("problem: some rules may not apply: {error:#}"));
    }
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    let dropped: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.take_map("DROPPED_EVENTS")
            .context("no DROPPED_EVENTS map")?,
    )?;

    // Attach last, once every map is filled in.
    attach_programs(&mut ebpf, HOOKS)?;
    // The programs above follow services that start from now on.
    match processes::add_running(&mut ebpf, cookie, &policy.restrictions()) {
        Ok(Found { services, apps }) => {
            output.log(format_args!(
                "found {services} running processes of services and {apps} of applications"
            ));
        }
        Err(error) => {
            output.log(format_args!(
                "services that are already running are not restricted: {error:#}"
            ));
        }
    }
    // The kernel takes a moment to verify these programs, so do this after the above.
    if policy.service_files().is_some()
        && let Err(error) = protect_files(&mut ebpf)
    {
        output.log(format_args!(
            "problem: service-files does not work on this kernel: {error:#}"
        ));
    }
    output.log(format_args!("protection active"));
    if let Err(error) = notify_systemd() {
        output.log(format_args!("cannot notify systemd: {error}"));
    }

    let mut mounts = Mounts::default();
    let mut reported_drops = 0;
    let mut last_refresh = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        wait_for_events(&events, &mut output);
        forward_events(&mut events, policy, &mut mounts, &mut output);

        let in_kernel: u64 = dropped.get(&0, 0).map_or(0, |cpus| cpus.iter().sum());
        let drops = in_kernel + output.dropped();
        // Try again later if the message cannot be written either.
        if drops > reported_drops
            && output.log(format_args!(
                "{} events were lost, blocking is not affected",
                drops - reported_drops
            ))
        {
            reported_drops = drops;
        }
        if last_refresh.elapsed() >= TICK {
            if let Err(error) = lists.refresh(&mut ebpf, config, policy, &mut output) {
                output.log(format_args!("cannot follow changed files: {error:#}"));
            }
            last_refresh = Instant::now();
        }
    }
    // Detach the program before saying so.
    drop(ebpf);
    output.log(format_args!("stopped, protection is no longer active"));
    Ok(())
}

/// What the kernel side must know about the files on this machine.
struct Lists {
    services: Trie<u32>,
    service_rules: Trie<RuleValue>,
    marks: AllMarks,
}

impl Lists {
    /// Updates everything to match the files currently on disk.
    fn refresh(
        &mut self,
        ebpf: &mut Ebpf,
        config: &Config,
        policy: &Policy,
        output: &mut Output,
    ) -> Result<()> {
        let mut restrictions = policy.restrictions();
        self.services
            .set(std::mem::take(&mut restrictions.programs))?;
        self.service_rules
            .set(std::mem::take(&mut restrictions.rules))?;
        self.marks
            .refresh(ebpf, config, policy, restrictions, output)
    }
}

fn check_bpf_lsm_is_active(output: &mut Output) -> Result<()> {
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

fn random() -> std::io::Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}

/// Upper limit for the number of threads. The kernel derives it from the amount of
/// memory, so that a map of this size takes less than 0.1% of it.
fn max_threads() -> u32 {
    let limit = std::fs::read_to_string("/proc/sys/kernel/threads-max");
    let limit = limit.ok().and_then(|limit| limit.trim().parse().ok());
    // The kernel checks its limit a moment before it counts a new thread.
    limit.unwrap_or(32768_u32).saturating_add(1024)
}

fn load_maps(policy: &Policy, cookie: u64) -> Result<Ebpf> {
    let offsets = btf::kernel_offsets()?;
    let unresolvable_path_action = policy.unresolvable_path_action();
    let app_action_limit = kernel_action(policy.app_action_limit());
    let mut loader = EbpfLoader::new();
    loader.override_global("UNRESOLVABLE_PATH_ACTION", &unresolvable_path_action, true);
    loader.override_global("APP_ACTION_LIMIT", &app_action_limit, true);
    let files_action = policy.service_files();
    let files_action = files_action.map_or(ACTION_NONE, |(action, _)| kernel_action(*action));
    loader.override_global("SERVICE_FILES_ACTION", &files_action, true);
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
            Program::Lsm(program) => program.load(name, &btf),
            _ => bail!("{name} has an unexpected type"),
        };
        loaded.with_context(|| format!("the kernel rejected the {name} program"))?;
    }
    Ok(())
}

/// Attaches these programs, in this order.
fn attach_programs(ebpf: &mut Ebpf, hooks: &[&str]) -> Result<()> {
    for hook in hooks {
        let program = ebpf
            .program_mut(hook)
            .with_context(|| format!("no {hook} program"))?;
        let attached = match program {
            Program::BtfTracePoint(program) => program.attach().map(drop),
            Program::Lsm(program) => program.attach().map(drop),
            _ => bail!("{hook} has an unexpected type"),
        };
        attached.with_context(|| format!("cannot attach the {hook} program"))?;
    }
    Ok(())
}

/// Starts all the programs in `FILE_HOOKS`, or none. The other protections do not
/// need them, and must work without.
fn protect_files(ebpf: &mut Ebpf) -> Result<()> {
    let result = load_programs(ebpf, |name| FILE_HOOKS.contains(&name))
        .and_then(|()| attach_programs(ebpf, FILE_HOOKS));
    if result.is_err() {
        for hook in FILE_HOOKS {
            if let Some(Program::Lsm(program)) = ebpf.program_mut(hook) {
                // This fails for those that were not loaded.
                let _ = program.unload();
            }
        }
    }
    result
}

/// Tells systemd that the machine is now protected, see `sd_notify(3)`. Until
/// then, `systemctl start` waits, and it fails if the agent exits.
fn notify_systemd() -> std::io::Result<()> {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    UnixDatagram::unbound()?.send_to(b"READY=1", socket)?;
    Ok(())
}

fn wait_for_events(events: &RingBuf<MapData>, output: &mut Output) {
    let timeout = TICK.try_into().ok();
    let mut fds = [PollFd::new(events, PollFlags::IN)];
    match poll(&mut fds, timeout.as_ref()) {
        // Interrupted by a signal: the caller checks whether to stop.
        Ok(_) | Err(rustix::io::Errno::INTR) => {}
        Err(error) => {
            // Events may be late, but blocking still works, so carry on.
            output.log(format_args!("cannot wait for events: {error}"));
            std::thread::sleep(TICK);
        }
    }
}

fn forward_events(
    events: &mut RingBuf<MapData>,
    policy: &Policy,
    mounts: &mut Mounts,
    output: &mut Output,
) {
    for _ in 0..MAX_EVENTS_PER_TURN {
        let Some(item) = events.next() else {
            return;
        };
        let json = event::decode(&item).and_then(|event| {
            serde_json::to_string(&event::Record::new(&event, policy, mounts)).ok()
        });
        match json {
            Some(json) => output.event(json),
            None => {
                output.log(format_args!("ignored a malformed event"));
            }
        }
    }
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
