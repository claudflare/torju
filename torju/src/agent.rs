//! Loads the eBPF program and reports what it sees until told to stop.

use std::{
    collections::{BTreeSet, HashSet},
    fs::File,
    io::Read as _,
    os::fd::AsFd as _,
    os::unix::net::UnixDatagram,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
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
    limiter::Limiter,
    marks::AllMarks,
    mounts::Mounts,
    output::Output,
    policy::{Finding, Policy, kernel_action},
    preemption, processes, symbols,
    tries::Trie,
    watcher::Watcher,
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

/// Only needed while services that are already running are added.
const FORK_HOOK: &str = "sched_process_fork";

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

/// Those of the above that have one more argument since Linux 7.4, and how many they have
/// without it.
const IDMAP_HOOKS: &[(&str, usize)] = &[
    ("inode_create", 3),
    ("inode_mkdir", 3),
    ("inode_mknod", 4),
    ("inode_symlink", 3),
    ("inode_link", 3),
];

/// Ends the name of the programs for these hooks that expect this argument.
const IDMAP_SUFFIX: &str = "_idmap";

pub const SKIPPED_CHECKS: &str = "this kernel can skip checks when many programs run at the \
     same time, because it is fully preemptible and older than 6.1.54. Update it, or start it \
     with preempt=voluntary if it supports that";

/// A function that only exists if the kernel leaves room at the start of its functions,
/// where BPF programs are attached. This needs `CONFIG_FUNCTION_TRACER`.
const MAKES_ROOM: &str = "ftrace_set_filter_ip";

const ACTIVE_LSMS: &str = "/sys/kernel/security/lsm";

/// How often housekeeping runs.
const TICK: Duration = Duration::from_secs(2);

/// Different problems that are reported after the start. Their text can contain names
/// that others choose.
const MAX_FINDINGS: usize = 1000;

/// Events handled before housekeeping runs again. Without a limit, a user who
/// causes a steady stream of events could keep the agent from doing it.
const MAX_EVENTS_PER_TURN: usize = 1024;

pub fn run(config: &Config, mut policy: Policy) -> Result<()> {
    let mut output = Output::new().context("cannot start the output thread")?;
    check_bpf_lsm_is_active(&mut output)?;
    for finding in policy.findings() {
        output.log(format_args!("{finding}"));
    }
    if preemption::can_skip_checks() {
        output.log(format_args!("problem: {SKIPPED_CHECKS}"));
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
    let mut ebpf = load_maps(&policy, cookie)?;
    load_programs(&mut ebpf, |name| !FILE_HOOKS.contains(&hook_of(name)))?;
    let mut rules = Trie::new(&mut ebpf, "RULES")?;
    rules.set(policy.kernel_rules().collect())?;
    let mut lists = Lists {
        rules,
        services: Trie::new(&mut ebpf, "SERVICES")?,
        service_rules: Trie::new(&mut ebpf, "SERVICE_RULES")?,
        marks: AllMarks::new(&mut ebpf, cookie)?,
        findings: policy.findings().iter().map(Finding::to_string).collect(),
    };
    // Most rules work without the marks, so carry on if some cannot be set.
    if let Err(error) = lists.refresh(&mut ebpf, config, &mut policy, &mut output) {
        let error = explain(error);
        if error.is::<CannotAttach>() {
            return Err(error);
        }
        output.log(format_args!("problem: some rules may not apply: {error:#}"));
    }
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    let dropped: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.take_map("DROPPED_EVENTS")
            .context("no DROPPED_EVENTS map")?,
    )?;

    // Attach last, once every map is filled in.
    attach_programs(&mut ebpf, HOOKS).map_err(explain)?;
    attach_programs(&mut ebpf, &[FORK_HOOK])?;
    // The programs above follow services that start from now on.
    match processes::add_running(&mut ebpf, cookie, &policy.restrictions()) {
        Ok(found) => {
            output.log(format_args!(
                "found {} running processes of services and {} of applications",
                found.services, found.apps
            ));
            if found.incomplete {
                output.log(format_args!(
                    "problem: some running processes of services may not be restricted, because \
                     new ones kept appearing"
                ));
            }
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

    let mut watcher = match Watcher::new(&config.builtin.trusted_runtimes) {
        Ok(watcher) => Some(watcher),
        Err(error) => {
            output.log(format_args!(
                "it can take two seconds until a trusted runtime that was replaced is \
                 trusted again: {error}"
            ));
            None
        }
    };
    let mut mounts = Mounts::default();
    let mut limiter = Limiter::new();
    let mut reported_drops = 0;
    let mut last_refresh = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let until_refresh = TICK.saturating_sub(last_refresh.elapsed());
        wait_for_events(&events, watcher.as_ref(), until_refresh, &mut output);
        // The new program can already be running, and must not be blocked.
        if watcher.as_mut().is_some_and(Watcher::has_changes)
            && let Err(error) = lists.marks.refresh_callers(&mut ebpf, config, &mut output)
        {
            output.log(format_args!("cannot follow trusted runtimes: {error:#}"));
        }
        forward_events(&mut events, &policy, &mut mounts, &mut limiter, &mut output);
        report_suppressed(&mut limiter, false, &policy, &mut output);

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
            if let Err(error) = lists.refresh(&mut ebpf, config, &mut policy, &mut output) {
                output.log(format_args!("cannot follow changed files: {error:#}"));
            }
            if let Some(watcher) = &mut watcher {
                watcher.follow_directories();
            }
            last_refresh = Instant::now();
            // By now, every process that a service was creating at the start exists.
            if let Some(Program::BtfTracePoint(program)) = ebpf.program_mut(FORK_HOOK) {
                // This fails if it was done before.
                let _ = program.unload();
            }
        }
    }
    // Detach the program before saying so.
    drop(ebpf);
    report_suppressed(&mut limiter, true, &policy, &mut output);
    output.log(format_args!("stopped, protection is no longer active"));
    Ok(())
}

/// What the kernel side must know about the files on this machine.
struct Lists {
    rules: Trie<RuleValue>,
    services: Trie<u32>,
    service_rules: Trie<RuleValue>,
    marks: AllMarks,
    /// Problems with the lists that are already known.
    findings: HashSet<String>,
}

impl Lists {
    /// Updates everything to match the files currently on disk.
    fn refresh(
        &mut self,
        ebpf: &mut Ebpf,
        config: &Config,
        policy: &mut Policy,
        output: &mut Output,
    ) -> Result<()> {
        let findings = policy.look_up();
        let mut restrictions = policy.restrictions();
        let findings = findings.iter().chain(&restrictions.findings);
        let findings = findings.map(Finding::to_string);
        for finding in findings.collect::<BTreeSet<_>>() {
            if self.findings.len() < MAX_FINDINGS && self.findings.insert(finding.clone()) {
                output.log(format_args!("{finding}"));
            }
        }
        let own_rules = self.rules.set(policy.kernel_rules().collect());
        let programs = std::mem::take(&mut restrictions.programs);
        let services = self.services.set(programs);
        let rules = std::mem::take(&mut restrictions.rules);
        let service_rules = self.service_rules.set(rules);
        let marks = self
            .marks
            .refresh(ebpf, config, policy, restrictions, output);
        // One that fails must not stop the others.
        own_rules.and(services).and(service_rules).and(marks)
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

/// The kernel was built in a way that no program can be attached. Only another kernel can
/// change that.
#[derive(Debug)]
pub struct CannotAttach;

impl std::fmt::Display for CannotAttach {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "this kernel was built without CONFIG_FUNCTION_TRACER, which the BPF LSM needs, so \
             nothing could be blocked.\n\
             Install another kernel and reboot. On Alpine, use linux-lts instead of linux-virt.",
        )
    }
}

impl std::error::Error for CannotAttach {}

/// Replaces the error if this kernel can never attach a program.
fn explain(error: anyhow::Error) -> anyhow::Error {
    // The kernel does not find the room it expects. This has other causes too.
    if is_busy(&error) && symbols::exists(MAKES_ROOM) == Some(false) {
        CannotAttach.into()
    } else {
        error
    }
}

fn is_busy(error: &anyhow::Error) -> bool {
    let mut causes = error.chain().filter_map(|cause| cause.downcast_ref());
    causes.any(|cause: &std::io::Error| cause.raw_os_error() == Some(libc::EBUSY))
}

fn random() -> std::io::Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}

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
fn attach_programs(ebpf: &mut Ebpf, names: &[&str]) -> Result<()> {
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

/// Starts all the programs for `FILE_HOOKS`, or none. The other protections do not
/// need them, and must work without.
fn protect_files(ebpf: &mut Ebpf) -> Result<()> {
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

/// Tells systemd that the machine is now protected, see `sd_notify(3)`. Until
/// then, `systemctl start` waits, and it fails if the agent exits.
fn notify_systemd() -> std::io::Result<()> {
    let Some(socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    UnixDatagram::unbound()?.send_to(b"READY=1", socket)?;
    Ok(())
}

fn wait_for_events(
    events: &RingBuf<MapData>,
    watcher: Option<&Watcher>,
    timeout: Duration,
    output: &mut Output,
) {
    let timeout = timeout.try_into().ok();
    let mut fds = vec![PollFd::new(events, PollFlags::IN)];
    fds.extend(watcher.map(|watcher| PollFd::from_borrowed_fd(watcher.as_fd(), PollFlags::IN)));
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
    limiter: &mut Limiter,
    output: &mut Output,
) {
    for _ in 0..MAX_EVENTS_PER_TURN {
        let Some(item) = events.next() else {
            return;
        };
        let Some(event) = event::decode(&item) else {
            output.log(format_args!("ignored a malformed event"));
            continue;
        };
        if limiter.allows(event.rule_id, event.uid)
            && let Some(json) = event::Record::new(&event, policy, mounts).to_json()
        {
            output.event(json);
        }
    }
}

/// Tells how many events the limiter has held back, when a new window starts or at the
/// `end`.
fn report_suppressed(limiter: &mut Limiter, end: bool, policy: &Policy, output: &mut Output) {
    for (source, count) in limiter.next_window(end) {
        match source {
            Some((rule, uid)) => output.log(format_args!(
                "{count} more events of the rule {} by user {uid} are not shown",
                policy.rule_name(rule)
            )),
            None => output.log(format_args!("{count} more events are not shown")),
        };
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

    #[test]
    fn a_busy_kernel_is_recognised() {
        let error = |code| {
            let error = std::io::Error::from_raw_os_error(code);
            anyhow::Error::from(error).context("cannot attach")
        };
        assert!(is_busy(&error(libc::EBUSY)));
        assert!(!is_busy(&error(libc::EPERM)));
        // Whatever the kernel is.
        assert!(!explain(error(libc::EPERM)).is::<CannotAttach>());
    }
}
