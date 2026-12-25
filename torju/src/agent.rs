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
    Btf, Ebpf, EbpfLoader, Pod,
    maps::{LpmTrie, MapData, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::Lsm,
};
use rustix::event::{PollFd, PollFlags, poll};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use torju_common::RULE_PATH_LEN;

use crate::{
    btf, config::Config, event, marks::AllMarks, output::Output, policy::Policy, services,
};

/// Programs that stay attached. The one that forgets threads must come before
/// those that remember them, and new processes must be followed before any
/// program can be matched.
const HOOKS: &[&str] = &["task_free", "task_alloc", "bprm_check_security"];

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

    let cookie = random().context("cannot get random data")?;
    let mut ebpf = load(policy, cookie)?;
    let mut marks = AllMarks::new(&mut ebpf, cookie)?;
    marks.refresh(&mut ebpf, config, policy, &mut output)?;
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    let dropped: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.take_map("DROPPED_EVENTS")
            .context("no DROPPED_EVENTS map")?,
    )?;

    // Attach last, once every map is filled in. HOOKS is in the order needed.
    for hook in HOOKS {
        let program: &mut Lsm = ebpf
            .program_mut(hook)
            .with_context(|| format!("no {hook} program"))?
            .try_into()?;
        program
            .attach()
            .with_context(|| format!("cannot attach the {hook} program"))?;
    }
    // The programs above follow services that start from now on.
    match services::add_running(&mut ebpf, cookie, policy) {
        Ok(0) => {}
        Ok(count) => {
            output.log(format_args!("found {count} running processes of services"));
        }
        Err(error) => {
            output.log(format_args!(
                "services that are already running are not restricted: {error:#}"
            ));
        }
    }
    output.log(format_args!("protection active"));
    if let Err(error) = notify_systemd() {
        output.log(format_args!("cannot notify systemd: {error}"));
    }

    let mut reported_drops = 0;
    let mut last_refresh = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        wait_for_events(&events, &mut output);
        forward_events(&mut events, policy, &mut output);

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
            if let Err(error) = marks.refresh(&mut ebpf, config, policy, &mut output) {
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

fn check_bpf_lsm_is_active(output: &mut Output) -> Result<()> {
    let Ok(active) = std::fs::read_to_string(ACTIVE_LSMS) else {
        output.log(format_args!(
            "cannot read {ACTIVE_LSMS}, assuming that the BPF LSM is active"
        ));
        return Ok(());
    };
    let active = active.trim();
    if !active.split(',').any(|lsm| lsm == "bpf") {
        bail!(
            "the BPF LSM is not active, so nothing could be blocked.\n\
             Add this to the kernel command line and reboot: lsm={active},bpf"
        );
    }
    Ok(())
}

fn random() -> std::io::Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}

fn load(policy: &Policy, cookie: u64) -> Result<Ebpf> {
    let offsets = btf::kernel_offsets()?;
    let unresolvable_path_action = policy.unresolvable_path_action();
    let mut loader = EbpfLoader::new();
    loader.override_global("UNRESOLVABLE_PATH_ACTION", &unresolvable_path_action, true);
    loader.override_global("IDENTIFY_COOKIE", &cookie, true);
    for (name, offset) in &offsets {
        loader.override_global(name, offset, true);
    }
    let mut ebpf = loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/torju-ebpf"
        )))
        .context("cannot create the eBPF maps, is torju root and the BPF LSM active?")?;

    store(&mut ebpf, "RULES", policy.kernel_rules())?;
    store(&mut ebpf, "SERVICE_RULES", policy.service_rules())?;
    store(&mut ebpf, "SERVICES", policy.services().map(|p| (p, 1u32)))?;

    let btf = Btf::from_sys_fs().context("cannot load the kernel's BTF")?;
    for (name, program) in ebpf.programs_mut() {
        let program: &mut Lsm = program.try_into()?;
        program
            .load(name, &btf)
            .with_context(|| format!("the kernel rejected the {name} program"))?;
    }
    Ok(ebpf)
}

/// Fills in a map of path patterns.
fn store<'a, V: Pod>(
    ebpf: &mut Ebpf,
    name: &str,
    entries: impl Iterator<Item = (&'a [u8], V)>,
) -> Result<()> {
    let map = ebpf
        .map_mut(name)
        .with_context(|| format!("no {name} map"))?;
    let mut trie: LpmTrie<_, [u8; RULE_PATH_LEN], V> = LpmTrie::try_from(map)?;
    for (pattern, value) in entries {
        let mut data = [0; RULE_PATH_LEN];
        data[..pattern.len()].copy_from_slice(pattern);
        trie.insert(&Key::new(pattern.len() as u32 * 8, data), &value, 0)
            .with_context(|| format!("cannot add a pattern to {name}"))?;
    }
    Ok(())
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

fn forward_events(events: &mut RingBuf<MapData>, policy: &Policy, output: &mut Output) {
    for _ in 0..MAX_EVENTS_PER_TURN {
        let Some(item) = events.next() else {
            return;
        };
        let json = event::decode(&item)
            .and_then(|event| serde_json::to_string(&event::Record::new(&event, policy)).ok());
        match json {
            Some(json) => output.event(json),
            None => {
                output.log(format_args!("ignored a malformed event"));
            }
        }
    }
}
