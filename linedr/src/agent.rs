//! Loads the eBPF program and reports what it sees until told to stop.

use std::{
    collections::HashMap,
    fs::File,
    io::Write as _,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context as _, Result, bail};
use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{InodeStorage, LpmTrie, MapData, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::Lsm,
};
use linedr_common::{RULE_PATH_LEN, RuleValue};
use rustix::event::{PollFd, PollFlags, poll};

use crate::{btf, config::Config, event, policy::Policy};

const HOOK: &str = "bprm_check_security";

const ACTIVE_LSMS: &str = "/sys/kernel/security/lsm";

/// How often housekeeping runs when there are no events.
const TICK: Duration = Duration::from_secs(2);

pub fn run(config: &Config, policy: &Policy) -> Result<()> {
    check_bpf_lsm_is_active()?;

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .context("cannot install signal handlers")?;
    }

    let mut ebpf = load(policy)?;
    let mut callers = TrustedCallers::new(&mut ebpf, &config.builtin.trusted_memfd_callers)?;
    callers.refresh();
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    let dropped: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.take_map("DROPPED_EVENTS")
            .context("no DROPPED_EVENTS map")?,
    )?;

    // Attach last, once every map is filled in.
    let program: &mut Lsm = ebpf
        .program_mut(HOOK)
        .context("no LSM program")?
        .try_into()?;
    program.attach().context("cannot attach the LSM program")?;
    log(format_args!("protection active"));

    let mut reported_drops = 0;
    while !stop.load(Ordering::Relaxed) {
        wait_for_events(&events)?;
        print_events(&mut events, policy);

        let drops = dropped.get(&0, 0).map_or(0, |cpus| cpus.iter().sum());
        if drops > reported_drops {
            log(format_args!(
                "{} events were lost, blocking is not affected",
                drops - reported_drops
            ));
            reported_drops = drops;
        }
        callers.refresh();
    }
    // Dropping `ebpf` detaches the program.
    log(format_args!("stopped, protection is no longer active"));
    Ok(())
}

fn check_bpf_lsm_is_active() -> Result<()> {
    let Ok(active) = std::fs::read_to_string(ACTIVE_LSMS) else {
        log(format_args!(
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

fn load(policy: &Policy) -> Result<Ebpf> {
    let offsets = btf::kernel_offsets()?;
    let unresolvable_path_action = policy.unresolvable_path_action();
    let mut loader = EbpfLoader::new();
    loader.override_global("UNRESOLVABLE_PATH_ACTION", &unresolvable_path_action, true);
    for (name, offset) in &offsets {
        loader.override_global(name, offset, true);
    }
    let mut ebpf = loader
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/linedr-ebpf"
        )))
        .context("cannot create the eBPF maps, is linedr running as root?")?;

    let mut rules: LpmTrie<_, [u8; RULE_PATH_LEN], RuleValue> =
        LpmTrie::try_from(ebpf.map_mut("RULES").context("no RULES map")?)?;
    for (pattern, value) in policy.kernel_rules() {
        let mut data = [0; RULE_PATH_LEN];
        data[..pattern.len()].copy_from_slice(pattern);
        rules
            .insert(&Key::new(pattern.len() as u32 * 8, data), &value, 0)
            .context("cannot store a rule")?;
    }

    let btf = Btf::from_sys_fs().context("cannot load the kernel's BTF")?;
    let program: &mut Lsm = ebpf
        .program_mut(HOOK)
        .context("no LSM program")?
        .try_into()?;
    program
        .load(HOOK, &btf)
        .context("the kernel rejected the LSM program")?;
    Ok(ebpf)
}

fn wait_for_events(events: &RingBuf<MapData>) -> Result<()> {
    let mut fds = [PollFd::new(events, PollFlags::IN)];
    match poll(&mut fds, Some(&TICK.try_into()?)) {
        // Interrupted by a signal: the caller checks whether to stop.
        Ok(_) | Err(rustix::io::Errno::INTR) => Ok(()),
        Err(error) => Err(error).context("cannot wait for events"),
    }
}

fn print_events(events: &mut RingBuf<MapData>, policy: &Policy) {
    let mut stdout = std::io::stdout().lock();
    while let Some(item) = events.next() {
        let Some(event) = event::decode(&item) else {
            log(format_args!("ignored a malformed event"));
            continue;
        };
        let record = event::Record::new(&event, policy);
        // Losing the log output must not stop the agent, since that would also
        // stop the protection.
        let result = serde_json::to_writer(&mut stdout, &record)
            .map_err(std::io::Error::from)
            .and_then(|()| writeln!(stdout));
        if let Err(error) = result {
            log(format_args!("cannot write event: {error}"));
        }
    }
}

/// Keeps the kernel's `TRUSTED_CALLERS` map in line with the files on disk,
/// which are replaced when a package is upgraded.
struct TrustedCallers<'a> {
    map: InodeStorage<MapData, u32>,
    paths: &'a [PathBuf],
    /// Marked files by device and inode. They must stay open, because the
    /// kernel drops the mark when it evicts the inode from memory.
    marked: HashMap<(u64, u64), File>,
}

impl<'a> TrustedCallers<'a> {
    fn new(ebpf: &mut Ebpf, paths: &'a [PathBuf]) -> Result<Self> {
        let map = ebpf
            .take_map("TRUSTED_CALLERS")
            .context("no TRUSTED_CALLERS map")?;
        Ok(Self {
            map: InodeStorage::try_from(map)?,
            paths,
            marked: HashMap::new(),
        })
    }

    fn refresh(&mut self) {
        let mut previous = std::mem::take(&mut self.marked);
        for (id, file) in self.paths.iter().filter_map(|path| open_trusted(path)) {
            if self.marked.contains_key(&id) {
                continue;
            }
            if let Some(file) = previous.remove(&id) {
                self.marked.insert(id, file);
            } else if let Err(error) = self.map.insert(&file, &1, 0) {
                log(format_args!("cannot trust a memfd caller: {error}"));
            } else {
                self.marked.insert(id, file);
            }
        }
        for stale in previous.values() {
            let _ = self.map.remove(stale);
        }
    }
}

/// Opens the program at `path`, if only root can modify it.
fn open_trusted(path: &Path) -> Option<((u64, u64), File)> {
    let file = File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return None;
    }
    Some(((metadata.dev(), metadata.ino()), file))
}

/// Writes a message to stderr. Unlike `eprintln!`, this does not panic when
/// stderr is closed, which would end the protection.
fn log(message: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr(), "linedr: {message}");
}
