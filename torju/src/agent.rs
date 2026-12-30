//! Reports what the eBPF programs see, and reacts to changes, until told to stop.

use std::{
    fs::File,
    io::Read as _,
    os::unix::net::{UnixDatagram, UnixStream},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use aya::maps::{MapData, PerCpuArray, RingBuf};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Resource, Rlimit, getrlimit, setrlimit},
};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use torju_common::ACTION_ALERT;

use crate::{
    config::{COPY_NAME, STATE_DIRECTORY},
    event::{self, rule_name},
    guard::{Guard, Work},
    limiter::Limiter,
    loader,
    output::Output,
    preemption, units,
    watch::{Changes, Watcher},
};

/// How often to look for changes that nothing has reported.
const TICK: Duration = Duration::from_secs(60);

/// The same if inotify does not work.
const TICK_WITHOUT_WATCHER: Duration = Duration::from_secs(2);

/// How often to check whether events were held back or lost, while there are any.
const TICK_WITH_EVENTS: Duration = Duration::from_secs(2);

/// Changes can come faster than they can be handled, for example during an upgrade, or if a
/// service causes them. If they go on, this is how much longer the pause after handling them
/// is, up to a limit.
const PAUSE_FACTOR: u32 = 20;
const MAX_PAUSE: Duration = Duration::from_millis(500);

/// After this time without a change, the next one is handled without a pause after it.
const QUIET: Duration = Duration::from_secs(1);

/// How long to wait after looking for services because of lost events, before doing it again.
/// Anyone can cause so many events that some are lost all the time.
const LOSS_PAUSE: Duration = Duration::from_secs(10);

/// Events handled before housekeeping runs again. Without a limit, a user who
/// causes a steady stream of events could keep the agent from doing it.
const MAX_EVENTS_PER_TURN: usize = 1024;

pub fn run(config: &Path) -> Result<()> {
    let mut output = Output::new().context("cannot start the output thread")?;
    loader::check_bpf_lsm_is_active(&mut output)?;
    if preemption::can_skip_checks() {
        output.log(format_args!("warning: {}", loader::SKIPPED_CHECKS));
    }
    if units::has_old_control_groups() {
        output.log(format_args!("warning: {}", units::OLD_CONTROL_GROUPS));
    }

    let stop = Arc::new(AtomicBool::new(false));
    // Also ends the wait for events, even if the signal comes just before it.
    let (stopped, stopping) = UnixStream::pair()?;
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&stop))
            .context("cannot install signal handlers")?;
        signal_hook::low_level::pipe::register(signal, stopping.try_clone()?)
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
            "warning: cannot raise the limit on open files: {error}"
        ));
    }

    let cookie = random().context("cannot get random data")?;
    let copy = Path::new(STATE_DIRECTORY).join(COPY_NAME);
    let mut guard = Guard::new(cookie, config.to_owned(), copy)?;
    let ebpf = guard.ebpf();
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("no EVENTS map")?)?;
    let lost: PerCpuArray<_, u64> = PerCpuArray::try_from(
        ebpf.take_map("DROPPED_EVENTS")
            .context("no DROPPED_EVENTS map")?,
    )?;
    let mut watcher = Watcher::new(config)
        .inspect_err(|error| {
            output.log(format_args!(
                "warning: changes are noticed later than usual: {error:#}"
            ));
        })
        .ok();
    guard.start(&mut watcher, &mut output)?;
    return_memory();
    output.log(format_args!("protection active"));
    if let Err(error) = notify_systemd() {
        output.log(format_args!("cannot notify systemd: {error}"));
    }

    let mut limiter = Limiter::new();
    // How many events were lost in the kernel and in the output, as far as the log says so.
    let mut reported_losses = [0; 2];
    // The first of these when services were looked for the last time because of that, and when.
    let mut handled_losses = (0, None::<Instant>);
    let mut work = Work::default();
    // Something can have changed before it was watched.
    if let Some(watcher) = &mut watcher {
        work.changes.add(watcher.take_unwatched());
    }
    let mut last_tick = Instant::now();
    let mut not_before = Instant::now();
    let mut last_update: Option<Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        let tick = if watcher.is_some() {
            TICK
        } else {
            TICK_WITHOUT_WATCHER
        };
        let mut timeout = tick.saturating_sub(last_tick.elapsed());
        if let Some(due) = guard.clean_up(&mut output) {
            timeout = timeout.min(due);
        }
        if !limiter.is_empty() {
            timeout = timeout.min(TICK_WITH_EVENTS);
        }
        if reported_losses[0] > handled_losses.0
            && let Some(last) = handled_losses.1
        {
            timeout = timeout.min(LOSS_PAUSE.saturating_sub(last.elapsed()));
        }
        if !work.is_empty() {
            timeout = timeout.min(not_before.saturating_duration_since(Instant::now()));
        }
        let mounts = wait(&events, &watcher, &stopped, timeout, &mut output);

        forward_events(
            &mut events,
            &mut guard,
            &mut work,
            &mut limiter,
            &mut output,
        );
        report_suppressed(&mut limiter, false, &mut output);
        let in_kernel = lost.get(&0, 0).map_or(0, |cpus| cpus.iter().sum::<u64>());
        let effects = [
            "What is guarded is still blocked. A service that has just started may not be guarded \
             yet, so Torju looks for them",
            "Blocking is not affected",
        ];
        for (index, losses) in [in_kernel, output.dropped()].into_iter().enumerate() {
            let new = losses - reported_losses[index];
            // Try again later if the message cannot be written either.
            if new > 0 && output.log(format_args!("{new} events were lost. {}", effects[index])) {
                reported_losses[index] = losses;
            }
        }
        // The kernel side can have asked for this in one of them.
        if in_kernel > handled_losses.0 {
            let elapsed = handled_losses.1.map(|last| last.elapsed());
            if elapsed.is_none_or(|elapsed| elapsed >= LOSS_PAUSE) {
                handled_losses = (in_kernel, Some(Instant::now()));
                work.scan = true;
            }
        }

        if let Some(watcher) = &mut watcher {
            work.changes.add(watcher.read(mounts));
        }
        if last_tick.elapsed() >= tick {
            last_tick = Instant::now();
            work.changes.add(Changes {
                files: true,
                units: watcher.as_ref().is_some_and(Watcher::has_reloaded),
                config: true,
            });
        }
        work.changes.config |= guard.must_read_again();
        // Only the time has changed if the text is the same. It is not used either while someone is
        // still writing it.
        work.changes.config = work.changes.config && guard.has_new_file(&mut output);
        work.changes.units |= guard.must_ask_again();
        // Only administrators can cause changes of the configuration.
        if work.changes.config || !work.is_empty() && not_before <= Instant::now() {
            let start = Instant::now();
            guard.update(std::mem::take(&mut work), &mut watcher, &mut output);
            if let Some(watcher) = &mut watcher {
                work.changes.add(watcher.take_unwatched());
            }
            not_before = Instant::now();
            if last_update.is_some_and(|last| start.duration_since(last) < QUIET) {
                not_before += (start.elapsed() * PAUSE_FACTOR).min(MAX_PAUSE);
            }
            last_update = Some(not_before);
        }
    }
    // Detach the programs before saying so.
    drop(guard);
    report_suppressed(&mut limiter, true, &mut output);
    output.log(format_args!("stopped, protection is no longer active"));
    Ok(())
}

fn random() -> std::io::Result<u64> {
    let mut bytes = [0; 8];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(u64::from_ne_bytes(bytes))
}

/// Gives the memory back that was only needed to load the programs. Reading the types of
/// the kernel takes about 20 MB, which the allocator would keep.
fn return_memory() {
    // SAFETY: no preconditions.
    unsafe { libc::malloc_trim(0) };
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

/// Waits until something happens. Returns whether the mounts have changed.
fn wait(
    events: &RingBuf<MapData>,
    watcher: &Option<Watcher>,
    stopped: &UnixStream,
    timeout: Duration,
    output: &mut Output,
) -> bool {
    let timeout = timeout.try_into().ok();
    let mut fds = vec![
        PollFd::new(events, PollFlags::IN),
        PollFd::new(stopped, PollFlags::IN),
    ];
    let first = fds.len();
    fds.extend(watcher.iter().flat_map(Watcher::poll_fds));
    match poll(&mut fds, timeout.as_ref()) {
        // Interrupted by a signal: the caller checks whether to stop.
        Ok(_) | Err(rustix::io::Errno::INTR) => {}
        Err(error) => {
            // Events may be late, but blocking still works, so carry on.
            output.log(format_args!("cannot wait for events: {error}"));
            std::thread::sleep(TICK_WITHOUT_WATCHER);
        }
    }
    fds.get(first + Watcher::MOUNTS)
        .is_some_and(|fd| !fd.revents().is_empty())
}

fn forward_events(
    events: &mut RingBuf<MapData>,
    guard: &mut Guard,
    work: &mut Work,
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
        let is_shown = event::is_internal(&event)
            || if event.action == ACTION_ALERT {
                limiter.allows_report(event.rule, event.uid)
            } else {
                limiter.allows(event.rule, event.uid)
            };
        if is_shown && let Some(json) = guard.receive(&event, work, output) {
            output.event(json);
        }
    }
}

/// Tells how many events the limiter has held back, when a new window starts or at the
/// `end`.
fn report_suppressed(limiter: &mut Limiter, end: bool, output: &mut Output) {
    for (source, count) in limiter.next_window(end) {
        match source {
            Some((rule, uid)) => output.log(format_args!(
                "{count} more events of the rule {} by user {uid} are not shown",
                rule_name(rule)
            )),
            None => output.log(format_args!("{count} more events are not shown")),
        };
    }
}
