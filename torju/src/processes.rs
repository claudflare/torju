//! Finds the services that are already running.
//!
//! The kernel side follows services from the moment they are executed, so it
//! only needs help with those that started before the agent, or before the configuration
//! named them.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io, thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf,
    maps::{Array, MapData},
    programs::Lsm,
};
use rustix::{
    io::Errno,
    process::{Pid, getpgid},
    time::{ClockId, clock_gettime},
};
use torju_common::{
    InodeAddress, MARK_DEFAULT, MARK_FIRST, MODE_BASIC, MODE_LEARN, Mark, NO_SERVICE, SCAN_ADDED,
    SCAN_FAILED, SCAN_UNCHANGED, ServiceNumber, TaskScan, UNKNOWN_SERVICE,
};

use crate::{config::is_in, kernel::Kernel, numbers::Numbers, services::Lists, units};

const HOOK: &str = "task_getpgid";

/// How often to look for processes and threads that were created in the meantime. Only
/// services that keep creating them very quickly need more than a few attempts.
const MAX_ATTEMPTS: usize = 100;

/// The same for the threads of one process. If it has many, a new one that ends at once is only
/// seen now and then.
const MAX_THREAD_ATTEMPTS: usize = 2000;

/// How long that may take for all processes together. After that, each gets [`MAX_ATTEMPTS`]. A
/// service could otherwise keep the agent from guarding the others.
const MAX_THREAD_TIME: Duration = Duration::from_secs(5);

/// How often in a row there must be nothing new. The kernel leaves out a thread that is just ending,
/// although the one that it has created follows it in the list.
const COMPLETE_ATTEMPTS: usize = 6;

/// How often to look again only because a process has ended before it was read. It can have left
/// others behind that were not listed yet. On a busy machine, there is always one.
const MAX_REPEATED: usize = 30;

/// How long to wait for commands that systemd is just starting. It prepares each process
/// first, which usually takes a few milliseconds. After that, systemd is asked about them.
const MAX_LAUNCH: Duration = Duration::from_secs(1);
const LAUNCH_POLL: Duration = Duration::from_millis(5);

/// After this time, a process does not count as being started any more. A service can run
/// systemd itself, and then looks the same, but it cannot change the age of its process. It could
/// only replace it with a new one, so the same limit applies to how long a unit has any. This is
/// the time that systemd gives a service to start, unless its unit says otherwise.
pub const MAX_LAUNCH_AGE: Duration = Duration::from_secs(90);

/// The unit of times in `/proc/PID/stat`, on all architectures that Rust supports eBPF for.
const TICKS_PER_SECOND: u64 = 100;

/// The kernel's `TASK_SCAN`, in which it gets questions and gives answers.
pub type ScanMap = Array<MapData, TaskScan>;

/// A unit that the configuration names, whose processes are all guarded.
pub struct Named {
    pub unit: String,
    pub number: ServiceNumber,
    /// Path of its control group. Empty if it did not run when systemd was asked, and `None`
    /// if systemd could not say. Then the name decides, as in the kernel: it can have started
    /// since.
    pub control_group: Option<String>,
    /// Whether systemd may be starting it. False if it has seemed so for too long.
    pub can_launch: bool,
}

impl Named {
    /// Whether a process that is not in a container belongs to this unit. `path` is that of
    /// its control group, and `unit` what the path says.
    fn contains(&self, unit: Option<&str>, path: &str) -> bool {
        match self.control_group.as_deref() {
            Some(group) if !group.is_empty() => is_in(path, group),
            _ => unit == Some(&self.unit) && units::is_of_system(path),
        }
    }
}

#[derive(Default)]
pub struct Found {
    /// Processes that belong to each service, or to none.
    pub processes: BTreeMap<ServiceNumber, usize>,
    /// Processes that cannot be guarded, because there are too many threads.
    pub failed: BTreeMap<ServiceNumber, usize>,
    /// Whether some may be missing, because new ones kept appearing or because their control
    /// group cannot be read.
    pub is_incomplete: bool,
    /// Whether the kernel side did not know some of them.
    pub has_new: bool,
    /// Units of which systemd is still starting some, so that these are not guarded yet. A service
    /// can imitate this for a while, so they have to be looked at again.
    pub launching: BTreeSet<String>,
    /// Services with a process that is guarded although systemd may still be starting a command
    /// with it, because this has taken too long.
    pub slow: BTreeSet<ServiceNumber>,
}

/// Lets the kernel side guard the running web servers, PHP and named units, with everything
/// they started. `waits` is whether to wait for commands that systemd is just starting.
pub fn add_running(
    kernel: &mut Kernel,
    map: &mut ScanMap,
    lists: &Lists,
    named: &[Named],
    numbers: &mut Numbers,
    waits: bool,
) -> Result<Found> {
    let open = |paths: &BTreeSet<String>| -> Vec<File> {
        let files = paths.iter().map(File::open);
        files.filter_map(Result::ok).collect()
    };
    let files = open(&lists.web);
    let mut scanner = Scanner::attach(kernel, map, &files)?;
    // If systemd cannot say what a unit starts, `sshd` in it shows that it is not to be
    // guarded.
    let exempt = if named.iter().any(|named| named.control_group.is_none()) {
        scanner.units_with(&open(&lists.exempt))?
    } else {
        BTreeSet::new()
    };
    let named: Vec<&Named> = named
        .iter()
        .filter(|named| named.control_group.is_some() || !exempt.contains(&named.unit))
        .collect();
    let mut search = Search {
        lists,
        named: &named,
        numbers,
        processes: HashMap::new(),
        launching: Vec::new(),
        launches: None,
        has_missed: false,
        has_unknown: false,
        slow: BTreeSet::new(),
    };
    let found = search.add_all(&mut scanner, waits);
    scanner.detach()?;
    found
}

/// Finds the first process of each PID namespace that systemd has made for a unit with
/// `PrivatePIDs=yes`, and tells the kernel side. It takes all others for containers.
///
/// This must come before [`add_running`].
pub fn add_private_namespaces(kernel: &mut Kernel, map: &mut ScanMap) -> Result<()> {
    // The unit that each one is in, if PID 1 has started it. In a container, the parent is
    // another process, or the unit does not have this setting.
    let mut candidates: Vec<(i32, String)> = Vec::new();
    for pid in processes()? {
        let Ok(status) = read(format!("/proc/{pid}/status")) else {
            continue;
        };
        if is_first_of_namespace(&status)
            && let Ok(cgroup) = read(format!("/proc/{pid}/cgroup"))
            && let (Some(unit), _) = units::of_process(&cgroup)
        {
            candidates.push((pid, unit.to_owned()));
        }
    }
    if candidates.is_empty() {
        return Ok(());
    }
    let names: BTreeSet<&str> = candidates.iter().map(|(_, unit)| unit.as_str()).collect();
    let answer = units::ask(names)?;
    let mut scanner = Scanner::attach(kernel, map, &[])?;
    let first = Mark {
        service: NO_SERVICE,
        state: MARK_FIRST,
    };
    let mut result = Ok(());
    for (pid, unit) in candidates {
        let is_of_unit = answer.get(&unit).is_some_and(|unit| {
            // The unit file can have changed since the unit was started.
            let is_main = || unit.main_pid == Some(pid);
            unit.has_private_pids
                .is_some_and(|private| private || is_main())
        });
        if is_of_unit && result.is_ok() {
            result = scanner.add_threads(pid, first).map(drop);
        }
    }
    scanner.detach()?;
    result
}

/// Whether a process is the first one in a PID namespace directly below that of the host,
/// and a child of PID 1, according to its `/proc/PID/status`.
fn is_first_of_namespace(status: &str) -> bool {
    let field = |name: &str| {
        let line = status.lines().find_map(|line| line.strip_prefix(name));
        line.unwrap_or_default().split_whitespace()
    };
    field("NSpid:").skip(1).eq(["1"]) && field("PPid:").eq(["1"])
}

/// A file in `/proc`. A process can choose its name and that of its control group, and neither has to
/// be valid UTF-8.
fn read(path: String) -> io::Result<String> {
    Ok(String::from_utf8_lossy(&fs::read(path)?).into_owned())
}

/// Whether an error of a file in `/proc/PID` means that the process has ended.
fn has_ended(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

fn processes() -> Result<Vec<i32>> {
    let entries = fs::read_dir("/proc").context("cannot list processes")?;
    let names = entries.flatten().map(|entry| entry.file_name());
    Ok(names
        .filter_map(|name| name.to_str()?.parse().ok())
        .collect())
}

/// Asks the kernel side about threads, and to add marks to them.
struct Scanner<'a> {
    kernel: &'a mut Kernel,
    map: &'a mut ScanMap,
    link: aya::programs::lsm::LsmLinkId,
    /// How long it took to follow the threads of all processes so far.
    thread_time: Duration,
    /// The running web servers and PHP on this machine.
    executables: Vec<InodeAddress>,
}

impl<'a> Scanner<'a> {
    /// `files` must stay open, so that the addresses stay valid.
    fn attach(kernel: &'a mut Kernel, map: &'a mut ScanMap, files: &[File]) -> Result<Self> {
        // This also tells the kernel side which thread is the agent.
        kernel.inode(&File::open("/proc/self/stat")?)?;
        let executables = files.iter().map(|file| kernel.inode(file));
        let executables = executables.collect::<Result<_>>()?;
        let link = program(&mut kernel.ebpf)?
            .attach()
            .context("cannot attach the program that adds processes")?;
        Ok(Self {
            kernel,
            map,
            link,
            thread_time: Duration::ZERO,
            executables,
        })
    }

    fn detach(self) -> Result<()> {
        program(&mut self.kernel.ebpf)?.detach(self.link)?;
        Ok(())
    }

    /// The units in which one of these programs runs. `/proc/PID/exe` would need the
    /// permission to debug other processes.
    fn units_with(&mut self, programs: &[File]) -> Result<BTreeSet<String>> {
        let programs = programs.iter().map(|file| self.kernel.inode(file));
        let programs: BTreeSet<InodeAddress> = programs.collect::<Result<_>>()?;
        let mut units = BTreeSet::new();
        for pid in processes()? {
            if programs.contains(&self.scan(pid, Mark::default())?.executable) {
                let cgroup = read(format!("/proc/{pid}/cgroup"));
                units.extend(
                    units::of_process(&cgroup.unwrap_or_default())
                        .0
                        .map(str::to_owned),
                );
            }
        }
        Ok(units)
    }

    /// Returns whether any thread of the process did not have this mark before.
    fn add_threads(&mut self, pid: i32, mark: Mark) -> Result<Added> {
        let start = Instant::now();
        let added = self.follow_threads(pid, mark, start);
        self.thread_time += start.elapsed();
        added
    }

    fn follow_threads(&mut self, pid: i32, mark: Mark, start: Instant) -> Result<Added> {
        let mut any = Added::Nothing;
        let mut seen = HashSet::new();
        let mut without_new = 0;
        // A thread that is not guarded yet can create others too.
        for attempt in 1.. {
            let threads = match fs::read_dir(format!("/proc/{pid}/task")) {
                Ok(threads) => threads,
                Err(error) if has_ended(&error) => break,
                Err(error) => return Err(error).context("cannot list threads"),
            };
            let threads = threads.flatten().map(|thread| thread.file_name());
            let threads: Vec<i32> = threads.filter_map(|id| id.to_str()?.parse().ok()).collect();
            let mut is_complete = true;
            // Usually, only new ones have no mark. But an ID that was seen can belong to another
            // thread by now: one that calls `execve` takes over that of the first thread. So
            // before this ends, it asks about all of them.
            for is_seen in [false, true] {
                if !is_complete {
                    break;
                }
                // The last ones are the newest. They may only exist for a moment.
                let threads = threads.iter().rev();
                for &thread in threads.filter(|id| seen.contains(*id) == is_seen) {
                    match self.scan_living(thread, mark)?.map(|scan| scan.outcome) {
                        Some(SCAN_FAILED) => return Ok(Added::Failed),
                        Some(SCAN_ADDED) => {
                            any = Added::Some;
                            is_complete = false;
                        }
                        Some(_) => {}
                        // It can have created another one that was not listed yet.
                        None => {
                            if any == Added::Nothing {
                                any = Added::Unknown;
                            }
                            is_complete = false;
                        }
                    }
                }
            }
            if is_complete {
                without_new += 1;
                if without_new == COMPLETE_ATTEMPTS {
                    break;
                }
            } else {
                without_new = 0;
            }
            let has_time = self.thread_time + start.elapsed() < MAX_THREAD_TIME;
            if attempt >= MAX_THREAD_ATTEMPTS || attempt >= MAX_ATTEMPTS && !has_time {
                return Ok(Added::Incomplete);
            }
            // The IDs of the others can be used again.
            seen = threads.into_iter().collect();
        }
        Ok(any)
    }

    /// Asks about a thread, and adds `wanted` to its mark. If it has ended, nothing is known.
    fn scan(&mut self, thread: i32, wanted: Mark) -> Result<TaskScan> {
        Ok(self.scan_living(thread, wanted)?.unwrap_or_default())
    }

    /// The same, but `None` if the thread has ended.
    fn scan_living(&mut self, thread: i32, wanted: Mark) -> Result<Option<TaskScan>> {
        let request = TaskScan {
            wanted,
            outcome: SCAN_UNCHANGED,
            ..TaskScan::default()
        };
        self.map.set(0, &request, 0)?;
        // The call itself is the message to the kernel side.
        match Pid::from_raw(thread).map(|id| getpgid(Some(id))) {
            None | Some(Err(Errno::SRCH)) => Ok(None),
            Some(Ok(_)) => Ok(Some(self.map.get(&0, 0)?)),
            // Another security module has refused it, so the kernel side was not asked.
            Some(Err(_)) => Ok(Some(TaskScan {
                outcome: SCAN_FAILED,
                ..TaskScan::default()
            })),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Added {
    Nothing,
    /// A thread has ended before it was asked. What it has started may have no mark.
    Unknown,
    Some,
    /// The same, but there may be more threads.
    Incomplete,
    Failed,
}

fn program(ebpf: &mut Ebpf) -> Result<&mut Lsm> {
    Ok(ebpf
        .program_mut(HOOK)
        .context("no task_getpgid program")?
        .try_into()?)
}

struct Search<'a> {
    lists: &'a Lists,
    named: &'a [&'a Named],
    numbers: &'a mut Numbers,
    /// The processes seen so far, by ID.
    processes: HashMap<i32, Process>,
    /// Those that seemed to be about to start the command of a named unit in the last pass.
    launching: Vec<Launch>,
    /// The ones that really are, once systemd was asked.
    launches: Option<Launches>,
    /// Whether a process had ended in the last pass before it was read.
    has_missed: bool,
    /// Whether nothing shows to which unit some process belongs.
    has_unknown: bool,
    /// See [`Found::slow`].
    slow: BTreeSet<ServiceNumber>,
}

struct Launch {
    pid: i32,
    parent: i32,
    unit: String,
}

struct Launches {
    /// The others among those that systemd was asked about.
    imitations: BTreeSet<i32>,
}

struct Process {
    parent: i32,
    /// What the process should have. The state is zero if it is not guarded.
    mark: Mark,
    /// The last time it was listed.
    pass: usize,
}

impl Search<'_> {
    fn add_all(&mut self, scanner: &mut Scanner, waits: bool) -> Result<Found> {
        ensure!(
            fs::read("/proc/1/stat").is_ok(),
            "/proc hides the processes of others, probably because of hidepid="
        );
        // Children of a process that was added are followed. Those that were created
        // between listing and adding their parent are not, so look again until there
        // are none.
        let mut outcomes = HashMap::new();
        let mut is_incomplete = false;
        let start = Instant::now();
        let mut attempts = 0;
        let mut repeated = 0;
        for pass in 0.. {
            self.launching.clear();
            self.has_missed = false;
            if self.add_new(pass, scanner, &mut outcomes)? {
                attempts += 1;
                if attempts == MAX_ATTEMPTS {
                    is_incomplete = true;
                    break;
                }
            } else if self.has_missed && repeated < MAX_REPEATED {
                repeated += 1;
            } else if self.launching.is_empty() || self.launches.is_some() {
                break;
            } else if waits && start.elapsed() < MAX_LAUNCH {
                thread::sleep(LAUNCH_POLL);
            } else {
                // Only once for all of them, however many a service has left behind.
                self.launches = Some(ask_about(&self.launching));
            }
        }
        let any = |wanted| outcomes.values().any(|(_, outcome)| *outcome == wanted);
        let mut found = Found {
            is_incomplete: is_incomplete || self.has_unknown || any(Added::Incomplete),
            has_new: any(Added::Some),
            launching: self.launching.drain(..).map(|launch| launch.unit).collect(),
            slow: std::mem::take(&mut self.slow),
            ..Found::default()
        };
        for (service, outcome) in outcomes.into_values() {
            let counts = if outcome == Added::Failed {
                &mut found.failed
            } else {
                &mut found.processes
            };
            *counts.entry(service).or_default() += 1;
        }
        Ok(found)
    }

    /// Adds the processes that were not seen before and are a service or descend from
    /// one. Returns whether there were any that the kernel side did not know.
    ///
    /// This has to be faster than new ones appear. So each is added as soon as it is
    /// read, and only once: programs that are executed from now on are followed.
    fn add_new(
        &mut self,
        pass: usize,
        scanner: &mut Scanner,
        outcomes: &mut HashMap<i32, (ServiceNumber, Added)>,
    ) -> Result<bool> {
        let mut any_added = false;
        let mut add = |pid, mark: Mark, scanner: &mut Scanner| -> Result<()> {
            let outcome = scanner.add_threads(pid, mark)?;
            // If it has ended before it got the mark, what it started has none either.
            let is_gone =
                outcome == Added::Nothing && fs::read(format!("/proc/{pid}/cgroup")).is_err();
            any_added |= !matches!(outcome, Added::Nothing | Added::Failed) || is_gone;
            outcomes.insert(pid, (mark.service, outcome));
            Ok(())
        };
        let mut new = Vec::new();
        let mut pids = processes()?;
        if pass > 0 {
            // The newest ones are usually the last, and may only exist for a moment.
            pids.reverse();
        }
        for pid in pids {
            if let Some(process) = self.processes.get_mut(&pid) {
                process.pass = pass;
                continue;
            }
            let Ok(stat) = fs::read(format!("/proc/{pid}/stat")) else {
                self.has_missed = true;
                continue;
            };
            let Some(stat) = parse_stat(&stat, uptime()) else {
                continue;
            };
            let parent = stat.parent;
            let Some(own) = self.mark_for(pid, stat, scanner)? else {
                continue;
            };
            // In the first pass, parents are usually listed first. The rest follows below.
            let inherited = self.processes.get(&parent).map(|parent| parent.mark);
            let mark = stricter(own, inherited.unwrap_or_default());
            let process = Process { parent, mark, pass };
            self.processes.insert(pid, process);
            if mark.state != 0 {
                add(pid, mark, scanner)?;
            }
            new.push(pid);
        }
        // The IDs of the others can be used again.
        self.processes.retain(|_, process| process.pass == pass);

        for pid in new {
            let inherited = self.mark_of_ancestors(pid);
            if let Some(process) = self.processes.get_mut(&pid) {
                let mark = stricter(process.mark, inherited);
                if mark != process.mark {
                    process.mark = mark;
                    add(pid, mark, scanner)?;
                }
            }
        }
        Ok(any_added)
    }

    /// The mark that a process needs because of what it is itself. `None` if systemd is about
    /// to start a command of a named unit with it: that is always allowed, and the kernel side
    /// guards the process from then on. With a mark, it would check the command.
    fn mark_for(
        &mut self,
        pid: i32,
        Stat { comm, parent, age }: Stat,
        scanner: &mut Scanner,
    ) -> Result<Option<Mark>> {
        // Everything descends from PID 1, so its name is not enough.
        if pid == 1 {
            return Ok(Some(Mark::default()));
        }
        let scan = scanner.scan(pid, Mark::default())?;
        // If it has ended, its name can still say what it was.
        let cgroup = read(format!("/proc/{pid}/cgroup")).unwrap_or_else(|error| {
            self.has_missed = true;
            // The kernel does not show a path of more than 4096 bytes.
            self.has_unknown |= error.kind() == io::ErrorKind::InvalidFilename;
            String::new()
        });
        let (unit, path) = units::of_process(&cgroup);
        let is_contained = scan.is_contained != 0;
        let named = self.named.iter().find(|named| {
            // systemd knows better than the name what belongs to the group of a unit.
            let is_known = named.control_group.as_ref().is_some_and(|g| !g.is_empty());
            (is_known || !is_contained) && named.contains(unit, path)
        });
        // The other bits only say that the process is the first one of a namespace, or that it
        // is starting a program.
        let is_guarded = scan.previous.state & MARK_DEFAULT != 0;
        if let Some(named) = named
            && scan.is_launching != 0
            && !is_guarded
            // With `PrivatePIDs=yes`, the parent is also about to start it.
            && !self.processes.get(&parent).is_some_and(|parent| parent.mark.state != 0)
            && !self.is_imitation(pid)
        {
            if named.can_launch && age < MAX_LAUNCH_AGE {
                self.launching.push(Launch {
                    pid,
                    parent,
                    unit: named.unit.clone(),
                });
                return Ok(None);
            }
            self.slow.insert(named.number);
        }
        // A process can change its name, and a file can be replaced by an
        // upgrade. So check both.
        let is_web = !is_contained
            && (scanner.executables.contains(&scan.executable) || self.lists.is_web_name(comm));
        Ok(Some(match (is_web, named) {
            (false, None) => Mark::default(),
            (false, Some(named)) => Mark {
                service: named.number,
                state: MODE_LEARN,
            },
            (true, Some(named)) => Mark {
                service: named.number,
                state: MODE_BASIC,
            },
            (true, None) => {
                // Without a number, the process is guarded nevertheless.
                let number = unit.map(|unit| self.numbers.get(unit).unwrap_or(UNKNOWN_SERVICE));
                Mark {
                    service: number.unwrap_or(NO_SERVICE),
                    state: MODE_BASIC,
                }
            }
        }))
    }

    fn is_imitation(&self, pid: i32) -> bool {
        let launches = self.launches.as_ref();
        launches.is_some_and(|launches| launches.imitations.contains(&pid))
    }

    /// The mark that the ancestors of a process lead to.
    fn mark_of_ancestors(&self, pid: i32) -> Mark {
        let mut mark = Mark::default();
        let mut current = pid;
        // Bounded, in case processes changed while they were listed.
        for _ in 0..self.processes.len() {
            let Some(process) = self.processes.get(&current) else {
                break;
            };
            mark = stricter(mark, process.mark);
            current = process.parent;
        }
        mark
    }
}

/// Asks systemd which of these processes it has started itself. This can take it seconds, for
/// example with `Type=idle` or if PAM has to ask another machine.
fn ask_about(launching: &[Launch]) -> Launches {
    let names: BTreeSet<&str> = launching
        .iter()
        .map(|launch| launch.unit.as_str())
        .collect();
    let Ok(answer) = units::ask(names) else {
        // Then nothing shows that it is not so, and what systemd starts must always run. The
        // age of the processes still limits this.
        return Launches {
            imitations: BTreeSet::new(),
        };
    };
    let is_imitation = |launch: &&Launch| {
        let mut started = answer
            .get(&launch.unit)
            .into_iter()
            .flat_map(|unit| [unit.main_pid, unit.control_pid])
            .flatten();
        // With `PrivatePIDs=yes`, systemd starts a process that creates the one for the command,
        // and knows either of them.
        !started.any(|started| {
            [launch.pid, launch.parent].contains(&started) || parent_of(started) == Some(launch.pid)
        })
    };
    let imitations = launching.iter().filter(is_imitation);
    Launches {
        imitations: imitations.map(|launch| launch.pid).collect(),
    }
}

fn parent_of(pid: i32) -> Option<i32> {
    let stat = fs::read(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&stat, Duration::ZERO).map(|stat| stat.parent)
}

/// The time since the system was started.
fn uptime() -> Duration {
    let time = clock_gettime(ClockId::Boottime);
    Duration::from_secs(time.tv_sec.try_into().unwrap_or(0))
}

/// The mark of a process with this one, whose parent has the other one. As in the kernel, a
/// guarded process keeps its service, and its default only becomes stricter.
fn stricter(own: Mark, inherited: Mark) -> Mark {
    let service = if own.state & MARK_DEFAULT != 0 {
        own.service
    } else {
        inherited.service
    };
    Mark {
        service,
        state: own.state.max(inherited.state),
    }
}

/// What `/proc/PID/stat` says about a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stat<'a> {
    comm: &'a [u8],
    parent: i32,
    /// The time since it was created. Another program does not change this.
    age: Duration,
}

/// Reads `PID (NAME) STATE PARENT ...`. The name can contain spaces and parentheses.
fn parse_stat(stat: &[u8], uptime: Duration) -> Option<Stat<'_>> {
    let start = stat.iter().position(|&b| b == b'(')? + 1;
    let end = stat.iter().rposition(|&b| b == b')')?;
    let comm = stat.get(start..end)?;
    let rest = std::str::from_utf8(stat.get(end + 1..)?).ok()?;
    let mut fields = rest.split_whitespace();
    let parent = fields.nth(1)?.parse().ok()?;
    // The parent is field 4, and the time when it was created is field 22.
    let created: u64 = fields.nth(17)?.parse().ok()?;
    let created = Duration::from_secs(created / TICKS_PER_SECOND);
    Some(Stat {
        comm,
        parent,
        age: uptime.saturating_sub(created),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_with_a_misleading_name() {
        let fields = "42 42 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 1050 0 0";
        let stat = format!("42 (a) S 1 (b) R 7 {fields}");
        let expected = Stat {
            comm: b"a) S 1 (b",
            parent: 7,
            age: Duration::from_secs(20),
        };
        let uptime = Duration::from_secs(30);
        assert_eq!(parse_stat(stat.as_bytes(), uptime), Some(expected));
        assert_eq!(parse_stat(b"42 (nginx", uptime), None);
        assert_eq!(parse_stat(b")(", uptime), None);
    }

    #[test]
    fn the_age_of_a_process() {
        let stat = fs::read("/proc/self/stat").unwrap();
        let age = parse_stat(&stat, uptime()).unwrap().age;
        assert!(age < Duration::from_secs(60), "{age:?}");
        let stat = fs::read("/proc/1/stat").unwrap();
        assert!(parse_stat(&stat, uptime()).unwrap().age >= age);
    }

    #[test]
    fn a_name_can_be_anything() {
        let path = std::env::temp_dir().join(format!("torju-read-{}", std::process::id()));
        fs::write(&path, b"Name:\t\xff\nPPid:\t1\nNSpid:\t812\t1\n").unwrap();
        let status = read(path.to_str().unwrap().to_owned()).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(is_first_of_namespace(&status));
    }

    #[test]
    fn the_first_process_of_a_namespace_is_recognised() {
        let status = |parent, ids| format!("Name:\tx\nPPid:\t{parent}\nNSpid:\t{ids}\n");
        assert!(is_first_of_namespace(&status(1, "812\t1")));
        assert!(!is_first_of_namespace(&status(7, "812\t1")));
        assert!(!is_first_of_namespace(&status(1, "812")));
        assert!(!is_first_of_namespace(&status(1, "812\t2")));
        assert!(!is_first_of_namespace(&status(1, "812\t9\t1")));
        assert!(!is_first_of_namespace(""));
    }

    #[test]
    fn a_guarded_process_keeps_its_service() {
        let mark = |service, state| Mark { service, state };
        let none = Mark::default();
        assert_eq!(stricter(none, mark(3, MODE_BASIC)), mark(3, MODE_BASIC));
        assert_eq!(stricter(mark(2, MODE_LEARN), none), mark(2, MODE_LEARN));
        assert_eq!(
            stricter(mark(2, MODE_LEARN), mark(3, MODE_BASIC)),
            mark(2, MODE_BASIC)
        );
        assert_eq!(stricter(none, none), none);
    }
}
