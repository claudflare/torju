//! Keeps the kernel side in line with the configuration, with systemd, and with the files
//! on this machine.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use aya::{Ebpf, maps::Array, programs::tp_btf::BtfTracePointLinkId};
use torju_common::{
    ACTION_BLOCK, EVENT_EXEC, Event, FILE_NAME_LEN, MODE_NONE, MODE_OFF, NO_DEVICE, NO_SERVICE,
    RULE_PATH_LEN, RULE_WORLD_WRITABLE_DIRS, ServiceNumber, UNKNOWN_SERVICE,
};

use crate::{
    allow::Place,
    config::Config,
    event::{self, Record},
    files::{FilePolicy, Places},
    kernel::Kernel,
    loader,
    marks::AllMarks,
    mounts::Mounts,
    numbers::Numbers,
    output::Output,
    policy::{Policies, Rules},
    processes::{self, Found, Named, ScanMap},
    review::{self, Machine, Review},
    services::{Lists, writable_places},
    state::{self, Source, Text, Units},
    tries::Trie,
    units::{self, short_name},
    watch::{Changes, Watcher},
};

/// The user who can be trusted with everything.
pub const ROOT: u32 = 0;

/// The programs that systemd uses to start others, since version 255.
const EXECUTORS: &[&str] = &[
    "/usr/lib/systemd/systemd-executor",
    "/lib/systemd/systemd-executor",
];

/// How often to look everything up again at once while new directories keep appearing.
const MAX_LOOKUPS: usize = 10;

/// How long to wait before asking systemd again after it did not answer.
const ASK_AGAIN: Duration = Duration::from_secs(10);

/// How long to wait before looking again at processes that systemd seemed to be starting.
const SCAN_AGAIN: Duration = Duration::from_secs(1);

/// After how many times without any to stop that.
const LAUNCH_FORGOTTEN: u32 = 5;

/// By then, every process that a service was creating before [`loader::attach_fork`]
/// exists.
const FORKS_FOLLOWED: Duration = Duration::from_secs(2);

/// Different warnings that are written to the log. Their text can contain names that others
/// choose.
const MAX_REPORTED: usize = 1000;

/// How long to wait before trying again to find what is already running.
const SEARCH_AGAIN: Duration = Duration::from_secs(10);

/// After this time, the log says that someone is still writing it.
const MAX_WRITING: Duration = Duration::from_secs(60);

// The kinds of problems that only the agent can find.

/// Of services that the configuration does not name.
const PROBLEMS_UNNAMED: usize = 0;
/// Of processes that were running already.
const PROBLEMS_RUNNING: usize = 1;
/// Of programs that are allowed, but cannot be protected.
const PROBLEMS_PROGRAMS: usize = 2;
/// Of the kernel.
const PROBLEMS_KERNEL: usize = 3;

/// What has to be done.
#[derive(Default)]
pub struct Work {
    pub changes: Changes,
    /// Units that the kernel side has reported.
    pub units: BTreeSet<String>,
    /// The kernel side could not follow a service.
    pub scan: bool,
}

impl Work {
    pub fn is_empty(&self) -> bool {
        self.changes == Changes::default() && self.units.is_empty() && !self.scan
    }
}

/// What decides which running processes have to be guarded.
#[derive(Debug, Default)]
struct Scope {
    /// Services that are guarded as a whole.
    guarded: BTreeSet<String>,
    /// Services in which not even a web server is guarded.
    off: BTreeSet<String>,
    /// The web servers and PHP on this machine.
    web: BTreeSet<String>,
}

impl Scope {
    /// Whether this includes something that was not in `before`.
    fn exceeds(&self, before: &Self) -> bool {
        !(self.guarded.is_subset(&before.guarded)
            && before.off.is_subset(&self.off)
            && self.web.is_subset(&before.web))
    }
}

pub struct Guard {
    kernel: Kernel,
    scan: ScanMap,
    /// The program that follows new processes during a scan, and since when.
    forks: Option<(Instant, BtfTracePointLinkId)>,
    rules: Trie<RULE_PATH_LEN>,
    services: Trie<RULE_PATH_LEN>,
    names: Trie<FILE_NAME_LEN>,
    service_rules: Trie<RULE_PATH_LEN>,
    marks: AllMarks,
    policies: Policies,
    numbers: Numbers,
    mounts: Mounts,
    files: FilePolicy,
    lists: Lists,
    config_path: PathBuf,
    copy_path: PathBuf,
    /// What the file contained when it was read the last time, or why that failed.
    text: Text,
    /// Since when someone has been writing it, and when to try again to read it.
    writing: Option<(Instant, Instant)>,
    /// Whether it was valid, but could not be used.
    has_failed: bool,
    /// The configuration in use.
    config: Config,
    /// Where it comes from.
    source: Source,
    /// What systemd says about the services, by their real name.
    units: Units,
    /// The names of all services, if they were needed since systemd was asked.
    existing: Option<Vec<String>>,
    /// When to ask systemd again about everything, if it did not answer. Only a full answer clears
    /// this, because the one to a later question can leave out what is still missing.
    ask_again: Option<Instant>,
    /// When to look again at processes that systemd seemed to be starting.
    scan_again: Option<Instant>,
    /// When to look again for processes that are running, if that has failed.
    retry_scan: Option<Instant>,
    /// Their units, with the first time that each had any, and how many scans in a row have found
    /// none since.
    launching: BTreeMap<String, (Instant, u32)>,
    /// Services of which systemd took too long to start a command, see [`Found::slow`].
    ///
    /// [`Found::slow`]: processes::Found::slow
    slow: BTreeSet<ServiceNumber>,
    /// Whether running processes may be missing, because systemd did not answer.
    is_incomplete: bool,
    /// The rules in use.
    applied: BTreeMap<String, Rules>,
    /// What these rules meant for running processes when that was looked at the last time.
    scope: Scope,
    /// Directories to watch, except for those of the lists and the marks.
    directories: BTreeSet<PathBuf>,
    /// Warnings in the log. What is no problem any more is reported again if it comes back.
    reported: HashSet<String>,
    /// Those from before, while everything is checked again.
    known: HashSet<String>,
    /// `PROBLEMS_*`, for `torju check`.
    problems: [Vec<String>; 4],
    /// Whether these files have to be written. A disk can be slow, so running processes are
    /// guarded first.
    unwritten_copy: bool,
    unwritten_problems: bool,
    /// What was blocked and explained.
    explained: HashSet<String>,
}

impl Guard {
    /// Loads everything that does not depend on the configuration. Nothing is attached yet.
    pub fn new(cookie: u64, config_path: PathBuf, copy_path: PathBuf) -> Result<Self> {
        let mut ebpf = loader::load_maps(cookie)?;
        loader::load_usual_programs(&mut ebpf)?;
        let scan = ebpf.take_map("TASK_SCAN").context("no TASK_SCAN map")?;
        Ok(Self {
            scan: Array::try_from(scan)?,
            forks: None,
            rules: Trie::new(&mut ebpf, "RULES")?,
            services: Trie::new(&mut ebpf, "SERVICES")?,
            names: Trie::new(&mut ebpf, "NAMES")?,
            service_rules: Trie::new(&mut ebpf, "SERVICE_RULES")?,
            marks: AllMarks::new(&mut ebpf)?,
            policies: Policies::new(&mut ebpf)?,
            numbers: Numbers::new(&mut ebpf)?,
            mounts: Mounts::default(),
            files: FilePolicy::new(ROOT),
            lists: Lists::default(),
            config_path,
            copy_path,
            text: Ok(String::new()),
            writing: None,
            has_failed: false,
            config: Config::default(),
            source: Source::Defaults,
            units: Units::new(),
            existing: None,
            ask_again: None,
            scan_again: None,
            retry_scan: None,
            launching: BTreeMap::new(),
            slow: BTreeSet::new(),
            is_incomplete: false,
            applied: BTreeMap::new(),
            scope: Scope::default(),
            directories: BTreeSet::new(),
            reported: HashSet::new(),
            known: HashSet::new(),
            problems: Default::default(),
            unwritten_copy: false,
            unwritten_problems: false,
            explained: HashSet::new(),
            kernel: Kernel::new(ebpf, cookie),
        })
    }

    /// The maps that belong to the caller.
    pub fn ebpf(&mut self) -> &mut Ebpf {
        &mut self.kernel.ebpf
    }

    /// Starts guarding. The rules are complete before the kernel side uses them.
    pub fn start(&mut self, watcher: &mut Option<Watcher>, output: &mut Output) -> Result<()> {
        self.look_up(output);
        self.text = self.read_file(output);
        let file = state::parse(&self.config_path, &self.text);
        let copy = state::read_copy(&self.copy_path);
        let copied = copy.as_ref().ok().and_then(Option::as_ref);
        let units = self.ask_all(state::names(file.as_ref().ok(), copied), watcher, output);
        let decision = state::decide(file, copy, units.as_ref());
        for warning in decision.warnings {
            self.warn(output, warning);
        }
        self.config = decision.config;
        self.source = decision.source;
        if let Err(error) = self.apply(output) {
            self.has_failed = true;
            self.warn(output, format!("some rules may not apply: {error:#}"));
        }
        if self.watch(watcher) {
            watcher.iter_mut().for_each(Watcher::set_unwatched);
        }

        loader::attach_programs(&mut self.kernel.ebpf, loader::HOOKS)?;
        self.scope = self.current_scope();
        self.add_private_namespaces(output);
        self.add_running(output);
        // The kernel takes a moment to verify these programs, so do this after the above.
        if let Err(error) = loader::protect_files(&mut self.kernel.ebpf) {
            let text = format!(
                "service-files does not work on this kernel. So services can change all files that \
                 their user can, also programs that they may start, and mount filesystems: {error:#}"
            );
            self.warn(output, text.clone());
            self.set_problems(PROBLEMS_KERNEL, vec![text]);
        }
        // Another file can be left over from the last time.
        self.unwritten_problems = true;
        self.unwritten_copy = true;
        self.write_files(output);
        Ok(())
    }

    /// Does what is due.
    pub fn update(&mut self, work: Work, watcher: &mut Option<Watcher>, output: &mut Output) {
        self.update_kernel(work, watcher, output);
        self.write_files(output);
    }

    fn update_kernel(&mut self, work: Work, watcher: &mut Option<Watcher>, output: &mut Output) {
        if work.changes.config || work.changes.units {
            // systemd can read the unit files again while someone writes this file.
            let text = self.read_file(output);
            if text != Err(state::INCOMPLETE) {
                self.text = text;
            }
            self.reload(watcher, output);
        } else {
            if work.changes.files {
                self.look_up(output);
            }
            let new = work.units.iter();
            let new: BTreeSet<String> = new.cloned().collect();
            if !new.is_empty()
                && let Some(units) = self.ask(&new, output)
            {
                self.units.extend(by_real_name(units));
            }
            self.apply_or_warn(output);
        }
        let mut attempts = 0;
        while self.watch(watcher) {
            // Something can have changed before the new directories were watched.
            attempts += 1;
            if attempts == MAX_LOOKUPS {
                watcher.iter_mut().for_each(Watcher::set_unwatched);
                break;
            }
            self.look_up(output);
            self.apply_or_warn(output);
        }
        let scope = self.current_scope();
        // A web server can start before the agent has seen that it was installed.
        let has_more = scope.exceeds(&self.scope);
        self.scope = scope;
        // Some processes could not be recognised without systemd.
        if self.is_incomplete && self.ask_again.is_none() {
            self.is_incomplete = false;
            self.add_private_namespaces(output);
            self.add_running(output);
            return;
        }
        if work.scan {
            // What the kernel side said about new units can be lost too.
            self.numbers.update();
        }
        if work.scan || has_more {
            self.add_running(output);
        }
    }

    fn add_private_namespaces(&mut self, output: &mut Output) {
        if let Err(error) = processes::add_private_namespaces(&mut self.kernel, &mut self.scan) {
            self.is_incomplete = true;
            self.ask_again.get_or_insert(Instant::now() + ASK_AGAIN);
            self.warn(
                output,
                format!(
                    "services with PrivatePIDs=yes that are running may not be guarded: {error:#}"
                ),
            );
        }
    }

    /// Whether the configuration file is complete, and differs from the one that was read last.
    pub fn has_new_file(&mut self, output: &mut Output) -> bool {
        let text = self.read_file(output);
        text != Err(state::INCOMPLETE) && (self.has_failed || text != self.text)
    }

    /// Reads the configuration file, unless someone is still writing it. See
    /// [`state::complete_text`].
    fn read_file(&mut self, output: &mut Output) -> Text {
        let text = state::complete_text(&self.config_path);
        if text != Err(state::INCOMPLETE) {
            self.writing = None;
            return text;
        }
        let now = Instant::now();
        let since = self.writing.map_or(now, |(since, _)| since);
        self.writing = Some((since, now + state::SETTLED));
        if since.elapsed() >= MAX_WRITING {
            let shown = self.config_path.display();
            let text = format!(
                "a program has {shown} open for writing for a long time. What is in it applies \
                 once it is closed"
            );
            self.warn(output, text);
        }
        text
    }

    /// Whether it is time to try again to read a file that someone was still writing.
    pub fn must_read_again(&self) -> bool {
        self.writing.is_some_and(|(_, at)| at <= Instant::now())
    }

    /// Removes what is not needed any more. Returns how long to wait before calling this
    /// again, if there is a reason to.
    pub fn clean_up(&mut self, output: &mut Output) -> Option<Duration> {
        if let Some((since, link)) = self.forks.take() {
            if since.elapsed() < FORKS_FOLLOWED {
                self.forks = Some((since, link));
            } else if let Err(error) = loader::detach_fork(&mut self.kernel.ebpf, link) {
                self.warn(output, format!("a program stays attached: {error:#}"));
            }
        }
        let is_due = |at: Option<Instant>| at.is_some_and(|at| at <= Instant::now());
        if is_due(self.retry_scan) {
            self.scan(true, output);
        } else if is_due(self.scan_again) {
            self.scan(false, output);
        }
        self.write_files(output);
        let named = self.config.services.keys().cloned().collect();
        match self.numbers.remove_unused(&named) {
            Ok(gone) => {
                for number in gone {
                    // Its entries are removed with the next ones otherwise.
                    let _ = self.policies.remove(number);
                }
            }
            Err(error) => self.warn(output, format!("cannot forget old services: {error:#}")),
        }
        let has_old = self.policies.remove_old();
        let is_waiting = self.kernel.detach_if_idle()
            || has_old
            || self.forks.is_some()
            || self.numbers.is_removing();
        let read_again = self.writing.map(|(_, at)| at);
        let again = [self.ask_again, self.scan_again, self.retry_scan, read_again];
        let again = again.into_iter().flatten();
        let again = again.map(|at| at.saturating_duration_since(Instant::now()));
        let soon = is_waiting.then_some(Duration::from_secs(1));
        soon.into_iter().chain(again).min()
    }

    /// Whether systemd did not answer, and it is time to try again.
    pub fn must_ask_again(&self) -> bool {
        self.ask_again.is_some_and(|at| at <= Instant::now())
    }

    /// Takes note of an event that is only for the agent. Returns the record of any other.
    pub fn receive(
        &mut self,
        event: &Event,
        work: &mut Work,
        output: &mut Output,
    ) -> Option<String> {
        if event::is_internal(event) {
            let unit = String::from_utf8_lossy(&event::text(event)).into_owned();
            if event.service == UNKNOWN_SERVICE {
                if unit.is_empty() {
                    work.scan = true;
                } else {
                    self.warn(
                        output,
                        format!(
                            "there are too many services. {:?} is guarded, but nothing can be \
                             allowed for it",
                            short_name(&unit)
                        ),
                    );
                }
            } else {
                self.numbers.update();
                work.units.insert(unit);
            }
            return None;
        }
        let service = match event.service {
            NO_SERVICE | UNKNOWN_SERVICE => None,
            number => self.numbers.name(number).map(str::to_owned),
        };
        let record = Record::new(event, service.as_deref(), &mut self.mounts);
        if event.action == ACTION_BLOCK {
            let is_slow = self.is_slow_start(event);
            let mut explained = format!("{} {} {}", event.rule, event.service, record.path);
            if is_slow {
                // Whoever looks for the reason of a failed start finds it at that start.
                explained += &format!(" {}", event.pid);
            }
            if !self.is_first(explained) {
                // It was explained before.
            } else if let Some(name) = service.as_deref().filter(|_| is_slow) {
                let text = review::explain_slow_start(event, &record.path, name);
                output.log(format_args!("{text}"));
            } else {
                let is_visible = event.device == NO_DEVICE || self.mounts.is_visible(event.device);
                let rules = service.as_ref().and_then(|name| self.applied.get(name));
                let rules = rules.cloned().unwrap_or_default();
                let section = service
                    .as_ref()
                    .and_then(|name| self.config.services.get(name));
                let text = review::explain(
                    event,
                    &record.path,
                    is_visible,
                    service.as_deref().map(|name| (name, section)),
                    &rules,
                    ROOT,
                    &mut self.mounts,
                );
                output.log(format_args!("{text}"));
            }
        }
        record.to_json()
    }

    /// Whether this is the command of a unit that systemd took too long to start.
    fn is_slow_start(&self, event: &Event) -> bool {
        // Until the command starts, systemd names the process after it, in parentheses. Usually, it
        // is not guarded yet.
        event.kind == EVENT_EXEC && event.comm[0] == b'(' && self.slow.contains(&event.service)
    }

    /// Reads the configuration again, and asks systemd about everything.
    fn reload(&mut self, watcher: &mut Option<Watcher>, output: &mut Output) {
        // Everything is checked again now. A problem that is still there was reported before.
        // One that is gone is forgotten, so that it is reported if it comes back.
        self.known = std::mem::take(&mut self.reported);
        self.look_up(output);
        self.read_and_apply(watcher, output);
        self.known.clear();
    }

    fn read_and_apply(&mut self, watcher: &mut Option<Watcher>, output: &mut Output) {
        self.has_failed = false;
        let file = state::parse(&self.config_path, &self.text);
        let mut names = state::names(file.as_ref().ok(), Some(&self.config));
        self.numbers.update();
        names.extend(self.numbers.units().into_iter().map(|(name, _)| name));
        let units = self.ask_all(names, watcher, output);
        let previous = (self.source != Source::Defaults).then_some(&self.config);
        let accepted = file.and_then(|file| state::accept(&file, previous, units.as_ref()));
        let old = self.config.clone();
        match accepted {
            Ok((config, notes)) => {
                self.config = config;
                match self.apply(output) {
                    Ok(()) => {
                        if self.config != old || self.source != Source::File {
                            output.log(format_args!("the configuration was changed"));
                        }
                        self.source = Source::File;
                        for note in notes {
                            output.log(format_args!("warning: {note}"));
                        }
                        self.unwritten_copy = true;
                    }
                    Err(error) => {
                        self.has_failed = true;
                        self.config = old;
                        let text = format!("{error:#}. The rules stay as they were");
                        self.warn(output, text);
                        self.apply_or_warn(output);
                    }
                }
            }
            Err(error) => {
                let used = match self.source {
                    Source::Defaults => "the built-in defaults",
                    Source::File | Source::Copy => "the last valid configuration",
                };
                self.warn(output, format!("{error:#}. Still using {used}"));
                self.config = state::keep(&old, units.as_ref());
                self.apply_or_warn(output);
            }
        }
    }

    /// Keeps the configuration for the case that a later one cannot be used. This needs the
    /// real names of its services.
    /// Writes what has changed for the next start and for `torju check`.
    fn write_files(&mut self, output: &mut Output) {
        if std::mem::take(&mut self.unwritten_problems) {
            self.write_problems(output);
        }
        if std::mem::take(&mut self.unwritten_copy) {
            self.write_copy(output);
        }
    }

    fn write_copy(&mut self, output: &mut Output) {
        if self.source != Source::File || self.ask_again.is_some() || self.has_failed {
            return;
        }
        if let Err(error) = state::write_copy(&self.copy_path, &self.config) {
            self.warn(output, format!("{error:#}"));
        }
    }

    /// Asks systemd about all services. `None` if it does not answer: then what it said
    /// before still counts.
    fn ask_all(
        &mut self,
        names: BTreeSet<String>,
        watcher: &mut Option<Watcher>,
        output: &mut Output,
    ) -> Option<Units> {
        let units = self.ask(&names, output)?;
        self.ask_again = None;
        if let Some(watcher) = watcher {
            watcher.set_asked();
        }
        self.units = by_real_name(units.clone());
        self.existing = None;
        Some(units)
    }

    fn ask(&mut self, names: &BTreeSet<String>, output: &mut Output) -> Option<Units> {
        match units::ask(names.iter().map(String::as_str)) {
            Ok(units) => Some(units),
            Err(error) => {
                self.ask_again = Some(Instant::now() + ASK_AGAIN);
                self.is_incomplete = true;
                self.warn(
                    output,
                    format!("the names and programs of services could not be checked: {error:#}"),
                );
                None
            }
        }
    }

    /// What the kernel side uses now. The configuration can say something else, if its rules could
    /// not be applied.
    fn current_scope(&self) -> Scope {
        let with = |is_wanted: fn(u32) -> bool| {
            let services = self.applied.iter();
            services
                .filter(|(_, rules)| is_wanted(rules.mode))
                .map(|(name, _)| name.clone())
                .collect()
        };
        Scope {
            guarded: with(|mode| !matches!(mode, MODE_NONE | MODE_OFF)),
            off: with(|mode| mode == MODE_OFF),
            web: self.lists.web.clone(),
        }
    }

    /// Looks up what the built-in lists mean at the moment. If something fails, the rest is
    /// still updated, and the next call tries again.
    fn look_up(&mut self, output: &mut Output) {
        self.lists = Lists::look_up(ROOT);
        let (writable, existing) = writable_places(ROOT);
        let names = self.lists.names.iter().map(|name| (name.clone(), 1));
        let mut results = vec![
            self.rules.set(writable),
            self.services.set(self.lists.programs.clone()),
            self.names.set(names.collect()),
            self.service_rules.set(self.lists.rules.clone()),
        ];
        let existing = existing.into_iter();
        results.push(self.marks.refresh(
            &mut self.kernel,
            existing.map(|path| (path, RULE_WORLD_WRITABLE_DIRS)),
            self.lists.marks.iter().cloned(),
            output,
        ));
        for path in EXECUTORS {
            // The second path can be the same one through a link, which is not followed.
            results.push(self.marks.add_executor(&mut self.kernel, path));
        }
        for error in results.into_iter().filter_map(Result::err) {
            let text = format!("some programs may not be recognised: {error:#}");
            self.warn(output, text);
        }
        for warning in self.lists.warnings.clone() {
            self.warn(output, warning);
        }
    }

    fn apply_or_warn(&mut self, output: &mut Output) {
        if let Err(error) = self.apply(output) {
            self.warn(output, format!("some rules stay as they were: {error:#}"));
        }
    }

    /// Finds the rules of all services, and gives them to the kernel side.
    fn apply(&mut self, output: &mut Output) -> Result<()> {
        for name in self.config.services.keys() {
            self.numbers.get(name)?;
        }
        let known = self.numbers.units();
        let mut machine = Machine {
            lists: &self.lists,
            files: &self.files,
            mounts: &mut self.mounts,
            trusted_uid: ROOT,
        };
        let mut applied = BTreeMap::new();
        let mut warnings = Vec::new();
        let mut unnamed = Vec::new();
        self.directories.clear();
        for (name, _) in &known {
            let section = self.config.services.get(name);
            let unit = self.units.get(name);
            let Review {
                rules,
                warnings: found,
                directories,
            } = review::review(name, section, unit, &mut machine);
            if section.is_none() {
                unnamed.extend(found.iter().cloned());
            }
            warnings.extend(found);
            self.directories.extend(directories);
            applied.insert(name.clone(), rules);
        }
        let programs = applied.values();
        let programs = programs.flat_map(|rules: &Rules| rules.programs.iter().cloned());
        let programs: BTreeSet<Place> = programs.collect();
        for (name, rules) in &mut applied {
            warnings.extend(review::protect_programs(name, rules, &programs));
        }
        warnings.extend(review::unknown_services(
            &self.config,
            &self.units,
            &mut self.existing,
        ));
        self.set_problems(PROBLEMS_UNNAMED, unnamed);

        // What a service may start must be protected before it may, and as long as it may.
        let new = places(&applied);
        let in_use = places(&self.applied);
        let has_old = !in_use.is_subset(&new);
        let files = self.marks.refresh_files(
            &mut self.kernel,
            &self.files,
            &in_use,
            &new,
            !has_old,
            output,
        );
        let failure = files.err().map(|error| format!("{error:#}"));
        if let Some(error) = &failure {
            self.warn(output, format!("some files may not be protected: {error}"));
        }
        let refused = self.marks.unprotected(&new.programs, failure.as_deref());
        let mut problems = Vec::new();
        for (name, rules) in &mut applied {
            problems.extend(review::refuse_programs(name, rules, &refused));
        }
        let known = known.into_iter();
        let wanted = known.filter_map(|(name, number)| Some((number, applied.get(&name)?.clone())));
        let result = self.policies.set(&mut self.kernel, &wanted.collect());
        if result.is_ok() {
            self.applied = applied;
            if has_old && self.marks.is_incomplete() {
                // There can be room for the rest without the old rules.
                return self.apply(output);
            }
        }
        warnings.extend(problems.iter().cloned());
        self.set_problems(PROBLEMS_PROGRAMS, problems);
        for warning in warnings {
            self.warn(output, warning);
        }
        result
    }

    /// Watches everything that the current rules depend on. Returns whether some of it was
    /// not watched before.
    fn watch(&mut self, watcher: &mut Option<Watcher>) -> bool {
        let Some(active) = watcher else {
            return false;
        };
        let mut directories = self.directories.clone();
        directories.extend(self.lists.directories.iter().map(PathBuf::from));
        directories.extend(self.marks.directories.iter().cloned());
        directories.extend(EXECUTORS.iter().filter_map(|path| {
            let directory = Path::new(path).parent()?;
            Some(directory.to_owned())
        }));
        active.set(&directories)
    }

    /// Adds the processes of services that are running already.
    fn add_running(&mut self, output: &mut Output) {
        self.scan(true, output);
    }

    /// `is_first` is false if this only looks again at what systemd seemed to be starting.
    fn scan(&mut self, is_first: bool, output: &mut Output) {
        let start = Instant::now();
        let result = self.try_add_running(is_first, output);
        // If systemd does not answer, leave time for everything else.
        self.scan_again =
            (!self.launching.is_empty()).then(|| Instant::now() + SCAN_AGAIN.max(start.elapsed()));
        match result {
            Ok(()) if is_first => self.retry_scan = None,
            Ok(()) => {}
            Err(error) => {
                self.retry_scan = Some(Instant::now() + SEARCH_AGAIN);
                let text = format!("services that are already running are not guarded: {error:#}");
                self.warn(output, text.clone());
                self.set_problems(PROBLEMS_RUNNING, vec![text]);
            }
        }
    }

    fn try_add_running(&mut self, is_first: bool, output: &mut Output) -> Result<()> {
        // Processes that are created from now on are followed.
        match &mut self.forks {
            Some((since, _)) => *since = Instant::now(),
            None => {
                let link = loader::attach_fork(&mut self.kernel.ebpf)?;
                self.forks = Some((Instant::now(), link));
            }
        }
        let mut named = Vec::new();
        for (unit, rules) in &self.applied {
            let section = self.config.services.get(unit);
            // One that is never guarded has no mode in its rules.
            if section.is_some() && !matches!(rules.mode, MODE_NONE | MODE_OFF) {
                let known = self.units.get(unit);
                named.push(Named {
                    number: self.numbers.get(unit)?,
                    control_group: known.map(|unit| unit.control_group.clone()),
                    can_launch: self
                        .launching
                        .get(unit)
                        .is_none_or(|(first, _)| first.elapsed() < processes::MAX_LAUNCH_AGE),
                    unit: unit.clone(),
                });
            }
        }
        let start = Instant::now();
        let found = processes::add_running(
            &mut self.kernel,
            &mut self.scan,
            &self.lists,
            &named,
            &mut self.numbers,
            is_first,
        )?;
        // A scan can miss a process that is replaced by another one all the time.
        self.launching.retain(|_, (_, misses)| {
            *misses += 1;
            *misses < LAUNCH_FORGOTTEN
        });
        for unit in found.launching.iter().cloned() {
            self.launching.entry(unit).or_insert((start, 0)).1 = 0;
        }
        self.slow.extend(&found.slow);
        if is_first || found.has_new || found.is_incomplete || !found.failed.is_empty() {
            self.report_running(&found, output);
        }
        // The scan can have found web servers in units that are not named.
        let unknown = self.numbers.units().into_iter().map(|(name, _)| name);
        let unknown: BTreeSet<String> = unknown
            .filter(|name| !self.units.contains_key(name))
            .collect();
        if !unknown.is_empty()
            && let Some(units) = self.ask(&unknown, output)
        {
            self.units.extend(by_real_name(units));
            self.apply_or_warn(output);
        }
        Ok(())
    }

    fn report_running(&mut self, found: &Found, output: &mut Output) {
        let count: usize = found.processes.values().sum();
        output.log(format_args!(
            "{count} running processes of {} services are guarded",
            found.processes.len()
        ));
        let mut problems = Vec::new();
        for (&number, count) in &found.failed {
            let name = self.numbers.name(number).unwrap_or("a web server");
            problems.push(format!(
                "{count} processes of {:?} are not guarded, because there are too many threads \
                 or another security module refused access to them",
                short_name(name)
            ));
        }
        if found.is_incomplete {
            problems.push(
                "some running processes of services may not be guarded, because new ones kept \
                 appearing, or because the path of their control group is too long"
                    .to_owned(),
            );
        }
        for problem in &problems {
            self.warn(output, problem.clone());
        }
        self.set_problems(PROBLEMS_RUNNING, problems);
    }

    /// Keeps problems that `torju check` shows too, but cannot find out itself.
    fn set_problems(&mut self, kind: usize, problems: Vec<String>) {
        if self.problems[kind] != problems {
            self.problems[kind] = problems;
            self.unwritten_problems = true;
        }
    }

    fn write_problems(&mut self, output: &mut Output) {
        let path = self.copy_path.with_file_name(review::PROBLEMS_FILE);
        if let Err(error) = review::write_problems(&path, &self.problems.concat()) {
            self.warn(output, format!("cannot write {}: {error}", path.display()));
        }
    }

    /// Writes a warning to the log, unless that was done before.
    pub fn warn(&mut self, output: &mut Output, text: String) {
        if self.reported.len() < MAX_REPORTED
            && self.reported.insert(text.clone())
            && !self.known.contains(&text)
        {
            output.log(format_args!("warning: {text}"));
        }
    }

    /// Whether something was not explained yet. Memory is limited, so it can be explained
    /// again after many others.
    fn is_first(&mut self, key: String) -> bool {
        if self.explained.len() >= MAX_REPORTED {
            self.explained.clear();
        }
        self.explained.insert(key)
    }
}

/// The programs that services may start, and the protected files that they may change.
fn places(applied: &BTreeMap<String, Rules>) -> Places {
    let rules = applied.values();
    let writable = rules.clone().flat_map(|rules| &rules.writable);
    let programs = rules.flat_map(|rules| &rules.programs);
    Places {
        programs: programs.cloned().collect(),
        writable: writable.cloned().collect(),
    }
}

/// What systemd said, with the real names as keys instead of those that were asked for.
fn by_real_name(units: Units) -> Units {
    units
        .into_values()
        .map(|unit| (unit.id.clone(), unit))
        .collect()
}
