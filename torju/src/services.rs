//! Decides what the `service-*` protections apply to on this machine.
//!
//! Lists name programs, but the kernel sees the files that links lead to, and
//! these change: a package upgrade replaces them, an administrator selects
//! another alternative. So the lists are looked up again regularly.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use torju_common::{ACTION_ALLOW, CLASS_APP, CLASS_SERVICE, COMM_LEN, RULE_PATH_LEN, RuleValue};

use crate::{
    config::Services,
    policy::{Finding, pattern, resolve, validate},
};

/// Where to look for the programs that are listed by name.
const PROGRAM_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

/// Programs that act as another one depending on the name they are called by.
/// A rule for one of their names must not apply to all of them.
const MULTI_CALL: &[&str] = &["busybox", "toybox", "coreutils"];

/// Capacities of the kernel's `SERVICES`, `SERVICE_RULES` and `SERVICE_MARKED`
/// maps.
const MAX_PROGRAMS: usize = 1024;
const MAX_RULES: usize = 2048;
const MAX_MARKS: usize = 1024;

/// Directories that an entry with `/*/` can stand for. More could never have a place
/// in the maps above.
const MAX_EXPANDED: usize = 2048;

/// Length of a process name in `/proc`, which cuts longer ones.
const COMM_MAX: usize = COMM_LEN - 1;

/// The configured lists.
#[derive(Debug, Default)]
pub struct ServicePolicy {
    programs: Vec<Entry>,
    /// Applications. Empty if they are left alone.
    apps: Vec<Entry>,
    shells: Vec<Entry>,
    tools: Vec<Entry>,
    /// What to do with each kind. `None` leaves it alone.
    shells_value: Option<RuleValue>,
    tools_value: Option<RuleValue>,
    /// Programs from which everything on the machine descends.
    essential: Vec<PathBuf>,
    /// Symbolic links are only followed if they belong to this user.
    trusted_uid: u32,
}

/// What the lists mean on this machine at the moment.
#[derive(Debug, Default)]
pub struct Restrictions {
    /// Class of the services and applications, by pattern.
    pub programs: BTreeMap<Vec<u8>, u32>,
    /// Rules for what a service starts, by pattern.
    pub rules: BTreeMap<Vec<u8>, RuleValue>,
    /// Existing files with a rule. If one is listed twice, the first counts.
    pub marks: Vec<(String, RuleValue)>,
    /// Class of the existing services and applications, by path.
    pub found: BTreeMap<String, u32>,
    /// Their names, for processes that are already running.
    names: Vec<(String, u32)>,
    pub findings: Vec<Finding>,
    /// The entries that were looked up so far. The last one is the current one.
    entries: Vec<String>,
    /// Which of them added each program, rule and mark.
    program_entries: HashMap<Vec<u8>, usize>,
    rule_entries: HashMap<Vec<u8>, usize>,
    mark_entries: Vec<usize>,
}

/// One entry of a list.
#[derive(Debug)]
struct Entry {
    text: String,
    /// Absolute paths, in which `*` can stand for a directory or for the end of
    /// the name.
    paths: Vec<String>,
    is_default: bool,
}

/// An existing program: the path that was listed, and what it leads to.
struct Program {
    listed: String,
    target: String,
}

impl ServicePolicy {
    pub fn new(
        config: &Services,
        with_apps: bool,
        shells_value: Option<RuleValue>,
        tools_value: Option<RuleValue>,
        essential: Vec<PathBuf>,
        trusted_uid: u32,
        findings: &mut Vec<Finding>,
    ) -> Self {
        let default = Services::default();
        let mut parse = |name: &str, list: &[String], default: &[String]| {
            let mut entries = Vec::new();
            for text in list {
                match Entry::parse(text, default.contains(text)) {
                    Ok(entry) => entries.push(entry),
                    Err(error) => {
                        let text = format!("[services] {name}: {error:#}");
                        findings.push(Finding::Problem(text));
                    }
                }
            }
            if entries.is_empty() {
                let text = format!("[services] {name} is empty");
                findings.push(Finding::Note(text));
            }
            entries
        };
        Self {
            programs: parse("programs", &config.programs, &default.programs),
            apps: if with_apps {
                parse("apps", &config.apps, &default.apps)
            } else {
                Vec::new()
            },
            shells: parse("shells", &config.shells, &default.shells),
            tools: parse("tools", &config.tools, &default.tools),
            shells_value,
            tools_value,
            essential,
            trusted_uid,
        }
    }

    /// Looks up the lists. `exceptions` are programs that an own rule covers.
    pub fn resolve(&self, exceptions: impl Iterator<Item = String>) -> Restrictions {
        let mut result = Restrictions::default();
        if self.programs.is_empty() && self.apps.is_empty() {
            return result;
        }
        let mut dirs = Dirs::default();
        let allow = RuleValue {
            rule_id: 0,
            action: ACTION_ALLOW,
            flags: 0,
        };

        // The first to claim a pattern or file wins.
        result.entries.push("rules for programs".to_owned());
        for path in exceptions {
            result.add_rule(&path, allow);
            result.add_mark(path, allow);
        }

        // A program can be both, as busybox is. Treating it as a tool would stop
        // every shell command, so shells come first, even if they are allowed.
        let mut shell_files = HashSet::new();
        for entry in &self.shells {
            let value = self.shells_value.unwrap_or(allow);
            for program in self.look_up(entry, &mut dirs, &mut result, value) {
                result.add_rule(&program.target, value);
                result.add_mark(program.target.clone(), value);
                shell_files.insert(program.target);
            }
        }
        if let Some(value) = self.tools_value {
            for entry in &self.tools {
                for program in self.look_up(entry, &mut dirs, &mut result, value) {
                    if program.is_multi_call_link() {
                        continue;
                    }
                    result.add_rule(&program.target, value);
                    result.add_mark(program.target, value);
                }
            }
        }

        for (entries, class) in [(&self.programs, CLASS_SERVICE), (&self.apps, CLASS_APP)] {
            for entry in entries {
                self.add_service(entry, class, &mut dirs, &shell_files, &mut result);
            }
        }
        result.limit();
        result
    }

    /// Adds rules for the paths of an entry, and returns the existing programs.
    fn look_up(
        &self,
        entry: &Entry,
        dirs: &mut Dirs,
        result: &mut Restrictions,
        value: RuleValue,
    ) -> Vec<Program> {
        result.entries.push(entry.text.clone());
        let paths = entry.expand(dirs);
        for path in &paths {
            result.add_rule(path, value);
        }
        let programs = self.existing(&paths, dirs);
        result.note_if_missing(entry, &programs);
        programs
    }

    fn add_service(
        &self,
        entry: &Entry,
        class: u32,
        dirs: &mut Dirs,
        shell_files: &HashSet<String>,
        result: &mut Restrictions,
    ) {
        result.entries.push(entry.text.clone());
        let paths = entry.expand(dirs);
        let mut programs = self.existing(&paths, dirs);
        result.note_if_missing(entry, &programs);
        let count = programs.len();
        programs.retain(|program| {
            let Program { listed, target } = program;
            // For example the Python of a virtual environment, which is a link to
            // the one that the whole system uses.
            let is_shared = !entry.is_default && target != listed && shell_files.contains(target);
            let is_listed = pattern(target).is_ok_and(|p| result.programs.contains_key(&p));
            let is_usable = !program.is_multi_call_link() && (!is_shared || is_listed);
            if !is_usable && !entry.is_default {
                result.problem(format_args!(
                    "{listed} is ignored, because it leads to {target}, which other programs use \
                     too. List the script that starts the service instead"
                ));
            }
            is_usable
        });
        if programs.is_empty() && count > 0 {
            return;
        }

        let targets = programs.into_iter().map(|program| program.target);
        let targets: Vec<String> = targets.collect();
        for path in paths.iter().chain(&targets) {
            let pattern = match service_pattern(path) {
                Ok(pattern) => pattern,
                Err(error) => {
                    result.problem(format_args!("{:?}: {error}", entry.text));
                    continue;
                }
            };
            let essential = self
                .essential
                .iter()
                .find(|program| matches(&pattern, program.as_os_str().as_encoded_bytes()));
            if let Some(program) = essential {
                let program = program.display();
                result.problem(format_args!("{program} cannot be restricted"));
                return;
            }
            // The class of the first list applies, which is stricter.
            result.add_program(pattern, class);
        }
        for target in targets {
            result.found.entry(target).or_insert(class);
        }
        if let Some((_, name)) = entry.paths[0].rsplit_once('/') {
            result.names.push((name.to_owned(), class));
            if name == "node" {
                // Recent versions rename their first thread.
                let names = ["node-MainThread", "MainThread"];
                result
                    .names
                    .extend(names.map(|name| (name.to_owned(), class)));
            }
        }
    }

    /// Existing programs that match one of the paths.
    fn existing(&self, paths: &[String], dirs: &mut Dirs) -> Vec<Program> {
        let mut programs = Vec::new();
        for path in paths {
            let candidates = match path.strip_suffix('*') {
                None => vec![path.clone()],
                Some(prefix) => dirs.starting_with(prefix),
            };
            for listed in candidates {
                if let Ok(resolved) = resolve(&listed, self.trusted_uid)
                    && fs::symlink_metadata(&resolved.path).is_ok_and(|m| m.is_file())
                {
                    let target = resolved.path;
                    programs.push(Program { listed, target });
                }
            }
        }
        programs
    }
}

impl Restrictions {
    /// Class of a running process, judging by its name, or zero.
    pub fn class_of_name(&self, comm: &[u8]) -> u32 {
        let cut = |name: &[u8]| name[..name.len().min(COMM_MAX)].to_vec();
        let matching = self
            .names
            .iter()
            .filter(|(name, _)| match name.strip_suffix('*') {
                Some(prefix) => comm.starts_with(&cut(prefix.as_bytes())),
                None => comm == cut(name.as_bytes()),
            });
        matching.map(|&(_, class)| class).max().unwrap_or(0)
    }

    fn current_entry(&self) -> usize {
        self.entries.len().saturating_sub(1)
    }

    fn add_program(&mut self, pattern: Vec<u8>, class: u32) {
        let entry = self.current_entry();
        self.program_entries.entry(pattern.clone()).or_insert(entry);
        self.programs.entry(pattern).or_insert(class);
    }

    fn add_mark(&mut self, path: String, value: RuleValue) {
        self.mark_entries.push(self.current_entry());
        self.marks.push((path, value));
    }

    fn add_rule(&mut self, path: &str, value: RuleValue) {
        // The length was checked for listed paths. Others can only be matched by
        // inode if they are too long.
        if let Ok(pattern) = service_pattern(path) {
            let entry = self.current_entry();
            self.rule_entries.entry(pattern.clone()).or_insert(entry);
            self.rules.entry(pattern).or_insert(value);
        }
    }

    fn problem(&mut self, text: impl std::fmt::Display) {
        let text = format!("[services] {text}");
        self.findings.push(Finding::Problem(text));
    }

    /// Reports entries that may be a typo. Few machines have all the defaults.
    fn note_if_missing(&mut self, entry: &Entry, programs: &[Program]) {
        if programs.is_empty() && !entry.is_default {
            let text = format!("[services] {:?} is not on this machine", entry.text);
            self.findings.push(Finding::Note(text));
        }
    }

    /// Makes everything fit into the maps of the kernel side. Others may be able to
    /// create directories that match an entry, so an entry with many matches must not
    /// take the place of the others.
    fn limit(&mut self) {
        let mut programs = Quota::new(self.program_entries.values(), MAX_PROGRAMS);
        self.programs
            .retain(|pattern, _| programs.take(self.program_entries[pattern]));
        let mut rules = Quota::new(self.rule_entries.values(), MAX_RULES);
        self.rules
            .retain(|pattern, _| rules.take(self.rule_entries[pattern]));
        let mut marks = Quota::new(self.mark_entries.iter(), MAX_MARKS);
        let mut entries = self.mark_entries.iter();
        self.marks
            .retain(|_| entries.next().is_some_and(|&entry| marks.take(entry)));

        let exceeded = [programs, rules, marks].into_iter();
        let exceeded: BTreeSet<usize> = exceeded.flat_map(|quota| quota.exceeded).collect();
        for entry in exceeded {
            let text = &self.entries[entry];
            self.problem(format!(
                "{text:?} matches too many programs, some are ignored"
            ));
        }
    }
}

/// Shares a limited number of places between entries. Those that need few get all of
/// them, and the others get the same number each.
struct Quota {
    /// Places for each entry.
    share: usize,
    used: HashMap<usize, usize>,
    /// Entries that did not get enough.
    exceeded: BTreeSet<usize>,
}

impl Quota {
    /// `wanted` has the entry that needs each place.
    fn new<'a>(wanted: impl Iterator<Item = &'a usize>, mut places: usize) -> Self {
        let mut counts: HashMap<usize, usize> = HashMap::new();
        for &entry in wanted {
            *counts.entry(entry).or_default() += 1;
        }
        let mut counts: Vec<usize> = counts.into_values().collect();
        counts.sort_unstable();
        let mut share = usize::MAX;
        for (done, &count) in counts.iter().enumerate() {
            let equal = places / (counts.len() - done);
            if count > equal {
                share = equal;
                break;
            }
            places -= count;
        }
        Self {
            share,
            used: HashMap::new(),
            exceeded: BTreeSet::new(),
        }
    }

    fn take(&mut self, entry: usize) -> bool {
        let used = self.used.entry(entry).or_default();
        *used += 1;
        let fits = *used <= self.share;
        if !fits {
            self.exceeded.insert(entry);
        }
        fits
    }
}

impl Entry {
    fn parse(text: &str, is_default: bool) -> Result<Self> {
        let paths: Vec<String> = if text.contains('/') {
            vec![text.to_owned()]
        } else {
            let in_dir = |dir| format!("{dir}/{text}");
            PROGRAM_DIRS.iter().map(in_dir).collect()
        };
        for path in &paths {
            let (dir, name) = path.rsplit_once('/').unwrap_or_default();
            let name = name.strip_suffix('*').unwrap_or(name);
            ensure!(!name.is_empty(), "{text:?} does not name a program");
            let dir: Vec<&str> = dir
                .split('/')
                .map(|part| if part == "*" { "any" } else { part })
                .collect();
            // Any other `*` is refused here.
            validate(&format!("{}/{name}", dir.join("/")))?;
            pattern(path)?;
        }
        Ok(Self {
            text: text.to_owned(),
            paths,
            is_default,
        })
    }

    /// The paths, with every `*` that stands for a directory replaced by those
    /// that exist. The program itself does not have to: it may be missing for a
    /// moment, while it is upgraded.
    fn expand(&self, dirs: &mut Dirs) -> Vec<String> {
        let mut expanded = Vec::new();
        for path in &self.paths {
            let Some((dir, name)) = path.rsplit_once('/') else {
                continue;
            };
            let mut parts = dir.split("/*");
            let mut found = vec![parts.next().unwrap_or_default().to_owned()];
            for part in parts {
                found = found
                    .iter()
                    .flat_map(|dir| dirs.starting_with(&format!("{dir}/")))
                    .map(|dir| dir + part)
                    .filter(|dir| Path::new(dir).is_dir())
                    .take(MAX_EXPANDED)
                    .collect();
            }
            expanded.extend(found.into_iter().map(|dir| format!("{dir}/{name}")));
        }
        expanded
    }
}

impl Program {
    /// Whether this is only one of the names of a program with many functions.
    fn is_multi_call_link(&self) -> bool {
        let name = |path: &str| path.rsplit('/').next().unwrap_or_default().to_owned();
        let target = name(&self.target);
        MULTI_CALL.contains(&target.as_str()) && name(&self.listed) != target
    }
}

/// Directory listings, each read once.
#[derive(Default)]
struct Dirs(HashMap<String, Vec<String>>);

impl Dirs {
    /// Paths that start with `prefix`, without looking into subdirectories.
    fn starting_with(&mut self, prefix: &str) -> Vec<String> {
        let Some((dir, start)) = prefix.rsplit_once('/') else {
            return Vec::new();
        };
        let names = self.0.entry(dir.to_owned()).or_insert_with(|| {
            let entries = fs::read_dir(format!("{dir}/")).into_iter().flatten();
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect()
        });
        names
            .iter()
            .filter(|name| name.starts_with(start))
            .map(|name| format!("{dir}/{name}"))
            .collect()
    }
}

/// Like [`pattern`], with support for a final `*`.
fn service_pattern(path: &str) -> Result<Vec<u8>> {
    match path.strip_suffix('*') {
        Some(prefix) => {
            ensure!(
                prefix.len() <= RULE_PATH_LEN,
                "{path} is too long, at most {RULE_PATH_LEN} bytes are supported"
            );
            Ok(prefix.as_bytes().to_vec())
        }
        None => pattern(path),
    }
}

fn matches(pattern: &[u8], path: &[u8]) -> bool {
    match pattern.strip_suffix(b"\0") {
        Some(exact) => path == exact,
        None => path.starts_with(pattern),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, symlink};

    use torju_common::{ACTION_ALERT, ACTION_BLOCK, ACTION_NONE};

    use super::*;

    const fn value(action: u32) -> RuleValue {
        RuleValue {
            rule_id: 0,
            action,
            flags: 0,
        }
    }

    const ALERT: Option<RuleValue> = Some(value(ACTION_ALERT));
    const BLOCK: Option<RuleValue> = Some(value(ACTION_BLOCK));

    /// Looks up the lists with alerts for shells and blocks for tools.
    fn restrict(config: &str) -> Restrictions {
        restrict_with(config, ALERT, BLOCK, &[])
    }

    fn restrict_with(
        config: &str,
        shells: Option<RuleValue>,
        tools: Option<RuleValue>,
        exceptions: &[String],
    ) -> Restrictions {
        let mut findings = Vec::new();
        // The tests create their own links.
        let uid = fs::metadata("/proc/self").unwrap().uid();
        let config = toml::from_str(config).unwrap();
        let essential = vec![PathBuf::from("/bin/sh").canonicalize().unwrap()];
        let policy =
            ServicePolicy::new(&config, true, shells, tools, essential, uid, &mut findings);
        let mut result = policy.resolve(exceptions.iter().cloned());
        result.findings.append(&mut findings);
        result
    }

    /// The action for a path, found like the kernel's trie does.
    fn action(result: &Restrictions, path: &str) -> u32 {
        let matching = result
            .rules
            .iter()
            .filter(|(pattern, _)| matches(pattern, path.as_bytes()));
        let longest = matching.max_by_key(|(pattern, _)| pattern.len());
        longest.map_or(ACTION_NONE, |(_, value)| value.action)
    }

    fn mark(result: &Restrictions, path: &str) -> u32 {
        let mark = result.marks.iter().find(|(marked, _)| marked == path);
        mark.map_or(ACTION_NONE, |(_, value)| value.action)
    }

    fn class(result: &Restrictions, path: &str) -> u32 {
        let mut programs = result.programs.iter();
        let found = programs.find(|(p, _)| matches(p, path.as_bytes()));
        found.map_or(0, |(_, &class)| class)
    }

    fn is_service(result: &Restrictions, path: &str) -> bool {
        class(result, path) == CLASS_SERVICE
    }

    fn problems(result: &Restrictions) -> usize {
        let is_problem = |f: &&Finding| matches!(f, Finding::Problem(_));
        result.findings.iter().filter(is_problem).count()
    }

    /// A directory with programs and links, removed at the end.
    struct Machine(PathBuf);

    impl Machine {
        fn new(name: &str, programs: &[&str], links: &[(&str, &str)]) -> Self {
            let name = format!("torju-services-{name}-{}", std::process::id());
            let dir = std::env::temp_dir().canonicalize().unwrap().join(name);
            let _ = fs::remove_dir_all(&dir);
            for path in programs {
                fs::create_dir_all(dir.join(path).parent().unwrap()).unwrap();
                fs::write(dir.join(path), "").unwrap();
            }
            for (link, target) in links {
                symlink(target, dir.join(link)).unwrap();
            }
            Self(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }

        /// A list with the paths of these names.
        fn list(&self, key: &str, names: &[&str]) -> String {
            let paths: Vec<String> = names.iter().map(|name| self.path(name)).collect();
            format!("{key} = {paths:?}\n")
        }
    }

    impl Drop for Machine {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn default_lists() {
        let result = restrict("");
        assert_eq!(problems(&result), 0, "{:?}", result.findings);
        for (path, expected) in [
            ("/usr/bin/wget", ACTION_BLOCK),
            ("/usr/local/bin/curl", ACTION_BLOCK),
            ("/usr/lib64/ld-linux-x86-64.so.2", ACTION_BLOCK),
            ("/usr/bin/dash", ACTION_ALERT),
            ("/usr/bin/python3.13", ACTION_ALERT),
            ("/bin/busybox", ACTION_ALERT),
            ("/usr/bin/curlew", ACTION_NONE),
            ("/usr/bin/convert", ACTION_NONE),
        ] {
            assert_eq!(action(&result, path), expected, "{path}");
        }
        for path in [
            "/usr/sbin/php-fpm8.4",
            "/usr/sbin/nginx",
            "/usr/local/apache2/bin/httpd",
            "/usr/local/lsws/bin/lshttpd.1.8.2",
        ] {
            assert!(is_service(&result, path), "{path}");
        }
        // The command line version is used by administrators and cron jobs.
        assert!(!is_service(&result, "/usr/bin/php8.4"));
        assert!(!is_service(&result, "/usr/sbin/nginx-helper"));
    }

    #[test]
    fn a_star_can_stand_for_a_directory() {
        let machine = Machine::new("glob", &["php81/sbin/php-fpm", "php82/sbin/php-fpm"], &[]);
        fs::create_dir_all(machine.0.join("php83/sbin")).unwrap();
        let result = restrict(&machine.list("programs", &["*/sbin/php-fpm"]));
        assert_eq!(result.findings, []);
        assert!(is_service(&result, &machine.path("php81/sbin/php-fpm")));
        assert!(is_service(&result, &machine.path("php82/sbin/php-fpm")));
        // Not installed yet, or being upgraded.
        assert!(is_service(&result, &machine.path("php83/sbin/php-fpm")));
        let found = result.found.values().filter(|&&c| c == CLASS_SERVICE);
        assert_eq!(found.count(), 2);
        for entry in [
            "/opt/a*/x",
            "/opt/*x/y",
            "/o?t/x",
            "/opt/*",
            "opt/x",
            "/a/../b",
        ] {
            let result = restrict(&format!("programs = [{entry:?}]"));
            assert_eq!(problems(&result), 1, "{entry}");
        }
    }

    #[test]
    fn an_entry_with_many_matches_does_not_replace_others() {
        let machine = Machine::new("many", &["a/v0/bin/node"], &[]);
        for i in 0..MAX_PROGRAMS + 100 {
            fs::create_dir_all(machine.0.join(format!("a/v{i}/bin"))).unwrap();
        }
        let apps = machine.list("apps", &["a/*/bin/node"]);
        let result = restrict(&format!("{apps}programs = [\"nginx\", \"/zzz/server\"]"));
        assert_eq!(result.programs.len(), MAX_PROGRAMS);
        assert!(is_service(&result, "/usr/sbin/nginx"));
        assert!(is_service(&result, "/zzz/server"));
        assert_eq!(problems(&result), 1, "{:?}", result.findings);

        let tools = machine.list("tools", &["a/*/bin/x", "a/*/bin/y", "a/*/bin/z"]);
        let result = restrict(&format!("{tools}shells = [\"zsh\"]"));
        assert_eq!(action(&result, "/usr/bin/zsh"), ACTION_ALERT);
        assert!(result.rules.len() <= MAX_RULES);
        assert_eq!(problems(&result), 3, "{:?}", result.findings);
    }

    #[test]
    fn quotas_are_fair() {
        let wanted = [[1; 5].as_slice(), &[2; 40], &[3; 90]].concat();
        let kept = |places| {
            let mut quota = Quota::new(wanted.iter(), places);
            let kept = wanted.iter().filter(|&&entry| quota.take(entry));
            let kept: Vec<usize> = kept.copied().collect();
            let count = |entry| kept.iter().filter(|&&other| other == entry).count();
            [count(1), count(2), count(3)]
        };
        assert_eq!(kept(200), [5, 40, 90]);
        assert_eq!(kept(135), [5, 40, 90]);
        assert_eq!(kept(100), [5, 40, 55]);
        assert_eq!(kept(65), [5, 30, 30]);
        assert_eq!(kept(6), [2, 2, 2]);
    }

    #[test]
    fn long_directories_are_skipped() {
        let long = "d".repeat(250);
        let long = format!("{long}/bin/php-cgi");
        let machine = Machine::new("long", &["v1/bin/php-cgi", &long], &[]);
        for name in ["*/bin/php-cgi*", "*/bin/php-cgi"] {
            let result = restrict(&machine.list("programs", &[name]));
            assert!(is_service(&result, &machine.path("v1/bin/php-cgi")));
            assert!(problems(&result) > 0);
            let mut patterns = result.programs.keys().chain(result.rules.keys());
            assert!(patterns.all(|pattern| pattern.len() <= RULE_PATH_LEN));
        }
    }

    #[test]
    fn busybox_is_never_a_tool() {
        let links = [("sh", "busybox"), ("wget", "busybox")];
        let machine = Machine::new("busybox", &["busybox"], &links);
        let tools = machine.list("tools", &["wget"]);
        let shells = machine.list("shells", &["sh"]);
        let busybox = machine.path("busybox");
        for (config, mode, expected) in [
            (format!("{tools}{shells}"), ALERT, ACTION_ALERT),
            (format!("{tools}{shells}"), None, ACTION_ALLOW),
            (format!("{tools}shells = []"), ALERT, ACTION_NONE),
        ] {
            let result = restrict_with(&config, mode, BLOCK, &[]);
            assert_eq!(action(&result, &busybox), expected, "{config}");
            assert_eq!(mark(&result, &busybox), expected, "{config}");
        }
    }

    #[test]
    fn links_found_through_a_star_are_followed() {
        let links = [("python3", "libexec/platform-python3.6")];
        let machine = Machine::new("star-link", &["libexec/platform-python3.6"], &links);
        let result = restrict(&machine.list("shells", &["python*"]));
        let target = machine.path("libexec/platform-python3.6");
        assert_eq!(action(&result, &target), ACTION_ALERT);
        assert_eq!(mark(&result, &target), ACTION_ALERT);
    }

    #[test]
    fn a_rule_for_a_program_is_an_exception() {
        let machine = Machine::new("exception", &["curl", "wget"], &[]);
        let config = machine.list("tools", &["curl", "wget"]);
        let result = restrict_with(&config, ALERT, BLOCK, &[machine.path("curl")]);
        assert_eq!(action(&result, &machine.path("curl")), ACTION_ALLOW);
        assert_eq!(mark(&result, &machine.path("curl")), ACTION_ALLOW);
        assert_eq!(action(&result, &machine.path("wget")), ACTION_BLOCK);
    }

    #[test]
    fn interpreters_of_the_system_do_not_become_services_through_a_link() {
        let links = [("venv-python", "python3.13"), ("app", "app-1.2")];
        let machine = Machine::new("venv", &["python3.13", "app-1.2"], &links);
        let shells = machine.list("shells", &["python*"]);
        let programs = machine.list("programs", &["venv-python", "app"]);
        let result = restrict(&format!("{shells}{programs}"));
        assert_eq!(problems(&result), 1, "{:?}", result.findings);
        assert!(!is_service(&result, &machine.path("python3.13")));
        assert_eq!(result.class_of_name(b"venv-python"), 0);
        assert!(is_service(&result, &machine.path("app-1.2")));
    }

    #[test]
    fn applications_are_a_class_of_their_own() {
        let result = restrict("");
        assert_eq!(class(&result, "/usr/bin/node"), CLASS_APP);
        assert_eq!(class(&result, "/opt/java/openjdk/bin/java"), CLASS_APP);
        // Someone who lists one as a service wants the stricter rules.
        let result = restrict("programs = [\"node\"]");
        assert_eq!(class(&result, "/usr/bin/node"), CLASS_SERVICE);
        assert_eq!(result.class_of_name(b"node"), CLASS_SERVICE);
    }

    #[test]
    fn links_to_a_listed_program_are_not_a_problem() {
        let links = [("nodejs", "node"), ("httpd", "busybox")];
        let machine = Machine::new("node-link", &["node", "busybox"], &links);
        let shells = machine.list("shells", &["node", "nodejs"]);
        let apps = machine.list("apps", &["node", "nodejs"]);
        let result = restrict(&format!("{shells}{apps}"));
        assert_eq!(problems(&result), 0, "{:?}", result.findings);
        assert_eq!(class(&result, &machine.path("node")), CLASS_APP);

        let programs = machine.list("programs", &["httpd"]);
        let result = restrict(&programs);
        assert_eq!(problems(&result), 1);
        assert_eq!(class(&result, &machine.path("busybox")), 0);
    }

    #[test]
    fn processes_are_recognised_by_name() {
        let result = restrict("programs = [\"/opt/a-very-long-service\", \"php-fpm*\"]");
        for (name, class) in [
            ("a-very-long-ser", CLASS_SERVICE),
            ("php-fpm8.4", CLASS_SERVICE),
            ("java", CLASS_APP),
            ("node-MainThread", CLASS_APP),
            ("php", 0),
            ("", 0),
        ] {
            assert_eq!(result.class_of_name(name.as_bytes()), class, "{name}");
        }
    }

    #[test]
    fn essential_programs_cannot_be_services() {
        let sh = Path::new("/bin/sh").canonicalize().unwrap();
        let sh = sh.to_str().unwrap();
        let prefix = format!("{}*", &sh[..sh.len() - 1]);
        for entry in [sh, &prefix, "/usr/*", "*"] {
            let result = restrict(&format!("programs = [{entry:?}, \"nginx\"]"));
            assert!(!is_service(&result, sh), "{entry}");
            assert_eq!(problems(&result), 1, "{entry}");
            assert!(is_service(&result, "/usr/sbin/nginx"), "{entry}");
        }
    }

    #[test]
    fn likely_mistakes_are_noted() {
        let result = restrict("programs = [\"ngnix\"]");
        assert_eq!(result.findings.len(), 1);
        let result = restrict("programs = []");
        assert_eq!(result.findings.len(), 1);
    }

    #[test]
    fn services_are_followed_even_if_they_can_start_everything() {
        let result = restrict_with("", None, None, &[]);
        assert!(is_service(&result, "/usr/sbin/nginx"));
        let mut values = result.rules.values();
        assert!(values.all(|value| value.action == ACTION_ALLOW));
    }
}
