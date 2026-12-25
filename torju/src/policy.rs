//! Turns the configuration into the rule table enforced by the kernel side.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsString,
    fmt, fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use torju_common::{
    ACTION_ALERT, ACTION_ALLOW, ACTION_BLOCK, COMM_LEN, FLAG_EXEMPT_TRUSTED_CALLERS, RULE_PATH_LEN,
    RULE_UNRESOLVABLE_PATH, RuleValue,
};

use crate::config::{Action, Config};

/// Capacity of the kernel's `RULES` map.
const MAX_PATTERNS: usize = 1024;

const WORLD_WRITABLE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// The kernel names every memfd `/memfd:<name> (deleted)`.
const MEMFD_PREFIX: &str = "/memfd:";

const WORLD_WRITABLE_DIRS_RULE: &str = "world-writable-dirs";
const MEMFD_RULE: &str = "memfd";
const UNRESOLVABLE_PATH_RULE: &str = "unresolvable-path";
const SERVICE_TOOLS_RULE: &str = "service-tools";
const SERVICE_SHELLS_RULE: &str = "service-shells";

const RESERVED_NAMES: &[&str] = &[
    WORLD_WRITABLE_DIRS_RULE,
    MEMFD_RULE,
    UNRESOLVABLE_PATH_RULE,
    SERVICE_TOOLS_RULE,
    SERVICE_SHELLS_RULE,
];

/// Where to look for the programs that `[services]` lists by name.
const PROGRAM_DIRS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];

/// Capacity of the kernel's `SERVICES` and `SERVICE_RULES` maps.
const MAX_SERVICES: usize = 1024;
const MAX_SERVICE_PATTERNS: usize = 2048;

/// Length of a process name in `/proc`, which cuts longer ones.
const COMM_MAX: usize = COMM_LEN - 1;

const ROOT_UID: u32 = 0;

/// Same limit as the kernel.
const MAX_SYMLINKS: u32 = 40;

/// Programs without which the machine could not be used or repaired. Rules
/// never block them.
const ESSENTIAL_PROGRAMS: &[&str] = &[
    "/sbin/init",
    "/lib/systemd/systemd",
    "/lib/systemd/systemd-executor",
    "/bin/sh",
    "/bin/bash",
    "/bin/login",
    "/bin/su",
    "/sbin/agetty",
    "/usr/bin/sudo",
    "/usr/bin/systemctl",
    "/usr/sbin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/libexec/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-auth",
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
];

/// Something in the configuration that needs attention.
///
/// `torju run` reports these but still starts. What a rule's path refers to
/// can change at any time, possibly because of an attacker, and one unusable
/// rule must not disable all the others.
#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    /// A rule does not do what it says. `torju check` fails.
    Problem(String),
    /// A rule works, but may be a mistake.
    Note(String),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Problem(text) => write!(f, "problem: {text}"),
            Self::Note(text) => write!(f, "note: {text}"),
        }
    }
}

#[derive(Debug)]
pub struct Policy {
    rules: Vec<CompiledRule>,
    /// Rule index by pattern. See [`pattern`] for the encoding.
    patterns: BTreeMap<Vec<u8>, usize>,
    unresolvable_path: Action,
    /// Patterns of the services to restrict.
    services: BTreeSet<Vec<u8>>,
    /// Like `patterns`, for the programs started by a service.
    service_patterns: BTreeMap<Vec<u8>, usize>,
    findings: Vec<Finding>,
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    action: Action,
    flags: u32,
}

/// What the policy needs to know about the machine.
struct Host {
    essential_programs: Vec<PathBuf>,
    /// Symbolic links are only followed if they belong to this user.
    trusted_uid: u32,
}

impl Policy {
    pub fn compile(config: &Config) -> Self {
        let host = Host {
            essential_programs: ESSENTIAL_PROGRAMS.iter().map(PathBuf::from).collect(),
            trusted_uid: ROOT_UID,
        };
        Self::compile_for(config, &host)
    }

    fn compile_for(config: &Config, host: &Host) -> Self {
        let mut policy = Self {
            rules: Vec::new(),
            patterns: BTreeMap::new(),
            unresolvable_path: config
                .builtin
                .unresolvable_path
                .action()
                .unwrap_or(Action::Allow),
            services: BTreeSet::new(),
            service_patterns: BTreeMap::new(),
            findings: Vec::new(),
        };

        for rule in &config.rules {
            if let Err(error) = policy.add_user_rule(&rule.name, &rule.path, rule.action, host) {
                policy.problem(&rule.name, format_args!("ignored, {error:#}"));
            }
        }
        // Added last, so that a user rule for the same path takes precedence.
        if let Some(action) = config.builtin.world_writable_dirs.action() {
            policy.add_builtin(
                WORLD_WRITABLE_DIRS_RULE,
                action,
                0,
                WORLD_WRITABLE_DIRS,
                host,
            );
        }
        if let Some(action) = config.builtin.memfd.action() {
            let flags = FLAG_EXEMPT_TRUSTED_CALLERS;
            policy.add_builtin(MEMFD_RULE, action, flags, &[MEMFD_PREFIX], host);
        }
        for caller in &config.builtin.trusted_runtimes {
            if !caller.is_absolute() {
                let text = format!("trusted-runtimes: {caller:?} is not an absolute path");
                policy.findings.push(Finding::Problem(text));
            }
        }
        policy.spare_essential_programs(host);
        policy.add_services(config, host);
        policy
    }

    fn add_services(&mut self, config: &Config, host: &Host) {
        // Shells come first: when one program has several roles, as busybox
        // does, treating it as a tool could stop every shell command.
        let lists = [
            (
                SERVICE_SHELLS_RULE,
                config.builtin.service_shells,
                &config.services.shells,
            ),
            (
                SERVICE_TOOLS_RULE,
                config.builtin.service_tools,
                &config.services.tools,
            ),
        ];
        for (name, mode, entries) in lists {
            let Some(action) = mode.action() else {
                continue;
            };
            let index = self.rules.len();
            self.rules.push(CompiledRule {
                name: name.to_owned(),
                action,
                flags: 0,
            });
            for pattern in self.expand_all(name, entries, host) {
                self.service_patterns.entry(pattern).or_insert(index);
            }
        }
        if self.service_patterns.is_empty() {
            return;
        }
        if self.service_patterns.len() > MAX_SERVICE_PATTERNS {
            self.problem("services", "too many shells and tools, some are ignored");
            while self.service_patterns.len() > MAX_SERVICE_PATTERNS {
                self.service_patterns.pop_last();
            }
        }

        let essential: Vec<PathBuf> = host
            .essential_programs
            .iter()
            .filter_map(|program| program.canonicalize().ok())
            .collect();
        for pattern in self.expand_all("services", &config.services.programs, host) {
            // Everything on the machine descends from some of these.
            let conflict = essential
                .iter()
                .find(|program| matches(&pattern, program.as_os_str().as_encoded_bytes()));
            if let Some(program) = conflict {
                let text = format!("{} cannot be restricted", program.display());
                self.problem("services", text);
            } else if self.services.len() < MAX_SERVICES {
                self.services.insert(pattern);
            } else {
                self.problem("services", "too many services, some are ignored");
                break;
            }
        }
    }

    /// Patterns for a list of `[services]`. The literal ones come first.
    fn expand_all(&mut self, name: &str, entries: &[String], host: &Host) -> Vec<Vec<u8>> {
        let mut literal = Vec::new();
        let mut resolved = Vec::new();
        for entry in entries {
            let paths = match expand(entry) {
                Ok(paths) => paths,
                Err(error) => {
                    self.problem(name, format_args!("ignored, {error:#}"));
                    continue;
                }
            };
            for path in paths {
                // A link such as /usr/bin/nc can lead to a program that has
                // another name.
                if !path.ends_with('*')
                    && let Ok(target) = resolve(&path, host.trusted_uid)
                    && target.path != path
                    && let Ok(pattern) = service_pattern(&target.path)
                {
                    resolved.push(pattern);
                }
                match service_pattern(&path) {
                    Ok(pattern) => literal.push(pattern),
                    Err(error) => self.problem(name, error),
                }
            }
        }
        literal.append(&mut resolved);
        literal
    }

    fn problem(&mut self, rule: &str, text: impl fmt::Display) {
        let text = format!("rule \"{rule}\": {text}");
        self.findings.push(Finding::Problem(text));
    }

    fn note(&mut self, rule: &str, text: impl fmt::Display) {
        let text = format!("rule \"{rule}\": {text}");
        self.findings.push(Finding::Note(text));
    }

    fn add_user_rule(&mut self, name: &str, path: &str, action: Action, host: &Host) -> Result<()> {
        ensure!(!name.is_empty(), "the name is empty");
        ensure!(
            !RESERVED_NAMES.contains(&name),
            "the name is reserved for a built-in protection"
        );
        ensure!(
            self.rules.iter().all(|rule| rule.name != name),
            "the name is already used"
        );
        validate(path)?;
        let literal = pattern(path)?;
        ensure!(
            self.patterns.len() + 2 + WORLD_WRITABLE_DIRS.len() * 2 < MAX_PATTERNS,
            "there are too many rules"
        );
        if let Some(&other) = self.patterns.get(&literal) {
            bail!(
                "{path} is already covered by rule \"{}\"",
                self.rules[other].name
            );
        }

        let index = self.rules.len();
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags: 0,
        });
        self.patterns.insert(literal, index);

        // The kernel sees resolved paths, so a rule for a symbolic link must
        // also cover its target.
        let resolved = match resolve(path, host.trusted_uid) {
            Ok(resolved) => resolved,
            Err(error) => {
                self.problem(name, format_args!("cannot resolve {path}: {error:#}"));
                return Ok(());
            }
        };
        match pattern(&resolved.path) {
            Ok(alias) => {
                let owner = *self.patterns.entry(alias).or_insert(index);
                if owner != index {
                    let other = self.rules[owner].name.clone();
                    let target = &resolved.path;
                    self.problem(
                        name,
                        format_args!("{target} is already covered by rule \"{other}\""),
                    );
                }
            }
            Err(error) => self.problem(name, error),
        }
        self.inspect(name, action, &resolved);
        Ok(())
    }

    /// Reports likely mistakes in a rule.
    fn inspect(&mut self, name: &str, action: Action, resolved: &Resolved) {
        let path = &resolved.path;
        if let Some(parent) = &resolved.missing_below {
            self.note(name, format_args!("{path} does not exist"));
            let world_writable = fs::metadata(parent).is_ok_and(|m| m.mode() & 0o002 != 0);
            if action == Action::Allow && world_writable {
                self.note(
                    name,
                    format_args!("any user can create it and run programs from it"),
                );
            }
            return;
        }
        let Ok(metadata) = fs::metadata(path.trim_end_matches('/')) else {
            return;
        };
        match (metadata.is_dir(), path.ends_with('/')) {
            (true, false) => self.problem(
                name,
                format_args!("{path} is a directory, write \"{path}/\" to match its content"),
            ),
            (false, true) if path != "/" => self.problem(
                name,
                format_args!("{path} is not a directory, remove the trailing \"/\""),
            ),
            _ => {}
        }
    }

    fn add_builtin(
        &mut self,
        name: &str,
        action: Action,
        flags: u32,
        prefixes: &[&str],
        host: &Host,
    ) {
        let index = self.rules.len();
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags,
        });
        for prefix in prefixes {
            self.patterns
                .entry(prefix.as_bytes().to_vec())
                .or_insert(index);
            if let Ok(resolved) = resolve(prefix, host.trusted_uid)
                && resolved.path.ends_with('/')
                && let Ok(alias) = pattern(&resolved.path)
            {
                self.patterns.entry(alias).or_insert(index);
            }
        }
    }

    /// Removes the patterns that would block an essential program.
    fn spare_essential_programs(&mut self, host: &Host) {
        for program in &host.essential_programs {
            let Ok(program) = program.canonicalize() else {
                continue;
            };
            while let Some((pattern, index)) = self.find(program.as_os_str().as_encoded_bytes())
                && self.rules[index].action == Action::Block
            {
                self.patterns.remove(&pattern);
                let path = display(&pattern);
                self.problem(
                    &self.rules[index].name.clone(),
                    format_args!(
                        "{path} is ignored, because blocking {} could make this machine unusable",
                        program.display()
                    ),
                );
            }
        }
    }

    /// Patterns and values for the kernel's `RULES` map.
    pub fn kernel_rules(&self) -> impl Iterator<Item = (&[u8], RuleValue)> {
        self.patterns
            .iter()
            .map(|(pattern, &index)| (pattern.as_slice(), self.kernel_value(index)))
    }

    /// Current location of the directories and programs named by a rule, for the
    /// kernel's `MARKED` map. Links are resolved each time, because they may
    /// have changed.
    pub fn marked_paths(&self) -> impl Iterator<Item = (String, RuleValue)> {
        self.patterns
            .iter()
            .filter(|(pattern, _)| pattern.ends_with(b"/") || pattern.ends_with(b"\0"))
            .filter_map(|(pattern, &index)| {
                let resolved = resolve(&display(pattern), ROOT_UID).ok()?;
                let exists = resolved.missing_below.is_none();
                exists.then(|| (resolved.path, self.kernel_value(index)))
            })
    }

    /// Patterns for the kernel's `SERVICES` map.
    pub fn services(&self) -> impl Iterator<Item = &[u8]> {
        self.services.iter().map(Vec::as_slice)
    }

    /// Patterns and values for the kernel's `SERVICE_RULES` map.
    pub fn service_rules(&self) -> impl Iterator<Item = (&[u8], RuleValue)> {
        self.service_patterns
            .iter()
            .map(|(pattern, &index)| (pattern.as_slice(), self.kernel_value(index)))
    }

    /// Programs on this machine that match `service_rules`.
    pub fn service_marked_paths(&self) -> impl Iterator<Item = (String, RuleValue)> {
        self.service_patterns.iter().flat_map(|(pattern, &index)| {
            let value = self.kernel_value(index);
            files_matching(pattern)
                .into_iter()
                .map(move |path| (path, value))
        })
    }

    /// Whether a running process with this name is probably a service.
    pub fn is_service_name(&self, comm: &[u8]) -> bool {
        self.services.iter().any(|pattern| {
            let name = pattern.rsplit(|&b| b == b'/').next().unwrap_or_default();
            match name.strip_suffix(b"\0") {
                Some(name) => comm == &name[..name.len().min(COMM_MAX)],
                None => comm.starts_with(&name[..name.len().min(COMM_MAX)]),
            }
        })
    }

    fn kernel_value(&self, index: usize) -> RuleValue {
        let rule = &self.rules[index];
        RuleValue {
            rule_id: index as u32,
            action: kernel_action(rule.action),
            flags: rule.flags,
        }
    }

    pub fn unresolvable_path_action(&self) -> u32 {
        kernel_action(self.unresolvable_path)
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Name of a rule id reported by the kernel side.
    pub fn rule_name(&self, id: u32) -> &str {
        if id == RULE_UNRESOLVABLE_PATH {
            return UNRESOLVABLE_PATH_RULE;
        }
        self.rules
            .get(id as usize)
            .map_or("unknown", |rule| rule.name.as_str())
    }

    /// Path, action and rule name of each entry, for display.
    pub fn describe(&self) -> impl Iterator<Item = (String, Action, &str)> {
        self.patterns.iter().map(|(pattern, &index)| {
            let rule = &self.rules[index];
            (display(pattern), rule.action, rule.name.as_str())
        })
    }

    /// Name and action of each service protection, for display.
    pub fn describe_services(&self) -> impl Iterator<Item = (Action, &str)> {
        self.rules
            .iter()
            .filter(|rule| [SERVICE_TOOLS_RULE, SERVICE_SHELLS_RULE].contains(&rule.name.as_str()))
            .map(|rule| (rule.action, rule.name.as_str()))
    }

    /// Finds the pattern for a path the way the kernel's trie does.
    fn find(&self, path: &[u8]) -> Option<(Vec<u8>, usize)> {
        let mut path = path.to_vec();
        path.push(0);
        self.patterns
            .iter()
            .filter(|(pattern, _)| path.starts_with(pattern))
            .max_by_key(|(pattern, _)| pattern.len())
            .map(|(pattern, &index)| (pattern.clone(), index))
    }
}

/// Canonical paths of the programs that rules never block.
pub fn essential_programs() -> impl Iterator<Item = PathBuf> {
    ESSENTIAL_PROGRAMS
        .iter()
        .filter_map(|program| Path::new(program).canonicalize().ok())
}

fn kernel_action(action: Action) -> u32 {
    match action {
        Action::Allow => ACTION_ALLOW,
        Action::Alert => ACTION_ALERT,
        Action::Block => ACTION_BLOCK,
    }
}

/// Encodes a path as the bytes a program's path must start with to match.
///
/// Directories end with `/` and match everything below them. Programs include
/// the terminating NUL, so that `/usr/bin/nc` does not match `/usr/bin/ncat`.
fn pattern(path: &str) -> Result<Vec<u8>> {
    let mut pattern = path.as_bytes().to_vec();
    if !path.ends_with('/') {
        pattern.push(0);
    }
    ensure!(
        pattern.len() <= RULE_PATH_LEN,
        "{path} is too long, at most {RULE_PATH_LEN} bytes are supported"
    );
    Ok(pattern)
}

/// Paths that an entry of `[services]` stands for.
fn expand(entry: &str) -> Result<Vec<String>> {
    let name = entry.strip_suffix('*').unwrap_or(entry);
    ensure!(!name.is_empty(), "{entry:?} matches everything");
    if name.contains('/') {
        validate(name)?;
        ensure!(
            !entry.ends_with('/') && !name.ends_with('/'),
            "{entry:?} is not a program"
        );
        return Ok(vec![entry.to_owned()]);
    }
    validate(&format!("/{name}"))?;
    Ok(PROGRAM_DIRS
        .iter()
        .map(|dir| format!("{dir}/{entry}"))
        .collect())
}

/// Like [`pattern`], with support for a final `*`.
fn service_pattern(path: &str) -> Result<Vec<u8>> {
    match path.strip_suffix('*') {
        Some(prefix) => {
            ensure!(prefix.len() <= RULE_PATH_LEN, "{path} is too long");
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

/// Existing files that match a pattern of [`service_pattern`]. Links are left
/// out: their targets matter, and have a pattern of their own.
fn files_matching(pattern: &[u8]) -> Vec<String> {
    let path = display(pattern);
    if pattern.ends_with(b"\0") {
        let is_file = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        return is_file.then_some(path).into_iter().collect();
    }
    let Some((dir, _)) = path.rsplit_once('/') else {
        return Vec::new();
    };
    // The directory itself can be a link, such as /bin.
    let Ok(real) = Path::new(dir).canonicalize() else {
        return Vec::new();
    };
    if real != Path::new(dir) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.path().into_os_string().into_string().ok())
        .filter(|file| file.starts_with(&path))
        .collect()
}

fn display(pattern: &[u8]) -> String {
    String::from_utf8_lossy(pattern.strip_suffix(b"\0").unwrap_or(pattern)).into_owned()
}

fn validate(path: &str) -> Result<()> {
    ensure!(path.starts_with('/'), "{path:?} is not an absolute path");
    ensure!(!path.contains('\0'), "{path:?} contains a NUL byte");
    ensure!(
        path.trim() == path,
        "{path:?} starts or ends with white space"
    );
    ensure!(
        !path.contains(['*', '?']),
        "{path:?} contains a wildcard, which is not supported"
    );
    ensure!(
        !path.starts_with(MEMFD_PREFIX),
        "use the memfd protection for programs in memory"
    );
    ensure!(
        !path.contains("//") && !path.split('/').any(|part| part == "." || part == ".."),
        "{path:?} must not contain \"//\", \".\" or \"..\""
    );
    Ok(())
}

struct Resolved {
    path: String,
    /// Deepest existing directory, if the path does not exist.
    missing_below: Option<PathBuf>,
}

/// Resolves the symbolic links in `path`, as far as it exists, keeping the
/// trailing `/` of directories.
///
/// Links that do not belong to `trusted_uid` are refused. Otherwise their owner
/// could make a rule apply to a directory of their choice.
fn resolve(path: &str, trusted_uid: u32) -> Result<Resolved> {
    let mut resolved = PathBuf::from("/");
    let mut missing_below = None;
    let mut links = 0;
    let mut pending: VecDeque<OsString> = names(Path::new(path)).collect();

    while let Some(name) = pending.pop_front() {
        if name == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&name);
        if missing_below.is_some() {
            resolved = next;
            continue;
        }
        match fs::symlink_metadata(&next) {
            Ok(metadata) if metadata.is_symlink() => {
                ensure!(
                    metadata.uid() == trusted_uid,
                    "{} is a symbolic link that does not belong to root",
                    next.display()
                );
                links += 1;
                ensure!(links <= MAX_SYMLINKS, "too many symbolic links");
                let target = fs::read_link(&next)?;
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                for name in names(&target).collect::<Vec<_>>().into_iter().rev() {
                    pending.push_front(name);
                }
            }
            Ok(_) => resolved = next,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing_below = Some(resolved);
                resolved = next;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot access {}", next.display()));
            }
        }
    }

    if path.ends_with('/') && resolved != Path::new("/") {
        resolved.as_mut_os_string().push("/");
    }
    let path = resolved
        .into_os_string()
        .into_string()
        .map_err(|path| anyhow::anyhow!("{path:?} is not valid UTF-8"))?;
    Ok(Resolved {
        path,
        missing_below,
    })
}

/// Names in a path, including `..` but not `/` or `.`.
fn names(path: &Path) -> impl Iterator<Item = OsString> {
    path.components().filter_map(|component| match component {
        Component::Normal(name) => Some(name.to_owned()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(config: &str) -> Policy {
        compile_with(config, &[])
    }

    fn compile_with(config: &str, essential: &[&str]) -> Policy {
        let host = Host {
            essential_programs: essential.iter().map(PathBuf::from).collect(),
            // The test creates its own links.
            trusted_uid: fs::metadata("/proc/self").unwrap().uid(),
        };
        Policy::compile_for(&toml::from_str(config).unwrap(), &host)
    }

    fn rule(name: &str, path: &str, action: &str) -> String {
        format!("[[rule]]\nname = {name:?}\npath = {path:?}\naction = {action:?}\n")
    }

    fn matched<'a>(policy: &'a Policy, path: &str) -> Option<(&'a str, Action)> {
        policy.find(path.as_bytes()).map(|(_, index)| {
            let rule = &policy.rules[index];
            (rule.name.as_str(), rule.action)
        })
    }

    fn problems(policy: &Policy) -> usize {
        let is_problem = |f: &&Finding| matches!(f, Finding::Problem(_));
        policy.findings.iter().filter(is_problem).count()
    }

    /// A directory that is removed when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("torju-{name}-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir.canonicalize().unwrap())
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn defaults_block_temporary_directories_and_memfd() {
        let policy = compile("");
        for path in ["/tmp/x", "/tmp/a/b", "/var/tmp/x", "/dev/shm/x"] {
            assert_eq!(
                matched(&policy, path),
                Some(("world-writable-dirs", Action::Block)),
                "{path}"
            );
        }
        assert_eq!(
            matched(&policy, "/memfd:x (deleted)"),
            Some(("memfd", Action::Block))
        );
        for path in ["/usr/bin/ls", "/tmpfoo/x", "/home/u/tmp/x"] {
            assert_eq!(matched(&policy, path), None, "{path}");
        }
        assert_eq!(policy.findings, []);
    }

    #[test]
    fn longest_prefix_wins() {
        let policy = compile(&rule("ci", "/tmp/torju-test-ci/", "allow"));
        assert_eq!(
            matched(&policy, "/tmp/torju-test-ci/build"),
            Some(("ci", Action::Allow))
        );
        assert_eq!(
            matched(&policy, "/tmp/torju-test-cix"),
            Some(("world-writable-dirs", Action::Block))
        );
    }

    #[test]
    fn user_rules_override_builtins_for_the_same_path() {
        let policy = compile(&rule("lenient", "/var/tmp/", "alert"));
        assert_eq!(
            matched(&policy, "/var/tmp/x"),
            Some(("lenient", Action::Alert))
        );
        assert_eq!(
            matched(&policy, "/tmp/x"),
            Some(("world-writable-dirs", Action::Block))
        );
    }

    #[test]
    fn program_rules_match_exactly() {
        let policy = compile(&rule("nc", "/opt/torju-test/nc", "block"));
        assert!(matched(&policy, "/opt/torju-test/nc").is_some());
        assert!(matched(&policy, "/opt/torju-test/ncat").is_none());
    }

    #[test]
    fn rules_cover_the_target_of_symbolic_links() {
        let dir = TempDir::new("links");
        fs::create_dir(dir.path("target")).unwrap();
        std::os::unix::fs::symlink("target", dir.path("link")).unwrap();

        // The last part does not exist yet.
        let policy = compile(&rule("r", &dir.path("link/app/"), "alert"));
        assert_eq!(
            matched(&policy, &dir.path("target/app/x")),
            Some(("r", Action::Alert))
        );
        assert_eq!(problems(&policy), 0);
    }

    #[test]
    fn links_of_other_users_are_not_followed() {
        let dir = TempDir::new("foreign");
        std::os::unix::fs::symlink("/usr", dir.path("link")).unwrap();
        let uid = fs::metadata(&dir.0).unwrap().uid();
        assert!(resolve(&dir.path("link/"), uid).is_ok());
        assert!(resolve(&dir.path("link/"), uid + 1).is_err());
    }

    #[test]
    fn link_loops_end() {
        let dir = TempDir::new("loop");
        std::os::unix::fs::symlink("loop", dir.path("loop")).unwrap();
        assert_eq!(
            problems(&compile(&rule("r", &dir.path("loop"), "block"))),
            1
        );
    }

    #[test]
    fn invalid_rules_are_skipped_and_reported() {
        let long = format!("/{}", "a".repeat(RULE_PATH_LEN));
        for path in [
            "",
            "tmp/x",
            "/a//b",
            "/a/../b",
            "/a/./b",
            "/home/*/bin/",
            "/a ",
            "/memfd:",
            &long,
        ] {
            let config = rule("bad", path, "block") + &rule("good", "/opt/good", "block");
            let policy = compile(&config);
            assert_eq!(problems(&policy), 1, "{path:?}");
            assert!(matched(&policy, "/opt/good").is_some(), "{path:?}");
            assert!(matched(&policy, "/tmp/x").is_some(), "{path:?}");
        }
        for (first, second) in [
            (("r", "/opt/a"), ("r", "/opt/b")),
            (("a", "/opt/a"), ("b", "/opt/a")),
            (("a", "/opt/a"), ("memfd", "/opt/b")),
        ] {
            let config = rule(first.0, first.1, "block") + &rule(second.0, second.1, "allow");
            assert_eq!(problems(&compile(&config)), 1, "{second:?}");
        }
    }

    #[test]
    fn a_directory_replaced_by_a_file_does_not_disable_the_rule() {
        let dir = TempDir::new("replaced");
        fs::write(dir.path("up"), "").unwrap();
        let policy = compile(&rule("up", &dir.path("up/"), "alert"));
        assert_eq!(problems(&policy), 1);
        assert_eq!(
            matched(&policy, &dir.path("up/x")),
            Some(("up", Action::Alert))
        );
    }

    #[test]
    fn essential_programs_are_never_blocked() {
        for path in ["/", "/usr/", "/bin/sh"] {
            let policy = compile_with(&rule("r", path, "block"), &["/bin/sh"]);
            let sh = Path::new("/bin/sh").canonicalize().unwrap();
            assert_eq!(matched(&policy, sh.to_str().unwrap()), None, "{path}");
            assert!(problems(&policy) > 0, "{path}");
            assert!(matched(&policy, "/tmp/x").is_some(), "{path}");
        }
        assert_eq!(
            problems(&compile_with(&rule("r", "/usr/", "alert"), &["/bin/sh"])),
            0
        );
    }

    fn service_rule<'a>(policy: &'a Policy, path: &str) -> Option<&'a str> {
        policy
            .service_patterns
            .iter()
            .filter(|(pattern, _)| matches(pattern, path.as_bytes()))
            .max_by_key(|(pattern, _)| pattern.len())
            .map(|(_, &index)| policy.rules[index].name.as_str())
    }

    #[test]
    fn default_services_and_their_programs() {
        let policy = compile("");
        for (path, rule) in [
            ("/usr/bin/wget", Some("service-tools")),
            ("/usr/local/bin/curl", Some("service-tools")),
            ("/usr/lib64/ld-linux-x86-64.so.2", Some("service-tools")),
            ("/usr/bin/dash", Some("service-shells")),
            ("/usr/bin/python3.13", Some("service-shells")),
            ("/bin/busybox", Some("service-shells")),
            ("/usr/bin/curlew", None),
            ("/usr/bin/convert", None),
        ] {
            assert_eq!(service_rule(&policy, path), rule, "{path}");
        }
        let is_service = |path: &str| policy.services().any(|p| matches(p, path.as_bytes()));
        assert!(is_service("/usr/sbin/php-fpm8.4"));
        assert!(is_service("/usr/sbin/nginx"));
        // The command line version is used by administrators and cron jobs.
        assert!(!is_service("/usr/bin/php8.4"));
        assert!(!is_service("/usr/sbin/nginx-helper"));
    }

    #[test]
    fn service_processes_are_recognised_by_name() {
        let policy = compile("[services]\nprograms = [\"/opt/a-very-long-service\", \"php-fpm*\"]");
        assert!(policy.is_service_name(b"a-very-long-ser"));
        assert!(policy.is_service_name(b"php-fpm8.4"));
        assert!(!policy.is_service_name(b"php"));
        assert!(!policy.is_service_name(b""));
    }

    #[test]
    fn essential_programs_cannot_be_services() {
        for entry in ["sh", "/bin/sh", "/usr/*", "*"] {
            let config = format!("[services]\nprograms = [{entry:?}, \"nginx\"]");
            // Unlike in the other tests, the links belong to root.
            let host = Host {
                essential_programs: vec!["/bin/sh".into()],
                trusted_uid: 0,
            };
            let policy = Policy::compile_for(&toml::from_str(&config).unwrap(), &host);
            let sh = Path::new("/bin/sh").canonicalize().unwrap();
            let sh = sh.to_str().unwrap().as_bytes();
            assert!(!policy.services().any(|p| matches(p, sh)), "{entry}");
            assert!(problems(&policy) > 0, "{entry}");
            assert!(!policy.services.is_empty(), "{entry}");
        }
    }

    #[test]
    fn disabled_service_protections_restrict_nothing() {
        let policy = compile("[builtin]\nservice-tools = \"off\"\nservice-shells = \"off\"");
        assert_eq!(policy.services().count(), 0);
        assert_eq!(policy.service_rules().count(), 0);
    }

    #[test]
    fn risky_allow_rules_are_noted() {
        let policy = compile(&rule("ci", "/tmp/torju-test-missing/", "allow"));
        assert_eq!(policy.findings.len(), 2, "{:?}", policy.findings);
        assert_eq!(problems(&policy), 0);
    }
}
