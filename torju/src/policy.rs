//! Turns the configuration into the rule table enforced by the kernel side.

use std::{
    collections::{BTreeMap, VecDeque},
    ffi::OsString,
    fmt, fs, io,
    os::unix::fs::MetadataExt as _,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context as _, Error, Result, ensure};
use torju_common::{
    ACTION_ALERT, ACTION_ALLOW, ACTION_BLOCK, FLAG_EXEMPT_ROOT_IN_LOADER,
    FLAG_EXEMPT_TRUSTED_CALLERS, RULE_PATH_LEN, RULE_SERVICE_FILES, RULE_TOO_MANY_THREADS,
    RULE_UNRESOLVABLE_PATH, RuleValue,
};

use crate::{
    config::{Action, Config, Mode},
    files::FilePolicy,
    services::{Restrictions, ServicePolicy},
};

/// Capacity of the kernel's `RULES` map.
const MAX_PATTERNS: usize = 1024;

const WORLD_WRITABLE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// The kernel names every memfd `/memfd:<name> (deleted)`.
const MEMFD_PREFIX: &str = "/memfd:";

const WORLD_WRITABLE_DIRS_RULE: &str = "world-writable-dirs";
const MEMFD_RULE: &str = "memfd";
const UNRESOLVABLE_PATH_RULE: &str = "unresolvable-path";
const TOO_MANY_THREADS_RULE: &str = "too-many-service-threads";
const SERVICE_TOOLS_RULE: &str = "service-tools";
const SERVICE_SHELLS_RULE: &str = "service-shells";
pub const SERVICE_FILES_RULE: &str = "service-files";

const RESERVED_NAMES: &[&str] = &[
    WORLD_WRITABLE_DIRS_RULE,
    MEMFD_RULE,
    UNRESOLVABLE_PATH_RULE,
    TOO_MANY_THREADS_RULE,
    SERVICE_TOOLS_RULE,
    SERVICE_SHELLS_RULE,
    SERVICE_FILES_RULE,
];

const ROOT_UID: u32 = 0;

/// Same limit as the kernel.
const MAX_SYMLINKS: usize = 40;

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
    host: Host,
    /// The index of a rule is its id, which events refer to, so it must not change.
    rules: Vec<CompiledRule>,
    /// The paths of the rules. If several rules cover the same, the first one applies.
    paths: Vec<RulePath>,
    /// Rule index by pattern, for the paths and what they currently lead to. See
    /// [`pattern`] for the encoding.
    patterns: BTreeMap<Vec<u8>, usize>,
    /// The essential programs that were found, and what they led to the last time.
    essential: BTreeMap<PathBuf, PathBuf>,
    unresolvable_path: Action,
    services: ServicePolicy,
    /// What services must not change, and what happens if they try. `None` if this
    /// is off.
    service_files: Option<(Action, FilePolicy)>,
    /// The strictest action for what applications start or change.
    app_action_limit: Action,
    findings: Vec<Finding>,
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    action: Action,
    flags: u32,
}

#[derive(Debug)]
struct RulePath {
    path: String,
    pattern: Vec<u8>,
    /// Index of the rule.
    rule: usize,
    is_builtin: bool,
    /// What the last successful lookup gave. `None` if the path itself is all that is
    /// known.
    target: Option<Resolved>,
}

/// What the policy needs to know about the machine.
#[derive(Debug)]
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
        Self::compile_for(config, host)
    }

    fn compile_for(config: &Config, host: Host) -> Self {
        let mut policy = Self {
            host,
            rules: Vec::new(),
            paths: Vec::new(),
            patterns: BTreeMap::new(),
            essential: BTreeMap::new(),
            unresolvable_path: config
                .builtin
                .unresolvable_path
                .action()
                .unwrap_or(Action::Allow),
            services: ServicePolicy::default(),
            service_files: None,
            app_action_limit: config
                .builtin
                .service_apps
                .action()
                .unwrap_or(Action::Allow),
            findings: Vec::new(),
        };

        for rule in &config.rules {
            if let Err(error) = policy.add_user_rule(&rule.name, &rule.path, rule.action) {
                let finding = problem(&rule.name, format_args!("ignored, {error:#}"));
                policy.findings.push(finding);
            }
        }
        // Added last, so that a user rule for the same path takes precedence.
        if let Some(action) = config.builtin.world_writable_dirs.action() {
            // dracut runs ldd in /var/tmp on what it puts into an initramfs. If that fails,
            // it leaves out the libraries without an error, and the system cannot boot.
            let flags = FLAG_EXEMPT_ROOT_IN_LOADER;
            policy.add_builtin(WORLD_WRITABLE_DIRS_RULE, action, flags, WORLD_WRITABLE_DIRS);
        }
        if let Some(action) = config.builtin.memfd.action() {
            let flags = FLAG_EXEMPT_TRUSTED_CALLERS;
            policy.add_builtin(MEMFD_RULE, action, flags, &[MEMFD_PREFIX]);
        }
        for caller in &config.builtin.trusted_runtimes {
            if !caller.is_absolute() {
                let text = format!("trusted-runtimes: {caller:?} is not an absolute path");
                policy.findings.push(Finding::Problem(text));
            }
        }
        let findings = policy.look_up();
        policy.findings.extend(findings);
        policy.add_services(config);
        let restrictions = policy.restrictions();
        policy.findings.extend(restrictions.findings);
        policy
    }

    fn add_services(&mut self, config: &Config) {
        let mut value = |name: &str, mode: Mode| {
            mode.action().map(|action| {
                self.rules.push(CompiledRule {
                    name: name.to_owned(),
                    action,
                    flags: 0,
                });
                self.kernel_value(self.rules.len() - 1)
            })
        };
        let shells = value(SERVICE_SHELLS_RULE, config.builtin.service_shells);
        let tools = value(SERVICE_TOOLS_RULE, config.builtin.service_tools);
        self.service_files = config.builtin.service_files.action().map(|action| {
            let list = &config.services.files;
            let files = FilePolicy::new(list, self.host.trusted_uid, &mut self.findings);
            (action, files)
        });
        if shells.is_none() && tools.is_none() && self.service_files.is_none() {
            return;
        }
        let essential = self
            .host
            .essential_programs
            .iter()
            .filter_map(|program| program.canonicalize().ok())
            .collect();
        self.services = ServicePolicy::new(
            &config.services,
            config.builtin.service_apps.action().is_some(),
            shells,
            tools,
            essential,
            self.host.trusted_uid,
            &mut self.findings,
        );
    }

    /// What the `service-*` protections currently apply to.
    ///
    /// A rule that allows or reports a program is also an exception from these.
    /// A rule for a directory is not: a service may be able to write to it.
    pub fn restrictions(&self) -> Restrictions {
        let exceptions = self
            .targets()
            .filter(|(target, _)| !target.path.ends_with('/'))
            .filter(|&(_, index)| self.rules[index].action != Action::Block)
            .map(|(target, _)| target.path.clone());
        self.services.resolve(exceptions)
    }

    fn add_user_rule(&mut self, name: &str, path: &str, action: Action) -> Result<()> {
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
        self.paths.push(RulePath {
            path: path.to_owned(),
            pattern: pattern(path)?,
            rule: self.rules.len(),
            is_builtin: false,
            target: None,
        });
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags: 0,
        });
        Ok(())
    }

    fn add_builtin(&mut self, name: &str, action: Action, flags: u32, prefixes: &[&str]) {
        let index = self.rules.len();
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags,
        });
        self.paths.extend(prefixes.iter().map(|&prefix| RulePath {
            path: prefix.to_owned(),
            // Not a program, even without a final `/`.
            pattern: prefix.as_bytes().to_vec(),
            rule: index,
            is_builtin: true,
            target: None,
        }));
    }

    /// Looks up again what the paths of the rules lead to, because links may have changed.
    /// Returns likely mistakes in the rules, also those that are known.
    pub fn look_up(&mut self) -> Vec<Finding> {
        let mut findings = Vec::new();
        self.patterns.clear();
        for path in &mut self.paths {
            let problems = path.look_up(&self.rules, self.host.trusted_uid, &mut self.patterns);
            if !path.is_builtin {
                findings.extend(problems);
            }
        }
        self.spare_essential_programs(&mut findings);
        findings
    }

    /// Removes the patterns that would block an essential program.
    fn spare_essential_programs(&mut self, findings: &mut Vec<Finding>) {
        for program in &self.host.essential_programs {
            // One that is missing may be about to come back, and must run then.
            if let Ok(target) = program.canonicalize() {
                self.essential.insert(program.clone(), target);
            }
        }
        for program in self.essential.values() {
            let path = program.as_os_str().as_encoded_bytes();
            while let Some((pattern, index)) = find(&self.patterns, path)
                && self.rules[index].action == Action::Block
            {
                self.patterns.remove(&pattern);
                let path = display(&pattern);
                findings.push(problem(
                    &self.rules[index].name,
                    format_args!(
                        "{path} is ignored, because blocking {} could make this machine unusable",
                        program.display()
                    ),
                ));
            }
        }
    }

    /// What the paths of the rules currently lead to, with the index of the rule. Without
    /// those that are ignored.
    fn targets(&self) -> impl Iterator<Item = (&Resolved, usize)> {
        self.paths
            .iter()
            .filter(|path| self.patterns.get(&path.pattern) == Some(&path.rule))
            .filter_map(|path| Some((path.target.as_ref()?, path.rule)))
    }

    /// Patterns and values for the kernel's `RULES` map.
    pub fn kernel_rules(&self) -> impl Iterator<Item = (Vec<u8>, RuleValue)> {
        self.patterns
            .iter()
            .map(|(pattern, &index)| (pattern.clone(), self.kernel_value(index)))
    }

    /// Current location of the directories and programs named by a rule, for the
    /// kernel's `MARKED` map.
    pub fn marked_paths(&self) -> impl Iterator<Item = (String, RuleValue)> {
        self.targets()
            .filter(|(target, _)| target.missing_below.is_none())
            .map(|(target, index)| (target.path.clone(), self.kernel_value(index)))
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

    pub fn app_action_limit(&self) -> Action {
        self.app_action_limit
    }

    pub fn service_files(&self) -> Option<&(Action, FilePolicy)> {
        self.service_files.as_ref()
    }

    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// Name of a rule id reported by the kernel side.
    pub fn rule_name(&self, id: u32) -> &str {
        if id == RULE_UNRESOLVABLE_PATH {
            return UNRESOLVABLE_PATH_RULE;
        }
        if id == RULE_TOO_MANY_THREADS {
            return TOO_MANY_THREADS_RULE;
        }
        if id == RULE_SERVICE_FILES {
            return SERVICE_FILES_RULE;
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

    /// Action and name of a rule for services, or `None` for an exception.
    pub fn service_rule(&self, value: RuleValue) -> Option<(Action, &str)> {
        let rule = self.rules.get(value.rule_id as usize)?;
        (value.action != ACTION_ALLOW).then_some((rule.action, rule.name.as_str()))
    }
}

impl RulePath {
    /// Adds the patterns of this path and of what it currently leads to, unless an earlier
    /// path covers them. Returns likely mistakes.
    fn look_up(
        &mut self,
        rules: &[CompiledRule],
        trusted_uid: u32,
        patterns: &mut BTreeMap<Vec<u8>, usize>,
    ) -> Vec<Finding> {
        let CompiledRule { name, action, .. } = &rules[self.rule];
        let path = &self.path;
        let mut findings = Vec::new();
        if !self.is_builtin {
            let owner = patterns.get(&self.pattern);
            let reason = if patterns.len() + 2 + WORLD_WRITABLE_DIRS.len() * 2 >= MAX_PATTERNS {
                Some("there are too many rules".to_owned())
            } else {
                owner.map(|&other| already_covered(path, &rules[other]))
            };
            if let Some(reason) = reason {
                self.target = None;
                return vec![problem(name, format_args!("ignored, {reason}"))];
            }
        }
        patterns.entry(self.pattern.clone()).or_insert(self.rule);
        if path == MEMFD_PREFIX {
            return findings;
        }

        // The kernel sees resolved paths, so a rule for a symbolic link must
        // also cover its target.
        match resolve(path, trusted_uid) {
            Ok(target) => self.target = Some(target),
            Err(error) => {
                let text = format_args!("cannot resolve {path}: {error:#}");
                findings.push(problem(name, text));
                // Others may be able to cause such an error, for example with a filesystem
                // that only they can read. The rule then goes on as before.
                if !is_temporary(&error) {
                    self.target = None;
                }
            }
        }
        let Some(target) = &self.target else {
            return findings;
        };
        match pattern(&target.path) {
            Ok(alias) => {
                let owner = *patterns.entry(alias).or_insert(self.rule);
                if owner != self.rule {
                    let text = already_covered(&target.path, &rules[owner]);
                    findings.push(problem(name, text));
                }
            }
            Err(error) => findings.push(problem(name, error)),
        }
        findings.extend(inspect(name, *action, target));
        findings
    }
}

fn already_covered(path: &str, rule: &CompiledRule) -> String {
    format!("{path} is already covered by rule \"{}\"", rule.name)
}

/// Whether something may exist, but could not be looked up.
fn is_temporary(error: &Error) -> bool {
    error.downcast_ref::<io::Error>().is_some_and(|error| {
        !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    })
}

/// Finds likely mistakes in a rule.
fn inspect(name: &str, action: Action, target: &Resolved) -> Vec<Finding> {
    let path = &target.path;
    if let Some(parent) = &target.missing_below {
        let mut findings = vec![note(name, format_args!("{path} does not exist"))];
        let world_writable = fs::metadata(parent).is_ok_and(|m| m.mode() & 0o002 != 0);
        if action == Action::Allow && world_writable {
            let text = "any user can create it and run programs from it";
            findings.push(note(name, text));
        }
        return findings;
    }
    let Ok(metadata) = fs::metadata(path.trim_end_matches('/')) else {
        return Vec::new();
    };
    match (metadata.is_dir(), path.ends_with('/')) {
        (true, false) => vec![problem(
            name,
            format_args!("{path} is a directory, write \"{path}/\" to match its content"),
        )],
        (false, true) if path != "/" => vec![problem(
            name,
            format_args!("{path} is not a directory, remove the trailing \"/\""),
        )],
        _ => Vec::new(),
    }
}

fn problem(rule: &str, text: impl fmt::Display) -> Finding {
    Finding::Problem(format!("rule \"{rule}\": {text}"))
}

fn note(rule: &str, text: impl fmt::Display) -> Finding {
    Finding::Note(format!("rule \"{rule}\": {text}"))
}

/// Finds the pattern for a path the way the kernel's trie does.
fn find(patterns: &BTreeMap<Vec<u8>, usize>, path: &[u8]) -> Option<(Vec<u8>, usize)> {
    let mut path = path.to_vec();
    path.push(0);
    patterns
        .iter()
        .filter(|(pattern, _)| path.starts_with(pattern))
        .max_by_key(|(pattern, _)| pattern.len())
        .map(|(pattern, &index)| (pattern.clone(), index))
}

/// The programs that rules never block. Their paths can lead through links.
pub fn essential_programs() -> impl Iterator<Item = &'static Path> {
    ESSENTIAL_PROGRAMS.iter().map(Path::new)
}

pub fn kernel_action(action: Action) -> u32 {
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
pub fn pattern(path: &str) -> Result<Vec<u8>> {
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

fn display(pattern: &[u8]) -> String {
    String::from_utf8_lossy(pattern.strip_suffix(b"\0").unwrap_or(pattern)).into_owned()
}

pub fn validate(path: &str) -> Result<()> {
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

#[derive(Debug)]
pub struct Resolved {
    pub path: String,
    /// Deepest existing directory, if the path does not exist.
    missing_below: Option<PathBuf>,
    /// The symbolic links on the way.
    pub links: Vec<PathBuf>,
}

/// Resolves the symbolic links in `path`, as far as it exists, keeping the
/// trailing `/` of directories.
///
/// Links that do not belong to `trusted_uid` are refused. Otherwise their owner
/// could make a rule apply to a directory of their choice.
pub fn resolve(path: &str, trusted_uid: u32) -> Result<Resolved> {
    let mut resolved = PathBuf::from("/");
    let mut missing_below = None;
    let mut links = Vec::new();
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
                ensure!(links.len() < MAX_SYMLINKS, "too many symbolic links");
                let target = fs::read_link(&next)?;
                links.push(next);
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
        links,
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
        Policy::compile_for(&toml::from_str(config).unwrap(), host)
    }

    fn rule(name: &str, path: &str, action: &str) -> String {
        format!("[[rule]]\nname = {name:?}\npath = {path:?}\naction = {action:?}\n")
    }

    fn matched<'a>(policy: &'a Policy, path: &str) -> Option<(&'a str, Action)> {
        find(&policy.patterns, path.as_bytes()).map(|(_, index)| {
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

    /// Rules for `dir/`, `tool` and `old/other`. The first two are links to `old/` and
    /// `old/tool`.
    fn policy_with_links(name: &str) -> (TempDir, Policy) {
        let dir = TempDir::new(name);
        for name in ["old", "new"] {
            fs::create_dir(dir.path(name)).unwrap();
            fs::write(dir.path(&format!("{name}/tool")), "").unwrap();
        }
        fs::write(dir.path("old/other"), "").unwrap();
        switch_links(&dir, "old");
        let policy = compile(
            &("[builtin]\nworld-writable-dirs = \"off\"\n".to_owned()
                + &rule("dir", &dir.path("dir/"), "allow")
                + &rule("tool", &dir.path("tool"), "alert")
                + &rule("other", &dir.path("old/other"), "block")),
        );
        assert_eq!(policy.findings, []);
        (dir, policy)
    }

    fn switch_links(dir: &TempDir, target: &str) {
        for (link, target) in [("dir", target), ("tool", &format!("{target}/tool"))] {
            let _ = fs::remove_file(dir.path(link));
            std::os::unix::fs::symlink(target, dir.path(link)).unwrap();
        }
    }

    /// The names of the rules for these files, which do not have to exist.
    fn names(policy: &Policy, dir: &TempDir, files: [&str; 3]) -> [Option<String>; 3] {
        files.map(|file| matched(policy, &dir.path(file)).map(|(name, _)| name.to_owned()))
    }

    #[test]
    fn rules_follow_links_that_change() {
        let (dir, mut policy) = policy_with_links("switched");
        let name = |name: &str| Some(name.to_owned());
        let marks = |policy: &Policy| -> Vec<(String, u32)> {
            let marks = policy.marked_paths();
            marks.map(|(path, value)| (path, value.rule_id)).collect()
        };
        let other = (dir.path("old/other"), 2);
        let old = ["old/x", "old/tool", "old/other"];
        let new = ["new/x", "new/tool", "new/other"];
        assert_eq!(
            names(&policy, &dir, old),
            [name("dir"), name("tool"), name("other")]
        );
        assert_eq!(names(&policy, &dir, new), [None, None, None]);
        let expected = [
            (dir.path("old/"), 0),
            (dir.path("old/tool"), 1),
            other.clone(),
        ];
        assert_eq!(marks(&policy), expected);

        switch_links(&dir, "new");
        assert_eq!(policy.look_up(), []);
        assert_eq!(names(&policy, &dir, old), [None, None, name("other")]);
        assert_eq!(
            names(&policy, &dir, new),
            [name("dir"), name("tool"), name("dir")]
        );
        let expected = [(dir.path("new/"), 0), (dir.path("new/tool"), 1), other];
        assert_eq!(marks(&policy), expected);

        // A link that is gone leads nowhere.
        fs::remove_file(dir.path("dir")).unwrap();
        assert_eq!(policy.look_up().len(), 1);
        assert_eq!(names(&policy, &dir, new), [None, name("tool"), None]);
    }

    #[test]
    fn a_failed_lookup_changes_nothing() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, mut policy) = policy_with_links("failed");
        let patterns = policy.patterns.clone();
        // For root, this is not an error.
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o000)).unwrap();
        let findings = policy.look_up();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(findings.len() == 3 || findings.is_empty(), "{findings:?}");
        assert_eq!(policy.patterns, patterns);
    }

    #[test]
    fn rules_that_were_covered_apply_after_a_change() {
        let (dir, _) = policy_with_links("covered");
        let mut policy = compile(
            &(rule("link", &dir.path("dir/"), "block")
                + &rule("direct", &dir.path("old/"), "alert")),
        );
        assert_eq!(problems(&policy), 1);
        assert_eq!(
            matched(&policy, &dir.path("old/x")),
            Some(("link", Action::Block))
        );
        switch_links(&dir, "new");
        assert_eq!(policy.look_up(), []);
        assert_eq!(
            matched(&policy, &dir.path("old/x")),
            Some(("direct", Action::Alert))
        );
        assert_eq!(
            matched(&policy, &dir.path("new/x")),
            Some(("link", Action::Block))
        );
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

    #[test]
    fn services_are_only_followed_if_something_applies_to_them() {
        let off = |names: &[&str]| {
            let lines = names.iter().map(|name| format!("{name} = \"off\"\n"));
            compile(&format!("[builtin]\n{}", lines.collect::<String>()))
        };
        let policy = off(&["service-tools", "service-shells"]);
        assert!(policy.service_files().is_some());
        assert!(!policy.restrictions().programs.is_empty());
        let policy = off(&["service-tools", "service-shells", "service-files"]);
        assert!(policy.service_files().is_none());
        assert!(policy.restrictions().programs.is_empty());
    }

    #[test]
    fn risky_allow_rules_are_noted() {
        let policy = compile(&rule("ci", "/tmp/torju-test-missing/", "allow"));
        assert_eq!(policy.findings.len(), 2, "{:?}", policy.findings);
        assert_eq!(problems(&policy), 0);
    }
}
