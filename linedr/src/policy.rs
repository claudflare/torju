//! Turns the configuration into the rule table enforced by the kernel side.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use linedr_common::{
    ACTION_ALERT, ACTION_ALLOW, ACTION_BLOCK, FLAG_EXEMPT_TRUSTED_CALLERS, RULE_PATH_LEN,
    RULE_UNRESOLVABLE_PATH, RuleValue,
};

use crate::config::{Action, Config};

/// Capacity of the kernel's `RULES` map.
const MAX_PATTERNS: usize = 1024;

const WORLD_WRITABLE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// The kernel names every memfd `/memfd:<name> (deleted)`.
const MEMFD_PREFIX: &str = "/memfd:";

/// Programs without which the machine could not be used or repaired. A policy
/// that blocks any of them is refused.
const ESSENTIAL_PROGRAMS: &[&str] = &[
    "/sbin/init",
    "/lib/systemd/systemd",
    "/bin/sh",
    "/bin/bash",
    "/bin/login",
    "/bin/su",
    "/usr/bin/sudo",
    "/usr/sbin/sshd",
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/ld-linux-aarch64.so.1",
];

pub struct Policy {
    rules: Vec<CompiledRule>,
    /// Rule index by pattern. See [`pattern`] for the encoding.
    patterns: BTreeMap<Vec<u8>, usize>,
    unresolvable_path: Action,
}

struct CompiledRule {
    name: String,
    action: Action,
    flags: u32,
}

impl Policy {
    pub fn compile(config: &Config) -> Result<Self> {
        let agent = std::env::current_exe().ok();
        let essential = ESSENTIAL_PROGRAMS.iter().map(PathBuf::from).chain(agent);
        Self::compile_with(config, essential)
    }

    fn compile_with(config: &Config, essential: impl IntoIterator<Item = PathBuf>) -> Result<Self> {
        let mut policy = Self {
            rules: Vec::new(),
            patterns: BTreeMap::new(),
            unresolvable_path: config
                .builtin
                .unresolvable_path
                .action()
                .unwrap_or(Action::Allow),
        };

        for rule in &config.rules {
            policy
                .add_user_rule(&rule.name, &rule.path, rule.action)
                .with_context(|| format!("rule \"{}\"", rule.name))?;
        }
        // Added last, so that a user rule for the same path takes precedence.
        if let Some(action) = config.builtin.world_writable_dirs.action() {
            policy.add_builtin("world-writable-dirs", action, 0, WORLD_WRITABLE_DIRS);
        }
        if let Some(action) = config.builtin.memfd.action() {
            let flags = FLAG_EXEMPT_TRUSTED_CALLERS;
            policy.add_builtin("memfd", action, flags, &[MEMFD_PREFIX]);
        }

        ensure!(
            policy.patterns.len() <= MAX_PATTERNS,
            "too many rules: {} paths, at most {MAX_PATTERNS} are supported",
            policy.patterns.len()
        );
        for program in essential {
            let Ok(program) = program.canonicalize() else {
                continue;
            };
            if let Some(rule) = policy.find(program.as_os_str().as_encoded_bytes())
                && rule.action == Action::Block
            {
                bail!(
                    "rule \"{}\" would block {}, which could make this machine unusable",
                    rule.name,
                    program.display()
                );
            }
        }
        Ok(policy)
    }

    fn add_user_rule(&mut self, name: &str, path: &str, action: Action) -> Result<()> {
        ensure!(!name.is_empty(), "the name is empty");
        ensure!(
            self.rules.iter().all(|rule| rule.name != name),
            "the name is already used"
        );
        validate(path)?;

        let rule = self.rules.len();
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags: 0,
        });
        // The kernel sees resolved paths, so a rule for a symbolic link must
        // also cover its target.
        for path in std::iter::once(path.to_owned()).chain(resolve(path)) {
            let previous = self.patterns.insert(pattern(&path)?, rule);
            if let Some(previous) = previous
                && previous != rule
            {
                bail!(
                    "{path} is already covered by rule \"{}\"",
                    self.rules[previous].name
                );
            }
        }
        Ok(())
    }

    fn add_builtin(&mut self, name: &str, action: Action, flags: u32, prefixes: &[&str]) {
        let rule = self.rules.len();
        self.rules.push(CompiledRule {
            name: name.to_owned(),
            action,
            flags,
        });
        for prefix in prefixes {
            for path in std::iter::once((*prefix).to_owned()).chain(resolve(prefix)) {
                self.patterns.entry(path.into_bytes()).or_insert(rule);
            }
        }
    }

    /// Patterns and values for the kernel's `RULES` map.
    pub fn kernel_rules(&self) -> impl Iterator<Item = (&[u8], RuleValue)> {
        self.patterns.iter().map(|(pattern, &index)| {
            let rule = &self.rules[index];
            let value = RuleValue {
                rule_id: index as u32,
                action: kernel_action(rule.action),
                flags: rule.flags,
            };
            (pattern.as_slice(), value)
        })
    }

    pub fn unresolvable_path_action(&self) -> u32 {
        kernel_action(self.unresolvable_path)
    }

    /// Name of a rule id reported by the kernel side.
    pub fn rule_name(&self, id: u32) -> &str {
        if id == RULE_UNRESOLVABLE_PATH {
            return "unresolvable-path";
        }
        self.rules
            .get(id as usize)
            .map_or("unknown", |rule| rule.name.as_str())
    }

    /// Path, action and rule name of each entry, for display.
    pub fn describe(&self) -> impl Iterator<Item = (String, Action, &str)> {
        self.patterns.iter().map(|(pattern, &index)| {
            let rule = &self.rules[index];
            let path = pattern.strip_suffix(b"\0").unwrap_or(pattern);
            (
                String::from_utf8_lossy(path).into_owned(),
                rule.action,
                rule.name.as_str(),
            )
        })
    }

    /// Finds the rule for a path the way the kernel's trie does.
    fn find(&self, path: &[u8]) -> Option<&CompiledRule> {
        let mut path = path.to_vec();
        path.push(0);
        self.patterns
            .iter()
            .filter(|(pattern, _)| path.starts_with(pattern))
            .max_by_key(|(pattern, _)| pattern.len())
            .map(|(_, &index)| &self.rules[index])
    }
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

fn validate(path: &str) -> Result<()> {
    ensure!(path.starts_with('/'), "{path:?} is not an absolute path");
    ensure!(!path.contains('\0'), "{path:?} contains a NUL byte");
    ensure!(
        !path.contains("//") && !path.split('/').any(|part| part == "." || part == ".."),
        "{path:?} must not contain \"//\", \".\" or \"..\""
    );
    if let Ok(metadata) = std::fs::metadata(path.trim_end_matches('/')) {
        match (metadata.is_dir(), path.ends_with('/')) {
            (true, false) => bail!("{path} is a directory, write \"{path}/\" to match its content"),
            (false, true) => bail!("{path} is not a directory, remove the trailing \"/\""),
            _ => {}
        }
    }
    Ok(())
}

/// Resolves symbolic links, keeping the trailing `/` of directories.
fn resolve(path: &str) -> Option<String> {
    let mut resolved = Path::new(path).canonicalize().ok()?.into_os_string();
    if path.ends_with('/') && resolved != "/" {
        resolved.push("/");
    }
    resolved.into_string().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(config: &str) -> Result<Policy> {
        Policy::compile_with(&toml::from_str(config).unwrap(), [])
    }

    fn rule(name: &str, path: &str, action: &str) -> String {
        format!("[[rule]]\nname = {name:?}\npath = {path:?}\naction = {action:?}\n")
    }

    fn matched<'a>(policy: &'a Policy, path: &str) -> Option<(&'a str, Action)> {
        policy
            .find(path.as_bytes())
            .map(|rule| (rule.name.as_str(), rule.action))
    }

    #[test]
    fn defaults_block_temporary_directories_and_memfd() {
        let policy = compile("").unwrap();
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
    }

    #[test]
    fn longest_prefix_wins() {
        let policy = compile(&rule("ci", "/tmp/linedr-test-ci/", "allow")).unwrap();
        assert_eq!(
            matched(&policy, "/tmp/linedr-test-ci/build"),
            Some(("ci", Action::Allow))
        );
        assert_eq!(
            matched(&policy, "/tmp/linedr-test-cix"),
            Some(("world-writable-dirs", Action::Block))
        );
    }

    #[test]
    fn user_rules_override_builtins_for_the_same_path() {
        let policy = compile(&rule("lenient", "/var/tmp/", "alert")).unwrap();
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
        let policy = compile(&rule("nc", "/opt/linedr-test/nc", "block")).unwrap();
        assert!(matched(&policy, "/opt/linedr-test/nc").is_some());
        assert!(matched(&policy, "/opt/linedr-test/ncat").is_none());
    }

    #[test]
    fn symbolic_links_also_cover_their_target() {
        let dir = std::env::temp_dir().join(format!("linedr-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let (target, link) = (dir.join("target"), dir.join("link"));
        std::fs::write(&target, "").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let policy = compile(&rule("link", link.to_str().unwrap(), "alert"));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            matched(&policy.unwrap(), target.to_str().unwrap()),
            Some(("link", Action::Alert))
        );
    }

    #[test]
    fn invalid_rules_are_rejected() {
        for path in [
            "",
            "tmp/x",
            "/a//b",
            "/a/../b",
            "/a/./b",
            "/usr",
            "/etc/passwd/",
        ] {
            assert!(compile(&rule("r", path, "block")).is_err(), "{path:?}");
        }
        let long = format!("/{}", "a".repeat(RULE_PATH_LEN));
        assert!(compile(&rule("r", &long, "block")).is_err());

        let same_name = rule("r", "/opt/a", "block") + &rule("r", "/opt/b", "block");
        assert!(compile(&same_name).is_err());
        let same_path = rule("a", "/opt/a", "block") + &rule("b", "/opt/a", "allow");
        assert!(compile(&same_path).is_err());
    }

    #[test]
    fn policies_that_block_essential_programs_are_rejected() {
        let essential = || [PathBuf::from("/bin/sh")];
        let compile =
            |config: String| Policy::compile_with(&toml::from_str(&config).unwrap(), essential());
        assert!(compile(rule("r", "/", "block")).is_err());
        assert!(compile(rule("r", "/usr/", "block")).is_err());
        assert!(compile(rule("r", "/bin/sh", "block")).is_err());
        assert!(compile(rule("r", "/usr/", "alert")).is_ok());
        assert!(compile(String::new()).is_ok());
    }
}
