//! The configuration file format.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_PATH: &str = "/etc/torju/config.toml";

/// What to do when a rule matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// Let the program run without reporting it.
    Allow,
    /// Let the program run and report it.
    Alert,
    /// Prevent the program from running and report it.
    Block,
}

/// How a built-in protection behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    Alert,
    Block,
}

impl Mode {
    pub fn action(self) -> Option<Action> {
        match self {
            Self::Off => None,
            Self::Alert => Some(Action::Alert),
            Self::Block => Some(Action::Block),
        }
    }
}

// Unknown fields are errors everywhere: a typo must not silently disable a rule.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub builtin: Builtin,
    pub services: Services,
    #[serde(rename = "rule")]
    pub rules: Vec<Rule>,
}

/// Protections that are active without any configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Builtin {
    /// Programs in `/tmp`, `/var/tmp` and `/dev/shm`.
    pub world_writable_dirs: Mode,
    /// Programs that only exist in memory, created with `memfd_create(2)`.
    pub memfd: Mode,
    /// Programs whose location cannot be determined, for example because the
    /// path is longer than `PATH_MAX`.
    pub unresolvable_path: Mode,
    /// Download and network tools, when started by a service.
    pub service_tools: Mode,
    /// Shells and interpreters, when started by a service.
    pub service_shells: Mode,
    /// Changes by a service to files that let an attacker come back.
    pub service_files: Mode,
    /// How strictly the three above apply to applications: at most this action.
    pub service_apps: Mode,
    /// Executables that may run programs from memory or from a filesystem that
    /// is not mounted, when started by root. Container runtimes do this to
    /// protect themselves (CVE-2019-5736), and `apk` to run the scripts of packages.
    pub trusted_runtimes: Vec<PathBuf>,
}

impl Default for Builtin {
    fn default() -> Self {
        Self {
            world_writable_dirs: Mode::Block,
            memfd: Mode::Block,
            unresolvable_path: Mode::Block,
            service_tools: Mode::Block,
            // PHP's mail() and many applications need a shell.
            service_shells: Mode::Alert,
            service_files: Mode::Block,
            // Unlike web servers, many applications start tools on purpose, and
            // administrators and developers use the same runtimes.
            service_apps: Mode::Alert,
            trusted_runtimes: [
                "/usr/bin/runc",
                "/usr/sbin/runc",
                "/usr/local/bin/runc",
                "/usr/local/sbin/runc",
                "/usr/bin/crun",
                // Those that come with K3s, RKE2, and the Docker and MicroK8s snaps.
                "/var/lib/rancher/k3s/data/current/bin/runc",
                "/var/lib/rancher/k3s/data/previous/bin/runc",
                "/var/lib/rancher/rke2/bin/runc",
                "/snap/docker/current/bin/runc",
                "/snap/microk8s/current/bin/runc",
                // Alpine's package manager runs the scripts of packages from memory.
                "/sbin/apk",
            ]
            .map(PathBuf::from)
            .to_vec(),
        }
    }
}

/// What the `service_*` protections apply to.
///
/// Entries are names, which are looked up in the standard directories, or
/// absolute paths. Both can end with `*`, and in a path, `*` can also stand for
/// a directory.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Services {
    /// Services to restrict, with everything they start.
    pub programs: Vec<String>,
    /// Applications, to which `service_apps` applies.
    pub apps: Vec<String>,
    pub tools: Vec<String>,
    pub shells: Vec<String>,
    /// Files and directories that `service_files` protects. Unlike in the other
    /// lists, a name stands for a file in any directory, and `*` is not supported.
    pub files: Vec<String>,
}

impl Default for Services {
    fn default() -> Self {
        let list = |entries: &[&str]| entries.iter().map(|&entry| entry.to_owned()).collect();
        Self {
            programs: list(&[
                "nginx",
                "apache2",
                "httpd",
                "lighttpd",
                "caddy",
                "frankenphp",
                "litespeed",
                "lshttpd",
                "php-fpm*",
                "php-cgi*",
                "lsphp*",
                "/usr/local/apache2/bin/httpd",
                "/usr/local/nginx/sbin/nginx",
                "/usr/local/openresty/nginx/sbin/nginx",
                "/usr/local/lsws/bin/lshttpd*",
                "/usr/local/lsws/bin/litespeed*",
                "/usr/local/lsws/*/bin/lsphp*",
                "/opt/remi/*/root/usr/sbin/php-fpm",
                "/opt/cpanel/*/root/usr/sbin/php-fpm",
                "/opt/cpanel/*/root/usr/bin/lsphp",
                "/opt/plesk/php/*/sbin/php-fpm",
            ]),
            apps: list(&[
                "node",
                "nodejs",
                "/root/.nvm/versions/node/*/bin/node",
                "/opt/bitnami/node/bin/node",
                "java",
                "/usr/lib/jvm/*/bin/java",
                "/usr/lib/jvm/*/jre/bin/java",
                "/usr/java/*/bin/java",
                "/opt/java/openjdk/bin/java",
                "/opt/bitnami/java/bin/java",
            ]),
            tools: list(&[
                "wget",
                "wget2",
                "curl",
                "aria2c",
                "axel",
                "lftp",
                "ftp",
                "tftp",
                "nc",
                "nc.openbsd",
                "nc.traditional",
                "ncat",
                "netcat",
                "socat",
                "telnet",
                "/lib/ld-*",
                "/lib64/ld-*",
                "/usr/lib/ld-*",
                "/usr/lib64/ld-*",
                "/usr/lib/x86_64-linux-gnu/ld-*",
                "/usr/lib/aarch64-linux-gnu/ld-*",
            ]),
            shells: list(&[
                "sh", "bash", "dash", "ash", "zsh", "ksh*", "mksh", "fish", "tcsh", "busybox",
                "python*", "perl*", "ruby*", "lua*", "node", "nodejs", "php", "php5*", "php7*",
                "php8*",
            ]),
            files: list(&[
                "authorized_keys",
                "authorized_keys2",
                "/etc/ssh/",
                "/etc/crontab",
                "/etc/anacrontab",
                "/etc/cron.d/",
                "/etc/cron.hourly/",
                "/etc/cron.daily/",
                "/etc/cron.weekly/",
                "/etc/cron.monthly/",
                "/var/spool/cron/",
                "/var/spool/at/",
                "/etc/systemd/",
                "/run/systemd/system/",
                "/usr/lib/systemd/",
                "/usr/local/lib/systemd/",
                "/lib/systemd/",
                "/etc/init.d/",
                "/etc/rc.d/",
                "/etc/rc.local",
                "/etc/passwd",
                "/etc/shadow",
                "/etc/group",
                "/etc/gshadow",
                "/etc/sudoers",
                "/etc/sudoers.d/",
                "/etc/pam.d/",
                "/etc/ld.so.preload",
                "/etc/ld.so.conf",
                "/etc/ld.so.conf.d/",
                "/etc/environment",
                "/etc/profile",
                "/etc/profile.d/",
                "/etc/bash.bashrc",
                "/etc/bashrc",
                "/etc/torju/",
            ]),
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    /// Absolute path of a program or, with a trailing `/`, of a directory and
    /// everything below it.
    pub path: String,
    pub action: Action,
}

impl Config {
    /// Loads `path`, or the default file when `None`. Only the default file
    /// may be missing, in which case the built-in protections apply.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let file = path.unwrap_or(Path::new(DEFAULT_PATH));
        match std::fs::read_to_string(file) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("invalid config {}", file.display()))
            }
            Err(error) if path.is_none() && error.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("torju: {DEFAULT_PATH} does not exist, using the defaults");
                Ok(Self::default())
            }
            Err(error) => {
                Err(error).with_context(|| format!("cannot read config {}", file.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_config_blocks_by_default() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.builtin.world_writable_dirs, Mode::Block);
        assert_eq!(config.builtin.memfd, Mode::Block);
        assert_eq!(config.builtin.unresolvable_path, Mode::Block);
    }

    #[test]
    fn typos_are_rejected() {
        assert!(toml::from_str::<Config>("[builtin]\nmemdf = \"off\"").is_err());
        assert!(toml::from_str::<Config>("[[rules]]\nname = \"x\"").is_err());
        assert!(toml::from_str::<Config>("[builtin]\nmemfd = \"blok\"").is_err());
    }

    #[test]
    fn shipped_config_matches_the_defaults() {
        let shipped: Config = toml::from_str(include_str!("../../dist/config.toml")).unwrap();
        assert_eq!(
            format!("{shipped:?}"),
            format!("{:?}", Config::default()),
            "dist/config.toml must document the built-in defaults"
        );
    }
}
