//! The built-in lists of programs, and what they mean on this machine.
//!
//! Lists name programs, but the kernel sees the files that links lead to, and
//! these change: a package upgrade replaces them, an administrator selects
//! another alternative. So the lists are looked up again when that happens.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    os::unix::fs::MetadataExt as _,
    path::Path,
};

use torju_common::{
    COMM_LEN, FILE_NAME_LEN, PROGRAM_IS_EXEMPT, PROGRAM_IS_WEB, RULE_MEMFD, RULE_SERVICE_SHELLS,
    RULE_SERVICE_TOOLS, RULE_WORLD_WRITABLE_DIRS,
};

use crate::paths::{pattern, resolve, split};

/// Directories to which anyone can add programs.
pub const WORLD_WRITABLE_DIRS: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/"];

/// The kernel names every memfd `/memfd:<name> (deleted)`.
const MEMFD_PREFIX: &[u8] = b"/memfd:";

// An entry is a name, which is looked up in `PROGRAM_DIRS`, or an absolute path. Both can
// end with `*`, and in a path, `/*/` can stand for a directory.

/// Web servers and PHP. They are guarded wherever they start, with everything they start.
const WEB: &[&str] = &[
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
];

/// SSH and container runtimes. Guarding does not start with them, because administrators
/// and containers must be able to do anything.
const EXEMPT: &[&str] = &[
    "sshd",
    "dockerd",
    "docker-proxy",
    "containerd",
    "crio",
    "podman",
    "/usr/libexec/docker/docker-proxy",
];

/// Download and network tools. The last ones are the dynamic loader, which can start any
/// other program.
const TOOLS: &[&str] = &[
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
];

/// These are never the own program of a service, unlike [`INTERPRETERS`].
const SHELLS: &[&str] = &[
    "sh", "bash", "dash", "ash", "zsh", "ksh*", "mksh", "fish", "tcsh", "busybox",
];

/// They count as shells too, but a service can consist of one, such as `node server.js`.
const INTERPRETERS: &[&str] = &[
    "python*", "perl*", "ruby*", "lua*", "node", "nodejs", "php", "php5*", "php7*", "php8*",
];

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
/// An entry for one of their names must not apply to all of them.
const MULTI_CALL: &[&str] = &["busybox", "toybox", "coreutils"];

/// Directories that an entry with `/*/` can stand for, and files that one with a final `*`
/// can. With this, everything fits into the maps of the kernel side.
const MAX_EXPANDED: usize = 64;

/// Length of a process name in `/proc`, which cuts longer ones.
const COMM_MAX: usize = COMM_LEN - 1;

/// What the lists mean on this machine at the moment.
#[derive(Debug, Default)]
pub struct Lists {
    /// `PROGRAM_*`, by pattern.
    pub programs: BTreeMap<Vec<u8>, u32>,
    /// Patterns for the last part of the paths of web servers and PHP.
    pub names: BTreeSet<Vec<u8>>,
    /// `RULE_*` of tools and shells, by pattern.
    pub rules: BTreeMap<Vec<u8>, u32>,
    /// The same for existing files. If one is listed twice, the first counts.
    pub marks: Vec<(String, u32)>,
    /// Existing web servers and PHP.
    pub web: BTreeSet<String>,
    /// Existing programs that are never guarded.
    pub exempt: BTreeSet<String>,
    /// Existing programs that are never the own program of a service.
    never_own: BTreeSet<String>,
    /// The entries for them.
    never_own_entries: Vec<String>,
    /// A change in one of these directories can change the above. They end with `/`.
    pub directories: BTreeSet<String>,
    /// Entries that cannot be applied completely.
    pub warnings: BTreeSet<String>,
}

/// An existing program: the path that was listed, and what it leads to.
struct Program {
    listed: String,
    target: String,
}

/// The writable directories and `memfd`, for the kernel's `RULES`. Links are followed,
/// because the kernel sees the paths they lead to. Also returns those that exist.
pub fn writable_places(trusted_uid: u32) -> (BTreeMap<Vec<u8>, u32>, BTreeSet<String>) {
    let mut patterns = BTreeMap::from([(MEMFD_PREFIX.to_vec(), RULE_MEMFD)]);
    let mut existing = BTreeSet::new();
    for &path in WORLD_WRITABLE_DIRS {
        patterns.insert(path.as_bytes().to_vec(), RULE_WORLD_WRITABLE_DIRS);
        let Ok(target) = resolve(path, trusted_uid) else {
            continue;
        };
        if let Ok(pattern) = pattern(&target.path) {
            patterns.insert(pattern, RULE_WORLD_WRITABLE_DIRS);
        }
        if !target.is_missing {
            existing.insert(target.path);
        }
    }
    (patterns, existing)
}

impl Lists {
    pub fn look_up(trusted_uid: u32) -> Self {
        Self::of([WEB, EXEMPT, TOOLS, SHELLS, INTERPRETERS], trusted_uid)
    }

    fn of([web, exempt, tools, shells, interpreters]: [&[&str]; 5], trusted_uid: u32) -> Self {
        let never_own = shells.iter().chain(tools);
        let mut result = Self {
            never_own_entries: never_own.map(|&entry| entry.to_owned()).collect(),
            ..Self::default()
        };
        let mut dirs = Dirs::default();
        // A program can be both, as busybox is. Treating it as a tool would report every
        // shell as one, so shells come first.
        for (entries, rule) in [
            (shells, RULE_SERVICE_SHELLS),
            (interpreters, RULE_SERVICE_SHELLS),
            (tools, RULE_SERVICE_TOOLS),
        ] {
            for &entry in entries {
                let (paths, programs) = result.expand(entry, &mut dirs, trusted_uid);
                let targets = programs
                    .into_iter()
                    .filter(|program| rule != RULE_SERVICE_TOOLS || !program.is_multi_call_link())
                    .map(|program| program.target);
                let targets: Vec<String> = targets.collect();
                for path in paths.iter().chain(&targets) {
                    // A target that is too long can only be matched by inode.
                    if let Ok(pattern) = pattern(path) {
                        result.rules.entry(pattern).or_insert(rule);
                    }
                }
                for target in targets {
                    if entries != interpreters {
                        result.never_own.insert(target.clone());
                    }
                    result.marks.push((target, rule));
                }
            }
        }
        let shells: BTreeSet<String> = result.marks.iter().map(|(path, _)| path.clone()).collect();

        for (entries, value) in [(exempt, PROGRAM_IS_EXEMPT), (web, PROGRAM_IS_WEB)] {
            for &entry in entries {
                let (paths, programs) = result.expand(entry, &mut dirs, trusted_uid);
                let mut targets = Vec::new();
                for program in programs {
                    let Program { listed, target } = &program;
                    // Guarding every start of such a program would affect the whole system.
                    if program.is_multi_call_link() || shells.contains(target) {
                        result.warnings.insert(format!(
                            "{listed} is not recognised, because it leads to {target}, which \
                             other programs use too"
                        ));
                    } else {
                        targets.push(program.target);
                    }
                }
                for path in paths.iter().chain(&targets) {
                    match pattern(path) {
                        Ok(pattern) => {
                            result.programs.insert(pattern, value);
                            if value == PROGRAM_IS_WEB {
                                result.names.insert(name_pattern(split(path).1));
                            }
                        }
                        Err(error) => {
                            result
                                .warnings
                                .insert(format!("{path} is not recognised: {error}"));
                        }
                    }
                }
                let found = if value == PROGRAM_IS_WEB {
                    &mut result.web
                } else {
                    &mut result.exempt
                };
                found.extend(targets);
            }
        }
        result
    }

    /// Whether a running process has the name of a web server or PHP.
    pub fn is_web_name(&self, comm: &[u8]) -> bool {
        self.names
            .iter()
            .any(|name| match name.strip_suffix(b"\0") {
                Some(exact) => comm == &exact[..exact.len().min(COMM_MAX)],
                None => comm.starts_with(&name[..name.len().min(COMM_MAX)]),
            })
    }

    /// Whether guarding never starts with this program. `path` must not contain links.
    pub fn is_exempt(&self, path: &str) -> bool {
        self.exempt.contains(path)
    }

    /// Whether this can be the own program of a service: `listed` is its path in the root
    /// directory of the service, `root`, and `target` where that leads to on the host.
    pub fn can_be_own(&self, root: &str, listed: &str, target: &str) -> bool {
        // Another root directory has shells of its own.
        let inside = target.strip_prefix(root).unwrap_or(target);
        let is_listed = |entry: &String| is_entry_for(entry, listed) || is_entry_for(entry, inside);
        !self.never_own.contains(target) && !self.never_own_entries.iter().any(is_listed)
    }

    /// The paths that an entry stands for, and the programs that exist.
    fn expand(
        &mut self,
        entry: &str,
        dirs: &mut Dirs,
        trusted_uid: u32,
    ) -> (Vec<String>, Vec<Program>) {
        let paths: Vec<String> = if entry.contains('/') {
            vec![entry.to_owned()]
        } else {
            let in_dir = |dir| format!("{dir}/{entry}");
            PROGRAM_DIRS.iter().map(in_dir).collect()
        };
        // Every `*` that stands for a directory is replaced by those that exist. The
        // program itself does not have to: it may be missing for a moment, while it is
        // upgraded.
        let mut expanded = Vec::new();
        for path in &paths {
            let (dir, name) = path.rsplit_once('/').unwrap_or_default();
            let mut parts = dir.split("/*");
            let mut found = vec![parts.next().unwrap_or_default().to_owned()];
            for part in parts {
                let mut next = Vec::new();
                for dir in found {
                    self.directories.insert(format!("{dir}/"));
                    next.extend(dirs.starting_with(&format!("{dir}/")));
                }
                let (existing, missing): (Vec<_>, Vec<_>) = next
                    .into_iter()
                    .map(|dir| format!("{dir}{part}"))
                    .partition(|dir| Path::new(dir).is_dir());
                // A package can create the directories one after the other. But some are for
                // logs or other data, and change all the time.
                let is_for_programs = |dir: &String| {
                    let above = dir.strip_suffix(part).unwrap_or(dir);
                    !is_for_data(Path::new(above))
                };
                let missing = missing.into_iter().filter(is_for_programs);
                self.directories
                    .extend(missing.take(MAX_EXPANDED).map(|dir| format!("{dir}/")));
                found = self.limited(entry, existing);
            }
            expanded.extend(found.into_iter().map(|dir| format!("{dir}/{name}")));
        }

        let mut programs = Vec::new();
        for path in &expanded {
            self.directories.insert(split(path).0);
            let candidates = match path.strip_suffix('*') {
                None => vec![path.clone()],
                Some(prefix) => self.limited(entry, dirs.starting_with(prefix)),
            };
            for listed in candidates {
                let Ok(resolved) = resolve(&listed, trusted_uid) else {
                    continue;
                };
                let on_the_way = resolved.links.iter().filter_map(|link| link.to_str());
                for path in on_the_way.chain([resolved.path.as_str()]) {
                    self.directories.insert(split(path).0);
                }
                if fs::symlink_metadata(&resolved.path).is_ok_and(|m| m.is_file()) {
                    let target = resolved.path;
                    programs.push(Program { listed, target });
                }
            }
        }
        (expanded, programs)
    }

    fn limited(&mut self, entry: &str, mut found: Vec<String>) -> Vec<String> {
        if found.len() > MAX_EXPANDED {
            found.sort_unstable();
            found.truncate(MAX_EXPANDED);
            self.warnings.insert(format!(
                "{entry} matches more than {MAX_EXPANDED} programs or directories, the others \
                 are not recognised"
            ));
        }
        found
    }
}

/// Whether an entry without `/*/` stands for this path, or for its name in any directory.
fn is_entry_for(entry: &str, path: &str) -> bool {
    let path = if entry.contains('/') {
        path
    } else {
        split(path).1
    };
    match entry.strip_suffix('*') {
        Some(prefix) => path.starts_with(prefix),
        None => path == entry,
    }
}

/// Like [`pattern`], for the name of a file.
fn name_pattern(name: &str) -> Vec<u8> {
    let mut pattern = match name.strip_suffix('*') {
        Some(prefix) => prefix.as_bytes().to_vec(),
        None => [name.as_bytes(), b"\0"].concat(),
    };
    // The kernel side cuts longer names at the same place.
    pattern.truncate(FILE_NAME_LEN - 1);
    pattern
}

impl Program {
    /// Whether this is only one of the names of a program with many functions.
    fn is_multi_call_link(&self) -> bool {
        let name = split(&self.target).1;
        MULTI_CALL.contains(&name) && split(&self.listed).1 != name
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

/// Whether a directory belongs to someone else than the one that contains it, or anyone can write
/// to it.
fn is_for_data(dir: &Path) -> bool {
    let owner = |path: &Path| fs::metadata(path).ok().map(|found| found.uid());
    let is_open = fs::metadata(dir).is_ok_and(|found| found.mode() & 0o002 != 0);
    is_open || dir.parent().is_some_and(|above| owner(above) != owner(dir))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::paths::tests::Machine;

    /// The value for a path or name, found like the kernel's trie does.
    fn longest<V: Copy>(patterns: &BTreeMap<Vec<u8>, V>, path: &str) -> Option<V> {
        let path = [path.as_bytes(), b"\0"].concat();
        let matching = patterns
            .iter()
            .filter(|(pattern, _)| path.starts_with(pattern));
        matching.max_by_key(|(p, _)| p.len()).map(|(_, v)| *v)
    }

    fn rule(lists: &Lists, path: &str) -> Option<u32> {
        longest(&lists.rules, path)
    }

    /// Whether the kernel side would guard this program: it looks at the name first.
    fn is_web(lists: &Lists, path: &str) -> bool {
        let names = lists.names.iter().map(|name| (name.clone(), ()));
        let has_name = longest(&names.collect(), split(path).1).is_some();
        has_name && longest(&lists.programs, path) == Some(PROGRAM_IS_WEB)
    }

    /// Looks up lists whose entries are names in the machine.
    fn look_up(machine: &Machine, lists: [&[&str]; 5]) -> Lists {
        let lists = lists.map(|list| list.iter().map(|name| machine.path(name)).collect());
        let lists: [Vec<String>; 5] = lists;
        let lists = lists
            .each_ref()
            .map(|list| list.iter().map(String::as_str).collect());
        let lists: [Vec<&str>; 5] = lists;
        Lists::of(lists.each_ref().map(Vec::as_slice), machine.uid())
    }

    #[test]
    fn the_built_in_lists_work() {
        let lists = Lists::look_up(0);
        for (path, expected) in [
            ("/usr/bin/wget", Some(RULE_SERVICE_TOOLS)),
            ("/usr/local/bin/curl", Some(RULE_SERVICE_TOOLS)),
            ("/usr/lib64/ld-linux-x86-64.so.2", Some(RULE_SERVICE_TOOLS)),
            ("/usr/bin/dash", Some(RULE_SERVICE_SHELLS)),
            ("/usr/bin/python3.13", Some(RULE_SERVICE_SHELLS)),
            ("/bin/busybox", Some(RULE_SERVICE_SHELLS)),
            ("/usr/bin/curlew", None),
            ("/usr/bin/convert", None),
        ] {
            assert_eq!(rule(&lists, path), expected, "{path}");
        }
        for path in [
            "/usr/sbin/php-fpm8.4",
            "/usr/sbin/nginx",
            "/usr/local/apache2/bin/httpd",
            "/usr/local/lsws/bin/lshttpd.1.8.2",
        ] {
            assert!(is_web(&lists, path), "{path}");
        }
        // The command line version is used by administrators and cron jobs.
        assert!(!is_web(&lists, "/usr/bin/php8.4"));
        assert!(!is_web(&lists, "/usr/sbin/nginx-helper"));
        assert_eq!(
            longest(&lists.programs, "/usr/sbin/sshd"),
            Some(PROGRAM_IS_EXEMPT)
        );
    }

    /// Without its name, the kernel side would not look at the path of a program, and
    /// nothing would say so.
    #[test]
    fn every_entry_can_be_recognised_by_name() {
        for &entry in WEB {
            let machine = Machine::new(&format!("entry-{}", entry.replace(['/', '*'], "-")));
            // Entries without a directory are looked up in fixed ones.
            let entry = entry.trim_start_matches('/');
            machine.file(&entry.replace("/*/", "/any/").replace('*', "8.4-x"));
            let lists = look_up(&machine, [&[entry], &[], &[], &[], &[]]);
            assert_eq!(lists.web.len(), 1, "{entry}");
            for path in &lists.web {
                assert!(is_web(&lists, path), "{path}");
            }
            assert!(lists.warnings.is_empty(), "{:?}", lists.warnings);
        }
    }

    #[test]
    fn a_link_to_a_web_server_is_followed() {
        let machine = Machine::new("web-link");
        let target = machine.file("libexec/the-server-2.4");
        machine.dir("bin");
        machine.link("bin/httpd", "../libexec/the-server-2.4");
        let lists = look_up(&machine, [&["bin/httpd"], &[], &[], &[], &[]]);
        assert!(is_web(&lists, &target));
        assert!(lists.is_web_name(b"the-server-2.4"));
        for dir in ["bin/", "libexec/"] {
            assert!(lists.directories.contains(&machine.path(dir)), "{dir}");
        }
    }

    #[test]
    fn a_star_can_stand_for_a_directory() {
        let machine = Machine::new("glob");
        let programs = ["php81/sbin/php-fpm", "php82/sbin/php-fpm"].map(|name| machine.file(name));
        machine.dir("php83/sbin");
        machine.dir("php84");
        machine.dir("tmp");
        fs::set_permissions(machine.path("tmp"), fs::Permissions::from_mode(0o1777)).unwrap();
        let lists = look_up(&machine, [&["*/sbin/php-fpm"], &[], &[], &[], &[]]);
        assert_eq!(lists.web, programs.into());
        // Not installed yet, or being upgraded.
        assert!(is_web(&lists, &machine.path("php83/sbin/php-fpm")));
        assert!(lists.directories.contains(&machine.path("")));
        // The rest can follow later.
        assert!(lists.directories.contains(&machine.path("php84/sbin/")));
        // This is no place for programs.
        assert!(!lists.directories.contains(&machine.path("tmp/sbin/")));
    }

    #[test]
    fn an_entry_with_many_matches_is_reported() {
        let machine = Machine::new("many");
        for i in 0..MAX_EXPANDED + 10 {
            machine.dir(&format!("v{i}/bin"));
        }
        let lists = look_up(&machine, [&["*/bin/php-fpm"], &[], &[], &[], &[]]);
        assert_eq!(lists.programs.len(), MAX_EXPANDED);
        assert_eq!(lists.warnings.len(), 1);
    }

    #[test]
    fn busybox_is_never_a_tool_or_a_web_server() {
        let machine = Machine::new("busybox");
        let busybox = machine.file("busybox");
        for name in ["sh", "wget", "httpd"] {
            machine.link(name, "busybox");
        }
        let lists = look_up(&machine, [&["httpd"], &[], &["wget"], &["sh"], &[]]);
        assert_eq!(rule(&lists, &busybox), Some(RULE_SERVICE_SHELLS));
        assert_eq!(lists.marks, [(busybox.clone(), RULE_SERVICE_SHELLS)]);
        assert!(!is_web(&lists, &busybox));
        assert_eq!(lists.warnings.len(), 1);
        let lists = look_up(&machine, [&[], &[], &["wget"], &[], &[]]);
        assert_eq!(rule(&lists, &busybox), None);
        assert_eq!(lists.marks, []);
    }

    #[test]
    fn links_found_through_a_star_are_followed() {
        let machine = Machine::new("star-link");
        let target = machine.file("libexec/platform-python3.6");
        machine.link("python3", "libexec/platform-python3.6");
        let lists = look_up(&machine, [&[], &[], &[], &[], &["python*"]]);
        assert_eq!(rule(&lists, &target), Some(RULE_SERVICE_SHELLS));
        assert_eq!(lists.marks, [(target, RULE_SERVICE_SHELLS)]);
    }

    #[test]
    fn a_shell_or_tool_is_never_the_own_program() {
        let machine = Machine::new("own");
        let [bash, wget, node, app] =
            ["bash", "wget", "node", "app"].map(|name| machine.file(name));
        let lists = look_up(&machine, [&[], &[], &["wget"], &["bash"], &["node"]]);
        assert!(!lists.can_be_own("", &bash, &bash));
        assert!(!lists.can_be_own("", &wget, &wget));
        assert!(lists.can_be_own("", &node, &node));
        // Another root directory has its own files.
        let lists = Lists::look_up(machine.uid());
        assert!(!lists.can_be_own("/srv/x", "/bin/bash", "/srv/x/usr/lib/other"));
        assert!(!lists.can_be_own("/srv/x", "/bin/link", "/srv/x/usr/bin/bash"));
        assert!(lists.can_be_own("", &app, &app));
    }

    #[test]
    fn processes_are_recognised_by_name() {
        let machine = Machine::new("comm");
        let list: &[&str] = &["a-very-long-service", "php-fpm*"];
        let lists = look_up(&machine, [list, &[], &[], &[], &[]]);
        for (name, expected) in [
            ("a-very-long-ser", true),
            ("php-fpm8.4", true),
            ("a-very-long", false),
            ("php", false),
            ("", false),
        ] {
            assert_eq!(lists.is_web_name(name.as_bytes()), expected, "{name}");
        }
    }

    #[test]
    fn everything_fits_into_the_maps_of_the_kernel_side() {
        let most = |entries: &[&str]| {
            let count = |entry: &&str| {
                let dirs = if entry.contains('/') {
                    MAX_EXPANDED.pow(entry.matches("/*/").count() as u32)
                } else {
                    PROGRAM_DIRS.len()
                };
                let files = if entry.ends_with('*') {
                    MAX_EXPANDED
                } else {
                    1
                };
                // The path itself, and what each one leads to.
                (dirs, dirs * files)
            };
            entries
                .iter()
                .map(count)
                .fold((0, 0), |sum, count| (sum.0 + count.0, sum.1 + count.1))
        };
        // Files that are in one place and in no other, which no machine has.
        let (paths, _) = most(WEB);
        assert!(paths + most(EXEMPT).0 <= 1024);
        assert!(most(TOOLS).0 + most(SHELLS).0 + most(INTERPRETERS).0 <= 2048);
    }

    #[test]
    fn writable_directories_are_found_through_links() {
        let (patterns, existing) = writable_places(0);
        assert_eq!(longest(&patterns, "/tmp/x"), Some(RULE_WORLD_WRITABLE_DIRS));
        assert_eq!(longest(&patterns, "/memfd:x (deleted)"), Some(RULE_MEMFD));
        assert_eq!(longest(&patterns, "/tmpfiles/x"), None);
        assert!(existing.contains("/tmp/"));
    }
}
