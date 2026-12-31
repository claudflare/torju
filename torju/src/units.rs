//! Asks systemd about units.
//!
//! `systemctl show` needs no other library, and as root it uses a socket of systemd that
//! works without the message bus.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    time::Duration,
};

use anyhow::{Context as _, Result, ensure};

use crate::command;

/// What every name of a service ends with.
pub const SUFFIX: &str = ".service";

/// systemd answers in a few milliseconds, but reads all unit files again first if it was
/// asked to.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The same for what only makes a warning more helpful. The agent asks this before it protects
/// anything.
const SUGGESTION_TIMEOUT: Duration = Duration::from_secs(2);

/// Units in one call. The names must fit on a command line.
const MAX_NAMES: usize = 256;

/// Where systemd looks for a program that is given by its name, unless the unit says so.
const DEFAULT_SEARCH_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const PROPERTIES: &str = "Id,Names,LoadState,ActiveState,MainPID,ControlPID,ControlGroup,\
     RootDirectory,RootImage,ExecSearchPath,PrivatePIDs,ExecStart,ExecStartPre,ExecStartPost,ExecCondition,\
     ExecReload,ExecStop,ExecStopPost";

/// What systemd knows about a service.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unit {
    /// The real name, with the suffix.
    pub id: String,
    /// All names, with `id`.
    pub names: BTreeSet<String>,
    pub is_missing: bool,
    /// Whether it runs, or is about to.
    pub is_active: bool,
    pub main_pid: Option<i32>,
    /// The process of another command, such as one of `ExecStartPre=`.
    pub control_pid: Option<i32>,
    /// Path of its control group. Empty if it has none.
    pub control_group: String,
    /// The programs that `ExecStart=` starts.
    pub start: Vec<String>,
    /// All programs that systemd starts for it.
    pub commands: Vec<String>,
    /// Empty if the unit uses the one of the host.
    pub root_directory: String,
    pub has_root_image: bool,
    /// Whether it has a PID namespace of its own. `None` if systemd does not know that
    /// setting, which came with version 257.
    pub has_private_pids: Option<bool>,
}

/// Adds the suffix that can be left out.
pub fn full_name(name: &str) -> String {
    if name.ends_with(SUFFIX) {
        name.to_owned()
    } else {
        format!("{name}{SUFFIX}")
    }
}

/// The name as people write it.
pub fn short_name(name: &str) -> &str {
    name.strip_suffix(SUFFIX).unwrap_or(name)
}

/// The unit of a process, from its `/proc/PID/cgroup`: like the kernel side, this takes the
/// outermost control group with the name of a service. Also returns the path of the group.
pub fn of_process(cgroup: &str) -> (Option<&str>, &str) {
    let path = cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .unwrap_or_default();
    let is_service = |name: &&str| name.len() > SUFFIX.len() && name.ends_with(SUFFIX);
    // systemd adds this to names that mean something else to the kernel, such as `io.service`,
    // and to those that start with it already.
    let unit = path.split('/').find(is_service);
    (
        unit.map(|name| name.strip_prefix('_').unwrap_or(name)),
        path,
    )
}

/// Whether a control group belongs to a unit of the systemd that runs as PID 1: there are only
/// slices above those. A container can have units with the same names.
pub fn is_of_system(cgroup: &str) -> bool {
    let mut above = cgroup
        .split('/')
        .filter(|name| !name.is_empty())
        .take_while(|name| !name.ends_with(SUFFIX));
    above.all(|name| name.ends_with(".slice"))
}

pub const OLD_CONTROL_GROUPS: &str = "systemd uses the old version of control groups (cgroup v1), \
     so services cannot be recognised by their name: their sections in the configuration have no \
     effect. Web servers and PHP are still guarded, by default. Start the kernel with \
     systemd.unified_cgroup_hierarchy=1";

/// Whether the kernel side cannot tell units apart, because systemd does not use version 2 of
/// control groups at all. In its hybrid mode, it uses both.
pub fn has_old_control_groups() -> bool {
    fs::read_to_string("/proc/1/cgroup").is_ok_and(|cgroup| is_old(&cgroup))
}

fn is_old(cgroup: &str) -> bool {
    let is_used = cgroup
        .lines()
        .any(|line| line.contains(":name=systemd:/") && !line.ends_with(":/"));
    is_used && matches!(of_process(cgroup).1, "" | "/")
}

/// Whether this is the name of a template. No unit has it, only those made from it, such as
/// `getty@tty1.service`.
pub fn is_template(name: &str) -> bool {
    short_name(name).ends_with('@')
}

/// Asks about units, with the names as keys.
pub fn ask<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<BTreeMap<String, Unit>> {
    // systemd would refuse the whole question because of one template.
    let (templates, names): (Vec<&str>, Vec<&str>) =
        names.into_iter().partition(|name| is_template(name));
    let missing = |name: &str| Unit {
        id: name.to_owned(),
        is_missing: true,
        ..Unit::default()
    };
    let mut units: BTreeMap<String, Unit> = templates
        .into_iter()
        .map(|name| (name.to_owned(), missing(name)))
        .collect();
    for names in names.chunks(MAX_NAMES) {
        let answer = show(names).context("cannot ask systemd")?;
        let found = parse(&answer);
        ensure!(
            found.len() == names.len(),
            "systemd answered for {} units instead of {}",
            found.len(),
            names.len()
        );
        units.extend(names.iter().map(|&name| name.to_owned()).zip(found));
    }
    Ok(units)
}

/// The names of all services that systemd knows, to find what a misspelled one meant.
pub fn existing() -> Result<Vec<String>> {
    let arguments = ["list-unit-files", "--type=service", "--no-legend"];
    let answer = run(&arguments, SUGGESTION_TIMEOUT).context("cannot ask systemd")?;
    let names = answer.lines().filter_map(|line| line.split(' ').next());
    Ok(names.map(str::to_owned).collect())
}

fn show(names: &[&str]) -> Result<String> {
    let arguments = [&["show", "--property", PROPERTIES, "--"], names].concat();
    run(&arguments, TIMEOUT)
}

fn run(arguments: &[&str], timeout: Duration) -> Result<String> {
    let arguments = [&["--no-pager"], arguments].concat();
    command::output("systemctl", &arguments, DEFAULT_SEARCH_PATH, timeout)
}

/// Reads the answer: a block for each unit, with an empty line in between. The arguments of a
/// command can contain empty lines too, but no property follows those.
fn parse(answer: &str) -> Vec<Unit> {
    let mut blocks: Vec<String> = Vec::new();
    for part in answer.split("\n\n") {
        let key = part.trim_start().split_once('=').map(|(key, _)| key);
        match blocks.last_mut() {
            Some(block) if !key.is_some_and(is_property) => {
                block.push('\n');
                block.push_str(part);
            }
            _ => blocks.push(part.to_owned()),
        }
    }
    let blocks = blocks.iter().filter(|block| !block.trim().is_empty());
    blocks.map(|block| parse_unit(block)).collect()
}

fn is_property(key: &str) -> bool {
    PROPERTIES.split(',').any(|property| property == key)
}

fn parse_unit(block: &str) -> Unit {
    let mut unit = Unit::default();
    let mut search_path = String::new();
    for line in block.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "Id" => value.clone_into(&mut unit.id),
            "Names" => unit.names = value.split(' ').map(str::to_owned).collect(),
            "LoadState" => unit.is_missing = value == "not-found",
            "ActiveState" => unit.is_active = !matches!(value, "inactive" | "failed"),
            "MainPID" => unit.main_pid = value.parse().ok().filter(|&pid| pid != 0),
            "ControlPID" => unit.control_pid = value.parse().ok().filter(|&pid| pid != 0),
            "ControlGroup" => value.clone_into(&mut unit.control_group),
            // A `-` at the start means that it does not have to exist.
            "RootDirectory" => value
                .trim_start_matches('-')
                .trim_end_matches('/')
                .clone_into(&mut unit.root_directory),
            "RootImage" => unit.has_root_image = !value.is_empty(),
            "ExecSearchPath" => search_path = value.replace(' ', ":"),
            "PrivatePIDs" => unit.has_private_pids = Some(value != "no"),
            _ if key.starts_with("Exec") => {
                let command = value
                    .strip_prefix("{ path=")
                    .and_then(|value| value.split_once(" ; argv[]="));
                if let Some((path, _)) = command {
                    if key == "ExecStart" {
                        unit.start.push(path.to_owned());
                    }
                    unit.commands.push(path.to_owned());
                }
            }
            _ => {}
        }
    }
    if search_path.is_empty() {
        DEFAULT_SEARCH_PATH.clone_into(&mut search_path);
    }
    for path in unit.start.iter_mut().chain(&mut unit.commands) {
        find_program(path, &search_path, &unit.root_directory);
    }
    unit
}

/// Turns the name of a program into its path, if there is such a program.
fn find_program(path: &mut String, search_path: &str, root: &str) {
    if path.contains('/') {
        return;
    }
    let candidates = search_path.split(':').map(|dir| format!("{dir}/{path}"));
    let mut existing = candidates.filter(|path| {
        std::fs::symlink_metadata(format!("{root}{path}")).is_ok_and(|found| !found.is_dir())
    });
    if let Some(found) = existing.next() {
        *path = found;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // From systemd 257, shortened. The order of the properties is always the same.
    const ANSWER: &str = "\
MainPID=812
ControlPID=0
ExecStartPre={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ; ignore_errors=no ; pid=0 ; status=0/0 }
ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ; ignore_errors=no ; pid=812 ; status=0/0 }
ExecReload={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -t ; ignore_errors=no ; pid=0 ; status=0/0 }
ExecReload={ path=/bin/kill ; argv[]=/bin/kill -HUP $MAINPID ; ignore_errors=no ; pid=0 ; status=0/0 }
ControlGroup=/system.slice/ssh.service
RootDirectory=
PrivatePIDs=no
Id=ssh.service
Names=ssh.service sshd.service
LoadState=loaded
ActiveState=active

MainPID=0
ControlGroup=
Id=ngnix.service
Names=ngnix.service
LoadState=not-found
ActiveState=inactive
";

    #[test]
    fn old_control_groups_are_recognised() {
        assert!(is_old(
            "4:memory:/init.scope\n1:name=systemd:/init.scope\n0::/\n"
        ));
        assert!(is_old("1:name=systemd:/init.scope\n"));
        assert!(!is_old("1:name=systemd:/init.scope\n0::/init.scope\n"));
        assert!(!is_old("0::/init.scope\n"));
        // Another init system.
        assert!(!is_old("1:name=systemd:/\n0::/\n"));
        assert!(!is_old(""));
    }

    #[test]
    fn an_answer_is_read() {
        let [ssh, missing] = &parse(ANSWER)[..] else {
            panic!("two units");
        };
        assert_eq!(ssh.id, "ssh.service");
        assert_eq!(
            ssh.names,
            ["ssh.service", "sshd.service"].map(str::to_owned).into()
        );
        assert!(!ssh.is_missing && ssh.is_active);
        assert_eq!((ssh.main_pid, ssh.control_pid), (Some(812), None));
        assert_eq!(ssh.control_group, "/system.slice/ssh.service");
        assert_eq!(ssh.start, ["/usr/sbin/sshd"]);
        assert_eq!(ssh.commands.len(), 4);
        assert_eq!(ssh.has_private_pids, Some(false));
        assert!(missing.is_missing && !missing.is_active);
        assert_eq!((missing.main_pid, missing.has_private_pids), (None, None));
    }

    #[test]
    fn arguments_can_have_several_lines() {
        let script = "argv[]=/bin/sh -c a\n\nb x=1\n\n; ignore_errors=no";
        let answer = ANSWER.replace("argv[]=/usr/sbin/sshd -t ; ignore_errors=no", script);
        assert_ne!(answer, ANSWER);
        assert_eq!(parse(&answer), parse(ANSWER));
    }

    #[test]
    fn control_groups_can_have_another_name_than_the_unit() {
        let unit = |name| {
            of_process(&format!("0::/system.slice/{name}/x.service"))
                .0
                .unwrap()
                .to_owned()
        };
        assert_eq!(unit("nginx.service"), "nginx.service");
        assert_eq!(unit("_io.service"), "io.service");
        assert_eq!(unit("__x.service"), "_x.service");
    }

    #[test]
    fn units_of_containers_are_others() {
        assert!(is_of_system("/system.slice/web.service"));
        assert!(is_of_system(
            "/system.slice/system-web.slice/web@1.service/x"
        ));
        assert!(is_of_system("/web.service"));
        assert!(!is_of_system(
            "/system.slice/docker-1.scope/system.slice/web.service"
        ));
        assert!(!is_of_system("/docker/1/system.slice/web.service"));
    }

    #[test]
    fn programs_without_a_directory_are_looked_up() {
        let unit = |path: &str, search| {
            let line = format!("ExecStart={{ path={path} ; argv[]={path} -c x ; pid=0 }}");
            parse_unit(&format!("{search}\n{line}")).start.remove(0)
        };
        assert!(["/usr/bin/sh", "/bin/sh"].contains(&unit("sh", "").as_str()));
        assert_eq!(unit("sh", "ExecSearchPath=/none /bin"), "/bin/sh");
        assert_eq!(unit("no-such-program", ""), "no-such-program");
        assert_eq!(unit("/opt/a b/x", ""), "/opt/a b/x");
    }

    #[test]
    fn the_unit_of_a_process_is_the_outermost_one() {
        let unit = |path| of_process(path).0;
        assert_eq!(
            unit("0::/system.slice/nginx.service\n"),
            Some("nginx.service")
        );
        assert_eq!(
            unit("0::/user.slice/user-1.slice/user@1.service/app.slice/nginx.service"),
            Some("user@1.service")
        );
        assert_eq!(unit("0::/user.slice/user-1.slice/session-3.scope"), None);
        assert_eq!(unit("0::/x/.service"), None);
        assert_eq!(unit("4:memory:/x.service\n0::/\n"), None);
    }

    #[test]
    fn the_suffix_can_be_left_out() {
        assert_eq!(full_name("nginx"), "nginx.service");
        assert_eq!(full_name("nginx.service"), "nginx.service");
        assert_eq!(short_name("php8.4-fpm.service"), "php8.4-fpm");
    }
}
