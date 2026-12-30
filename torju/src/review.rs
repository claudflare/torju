//! Turns what the configuration says about a service, and what systemd knows, into rules for
//! the kernel side. Also finds what needs attention, and explains what was blocked.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
};

use torju_common::{
    EVENT_EXEC, EVENT_IS_UNSAFE, EVENT_MOUNT, Event, MODE_NONE, MODE_OFF, PATH_LEN_UNKNOWN,
    RULE_MEMFD, RULE_TOO_MANY_THREADS, RULE_UNRESOLVABLE_PATH, RULE_WORLD_WRITABLE_DIRS,
};

use crate::{
    allow::{Place, inspect},
    config::{Config, DEFAULT_PATH, DIRECTORY, Mode, STATE_DIRECTORY, Service, is_in},
    event::rule_name,
    files::{FilePolicy, Writable},
    mounts::Mounts,
    output::printable,
    policy::Rules,
    processes::MAX_LAUNCH_AGE,
    services::Lists,
    state::{self, Units, suggestion},
    units::{self, Unit, is_template, short_name},
};

/// What the machine looks like at the moment.
pub struct Machine<'a> {
    pub lists: &'a Lists,
    pub files: &'a FilePolicy,
    pub mounts: &'a mut Mounts,
    /// Symbolic links are only followed, and programs only allowed, if they belong to this
    /// user.
    pub trusted_uid: u32,
}

/// Why a service can never be guarded. A web server or PHP in it is guarded nevertheless, by
/// default.
fn never_guarded(name: &str, unit: Option<&Unit>, machine: &mut Machine) -> Option<&'static str> {
    if is_user_session(name) {
        return Some("it contains the sessions of a user");
    }
    // The path can lead through a link. A service could replace one of its own, so that does
    // not count.
    let unit = unit?;
    let mut programs = unit.start.iter().filter_map(|path| {
        let found = inspect(
            &unit.root_directory,
            path,
            machine.trusted_uid,
            machine.mounts,
        );
        found.place
    });
    let lists = machine.lists;
    programs.any(|place| lists.is_exempt(&place.to_string())).then_some(
        "Torju does not guard sshd or container runtimes, because administrators and containers \
         must be able to do anything",
    )
}

fn is_user_session(name: &str) -> bool {
    name.starts_with("user@")
}

/// What applies to a service.
#[derive(Debug, Default)]
pub struct Review {
    pub rules: Rules,
    pub warnings: Vec<String>,
    /// A change in one of these directories can change the above.
    pub directories: BTreeSet<PathBuf>,
}

/// Finds the rules for a service, and what is wrong with them. `section` is what the
/// configuration says, if it names the service, and `unit` what systemd says, if it could be
/// asked.
pub fn review(
    name: &str,
    section: Option<&Service>,
    unit: Option<&Unit>,
    machine: &mut Machine,
) -> Review {
    let short = short_name(name);
    let mut review = Review::default();
    let mode = section.map_or(MODE_NONE, |section| section.mode.for_kernel());
    review.rules.mode = mode;
    review.rules.is_unknown = unit.is_none();
    if mode == MODE_OFF {
        return review;
    }
    if let Some(reason) = never_guarded(name, unit, machine) {
        review.rules.never_guarded = Some(reason);
        if section.is_some() {
            let text = format!("{short:?} is never guarded: {reason}");
            review.warnings.push(text);
            review.rules.mode = MODE_NONE;
        }
        return review;
    }

    if let Some(unit) = unit.filter(|unit| !unit.has_root_image) {
        let root = &unit.root_directory;
        for path in &unit.start {
            let found = inspect(root, path, machine.trusted_uid, machine.mounts);
            if let Some(place) = found.place
                && machine.lists.can_be_own(root, path, &place.to_string())
            {
                review.rules.programs.insert(place);
                review.directories.extend(found.directories);
            }
        }
        // These always run. They are guarded then, but not checked.
        let commands: BTreeSet<&String> = unit.commands.iter().collect();
        for path in commands {
            let found = inspect(root, path, machine.trusted_uid, machine.mounts);
            let is_missing = || !Path::new(&format!("{root}{path}")).exists();
            if let Some(refusal) = found.refusal
                && !is_missing()
            {
                review.warnings.push(format!(
                    "{short:?}: systemd starts {path} for it, which is not safe: {refusal}"
                ));
            }
        }
    }

    let Some(section) = section else {
        return review;
    };
    for path in &section.allow {
        let found = inspect("", path, machine.trusted_uid, machine.mounts);
        review.rules.programs.extend(found.place);
        review.directories.extend(found.directories);
        if let Some(refusal) = found.refusal {
            let text = format!("{short:?} may not start {path}: {refusal}");
            review.warnings.push(text);
        }
    }
    for path in &section.allow_write {
        if let Some(reason) = machine.files.no_effect(path) {
            let text = format!("{short:?}: allow-write has no effect for {path}: {reason}");
            review.warnings.push(text);
        }
        match machine.files.writable(path) {
            Ok(writable) => review.rules.writable.extend(writable),
            Err(error) => {
                let text = format!("{short:?} may not change {path}: {error:#}");
                review.warnings.push(text);
            }
        }
    }
    review
}

/// Takes back what `allow-write` says about programs that a service may start: whoever could
/// change one could start anything. `programs` are those of all services. Returns warnings.
pub fn protect_programs(name: &str, rules: &mut Rules, programs: &BTreeSet<Place>) -> Vec<String> {
    let mut warnings = BTreeSet::new();
    rules.writable.retain(|writable| {
        let program = programs.iter().find(|&program| match writable {
            Writable::Whole(path) => *path == program.to_string(),
            Writable::Named(place) => place == program,
        });
        if let Some(program) = program {
            warnings.insert(format!(
                "{:?} may not change {program}, although allow-write says so: a service may start \
                 it, and an attacker could replace it",
                short_name(name)
            ));
        }
        program.is_none()
    });
    warnings.into_iter().collect()
}

/// Takes back what a service may start if a service could change or replace it. `refused` has the
/// reasons, where a warning is needed. Returns the warnings.
pub fn refuse_programs(
    name: &str,
    rules: &mut Rules,
    refused: &BTreeMap<Place, Option<String>>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (program, reason) in refused {
        if rules.programs.remove(program) {
            rules.unprotected.insert(program.clone());
            warnings.extend(reason.as_ref().map(|reason| {
                format!(
                    "{:?} may not start {program}, although this is allowed: Torju cannot protect \
                     it, so an attacker could replace it: {reason}",
                    short_name(name)
                )
            }));
        }
    }
    warnings
}

/// Name of the file with the problems that only the agent can find, next to the last valid
/// configuration.
pub const PROBLEMS_FILE: &str = "problems";

/// Replaces the file with the problems. There is none if there are no problems.
pub fn write_problems(path: &Path, problems: &[String]) -> io::Result<()> {
    if problems.is_empty() {
        return match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    }
    let lines: Vec<String> = problems.iter().map(|text| printable(text)).collect();
    state::write(path, &(lines.join("\n") + "\n"))
}

/// What the agent has written there.
pub fn read_problems(path: &Path) -> Vec<String> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines().map(str::to_owned).collect()
}

/// Warnings for all names that no unit has. `existing` keeps the names of all units between
/// calls, so that systemd is only asked once.
pub fn unknown_services(
    config: &Config,
    units: &Units,
    existing: &mut Option<Vec<String>>,
) -> Vec<String> {
    let guarded = config.services.iter().filter(|(_, s)| s.mode != Mode::Off);
    let unknown: Vec<&String> = guarded
        .map(|(name, _)| name)
        .filter(|name| units.get(*name).is_some_and(|unit| unit.is_missing))
        .collect();
    if unknown.is_empty() {
        return Vec::new();
    }
    // Without it, there is only no suggestion.
    let existing = existing.get_or_insert_with(|| units::existing().unwrap_or_default());
    let warnings = unknown
        .into_iter()
        .map(|name| self::unknown(name, existing));
    warnings.collect()
}

/// Says that no unit has a name, and which one was probably meant.
fn unknown(name: &str, existing: &[String]) -> String {
    let short = short_name(name);
    if is_template(name) {
        return format!(
            "{short:?} is a template, which cannot be guarded. Name each service that is made \
             from it, such as \"{short}NAME\""
        );
    }
    let meant = suggestion(name, existing.iter().map(String::as_str));
    let meant = meant.map_or(String::new(), |meant| format!(": did you mean {meant:?}?"));
    format!("there is no service {short:?}, so nothing is guarded for it{meant}")
}

/// Says why something was blocked, and what to do if it is legitimate. `path` is the one in
/// the event, `is_visible` whether the host sees it, and `service` the name of the unit.
pub fn explain(
    event: &Event,
    path: &str,
    is_visible: bool,
    service: Option<(&str, Option<&Service>)>,
    rules: &Rules,
    trusted_uid: u32,
    mounts: &mut Mounts,
) -> String {
    let programs = &rules.programs;
    let rule = rule_name(event.rule);
    // Only the end of the path is known then, which can look like that of another file.
    let is_cut = event.path_len == PATH_LEN_UNKNOWN;
    let shown = if is_cut {
        &format!("[...]{path}")
    } else {
        path
    };
    let who = service.map_or("a web server or PHP".to_owned(), |(name, _)| {
        short_name(name).to_owned()
    });
    let what = match event.kind {
        EVENT_EXEC => format!("{who} was not allowed to start {shown} ({rule})"),
        EVENT_MOUNT => format!("{who} was not allowed to mount something on {shown} ({rule})"),
        _ => format!("{who} was not allowed to change {shown} ({rule})"),
    };
    if event.rule == RULE_TOO_MANY_THREADS {
        return format!("{what}: there are too many threads to follow it");
    }
    let Some((name, section)) = service else {
        return format!("{what}. It is in no unit, so nothing can be allowed for it");
    };
    let short = short_name(name);
    if is_user_session(name) {
        return format!("{what}. It is in a user session, so nothing can be allowed for it");
    }
    if let Some(reason) = rules.never_guarded {
        return format!(
            "{what}. Nothing can be allowed for a web server or PHP in {short}: {reason}"
        );
    }
    if !is_visible {
        return format!("{what}. The host does not see this file, so it cannot be allowed");
    }
    let only_modes = || {
        format!(
            "{what}. This cannot be allowed. If it is legitimate, only mode = \"learn\" or \"off\" \
             in [service.{short:?}] in {DEFAULT_PATH} lifts it"
        )
    };
    let entry = |key: &str| match section {
        Some(_) => format!("add {path:?} to {key} in [service.{short:?}] in {DEFAULT_PATH}"),
        None => format!(
            "add a section [service.{short:?}] to {DEFAULT_PATH}, with the lines mode = \"basic\" \
             and {key} = [{path:?}]. This guards all of {short} from its start"
        ),
    };

    if event.kind == EVENT_MOUNT || matches!(event.rule, RULE_MEMFD | RULE_UNRESOLVABLE_PATH) {
        return only_modes();
    }
    if is_cut {
        return format!(
            "{what}. The beginning of this path is missing, because it is too long for an event, so \
             Torju cannot say how to allow it. The full path is needed for that"
        );
    }
    if event.kind == EVENT_EXEC {
        let found = inspect("", path, trusted_uid, mounts);
        let is_in = |programs: &BTreeSet<Place>| {
            let place = found.place.as_ref();
            place.is_some_and(|place| programs.contains(place))
        };
        return match found.refusal {
            Some(refusal) => format!("{what}. It cannot be allowed as it is: {refusal}"),
            None if event.rule == RULE_WORLD_WRITABLE_DIRS => only_modes(),
            None if event.flags & EVENT_IS_UNSAFE != 0 => format!(
                "{what}. It is on the allowlist, but others than root could change it, or a \
                 directory that something is mounted on"
            ),
            None if is_in(&rules.unprotected) => format!(
                "{what}. It is on the allowlist, but Torju cannot protect it, so an attacker could \
                 replace it. The reason is in the output of torju check"
            ),
            None if is_in(programs) => format!("{what}. It is allowed now"),
            None => format!("{what}. If this is legitimate, {}", entry("allow")),
        };
    }
    if [DIRECTORY, STATE_DIRECTORY]
        .iter()
        .any(|own| is_in(path, own))
    {
        return format!("{what}. A service must not change the files of Torju");
    }
    if programs.iter().any(|program| program.to_string() == path) {
        return format!("{what}. Services must not change programs that they may start");
    }
    format!("{what}. If this is legitimate, {}", entry("allow-write"))
}

/// The same for a command that systemd took too long to start, see [`Found::slow`].
///
/// [`Found::slow`]: crate::processes::Found::slow
pub fn explain_slow_start(event: &Event, path: &str, name: &str) -> String {
    let (short, rule) = (short_name(name), rule_name(event.rule));
    format!(
        "{short} was not allowed to start {path} ({rule}). systemd was already starting this \
         command when Torju began to guard {short}, and took more than {} seconds. After that, \
         Torju cannot tell it apart from an attack, and checks it like any other program. Start \
         {short} again in a few seconds: then it does not matter how long systemd takes",
        MAX_LAUNCH_AGE.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use torju_common::{
        ACTION_BLOCK, EVENT_WRITE, MODE_ENFORCE, RULE_NOT_ALLOWED, RULE_SERVICE_FILES,
        RULE_SERVICE_TOOLS,
    };

    use super::*;

    fn review(name: &str, section: Option<&str>, unit: &Unit) -> (Rules, Vec<String>) {
        let section: Option<Service> = section.map(|text| toml::from_str(text).unwrap());
        let mut machine = Machine {
            lists: &Lists::look_up(0),
            files: &FilePolicy::new(0),
            mounts: &mut Mounts::default(),
            trusted_uid: 0,
        };
        let found = super::review(name, section.as_ref(), Some(unit), &mut machine);
        (found.rules, found.warnings)
    }

    fn starts(path: &str) -> Unit {
        Unit {
            start: vec![path.to_owned()],
            commands: vec![path.to_owned()],
            ..Unit::default()
        }
    }

    fn real(path: &str) -> String {
        let path = std::fs::canonicalize(path).unwrap();
        path.to_str().unwrap().to_owned()
    }

    #[test]
    fn the_own_program_is_allowed_unless_it_is_a_shell() {
        let (rules, warnings) = review("x.service", None, &starts("/usr/bin/env"));
        assert_eq!(rules.mode, MODE_NONE);
        let programs: Vec<String> = rules.programs.iter().map(Place::to_string).collect();
        assert_eq!(programs, [real("/usr/bin/env")]);
        assert_eq!(warnings, Vec::<String>::new());
        let (rules, _) = review("x.service", None, &starts("/bin/sh"));
        assert!(rules.programs.is_empty());
    }

    #[test]
    fn allowed_programs_are_added_with_a_reason_if_they_cannot_run() {
        let section = "mode = \"enforce\"\nallow = [\"/bin/sh\", \"/usr/bin/none\", \"/tmp/x\"]";
        let (rules, warnings) = review("x.service", Some(section), &Unit::default());
        assert_eq!(rules.mode, MODE_ENFORCE);
        assert_eq!(rules.programs.len(), 3);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
    }

    #[test]
    fn user_sessions_are_never_guarded() {
        let unit = Unit::default();
        let (rules, warnings) = review("user@1000.service", Some("mode = \"enforce\""), &unit);
        // A web server in it still has its default.
        assert_eq!((rules.mode, warnings.len()), (MODE_NONE, 1));
        // `off` is a choice.
        let (rules, warnings) = review("user@1000.service", Some("mode = \"off\""), &unit);
        assert_eq!((rules.mode, warnings.len()), (MODE_OFF, 0));
    }

    #[test]
    fn writing_elsewhere_is_no_problem_to_allow_but_has_no_effect() {
        let section = "mode = \"basic\"\nallow-write = [\"/etc/cron.d/\", \"/srv/x\"]";
        let (rules, warnings) = review("x.service", Some(section), &Unit::default());
        assert!(rules.writable.len() >= 3, "{:?}", rules.writable);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("/srv/x"));
    }

    #[test]
    fn sshd_is_never_guarded_but_only_root_can_say_that_it_is_sshd() {
        let machine = crate::paths::tests::Machine::new("exempt");
        let link = machine.0.join("python");
        std::os::unix::fs::symlink("/usr/sbin/sshd", &link).unwrap();
        let mut lists = Lists::default();
        lists.exempt.insert("/usr/sbin/sshd".to_owned());
        let section: Service = toml::from_str("mode = \"enforce\"").unwrap();
        for (path, expected) in [
            ("/usr/sbin/sshd", MODE_NONE),
            // The tests do not run as root, so this link belongs to a user.
            (link.to_str().unwrap(), MODE_ENFORCE),
        ] {
            let mut machine = Machine {
                lists: &lists,
                files: &FilePolicy::new(0),
                mounts: &mut Mounts::default(),
                trusted_uid: 0,
            };
            let unit = starts(path);
            let found = super::review("x.service", Some(&section), Some(&unit), &mut machine);
            assert_eq!(found.rules.mode, expected, "{path}");
        }
    }

    #[test]
    fn allowed_programs_cannot_be_writable() {
        let section = "mode = \"basic\"\nallow-write = [\"/usr/bin/env\", \"/etc/cron.d/\"]";
        let (mut rules, _) = review("x.service", Some(section), &Unit::default());
        let count = rules.writable.len();
        let (own, _) = review("y.service", None, &starts("/usr/bin/env"));
        let warnings = protect_programs("x.service", &mut rules, &own.programs);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(rules.writable.len(), count - 2, "{:?}", rules.writable);
    }

    #[test]
    fn programs_that_cannot_be_protected_are_not_allowed() {
        let section =
            "mode = \"enforce\"\nallow = [\"/usr/bin/env\", \"/usr/bin/id\", \"/usr/bin/tr\"]";
        let (mut rules, _) = review("x.service", Some(section), &Unit::default());
        let place = |path| inspect("", path, 0, &mut Mounts::default()).place.unwrap();
        let [env, id, tr] = ["/usr/bin/env", "/usr/bin/id", "/usr/bin/tr"].map(place);
        let reason = Some("too many".to_owned());
        let refused = BTreeMap::from([
            (env.clone(), reason.clone()),
            (id.clone(), reason.clone()),
            // Of another service, and one whose directory is missing.
            (place("/usr/bin/none"), reason),
            (tr.clone(), None),
        ]);
        let warnings = refuse_programs("x.service", &mut rules, &refused);
        assert!(rules.programs.is_empty());
        assert_eq!(rules.unprotected, [env, id, tr].into());
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].ends_with("too many"), "{warnings:?}");
        // SAFETY: any bit pattern is a valid event.
        let mut event: Event = unsafe { std::mem::zeroed() };
        (event.kind, event.rule) = (EVENT_EXEC, RULE_NOT_ALLOWED);
        let service = Some(("x.service", None));
        let path = real("/usr/bin/env");
        let text = explain(
            &event,
            &path,
            true,
            service,
            &rules,
            0,
            &mut Mounts::default(),
        );
        assert!(text.contains("cannot protect it"), "{text}");
    }

    #[test]
    fn unknown_names_get_a_suggestion() {
        let existing = ["nginx.service".to_owned()];
        assert!(unknown("ngnix.service", &existing).ends_with("did you mean \"nginx\"?"));
        assert!(unknown("app.service", &existing).ends_with("guarded for it"));
        assert!(unknown("app@.service", &existing).contains("\"app@NAME\""));
    }

    #[test]
    fn blocks_are_explained() {
        // SAFETY: any bit pattern is a valid event.
        let mut event: Event = unsafe { std::mem::zeroed() };
        event.action = ACTION_BLOCK;
        let mut rules = Rules::default();
        let mut explain = |kind, rule, path: &str, service| {
            (event.kind, event.rule) = (kind, rule);
            super::explain(
                &event,
                path,
                true,
                service,
                &rules,
                0,
                &mut Mounts::default(),
            )
        };
        let section: Service = toml::from_str("mode = \"basic\"").unwrap();
        let named = Some(("php8.4-fpm.service", Some(&section)));
        let env = real("/usr/bin/env");
        let text = explain(EVENT_EXEC, RULE_NOT_ALLOWED, &env, named);
        let expected = format!("add \"{env}\" to allow in [service.\"php8.4-fpm\"]");
        assert!(text.contains(&expected), "{text}");
        let text = explain(
            EVENT_EXEC,
            RULE_SERVICE_TOOLS,
            &env,
            Some(("x.service", None)),
        );
        assert!(text.contains("mode = \"basic\" and allow = ["), "{text}");
        let text = explain(EVENT_EXEC, RULE_WORLD_WRITABLE_DIRS, "/tmp/x", named);
        assert!(text.contains("cannot be allowed"), "{text}");
        for (kind, rule) in [(EVENT_EXEC, RULE_MEMFD), (EVENT_MOUNT, RULE_SERVICE_FILES)] {
            let text = explain(kind, rule, "/x", named);
            assert!(text.contains("only mode = \"learn\" or \"off\""), "{text}");
        }
        let text = explain(EVENT_WRITE, RULE_SERVICE_FILES, "/etc/cron.d/x", named);
        assert!(text.contains("to allow-write in"), "{text}");
        let text = explain(
            EVENT_WRITE,
            RULE_SERVICE_FILES,
            "/etc/torju/config.toml",
            named,
        );
        assert!(!text.contains("allow-write"), "{text}");
        let text = explain(EVENT_EXEC, RULE_SERVICE_TOOLS, &env, None);
        assert!(text.contains("in no unit"), "{text}");
        // This is only the end of a path. Files with this one exist, but are others.
        event.path_len = PATH_LEN_UNKNOWN;
        for (kind, rule, path) in [
            (EVENT_EXEC, RULE_NOT_ALLOWED, env.as_str()),
            (EVENT_WRITE, RULE_SERVICE_FILES, "/etc/cron.d/x"),
            (EVENT_WRITE, RULE_SERVICE_FILES, "/etc/torju/config.toml"),
        ] {
            (event.kind, event.rule) = (kind, rule);
            let mounts = &mut Mounts::default();
            let text = super::explain(&event, path, true, named, &rules, 0, mounts);
            assert!(text.contains(&format!(" [...]{path} (")), "{text}");
            assert!(
                text.contains("The beginning of this path is missing"),
                "{text}"
            );
            assert!(
                !text.contains("add ") && !text.contains("files of Torju"),
                "{text}"
            );
        }
        event.path_len = 1;
        rules.never_guarded = Some("it runs sshd");
        let text = super::explain(
            &event,
            &env,
            true,
            Some(("ssh.service", None)),
            &rules,
            0,
            &mut Mounts::default(),
        );
        assert!(text.ends_with("PHP in ssh: it runs sshd"), "{text}");
        let text = explain_slow_start(&event, &env, "php8.4-fpm.service");
        assert!(text.contains("took more than 90 seconds"), "{text}");
        assert!(text.contains("Start php8.4-fpm again"), "{text}");
    }
}
