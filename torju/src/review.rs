//! Turns what the configuration says about a service, and what systemd knows, into rules for
//! the kernel side. Also finds what needs attention, and explains what was blocked.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use torju_common::{
    EVENT_EXEC, EVENT_IS_UNSAFE, EVENT_MOUNT, Event, MODE_NONE, MODE_OFF, RULE_MEMFD,
    RULE_TOO_MANY_THREADS, RULE_UNRESOLVABLE_PATH, RULE_WORLD_WRITABLE_DIRS,
};

use crate::{
    allow::{Place, inspect},
    config::{Config, DEFAULT_PATH, DIRECTORY, Mode, STATE_DIRECTORY, Service, is_in},
    event::rule_name,
    files::FilePolicy,
    mounts::Mounts,
    output::printable,
    policy::Rules,
    services::Lists,
    state::{self, Units, suggestion},
    units::{Unit, existing, is_template, short_name},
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

/// Why a service can never be guarded.
fn never_guarded(name: &str, unit: Option<&Unit>, lists: &Lists) -> Option<&'static str> {
    if name.starts_with("user@") {
        return Some("it contains the sessions of a user");
    }
    // The path can lead through a link.
    let real = |path: &String| {
        std::fs::canonicalize(path)
            .ok()?
            .into_os_string()
            .into_string()
            .ok()
    };
    let mut programs = unit?.start.iter().filter_map(real);
    programs.any(|path| lists.is_exempt(&path)).then_some(
        "Torju does not guard sshd or container runtimes, because administrators and containers \
         must be able to do anything",
    )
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
    if mode == MODE_OFF {
        return review;
    }
    if let Some(reason) = never_guarded(name, unit, machine.lists) {
        if section.is_some() {
            let text = format!("{short:?} is never guarded: {reason}");
            review.warnings.push(text);
            review.rules.mode = MODE_OFF;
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
        if !machine.files.covers(path) {
            review.warnings.push(format!(
                "{short:?}: allow-write has no effect for {path}, because Torju does not protect it"
            ));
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

/// Warnings for all names that no unit has.
pub fn unknown_services(config: &Config, units: &Units) -> Vec<String> {
    let guarded = config.services.iter().filter(|(_, s)| s.mode != Mode::Off);
    let unknown: Vec<&String> = guarded
        .map(|(name, _)| name)
        .filter(|name| units.get(*name).is_some_and(|unit| unit.is_missing))
        .collect();
    if unknown.is_empty() {
        return Vec::new();
    }
    // Without it, there is only no suggestion.
    let existing = existing().unwrap_or_default();
    let warnings = unknown
        .into_iter()
        .map(|name| self::unknown(name, &existing));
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
/// the event, and `service` the name of the unit.
pub fn explain(
    event: &Event,
    path: &str,
    service: Option<(&str, Option<&Service>)>,
    programs: &BTreeSet<Place>,
    trusted_uid: u32,
    mounts: &mut Mounts,
) -> String {
    let rule = rule_name(event.rule);
    let who = service.map_or("a web server or PHP".to_owned(), |(name, _)| {
        short_name(name).to_owned()
    });
    let what = match event.kind {
        EVENT_EXEC => format!("{who} was not allowed to start {path} ({rule})"),
        EVENT_MOUNT => format!("{who} was not allowed to mount something on {path} ({rule})"),
        _ => format!("{who} was not allowed to change {path} ({rule})"),
    };
    if event.rule == RULE_TOO_MANY_THREADS {
        return format!("{what}: there are too many threads to follow it");
    }
    let Some((name, section)) = service else {
        return format!("{what}. It is in no unit, so nothing can be allowed for it");
    };
    let short = short_name(name);
    let only_modes = || {
        format!(
            "{what}. This cannot be allowed. If it is legitimate, only mode = \"learn\" or \"off\" \
             in [service.{short:?}] in {DEFAULT_PATH} lifts it"
        )
    };
    let entry = |key: &str| match section {
        Some(_) => format!("add {path:?} to {key} in [service.{short:?}] in {DEFAULT_PATH}"),
        None => format!(
            "add this to {DEFAULT_PATH}, which guards all of {short} from its start: \
             [service.{short:?}] mode = \"basic\" {key} = [{path:?}]"
        ),
    };

    if event.kind == EVENT_MOUNT || matches!(event.rule, RULE_MEMFD | RULE_UNRESOLVABLE_PATH) {
        return only_modes();
    }
    if event.kind == EVENT_EXEC {
        let found = inspect("", path, trusted_uid, mounts);
        let is_listed = found
            .place
            .as_ref()
            .is_some_and(|place| programs.contains(place));
        return match found.refusal {
            Some(refusal) => format!("{what}. It cannot be allowed as it is: {refusal}"),
            None if event.rule == RULE_WORLD_WRITABLE_DIRS => only_modes(),
            None if event.flags & EVENT_IS_UNSAFE != 0 => format!(
                "{what}. It is on the allowlist, but others than root could change it, or a \
                 directory that something is mounted on"
            ),
            None if is_listed => format!("{what}. It is allowed now"),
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
        assert_eq!((rules.mode, warnings.len()), (MODE_OFF, 1));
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
        let mut explain = |kind, rule, path: &str, service| {
            (event.kind, event.rule) = (kind, rule);
            super::explain(
                &event,
                path,
                service,
                &BTreeSet::new(),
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
        assert!(text.contains("mode = \"basic\" allow = ["), "{text}");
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
    }
}
