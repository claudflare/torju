//! Decodes kernel events and formats them as JSON lines.

use serde::Serialize;
use torju_common::{
    ACTION_BLOCK, EVENT_EXEC, EVENT_MOUNT, EVENT_UNIT, Event, MODE_BASIC, MODE_ENFORCE, MODE_LEARN,
    NO_DEVICE, PATH_LEN_UNKNOWN, RULE_MEMFD, RULE_NOT_ALLOWED, RULE_SERVICE_FILES,
    RULE_SERVICE_SHELLS, RULE_SERVICE_TOOLS, RULE_TOO_MANY_THREADS, RULE_UNRESOLVABLE_PATH,
    RULE_WORLD_WRITABLE_DIRS,
};

use crate::{mounts::Mounts, output::printable, units::short_name};

/// One line of output. Field names are a stable interface for log pipelines.
#[derive(Serialize)]
pub struct Record<'a> {
    time: String,
    event: &'static str,
    action: &'static str,
    rule: &'static str,
    /// The unit, without its suffix. `None` for a web server that is in none.
    service: Option<&'a str>,
    /// The mode that applied.
    mode: &'static str,
    /// Where the program or file is on the host. A service can see another path.
    pub path: String,
    /// Whether the beginning of `path` is missing because it is very long.
    path_truncated: bool,
    pid: u32,
    /// Name of the process that attempted this.
    comm: String,
    ppid: u32,
    parent_comm: String,
    uid: u32,
    gid: u32,
}

/// Reads an event from a ring buffer record.
pub fn decode(data: &[u8]) -> Option<Event> {
    if data.len() < size_of::<Event>() {
        return None;
    }
    // SAFETY: the length was checked, the read may be unaligned, and any bit
    // pattern is a valid Event.
    Some(unsafe { data.as_ptr().cast::<Event>().read_unaligned() })
}

impl<'a> Record<'a> {
    /// The event as one line of JSON.
    pub fn to_json(&self) -> Option<String> {
        // This leaves some control characters as they are, but only within strings.
        serde_json::to_string(self)
            .ok()
            .map(|json| printable(&json))
    }

    /// `service` is the name of its unit.
    pub fn new(event: &Event, service: Option<&'a str>, mounts: &mut Mounts) -> Self {
        let is_truncated = event.path_len == PATH_LEN_UNKNOWN;
        let path = if event.device == NO_DEVICE {
            text(event)
        } else {
            let path = path_from_names(&event.path);
            if is_truncated {
                path
            } else {
                mounts.locate(event.device, &path)
            }
        };
        Self {
            time: format!("{:.3}", jiff::Timestamp::now()),
            event: match event.kind {
                EVENT_EXEC => "exec",
                EVENT_MOUNT => "mount",
                _ => "write",
            },
            action: if event.action == ACTION_BLOCK {
                "block"
            } else {
                "alert"
            },
            rule: rule_name(event.rule),
            service: service.map(short_name),
            mode: mode_name(event.mode),
            path: lossy(&path),
            path_truncated: is_truncated,
            pid: event.pid,
            comm: lossy(until_nul(&event.comm)),
            ppid: event.ppid,
            parent_comm: lossy(until_nul(&event.parent_comm)),
            uid: event.uid,
            gid: event.gid,
        }
    }
}

/// Whether an event is only for the agent.
pub fn is_internal(event: &Event) -> bool {
    event.kind == EVENT_UNIT
}

/// Name of a `RULE_*` constant, which is a stable interface as well.
pub fn rule_name(rule: u32) -> &'static str {
    match rule {
        RULE_WORLD_WRITABLE_DIRS => "world-writable-dirs",
        RULE_MEMFD => "memfd",
        RULE_UNRESOLVABLE_PATH => "unresolvable-path",
        RULE_TOO_MANY_THREADS => "too-many-service-threads",
        RULE_SERVICE_TOOLS => "service-tools",
        RULE_SERVICE_SHELLS => "service-shells",
        RULE_NOT_ALLOWED => "not-allowed",
        RULE_SERVICE_FILES => "service-files",
        _ => "unknown",
    }
}

fn mode_name(mode: u32) -> &'static str {
    match mode {
        MODE_LEARN => "learn",
        MODE_BASIC => "basic",
        MODE_ENFORCE => "enforce",
        _ => "off",
    }
}

/// The path of an event that is not a list of names.
pub fn text(event: &Event) -> Vec<u8> {
    until_nul(&event.path).to_vec()
}

/// Path in its filesystem, from the names of a file and the directories above it.
fn path_from_names(names: &[u8]) -> Vec<u8> {
    let names: Vec<&[u8]> = names
        .split(|&byte| byte == 0)
        .take_while(|name| !name.is_empty())
        .collect();
    let mut path = Vec::new();
    for name in names.iter().rev() {
        path.push(b'/');
        path.extend_from_slice(name);
    }
    path
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
pub mod tests {
    use torju_common::{COMM_LEN, EVENT_PATH_LEN, EVENT_WRITE};

    use super::*;

    pub fn event(names: &[u8]) -> Event {
        let mut event = Event {
            kind: EVENT_EXEC,
            pid: 1,
            ppid: 2,
            uid: 3,
            gid: 4,
            service: 1,
            mode: MODE_BASIC,
            rule: RULE_SERVICE_TOOLS,
            action: ACTION_BLOCK,
            flags: 0,
            path_len: names.len() as u32,
            device: 0xfff_ffff,
            comm: [b'c'; COMM_LEN],
            parent_comm: [0; COMM_LEN],
            path: [0; EVENT_PATH_LEN],
        };
        event.path[..names.len()].copy_from_slice(names);
        event
    }

    fn json(event: &Event) -> String {
        Record::new(event, Some("php8.4-fpm.service"), &mut Mounts::default())
            .to_json()
            .unwrap()
    }

    #[test]
    fn hostile_names_cannot_forge_log_lines() {
        let json = json(&event(b"a\n{\"action\":\"allow\"}\xff\0tmp\0"));
        assert!(!json.contains('\n'));
        assert!(json.contains(r#""path":"/tmp/a\n{\"action\":\"allow\"}"#));
    }

    #[test]
    fn terminals_do_not_act_on_names() {
        let name = "a\u{9b}31m\u{7f}\u{202e}\u{e9}\u{1b}";
        let json = json(&event(format!("{name}\0tmp\0").as_bytes()));
        assert!(json.contains(r#""path":"/tmp/a\u009b31m\u007f\u202e"#));
        assert!(!json.chars().any(char::is_control));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["path"], format!("/tmp/{name}"));
    }

    #[test]
    fn names_become_a_path() {
        let mut event = event(b"authorized_keys\0.ssh\0www\0");
        event.kind = EVENT_WRITE;
        event.rule = RULE_SERVICE_FILES;
        let line = json(&event);
        let expected = r#""event":"write","action":"block","rule":"service-files","service":"php8.4-fpm","mode":"basic","path":"/www/.ssh/authorized_keys","path_truncated":false"#;
        assert!(line.contains(expected), "{line}");
        event.path_len = PATH_LEN_UNKNOWN;
        assert!(json(&event).contains(r#""path_truncated":true"#));
    }

    #[test]
    fn programs_in_memory_have_a_text_instead() {
        let mut event = event(b"/memfd:x (deleted)\0");
        event.device = NO_DEVICE;
        let record = Record::new(&event, None, &mut Mounts::default());
        let line = record.to_json().unwrap();
        assert!(
            line.contains(r#""service":null"#) && line.contains(r#""path":"/memfd:x (deleted)""#)
        );
    }

    #[test]
    fn short_records_are_ignored() {
        assert!(decode(&[0; size_of::<Event>() - 1]).is_none());
        assert!(decode(&[0; size_of::<Event>()]).is_some());
    }
}
