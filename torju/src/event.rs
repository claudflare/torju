//! Decodes kernel events and formats them as JSON lines.

use serde::Serialize;
use torju_common::{ACTION_BLOCK, EVENT_EXEC, EVENT_MOUNT, Event, PATH_LEN_UNKNOWN};

use crate::{mounts::Mounts, output::printable, policy::Policy};

/// One line of output. Field names are a stable interface for log pipelines.
#[derive(Serialize)]
pub struct Record<'a> {
    time: String,
    event: &'static str,
    action: &'static str,
    rule: &'a str,
    path: String,
    /// Whether `path` was cut because it is very long: at the end for a program, at
    /// the beginning for a file that was changed.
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

    pub fn new(event: &Event, policy: &'a Policy, mounts: &mut Mounts) -> Self {
        let (path, path_truncated) = if event.kind != EVENT_EXEC {
            let truncated = event.path_len == PATH_LEN_UNKNOWN;
            let path = path_from_names(&event.path);
            if truncated {
                (path, true)
            } else {
                (mounts.locate(event.device, &path), false)
            }
        } else {
            let path = until_nul(&event.path).to_vec();
            let truncated = path.len() < event.path_len as usize;
            (path, truncated)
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
            rule: policy.rule_name(event.rule_id),
            path: lossy(&path),
            path_truncated,
            pid: event.pid,
            comm: lossy(until_nul(&event.comm)),
            ppid: event.ppid,
            parent_comm: lossy(until_nul(&event.parent_comm)),
            uid: event.uid,
            gid: event.gid,
        }
    }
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
mod tests {
    use torju_common::{
        COMM_LEN, EVENT_PATH_LEN, EVENT_WRITE, RULE_SERVICE_FILES, RULE_UNRESOLVABLE_PATH,
    };

    use super::*;
    use crate::config::Config;

    fn event(path: &[u8], path_len: u32) -> Event {
        let mut event = Event {
            kind: EVENT_EXEC,
            pid: 1,
            ppid: 2,
            uid: 3,
            gid: 4,
            rule_id: RULE_UNRESOLVABLE_PATH,
            action: ACTION_BLOCK,
            path_len,
            device: u32::MAX,
            comm: [b'c'; COMM_LEN],
            parent_comm: [0; COMM_LEN],
            path: [0; EVENT_PATH_LEN],
        };
        event.path[..path.len()].copy_from_slice(path);
        event
    }

    fn json(event: &Event) -> String {
        let policy = Policy::compile(&Config::default());
        Record::new(event, &policy, &mut Mounts::default())
            .to_json()
            .unwrap()
    }

    #[test]
    fn hostile_paths_cannot_forge_log_lines() {
        let json = json(&event(b"/tmp/a\n{\"action\":\"allow\"}\xff", 27));
        assert!(!json.contains('\n'));
        assert!(json.contains(r#""path":"/tmp/a\n{\"action\":\"allow\"}"#));
    }

    #[test]
    fn terminals_do_not_act_on_paths() {
        let path = "/tmp/a\u{9b}31m\u{7f}\u{202e}\u{e9}\u{1b}";
        let json = json(&event(path.as_bytes(), path.len() as u32));
        assert!(json.contains(r#""path":"/tmp/a\u009b31m\u007f\u202e"#));
        assert!(!json.chars().any(char::is_control));
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["path"], path);
    }

    #[test]
    fn truncated_paths_are_flagged() {
        assert!(json(&event(b"/tmp/a", 6)).contains(r#""path_truncated":false"#));
        assert!(json(&event(b"/tmp/a", 2000)).contains(r#""path_truncated":true"#));
    }

    #[test]
    fn names_become_a_path() {
        let mut event = event(b"authorized_keys\0.ssh\0www\0", 25);
        event.kind = EVENT_WRITE;
        event.rule_id = RULE_SERVICE_FILES;
        let line = json(&event);
        let expected = r#""event":"write","action":"block","rule":"service-files","path":"/www/.ssh/authorized_keys","path_truncated":false"#;
        assert!(line.contains(expected), "{line}");
        event.path_len = PATH_LEN_UNKNOWN;
        assert!(json(&event).contains(r#""path_truncated":true"#));
    }

    #[test]
    fn short_records_are_ignored() {
        assert!(decode(&[0; size_of::<Event>() - 1]).is_none());
        assert!(decode(&[0; size_of::<Event>()]).is_some());
    }
}
