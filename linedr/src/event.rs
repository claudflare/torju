//! Decodes kernel events and formats them as JSON lines.

use linedr_common::{ACTION_BLOCK, ExecEvent};
use serde::Serialize;

use crate::policy::Policy;

/// One line of output. Field names are a stable interface for log pipelines.
#[derive(Serialize)]
pub struct Record<'a> {
    time: String,
    event: &'static str,
    action: &'static str,
    rule: &'a str,
    path: String,
    /// Whether `path` was cut because it is very long.
    path_truncated: bool,
    pid: u32,
    /// Name of the process that attempted the execution.
    comm: String,
    ppid: u32,
    parent_comm: String,
    uid: u32,
    gid: u32,
}

/// Reads an event from a ring buffer record.
pub fn decode(data: &[u8]) -> Option<ExecEvent> {
    if data.len() < size_of::<ExecEvent>() {
        return None;
    }
    // SAFETY: the length was checked, the read may be unaligned, and any bit
    // pattern is a valid ExecEvent.
    Some(unsafe { data.as_ptr().cast::<ExecEvent>().read_unaligned() })
}

impl<'a> Record<'a> {
    pub fn new(event: &ExecEvent, policy: &'a Policy) -> Self {
        let path = until_nul(&event.path);
        Self {
            time: format!("{:.3}", jiff::Timestamp::now()),
            event: "exec",
            action: if event.action == ACTION_BLOCK {
                "block"
            } else {
                "alert"
            },
            rule: policy.rule_name(event.rule_id),
            path: lossy(path),
            path_truncated: path.len() < event.path_len as usize,
            pid: event.pid,
            comm: lossy(until_nul(&event.comm)),
            ppid: event.ppid,
            parent_comm: lossy(until_nul(&event.parent_comm)),
            uid: event.uid,
            gid: event.gid,
        }
    }
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|&b| b == 0).next().unwrap_or_default()
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use linedr_common::{COMM_LEN, EVENT_PATH_LEN, RULE_UNRESOLVABLE_PATH};

    use super::*;
    use crate::config::Config;

    fn event(path: &[u8], path_len: u32) -> ExecEvent {
        let mut event = ExecEvent {
            pid: 1,
            ppid: 2,
            uid: 3,
            gid: 4,
            rule_id: RULE_UNRESOLVABLE_PATH,
            action: ACTION_BLOCK,
            path_len,
            comm: [b'c'; COMM_LEN],
            parent_comm: [0; COMM_LEN],
            path: [0; EVENT_PATH_LEN],
        };
        event.path[..path.len()].copy_from_slice(path);
        event
    }

    fn json(event: &ExecEvent) -> String {
        let policy = Policy::compile(&Config::default()).unwrap();
        serde_json::to_string(&Record::new(event, &policy)).unwrap()
    }

    #[test]
    fn hostile_paths_cannot_forge_log_lines() {
        let json = json(&event(b"/tmp/a\n{\"action\":\"allow\"}\xff", 27));
        assert!(!json.contains('\n'));
        assert!(json.contains(r#""path":"/tmp/a\n{\"action\":\"allow\"}"#));
    }

    #[test]
    fn truncated_paths_are_flagged() {
        assert!(json(&event(b"/tmp/a", 6)).contains(r#""path_truncated":false"#));
        assert!(json(&event(b"/tmp/a", 2000)).contains(r#""path_truncated":true"#));
    }

    #[test]
    fn short_records_are_ignored() {
        assert!(decode(&[0; size_of::<ExecEvent>() - 1]).is_none());
        assert!(decode(&[0; size_of::<ExecEvent>()]).is_some());
    }
}
