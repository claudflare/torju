//! Types shared between the eBPF programs and the userspace agent.
//!
//! Everything here crosses the kernel/userspace boundary as raw bytes, so all
//! structs are `repr(C)` and must not contain implicit padding.
#![no_std]

/// Size of the buffer a path is resolved into. Equal to the kernel's `PATH_MAX`.
pub const PATH_CAPACITY: usize = 4096;

/// Bytes of a path that take part in rule matching. This is the largest key
/// the kernel accepts for an LPM trie, and so the longest possible rule.
pub const RULE_PATH_LEN: usize = 256;

/// Bytes of the path copied into an event. Longer paths are truncated, and
/// [`ExecEvent::path_len`] still holds the real length.
pub const EVENT_PATH_LEN: usize = 1024;

pub const COMM_LEN: usize = 16;

// Ordered by strictness.

/// No rule matches: let the execution through silently.
pub const ACTION_NONE: u32 = 0;
/// Let the execution through silently.
pub const ACTION_ALLOW: u32 = 1;
/// Let the execution through and report it.
pub const ACTION_ALERT: u32 = 2;
/// Deny the execution with `EPERM` and report it.
pub const ACTION_BLOCK: u32 = 3;

/// The rule does not apply to callers marked in the `TRUSTED_CALLERS` map.
pub const FLAG_EXEMPT_TRUSTED_CALLERS: u32 = 1;

/// Directory levels checked above a program. Deeper programs count as
/// unresolvable.
pub const MAX_DIRECTORY_DEPTH: usize = 128;

/// Rule id reported when the kernel could not resolve the program's path.
pub const RULE_UNRESOLVABLE_PATH: u32 = u32::MAX;

/// Rule id reported when a service cannot be followed, because there are too many
/// threads.
pub const RULE_TOO_MANY_THREADS: u32 = u32::MAX - 1;

/// Address of a `struct inode`, which identifies a file regardless of its path.
///
/// Device and inode numbers would not do: on overlayfs and btrfs, those that
/// `stat` returns are not the ones the kernel uses internally. The agent keeps
/// the files open, so the kernel cannot reuse the address for another inode.
pub type InodeAddress = u64;

/// Address of a `struct task_struct`, which identifies a thread while it exists.
pub type TaskAddress = u64;

/// An application, such as one that runs on Node.js. The value of a program in
/// `SERVICES`, and of what it starts. Stricter classes have higher values.
pub const CLASS_APP: u32 = 1;
/// A web server or PHP.
pub const CLASS_SERVICE: u32 = 2;

/// What the agent and the `task_getpgid` program tell each other.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TaskScan {
    /// Inode of the program that the thread runs, or zero.
    pub executable: InodeAddress,
    /// Set by the agent: `CLASS_*` to restrict the thread, or zero.
    pub restrict: u32,
    /// Whether the last request to restrict a thread failed.
    pub failed: u32,
}

/// Value stored for each rule path, and for the directory or program there.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleValue {
    /// Index of the rule in the userspace rule table.
    pub rule_id: u32,
    /// One of the `ACTION_*` constants.
    pub action: u32,
    /// Bitmask of the `FLAG_*` constants.
    pub flags: u32,
}

/// Reported to userspace for each execution matching an alert or block rule.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ExecEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub rule_id: u32,
    pub action: u32,
    /// Length of the full path, without the terminating NUL.
    pub path_len: u32,
    pub comm: [u8; COMM_LEN],
    pub parent_comm: [u8; COMM_LEN],
    /// NUL-terminated, possibly truncated path.
    pub path: [u8; EVENT_PATH_LEN],
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY: a repr(C) struct made only of integers, without padding.
    unsafe impl aya::Pod for super::RuleValue {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::TaskScan {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_structs_have_no_padding() {
        assert_eq!(size_of::<RuleValue>(), 3 * 4);
        assert_eq!(
            size_of::<ExecEvent>(),
            7 * 4 + 2 * COMM_LEN + EVENT_PATH_LEN
        );
    }
}
