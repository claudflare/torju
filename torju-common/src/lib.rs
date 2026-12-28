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

/// Bytes of the path copied into an event. Longer paths are truncated.
pub const EVENT_PATH_LEN: usize = 1024;

pub const COMM_LEN: usize = 16;

/// Offset of a field that this kernel does not have.
pub const NO_OFFSET: u64 = u64::MAX;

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
/// The rule does not apply to what root starts through the dynamic loader, except in
/// services.
pub const FLAG_EXEMPT_ROOT_IN_LOADER: u32 = 2;

/// Directory levels checked above a file. Programs that are deeper are always
/// blocked, and files that services change count as not protected.
pub const MAX_DIRECTORY_DEPTH: usize = 128;

/// Rule id reported when the kernel could not resolve the program's path.
pub const RULE_UNRESOLVABLE_PATH: u32 = u32::MAX;

/// Rule id reported when a service cannot be followed, because there are too many
/// threads.
pub const RULE_TOO_MANY_THREADS: u32 = u32::MAX - 1;

/// Rule id reported when a service changes a protected file.
pub const RULE_SERVICE_FILES: u32 = u32::MAX - 2;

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

/// This file, or everything in this directory, is protected from services. Values
/// in `PROTECTED_INODES` combine these flags.
pub const INODE_PROTECTED: u32 = 1;
/// `PROTECTED_NAMES` has entries for this directory.
pub const DIR_HAS_NAMES: u32 = 2;
/// This directory leads to something protected, so services must not move or
/// remove it. Otherwise, they could put another one in its place.
pub const DIR_LEADS_TO_PROTECTED: u32 = 4;

/// The value of most entries in `PROTECTED_NAMES`: services must not change what
/// has this name, but can delete it.
pub const NAME_PROTECTED: u32 = 1;
/// The name of a symbolic link that leads to a protected file. Services must not
/// delete it either, or they could put a directory of their own in its place.
pub const NAME_OF_LINK: u32 = 2;

/// Size of a name in `PROTECTED_NAMES`, with at least one NUL at the end.
pub const FILE_NAME_LEN: usize = 64;

/// A file or directory that services must not change, which may not exist.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileName {
    /// The directory that contains it, or zero for a file in any directory.
    pub directory: InodeAddress,
    /// Padded with NULs.
    pub name: [u8; FILE_NAME_LEN],
}

/// What the agent and the `task_getpgid` program tell each other.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TaskScan {
    /// Inode of the program that the thread runs, or zero.
    pub executable: InodeAddress,
    /// Set by the agent: `CLASS_*` to restrict the thread, or zero.
    pub restrict: u32,
    /// Set by the program: what a request to restrict the thread did, `SCAN_*`.
    pub outcome: u32,
}

/// Nothing, or the thread was restricted before.
pub const SCAN_UNCHANGED: u32 = 0;
pub const SCAN_ADDED: u32 = 1;
/// There are too many threads.
pub const SCAN_FAILED: u32 = 2;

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

/// A program was executed, or a process that was started through the dynamic loader mapped
/// a program or library. [`Event::path`] is its path, NUL-terminated.
pub const EVENT_EXEC: u32 = 0;
/// A service changed a protected file. [`Event::path`] holds the names of the file
/// and of the directories above it, up to the root of the filesystem. Each one ends
/// with a NUL, and so does the list.
pub const EVENT_WRITE: u32 = 1;

/// A service mounted a filesystem on [`Event::path`], which is like that of
/// `EVENT_WRITE`.
pub const EVENT_MOUNT: u32 = 2;

/// [`Event::path_len`] if the names did not fit.
pub const PATH_LEN_UNKNOWN: u32 = u32::MAX;

/// Reported to userspace for each action matching an alert or block rule.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// One of the `EVENT_*` constants.
    pub kind: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub rule_id: u32,
    pub action: u32,
    /// Length of the full path, without the terminating NUL. It can be more than
    /// what `path` holds.
    pub path_len: u32,
    /// Device of the filesystem that contains the file, except for `EVENT_EXEC`.
    pub device: u32,
    pub comm: [u8; COMM_LEN],
    pub parent_comm: [u8; COMM_LEN],
    /// Possibly truncated.
    pub path: [u8; EVENT_PATH_LEN],
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY: a repr(C) struct made only of integers, without padding.
    unsafe impl aya::Pod for super::RuleValue {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::TaskScan {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::FileName {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_structs_have_no_padding() {
        assert_eq!(size_of::<RuleValue>(), 3 * 4);
        assert_eq!(size_of::<FileName>(), 8 + FILE_NAME_LEN);
        assert_eq!(size_of::<Event>(), 9 * 4 + 2 * COMM_LEN + EVENT_PATH_LEN);
    }
}
