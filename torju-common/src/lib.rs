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

// What happens to an action, ordered by strictness.

/// It is allowed, and nothing says so.
pub const ACTION_NONE: u32 = 0;
/// It is allowed, but reported.
pub const ACTION_ALERT: u32 = 1;
/// It fails with `EACCES`, and is reported.
pub const ACTION_BLOCK: u32 = 2;

// How a service is guarded. The first three are ordered by strictness.

/// The configuration does not name the service, so the default of each process applies.
pub const MODE_NONE: u32 = 0;
pub const MODE_LEARN: u32 = 1;
pub const MODE_BASIC: u32 = 2;
pub const MODE_ENFORCE: u32 = 3;
pub const MODE_OFF: u32 = 4;

/// Directory levels checked above a file. The place of a program that is deeper counts as
/// unknown, and files that services change as not protected.
pub const MAX_DIRECTORY_DEPTH: usize = 128;

// Why something is blocked or reported.

pub const RULE_WORLD_WRITABLE_DIRS: u32 = 1;
pub const RULE_MEMFD: u32 = 2;
/// The place of the program could not be determined.
pub const RULE_UNRESOLVABLE_PATH: u32 = 3;
/// A service cannot be followed, because there are too many threads.
pub const RULE_TOO_MANY_THREADS: u32 = 4;
pub const RULE_SERVICE_TOOLS: u32 = 5;
pub const RULE_SERVICE_SHELLS: u32 = 6;
/// Any other program that is not on the allowlist.
pub const RULE_NOT_ALLOWED: u32 = 7;
/// A service changes a protected file, or mounts something.
pub const RULE_SERVICE_FILES: u32 = 8;

/// Address of a `struct inode`, which identifies a file regardless of its path.
///
/// Device and inode numbers would not do: on overlayfs and btrfs, those that
/// `stat` returns are not the ones the kernel uses internally. The agent keeps
/// the files open, so the kernel cannot reuse the address for another inode.
pub type InodeAddress = u64;

/// Address of a `struct task_struct`, which identifies a thread while it exists.
pub type TaskAddress = u64;

/// A web server or PHP. The value of a program in `SERVICES`.
pub const PROGRAM_IS_WEB: u32 = 1;
/// `sshd` or a container runtime. Guarding does not start with these, except in a unit that is
/// named although it should start something else.
pub const PROGRAM_IS_EXEMPT: u32 = 2;

/// Number of a service: a unit that is guarded, or in which something is.
pub type ServiceNumber = u32;

/// For processes that do not belong to a unit.
pub const NO_SERVICE: ServiceNumber = 0;
/// For a unit that has no number, because `UNITS` is full.
pub const UNKNOWN_SERVICE: ServiceNumber = u32::MAX;
/// The kernel side counts from here, and the agent from 1. So a number is never used
/// twice while the agent runs.
pub const KERNEL_NUMBERS: ServiceNumber = 1 << 31;

/// Name of a unit, padded with NULs. No name can be longer than 255 bytes.
pub type UnitName = [u8; 256];

/// What is known about a thread, the value in `SERVICE_TASKS`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub service: ServiceNumber,
    /// `MARK_*`.
    pub state: u32,
}

/// The mode that applies if the configuration does not name the service, from
/// `MODE_LEARN` to `MODE_ENFORCE`. The thread is guarded if this is not zero.
pub const MARK_DEFAULT: u32 = 0xf;
/// The default that the thread gets once the program that it is executing has started,
/// which can still fail.
pub const MARK_STARTING: u32 = 0xf << MARK_STARTING_SHIFT;
pub const MARK_STARTING_SHIFT: u32 = 4;
/// The first process of a PID namespace that systemd made for a unit, with
/// `PrivatePIDs=yes`. Without it, the namespace belongs to a container.
pub const MARK_FIRST: u32 = 1 << 8;

/// How to treat a service, the value in `STATES`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceState {
    /// `MODE_*`.
    pub mode: u32,
    /// Selects the entries of `ALLOWED_PROGRAMS` and `ALLOWED_FILES` that count.
    pub policy: u32,
    /// Not zero if systemd could not say what the unit starts, which can be `sshd` then.
    pub is_unknown: u32,
}

/// Something that a service may start or change.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Allowed {
    pub service: ServiceNumber,
    pub policy: u32,
    pub directory: InodeAddress,
    /// Padded with NULs. In `ALLOWED_FILES`, it can be empty: then `directory` itself is
    /// meant, which can also be a file, with everything in it.
    pub name: [u8; FILE_NAME_LEN],
}

/// Room in `SEEN`. Until it is full, no event with `ACTION_ALERT` comes twice.
pub const MAX_SEEN: u32 = 4096;

/// Something that was reported, and is not reported again.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Seen {
    pub service: ServiceNumber,
    /// `EVENT_*`.
    pub kind: u32,
    pub directory: InodeAddress,
    /// Inode number and generation of the directory. They tell a new one from an old one
    /// that had the same address.
    pub inode: u64,
    pub generation: u32,
    pub reserved: u32,
    pub name: [u8; FILE_NAME_LEN],
}

/// Value of the programs in `EXECUTORS`.
pub const LAUNCHES: u32 = 1;

/// This file, or everything in this directory, is protected from services. Values
/// in `PROTECTED_INODES` combine these flags.
pub const INODE_PROTECTED: u32 = 1;
/// `PROTECTED_NAMES` has entries for this directory.
pub const DIR_HAS_NAMES: u32 = 2;
/// This directory leads to something protected, so services must not move or
/// remove it. Otherwise, they could put another one in its place.
pub const DIR_LEADS_TO_PROTECTED: u32 = 4;

/// This is an allowed program: services must not change its owner, mode or size either.
pub const INODE_IS_PROGRAM: u32 = 8;
/// Services must not even delete, empty or change the mode of anything in this directory.
pub const INODE_IS_LOCKED: u32 = 16;
/// `ALLOWED_FILES` has entries for this file or directory.
pub const INODE_HAS_ALLOWED: u32 = 32;

// Values in `PROTECTED_NAMES` combine these flags.

/// Services must not change what has this name, but can delete it.
pub const NAME_PROTECTED: u32 = 1;
/// A symbolic link that leads to a protected file. Services must not delete it either, or
/// they could put a directory of their own in its place.
pub const NAME_OF_LINK: u32 = 2;
/// Like `INODE_IS_PROGRAM`.
pub const NAME_OF_PROGRAM: u32 = 4;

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
#[derive(Clone, Copy, Debug, Default)]
pub struct TaskScan {
    /// Inode of the program that the thread runs, or zero.
    pub executable: InodeAddress,
    /// Set by the agent: what to add to the mark of the thread. Nothing if the state is
    /// zero. A thread that is guarded keeps its service, and its default can only become
    /// stricter.
    pub wanted: Mark,
    /// Set by the program: the mark before that.
    pub previous: Mark,
    /// Set by the program: what the request did, `SCAN_*`.
    pub outcome: u32,
    /// Set by the program: 1 if the thread is in a container.
    pub is_contained: u32,
    /// Set by the program: 1 if systemd has created the process to start a command with it,
    /// and has not done so yet.
    pub is_launching: u32,
    pub reserved: u32,
}

/// Nothing, or the thread had this mark before.
pub const SCAN_UNCHANGED: u32 = 0;
pub const SCAN_ADDED: u32 = 1;
/// There are too many threads.
pub const SCAN_FAILED: u32 = 2;

/// A program was executed. [`Event::path`] holds the names of the file and of the
/// directories above it, up to the root of the filesystem. Each one ends with a NUL, and so
/// does the list.
pub const EVENT_EXEC: u32 = 0;
/// A service changed a protected file.
pub const EVENT_WRITE: u32 = 1;
/// A service mounted a filesystem on [`Event::path`].
pub const EVENT_MOUNT: u32 = 2;
/// A web server or PHP starts in a unit that had no number yet, or systemd starts something
/// for a named one. [`Event::path`] is the name of the unit. This is only for the agent.
pub const EVENT_UNIT: u32 = 3;

/// [`Event::path_len`] if the names did not fit.
pub const PATH_LEN_UNKNOWN: u32 = u32::MAX;

/// [`Event::device`] if [`Event::path`] is not a list of names, but a path that ends with a
/// NUL.
pub const NO_DEVICE: u32 = u32::MAX;

/// The program is on the allowlist, but others than root can change it.
pub const EVENT_IS_UNSAFE: u32 = 1;

/// The kernel side remembers this report, and does not send it again. There is one exception: if it
/// has remembered `MAX_SEEN` of them, it has no room left.
pub const EVENT_IS_ONCE: u32 = 2;

/// Reported to userspace for each action that is blocked or reported.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// `EVENT_*`, without `EVENT_IS_*`.
    pub kind: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub service: ServiceNumber,
    /// `MODE_*`: the one that applied.
    pub mode: u32,
    /// `RULE_*`.
    pub rule: u32,
    /// `ACTION_*`.
    pub action: u32,
    /// `EVENT_IS_*`.
    pub flags: u32,
    /// Length of the full path, without the terminating NUL. It can be more than
    /// what `path` holds.
    pub path_len: u32,
    /// Device of the filesystem that contains the file, or `NO_DEVICE`.
    pub device: u32,
    pub comm: [u8; COMM_LEN],
    pub parent_comm: [u8; COMM_LEN],
    /// Possibly truncated.
    pub path: [u8; EVENT_PATH_LEN],
}

#[cfg(feature = "user")]
mod pod {
    // SAFETY: a repr(C) struct made only of integers, without padding.
    unsafe impl aya::Pod for super::Mark {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::ServiceState {}
    // SAFETY: as above.
    unsafe impl aya::Pod for super::Allowed {}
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
        assert_eq!(size_of::<Mark>(), 2 * 4);
        assert_eq!(size_of::<ServiceState>(), 3 * 4);
        assert_eq!(size_of::<Allowed>(), 2 * 4 + 8 + FILE_NAME_LEN);
        assert_eq!(size_of::<Seen>(), 2 * 4 + 2 * 8 + 2 * 4 + FILE_NAME_LEN);
        assert_eq!(size_of::<TaskScan>(), 8 + 2 * 8 + 4 * 4);
        assert_eq!(size_of::<FileName>(), 8 + FILE_NAME_LEN);
        assert_eq!(size_of::<Event>(), 12 * 4 + 2 * COMM_LEN + EVENT_PATH_LEN);
    }
}
