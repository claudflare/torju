//! Access to kernel structures.
//!
//! Field offsets differ between kernels, and Rust cannot emit CO-RE relocations
//! yet. Instead, the agent looks the offsets up in the running kernel's BTF and
//! stores them in the read-only globals below before loading the program. The
//! verifier sees read-only globals as constants, so it can still type-check
//! direct accesses made through them.

use core::mem::MaybeUninit;

use aya_ebpf::{
    Global,
    bindings::path,
    helpers::{
        bpf_d_path, bpf_get_current_task, bpf_probe_read_kernel,
        generated::{
            bpf_probe_read_kernel as bpf_probe_read_kernel_raw, bpf_probe_read_kernel_str,
        },
    },
};
use torju_common::{
    COMM_LEN, EVENT_PATH_LEN, FILE_NAME_LEN, InodeAddress, MAX_DIRECTORY_DEPTH, NO_OFFSET,
    PATH_CAPACITY, TaskAddress,
};

/// Set in `file.f_mode` if the file was opened for writing.
const FMODE_WRITE: u32 = 2;

/// Set in `file.f_mode` if opening the file has created it.
const FMODE_CREATED: u32 = 1 << 20;

/// Longest name of a file, with a NUL.
const NAME_CAPACITY: usize = 256;

/// Parents of a process that are followed at most.
const MAX_PARENTS: usize = 64;

/// Copies of a mount in other namespaces that are looked at.
const MAX_PEERS: usize = 128;

/// Names written by [`names`] at most.
const MAX_NAMES: usize = 32;

/// Control groups above a process that are looked at.
const MAX_CGROUPS: usize = 64;

/// PID namespaces that the kernel allows inside of each other.
const MAX_PID_LEVEL: u32 = 32;

/// Size of the buffer that [`unit_name`] needs. A read of 8 bytes that starts anywhere in
/// the name must stay in it.
pub const UNIT_BUFFER_LEN: usize = NAME_CAPACITY + 16;

macro_rules! offsets {
    ($($name:ident),* $(,)?) => {
        $(
            #[unsafe(no_mangle)]
            static $name: Global<u64> = Global::new(0);
        )*
    };
}

offsets!(
    OFF_BPRM_FILE,
    OFF_BPRM_FILENAME,
    OFF_BPRM_INTERP,
    OFF_FILE_PATH,
    OFF_FILE_INODE,
    OFF_FILE_MODE,
    OFF_PATH_DENTRY,
    OFF_PATH_MNT,
    OFF_VFSMOUNT_ROOT,
    OFF_MOUNT_MNT,
    OFF_MOUNT_PARENT,
    OFF_MOUNT_POINT,
    OFF_MOUNT_NS,
    OFF_MOUNT_SHARE,
    OFF_DENTRY_INODE,
    OFF_DENTRY_PARENT,
    OFF_DENTRY_NAME,
    OFF_DENTRY_SB,
    OFF_DENTRY_ALIAS,
    OFF_QSTR_NAME,
    OFF_SB_DEV,
    OFF_SB_TYPE,
    OFF_FSTYPE_NAME,
    OFF_INODE_DENTRY,
    OFF_INODE_UID,
    OFF_INODE_MODE,
    OFF_INODE_NUMBER,
    OFF_INODE_GENERATION,
    OFF_IATTR_VALID,
    OFF_TASK_MM,
    OFF_MM_EXE_FILE,
    OFF_TASK_PARENT,
    OFF_TASK_NSPROXY,
    OFF_NSPROXY_MNT_NS,
    OFF_TASK_TGID,
    OFF_TASK_COMM,
    OFF_TASK_CGROUPS,
    OFF_CSS_SET_CGROUP,
    OFF_CGROUP_CSS,
    OFF_CSS_PARENT,
    OFF_CGROUP_NODE,
    OFF_NODE_NAME,
    OFF_TASK_PID,
    OFF_PID_LEVEL,
    OFF_PID_NUMBERS,
    OFF_UPID_NS,
    OFF_PID_NS_FIRST,
);

/// The `struct file` of the program being executed.
///
/// # Safety
///
/// `bprm` must be the hook's `struct linux_binprm *` argument.
#[inline(always)]
pub unsafe fn program_file(bprm: *const u8) -> *const u8 {
    // SAFETY: `bprm` is valid, and always has a file. This is a direct load
    // rather than bpf_probe_read_kernel, so that the verifier knows the result
    // is a `struct file *`, as bpf_d_path requires.
    unsafe {
        bprm.add(OFF_BPRM_FILE.load() as usize)
            .cast::<*const u8>()
            .read_volatile()
    }
}

/// Whether the program being checked is the interpreter of the one that was
/// executed, which was checked before.
#[inline(always)]
pub fn is_interpreter(bprm: *const u8) -> bool {
    // Both point to the same string until an interpreter is found.
    let executed: Option<u64> = field(bprm, &OFF_BPRM_FILENAME);
    let current: Option<u64> = field(bprm, &OFF_BPRM_INTERP);
    executed != current
}

/// What [`file_path`] returns if the path does not fit: `-ENAMETOOLONG`.
pub const PATH_TOO_LONG: i64 = -36;

/// Writes the path of `file` to `buf`, NUL-terminated. Returns its length
/// without the NUL, [`PATH_TOO_LONG`], or zero if there is no path.
///
/// # Safety
///
/// `file` must come from [`program_file`], and `buf` must be writable.
#[inline(always)]
pub unsafe fn file_path(file: *const u8, buf: *mut [u8; PATH_CAPACITY]) -> i64 {
    // SAFETY: the verifier checks that this is a `struct path *`.
    let len = unsafe {
        bpf_d_path(
            file.add(OFF_FILE_PATH.load() as usize).cast::<path>(),
            buf.cast(),
            PATH_CAPACITY as u32,
        )
    };
    // SAFETY: `buf` is valid.
    if len > 1 && unsafe { (*buf)[0] } == b'/' {
        // The returned length includes the NUL.
        len - 1
    } else if len == PATH_TOO_LONG {
        PATH_TOO_LONG
    } else {
        0
    }
}

/// Calls `visit` with the inode of `file` and of each directory above it. Returns `false`
/// if the walk could not be completed.
///
/// Meanwhile, `is_covered` is 1 for a directory that something is mounted on which hides
/// it, so that its owner and mode do not matter, and otherwise zero.
///
/// At the root of a filesystem, the walk continues with the directory it is
/// mounted on. Unlike a path, this does not depend on the caller's root
/// directory, and it finds all the parents of a directory that is bind mounted.
///
/// # Safety
///
/// `is_covered` must be in a map, so that the verifier does not follow its value, and
/// writable.
#[inline(always)]
pub unsafe fn visit_ancestors(
    file: *const u8,
    is_covered: *mut u32,
    mut visit: impl FnMut(InodeAddress),
) -> bool {
    // The hook runs in an RCU read-side critical section, so dentries and
    // mounts are not freed during the walk.
    let path = file.wrapping_add(OFF_FILE_PATH.load() as usize);
    let mut dentry = pointer(path, &OFF_PATH_DENTRY);
    let Some(mut mount) = file_mount(file) else {
        return false;
    };
    // SAFETY: the caller vouches for the pointer.
    unsafe { *is_covered = 0 };
    for _ in 0..MAX_DIRECTORY_DEPTH {
        let inode = pointer(dentry, &OFF_DENTRY_INODE);
        if inode.is_null() {
            return false;
        }
        visit(inode as InodeAddress);
        let parent = pointer(dentry, &OFF_DENTRY_PARENT);
        if parent != dentry {
            dentry = parent;
            // SAFETY: as above.
            unsafe { *is_covered = 0 };
            continue;
        }
        let parent_mount = pointer(mount, &OFF_MOUNT_PARENT);
        if parent_mount == mount {
            return true;
        }
        if parent_mount.is_null() {
            return false;
        }
        // A user can mount FUSE on a directory of their own, and decides what it shows.
        // SAFETY: as above.
        unsafe { *is_covered = u32::from(!is_on_fuse(dentry)) };
        dentry = pointer(mount, &OFF_MOUNT_POINT);
        mount = parent_mount;
    }
    false
}

/// Whether the filesystem of a dentry has the type `fuse` or `fuseblk`. Also `true` if this
/// cannot be found out.
#[inline(always)]
fn is_on_fuse(dentry: *const u8) -> bool {
    let superblock = pointer(dentry, &OFF_DENTRY_SB);
    let kind = pointer(superblock, &OFF_SB_TYPE);
    let name = pointer(kind, &OFF_FSTYPE_NAME);
    // SAFETY: the helper fails cleanly on invalid addresses.
    let Ok(name) = (unsafe { bpf_probe_read_kernel(name.cast::<[u8; 8]>()) }) else {
        return true;
    };
    let name = u64::from_le_bytes(name);
    let fuse = u64::from_le_bytes(*b"fuse\0\0\0\0");
    name & 0xff_ffff_ffff == fuse || name == u64::from_le_bytes(*b"fuseblk\0")
}

/// Not zero if anyone but root can write to a file or directory, or change who can. Also
/// if this cannot be found out.
#[inline(always)]
pub fn writable_by_others(inode: InodeAddress) -> u32 {
    const GROUP_AND_OTHERS_WRITE: u16 = 0o022;
    let inode = inode as *const u8;
    let (mut owner, mut mode) = (u32::MAX, u16::MAX);
    // SAFETY: both are writable, and the helper fails cleanly on invalid addresses.
    let failed = unsafe {
        bpf_probe_read_kernel_raw(
            (&raw mut owner).cast(),
            size_of::<u32>() as u32,
            inode.wrapping_add(OFF_INODE_UID.load() as usize).cast(),
        ) | bpf_probe_read_kernel_raw(
            (&raw mut mode).cast(),
            size_of::<u16>() as u32,
            inode.wrapping_add(OFF_INODE_MODE.load() as usize).cast(),
        )
    };
    owner | u32::from(mode & GROUP_AND_OTHERS_WRITE) | failed as u32
}

/// The number and generation of an inode, which tell it from an earlier one that had the
/// same address.
#[inline(always)]
pub fn inode_number(inode: InodeAddress) -> (u64, u32) {
    let inode = inode as *const u8;
    (
        field(inode, &OFF_INODE_NUMBER).unwrap_or(0),
        field(inode, &OFF_INODE_GENERATION).unwrap_or(0),
    )
}

/// Whether a `struct iattr` changes the owner, mode or size of a file.
#[inline(always)]
pub fn changes_owner_mode_or_size(attributes: *const u8) -> bool {
    // ATTR_MODE, ATTR_UID, ATTR_GID and ATTR_SIZE.
    const CHANGES: u32 = 0b1111;
    field(attributes, &OFF_IATTR_VALID).unwrap_or(CHANGES) & CHANGES != 0
}

/// The `struct mount` that `file` was opened through.
#[inline(always)]
fn file_mount(file: *const u8) -> Option<*const u8> {
    path_mount(file.wrapping_add(OFF_FILE_PATH.load() as usize))
}

/// The `struct mount` of a `struct path`.
#[inline(always)]
fn path_mount(path: *const u8) -> Option<*const u8> {
    let vfsmount: *const u8 = field(path, &OFF_PATH_MNT)?;
    // `struct vfsmount` is embedded in `struct mount`.
    Some(vfsmount.wrapping_sub(OFF_MOUNT_MNT.load() as usize))
}

/// Whether `file` is on a filesystem that was unmounted while in use. Its path
/// then starts at the root of that filesystem, and so says nothing about where
/// the file was.
#[inline(always)]
pub fn is_unmounted(file: *const u8) -> bool {
    let Some(mount) = file_mount(file) else {
        return true;
    };
    match field::<u64>(mount, &OFF_MOUNT_NS) {
        Some(namespace) => namespace == 0,
        None => true,
    }
}

/// Inode of an open file.
#[inline(always)]
pub fn file_inode(file: *const u8) -> Option<InodeAddress> {
    field(file, &OFF_FILE_INODE)
}

#[inline(always)]
pub fn is_new_or_open_for_writing(file: *const u8) -> bool {
    let mode: u32 = field(file, &OFF_FILE_MODE).unwrap_or(0);
    mode & (FMODE_WRITE | FMODE_CREATED) != 0
}

/// The `struct dentry` of an open file: its name and place in the filesystem.
#[inline(always)]
pub fn file_dentry(file: *const u8) -> Option<*const u8> {
    path_dentry(file.wrapping_add(OFF_FILE_PATH.load() as usize))
}

/// The same for a program that is being executed, or null.
#[inline(always)]
pub fn program_dentry(file: *const u8) -> *const u8 {
    let path = file.wrapping_add(OFF_FILE_PATH.load() as usize);
    pointer(path, &OFF_PATH_DENTRY)
}

/// The `struct dentry` of a `struct path`.
#[inline(always)]
pub fn path_dentry(path: *const u8) -> Option<*const u8> {
    field(path, &OFF_PATH_DENTRY)
}

/// What the filesystem that contains `file` is mounted on, or `None` if that is not
/// mounted on anything. A single file can be mounted on another one too.
#[inline(always)]
pub fn mount_point(file: *const u8) -> Option<*const u8> {
    let mount = file_mount(file)?;
    let parent: *const u8 = field(mount, &OFF_MOUNT_PARENT)?;
    if parent == mount {
        return None;
    }
    field(mount, &OFF_MOUNT_POINT)
}

/// Whether `file` itself was mounted on another one, and so can have another name than its
/// path.
#[inline(always)]
pub fn is_mounted_file(file: *const u8, dentry: *const u8) -> bool {
    let path = file.wrapping_add(OFF_FILE_PATH.load() as usize);
    let root = field(path, &OFF_PATH_MNT)
        .and_then(|mount: *const u8| field::<*const u8>(mount, &OFF_VFSMOUNT_ROOT));
    root.is_none_or(|root| root == dentry)
}

/// Where the current process can mount something.
pub enum MountScope {
    /// Its mounts are those of the host. Also used if this cannot be found out.
    Host,
    /// It is in a container or another namespace, but what it mounts on this path
    /// appears on the host too.
    SharedWithHost,
    /// Only processes in its own or other namespaces see it.
    Isolated,
}

/// What a mount on `path`, a `struct path`, by the current process would affect.
#[inline(always)]
pub fn mount_scope(path: *const u8) -> MountScope {
    let Some(host) = host_mount_namespace() else {
        return MountScope::Host;
    };
    if mount_namespace(current_task()).is_none_or(|current| current == host) {
        return MountScope::Host;
    }
    // A new filesystem goes on the one at `path`, or below it, on its parent.
    let is_isolated = path_mount(path).is_some_and(|mount| {
        !is_shared_with(mount, host)
            && field(mount, &OFF_MOUNT_PARENT).is_some_and(|parent| !is_shared_with(parent, host))
    });
    if is_isolated {
        MountScope::Isolated
    } else {
        MountScope::SharedWithHost
    }
}

/// Whether what is mounted on `mount` is copied to the namespace `namespace`. Also
/// `true` if this cannot be found out.
///
/// A new namespace starts with copies of all mounts. The kernel keeps copies that
/// share what is mounted on them in a circular list.
#[inline(always)]
fn is_shared_with(mount: *const u8, namespace: u64) -> bool {
    let mut peer = mount;
    for _ in 0..MAX_PEERS {
        if field(peer, &OFF_MOUNT_NS) == Some(namespace) {
            return true;
        }
        let Some(next) = field::<*const u8>(peer, &OFF_MOUNT_SHARE) else {
            return true;
        };
        peer = next.wrapping_sub(OFF_MOUNT_SHARE.load() as usize);
        if peer == mount {
            return false;
        }
    }
    true
}

/// The mount namespace of the first process.
#[inline(always)]
fn host_mount_namespace() -> Option<u64> {
    let mut task = current_task();
    // The first process of the kernel is its own parent.
    for _ in 0..MAX_PARENTS {
        let parent = field(task, &OFF_TASK_PARENT)?;
        if parent == task {
            return mount_namespace(task);
        }
        task = parent;
    }
    None
}

#[inline(always)]
fn mount_namespace(task: *const u8) -> Option<u64> {
    field(field(task, &OFF_TASK_NSPROXY)?, &OFF_NSPROXY_MNT_NS)
}

/// The place of the file that is really opened, if it is not that of `dentry`, the
/// one of the open file.
///
/// Before version 6.8, overlayfs opens the file on the underlying filesystem with
/// the path that it has on the overlay.
#[inline(always)]
pub fn underlying_dentry(file: *const u8, dentry: *const u8) -> Option<*const u8> {
    let (first, alias) = (OFF_INODE_DENTRY.load(), OFF_DENTRY_ALIAS.load());
    if first == NO_OFFSET || alias == NO_OFFSET {
        return None;
    }
    let inode = file_inode(file)?;
    if dentry_inode(dentry) == Some(inode) {
        return None;
    }
    // The inode has a list of its dentries, linked through a field of them.
    let entry: *const u8 = field(inode as *const u8, &OFF_INODE_DENTRY)?;
    if entry.is_null() {
        return None;
    }
    Some(entry.wrapping_sub(alias as usize))
}

/// Inode of a dentry, or `None` if there is no file with that name.
#[inline(always)]
pub fn dentry_inode(dentry: *const u8) -> Option<InodeAddress> {
    field(dentry, &OFF_DENTRY_INODE).filter(|&inode| inode != 0)
}

/// Inode of the directory that contains a dentry, or zero at the root of the filesystem.
#[inline(always)]
pub fn directory_of(dentry: *const u8) -> InodeAddress {
    let parent = pointer(dentry, &OFF_DENTRY_PARENT);
    if parent == dentry {
        return 0;
    }
    pointer(parent, &OFF_DENTRY_INODE) as InodeAddress
}

/// Where the name of a dentry is, or null.
#[inline(always)]
pub fn name_of(dentry: *const u8) -> *const u8 {
    pointer(
        dentry.wrapping_add(OFF_DENTRY_NAME.load() as usize),
        &OFF_QSTR_NAME,
    )
}

/// The inode of a dentry, or zero, and the directory that contains it. At the root of the
/// filesystem, this is the dentry itself.
#[inline(always)]
pub fn inode_and_parent(dentry: *const u8) -> (InodeAddress, *const u8) {
    (
        pointer(dentry, &OFF_DENTRY_INODE) as InodeAddress,
        pointer(dentry, &OFF_DENTRY_PARENT),
    )
}

/// Writes the name of a dentry to `name`, cut to its size and with a final NUL.
/// The rest of `name` does not change. If `dentry` is null, all of it is cleared.
///
/// Returns the length with the NUL, or less than 1 if it cannot be read. See [`is_exact`].
#[inline(always)]
pub fn read_name(dentry: *const u8, name: &mut [u8; FILE_NAME_LEN]) -> i64 {
    let source = name_of(dentry);
    // SAFETY: `name` has this size, and the helper fails cleanly on a bad source.
    unsafe {
        bpf_probe_read_kernel_str(
            name.as_mut_ptr().cast(),
            FILE_NAME_LEN as u32,
            source.cast(),
        )
    }
}

/// Whether a name with this length, as read into `FILE_NAME_LEN` bytes, is there and was not cut. A
/// name that was cut could stand for several files.
#[inline(always)]
pub fn is_exact(len: i64) -> bool {
    len > 1 && len < FILE_NAME_LEN as i64
}

/// Device of the filesystem of a dentry.
#[inline(always)]
pub fn dentry_device(dentry: *const u8) -> u32 {
    field(dentry, &OFF_DENTRY_SB)
        .and_then(|superblock: *const u8| field(superblock, &OFF_SB_DEV))
        .unwrap_or(0)
}

/// Writes the names of `dentry` and of the directories above it to `buf`, each
/// followed by a NUL, and then another NUL. Returns the length without the last
/// one, or `None` if some are missing.
///
/// # Safety
///
/// `buf` must be writable.
#[inline(always)]
pub unsafe fn names(mut dentry: *const u8, buf: *mut [u8; EVENT_PATH_LEN]) -> Option<u32> {
    let mut len = 0_usize;
    let mut complete = false;
    // The last round only finds out whether all names are there. Asking that after the loop is too
    // much for the verifier before Linux 6.2.
    for count in 0..=MAX_NAMES {
        let parent = pointer(dentry, &OFF_DENTRY_PARENT);
        if parent == dentry {
            complete = true;
            break;
        }
        // One more name and the last NUL must fit.
        if count == MAX_NAMES || len >= EVENT_PATH_LEN - NAME_CAPACITY {
            break;
        }
        let name = name_of(dentry);
        // SAFETY: the length was checked above.
        let written = unsafe {
            bpf_probe_read_kernel_str(
                buf.cast::<u8>().add(len).cast(),
                NAME_CAPACITY as u32,
                name.cast(),
            )
        };
        if written <= 0 || written > NAME_CAPACITY as i64 {
            break;
        }
        len += written as usize;
        dentry = parent;
    }
    if len < EVENT_PATH_LEN {
        // SAFETY: just checked.
        unsafe { *buf.cast::<u8>().add(len) = 0 };
    }
    complete.then_some(len as u32)
}

/// Inode of the file that the process of a `struct task_struct` was started from.
#[inline(always)]
pub fn executable(task: *const u8) -> Option<InodeAddress> {
    let mm = field(task, &OFF_TASK_MM)?;
    let exe = field(mm, &OFF_MM_EXE_FILE)?;
    file_inode(exe)
}

/// The process that created the process of `task`, or adopted it.
#[inline(always)]
pub fn parent_of(task: *const u8) -> Option<*const u8> {
    field(task, &OFF_TASK_PARENT)
}

/// The ID of a process, as the host sees it.
#[inline(always)]
pub fn process_id(task: *const u8) -> u32 {
    field(task, &OFF_TASK_TGID).unwrap_or(0)
}

/// The first process of the PID namespace of `task`, or `None` if that is the namespace of
/// the host. The address is zero if this process has ended.
#[inline(always)]
pub fn first_of_pid_namespace(task: *const u8) -> Option<TaskAddress> {
    let pid: *const u8 = field(task, &OFF_TASK_PID)?;
    let level: u32 = field(pid, &OFF_PID_LEVEL)?;
    if level == 0 {
        return None;
    }
    if level > MAX_PID_LEVEL {
        return Some(0);
    }
    // One `struct upid` for each namespace, starting with that of the host.
    const UPID_LEN: usize = 16;
    let numbers = pid.wrapping_add(OFF_PID_NUMBERS.load() as usize);
    let upid = numbers.wrapping_add(level as usize * UPID_LEN);
    let namespace: Option<*const u8> = field(upid, &OFF_UPID_NS);
    let first = namespace.and_then(|namespace| field(namespace, &OFF_PID_NS_FIRST));
    Some(first.unwrap_or(0))
}

/// Finds the unit of `task`: the outermost control group above it whose name ends with
/// `.service`. Users can create others below their own `user@UID.service`, but not above.
///
/// Returns the address of the name, zero if the process is in no unit, or `None` if this
/// cannot be found out.
///
/// # Safety
///
/// `buffer` must be writable.
#[inline(always)]
pub unsafe fn unit_name(task: *const u8, buffer: *mut [u8; UNIT_BUFFER_LEN]) -> Option<u64> {
    const SUFFIX: &[u8; 8] = b".service";
    let groups: *const u8 = field(task, &OFF_TASK_CGROUPS)?;
    let group: *const u8 = field(groups, &OFF_CSS_SET_CGROUP)?;
    // `struct cgroup` starts with the structure that links to its parent.
    let mut state = group.wrapping_add(OFF_CGROUP_CSS.load() as usize);
    let mut found = 0;
    for _ in 0..MAX_CGROUPS {
        let group = state.wrapping_sub(OFF_CGROUP_CSS.load() as usize);
        let node: *const u8 = field(group, &OFF_CGROUP_NODE)?;
        let name: u64 = field(node, &OFF_NODE_NAME)?;
        // SAFETY: `buffer` is large enough.
        let len = unsafe { read_string(buffer.cast(), NAME_CAPACITY as u32, name) };
        // With the NUL, and at least one more character.
        if len > SUFFIX.len() as i64 + 1 && len <= NAME_CAPACITY as i64 {
            // Without this, the compiler drops the mask, which the verifier needs.
            let start = core::hint::black_box(len as usize - SUFFIX.len() - 1);
            // SAFETY: with the mask, the last byte is still in the buffer.
            let end = unsafe {
                let end = buffer.cast::<u8>().add(start & (NAME_CAPACITY - 1));
                end.cast::<[u8; 8]>().read_volatile()
            };
            if u64::from_ne_bytes(end) == u64::from_ne_bytes(*SUFFIX) {
                // systemd adds this to names that mean something else to the kernel, such as
                // `io.service`, and to those that start with it already.
                // SAFETY: in bounds, and written above.
                let first = unsafe { buffer.cast::<u8>().read_volatile() };
                found = name + u64::from(first == b'_');
            }
        }
        let parent: *const u8 = field(state, &OFF_CSS_PARENT)?;
        if parent.is_null() {
            return Some(found);
        }
        state = parent;
    }
    None
}

/// Clears a key of a map, which must consist of whole words, and where zero is valid.
///
/// The compiler would call a function that does this byte by byte, and the verifier would
/// have to follow that each time.
///
/// # Safety
///
/// `T` must be one of the types in `torju_common` that are keys.
#[inline(always)]
pub unsafe fn clear<T>(key: &mut MaybeUninit<T>) -> &mut T {
    let words = key.as_mut_ptr().cast::<u64>();
    for i in 0..size_of::<T>() / 8 {
        // SAFETY: in bounds. Volatile, so that this does not become a call.
        unsafe { words.add(i).write_volatile(0) };
    }
    // SAFETY: every word was written, and the caller vouches for the type.
    unsafe { key.assume_init_mut() }
}

/// Copies a string of the kernel, cut to `size` with its final NUL. Returns the length with
/// the NUL, or an error, which is negative.
///
/// # Safety
///
/// `to` must be writable for `size` bytes.
#[inline(always)]
pub unsafe fn read_string(to: *mut u8, size: u32, from: u64) -> i64 {
    // SAFETY: the caller vouches for `to`, and the helper fails cleanly on a bad source.
    unsafe { bpf_probe_read_kernel_str(to.cast(), size, from as *const _) }
}

/// Pid and command name of the current process's parent, or zeros.
#[inline(always)]
pub fn parent() -> (u32, [u8; COMM_LEN]) {
    let Some(parent) = field::<*const u8>(current_task(), &OFF_TASK_PARENT) else {
        return (0, [0; COMM_LEN]);
    };
    (
        field(parent, &OFF_TASK_TGID).unwrap_or(0),
        field(parent, &OFF_TASK_COMM).unwrap_or([0; COMM_LEN]),
    )
}

#[inline(always)]
pub fn current_task_address() -> TaskAddress {
    current_task() as TaskAddress
}

#[inline(always)]
pub fn current_task() -> *const u8 {
    // SAFETY: no preconditions.
    unsafe { bpf_get_current_task() as *const u8 }
}

/// Reads a pointer at `offset` from `base`, or null if `base` is not valid.
///
/// In loops, this is much better than [`field`]: the verifier has to follow what happens
/// after a failure as well, for each round.
#[inline(always)]
pub fn pointer(base: *const u8, offset: &Global<u64>) -> *const u8 {
    let mut value: *const u8 = core::ptr::null();
    let source = base.wrapping_add(offset.load() as usize);
    // SAFETY: `value` is writable. The helper fails cleanly on invalid addresses, and then
    // writes zeros.
    unsafe {
        bpf_probe_read_kernel_raw(
            (&raw mut value).cast(),
            size_of::<*const u8>() as u32,
            source.cast(),
        )
    };
    value
}

/// Reads the field at `offset` from `base`.
#[inline(always)]
fn field<T>(base: *const u8, offset: &Global<u64>) -> Option<T> {
    let src = base.wrapping_add(offset.load() as usize).cast::<T>();
    // SAFETY: bpf_probe_read_kernel fails cleanly on invalid addresses.
    unsafe { bpf_probe_read_kernel(src) }.ok()
}
