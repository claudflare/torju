//! Access to kernel structures.
//!
//! Field offsets differ between kernels, and Rust cannot emit CO-RE relocations
//! yet. Instead, the agent looks the offsets up in the running kernel's BTF and
//! stores them in the read-only globals below before loading the program. The
//! verifier sees read-only globals as constants, so it can still type-check
//! direct accesses made through them.

use aya_ebpf::{
    Global,
    bindings::path,
    helpers::{
        bpf_d_path, bpf_get_current_task, bpf_probe_read_kernel,
        generated::bpf_probe_read_kernel_str,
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
    OFF_INODE_DENTRY,
    OFF_TASK_MM,
    OFF_MM_EXE_FILE,
    OFF_TASK_PARENT,
    OFF_TASK_NSPROXY,
    OFF_NSPROXY_MNT_NS,
    OFF_TASK_TGID,
    OFF_TASK_COMM,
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
/// `file` must come from [`program_file`] or be an argument of the hook, so that the
/// verifier knows its type. It must not be null, and `buf` must be writable.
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

/// Calls `visit` with the inode of `file` and of each directory above it, until
/// it returns `true`. Returns `false` if the walk could not be completed.
///
/// At the root of a filesystem, the walk continues with the directory it is
/// mounted on. Unlike a path, this does not depend on the caller's root
/// directory, and it finds all the parents of a directory that is bind mounted.
#[inline(always)]
pub fn visit_ancestors(file: *const u8, mut visit: impl FnMut(InodeAddress) -> bool) -> bool {
    // The hook runs in an RCU read-side critical section, so dentries and
    // mounts are not freed during the walk.
    let path = file.wrapping_add(OFF_FILE_PATH.load() as usize);
    let Some(mut dentry) = field::<*const u8>(path, &OFF_PATH_DENTRY) else {
        return false;
    };
    let Some(mut mount) = file_mount(file) else {
        return false;
    };
    for _ in 0..MAX_DIRECTORY_DEPTH {
        let Some(inode) = field(dentry, &OFF_DENTRY_INODE) else {
            return false;
        };
        if visit(inode) {
            return true;
        }
        let Some(parent) = field(dentry, &OFF_DENTRY_PARENT) else {
            return false;
        };
        if parent != dentry {
            dentry = parent;
            continue;
        }
        let Some(parent_mount) = field(mount, &OFF_MOUNT_PARENT) else {
            return false;
        };
        if parent_mount == mount {
            return true;
        }
        let Some(mount_point) = field(mount, &OFF_MOUNT_POINT) else {
            return false;
        };
        dentry = mount_point;
        mount = parent_mount;
    }
    false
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

/// Inode of an open file, or `None` if `file` is null.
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

/// The directory that contains a dentry, or `None` at the root of the filesystem.
#[inline(always)]
pub fn dentry_parent(dentry: *const u8) -> Option<*const u8> {
    field(dentry, &OFF_DENTRY_PARENT).filter(|&parent| parent != dentry)
}

#[inline(always)]
fn dentry_name(dentry: *const u8) -> Option<*const u8> {
    field(
        dentry.wrapping_add(OFF_DENTRY_NAME.load() as usize),
        &OFF_QSTR_NAME,
    )
}

/// Writes the name of a dentry to `name`, cut to its size and with a final NUL.
/// The rest of `name` does not change.
#[inline(always)]
pub fn read_name(dentry: *const u8, name: &mut [u8; FILE_NAME_LEN]) -> bool {
    let Some(source) = dentry_name(dentry) else {
        return false;
    };
    // SAFETY: `name` has this size, and the helper fails cleanly on a bad source.
    unsafe {
        bpf_probe_read_kernel_str(
            name.as_mut_ptr().cast(),
            FILE_NAME_LEN as u32,
            source.cast(),
        ) > 0
    }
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
    for _ in 0..MAX_NAMES {
        let Some(parent) = dentry_parent(dentry) else {
            complete = true;
            break;
        };
        // One more name and the last NUL must fit.
        if len >= EVENT_PATH_LEN - NAME_CAPACITY {
            break;
        }
        let Some(name) = dentry_name(dentry) else {
            break;
        };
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

/// Inode of the file the current process was started from.
#[inline(always)]
pub fn current_executable() -> Option<InodeAddress> {
    executable(current_task())
}

/// Inode of the file that the process of a `struct task_struct` was started from.
#[inline(always)]
pub fn executable(task: *const u8) -> Option<InodeAddress> {
    file_inode(executable_file(task)?)
}

/// The `struct file` that the process of a `struct task_struct` was started from.
#[inline(always)]
fn executable_file(task: *const u8) -> Option<*const u8> {
    let mm = field(task, &OFF_TASK_MM)?;
    field(mm, &OFF_MM_EXE_FILE)
}

/// Whether the current process was started directly through a dynamic loader, as with
/// `ld-linux-x86-64.so.2 /tmp/x`. After a normal start, its executable is the program,
/// even though the kernel also maps the loader.
///
/// The name is that of the file itself, whatever symbolic link, mount or root directory
/// leads to it. So this also works in containers. Other programs may have a name that
/// starts with `ld-` too, so these are the names that loaders really have.
#[inline(always)]
pub fn is_started_by_loader() -> bool {
    let Some(dentry) = executable_file(current_task()).and_then(file_dentry) else {
        return false;
    };
    let mut name = [0; FILE_NAME_LEN];
    read_name(dentry, &mut name)
        && matches!(
            name,
            // glibc: `ld-linux-x86-64.so.2`, or `ld-2.31.so` in older versions.
            [b'l', b'd', b'-', b'l', b'i', b'n', b'u', b'x', ..]
                | [b'l', b'd', b'-', b'2', b'.', ..]
                // musl and uClibc.
                | [b'l', b'd', b'-', b'm', b'u', b's', b'l', b'-', ..]
                | [b'l', b'd', b'-', b'u', b'C', b'l', b'i', b'b', b'c', ..]
                | [b'l', b'd', b'6', b'4', b'-', b'u', b'C', b'l', b'i', b'b', b'c', ..]
                // Other names of glibc's loader.
                | [b'l', b'd', b'.', b's', b'o', ..]
                | [b'l', b'd', b'6', b'4', b'.', b's', b'o', ..]
                // musl, where `ld-musl-*` can be a link to this. The NUL ends the name.
                | [b'l', b'i', b'b', b'c', b'.', b's', b'o', 0, ..]
        )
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
fn current_task() -> *const u8 {
    // SAFETY: no preconditions.
    unsafe { bpf_get_current_task() as *const u8 }
}

/// Reads the field at `offset` from `base`.
#[inline(always)]
fn field<T>(base: *const u8, offset: &Global<u64>) -> Option<T> {
    let src = base.wrapping_add(offset.load() as usize).cast::<T>();
    // SAFETY: bpf_probe_read_kernel fails cleanly on invalid addresses.
    unsafe { bpf_probe_read_kernel(src) }.ok()
}
