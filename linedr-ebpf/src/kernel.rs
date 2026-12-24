//! Access to kernel structures.
//!
//! Field offsets differ between kernels, and Rust cannot emit CO-RE relocations
//! yet. Instead, the agent looks the offsets up in the running kernel's BTF and
//! stores them in the read-only globals below before loading the program. The
//! verifier sees read-only globals as constants, so it can still type-check
//! direct accesses made through them.

use aya_ebpf::{
    Global,
    bindings::{inode, path},
    helpers::{bpf_d_path, bpf_get_current_task, bpf_get_current_task_btf, bpf_probe_read_kernel},
};
use linedr_common::{COMM_LEN, PATH_CAPACITY};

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
    OFF_FILE_PATH,
    OFF_FILE_INODE,
    OFF_TASK_MM,
    OFF_MM_EXE_FILE,
    OFF_TASK_PARENT,
    OFF_TASK_TGID,
    OFF_TASK_COMM,
);

/// Writes the path of the program being executed to `buf`, NUL-terminated.
/// Returns its length without the NUL, or `None` if it cannot be resolved.
///
/// # Safety
///
/// `bprm` must be the hook's `struct linux_binprm *` argument, and `buf` must
/// be writable.
#[inline(always)]
pub unsafe fn program_path(bprm: *const u8, buf: *mut [u8; PATH_CAPACITY]) -> Option<u32> {
    // SAFETY: `bprm` is valid, and always has a file.
    let file = unsafe { follow(bprm, &OFF_BPRM_FILE) };
    // SAFETY: the verifier checks that this is a `struct path *`.
    let len = unsafe {
        bpf_d_path(
            file.add(OFF_FILE_PATH.load() as usize).cast::<path>(),
            buf.cast(),
            PATH_CAPACITY as u32,
        )
    };
    // The returned length includes the NUL.
    if len > 1 { Some(len as u32 - 1) } else { None }
}

/// Inode of the file the current process was started from.
#[inline(always)]
pub fn current_executable() -> Option<*mut inode> {
    // SAFETY: the verifier checks every access. Kernel threads have no `mm`.
    unsafe {
        let mm = non_null(follow(bpf_get_current_task_btf().cast(), &OFF_TASK_MM))?;
        let exe = non_null(follow(mm, &OFF_MM_EXE_FILE))?;
        let inode = non_null(follow(exe, &OFF_FILE_INODE))?;
        Some(inode.cast_mut().cast())
    }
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
fn current_task() -> *const u8 {
    // SAFETY: no preconditions.
    unsafe { bpf_get_current_task() as *const u8 }
}

/// Loads the pointer at `offset` from `base`.
///
/// Unlike [`field`], this is a direct load. The verifier then knows the type of
/// the result, which helpers such as `bpf_d_path` require.
///
/// # Safety
///
/// `base` must be a pointer whose type the verifier knows.
#[inline(always)]
unsafe fn follow(base: *const u8, offset: &Global<u64>) -> *const u8 {
    // SAFETY: guaranteed by the caller.
    unsafe {
        base.add(offset.load() as usize)
            .cast::<*const u8>()
            .read_volatile()
    }
}

#[inline(always)]
fn non_null(ptr: *const u8) -> Option<*const u8> {
    if ptr.is_null() { None } else { Some(ptr) }
}

/// Reads the field at `offset` from `base`.
#[inline(always)]
fn field<T>(base: *const u8, offset: &Global<u64>) -> Option<T> {
    let src = base.wrapping_add(offset.load() as usize).cast::<T>();
    // SAFETY: bpf_probe_read_kernel fails cleanly on invalid addresses.
    unsafe { bpf_probe_read_kernel(src) }.ok()
}
