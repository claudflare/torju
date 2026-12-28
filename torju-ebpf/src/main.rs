//! Torju kernel side: decides whether a program may be executed, and whether a
//! service may change a file.
#![no_std]
#![no_main]

mod kernel;

use core::hint::black_box;

use aya_ebpf::{
    Global,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{btf_tracepoint, lsm, map},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::{BtfTracePointContext, LsmContext},
};
use torju_common::{
    ACTION_ALERT, ACTION_BLOCK, ACTION_NONE, CLASS_APP, COMM_LEN, DIR_HAS_NAMES,
    DIR_LEADS_TO_PROTECTED, EVENT_EXEC, EVENT_MOUNT, EVENT_WRITE, Event, FILE_NAME_LEN,
    FLAG_EXEMPT_ROOT_IN_LOADER, FLAG_EXEMPT_TRUSTED_CALLERS, FileName, INODE_PROTECTED,
    InodeAddress, MAX_DIRECTORY_DEPTH, NAME_OF_LINK, PATH_CAPACITY, PATH_LEN_UNKNOWN,
    RULE_PATH_LEN, RULE_SERVICE_FILES, RULE_TOO_MANY_THREADS, RULE_UNRESOLVABLE_PATH, RuleValue,
    SCAN_ADDED, SCAN_FAILED, SCAN_UNCHANGED, TaskAddress, TaskScan,
};

use crate::kernel::MountScope;

const EPERM: i32 = 1;
const EAGAIN: i32 = 11;

/// Position of the class that a thread is about to get in a `SERVICE_TASKS` value.
const STARTING_SHIFT: u32 = 8;
/// The class that a thread already has.
const ACTIVE_MASK: u32 = (1 << STARTING_SHIFT) - 1;

const NO_RULE: RuleValue = RuleValue {
    rule_id: 0,
    action: ACTION_NONE,
    flags: 0,
};

/// A path laid out so that its first bytes are also a ready-made trie key.
#[repr(C)]
struct Scratch {
    prefix_len: u32,
    path: [u8; PATH_CAPACITY],
}

/// Path rules. The longest matching prefix wins.
#[map]
static RULES: LpmTrie<[u8; RULE_PATH_LEN], RuleValue> = LpmTrie::with_max_entries(1024, 0);

/// Directories and programs named by a rule in `RULES`.
///
/// A path depends on the root directory and mounts of the calling process,
/// which any user can change in a user namespace. The directories that contain a
/// program do not.
#[map]
static MARKED: HashMap<InodeAddress, RuleValue> = HashMap::with_max_entries(1024, 0);

/// Executables whose processes are exempt from `FLAG_EXEMPT_TRUSTED_CALLERS`
/// rules.
#[map]
static TRUSTED_CALLERS: HashMap<InodeAddress, u32> = HashMap::with_max_entries(64, 0);

/// Class of the services and applications whose descendants are restricted, by
/// path.
#[map]
static SERVICES: LpmTrie<[u8; RULE_PATH_LEN], u32> = LpmTrie::with_max_entries(1024, 0);

/// Like `RULES`, but only for the descendants of a service.
#[map]
static SERVICE_RULES: LpmTrie<[u8; RULE_PATH_LEN], RuleValue> = LpmTrie::with_max_entries(2048, 0);

/// Programs named by a rule in `SERVICE_RULES`.
#[map]
static SERVICE_MARKED: HashMap<InodeAddress, RuleValue> = HashMap::with_max_entries(1024, 0);

/// Threads of the services and applications, and of everything they started.
///
/// The low bits are the `CLASS_*` of the thread. The bits above are the class it
/// gets if the program it is executing starts, which can still fail.
///
/// Looking at the parents of a process instead would not be enough: a process
/// whose parent exits is adopted by init.
///
/// The agent makes this large enough for every thread the machine can have.
#[map]
static SERVICE_TASKS: HashMap<TaskAddress, u32> = HashMap::with_max_entries(1, 0);

/// Files and directories that matter for what services must not change, and their
/// `INODE_*` and `DIR_*` flags.
#[map]
static PROTECTED_INODES: HashMap<InodeAddress, u32> = HashMap::with_max_entries(4096, 0);

/// Files and directories that services must not change, and `NAME_*`.
///
/// They are known by name, because most programs replace a file instead of
/// writing to it, and because some do not exist until an attacker creates them.
#[map]
static PROTECTED_NAMES: HashMap<FileName, u32> = HashMap::with_max_entries(2048, 0);

/// Thread of the agent that last used `file_fcntl`.
#[map]
static AGENT_TASK: Array<TaskAddress> = Array::with_max_entries(1, 0);

/// Used while the agent looks for services that are already running.
#[map]
static TASK_SCAN: Array<TaskScan> = Array::with_max_entries(1, 0);

/// Where `file_fcntl` stores the inode address the agent asked for.
#[map]
static IDENTIFIED_INODE: Array<InodeAddress> = Array::with_max_entries(1, 0);

/// Secret chosen by the agent, so that only it can use `file_fcntl`.
#[unsafe(no_mangle)]
static IDENTIFY_COOKIE: Global<u64> = Global::new(0);

/// Path buffers, keyed by thread.
///
/// This must not be a per-CPU array: LSM programs can be preempted, and another
/// execution on the same CPU could then replace the path between the moment it
/// is resolved and the moment it is checked.
#[map]
static SCRATCH: HashMap<u64, Scratch> = HashMap::with_max_entries(1024, 0);

/// Always zero. `Scratch` is too large for the BPF stack, so new `SCRATCH`
/// entries are initialised from here. Also stands for a path that is not known.
#[map]
static ZERO_SCRATCH: Array<Scratch> = Array::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Events lost because `EVENTS` was full.
#[map]
static DROPPED_EVENTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Action to take when a program's path cannot be resolved. Programs that are too deep,
/// or whose path is too long, are always blocked.
#[unsafe(no_mangle)]
static UNRESOLVABLE_PATH_ACTION: Global<u32> = Global::new(ACTION_BLOCK);

/// The strictest action for what applications start.
#[unsafe(no_mangle)]
static APP_ACTION_LIMIT: Global<u32> = Global::new(ACTION_ALERT);

/// Action to take when a service changes a protected file.
#[unsafe(no_mangle)]
static SERVICE_FILES_ACTION: Global<u32> = Global::new(ACTION_BLOCK);

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    // Another BPF LSM program already denied this execution.
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }

    let bprm = ctx.arg(0);
    // SAFETY: the first argument of this hook is the `struct linux_binprm *`.
    let file = unsafe { kernel::program_file(bprm) };
    // SAFETY: `file` comes from `program_file`, and `decide` passes a map value as
    // `check_service` needs it.
    unsafe { decide(file, 0, |key| check_service(bprm, file, key)) }
}

/// Applies the rules to what a process started through the dynamic loader maps as
/// executable code. For `ld-linux-x86-64.so.2 /tmp/x`, the hook above only sees the loader.
///
/// This runs for every mapping of every process, so the checks that end it most often
/// come first.
#[lsm(hook = "mmap_file")]
pub fn mmap_file(ctx: LsmContext) -> i32 {
    const PROT_EXEC: u64 = 4;

    let previous: i32 = ctx.arg(4);
    if previous != 0 {
        return previous;
    }
    // The second argument is what the process asked for. This one includes what the
    // kernel adds for old programs.
    let prot: u64 = ctx.arg(2);
    if prot & PROT_EXEC == 0 {
        return 0;
    }
    // Memory without a file, as JIT compilers use. Since 7.0, the kernel refuses the
    // program without this check.
    let file: *const u8 = ctx.arg(0);
    if file.is_null() || !kernel::is_started_by_loader() {
        return 0;
    }
    // The same again: the verifier of 6.5 to 6.19 wrongly assumes that there is always a
    // file. Depending on how the compiler arranges the code, it removes the check above.
    if kernel::file_inode(file).is_none() {
        return 0;
    }
    // The kernel also maps the loader itself here, which was checked when it was started.
    if is_current_executable(file) {
        return 0;
    }
    let active = current_class();
    let exemption = if active == 0 && is_root() {
        FLAG_EXEMPT_ROOT_IN_LOADER
    } else {
        0
    };
    // The loader itself may be allowed for a service, which must not allow every other
    // program.
    let service = |key: *const Scratch| {
        if active == 0 {
            return NO_RULE;
        }
        // SAFETY: `decide` passes a map value. `Scratch` starts with the same layout as
        // the key.
        service_rule(file, unsafe { &*key.cast() }, active)
    };
    // SAFETY: `file` is an argument of the hook, and not null.
    unsafe { decide(file, exemption, service) }
}

/// Returns the kernel's answer to running `file`, and reports it if needed.
///
/// Rules with the flag `exemption` do not apply. `service` finds the rule for what services
/// start. It gets a map value that holds the path of `file`, or only zeros if the path is
/// not known.
///
/// # Safety
///
/// `file` must be a `struct file *` as `kernel::file_path` needs it.
#[inline(always)]
unsafe fn decide(
    file: *const u8,
    exemption: u32,
    service: impl FnOnce(*const Scratch) -> RuleValue,
) -> i32 {
    let thread = bpf_get_current_pid_tgid();
    let rule = match ZERO_SCRATCH.get(0) {
        Some(zero) => {
            // If there is no room, `check` goes on without a path.
            let _ = SCRATCH.insert(&thread, zero, 0);
            // SAFETY: the caller guarantees it.
            let rule = unsafe { check(file, thread, zero, exemption, service) };
            let _ = SCRATCH.remove(&thread);
            rule
        }
        // Cannot happen: the map always has this entry.
        None => unresolvable(),
    };

    if rule.action == ACTION_BLOCK {
        // Without `black_box`, the compiler can compute the result by negating the
        // comparison. The verifier does not follow that, and refuses the program because
        // the result could be anything. It has to be 64 bits: the value is passed on the
        // stack, and the verifier only remembers smaller ones in some places there.
        black_box(-i64::from(EPERM)) as i32
    } else {
        0
    }
}

/// Finds the rule that applies to `file`, and reports it if needed. See `decide`.
///
/// # Safety
///
/// As for `decide`.
#[inline(always)]
unsafe fn check(
    file: *const u8,
    thread: u64,
    zero: &Scratch,
    exemption: u32,
    service: impl FnOnce(*const Scratch) -> RuleValue,
) -> RuleValue {
    // Without a path, the rules that are known by inode still apply. An empty key
    // matches no path. After a failure, the buffer can hold the end of a path that is
    // too long, which anyone can choose, so it must not be used as a key.
    let mut key: *const Scratch = zero;
    let mut path_len = 0;
    let mut too_long = false;
    if let Some(scratch) = SCRATCH.get_ptr_mut(&thread) {
        // SAFETY: `scratch` is a live map value that only this thread uses. The caller
        // guarantees that `file` is valid.
        unsafe {
            let len = kernel::file_path(file, &raw mut (*scratch).path);
            if len > 0 {
                (*scratch).prefix_len = (RULE_PATH_LEN * 8) as u32;
                key = scratch;
                path_len = len as u32;
            }
            too_long = len == kernel::PATH_TOO_LONG;
        }
    }

    let mut rule = NO_RULE;
    // SAFETY: `key` is one of the two above. `Scratch` starts with the same layout as
    // the key.
    if let Some(by_path) = RULES.get(unsafe { &*key.cast::<Key<[u8; RULE_PATH_LEN]>>() })
        && by_path.flags & exemption == 0
    {
        rule = *by_path;
    }
    // The strictest of the two applies, so that a misleading path can neither
    // avoid a block rule nor benefit from an allow rule.
    let complete = kernel::visit_ancestors(file, |inode| {
        // SAFETY: values never change, the agent only adds and removes entries.
        let Some(by_mark) = (unsafe { MARKED.get(&inode) }) else {
            return false;
        };
        // A rule for a directory further up can still apply.
        if by_mark.flags & exemption != 0 {
            return false;
        }
        if by_mark.action > rule.action {
            rule = *by_mark;
        }
        true
    });
    let restricted = service(key);
    if restricted.action > rule.action {
        rule = restricted;
    }
    if too_long || !complete {
        // Always blocked, whatever `unresolvable-path` is set to: anyone can create such
        // a place, to hide a program from the other rules. A rule that blocks it anyway
        // says more, unless it exempts trusted callers.
        if rule.action < ACTION_BLOCK || rule.flags & FLAG_EXEMPT_TRUSTED_CALLERS != 0 {
            rule = RuleValue {
                action: ACTION_BLOCK,
                ..unresolvable()
            };
        }
    } else if path_len == 0 {
        // There was no room for the path, which says nothing about the program. To block
        // regardless of the setting could stop every program on the machine.
        //
        // What is known can still have led to a stricter rule. If both are equally
        // strict, this one applies, because it does not exempt trusted callers.
        let unresolved = unresolvable();
        if unresolved.action >= rule.action {
            rule = unresolved;
        }
    } else if kernel::is_unmounted(file) {
        let unmounted = RuleValue {
            flags: FLAG_EXEMPT_TRUSTED_CALLERS,
            ..unresolvable()
        };
        if unmounted.action > rule.action {
            rule = unmounted;
        }
    }

    if rule.action < ACTION_ALERT {
        return rule;
    }
    if rule.flags & FLAG_EXEMPT_TRUSTED_CALLERS != 0 && caller_is_trusted() {
        return NO_RULE;
    }

    report(&rule, key, path_len);
    rule
}

/// Finds the rule for programs that a service starts, and follows new services.
///
/// # Safety
///
/// `key` must point to a map value, which holds the path of `file` or only zeros.
#[inline(always)]
unsafe fn check_service(bprm: *const u8, file: *const u8, key: *const Scratch) -> RuleValue {
    let mut rule = NO_RULE;
    // SAFETY: `Scratch` starts with the same layout as the key.
    let key = unsafe { &*key.cast::<Key<[u8; RULE_PATH_LEN]>>() };
    let task = kernel::current_task_address();
    // SAFETY: the values are plain numbers.
    let state = unsafe { SERVICE_TASKS.get(&task) }.copied().unwrap_or(0);
    let active = state & ACTIVE_MASK;
    let mut starting = state >> STARTING_SHIFT;
    if starting != 0 && !kernel::is_interpreter(bprm) {
        // An earlier attempt failed.
        starting = 0;
        if active == 0 {
            let _ = SERVICE_TASKS.remove(&task);
        } else {
            track(task, active);
        }
    }

    // An application may start its own program again, as Node.js does to use
    // several processors.
    if active != 0 && !(active == CLASS_APP && is_current_executable(file)) {
        rule = service_rule(file, key, active);
    }

    // Nothing above applies to the interpreter of a new service: that is a part
    // of the service, not something it started.
    let class = SERVICES.get(key).copied().unwrap_or(0);
    if class > active
        && class > starting
        && !track(task, active | class << STARTING_SHIFT)
        && rule.action < ACTION_BLOCK
    {
        let unresolvable = unresolvable();
        rule = RuleValue {
            rule_id: RULE_TOO_MANY_THREADS,
            // Nothing restricts this service from now on, so never let it start silently.
            action: unresolvable.action.max(ACTION_ALERT),
            ..unresolvable
        };
    }
    rule
}

/// The class of the service that the current thread belongs to, or zero.
#[inline(always)]
fn current_class() -> u32 {
    // SAFETY: the values are plain numbers.
    let state = unsafe { SERVICE_TASKS.get(&kernel::current_task_address()) };
    state.copied().unwrap_or(0) & ACTIVE_MASK
}

/// Whether the calling process belongs to root in the initial user namespace. This includes
/// root of a container without a user namespace, but not other users of setuid programs.
#[inline(always)]
fn is_root() -> bool {
    bpf_get_current_uid_gid() as u32 == 0
}

/// Whether the current process was started from `file`.
#[inline(always)]
fn is_current_executable(file: *const u8) -> bool {
    let inode = kernel::file_inode(file);
    inode.is_some() && inode == kernel::current_executable()
}

/// The rule for running `file`, whose path is `key`, in a service of the class `active`.
#[inline(always)]
fn service_rule(file: *const u8, key: &Key<[u8; RULE_PATH_LEN]>, active: u32) -> RuleValue {
    let mut rule = NO_RULE;
    if let Some(by_path) = SERVICE_RULES.get(key) {
        rule = *by_path;
    }
    let inode = kernel::file_inode(file).unwrap_or(0);
    // SAFETY: values are only read, and the agent replaces them as a whole.
    if let Some(by_mark) = unsafe { SERVICE_MARKED.get(&inode) }
        && by_mark.action > rule.action
    {
        rule = *by_mark;
    }
    let limit = APP_ACTION_LIMIT.load();
    if active == CLASS_APP && rule.action > limit {
        rule.action = limit;
    }
    rule
}

/// Stops a service from opening a protected file for writing, or creating it.
///
/// This runs for every file that any program opens, so the checks that end it
/// most often come first.
#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    let file = ctx.arg(0);
    if !kernel::is_new_or_open_for_writing(file) {
        return 0;
    }
    if files_action() < ACTION_ALERT {
        return 0;
    }
    let Some(dentry) = kernel::file_dentry(file) else {
        return 0;
    };
    if is_protected(dentry) {
        return deny_or_report(dentry, EVENT_WRITE);
    }
    if let Some(underlying) = kernel::underlying_dentry(file, dentry)
        && is_protected(underlying)
    {
        return deny_or_report(underlying, EVENT_WRITE);
    }
    // For example a file mounted on `authorized_keys`, which has another name.
    match kernel::mount_point(file) {
        Some(mount_point) => protect(mount_point),
        None => 0,
    }
}

/// Stops services from mounting filesystems, which can contain any of the protected
/// files. With `fusermount3`, this needs no privileges.
#[lsm(hook = "sb_mount")]
pub fn sb_mount(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(5);
    if previous != 0 {
        return previous;
    }
    protect_mounts(ctx.arg(1), adds_a_mount(ctx.arg(3)))
}

/// Whether `mount` with these flags does not only change an existing mount.
#[inline(always)]
fn adds_a_mount(flags: u64) -> bool {
    const REMOUNT: u64 = 1 << 5;
    const BIND: u64 = 1 << 12;
    // Unbindable, private, slave and shared.
    const PROPAGATION: u64 = 0b1111 << 17;
    flags & REMOUNT == 0 && (flags & BIND != 0 || flags & PROPAGATION == 0)
}

/// Like `sb_mount`, for the newer system calls.
#[lsm(hook = "move_mount")]
pub fn move_mount(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    protect_mounts(ctx.arg(1), true)
}

/// Returns the kernel's answer to a mount on `path` by the current thread.
///
/// What a service mounts in a namespace of its own does not affect other programs,
/// unless that namespace shares it with the host. The first thing that programs such
/// as `unshare` do there is to stop the sharing, which `adds_a_mount` tells apart.
#[inline(always)]
fn protect_mounts(path: *const u8, adds_a_mount: bool) -> i32 {
    if files_action() < ACTION_ALERT {
        return 0;
    }
    match kernel::mount_scope(path) {
        MountScope::Host => {}
        MountScope::SharedWithHost if adds_a_mount => {}
        _ => return 0,
    }
    match kernel::path_dentry(path) {
        Some(dentry) => deny_or_report(dentry, EVENT_MOUNT),
        None => 0,
    }
}

// The hooks below stop other ways to put a file in a protected place. They all get
// the directory entries that the operation creates, replaces or removes.
//
// Since Linux 7.4, those that create something have one more argument, which comes first:
// the ID mapping of the mount. The verifier needs constant positions, so there is a second
// program for each, whose name ends with `_idmap`. The agent loads the one that fits.

/// Without this, a blocked attempt to write a new file would leave an empty one.
#[lsm(hook = "inode_create")]
pub fn inode_create(ctx: LsmContext) -> i32 {
    protect_new_file(ctx.arg(3), ctx.arg(1))
}

#[lsm(hook = "inode_create")]
pub fn inode_create_idmap(ctx: LsmContext) -> i32 {
    protect_new_file(ctx.arg(4), ctx.arg(2))
}

#[inline(always)]
fn protect_new_file(previous: i32, dentry: *const u8) -> i32 {
    if previous != 0 {
        return previous;
    }
    // Otherwise, `file_open` is about to report the same file.
    if files_action() != ACTION_BLOCK {
        return 0;
    }
    protect(dentry)
}

#[lsm(hook = "inode_mkdir")]
pub fn inode_mkdir(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(3), ctx.arg(1))
}

#[lsm(hook = "inode_mkdir")]
pub fn inode_mkdir_idmap(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(4), ctx.arg(2))
}

#[lsm(hook = "inode_symlink")]
pub fn inode_symlink(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(3), ctx.arg(1))
}

#[lsm(hook = "inode_symlink")]
pub fn inode_symlink_idmap(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(4), ctx.arg(2))
}

/// For named pipes, which would keep an administrator from writing the file.
#[lsm(hook = "inode_mknod")]
pub fn inode_mknod(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(4), ctx.arg(1))
}

#[lsm(hook = "inode_mknod")]
pub fn inode_mknod_idmap(ctx: LsmContext) -> i32 {
    protect_new(ctx.arg(5), ctx.arg(2))
}

#[inline(always)]
fn protect_new(previous: i32, dentry: *const u8) -> i32 {
    if previous != 0 {
        return previous;
    }
    protect(dentry)
}

/// Services can delete files, but not the links that lead to protected ones, to
/// put something else in their place.
#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let dentry = ctx.arg(1);
    if files_action() < ACTION_ALERT || !is_link_to_protected(dentry) {
        return 0;
    }
    deny_or_report(dentry, EVENT_WRITE)
}

/// Services can delete files, but not the directories that lead to protected ones,
/// to create them again with other content.
#[lsm(hook = "inode_rmdir")]
pub fn inode_rmdir(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let dentry = ctx.arg(1);
    if files_action() < ACTION_ALERT || !leads_to_protected(dentry) {
        return 0;
    }
    deny_or_report(dentry, EVENT_WRITE)
}

/// Another name for a protected file would be a way to write to it.
#[lsm(hook = "inode_link")]
pub fn inode_link(ctx: LsmContext) -> i32 {
    protect_new_name(ctx.arg(3), ctx.arg(0), ctx.arg(2))
}

#[lsm(hook = "inode_link")]
pub fn inode_link_idmap(ctx: LsmContext) -> i32 {
    protect_new_name(ctx.arg(4), ctx.arg(1), ctx.arg(3))
}

#[inline(always)]
fn protect_new_name(previous: i32, from: *const u8, to: *const u8) -> i32 {
    if previous != 0 {
        return previous;
    }
    protect_both(from, to)
}

#[lsm(hook = "inode_rename")]
pub fn inode_rename(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(4);
    if previous != 0 {
        return previous;
    }
    protect_both(ctx.arg(1), ctx.arg(3))
}

/// What to do if the current thread changes a protected file.
#[inline(always)]
fn files_action() -> u32 {
    // SAFETY: the value is copied.
    let state = unsafe { SERVICE_TASKS.get(&kernel::current_task_address()) }.copied();
    let active = state.unwrap_or(0) & ACTIVE_MASK;
    if active == 0 {
        return ACTION_NONE;
    }
    let action = SERVICE_FILES_ACTION.load();
    let limit = APP_ACTION_LIMIT.load();
    if active == CLASS_APP && action > limit {
        limit
    } else {
        action
    }
}

#[inline(always)]
fn protect_both(from: *const u8, to: *const u8) -> i32 {
    if files_action() < ACTION_ALERT {
        return 0;
    }
    // The new name says more about what the service attempts.
    let dentry = if leads_to_protected(to) || is_protected(to) {
        to
    } else if leads_to_protected(from) || is_protected(from) {
        from
    } else {
        return 0;
    };
    deny_or_report(dentry, EVENT_WRITE)
}

/// Returns the kernel's answer to a change of `dentry` by the current thread.
#[inline(always)]
fn protect(dentry: *const u8) -> i32 {
    if files_action() < ACTION_ALERT || !is_protected(dentry) {
        return 0;
    }
    deny_or_report(dentry, EVENT_WRITE)
}

/// Reports a change to `dentry`, and returns the kernel's answer. `kind` is one of the
/// `EVENT_*` constants.
///
/// The action is looked up again here. Otherwise, the verifier would have to go
/// through the search above once for each action, which takes time at each start.
#[inline(always)]
fn deny_or_report(dentry: *const u8, kind: u32) -> i32 {
    let action = files_action();
    let rule = RuleValue {
        rule_id: RULE_SERVICE_FILES,
        action,
        flags: 0,
    };
    report_event(&rule, kind, |event| {
        // SAFETY: `event` is a reserved record, see `report_event`.
        unsafe {
            (*event).device = kernel::dentry_device(dentry);
            (*event).path_len =
                kernel::names(dentry, &raw mut (*event).path).unwrap_or(PATH_LEN_UNKNOWN);
        }
    });
    if action == ACTION_BLOCK { -EPERM } else { 0 }
}

/// Whether services must not change `dentry`, or something that contains it.
///
/// Directories are recognised by their inode, whatever the path that leads to
/// them. The search ends at the root of the filesystem, because most hooks do not
/// tell where that is mounted; `file_open` checks the mount point separately. The
/// agent also lists what is mounted on a protected file or directory.
#[inline(always)]
fn is_protected(dentry: *const u8) -> bool {
    if protected_name(0, dentry) != 0 {
        return true;
    }
    let mut child = dentry;
    let mut current = dentry;
    for _ in 0..MAX_DIRECTORY_DEPTH {
        let inode = kernel::dentry_inode(current).unwrap_or(0);
        let flags = inode_flags(inode);
        if flags & INODE_PROTECTED != 0 {
            return true;
        }
        if flags & DIR_HAS_NAMES != 0 && protected_name(inode, child) != 0 {
            return true;
        }
        let Some(parent) = kernel::dentry_parent(current) else {
            return false;
        };
        child = current;
        current = parent;
    }
    false
}

/// Whether `dentry` is a directory that contains something protected, at any depth.
#[inline(always)]
fn leads_to_protected(dentry: *const u8) -> bool {
    let inode = kernel::dentry_inode(dentry).unwrap_or(0);
    inode_flags(inode) & DIR_LEADS_TO_PROTECTED != 0
}

#[inline(always)]
fn inode_flags(inode: InodeAddress) -> u32 {
    // SAFETY: the value is copied.
    unsafe { PROTECTED_INODES.get(&inode) }
        .copied()
        .unwrap_or(0)
}

/// Whether `dentry` is a symbolic link on the way to something protected.
#[inline(always)]
fn is_link_to_protected(dentry: *const u8) -> bool {
    let Some(directory) = kernel::dentry_parent(dentry).and_then(kernel::dentry_inode) else {
        return false;
    };
    inode_flags(directory) & DIR_HAS_NAMES != 0 && protected_name(directory, dentry) == NAME_OF_LINK
}

/// The `NAME_*` value of `dentry` in `directory`, or zero if it is not listed.
#[inline(always)]
fn protected_name(directory: InodeAddress, dentry: *const u8) -> u32 {
    let mut key = FileName {
        directory,
        name: [0; FILE_NAME_LEN],
    };
    if !kernel::read_name(dentry, &mut key.name) {
        return 0;
    }
    // SAFETY: the value is copied.
    unsafe { PROTECTED_NAMES.get(&key) }.copied().unwrap_or(0)
}

/// Tells the agent the address of an inode it has open.
///
/// The agent attaches this only while it needs it, and then calls `fcntl` with
/// the cookie as the argument.
#[lsm(hook = "file_fcntl")]
pub fn file_fcntl(ctx: LsmContext) -> i32 {
    let argument: u64 = ctx.arg(2);
    if argument == IDENTIFY_COOKIE.load()
        && let Some(slot) = IDENTIFIED_INODE.get_ptr_mut(0)
    {
        // SAFETY: valid map value, only read by the agent after its own call.
        unsafe { *slot = kernel::file_inode(ctx.arg(0)).unwrap_or(0) };
        let _ = AGENT_TASK.set(0, &kernel::current_task_address(), 0);
    }
    ctx.arg(3)
}

/// Restricts a service once it has started.
#[lsm(hook = "bprm_committed_creds")]
pub fn bprm_committed_creds(_ctx: LsmContext) -> i32 {
    let task = kernel::current_task_address();
    // SAFETY: the value is copied.
    let state = unsafe { SERVICE_TASKS.get(&task) }.copied().unwrap_or(0);
    let starting = state >> STARTING_SHIFT;
    if starting != 0 {
        // Replaces an existing entry, which does not need room in the map.
        track(task, starting);
    }
    0
}

/// Lets a new thread or process inherit the restrictions of a service.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let child: TaskAddress = ctx.arg(0);
    // SAFETY: the value is copied.
    let state = unsafe { SERVICE_TASKS.get(&kernel::current_task_address()) }.copied();
    let active = state.unwrap_or(0) & ACTIVE_MASK;
    if active == 0 {
        // Kernels before 6.1.63 can fail to remove an entry. The thread that gets
        // the same address must not inherit it.
        let _ = SERVICE_TASKS.remove(&child);
        return 0;
    }
    if !track(child, active) {
        // Too many threads to track. Fail like any other process limit would,
        // rather than let a child escape.
        return -EAGAIN;
    }
    0
}

/// Lets a new thread or process inherit restrictions that its parent got from the agent
/// after `task_alloc`. The child has not run yet, but can already be seen in `/proc`.
///
/// Only attached while the agent looks for services that are already running.
#[btf_tracepoint(function = "sched_process_fork")]
pub fn sched_process_fork(ctx: BtfTracePointContext) -> i32 {
    let (parent, child): (TaskAddress, TaskAddress) = (ctx.arg(0), ctx.arg(1));
    // SAFETY: the values are copied.
    let state = |task| unsafe { SERVICE_TASKS.get(&task) }.copied().unwrap_or(0) & ACTIVE_MASK;
    let class = state(parent);
    if class > state(child) {
        track(child, class);
    }
    0
}

/// Forgets a thread that ends, and so cannot execute or create anything any more.
///
/// `task_free` can be much later: an open io_uring keeps the thread that created
/// it in memory. Without this, a user could fill `SERVICE_TASKS`.
#[btf_tracepoint(function = "sched_process_exit")]
pub fn sched_process_exit(ctx: BtfTracePointContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    let _ = SERVICE_TASKS.remove(&task);
    0
}

/// Forgets a thread whose creation failed, or that the above missed, before its
/// address can be reused.
#[lsm(hook = "task_free")]
pub fn task_free(ctx: LsmContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    let _ = SERVICE_TASKS.remove(&task);
    0
}

/// Lets the agent find and add services that were already running, by calling
/// `getpgid` on their threads. It is attached only for that.
#[lsm(hook = "task_getpgid")]
pub fn task_getpgid(ctx: LsmContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    if AGENT_TASK.get(0) == Some(&kernel::current_task_address())
        && let Some(scan) = TASK_SCAN.get_ptr_mut(0)
    {
        // SAFETY: valid map value, which only the agent uses, between its own
        // calls.
        unsafe {
            (*scan).executable = kernel::executable(task as *const u8).unwrap_or(0);
            (*scan).outcome = SCAN_UNCHANGED;
            let class = (*scan).restrict;
            let state = SERVICE_TASKS.get(&task).copied().unwrap_or(0);
            if class > state & ACTIVE_MASK {
                (*scan).outcome = if track(task, class) {
                    SCAN_ADDED
                } else {
                    SCAN_FAILED
                };
            }
        }
    }
    ctx.arg(1)
}

/// Adds or updates an entry of `SERVICE_TASKS`. Returns whether that worked.
#[inline(always)]
fn track(task: TaskAddress, state: u32) -> bool {
    // Kernels before 6.1.63 can refuse this if an interrupt comes at the wrong
    // moment, which is unlikely to happen twice.
    SERVICE_TASKS.insert(&task, &state, 0).is_ok() || SERVICE_TASKS.insert(&task, &state, 0).is_ok()
}

/// Whether the calling process is root and runs one of the `TRUSTED_CALLERS`.
///
/// Requiring root in the initial user namespace matters: anyone may start a
/// trusted executable and influence it, for example through `LD_PRELOAD`.
#[inline(always)]
fn caller_is_trusted() -> bool {
    if !is_root() {
        return false;
    }
    match kernel::current_executable() {
        Some(inode) => TRUSTED_CALLERS.get_ptr(&inode).is_some(),
        None => false,
    }
}

/// Reports an execution, or what the dynamic loader maps. `path_len` is zero if the path
/// is not known.
///
/// `scratch` always points to a map value. An `Option` of both would do as well, but
/// the verifier of 5.15 and 6.1 refuses how it is stored.
#[inline(always)]
fn report(rule: &RuleValue, scratch: *const Scratch, path_len: u32) {
    report_event(rule, EVENT_EXEC, |event| {
        // SAFETY: `event` is a reserved record, see `report_event`.
        unsafe {
            (*event).device = 0;
            (*event).path_len = path_len;
            (*event).path[0] = 0;
            let _ = bpf_probe_read_kernel_str_bytes(
                (&raw const (*scratch).path).cast(),
                &mut (*event).path,
            );
        }
    });
}

/// Sends an event if the rule asks for it. `describe` fills in the fields `device`,
/// `path_len` and `path`.
#[inline(always)]
fn report_event(rule: &RuleValue, kind: u32, describe: impl FnOnce(*mut Event)) {
    if rule.action < ACTION_ALERT {
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<Event>(0) else {
        if let Some(dropped) = DROPPED_EVENTS.get_ptr_mut(0) {
            // SAFETY: valid map value. A lost update only skews a statistic.
            unsafe { *dropped += 1 };
        }
        return;
    };

    let uid_gid = bpf_get_current_uid_gid();
    let (ppid, parent_comm) = kernel::parent();
    let event = entry.as_mut_ptr();
    // SAFETY: `event` points to a reserved ring buffer record. Every field is
    // written before submission, except the bytes after the end of the path, which
    // userspace never reads.
    unsafe {
        (*event).kind = kind;
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).ppid = ppid;
        (*event).uid = uid_gid as u32;
        (*event).gid = (uid_gid >> 32) as u32;
        (*event).rule_id = rule.rule_id;
        (*event).action = rule.action;
        (*event).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
        (*event).parent_comm = parent_comm;
    }
    describe(event);
    entry.submit(0);
}

#[inline(always)]
fn unresolvable() -> RuleValue {
    RuleValue {
        rule_id: RULE_UNRESOLVABLE_PATH,
        action: UNRESOLVABLE_PATH_ACTION.load(),
        flags: 0,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
