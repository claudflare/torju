//! Torju kernel side: decides whether a program may be executed.
#![no_std]
#![no_main]

mod kernel;

use aya_ebpf::{
    Global,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{lsm, map},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::LsmContext,
};
use torju_common::{
    ACTION_ALERT, ACTION_BLOCK, ACTION_NONE, COMM_LEN, ExecEvent, FLAG_EXEMPT_TRUSTED_CALLERS,
    InodeAddress, PATH_CAPACITY, RULE_PATH_LEN, RULE_UNRESOLVABLE_PATH, RuleValue, TaskAddress,
};

const EPERM: i32 = 1;
const EAGAIN: i32 = 11;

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

/// Paths of the services whose descendants are restricted.
#[map]
static SERVICES: LpmTrie<[u8; RULE_PATH_LEN], u32> = LpmTrie::with_max_entries(1024, 0);

/// Like `RULES`, but only for the descendants of a service.
#[map]
static SERVICE_RULES: LpmTrie<[u8; RULE_PATH_LEN], RuleValue> = LpmTrie::with_max_entries(2048, 0);

/// Programs named by a rule in `SERVICE_RULES`.
#[map]
static SERVICE_MARKED: HashMap<InodeAddress, RuleValue> = HashMap::with_max_entries(1024, 0);

/// Threads of the services and of everything they started.
///
/// Looking at the parents of a process instead would not be enough: a process
/// whose parent exits is adopted by init.
#[map]
static SERVICE_TASKS: HashMap<TaskAddress, u32> = HashMap::with_max_entries(32768, 0);

/// Thread of the agent that last used `file_fcntl`.
#[map]
static AGENT_TASK: Array<TaskAddress> = Array::with_max_entries(1, 0);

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
/// entries are initialised from here.
#[map]
static ZERO_SCRATCH: Array<Scratch> = Array::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Events lost because `EVENTS` was full.
#[map]
static DROPPED_EVENTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Action to take when a program's path cannot be resolved.
#[unsafe(no_mangle)]
static UNRESOLVABLE_PATH_ACTION: Global<u32> = Global::new(ACTION_BLOCK);

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    // Another BPF LSM program already denied this execution.
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }

    let thread = bpf_get_current_pid_tgid();
    let rule = match ZERO_SCRATCH.get(0) {
        Some(zero) if SCRATCH.insert(&thread, zero, 0).is_ok() => {
            let rule = check(&ctx, thread);
            let _ = SCRATCH.remove(&thread);
            rule
        }
        _ => {
            let rule = unresolvable();
            report(&rule, None);
            rule
        }
    };

    if rule.action == ACTION_BLOCK {
        -EPERM
    } else {
        0
    }
}

/// Finds the rule that applies to this execution, and reports it if needed.
#[inline(always)]
fn check(ctx: &LsmContext, thread: u64) -> RuleValue {
    let Some(scratch) = SCRATCH.get_ptr_mut(&thread) else {
        let rule = unresolvable();
        report(&rule, None);
        return rule;
    };

    // SAFETY: the first argument of this hook is the `struct linux_binprm *`.
    let file = unsafe { kernel::program_file(ctx.arg(0)) };
    // SAFETY: `scratch` is a live map value that only this thread uses.
    let path_len = unsafe { kernel::file_path(file, &raw mut (*scratch).path) };
    let Some(path_len) = path_len else {
        let rule = unresolvable();
        report(&rule, None);
        return rule;
    };

    let mut rule = NO_RULE;
    // SAFETY: as above. `Scratch` starts with the same layout as the key.
    unsafe {
        (*scratch).prefix_len = (RULE_PATH_LEN * 8) as u32;
        if let Some(by_path) = RULES.get(&*scratch.cast::<Key<[u8; RULE_PATH_LEN]>>()) {
            rule = *by_path;
        }
    }
    // The strictest of the two applies, so that a misleading path can neither
    // avoid a block rule nor benefit from an allow rule.
    let complete = kernel::visit_ancestors(file, |inode| {
        // SAFETY: values never change, the agent only adds and removes entries.
        let Some(by_mark) = (unsafe { MARKED.get(&inode) }) else {
            return false;
        };
        if by_mark.action > rule.action {
            rule = *by_mark;
        }
        true
    });
    // SAFETY: as for `RULES` and `MARKED`.
    unsafe {
        let key = &*scratch.cast::<Key<[u8; RULE_PATH_LEN]>>();
        let task = kernel::current_task_address();
        if SERVICE_TASKS.get(&task).is_some() {
            if let Some(by_path) = SERVICE_RULES.get(key)
                && by_path.action > rule.action
            {
                rule = *by_path;
            }
            if let Some(inode) = kernel::file_inode(file)
                && let Some(by_mark) = SERVICE_MARKED.get(&inode)
                && by_mark.action > rule.action
            {
                rule = *by_mark;
            }
        } else if SERVICES.get(key).is_some() && SERVICE_TASKS.insert(&task, &1, 0).is_err() {
            rule = unresolvable();
        }
    }
    if !complete {
        rule = unresolvable();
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

    report(&rule, Some((scratch, path_len)));
    rule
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

/// Lets a new thread or process inherit the restrictions of a service.
#[lsm(hook = "task_alloc")]
pub fn task_alloc(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let child: TaskAddress = ctx.arg(0);
    // SAFETY: the value is not used.
    if unsafe { SERVICE_TASKS.get(&kernel::current_task_address()) }.is_none() {
        return 0;
    }
    if SERVICE_TASKS.insert(&child, &1, 0).is_err() {
        // Too many threads to track. Fail like any other process limit would,
        // rather than let a child escape.
        return -EAGAIN;
    }
    0
}

/// Forgets a thread, before its address can be reused.
#[lsm(hook = "task_free")]
pub fn task_free(ctx: LsmContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    let _ = SERVICE_TASKS.remove(&task);
    0
}

/// Lets the agent add threads of services that were already running, by calling
/// `getpgid` on them. It is attached only for that.
#[lsm(hook = "task_getpgid")]
pub fn task_getpgid(ctx: LsmContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    if AGENT_TASK.get(0) == Some(&kernel::current_task_address()) {
        let _ = SERVICE_TASKS.insert(&task, &1, 0);
    }
    ctx.arg(1)
}

/// Whether the calling process is root and runs one of the `TRUSTED_CALLERS`.
///
/// Requiring root in the initial user namespace matters: anyone may start a
/// trusted executable and influence it, for example through `LD_PRELOAD`.
#[inline(always)]
fn caller_is_trusted() -> bool {
    if bpf_get_current_uid_gid() as u32 != 0 {
        return false;
    }
    match kernel::current_executable() {
        Some(inode) => TRUSTED_CALLERS.get_ptr(&inode).is_some(),
        None => false,
    }
}

#[inline(always)]
fn report(rule: &RuleValue, path: Option<(*mut Scratch, u32)>) {
    if rule.action < ACTION_ALERT {
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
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
    // written before submission, except the bytes after the path's NUL, which
    // userspace never reads.
    unsafe {
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).ppid = ppid;
        (*event).uid = uid_gid as u32;
        (*event).gid = (uid_gid >> 32) as u32;
        (*event).rule_id = rule.rule_id;
        (*event).action = rule.action;
        (*event).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
        (*event).parent_comm = parent_comm;
        (*event).path_len = 0;
        (*event).path[0] = 0;
        if let Some((scratch, path_len)) = path {
            (*event).path_len = path_len;
            let _ = bpf_probe_read_kernel_str_bytes(
                (&raw const (*scratch).path).cast(),
                &mut (*event).path,
            );
        }
    }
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
