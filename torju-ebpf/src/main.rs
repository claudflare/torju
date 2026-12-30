//! Torju kernel side: follows the services that are guarded, and decides what they may
//! start and which files they may change.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![expect(internal_features, reason = "for `atomic_xadd`")]

mod kernel;

use core::{
    intrinsics::{AtomicOrdering, atomic_xadd},
    mem::MaybeUninit,
};

use aya_ebpf::{
    Global,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{btf_tracepoint, lsm, map},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf, lpm_trie::Key, ring_buf::RingBufEntry},
    programs::{BtfTracePointContext, LsmContext},
};
use torju_common::{
    ACTION_ALERT, ACTION_BLOCK, ACTION_NONE, Allowed, COMM_LEN, DIR_HAS_NAMES,
    DIR_LEADS_TO_PROTECTED, EVENT_EXEC, EVENT_IS_UNSAFE, EVENT_MOUNT, EVENT_UNIT, EVENT_WRITE,
    Event, FILE_NAME_LEN, FileName, INODE_HAS_ALLOWED, INODE_IS_LOCKED, INODE_IS_PROGRAM,
    INODE_PROTECTED, InodeAddress, KERNEL_NUMBERS, MARK_DEFAULT, MARK_FIRST, MARK_STARTING,
    MARK_STARTING_SHIFT, MAX_DIRECTORY_DEPTH, MAX_SEEN, MODE_BASIC, MODE_ENFORCE, MODE_LEARN,
    MODE_NONE, MODE_OFF, Mark, NAME_OF_LINK, NAME_OF_PROGRAM, NO_DEVICE, NO_SERVICE, PATH_CAPACITY,
    PATH_LEN_UNKNOWN, PROGRAM_IS_EXEMPT, PROGRAM_IS_WEB, RULE_MEMFD, RULE_NOT_ALLOWED,
    RULE_PATH_LEN, RULE_SERVICE_FILES, RULE_SERVICE_SHELLS, RULE_SERVICE_TOOLS,
    RULE_TOO_MANY_THREADS, RULE_UNRESOLVABLE_PATH, SCAN_ADDED, SCAN_FAILED, SCAN_UNCHANGED, Seen,
    ServiceNumber, ServiceState, TaskAddress, TaskScan, UNKNOWN_SERVICE, UnitName,
};

use crate::kernel::{MountScope, UNIT_BUFFER_LEN};

const EAGAIN: i32 = 11;
const EACCES: i32 = 13;

/// The process ID of systemd.
const SYSTEMD: u32 = 1;

/// Everything that a check needs and that does not fit on the BPF stack.
///
/// The start is laid out so that it is also a ready-made trie key.
#[repr(C)]
struct Scratch {
    prefix_len: u32,
    path: [u8; PATH_CAPACITY],
    reserved: u32,
    program: Allowed,
    seen: Seen,
    unit: UnitName,
    buffer: [u8; UNIT_BUFFER_LEN],
    found: Found,
}

/// What a check has found out so far.
///
/// This is in the buffer of the thread on purpose, and is read with [`load`]. The verifier
/// does not follow values there. If it did, it would go through the rest of the program once
/// for each combination of them, which takes more steps than it accepts.
#[repr(C)]
struct Found {
    /// The mark of the thread.
    mark: Mark,
    mode: u32,
    policy: u32,
    /// `RULE_*` and `ACTION_*`.
    rule: u32,
    action: u32,
    /// `EVENT_*`.
    kind: u32,
    /// `REPORT_*`.
    report: u32,
    /// Zero if the path is not known.
    path_len: u32,
    /// `PROGRAM_*` for a program from the lists, or zero.
    program: u32,
    /// Not zero if systemd has started the program for a unit.
    is_launched: u32,
    /// Not zero if others than root can change the program.
    others: u32,
    /// Not zero if it is certain where the program is.
    is_known: u32,
    /// Used by [`kernel::visit_ancestors`].
    is_covered: u32,
    /// `EVENT_IS_UNSAFE` or zero.
    flags: u32,
}

const REPORT_NOTHING: u32 = 0;
const REPORT_ALWAYS: u32 = 1;
/// Unless it was reported before.
const REPORT_ONCE: u32 = 2;

/// The writable directories and `memfd`, by path, and their `RULE_*`. The longest matching
/// prefix wins.
#[map]
static RULES: LpmTrie<[u8; RULE_PATH_LEN], u32> = LpmTrie::with_max_entries(64, 0);

/// The directories in `RULES`.
///
/// A path depends on the root directory and mounts of the calling process, which any user
/// can change in a user namespace. The directories that contain a program do not.
#[map]
static MARKED: HashMap<InodeAddress, u32> = HashMap::with_max_entries(64, 0);

/// Web servers, PHP, and the programs that are never guarded, by path. The values are
/// `PROGRAM_*`.
#[map]
static SERVICES: LpmTrie<[u8; RULE_PATH_LEN], u32> = LpmTrie::with_max_entries(1024, 0);

/// The last part of the paths of web servers and PHP in `SERVICES`.
///
/// To build a path takes longer than everything else for the start of a program that is not
/// guarded. So this only happens for these names.
#[map]
static NAMES: LpmTrie<[u8; FILE_NAME_LEN], u32> = LpmTrie::with_max_entries(1024, 0);

/// Tools and shells, by path, and their `RULE_*`.
#[map]
static SERVICE_RULES: LpmTrie<[u8; RULE_PATH_LEN], u32> = LpmTrie::with_max_entries(2048, 0);

/// Tools and shells that exist.
#[map]
static SERVICE_MARKED: HashMap<InodeAddress, u32> = HashMap::with_max_entries(1024, 0);

/// The programs that systemd uses to start others, since version 255.
#[map]
static EXECUTORS: HashMap<InodeAddress, u32> = HashMap::with_max_entries(16, 0);

/// Threads of the services that are guarded, and of everything they started.
///
/// Looking at the parents of a process instead would not be enough: a process
/// whose parent exits is adopted by init.
///
/// The agent makes this large enough for every thread the machine can have.
#[map]
static SERVICE_TASKS: HashMap<TaskAddress, Mark> = HashMap::with_max_entries(1, 0);

/// The number of each unit that is named in the configuration or has something guarded.
#[map]
static UNITS: HashMap<UnitName, ServiceNumber> = HashMap::with_max_entries(1024, 0);

/// How many numbers were given here. The agent counts separately.
#[map]
static LAST_NUMBER: Array<u32> = Array::with_max_entries(1, 0);

/// How to treat each service. A change of an entry applies as a whole.
#[map]
static STATES: HashMap<ServiceNumber, ServiceState> = HashMap::with_max_entries(1024, 0);

/// What services may start.
#[map]
static ALLOWED_PROGRAMS: HashMap<Allowed, u32> = HashMap::with_max_entries(8192, 0);

/// The protected files that services may change.
#[map]
static ALLOWED_FILES: HashMap<Allowed, u32> = HashMap::with_max_entries(1024, 0);

/// What was reported. If there is no room left, everything else is reported each time.
#[map]
static SEEN: HashMap<Seen, u32> = HashMap::with_max_entries(MAX_SEEN, 0);

/// Files and directories that matter for what services must not change, and their
/// `INODE_*` and `DIR_*` flags.
#[map]
static PROTECTED_INODES: HashMap<InodeAddress, u32> = HashMap::with_max_entries(8192, 0);

/// Files and directories that services must not change, and `NAME_*`.
///
/// They are known by name, because most programs replace a file instead of
/// writing to it, and because some do not exist until an attacker creates them.
#[map]
static PROTECTED_NAMES: HashMap<FileName, u32> = HashMap::with_max_entries(8192, 0);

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

/// Buffers, keyed by thread.
///
/// This must not be a per-CPU array: LSM programs can be preempted, and another
/// execution on the same CPU could then replace the path between the moment it
/// is resolved and the moment it is checked.
///
/// Only guarded processes need one, and those that may become so. Half of the memory of all
/// maps goes here.
#[map]
static SCRATCH: HashMap<u64, Scratch> = HashMap::with_max_entries(512, 0);

/// Always zero. `Scratch` is too large for the BPF stack, so new `SCRATCH`
/// entries are initialised from here.
#[map]
static ZERO_SCRATCH: Array<Scratch> = Array::with_max_entries(1, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(1 << 20, 0);

/// Events lost because `EVENTS` was full.
#[map]
static DROPPED_EVENTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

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
    let task = kernel::current_task();
    let mark = mark_of(task as TaskAddress);
    // This is all that happens for most programs that start.
    if mark.state & !MARK_FIRST == 0 && !is_launched(task) && !can_be_web(file) {
        return 0;
    }

    let thread = bpf_get_current_pid_tgid();
    let Some(zero) = ZERO_SCRATCH.get(0) else {
        // Cannot happen: the map always has this entry.
        return 0;
    };
    let is_blocked = if SCRATCH.insert(&thread, zero, 0).is_ok()
        && let Some(scratch) = SCRATCH.get_ptr_mut(&thread)
    {
        // SAFETY: `scratch` is a live map value that only this thread uses.
        unsafe {
            check(bprm, file, scratch);
            load(&raw const (*scratch).found.action) == ACTION_BLOCK
        }
    } else {
        check_without_buffer(mark)
    };
    let _ = SCRATCH.remove(&thread);
    // Without this, the compiler computes the result in a way that the verifier of 5.14
    // does not follow: it must know that it is zero or a valid error.
    if core::hint::black_box(u64::from(is_blocked)) != 0 {
        -EACCES
    } else {
        0
    }
}

/// Reads a value in the buffer of a thread again, see [`Found`].
#[inline(always)]
fn load(value: *const u32) -> u32 {
    // SAFETY: all callers pass a field of a live map value.
    unsafe { value.read_volatile() }
}

/// Whether systemd has created the process of `task`, to start the command of a unit with it.
///
/// This is only so until that command starts: until then, the process runs the program of
/// systemd or its executor.
#[inline(always)]
fn is_launched(task: *const u8) -> bool {
    let Some(parent) = kernel::parent_of(task) else {
        return false;
    };
    let Some(program) = kernel::executable(task) else {
        return false;
    };
    if kernel::process_id(parent) == SYSTEMD {
        return kernel::executable(parent) == Some(program) || is_executor(program);
    }
    // With `PrivatePIDs=yes`, the executor creates another process.
    is_executor(program)
        && kernel::executable(parent) == Some(program)
        && kernel::parent_of(parent).is_some_and(|parent| kernel::process_id(parent) == SYSTEMD)
}

#[inline(always)]
fn is_executor(program: InodeAddress) -> bool {
    EXECUTORS.get_ptr(&program).is_some()
}

/// Whether `file` has the name of a web server or PHP.
#[inline(always)]
fn can_be_web(file: *const u8) -> bool {
    let Some(dentry) = kernel::file_dentry(file) else {
        return true;
    };
    // The path then ends with the name of the file that is covered.
    if kernel::is_mounted_file(file, dentry) {
        return true;
    }
    let mut key = Key::new((FILE_NAME_LEN * 8) as u32, [0; FILE_NAME_LEN]);
    kernel::read_name(dentry, &mut key.data) && NAMES.get(&key).is_some()
}

/// Whether `task` is in a PID namespace that systemd did not make for a unit.
#[inline(always)]
fn is_contained(task: *const u8) -> bool {
    match kernel::first_of_pid_namespace(task) {
        Some(first) => first == 0 || mark_of(first).state & MARK_FIRST == 0,
        None => false,
    }
}

/// Decides without a buffer, which only happens if very many programs start at the same
/// moment. Nothing that needs the path can be found out then.
#[inline(always)]
fn check_without_buffer(mark: Mark) -> bool {
    let task = kernel::current_task();
    let guard = guard_of(mark);
    let is_guarded = mark.state & MARK_DEFAULT != 0;
    if is_guarded && guard.action == ACTION_NONE {
        return false;
    }
    if !is_guarded {
        // A program that is not guarded must never be blocked. The agent looks for the
        // process instead.
        if is_contained(task) {
            return false;
        }
    }
    let kind = if is_guarded { EVENT_EXEC } else { EVENT_UNIT };
    let service = if is_guarded {
        mark.service
    } else {
        UNKNOWN_SERVICE
    };
    if let Some(mut entry) = reserve() {
        let event = entry.as_mut_ptr();
        // SAFETY: `event` points to a reserved record, and every field is written.
        unsafe {
            describe_process(event);
            (*event).kind = kind;
            (*event).service = service;
            (*event).mode = guard.mode;
            (*event).rule = RULE_UNRESOLVABLE_PATH;
            (*event).action = guard.action;
            (*event).flags = 0;
            (*event).device = NO_DEVICE;
            (*event).path_len = 0;
            (*event).path[0] = 0;
        }
        entry.submit(0);
    }
    is_guarded && guard.action == ACTION_BLOCK
}

/// Finds out what applies to this execution, and reports it if needed.
///
/// # Safety
///
/// `bprm` must be the argument of the hook, `file` its program, and `scratch` a new map
/// value that only this thread uses.
#[inline(always)]
unsafe fn check(bprm: *const u8, file: *const u8, scratch: *mut Scratch) {
    // SAFETY: the caller vouches for the pointers.
    unsafe {
        let found = &raw mut (*scratch).found;
        let task = kernel::current_task();
        (*found).mark = mark_of(task as TaskAddress);
        let state = load(&raw const (*found).mark.state);
        let is_interpreter = kernel::is_interpreter(bprm);
        if state & MARK_STARTING != 0 && !is_interpreter {
            // An earlier attempt to start a program failed.
            (*found).mark.state = state & !MARK_STARTING;
            set_mark(task as TaskAddress, &raw const (*found).mark);
        }

        let len = kernel::file_path(file, &raw mut (*scratch).path);
        // After a failure, the buffer can hold the end of a path that is too long, which
        // anyone can choose, so it must not be used as a key.
        if len > 0 {
            (*found).path_len = len as u32;
            (*scratch).prefix_len = (RULE_PATH_LEN * 8) as u32;
            let program = SERVICES.get(&*scratch.cast::<Key<[u8; RULE_PATH_LEN]>>());
            (*found).program = program.copied().unwrap_or(0);
        }
        let dentry = kernel::program_dentry(file);
        if load(&raw const (*found).mark.state) & MARK_DEFAULT == 0 {
            find_service(task, file, scratch);
        } else {
            judge(file, dentry, scratch);
        }

        let report = load(&raw const (*found).report);
        if report == REPORT_NOTHING {
            return;
        }
        if report == REPORT_ONCE && SEEN.get(&(*scratch).seen).is_some() {
            return;
        }
        if report_program(dentry, scratch) && load(&raw const (*found).report) == REPORT_ONCE {
            let _ = SEEN.insert(&(*scratch).seen, &1, 0);
        }
    }
}

/// Decides whether guarding starts with this program: a web server or PHP, or a command that
/// systemd starts for a unit which the configuration names.
///
/// # Safety
///
/// See [`check`].
#[inline(always)]
unsafe fn find_service(task: *const u8, file: *const u8, scratch: *mut Scratch) {
    // SAFETY: the caller vouches for the pointers.
    unsafe {
        let found = &raw mut (*scratch).found;
        if is_launched(task) {
            (*found).is_launched = 1;
        }
        let is_launched = move || load(&raw const (*found).is_launched) != 0;
        let is_web = move || load(&raw const (*found).program) == PROGRAM_IS_WEB;
        if let Some(first) = kernel::first_of_pid_namespace(task) {
            if is_launched() {
                (*found).mark.state |= MARK_FIRST;
                if !set_mark(task as TaskAddress, &raw const (*found).mark) {
                    cannot_follow(found, is_launched());
                    return;
                }
            } else if first == 0 || mark_of(first).state & MARK_FIRST == 0 {
                // In a container.
                return;
            }
        }
        // This is the interpreter of a script that was checked just now.
        if load(&raw const (*found).mark.state) & MARK_STARTING != 0 {
            return;
        }
        // The command of the unit comes later.
        if is_launched() && kernel::file_inode(file).is_some_and(is_executor) {
            return;
        }
        if !is_launched() && !is_web() {
            return;
        }

        let is_new = find_unit(task, scratch);
        let service = load(&raw const (*found).mark.service);
        let state = state_of(service);
        let is_named = is_launched()
            && matches!(state.mode, MODE_LEARN | MODE_BASIC | MODE_ENFORCE)
            && (state.is_unknown == 0 || load(&raw const (*found).program) != PROGRAM_IS_EXEMPT);
        if state.mode == MODE_OFF || !(is_named || is_web()) {
            return;
        }
        let default = if is_web() { MODE_BASIC } else { MODE_LEARN };
        (*found).mark.state |= default << MARK_STARTING_SHIFT;
        if !set_mark(task as TaskAddress, &raw const (*found).mark) {
            cannot_follow(found, is_launched());
            return;
        }
        if is_new || is_named {
            (*found).kind = EVENT_UNIT;
            (*found).report = REPORT_ALWAYS;
        }
    }
}

/// There is no room left to follow a service. It must not start silently then, because
/// nothing would restrict it. Commands that systemd starts are never blocked.
///
/// # Safety
///
/// `found` must point to a live map value.
#[inline(always)]
unsafe fn cannot_follow(found: *mut Found, is_launched: bool) {
    // SAFETY: the caller vouches for the pointer.
    unsafe {
        (*found).rule = RULE_TOO_MANY_THREADS;
        (*found).action = if is_launched {
            ACTION_ALERT
        } else {
            ACTION_BLOCK
        };
        (*found).mode = MODE_BASIC;
        (*found).report = REPORT_ALWAYS;
    }
}

/// Finds the number of the unit of `task`, and sets it in the mark. If there is none, a web
/// server or PHP gives it one. Returns whether that was new or impossible, which the agent
/// has to know.
///
/// # Safety
///
/// See [`check`].
#[inline(always)]
unsafe fn find_unit(task: *const u8, scratch: *mut Scratch) -> bool {
    // SAFETY: the caller vouches for the pointer.
    unsafe {
        let service = &raw mut (*scratch).found.mark.service;
        *service = UNKNOWN_SERVICE;
        let Some(name) = kernel::unit_name(task, &raw mut (*scratch).buffer) else {
            return true;
        };
        if name == 0 {
            *service = NO_SERVICE;
            return false;
        }
        let unit = &raw mut (*scratch).unit;
        kernel::read_string(unit.cast(), size_of::<UnitName>() as u32, name);
        if let Some(&number) = UNITS.get(&*unit) {
            *service = number;
            return false;
        }
        if load(&raw const (*scratch).found.program) != PROGRAM_IS_WEB {
            *service = NO_SERVICE;
            return false;
        }
        let Some(last) = LAST_NUMBER.get_ptr_mut(0) else {
            return true;
        };
        let number = atomic_xadd::<u32, u32, { AtomicOrdering::SeqCst }>(last, 1);
        let number = KERNEL_NUMBERS | number;
        const ONLY_IF_MISSING: u64 = 1;
        if UNITS.insert(&*unit, &number, ONLY_IF_MISSING).is_ok() {
            *service = number;
        } else if let Some(&number) = UNITS.get(&*unit) {
            // Another processor was faster.
            *service = number;
        }
        true
    }
}

/// Decides whether a guarded process may start this program.
///
/// # Safety
///
/// See [`check`].
#[inline(always)]
unsafe fn judge(file: *const u8, dentry: *const u8, scratch: *mut Scratch) {
    // SAFETY: the caller vouches for the pointers.
    unsafe {
        let found = &raw mut (*scratch).found;
        let service = load(&raw const (*found).mark.service);
        let default = load(&raw const (*found).mark.state) & MARK_DEFAULT;
        let state = state_of(service);
        (*found).policy = state.policy;
        (*found).mode = if state.mode == MODE_NONE {
            default
        } else {
            state.mode
        };
        if load(&raw const (*found).mode) == MODE_OFF {
            return;
        }

        // A web server or PHP that another service starts gets the stricter default. This
        // comes first, because it does not depend on what follows.
        if load(&raw const (*found).program) == PROGRAM_IS_WEB && default < MODE_BASIC {
            (*found).mark.state |= MODE_BASIC << MARK_STARTING_SHIFT;
            // Replaces an existing entry, which does not need room in the map.
            set_mark(kernel::current_task_address(), &raw const (*found).mark);
        }

        let path = &*scratch.cast::<Key<[u8; RULE_PATH_LEN]>>();
        if load(&raw const (*found).path_len) != 0
            && let Some(&rule) = RULES.get(path)
        {
            (*found).rule = rule;
        }
        // Finds the writable directories by inode, and who can change the program.
        let is_complete = kernel::visit_ancestors(file, &raw mut (*found).is_covered, |inode| {
            let others = kernel::writable_by_others(inode);
            if load(&raw const (*found).is_covered) == 0 {
                (*found).others |= others;
            }
            if let Some(&rule) = MARKED.get(&inode) {
                (*found).rule = rule;
            }
        });

        // The strictest rule applies. Tools come first, because their name says more than
        // that the place is unknown.
        if is_complete && load(&raw const (*found).path_len) != 0 && !kernel::is_unmounted(file) {
            (*found).is_known = 1;
        }
        if load(&raw const (*found).rule) == 0 {
            let mut rule = 0;
            if load(&raw const (*found).path_len) != 0
                && let Some(&by_path) = SERVICE_RULES.get(path)
            {
                rule = by_path;
            }
            let inode = kernel::file_inode(file).unwrap_or(0);
            // A path can be misleading, so a tool stays a tool.
            if rule != RULE_SERVICE_TOOLS
                && let Some(&by_inode) = SERVICE_MARKED.get(&inode)
            {
                rule = by_inode;
            }
            (*found).rule = if rule == RULE_SERVICE_TOOLS {
                RULE_SERVICE_TOOLS
            } else if load(&raw const (*found).is_known) == 0 {
                RULE_UNRESOLVABLE_PATH
            } else if rule == RULE_SERVICE_SHELLS {
                RULE_SERVICE_SHELLS
            } else {
                RULE_NOT_ALLOWED
            };
        }

        // The directory and name of the program, which no path can hide.
        let directory = kernel::directory_of(dentry);
        let name = kernel::name_of(dentry);
        let program = &raw mut (*scratch).program;
        let len = kernel::read_string(
            (&raw mut (*program).name).cast(),
            FILE_NAME_LEN as u32,
            name as u64,
        );
        (*program).service = service;
        (*program).policy = load(&raw const (*found).policy);
        (*program).directory = directory;
        // A longer name was cut, and so could stand for several files.
        let is_exact = len > 1 && len < FILE_NAME_LEN as i64;
        if directory != 0 && is_exact && ALLOWED_PROGRAMS.get(&*program).is_some() {
            if load(&raw const (*found).others) != 0 {
                (*found).flags = EVENT_IS_UNSAFE;
            } else if load(&raw const (*found).is_known) != 0
                && matches!(
                    load(&raw const (*found).rule),
                    RULE_SERVICE_TOOLS | RULE_SERVICE_SHELLS | RULE_NOT_ALLOWED
                )
            {
                return;
            }
        }

        let action = action_for(
            load(&raw const (*found).mode),
            load(&raw const (*found).rule),
        );
        (*found).action = action;
        if action == ACTION_BLOCK {
            (*found).report = REPORT_ALWAYS;
            return;
        }
        (*found).report = REPORT_ONCE;
        let seen = &raw mut (*scratch).seen;
        (*seen).service = service;
        (*seen).kind = EVENT_EXEC;
        (*seen).directory = directory;
        (*seen).name = (*program).name;
        let (number, generation) = kernel::inode_number(directory);
        (*seen).inode = number;
        (*seen).generation = generation;
    }
}

/// What a rule leads to in this mode.
#[inline(always)]
fn action_for(mode: u32, rule: u32) -> u32 {
    let is_weak = matches!(rule, RULE_SERVICE_SHELLS | RULE_NOT_ALLOWED);
    match mode {
        MODE_NONE | MODE_OFF => ACTION_NONE,
        MODE_LEARN => ACTION_ALERT,
        MODE_BASIC if is_weak => ACTION_ALERT,
        _ => ACTION_BLOCK,
    }
}

#[inline(always)]
fn mark_of(task: TaskAddress) -> Mark {
    // SAFETY: the value is copied.
    unsafe { SERVICE_TASKS.get(&task) }
        .copied()
        .unwrap_or(Mark {
            service: NO_SERVICE,
            state: 0,
        })
}

#[inline(always)]
fn state_of(service: ServiceNumber) -> ServiceState {
    // SAFETY: the value is copied.
    unsafe { STATES.get(&service) }
        .copied()
        .unwrap_or(ServiceState {
            mode: MODE_NONE,
            policy: 0,
            is_unknown: 0,
        })
}

/// Adds or updates an entry of `SERVICE_TASKS`. Returns whether that worked.
///
/// `mark` is a pointer, because the verifier then does not have to follow its value.
#[inline(always)]
fn set_mark(task: TaskAddress, mark: *const Mark) -> bool {
    // SAFETY: all callers pass a pointer to a live value.
    let mark = unsafe { &*mark };
    // Kernels before 6.1.63 can refuse this if an interrupt comes at the wrong
    // moment, which is unlikely to happen twice.
    SERVICE_TASKS.insert(&task, mark, 0).is_ok() || SERVICE_TASKS.insert(&task, mark, 0).is_ok()
}

/// What applies to the changes that a thread makes to files.
struct Guard {
    service: ServiceNumber,
    policy: u32,
    mode: u32,
    /// `ACTION_NONE` if the thread is not guarded.
    action: u32,
}

#[inline(always)]
fn guard_of(mark: Mark) -> Guard {
    let default = mark.state & MARK_DEFAULT;
    if default == 0 {
        return Guard {
            service: NO_SERVICE,
            policy: 0,
            mode: MODE_NONE,
            action: ACTION_NONE,
        };
    }
    let state = state_of(mark.service);
    let mode = if state.mode == MODE_NONE {
        default
    } else {
        state.mode
    };
    Guard {
        service: mark.service,
        policy: state.policy,
        mode,
        action: action_for(mode, RULE_SERVICE_FILES),
    }
}

/// The same for the current thread.
#[inline(always)]
fn guard() -> Guard {
    guard_of(mark_of(kernel::current_task_address()))
}

/// Reports what [`check`] has found. Returns whether there was room for it.
///
/// # Safety
///
/// See [`check`].
#[inline(always)]
unsafe fn report_program(dentry: *const u8, scratch: *const Scratch) -> bool {
    let Some(mut entry) = reserve() else {
        return false;
    };
    let event = entry.as_mut_ptr();
    // SAFETY: `event` points to a reserved record, and every field is written, except the
    // bytes after the end of the path, which userspace never reads.
    unsafe {
        describe_process(event);
        let found = &raw const (*scratch).found;
        let kind = load(&raw const (*found).kind);
        (*event).kind = kind;
        (*event).service = load(&raw const (*found).mark.service);
        (*event).mode = load(&raw const (*found).mode);
        (*event).rule = load(&raw const (*found).rule);
        (*event).action = load(&raw const (*found).action);
        (*event).flags = load(&raw const (*found).flags);
        (*event).path[0] = 0;
        let text = if kind == EVENT_UNIT {
            (&raw const (*scratch).unit).cast::<u8>()
        } else {
            (&raw const (*scratch).path).cast::<u8>()
        };
        // A program in memory is in no directory. Its path is all there is.
        if kind == EVENT_UNIT || load(&raw const (*found).rule) == RULE_MEMFD {
            (*event).device = NO_DEVICE;
            let text = bpf_probe_read_kernel_str_bytes(text, &mut (*event).path);
            (*event).path_len = text.map_or(0, |text| text.len() as u32);
        } else {
            (*event).device = kernel::dentry_device(dentry);
            (*event).path_len =
                kernel::names(dentry, &raw mut (*event).path).unwrap_or(PATH_LEN_UNKNOWN);
        }
    }
    entry.submit(0);
    true
}

/// Makes room for an event, or counts that it is lost.
#[inline(always)]
fn reserve() -> Option<RingBufEntry<Event>> {
    let entry = EVENTS.reserve::<Event>(0);
    if entry.is_none()
        && let Some(dropped) = DROPPED_EVENTS.get_ptr_mut(0)
    {
        // SAFETY: valid map value. A lost update only skews a statistic.
        unsafe { *dropped += 1 };
    }
    entry
}

/// Fills in the fields of an event that describe the current process.
///
/// # Safety
///
/// `event` must point to a reserved record.
#[inline(always)]
unsafe fn describe_process(event: *mut Event) {
    let uid_gid = bpf_get_current_uid_gid();
    let (ppid, parent_comm) = kernel::parent();
    // SAFETY: the caller vouches for the pointer.
    unsafe {
        (*event).pid = (bpf_get_current_pid_tgid() >> 32) as u32;
        (*event).ppid = ppid;
        (*event).uid = uid_gid as u32;
        (*event).gid = (uid_gid >> 32) as u32;
        (*event).comm = bpf_get_current_comm().unwrap_or([0; COMM_LEN]);
        (*event).parent_comm = parent_comm;
    }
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
    let guard = guard();
    if guard.action == ACTION_NONE {
        return 0;
    }
    let Some(dentry) = kernel::file_dentry(file) else {
        return 0;
    };
    if is_protected(&guard, dentry) {
        return deny_or_report(dentry, EVENT_WRITE);
    }
    if let Some(underlying) = kernel::underlying_dentry(file, dentry)
        && is_protected(&guard, underlying)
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

/// Returns the kernel's answer to a mount on `path` by the current thread. Nothing in the
/// configuration allows that, because a filesystem can contain any file.
///
/// What a service mounts in a namespace of its own does not affect other programs,
/// unless that namespace shares it with the host. The first thing that programs such
/// as `unshare` do there is to stop the sharing, which `adds_a_mount` tells apart.
#[inline(always)]
fn protect_mounts(path: *const u8, adds_a_mount: bool) -> i32 {
    if guard().action == ACTION_NONE {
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
// the ID mapping of the mount. `inode_setattr` has it since 6.9. The verifier needs constant positions, so there is a second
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
    if guard().action != ACTION_BLOCK {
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
/// put something else in their place, and nothing that belongs to Torju.
#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    let previous: i32 = ctx.arg(2);
    if previous != 0 {
        return previous;
    }
    let dentry = ctx.arg(1);
    if guard().action == ACTION_NONE {
        return 0;
    }
    let place = Place::of(dentry);
    if !(place.has_name(dentry, NAME_OF_LINK) || place.is_locked()) {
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
    if guard().action == ACTION_NONE {
        return 0;
    }
    let place = Place::of(dentry);
    if !(place.flags & DIR_LEADS_TO_PROTECTED != 0 || place.is_locked()) {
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

/// Stops services from changing the owner, mode or size of an allowed program, or of what
/// belongs to Torju.
#[lsm(hook = "inode_setattr")]
pub fn inode_setattr(ctx: LsmContext) -> i32 {
    protect_attributes(ctx.arg(2), ctx.arg(0), ctx.arg(1))
}

#[lsm(hook = "inode_setattr")]
pub fn inode_setattr_idmap(ctx: LsmContext) -> i32 {
    protect_attributes(ctx.arg(3), ctx.arg(1), ctx.arg(2))
}

#[inline(always)]
fn protect_attributes(previous: i32, dentry: *const u8, attributes: *const u8) -> i32 {
    if previous != 0 {
        return previous;
    }
    if !kernel::changes_owner_mode_or_size(attributes) || guard().action == ACTION_NONE {
        return 0;
    }
    let place = Place::of(dentry);
    let is_program = place.flags & INODE_IS_PROGRAM != 0 || place.has_name(dentry, NAME_OF_PROGRAM);
    if !(is_program || place.is_locked()) {
        return 0;
    }
    deny_or_report(dentry, EVENT_WRITE)
}

#[inline(always)]
fn protect_both(from: *const u8, to: *const u8) -> i32 {
    let guard = guard();
    if guard.action == ACTION_NONE {
        return 0;
    }
    // The new name says more about what the service attempts.
    let dentry = if leads_to_protected(to) || is_protected(&guard, to) {
        to
    } else if leads_to_protected(from) || is_protected(&guard, from) {
        from
    } else {
        return 0;
    };
    deny_or_report(dentry, EVENT_WRITE)
}

/// Returns the kernel's answer to a change of `dentry` by the current thread.
#[inline(always)]
fn protect(dentry: *const u8) -> i32 {
    let guard = guard();
    if guard.action == ACTION_NONE || !is_protected(&guard, dentry) {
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
    let guard = guard();
    let directory = kernel::directory_of(dentry);
    let (inode, generation) = kernel::inode_number(directory);
    let mut seen = MaybeUninit::<Seen>::uninit();
    // SAFETY: this type is a key.
    let seen = unsafe { kernel::clear(&mut seen) };
    seen.service = guard.service;
    seen.kind = kind;
    seen.directory = directory;
    seen.inode = inode;
    seen.generation = generation;
    // Without the name, this could stand for several files.
    let is_exact = kernel::read_name(dentry, &mut seen.name);
    let is_once = guard.action != ACTION_BLOCK && is_exact;
    // SAFETY: the value is not used.
    if is_once && unsafe { SEEN.get(&*seen) }.is_some() {
        return 0;
    }
    if let Some(mut entry) = reserve() {
        let event = entry.as_mut_ptr();
        // SAFETY: `event` points to a reserved record, and every field is written, except
        // the bytes after the end of the path, which userspace never reads.
        unsafe {
            describe_process(event);
            (*event).kind = kind;
            (*event).service = guard.service;
            (*event).mode = guard.mode;
            (*event).rule = RULE_SERVICE_FILES;
            (*event).action = guard.action;
            (*event).flags = 0;
            (*event).device = kernel::dentry_device(dentry);
            (*event).path_len =
                kernel::names(dentry, &raw mut (*event).path).unwrap_or(PATH_LEN_UNKNOWN);
        }
        entry.submit(0);
        if is_once {
            let _ = SEEN.insert(&*seen, &1, 0);
        }
    }
    if guard.action == ACTION_BLOCK {
        -EACCES
    } else {
        0
    }
}

/// Whether the service must not change `dentry`, or something that contains it.
///
/// Directories are recognised by their inode, whatever the path that leads to
/// them. The search ends at the root of the filesystem, because most hooks do not
/// tell where that is mounted; `file_open` checks the mount point separately. The
/// agent also lists what is mounted on a protected file or directory.
///
/// What is closest to the file decides. So a service that may write to a directory can
/// still not change a protected file in it.
#[inline(always)]
fn is_protected(guard: &Guard, dentry: *const u8) -> bool {
    // Files that are protected in every directory, such as `authorized_keys`. Only an entry
    // for the file itself allows a change.
    if protected_name(0, dentry) != 0 {
        let inode = kernel::dentry_inode(dentry).unwrap_or(0);
        let directory = kernel::directory_of(dentry);
        return !(is_allowed(guard, inode, core::ptr::null())
            || is_allowed(guard, directory, dentry));
    }
    // A new file is in no directory of its own.
    let mut child: *const u8 = core::ptr::null();
    let mut current = dentry;
    for _ in 0..MAX_DIRECTORY_DEPTH {
        let (inode, parent) = kernel::inode_and_parent(current);
        let flags = inode_flags(inode);
        if flags & INODE_HAS_ALLOWED != 0 && is_allowed(guard, inode, child) {
            return false;
        }
        if flags & DIR_HAS_NAMES != 0 && protected_name(inode, child) != 0 {
            return true;
        }
        if flags & INODE_HAS_ALLOWED != 0 && is_allowed(guard, inode, core::ptr::null()) {
            return false;
        }
        if flags & INODE_PROTECTED != 0 {
            return true;
        }
        if parent == current {
            return false;
        }
        child = current;
        current = parent;
    }
    false
}

/// Whether the configuration lets the service change `child` in `directory`, or, if `child`
/// is null, `directory` itself with everything in it.
#[inline(always)]
fn is_allowed(guard: &Guard, directory: InodeAddress, child: *const u8) -> bool {
    let mut key = MaybeUninit::<Allowed>::uninit();
    // SAFETY: this type is a key.
    let key = unsafe { kernel::clear(&mut key) };
    key.service = guard.service;
    key.policy = guard.policy;
    key.directory = directory;
    kernel::read_name(child, &mut key.name);
    // SAFETY: the value is not used.
    unsafe { ALLOWED_FILES.get(&*key) }.is_some()
}

/// What is known about a file or directory and the one that contains it. Each is only looked
/// up once, because PHP changes and deletes files all the time.
struct Place {
    /// `INODE_*` and `DIR_*`.
    flags: u32,
    directory: InodeAddress,
    directory_flags: u32,
    /// What contains the directory, or null.
    above: *const u8,
}

impl Place {
    #[inline(always)]
    fn of(dentry: *const u8) -> Self {
        let (inode, parent) = kernel::inode_and_parent(dentry);
        let mut place = Self {
            flags: inode_flags(inode),
            directory: 0,
            directory_flags: 0,
            above: core::ptr::null(),
        };
        if parent != dentry {
            let (directory, above) = kernel::inode_and_parent(parent);
            place.directory = directory;
            place.directory_flags = inode_flags(directory);
            if above != parent {
                place.above = above;
            }
        }
        place
    }

    /// Whether `dentry`, which this is about, is listed with one of these `NAME_*` flags.
    #[inline(always)]
    fn has_name(&self, dentry: *const u8, flags: u32) -> bool {
        self.directory_flags & DIR_HAS_NAMES != 0
            && protected_name(self.directory, dentry) & flags != 0
    }

    /// Whether this is a directory that belongs to Torju, or in one.
    #[inline(always)]
    fn is_locked(&self) -> bool {
        if (self.flags | self.directory_flags) & INODE_IS_LOCKED != 0 {
            return true;
        }
        let mut current = self.above;
        for _ in 0..MAX_DIRECTORY_DEPTH {
            if current.is_null() {
                return false;
            }
            let (inode, parent) = kernel::inode_and_parent(current);
            if inode_flags(inode) & INODE_IS_LOCKED != 0 {
                return true;
            }
            if parent == current {
                return false;
            }
            current = parent;
        }
        false
    }
}

/// Whether `dentry` is a directory that contains something protected, at any depth.
#[inline(always)]
fn leads_to_protected(dentry: *const u8) -> bool {
    let inode = kernel::dentry_inode(dentry).unwrap_or(0);
    inode_flags(inode) & DIR_LEADS_TO_PROTECTED != 0
}

#[inline(always)]
fn inode_flags(inode: InodeAddress) -> u32 {
    // A file that is about to be created has none yet.
    if inode == 0 {
        return 0;
    }
    // SAFETY: the value is copied.
    unsafe { PROTECTED_INODES.get(&inode) }
        .copied()
        .unwrap_or(0)
}

/// The `NAME_*` value of `dentry` in `directory`, or zero if it is not listed.
#[inline(always)]
fn protected_name(directory: InodeAddress, dentry: *const u8) -> u32 {
    let mut key = MaybeUninit::<FileName>::uninit();
    // SAFETY: this type is a key.
    let key = unsafe { kernel::clear(&mut key) };
    key.directory = directory;
    kernel::read_name(dentry, &mut key.name);
    // SAFETY: the value is copied.
    unsafe { PROTECTED_NAMES.get(&*key) }.copied().unwrap_or(0)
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
    let mut mark = mark_of(task);
    let starting = (mark.state & MARK_STARTING) >> MARK_STARTING_SHIFT;
    if starting != 0 {
        let default = mark.state & MARK_DEFAULT;
        let new = if starting > default {
            starting
        } else {
            default
        };
        mark.state = mark.state & MARK_FIRST | new;
        // Replaces an existing entry, which does not need room in the map.
        set_mark(task, &mark);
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
    let flags: u64 = ctx.arg(1);
    let mut mark = mark_of(kernel::current_task_address());
    // Any thread of the first process can become the one that is left after `exec`.
    const CLONE_THREAD: u64 = 0x10000;
    let is_thread = flags & CLONE_THREAD != 0;
    mark.state &= if is_thread {
        MARK_DEFAULT | MARK_FIRST
    } else {
        MARK_DEFAULT
    };
    if mark.state == 0 {
        // Kernels before 6.1.63 can fail to remove an entry. The thread that gets
        // the same address must not inherit it.
        let _ = SERVICE_TASKS.remove(&child);
        return 0;
    }
    if !set_mark(child, &mark) && mark.state & MARK_DEFAULT != 0 {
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
    let mut inherited = mark_of(parent);
    inherited.state &= MARK_DEFAULT;
    let current = mark_of(child);
    if inherited.state > current.state & MARK_DEFAULT {
        set_mark(child, &merged(current, inherited));
    }
    0
}

/// Adds to a mark. A thread that is guarded keeps its service, unless that is not known,
/// and its default only becomes stricter.
#[inline(always)]
fn merged(current: Mark, added: Mark) -> Mark {
    let is_guarded = current.state & MARK_DEFAULT != 0;
    let service = if is_guarded && current.service != UNKNOWN_SERVICE {
        current.service
    } else {
        added.service
    };
    let (old, new) = (current.state & MARK_DEFAULT, added.state & MARK_DEFAULT);
    let default = if new > old { new } else { old };
    Mark {
        service,
        state: (current.state | added.state) & !MARK_DEFAULT | default,
    }
}

/// Forgets a thread that ends, and so cannot execute or create anything any more.
///
/// `task_free` can be much later: an open io_uring keeps the thread that created
/// it in memory. Without this, a user could fill `SERVICE_TASKS`.
#[btf_tracepoint(function = "sched_process_exit")]
pub fn sched_process_exit(ctx: BtfTracePointContext) -> i32 {
    let task: TaskAddress = ctx.arg(0);
    // The others in the PID namespace can need the flag until the kernel has ended them.
    if mark_of(task).state & MARK_FIRST == 0 {
        let _ = SERVICE_TASKS.remove(&task);
    }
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
            (*scan).is_contained = is_contained(task as *const u8).into();
            (*scan).is_launching = is_launched(task as *const u8).into();
            (*scan).previous = mark_of(task);
            (*scan).outcome = add_mark(task, (*scan).wanted);
        }
    }
    ctx.arg(1)
}

/// Adds to the mark of another thread, which can be about to change it as well. Returns
/// one of `SCAN_*`.
#[inline(always)]
fn add_mark(task: TaskAddress, wanted: Mark) -> u32 {
    if wanted.state == 0 {
        return SCAN_UNCHANGED;
    }
    const ONLY_IF_MISSING: u64 = 1;
    if SERVICE_TASKS
        .insert(&task, &wanted, ONLY_IF_MISSING)
        .is_ok()
    {
        return SCAN_ADDED;
    }
    let current = mark_of(task);
    let mark = merged(current, wanted);
    if mark.service == current.service && mark.state == current.state {
        SCAN_UNCHANGED
    } else if set_mark(task, &mark) {
        SCAN_ADDED
    } else {
        SCAN_FAILED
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
