//! LinEDR kernel side: decides whether a program may be executed.
#![no_std]
#![no_main]

mod kernel;

use aya_ebpf::{
    Global,
    btf_maps::InodeStorage,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{btf_map, lsm, map},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::LsmContext,
};
use linedr_common::{
    ACTION_ALERT, ACTION_ALLOW, ACTION_BLOCK, COMM_LEN, ExecEvent, FLAG_EXEMPT_TRUSTED_CALLERS,
    PATH_CAPACITY, RULE_PATH_LEN, RULE_UNRESOLVABLE_PATH, RuleValue,
};

const EPERM: i32 = 1;

/// A path laid out so that its first bytes are also a ready-made trie key.
#[repr(C)]
struct Scratch {
    prefix_len: u32,
    path: [u8; PATH_CAPACITY],
}

/// Path rules. The longest matching prefix wins.
#[map]
static RULES: LpmTrie<[u8; RULE_PATH_LEN], RuleValue> = LpmTrie::with_max_entries(1024, 0);

/// Marks executables whose processes are exempt from
/// `FLAG_EXEMPT_TRUSTED_CALLERS` rules.
///
/// The mark is attached to the inode. A path could be spoofed from a mount
/// namespace, and device numbers seen by userspace differ from the kernel's on
/// overlayfs and btrfs.
#[btf_map]
static TRUSTED_CALLERS: InodeStorage<u32> = InodeStorage::new();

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

    // SAFETY: `scratch` is a live map value that only this thread uses.
    let resolved = unsafe { kernel::program_path(ctx.arg(0), &raw mut (*scratch).path) };
    let Some(path_len) = resolved else {
        let rule = unresolvable();
        report(&rule, None);
        return rule;
    };

    // SAFETY: as above. `Scratch` starts with the same layout as the key.
    let rule = unsafe {
        (*scratch).prefix_len = (RULE_PATH_LEN * 8) as u32;
        RULES.get(&*scratch.cast::<Key<[u8; RULE_PATH_LEN]>>())
    };
    let Some(&rule) = rule else {
        return allow();
    };
    if rule.action == ACTION_ALLOW {
        return rule;
    }
    if rule.flags & FLAG_EXEMPT_TRUSTED_CALLERS != 0 && caller_is_trusted() {
        return allow();
    }

    report(&rule, Some((scratch, path_len)));
    rule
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
        Some(inode) => !TRUSTED_CALLERS.get_ptr_mut(inode).is_null(),
        None => false,
    }
}

#[inline(always)]
fn report(rule: &RuleValue, path: Option<(*mut Scratch, u32)>) {
    if rule.action != ACTION_BLOCK && rule.action != ACTION_ALERT {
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
fn allow() -> RuleValue {
    RuleValue {
        rule_id: 0,
        action: ACTION_ALLOW,
        flags: 0,
    }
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
