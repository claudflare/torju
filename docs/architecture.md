# Architecture

```text
              userspace                    │               kernel
                                           │
 config.toml ─► policy ─► rule table ──────┼─► RULES (LPM trie)
                                           │        │
 kernel BTF ─► field offsets ──────────────┼─► read-only globals
                                           │        ▼
                                           │   bprm_check_security ─► allow / EPERM
                                           │        │
 JSON lines ◄── event loop ◄───────────────┼── EVENTS (ring buffer)
```

| Crate | Role |
| --- | --- |
| `linedr-ebpf` | The eBPF program. Decides whether a program may run. |
| `linedr` | The agent. Compiles the policy, loads the program, prints events. |
| `linedr-common` | Data layouts shared by the two. |

The kernel side decides alone. If the agent is slow or its output is stuck,
events may be lost, and this is reported, but blocking continues. If the agent
exits, the kernel detaches the program and blocking ends.

## Design decisions

### Deny in an LSM hook

`bprm_check_security` runs before the new program starts, and its return value
is the kernel's answer. Tracing the `execve` system call instead would allow
only killing the process after the fact, and would read a path from user memory
that another thread can change after the check.

The hook also runs for each interpreter in a `#!` chain, so scripts are covered
when they are executed directly.

### Match with a longest-prefix trie

Rules are stored in an LPM trie whose keys are paths. A lookup takes one map
access whatever the number of rules, and "the longest path wins" gives simple
semantics for exceptions. Directory rules end with `/`. Program rules include
the terminating NUL byte, which makes them exact matches.

### One path buffer per thread

A path does not fit on the 512-byte BPF stack. The usual answer is a per-CPU
buffer, but LSM programs can be preempted and have no recursion protection.
Another execution on the same CPU could then replace the path after it was
resolved and before it was checked, which would be a way around the block.
LinEDR uses a hash map keyed by thread instead.

### Field offsets from BTF

Rust cannot emit CO-RE relocations yet, so structure offsets would normally be
fixed at build time and only be right for one kernel. The agent instead finds
them in the running kernel's BTF and stores them in read-only globals. The
verifier treats these as constants, so it still checks the type of every
access.

### Trusted callers are marked by inode

`runc` protects itself from CVE-2019-5736 by running a copy of itself from a
memfd, which the `memfd` protection would block. The exemption applies when the
caller is root in the initial user namespace *and* runs a trusted executable:

- A path could be spoofed from a mount namespace, or with `chroot`.
- Device and inode numbers from `stat` do not match the kernel's on overlayfs
  and btrfs.

So the agent marks the inode itself, through a BPF inode storage map. It checks
every two seconds whether a package upgrade has replaced the file.

### Fail closed

If the path cannot be resolved or no buffer is available, the `unresolvable-path`
protection applies, which blocks by default. Otherwise, an attacker could avoid
the check by using a path longer than the buffer.
