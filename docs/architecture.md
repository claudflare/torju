# Architecture

```text
              userspace                    │               kernel
                                           │
 config.toml ─► policy ─► rule table ──────┼─► RULES (LPM trie)
                 ├► open files ────────────┼─► MARKED (hash map)
                 ├► services ──────────────┼─► SERVICE_* (tries and hash maps)
                 └► protected files ───────┼─► PROTECTED_* (hash maps)
 kernel BTF ─► field offsets ──────────────┼─► read-only globals
                                           │        ▼
                                           │   bprm_check_security ─► allow / EPERM
                                           │   mmap_file           ─► allow / EPERM
                                           │   file_open, inode_*  ─► allow / EPERM
                                           │        │
 JSON lines ◄── event loop ◄───────────────┼── EVENTS (ring buffer)
```

| Crate | Role |
| --- | --- |
| `torju-ebpf` | The eBPF programs. They decide whether a program may run, or a file may change. |
| `torju` | The agent. Compiles the policy, loads the program, prints events. |
| `torju-common` | Data layouts shared by the two. |

The kernel side decides alone. If the agent is slow or its output is stuck,
events may be lost, and this is reported, but blocking continues. If the agent
exits, the kernel detaches the programs and blocking ends.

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

### Check the real directories too

A path is relative to the root directory and mounts of the calling process, and
any user can change those in a user namespace. After `unshare -r chroot /tmp`,
the kernel calls `/tmp/x` just `/x`. So the program also walks up from the file
through the directories that really contain it, and from each filesystem to the
directory it is mounted on, until it finds one that has a rule. The strictest of
the two results applies: a misleading path cannot benefit from an allow rule,
and avoids a block rule only in the cases listed as
[known gaps](threat-model.md#known-gaps). The path is still needed for
containers, whose `/tmp` is a different directory.

Files and directories are recognised by the address of their inode in the kernel. Device
and inode numbers would not work, because on overlayfs and btrfs those returned
by `stat` are not the ones used internally. The agent learns the address through
a second program, `file_fcntl`, attached only for that purpose. It then keeps the
file open, so that the kernel cannot reuse the address. Every two seconds, it
checks whether the path of the rule leads to another file, and updates the trie if a
link on the way has changed.

This check compares device and inode numbers, because all of them come from `stat`. The
inode number of an open file is not used again, so a new file at the same path has another
one, and only then does the agent open it. btrfs can give the device number of a deleted
subvolume to a new one, so the agent also checks that the file it holds open still has
the numbers from before. Opening every file each time would be simpler, but tools
such as Falco report whenever `/etc/shadow` is opened, even if only with `O_PATH`, which
cannot read it. The directories above a file are still opened each time. This way, none
of them can be swapped for a symbolic link during the check.

BPF inode storage would be a more natural fit, but recent kernels do not let a
program use it on inodes reached by walking up directories.

### Check what the dynamic loader maps

With `/lib64/ld-linux-x86-64.so.2 /tmp/x`, the kernel starts the loader, which is allowed.
The loader then maps `/tmp/x` itself. So `mmap_file` applies the same rules to every file
that such a process maps as executable code. Both hooks share one function, so that the
rules about places work in the same way. The kernel cannot tell a program from its libraries here, so the
rules apply to both. If a service started the loader, the rules for what services start
apply too. Otherwise, a service that may start the loader could start everything with it.

This only concerns processes whose executable is a loader. After a normal start, it is the
program, even though the kernel also maps the loader. Checking every process would break
software that unpacks its libraries to `/tmp`.

The loader is recognised by the name of its file, such as `ld-linux*` or `ld-musl-*`. That
name does not depend on symbolic links, mounts or the root directory, so this also works in
containers, without a list of loaders to keep up to date. Whoever can copy or rename a
loader, or create a hard link to it, can avoid this, but only where they could run their
program directly.

Some things differ from a normal start:

- `world-writable-dirs` does not apply to root outside of services. When dracut builds an
  initramfs, it runs `ldd` on each program in a directory below `/var/tmp`. If that fails,
  dracut takes the program for a static one, leaves out its libraries and reports success.
  The machine could then not boot after an update of the kernel. Rules of your own, `memfd`
  and `unresolvable-path` still apply to root.
- A service that is started through the loader is not followed, because services are
  recognised when the kernel starts them.
- The exemption for `trusted-runtimes` does not apply, because the process that maps the
  file is the loader and no longer the runtime.
- An application that starts its own program again is reported, because its executable is
  the loader.
- `comm` in the event is the name of the thread that maps the file. At first this is the
  name that the loader was started by, which can be that of a link, and a program can
  change it.

`mmap_file` also runs for memory without a file. The verifier of some kernels wrongly
assumes that there is always one, and can remove a check for null. The program therefore
also tries to read from the file. If a kernel refuses the program, the agent logs that
programs started through the dynamic loader are not checked, and the other protections still
work.

The hook also applies to processes that were started through a loader before the agent. They
can fail when they load the next library from a blocked directory.

A file can also be mapped without the right to execute it, and become executable later
through `mprotect`, which this hook does not see. This is still a
[known gap](threat-model.md#known-gaps). When it relocates a program, glibc's loader only
does this for segments that were executable from the start, but musl's does it for a whole
file that has text relocations. A program that already runs can do it with any file.
It can also change which file counts as its executable, with `prctl`. The kernel requires a
capability for this, but one in a user namespace is enough.

### Follow what a service starts

Looking at the parents of a process does not tell whether a web server started
it: when a parent exits, its children are adopted by init, and attackers detach
their processes in this way. Torju keeps a table of marked threads instead:

- `bprm_check_security` notes that a thread is starting a service, and
  `bprm_committed_creds` marks it once this has succeeded. A service can be a
  script: its interpreter is part of the start, and so is not restricted.
- `task_alloc` copies the mark to each thread and process that a marked thread
  creates. Nothing a process does removes its own mark.
- `sched_process_exit` removes the mark. `task_free` would be too late: an open
  io_uring keeps threads in memory after they end, so any user could fill the
  table. It is still used for threads whose creation fails.

Each mark has a class. Web servers and PHP are in the stricter one. For
applications on Node.js or Java, `service-apps` limits what the rules can do, by
default to reporting. A thread can only move to a stricter class: a web server
started by an application is restricted like any other, and an application started
by PHP stays restricted like PHP. An application may start its own program again
without a report, because Node.js does this to use several processors.

The table has room for as many threads as the kernel allows, which `threads-max` and
`pid_max` limit. If it is full
anyway, because that limit was raised later, creating a thread fails, as it does
when any other limit on processes is reached. A service that starts then cannot be
followed. `unresolvable-path` decides whether it is blocked, and it is always reported.

Services that are already running when the agent starts are found in `/proc`, by
their program or their name, with their descendants. The agent calls `getpgid` on
each of their threads while a program is attached to the `task_getpgid` hook,
which receives the thread and marks it. The agent has no direct way to learn the
address of a thread in the kernel. A process can create another one before it is marked
itself, so the agent repeats this until it finds no more. If it marks a process that is
just creating another one, `sched_process_fork` passes the mark on. That program is
removed again after the start.

The tools and shells are matched by path, and by inode like the rules, so that
another root directory does not hide them. The agent looks the lists up again
every two seconds, because packages and `update-alternatives` change what a name
leads to. One file can have several roles: on systems based on BusyBox, `wget`
and `sh` are the same program. Your own rules come first, then shells, then
tools, so that a rule for a tool never blocks every shell.

The kernel's tables are limited, and others can create directories that an entry with
`/*/` matches. If everything does not fit, each entry gets an equal share, and what an
entry does not need goes to the others.

### Protect files by directory and name

`service-files` stops services from changing the files that would let an attacker
come back. `file_open` refuses to open them for writing. Creating, renaming and
linking have their own hooks, because a file can also be prepared elsewhere and
moved into place.

Such a file cannot be recognised by its inode, as programs are. `passwd` replaces
`/etc/passwd` with a new file each time, and `/etc/ld.so.preload` does not exist until
an attacker creates it. So `PROTECTED_NAMES` holds the inode of the directory and the
name in it. The program walks up from the file, and compares each directory that it
passes. This also covers everything below a protected directory, and an attempt to
replace the directory itself. The directories above it are marked too: a service
cannot move or remove them, or it could put a copy with other content in their
place. The same goes for symbolic links on the way to the file. The walk does not
depend on paths, so a bind mount or another root directory does not hide a file.

A service could also mount a filesystem that already contains such a file. With
`fusermount3`, this needs no privileges. So `sb_mount` and `move_mount` refuse every
mount by a service in the mount namespace of the host. A new namespace starts with
copies of all mounts, and can share with the host what is mounted on them, which is the
default with systemd. The kernel links these copies in a list. If one of them belongs to
the host, the mount is refused too.

If the agent cannot look up a path, it keeps what it found before. A service that
owns a directory on the way can cause such errors, and must not gain from them.

`authorized_keys` is protected by its name alone, in any directory. Home directories
can be anywhere, and that of `www-data` is often one that the site can write to.
Protecting `.ssh` instead would break sites that use SSH as a client, for example to
deploy with git, and would not stop an attacker from renaming a directory to `.ssh`.

`file_open` runs for every file that any program opens. It first checks whether the
file is new or opened for writing, then whether a service does it, and only then looks at
the names. With `service-files = "off"`, these programs are not loaded at all. If a
kernel refuses them, the agent reports this and the other protections still work.

Most of these hooks do not receive a path. The program sends the names it finds up
to the root of the filesystem, and the agent looks up where that is mounted.

The kernel needs a moment to verify these programs. The agent loads them last, when
program execution is already restricted, also for services that were running before.

### One path buffer per thread

A path does not fit on the 512-byte BPF stack. The usual answer is a per-CPU
buffer, but LSM programs can be preempted and have no recursion protection.
Another execution on the same CPU could then replace the path after it was
resolved and before it was checked, which would be a way around the block.
Torju uses a hash map keyed by thread instead.

### Field offsets from BTF

Rust cannot emit CO-RE relocations yet, so structure offsets would normally be
fixed at build time and only be right for one kernel. The agent instead finds
them in the running kernel's BTF and stores them in read-only globals. The
verifier treats these as constants, so it still checks the type of every
access.

The arguments of a hook can change too. Linux 7.4 passes one more to those that create a
file, and it comes first. The verifier does not accept a position that is only known at
run time, so these programs exist twice, and the agent loads the one that fits the number
of arguments in the BTF.

### Trusted container runtimes

`runc` protects itself from CVE-2019-5736 by running a copy of itself, from a
memfd or, in recent versions, from a filesystem that is not mounted anywhere.
The `memfd` and `unresolvable-path` protections would block these. The exemption applies when the caller is root in the initial user namespace *and*
runs a trusted executable, recognised by its inode address as above.
Root is required because any user can start a trusted executable and influence
it, for example with `LD_PRELOAD`.

### Fail closed in the kernel, keep going in the agent

If the location of a program cannot be determined, the `unresolvable-path`
protection applies, which blocks by default. This covers paths and directory
trees that are too long to check, and filesystems that were unmounted while in
use, whose files have no real path any more.

Paths and directory trees that are too long are blocked whatever the setting is. Anyone
can create them, and they would hide a program from the other rules. The setting still
matters for unmounted filesystems, which some container runtimes need, and if the table
of path buffers is full. Without a path, the rules that are known by inode still apply.

The agent does the opposite: a rule it cannot use is reported and skipped, and
the others still apply. What a path refers to can change at any time, so
otherwise replacing one directory could disable all protection at the next start.
A separate thread writes the output, so that a stalled log reader cannot block
the agent. Anyone can cause events, so there is a limit for each rule and user, and the
agent logs how many it has left out.
