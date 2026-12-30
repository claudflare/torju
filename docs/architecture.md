# Architecture

```text
              userspace                    │               kernel
                                           │
 config.toml ─► rules ─► each service ─────┼─► UNITS, STATES, ALLOWED_* (hash maps)
 systemctl ────►─┘                         │
 built-in lists ─► programs ───────────────┼─► SERVICES, SERVICE_* (tries and hash maps)
                └► protected files ────────┼─► PROTECTED_* (hash maps)
 /proc ─► what runs already ───────────────┼─► SERVICE_TASKS (hash map of threads)
 kernel BTF ─► field offsets ──────────────┼─► read-only globals
                                           │        ▼
                                           │   bprm_check_security ─► allow / EACCES
                                           │   file_open, inode_*  ─► allow / EACCES
                                           │        │
 JSON lines ◄── event loop ◄───────────────┼── EVENTS (ring buffer)
```

| Crate | Role |
| --- | --- |
| `torju-ebpf` | The eBPF programs. They decide whether a program may run, or a file may change. |
| `torju` | The agent. Compiles the rules, loads the programs, prints events. |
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

Everything fails with `EACCES`, as with SELinux and AppArmor. Node.js throws `EPERM` as an
exception where no application expects one.

### Only guarded processes are restricted

For most programs that start, the hook looks at three things and returns: whether the thread has a
mark, whether systemd has just created the process, and whether the file has the name of a web
server or PHP. It builds the path only if that name fits, because this takes longer than
everything else.

Containers are not guarded. A process in a PID namespace other than that of the host is in a
container, unless systemd has made this namespace for a unit with `PrivatePIDs=yes`. So when systemd starts a
command in a new namespace, a flag is set on the mark of that first process. It goes away with the
process, and so does the namespace. No address of a namespace has to be stored.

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
  table. It is still used for threads whose creation fails, and for the first process of a
  namespace.

A mark holds the number of the service, and the default of this process: `basic` for a web server
or PHP and what it starts, `learn` for the rest of a named unit. The default can only become
stricter, and the service never changes. The mode in the configuration wins over the default.

The table has room for as many threads as the kernel allows, which `threads-max` and
`pid_max` limit. If it is full
anyway, because that limit was raised later, creating a thread fails, as it does
when any other limit on processes is reached. A service that starts then cannot be
followed. A web server is blocked, and what systemd starts is only reported.

### Recognise services by their unit

The kernel side reads the name of the unit from the control group of the process, when it becomes
guarded. It takes the outermost group that ends with `.service`, because a user can create groups
below `user@1000.service`. Asking the agent instead would be a race: after a restart, the
control group is a new one.

`UNITS` gives each name a number. The agent adds the named units first, and the kernel side adds
those in which it finds a web server. A number is never used twice while the agent runs.

**What systemd starts for a named unit always runs**, and is guarded from then on. This applies if the
process still runs the program of PID 1, or `systemd-executor` since version 255, and PID 1
is its parent. A service that runs systemd itself gains nothing, because its processes are marked already.

### Ask systemd, but rarely

The agent runs `systemctl show` for the real names of units, their commands and their control
groups. This needs no library, and as root it uses the private socket of systemd, which works before
the bus does. It asks when it reads the configuration, when the kernel side reports a unit for
the first time, and after a `daemon-reload`. For that, it watches the directories of the generators in
`/run/systemd`, which systemd replaces each time.

If systemd does not answer, the names are used as they are written, with a warning, and the agent
asks again.

### Services that are already running

They are found in `/proc`, by their program, their name or their control group, with their
descendants. The agent calls `getpgid` on each of their threads while a program is attached to
the `task_getpgid` hook, which receives the thread and marks it. The agent has no direct way to
learn the address of a thread in the kernel. If it marks a process that is just creating another
one, `sched_process_fork` passes the mark on. That program is removed again after the start.

A process can create another one before it is marked itself, so the agent repeats this until it
finds no more several times in a row. Before it is done with a process, it asks about all threads
again, because one that calls `execve` takes over the ID of the first one. Whoever creates new
ones all the time could keep the agent busy, so the number of repetitions is limited, and so is
the time for the threads of all processes together, to about five seconds. If a limit for threads
is reached, the log says that some may not be guarded.

Systemd may be about to start a command at that moment. Marking that process would check the
command, which must always run. So the agent leaves it to the kernel side, and looks again for up to a
second. This can take longer, for example with `Type=idle`, and a service can also leave a process
behind that looks the same. So after that second, the agent asks systemd whether the process is its own. Even that can be an
imitation: the main process of a service can replace itself with systemd. So the agent looks again
every second. It guards a process that is older than 90 seconds in any case, which is something that
the process cannot change. A unit that always has a new one is guarded after 90 seconds too.

### Recognise allowed programs by directory and name

An entry consists of the service, the number of its policy, the inode of the directory and the file name.
The kernel side takes the last two from the file itself. So `chroot`, a mount or a link cannot
make another program look like an allowed one, and an update that renames a new file into place
does not block anything.

The kernel side also checks at every start that root owns the file and the directories above
it, and that nobody else can write to them. A directory on which something is mounted does not count, because
it is hidden, except with FUSE: there, a user can choose what the filesystem says about owners.

The program in `ExecStart=` is an entry too. Asking the process for its program would not be safe:
`prctl(PR_SET_MM)` can change what `/proc/PID/exe` says.

**A change applies as a whole.** The agent adds the entries of all services under new policy numbers.
Then it switches each service with one update of `STATES`. If something fails, all keep
their old policy. The old entries are removed when no check can still use them.

### Check the real directories too

A path is relative to the root directory and mounts of the calling process, and
any user can change those in a user namespace. After `unshare -r chroot /tmp`,
the kernel calls `/tmp/x` just `/x`. So for `/tmp` and the other writable directories, the program also walks up from
the file through the directories that really contain it, and from each filesystem to the
directory it is mounted on. The strictest of the two results applies.

Files and directories are recognised by the address of their inode in the kernel. Device
and inode numbers would not work, because on overlayfs and btrfs those returned
by `stat` are not the ones used internally. The agent learns the address through
a second program, `file_fcntl`, attached only for that purpose. It then keeps the
file open, so that the kernel cannot reuse the address.

inotify tells the agent when a file, a directory or a link on the way changes, and it looks
everything up again. For a directory that does not exist yet, it watches the closest one above. If inotify does not work, it does this every two seconds instead. It
compares device and inode numbers, because all of them come from `stat`. The
inode number of an open file is not used again, so a new file at the same path has another
one, and only then does the agent open it. btrfs can give the device number of a deleted
subvolume to a new one, so the agent also checks that the file it holds open still has
the numbers from before. Opening every file each time would be simpler, but tools
such as Falco report whenever `/etc/shadow` is opened, even if only with `O_PATH`, which
cannot read it. The directories above a file are still opened each time. This way, none
of them can be swapped for a symbolic link during the check.

BPF inode storage would be a more natural fit, but recent kernels do not let a
program use it on inodes reached by walking up directories.

### Know tools and shells by name

In `basic`, download tools are blocked and shells are reported. The lists are in the code, and
matched by path in an LPM trie, and by inode, so that
another root directory does not hide them. The agent looks them up again when packages or
`update-alternatives` change what a name leads to. One file can have several roles: on systems based on BusyBox, `wget`
and `sh` are the same program. It then counts as a shell.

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

`allow-write` lets a service change some of these files, in the same way as `allow` for programs. It
never allows mounting. Nothing can lift the protection of `/etc/torju` and `/var/lib/torju`, where not even
deleting is possible: a service that runs as root could remove its own restrictions. Services
also cannot change the programs that they may start.

`authorized_keys` is protected by its name alone, in any directory. Home directories
can be anywhere, and that of `www-data` is often one that the site can write to.
Protecting `.ssh` instead would break sites that use SSH as a client, for example to
deploy with git, and would not stop an attacker from renaming a directory to `.ssh`.

`file_open` runs for every file that any program opens. It first checks whether the
file is new or opened for writing, then whether a service does it, and only then looks at
the names. If a
kernel refuses them, the agent reports this, also in `torju check`, and the limits on programs still apply. No
program can be protected from changes then, but allowing none would stop every enforced service.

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

### Fail closed in the kernel, keep going in the agent

If the place of a program cannot be determined, a guarded process may not start it, except in
`learn`. This covers paths and directory trees that are too long to check, and filesystems that
were unmounted while in use, whose files have no real path any more. A process that is not guarded is
never blocked, with one exception: a web server that cannot be followed, because the table of
threads is full.

**A mistake in the configuration never weakens the protection without a word.** A file with an error
is rejected as a whole, and the last valid one stays in use. A copy of it is in `/var/lib/torju`,
written once the kernel side uses it and running processes are guarded, because a disk can be slow. The agent compares new files with this copy: if
the section of an enforced service is gone and an unknown name is new, that is probably a typo,
and the file is rejected.

A program that cannot be allowed, or a protected file that cannot be looked up, is reported,
and everything else applies. If a program cannot be protected, for example because the table for that is
full, it is not allowed either: a service that runs as root could replace it.

Someone can still be writing the file when the agent reads it, and its first part can be valid. So the agent
asks for a read lease (`F_SETLEASE`), which the kernel only grants if nobody has the file open for writing.
If the filesystem has no leases, the file counts as complete after two seconds without a change. At the
start, the last valid copy is used until the file is complete.

### Events

What is only reported is reported once for each service and program, or a busy site would fill the log.
The kernel side remembers this in `SEEN`, and only if the event could be sent.

A separate thread writes the output, so that a stalled log reader cannot block
the agent. The agent handles events and asks systemd in the same thread. If more than about 900 events arrive
during such a question, the others are lost, counted and logged. One of them can have said that a process
could not be guarded, so the agent then looks at all running processes again, at most every 10 seconds. If
that search fails, it is repeated. Anyone can cause events, so
there is also a limit for each rule and user, and the
agent logs how many it has left out.
