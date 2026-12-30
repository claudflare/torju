# Spec: Torju guards exposed services

Status: 0.4 is implemented, 0.5 is not. Based on version 0.3.1.
Delivered as 0.4 and 0.5, see [Releases](#releases). [Step 0](#step-0-what-was-confirmed) has
confirmed the design in prototypes.

## Goal

Torju stops what an attacker does *after* breaking into a service that is reachable over
the network. The [demo](docs/demo/demo.gif) is the promise: someone gets in through a PHP
page, and cannot download their bot or run it.

Torju is no longer an EDR for the whole machine. It guards exposed services, with everything
they start, and leaves the rest of the system alone.

Two properties matter as much as the protection:

- **Simple.** Installing it protects web servers and PHP. Going further takes a few
  commands, not a rule language.
- **Never breaks the host.** What is not a guarded service is never blocked.

And two rules hold everywhere:

- **A configuration error must never silently weaken protection.**
- **Once a process is guarded, starting another program never removes or weakens its
  restrictions.** Exemptions only decide whether guarding starts.

### Why the scope changes

| Problem today | What removes it |
| --- | --- |
| Blocking `/tmp` and memory for every process breaks installers, builds, `ldd`, `dracut`, JIT compilers and container runtimes | Only guarded services are restricted |
| Each closed bypass reveals another: the loader, musl, copies of tools, unusual directories | An enforced service can only start what is on its allowlist |
| Lists of programs and paths never fit every system | Services are found by their ports, or named by the admin. The remaining lists are short and not in the configuration |
| Too many systems to test | A fixed list of supported systems |

## Decisions

| Question | Decision |
| --- | --- |
| What is guarded | Web servers and PHP, found by name; every unit that the admin names; from 0.5, every unit that listens on TCP or UDP, loopback included |
| `off` by default | `sshd`, and container runtimes: dockerd, docker-proxy, containerd, CRI-O and Podman |
| Other processes | Not restricted. The host-wide protections are removed |
| Where it runs | Single servers with systemd. Containers are out of scope |
| Identity of a service | Its systemd unit |
| What a service may start | After `enforce`: its own program and its allowlist, nothing else |
| After installation | Web servers and PHP: the obvious is blocked at once. All others: only reported |
| Who enforces | The admin, for each service, at any time |
| Helpers of helpers | The same allowlist applies to everything a service starts |
| What systemd starts for a unit | Always allowed to start. What it starts itself is checked |
| How an allowed program is recognised | By its real directory and its exact name. Who can change it is checked at every start |
| Programs that others than root can change | Can never be allowed |
| Beyond starting programs | Changes to persistence files |
| Node.js and Java | No longer known by name. Name their unit instead |
| Old configuration | Clean break, without conversion |
| `dynamic-loader` branch | Not merged, but kept |
| Systems | Debian 12 and 13, Ubuntu 22.04 and 24.04, RHEL, AlmaLinux and Rocky 9 and 10, on x86-64 |
| Kernels | Those of these systems, and newer ones: 5.14, 5.15 (a current one, pinned), 6.1, 6.8, 6.12, 6.18 and 7.4 are tested for each pull request, and the latest stable one each week |

### Kept from today

- Following everything a service starts, even if it detaches.
- Blocking download tools, and reporting or blocking shells.
- Protecting SSH keys, cron, systemd units and accounts, including the mount checks.
- The checks against `chroot` and mount tricks: a hacked PHP process can use those too.
- The demo.

### Not included

- **Containers.** `torju status` says so if it sees one that listens, so that nobody
  believes it is guarded. A Docker API that is reachable over the network is not guarded either.
- **Attackers who did not come through a guarded service**, such as a local user or a
  stolen SSH key.
- **Code inside the exploited process**, such as a PHP web shell that reads the database.
  Torju limits what it can start and change, not what it computes or reads.
- **Reading secrets**, such as `/etc/shadow` or SSH keys. This mainly concerns services that run
  as root.
- **What users run in their sessions**, such as editors and `npm`, even if it listens on a port.
- Kernel exploits, Kubernetes, and a central console.

### Later, without blocking the way

These are ideas, not promises for a release. The design must not make them harder:

- [Outbound connections](docs/ideas/outbound-connections.md): learn where a service connects,
  then restrict it.
- **Loading native code** from files the service could write. The `mmap_file` hook on the
  `dynamic-loader` branch is the starting point, with [its spec](docs/ideas/dynamic-loader.md).
- Sending events to other systems. Until then, they are JSON lines in the journal.

The first two would each be one more kind of thing that is learned and allowed for a service, with
the same modes and commands.

## Behaviour

### Modes

| Mode | Used for | Effect |
| --- | --- | --- |
| `learn` | Default for units found by their port | Nothing is blocked, with [one exception](#what-learn-can-refuse). Reports what `enforce` would block |
| `basic` | Default for web servers and PHP | Blocks the obvious, reports the rest |
| `enforce` | Chosen by the admin | Blocks everything that is not allowed |
| `off` | Chosen by the admin; default for `sshd` and container runtimes | Not guarded |

| Action of the service, or of anything it started | Rule | `learn` | `basic` | `enforce` |
| --- | --- | --- | --- | --- |
| Start a program in `/tmp`, `/var/tmp` or `/dev/shm` | `world-writable-dirs` | report | **block** | **block** |
| Start a program in memory | `memfd` | report | **block** | **block** |
| Start a program whose place is unknown | `unresolvable-path` | report | **block** | **block** |
| Start a download or network tool, or the dynamic loader | `service-tools` | report | **block** | **block** |
| Start a shell or interpreter | `service-shells` | report | report | **block** |
| Start any other program | `not-allowed` | report | report | **block** |
| Start its own program again | | allow | allow | allow |
| Change a persistence file, or mount a filesystem | `service-files` | report | **block** | **block** |

- A mode in the configuration applies to the whole unit. **"No mode configured" is a state of its
  own.** Then the default of each process applies: `basic` for a web server or PHP and what it starts,
  `learn` for the other processes of the same unit.
- The allowlist applies in every mode: what is allowed is neither blocked nor reported. A
  site that needs `curl` allows it, and stays in `basic`.
- **Its own program** is the one in `ExecStart=`, as systemd reports it. nginx starts it for an
  upgrade, PHP-FPM for a reload, and Node.js to use several processors. It must meet the same conditions as
  an allowed program. It is never a shell, a download tool or the interpreter of a script:
  `ExecStart=/bin/sh -c ...` must not let a service start shells. Those have to be allowed.
- **An interpreter that `ExecStart=` names directly is the own program**, unless it is a shell: `node server.js` or
  `python3 app.py`. systemd reports it as the program, and Node.js needs it to start its own processes. So such a
  service can start its interpreter with any script or code, also in `enforce`. That of a script, which its first line
  names, is not the own program and has to be allowed.
- **Torju does not look through wrappers.** With `apachectl`, `env`, `npm` or `sh -c` in `ExecStart=`, the real
  program, such as `apache2` or `node`, is not the own program. It must be allowed like any other, and so must
  what the wrapper starts on the way.
- With several `ExecStart=` lines, which only `Type=oneshot` can have, the program of each line counts. Those of
  `ExecStartPre=`, `ExecReload=` and the other settings do not.
- For a script that is executed directly, both the script and its interpreter must be allowed.
- Allowing `sh` does not allow what `sh` starts.
- **Reports are sent once** for each service and program, so that a busy site does not fill the
  log. Blocks are always reported.
- Every block is explained, with the exact command that allows it where one exists. There is none for
  programs in memory and for mounts: only `learn` or `off` lift those, and the message says so. There is none either
  if the path is too long for the event (more than 32 names, or 768 bytes, sometimes up to 1000): only its end is known then, and
  advice with that would be wrong.
- <a id="what-learn-can-refuse"></a>**In every mode, also in `learn`, a guarded service cannot create a thread or process that Torju cannot follow**, for
  example without memory for its mark. This fails with `EAGAIN`, as with any other limit on processes. Otherwise, the new
  one would not be guarded.
- **Everything that is blocked fails with `EACCES`** ("Permission denied"): programs, changes to files, and mounts.
  Until 0.3.1 it was `EPERM` ("Operation not permitted"). Node.js throws that as an exception where no application
  expects one, when it starts a program, but reports `EACCES` as a normal error. SELinux and AppArmor use `EACCES`
  too.

### What is guarded, and from when

1. **A program from the built-in list of web servers and PHP starts.** This guards that process and
   everything it starts, in user sessions too. It does not guard the rest of its unit: package
   updates and certbot run `nginx -t` or `apache2ctl configtest`, and must go on working.
2. **A unit that the configuration names starts.** All of it is guarded from the beginning, whether it
   listens on a port or not. If it runs already when it is named, all its processes are.
3. **From 0.5: a process listens on a TCP port, or binds a UDP socket to a port other than 0.** The
   rest of its unit is guarded as well.
4. **From 0.5: a process accepts a connection on a TCP socket.** This covers sockets that it got from
   systemd or another process.

A guarded process stays guarded for as long as it runs, with everything it starts.

- **What systemd starts for a named unit is always allowed to start**: `ExecStartPre=`, `ExecStart=`,
  `ExecReload=`, `systemd-executor` and so on. What those programs start is checked. The exemption only
  applies to processes that are not guarded yet and that the PID 1 of the host launched, itself or
  through `systemd-executor`. It ends once the command of the unit has started.
- **While Torju itself starts, that exemption lasts 90 seconds at most.** The agent then finds processes that were
  running before it. One that systemd is still starting looks the same as a main process that has replaced itself with
  systemd, so the agent leaves both alone at first and asks systemd. It guards a process that is older than 90 seconds in
  any case, and so it does all of a unit that has seemed to be starting for that long.
  - **What an attacker gains:** if they control the main process of a named service before Torju starts, or before the
    service is named, they can stay unguarded for up to 90 seconds, or a little longer if systemd does not answer.
    Without a limit, they could stay so forever. A service that starts while Torju runs has no such gap.
  - **What happens to a real start that is slower,** for example because PAM waits for another machine: its next command
    is checked like any other. The own program and everything in `allow` still start. In `enforce`, another command, such
    as a shell in `ExecStartPre=`, is blocked, and that start of the unit fails. `basic` only blocks it if it is a
    download tool or in `/tmp`, for example. The log names the program and says that the slow start is the
    reason. Starting the unit again works after a few seconds, because the kernel then sees the start from the
    beginning. Before that, the agent still takes the unit for one that has been starting for too long. 90 seconds
    is also how long systemd waits by default (`DefaultTimeoutStartSec=`), so only units with a longer limit, or
    without one like `Type=oneshot`, can get there.
- `sshd` and container runtimes are recognised by their program. If a guarded process starts one, it stays
  guarded, with everything below it: a hacked PHP gains nothing from an `sshd` of its own.
- **A web server in an unusual directory is not recognised when it starts**, because its path is not in the built-in
  list. When Torju starts, it also goes by the name of the process: the path of one with another root directory cannot be
  compared. It does the same when it looks for running processes later, for example after events were lost. So a web
  server in an unusual directory can be guarded from then on, until it is restarted itself, and so can any other program
  that has the name of a web server. Naming the unit guards it in both cases.
- PID 1 and processes in a container are never guarded, also if systemd runs in the container. A unit with
  `PrivatePIDs=yes` is not a container, see [Containers](#tell-containers-from-units).
- For 3 and 4: listeners in a user session or below `user@.service` are not guarded, only counted in
  `torju status`. What runs before the service listens is not restricted, unless the unit is named.
- An attempt to listen counts even if it fails, because the kernel asks before it tries. This leaves no
  gap, and by default only leads to `learn`. `torju status` shows the ports that are really open.
- "This process is guarded" and "this unit was found by its port" are separate. A web server is guarded
  before it listens, and the rest of its unit still has to be found once it does.
- A web server without a unit, started in a terminal, is `basic`. `torju status` shows it by the path of
  its program. It cannot be enforced.

### Which programs can be allowed

A program can be allowed if root owns it and all directories above it, and nobody else can
write to any of them. Otherwise an attacker could replace it, and `torju allow` refuses
and explains the fix:

```console
$ sudo torju allow myapp /srv/app/node_modules/.bin/esbuild
torju: not allowed: user "app" can change /srv/app/node_modules
       An attacker could replace this program. Make root own it:
       chown -R root: /srv/app/node_modules
```

- **A directory that something is mounted on is not checked itself**, neither owner nor mode: what is mounted there
  hides it. The root of the mounted filesystem and the directories above the mount point are checked as usual.
- **FUSE is the exception** (the filesystem types `fuse` and `fuseblk`): there, the mount point is checked too. A user can
  mount FUSE on a directory of their own, and the filesystem can claim that all its files belong to root. `torju allow`
  refuses with the same reason as the kernel.
- **The kernel checks this at every start**, also for the own program and after an update. A replacement is
  only allowed if it is safe too. A program that stops meeting the condition is refused at once, and
  allowed again once that is fixed. `torju check` and `torju status` say why.
- A program is recognised by its real directory and its exact file name. An update that renames a new
  file into place therefore never blocks it. A path alone would not be enough: after `chroot`, any program can
  be `/usr/bin/sh`.
- `torju allow` refuses a file name of 63 bytes or more, which could not be matched exactly, and says why.
- Guarded services cannot change, truncate or replace allowed programs, or change their owner or mode, even
  as root. They can delete them, but not put something else in their place.
- **A program that Torju cannot protect in this way is not allowed**, for example if there are too many directories
  above all allowed programs. The log and `torju check` say why. The exception is a kernel that
  [refuses the programs for files](#persistence-files).
- **If there is not enough room, what is in use comes first.** While a policy changes, the programs and `allow-write` of
  the old and the new one are looked up together. A program that both allow keeps its protection and can always start.
  What both let a service change is not left out either, but [one check can refuse it](#persistence-files).

### Persistence files

- Today's `files` list, unchanged, built in, plus `/var/lib/torju`.
- `allow-write` lets a service change some of them. **It never allows mounting.**
- **Removing something from `allow-write` does not affect files that the service has open.** It must be restarted.
- **While a policy is changed, one check can use the old rules with the new mode**, and refuse a write that both
  the old and the new policy allow. It never allows what both refuse.
- **If the kernel refuses the eBPF programs for files, Torju runs without the protection of files and against mounts.**
  Allowed programs can then be replaced too, but still start: refusing all of them would stop every enforced service.
  The log, `torju check` and `torju status` say so.
- In `/etc/torju` and `/var/lib/torju`, guarded services cannot delete or truncate anything either. Without
  this, an enforced service that runs as root could lift its own restrictions.

## Interface

### Commands

`torju run` remains for the systemd service. `status`, `enforce` and `allow` come with 0.5.

```console
$ sudo torju status
SERVICE       PORTS     MODE     OBSERVED   WOULD BLOCK   BLOCKED
nginx         80, 443   basic    9 days     nothing       nothing
php8.4-fpm    (php)     basic    9 days     2 programs    1 program
myapp         3000      learn    2 days     nothing       nothing
ssh           22        off

1 container listens on a port. Torju does not guard containers.

$ sudo torju status php8.4-fpm
Mode basic, observed for 9 days. Last new program: 8 days ago.

Would be blocked by enforce:
  /usr/bin/sh             214 times
  /usr/sbin/sendmail      214 times
Blocked:
  /usr/bin/wget             1 time, 2 hours ago
  If this is legitimate: sudo torju allow php8.4-fpm /usr/bin/wget

$ sudo torju enforce php8.4-fpm
Seen in the last 9 days:
  /usr/bin/sh             214 times
  /usr/sbin/sendmail      214 times
Not proposed, because attackers use it:
  /usr/bin/wget             1 time
Warning: Torju has not seen this service start. Something it needs for that may be missing.
Allow the first 2 and block everything else? [y/N]
```

| Command | Effect |
| --- | --- |
| `torju status [SERVICE]` | Warnings first, then what is guarded, what was seen, and what to do about it |
| `torju enforce SERVICE` | Shows what was seen, asks, and enforces. `--yes` for scripts, `--undo` to go back |
| `torju allow SERVICE PATH` | Allows a program. `--write` allows a persistence file |
| `torju check [FILE]` | Checks the configuration, or a file before it is installed. Fails on errors, not on warnings. Stays for good |

- Changes apply at once, without a restart. A command only succeeds once the kernel uses
  the change.
- `.service` can be left out of names. Aliases work, and messages show the real name.
- Nobody should need the documentation to fix a false positive.
- `enforce` allows exactly the list that it showed, even if more was seen since. It never proposes download
  tools, or programs that cannot be allowed.
- `enforce` warns if the service was observed for under 7 days, or if no start or no reload was seen. It
  requires none of them.
- `enforce --yes` prints the list, and refuses if it is incomplete.
- For a unit that was never observed, `enforce` offers to put it in `learn` first.
- `enforce --undo` writes the default mode, and keeps the allowlist.
- `allow` for a service that is not in the file also writes its current mode, because `mode` is
  required. It says that the unit is now guarded from its start.
- `enforce` refuses `sshd`, container runtimes and `user@.service`.
- `enforce` and `allow` refuse to edit a file that is rejected, and name the error.
- `systemctl stop torju` still lifts every restriction immediately.

In 0.4, without these commands, the documented way is `mode = "basic"`, then a restart and a reload of the
service, then reading the reports, then `mode = "enforce"`. The restart matters: PHP-FPM on Debian runs
`php-fpm-socket-helper` after each start, which starts `sed` and `update-alternatives`.

### Configuration

The commands write `/etc/torju/config.toml`. It can also be edited by hand or deployed with
Ansible, and the agent notices changes. After installation, it only contains a comment, which means the
defaults.

```toml
[service."php8.4-fpm"]
mode = "enforce"
allow = ["/usr/bin/sh", "/usr/sbin/sendmail"]

[service.control-panel]
mode = "learn"
allow-write = ["/etc/cron.d/"]
```

These three keys are all there is: `mode`, which is required, `allow` and `allow-write`. The lists of
tools, shells, web servers and files are in the code. A new option needs a strong case: a better
default is preferred.

The file is the only source of truth. What happens if something is wrong with it:

| Case | What Torju does |
| --- | --- |
| Unknown key, missing or invalid `mode`, invalid path, a name longer than units can have, a section for `torju.service`, two sections for the same unit (`nginx` and `nginx.service`, or a name and its alias), a file of 0.3 or a mix of both, a file of zero bytes | Rejects the whole file |
| The section of an enforced service is gone, its unit still exists, and an unknown name is new in the file | Rejects the whole file: probably a typo in the name |
| Any other section of an enforced service is gone, also while Torju was stopped | Applies it, and warns clearly |
| The file is rejected, cannot be read or is missing, on a change or at the start | Uses the last valid copy, or the built-in defaults if there is none. Warns, and says which of the two |
| Unknown service | Accepts the file, warns, and suggests a close name: "ngnix": did you mean "nginx"? |
| Missing or unsafe allowed program, or one that cannot be protected | Goes on enforcing, refuses that program, and says why |

- The last valid copy is in `/var/lib/torju`. It is written after the kernel uses the file, and contains the
  real names of the units. It never wins over a valid file.
- "Gone" and "new" compare with that copy. `torju check FILE` does the same if it can read it.
- A file of 0.3 is recognised by `[builtin]`, `[services]` or `[[rule]]`, and gets a message of its own, also when
  the package is updated. There is no valid copy yet at that point, so the defaults apply.
- **`torju.service` cannot be named**, in any mode or through an alias. If it were guarded, the agent could not run
  `systemctl` or write its copy.
- **A valid file can become invalid without a change**, if a package makes two of its names the same unit. The
  policy in use stays, with a warning. After a restart, the file is rejected and the copy is used. If two sections
  of the copy now mean the same unit, the stricter mode applies, with only what both allow.

### Warnings

They appear in the log, once for each reason, and in `check`, `status` and `enforce`:

- **A named service is not guarded**: no unit has this name, some of its processes are not guarded (with the
  reason and the number), or it can never be guarded, such as `sshd`. There is no warning for `off`, which is a choice,
  or for a stopped unit, which is guarded once it starts.
- **Something that systemd starts for a guarded service does not meet the [conditions for allowed
  programs](#which-programs-can-be-allowed)**: others than root can change it. It always runs, so an attacker could
  change it and wait for the next restart. It is guarded then, but not checked. `User=` does not matter here: for
  systemd, nginx, Apache and PHP-FPM run as root, and only their own processes change to another user.
- **An alias can be missing.** On Ubuntu 24.04, `sshd.service` only exists once `ssh.service` is enabled. Until then,
  it is an unknown service, with the warning for that. The agent resolves it once it appears.
- **The kernel refuses the eBPF programs for files**, so files are not protected and mounts are not refused.
- **A program keeps the configuration open for writing** for more than a minute, so what is in it does not apply yet.
  Only in the log.
- Everything that the table above warns about.

### Events

JSON lines, as today, with the new fields `service` and `mode`. The names of rules that still
exist do not change. The new one is `not-allowed`. For a guarded service, `path` is the place of the program on
the host, not the one that the service sees.

## Design

### Reused and removed

| Today | In the new version |
| --- | --- |
| `SERVICE_TASKS` and the hooks that maintain it | Kept. The value holds the number of the service, the default of the process, and what it is about to become |
| `check_service`, `SERVICE_RULES`, `SERVICE_MARKED` | Kept for tools and shells |
| `visit_ancestors`, the checks of real directories and mounts | Kept, only for guarded processes. Also checks who can write |
| `service-files` hooks and `PROTECTED_*` | Kept |
| `RULES`, `MARKED`, `[[rule]]` | Kept internally, for the writable directories only |
| `TRUSTED_CALLERS`, `trusted-runtimes` | Removed: container runtimes are not guarded |
| `service-apps`, its class, and the lists of Node.js and Java | Removed |

`bprm_check_security` first looks up whether the thread is guarded. If not, it only checks for
the start of a web server or PHP, and for a command that systemd starts for a named unit, and returns. The
first check looks at the file name alone, and builds the path only if that fits. The second compares the current
program first, so that other programs do not pay for reading the unit. The names must cover the whole built-in list,
patterns with `*` included: a web server that is missed there is not guarded, and nothing would say so.

### Recognise the service

The kernel reads the name of the unit from the cgroup of the process, when it becomes
guarded. It takes the *outermost* directory that ends with `.service`: a user can create
cgroups below `user@1000.service`, but not above it. The mark keeps this service, so changing the
cgroup later does not help.

Reading the name in the kernel avoids a race. After a restart, the cgroup is a new one, and
the agent would learn its number too late.

A map, `UNITS`, gives each name a number:

- Its key has room for the longest name that a unit can have, 255 bytes, so no name is cut.
- The agent adds the named units before anything else, so that others cannot take their places. The kernel
  adds the rest.
- If it is full, a process is still guarded, with its default, under the shared number of an unknown
  unit. This is reported.
- Only the agent removes entries, of units that are not named and have no processes any more. It removes
  the name first, so that no new mark can get the number, and the rest once no mark carries it.
- A number is never used twice while the agent runs.

### The own program

The agent takes it from systemd and adds it to the allowlist of that service. It is not a part of the
mark, and nobody asks the running process:

- Nothing would keep the directory open that a mark refers to. Its address in the kernel could then be used for another
  one. The agent keeps the directories of its entries open.
- An attacker can change what `/proc/PID/exe` says, with `prctl(PR_SET_MM)` in a user namespace, for example to
  `python3`.
- As a property of the unit, it is the same for every descendant, and for processes that the agent marks because
  they were running already.

It is allowed only once the agent has added it. For named units, that is before they start.

### Tell containers from units

A unit with `PrivatePIDs=yes` has a PID namespace of its own, like a container. What differs is who started its first
process.

- **When systemd starts a command in a new PID namespace, the kernel program puts a flag on the mark of that first
  process.** For any other process, it looks up the first process of its namespace. Without the flag, it is in a
  container.
- No address of a namespace is stored. The flag is part of a mark, whose removal is already exact: it goes when the
  process is freed. Its threads get the flag too, its children do not.
- **It is forgotten when the first process of the namespace ends.** Linux then ends all others in it, so none is left
  that could need the flag. If the unit starts again, it has a new namespace and a new first process.
- **When the agent starts**, no marks exist. Before it marks anything else, it looks at the first process of each PID
  namespace directly below that of the host. It sets the flag if PID 1 is the parent, and systemd says that the unit
  has `PrivatePIDs=yes` or that this is its main process. The second condition covers a unit file that was changed
  while the unit runs.
- The agent finds the processes of a named unit by the control group that systemd reports, not by a name in the path:
  systemd in a container can have a unit with the same name.
- A container that shares the PID namespace of the host (`--pid=host`) cannot be told apart. A web server in it is
  guarded.

### Ask systemd

The agent and `torju check` need to know which units exist, what their real names are, and which processes and
commands belong to them. They run `systemctl show`: it needs no new dependency, and as root it uses the private
socket of systemd, which does not need the bus daemon.

The agent asks at these moments, and not regularly:

- **When it reads the configuration**, before any comparison of names.
- **When the kernel reports** a unit that it has not seen before, or the start of a named one.
- **When unit files change.** What counts is the moment when systemd reads them again, not when they are written. At
  each `daemon-reload`, also as part of `systemctl enable`, systemd replaces `generator` and its two neighbours in
  `/run/systemd`. The agent watches this directory with inotify, and starting units changes nothing there. systemd
  answers only once it has finished reading, so the agent never gets the old state.

**If systemd cannot be asked:**

- `torju check FILE` checks everything else, and does not fail for that. It says that it could not check the names,
  and that **the agent may still reject the file**, for example because two names turn out to be the same unit.
- The agent uses the names as written, treats missing units as existing, and warns. Only in this state, it asks again
  after a while, until systemd answers.

### Detect exposed services (0.5)

- New hooks: `socket_listen`, `socket_bind` for UDP, and `socket_accept`. They only add a
  mark, and never refuse anything. They return at once if the process is guarded and its unit was found by its port.
- Marks belong to threads. A Java or Go program already has many when it starts to
  listen, and may have started children. The hook marks the calling thread and notes that a scan is due. The
  agent marks the others with the existing `task_getpgid` scan. Until then, a few
  milliseconds after the start, they are not guarded. This is a documented limitation.
- **Lost events cannot lose state.** Scans that are due are kept in a map, and events only wake the agent, which also
  looks at the map regularly.
- When the agent starts, it finds existing listeners with an iterator over the open files of all processes. `/proc/net`
  would not do: with `PrivateNetwork=yes`, the agent only sees its own network there.

### Allowlist

- An entry consists of the service, the number of its policy, the inode of the directory and the file name.
  The directory and name come from the file itself, not from the path, as `PROTECTED_NAMES` does today.
- The kernel checks owner and permissions in the walk through the directories that it does anyway. With an ACL, the
  permissions of the group show the most that others can have. At a mount point, it skips the directory that is
  covered, except below FUSE, which it recognises by the name of the filesystem type: `fuse` or `fuseblk`.
- **A change applies as a whole.** The agent prepares the rules of all services under new policy numbers, and only
  then switches each service, with one update of a map. If preparing fails for one, none is switched. If a switch fails,
  those before it are switched back. The old rules are removed when no check can still use them. This is about programs:
  for a change of a file, the mode is read again at the end, see [Persistence files](#persistence-files).
- Links and directories on the way can change, as with `update-alternatives` or a `current` link to a new release.
  The agent notices this with inotify. Until then, the program is blocked, which must take well under the
  current two seconds.
- `enforce` blocks if anything cannot be determined.
- With `RootDirectory=` or after `chroot`, a service sees another path than the host. The kernel reports the real place,
  and `allow` and `enforce` use that one. If the host does not see the file, as with `RootImage=`, it is
  reported and cannot be allowed.
- `inode_setattr`, which stops changes of owner, mode and size, has one more argument since Linux 6.9. The agent
  selects the program that fits, as for the other hooks that have changed.

### Files

The configuration and the copy are written to a temporary file in the same directory, then `fsync`, `rename`, and
`fsync` of the directory. The agent reads them once they are closed or renamed into place, not while they are written.
A read lease shows whether someone has the file open for writing. Without leases, as on some network filesystems, it is
complete after two seconds without a change. If someone is writing it while Torju starts, the copy applies until they are
done. The same goes for a file without a lease that was changed less than two seconds before.

### Search for running processes

If this search fails, the log and `torju check` say so, and the agent repeats it every 10 seconds until it works.

### Lost events

What the kernel side decides does not depend on events. But an event also tells the agent about a process that could not
be guarded when it started. So if events are lost, the agent looks at all running processes again, at most every
10 seconds, and the log says so.

### Learning

- A map, `SEEN`, remembers what each service was reported for: the kind of action, the directory (address, number and
  generation of its inode) and the file name. The number and generation tell a new directory from an old one
  at the same address. This belongs to 0.4, because reports are sent once from then on.
- An entry is only added if its event could be sent. If there is no room, every start is reported, within
  the limit for events. That limit also applies to names of 63 bytes or more, which cannot be remembered. It does not hold
  back any report that is only sent once, of a program or of a file.
- **Learning only sees what runs during that time.** Some programs only run in rare cases, for example after a crash. The
  week with WordPress showed this: MariaDB starts `mariadb-admin` only if it finds the socket of a server that was
  killed. The README says so, and what to do about it.
- 0.5 adds how often each was seen, and the agent keeps the results in `/var/lib/torju`. The map has a fixed size and
  nothing is pushed out. If it is full or events were lost, the list of that service is incomplete: `status` and
  `enforce` say so, and `--yes` refuses.
- Learning never allows anything by itself. An attack during that time appears in the
  list, and the admin decides.

## Releases

### 0.4: the smaller scope

- Remove the host-wide protections, `trusted-runtimes`, `service-apps`, the old configuration and containers.
- Services are identified by unit. The new file, with its errors, warnings and the last valid copy.
- `basic` for web servers and PHP. Every named unit is guarded.
- `enforce` works, but only by editing the file. Otherwise, who blocks shells today with
  `service-shells = "block"` would lose that until 0.5.
- `torju check [FILE]`.
- The changelog starts with what is **no longer protected**: web servers in containers, programs in `/tmp` that no
  guarded service started, and Node.js and Java until their unit is named. It also mentions `EACCES`.

The scope of 0.4 is closed. Anything new goes to 0.5 or to the ideas.

### 0.5: every exposed service

- Detection by port, and learning.
- `torju status`, `enforce` and `allow`.

### Before starting

- Branch from `origin/main`, after fetching it. The local `main` and `dynamic-loader` are behind it.
- `main` does not need the verifier fix `1da28b2` of the `dynamic-loader` branch: it returns the result directly. Use
  that form if the result of a check moves into a function.

## Tests

The VM tests and their rules stay: every `denied` scenario needs a control without the agent.
Scenarios of removed protections are deleted, or turned around: `/tmp/x` from a normal
shell must now **run**.

| Scenario | Expected | Release |
| --- | --- | --- |
| The demo, on a fresh installation | `wget` and the bot are blocked | 0.4 |
| Admin: installer in `/tmp`, `ldd /tmp/x`, memfd, `runc`, `npm`, Java, an editor | All work, without events | 0.4 |
| A unit that is not named runs `nginx -t`, then `curl`, and writes to `/etc/cron.d` | Works | 0.4 |
| Every entry of the built-in list of web servers and PHP starts, patterns with `*` included | Guarded | 0.4 |
| PHP: tools, `/tmp`, memfd, loader, `chroot`, bind mount, user namespace, detached process | Denied | 0.4 |
| PHP writes a cron job, `authorized_keys`, or mounts a filesystem, also below an `allow-write` directory | Denied | 0.4 |
| PHP starts an `sshd` of its own on another port, and someone logs in there | Still restricted | 0.4 |
| Guarded service starts a container runtime | Still restricted, in the container too | 0.4 |
| Enforced: shell, copy of `wget` under another name, program in the home directory | Denied | 0.4 |
| Enforced with `sh` and `sendmail` allowed: `mail()` | Works; `sh -c wget` is denied | 0.4 |
| Two named units, only one enforced | Only that one is restricted | 0.4 |
| **With systemd 249, 252, 255 and 257**: start, reload and restart, enforced, of PHP-FPM, Apache through `apachectl`, a shell in `ExecStartPre=`, a Node.js application on a unix socket, a worker without a socket, `ProtectSystem=strict`, `RootDirectory=` | What systemd starts runs. What that starts is denied until allowed, then all of it works | 0.4 |
| Unit with `PrivatePIDs=yes`; container, also with systemd in it and a unit of the same name as an enforced one | Guarded; not guarded | 0.4 |
| The same, if the agent starts later, after the supervisor of the container was killed, and after the unit file was changed | The same | 0.4 |
| Hundreds of units with `PrivatePIDs=yes` and other PID namespaces that come and go at the same time | None is mistaken for the other | 0.4 |
| Guarded service runs `systemd` or `systemd-executor` | Gains nothing | 0.4 |
| Own program: nginx upgraded by signal, reload of PHP-FPM, processes of Node.js, before and after an update | Works | 0.4 |
| `ExecStart=` with `apachectl`, `env`, `npm` or `sh -c`, enforced | The real program is denied until it is allowed | 0.4 |
| `Type=oneshot` with two `ExecStart=` lines, which start each other's program | Works | 0.4 |
| systemd takes more than 90 seconds to start a command, while the agent starts | Checked like any other, and the log says why. Works when it is started again | 0.4 |
| Service that hides while the agent starts: imitates systemd, or has processes and threads that only start the next one | Guarded, after 90 seconds at most for the imitation | 0.4 |
| Process with a forged `/proc/PID/exe` starts that program | Denied | 0.4 |
| Allowed program replaced hundreds of times, and by `dpkg` and `rpm`, while a service starts it all the time | No start fails | 0.4 |
| Replacement that belongs to the service, or that others can write to, through the group, an ACL or a directory above | Denied, with a reason. Works again once fixed | 0.4 |
| Program of root below a mount point that a user owns or can write to | Allowed | 0.4 |
| The same, but a user owns the directory above the mount point, or the root of the mounted filesystem | Denied | 0.4 |
| Program on a filesystem that a user mounted: FUSE that says all its files belong to root; tmpfs in a user namespace | Denied | 0.4 |
| Program on FUSE that root mounted on a directory of root | Allowed | 0.4 |
| Other program at an allowed path after `chroot` or a mount, same name in another directory, hard link with another name | Denied | 0.4 |
| Service as root changes, truncates, `chmod`s or `chown`s an allowed program | Denied | 0.4 |
| Names of 62 and 63 bytes | Allowed; refused, with a reason | 0.4 |
| Each case in the table of the configuration, on a change and at the start, with a valid, missing and damaged copy | As in the table | 0.4 |
| Enforced service as root deletes, truncates, renames or replaces the configuration or the copy | Denied | 0.4 |
| Alias that appears later; systemd that cannot be asked | Policy stays; names not checked, with a warning. `check` says that the agent may still reject the file | 0.4 |
| Section for `torju.service`, also through an alias | File rejected | 0.4 |
| Warnings: misspelled name; process of a named service that cannot be guarded; `sshd`; command of systemd that others than root can change, for a service without `User=` | One warning each, in the log and in `check` | 0.4 |
| The same for `off`, and for a stopped unit | No warning | 0.4 |
| `ExecStart=` changes, then `daemon-reload`; units start and stop; nothing happens | systemd is asked once, with the new answer; only for new and named units; never | 0.4 |
| Blocked program, file change and mount | Each fails with `EACCES`. In Node.js, the error reaches the callback | 0.4 |
| Policy switched hundreds of times while programs start; preparing fails for the last of several services | No wrong answer; none is switched | 0.4 |
| A web server with `off` is running, and its section is removed; a named service is running, and its rules can only be applied later | Guarded at once | 0.4 |
| The configuration is written slowly and stays open for more than a minute, during `daemon-reload` and at the start | The old policy stays until it is closed | 0.4 |
| systemd does not answer once, and then only a question about other units | It is asked again about everything. The alias is resolved and the copy written | 0.4 |
| Allowed program that cannot be protected: too many directories; no room in the kernel | Denied, with a reason. Works once there is room | 0.4 |
| Two configurations that fit, but not together, while a service starts and changes a program that both allow | Each start works, no change does | 0.4 |
| The event about a process that could not be guarded is lost; the search for running processes fails | Guarded after a scan; it is repeated | 0.4 |
| The configuration was written less than two seconds ago, on a filesystem without leases, when Torju starts | The copy applies first, then the file | 0.4 |
| The kernel refuses the programs for files | The rest works. The log and `check` say so | 0.4 |
| Two programs or files whose names differ only after 63 bytes; many reports about such names in a short time | Both are reported; other reports still come | 0.4 |
| Path of 32 names, and of 33; blocked program with a longer one | Whole, and cut; explained, without advice | 0.4 |
| Agent killed at random moments during a change | File and copy are complete. After the restart, every process of an enforced unit is guarded again, detached children included | 0.4 |
| `UNITS` or `SEEN` is full; units come and go, with a detached process left over | Guarded and reported; no number is used twice | 0.4 |
| Listener on TCP, UDP, loopback, with socket activation, with many threads | Guarded | 0.5 |
| The same with a full event buffer | Guarded | 0.5 |
| Listener that was running before the agent, with the installed unit and its sandbox | Guarded | 0.5 |
| Process that was running before a web server of its unit listens | Guarded, in `learn`. The web server stays in `basic` | 0.5 |
| Client that uses a random UDP port | Not guarded | 0.5 |
| SSH session, with `sshd` started directly and by `ssh.socket`; editor that listens in a session | Not guarded | 0.5 |
| `learn`: a service starts a shell and `/tmp/x` | Works, and appears in `status` | 0.5 |
| `enforce`, `allow` and `--undo` while the service runs | Apply when the command returns | 0.5 |
| `enforce --yes` with an incomplete list; `enforce` without a start that was seen | Refused; warning | 0.5 |
| Container that listens | Not guarded, and mentioned in `status` | 0.5 |

CI runs them on 5.14 (the kernel of AlmaLinux 9), 5.15, 6.1, 6.8, 6.12, 6.18 and 7.4. That is 14 jobs with VMs. The
rules of `main` need three more required checks: `End-to-end (v5.14)`, `End-to-end (v5.15)` and `End-to-end (v6.8)`.

- **5.15 is pinned to 5.15.227.** The original 5.15.0 has a bug: files cannot be copied on the overlay that the tests
  use, even without Torju. The check keeps the name `v5.15`, so that a newer one does not change the rules of `main`.
- **The part with btrfs is skipped on 5.14**, because AlmaLinux builds its kernel without it. The output of the test
  and the summary of the run say so, with the reason. On any other kernel, a missing btrfs is a failure.
- **CI prints how many instructions the verifier checked**, for each program on each kernel, and fails above 50 % of the
  limit of one million. In the prototype, three small additions took this from 12 % to 23 %.

Tests that need systemd as PID 1 boot their own systems. All others stay as they are.

## Done when

### Simple

- [ ] On a fresh server with PHP, the two installation commands are enough for the demo to pass.
      On Ubuntu, the kernel parameter and a reboot come in addition.
- [ ] The README explains all of the configuration on one screen.
- [ ] No list of programs or paths has to be edited on any supported system for nginx or
      Apache with PHP-FPM.
- [ ] Someone who has never used Torju can allow a blocked program with only the output of
      `torju status`.

### Efficient

Time is measured inside the hooks: the kernel adds up how long each eBPF program runs (`kernel.bpf_stats_enabled`).
The time that a page or a start takes varies by more than Torju costs. Each limit applies to the median of five runs,
on every supported kernel, in a VM with 2 processors. The numbers depend on the machine, so 0.3.1 is measured in the
same run.

| Limit | What is measured | 0.3.1 | Prototype | 0.4 |
| --- | --- | --- | --- | --- |
| [ ] **Start of a program that is not guarded: 2.5 µs** | All hooks together, those for files included, from `fork` to the end of a minimal static program, 1,500 times | 2.6 to 3.2 µs | 1.9 to 2.0 µs | 1.4 to 2.1 µs |
| [ ] **PHP request: 7 µs** | All hooks together, for a page that loads 100 files without opcache, then writes and deletes a file | 4.8 to 6.1 µs | no file hooks | 4.9 to 6.9 µs |
| Of that, reading | A page that only loads the 100 files | 2.7 to 3.4 µs | | 2.7 to 3.4 µs |
| Of that, writing | A page that only writes and deletes a file | 1.9 to 3.0 µs | | 2.2 to 3.6 µs, once 4.7 µs |
| [ ] **PHP request with opcache: 4 µs** | The same page as for 7 µs. PHP then opens none of the 100 files, so all of it is for writing | 1.7 to 2.8 µs | no file hooks | 2.0 to 3.7 µs |
| [ ] **Memory of the process: 12 MB** | `VmRSS`, once the agent is ready | 25 to 34 MB; 7.5 MB if it returns what it no longer needs | 4 to 6 MB, in the same way | 8.4 to 9.3 MB |
| [ ] **Maps in the kernel: 10 MB, plus 80 bytes for each thread that the kernel permits** | `memlock` of all maps. Not a part of the process | 5 to 7 MB in a small VM, 7 to 16 MB with the 128,000 threads of a machine with 16 GB | 7 to 12 MB, with room for 65,536 threads | 5 to 8 MB, without the 80 bytes |

- The ranges are the medians on the seven kernels, from two measurements of 0.4.0-rc1 with nothing else running. For
  0.4, they include PHP with its defaults and enforced. The highest values for PHP are from 6.8. The memory is from the
  second measurement, after the change for huge pages below.
- **Reading a file costs no more than in 0.3.1. Writing and deleting one costs about 0.5 µs more:** 0.4 also checks
  whether a service truncates or deletes an allowed program or a file of Torju.
- `systemctl status` shows both kinds of memory together: about 32 MB at these limits, on a machine with 16 GB.
- While it starts, the agent needs more for under a second: about 32 MB in the process, to read the types of the
  kernel. Afterwards, it must return that memory (`malloc_trim`), and must not keep the types.
- Where the kernel uses huge pages for every program (`always`, as on AlmaLinux 9), it would merge the memory of the
  agent into pages of 2 MB after a while: 12 to 13 MB in all. The agent therefore opts out (`PR_SET_THP_DISABLE`).
- [ ] No measurable CPU time when idle.

### Correct

- [ ] All scenarios pass on all supported kernels and versions of systemd.
- [ ] WordPress and one Node.js application run enforced for a week. 0.4.0 is released on day 3 if nothing was blocked
      unexpectedly since the last change to their allowlists, and every kind of planned work has run at least once:
      reloads, restarts, updates and a reboot. Day 3 counts from that change. If the allowlists or the code change again,
      it moves. What the rest of the week finds goes into 0.4.1.

## Documentation

- `README.md`: start with the demo and the new goal. Remove "EDR". Say early that containers are
  not guarded. Replace the roadmap with a link to the ideas.
- `docs/threat-model.md`: rewrite for guarded services. Most gaps and limitations about `/tmp`,
  the loader, runtimes and huge pages disappear. Add:
  - What an allowed interpreter runs, or one that is the own program: `sh script`, `python3 -c`, `node -e`. What a
    shell does by itself, such as `/dev/tcp` in bash.
  - Reading secrets.
  - What systemd starts for a unit is not checked, even if the service can write to it.
  - The moment before a service is guarded, `Accept=yes` sockets of systemd, UDP sockets that systemd passes to a
    service, and listeners on unix sockets. Naming the unit closes the last two.
  - Instances of a template whose names are not known in advance cannot be configured.
  - A web server in a container that shares the PID namespace of the host is guarded like one on the host.
  - The moment after a link or directory on the way to an allowed program has changed.
  - Torju believes the owner that a filesystem reports. So allowed programs must not be on a filesystem whose content
    someone other than root controls, such as a network share.
- `docs/architecture.md`, `CHANGELOG.md`, and `CONTRIBUTING.md` with the new principles "a better default
  before a new option" and "a configuration error must never silently weaken protection".
- `docs/demo`: the attack stays the same. Record it again, because the output now says "Permission denied".
  `record.sh` looks for the old text to colour these lines.

## Step 0: what was confirmed

Tried with prototypes in disposable VMs:

1. **systemd as PID 1**: 249, 252, 255 and 257 boot with plain QEMU, but not with virtme-ng.
2. **The tests of 0.3.1** pass on 6.8 and 5.15.227, and on 5.14 except for btrfs.
3. **Asking systemd** works from the sandbox of the agent, 1.1 s after the boot, without the bus daemon. With SELinux,
   this was only tried after the boot.
4. **The exemption for what systemd starts** holds on all four versions, also for `systemd --user` as a child of a
   guarded service. systemd in a container (nspawn and Podman) gets none, even if it is the same file as on the host.
5. **Containers and units with `PrivatePIDs=yes`** can be told apart with Docker, Podman and nspawn. After the agent
   has started again, this was tried with Podman, nspawn and `unshare`. 250 units and 1,500 other namespaces at the
   same time: no mistake.
6. **The whole check** loads on all seven kernels, with at most 23 % of the instructions that the verifier accepts.
7. **Updates** of a running program: no failed start in about 8,000 replacements on each of ext4, xfs, btrfs and
   overlayfs, or with `dpkg` and `rpm`.
8. **The own program** is enough for nginx, PHP-FPM and Node.js. Apache starts through a script, so its programs must
   be allowed.
9. **A changed link** is followed after 1.5 ms, at most 2.8 ms.
10. **The socket hooks** load, and `accept` costs about 0.04 µs.
11. **Existing listeners** are found from inside the sandbox.
12. **`/usr/local/bin` on Debian 12** belongs to `root:root`, unless `/etc/staff-group-for-usr-local` exists.
13. **`daemon-reload`** was noticed 40 out of 40 times on each version of systemd, always with the new answer.
14. **Mount points**: the rules above hold on 5.15.227 and 6.12. Without the exception, a program on FUSE that a user
    had mounted ran.
15. **`EACCES`** for programs, files and mounts: the scenarios of 0.3.1 for these pass with it on 6.12.

Not tried: RHEL 10, Podman on RHEL, and loading the eBPF programs in the sandbox with SELinux.

## Open questions for 0.5

- **How `enforce` can have seen a start** of a unit that was found by its port: it is only found once it listens, when
  its start is over.
- Which common services bind a UDP port without being exposed. If they fill `torju status`, UDP needs a
  narrower rule.
- **ACLs.** A guarded service that runs as root can give another user access to an allowed program, which is
  blocked from then on, or to the files of Torju. This needs hooks for ACLs (`inode_set_acl` since Linux 6.2, and
  `inode_setxattr`).
- **An update of systemd without `daemon-reexec`**: with systemd 255, named units that start after that are not
  guarded if Torju has been restarted too. The agent could look at the program that PID 1 runs, and warn.
- **Processes that hide while the agent starts.** The agent reads `/proc`, and repeats this if a process has ended
  before it was read. A chain of processes that only start the next one can still be missed each time, without a
  warning, because processes end all the time on a busy machine. In a named unit, the kernel side could mark each new
  process while the agent looks.
- **What the agent could not find completely** is reported, but not looked for again until something else causes a scan. This
  is different from a search that fails, which is repeated: here, the search has reached a limit, because new processes
  kept appearing or the table of threads is full. Whoever causes that could make the agent search all the time.

RHEL 9 and 10 are installed from the archive today. An RPM would fit "simple" better, but
is not planned here.
