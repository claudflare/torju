# Spec: programs started through the dynamic loader

Status: `mmap_file` is implemented. `file_mprotect` follows in a separate pull request.
Based on version 0.2.0.

## Problem

```console
$ /tmp/x
bash: /tmp/x: Operation not permitted
$ /lib64/ld-linux-x86-64.so.2 /tmp/x     # runs
```

`bprm_check_security` checks the program that the kernel starts. Here, that is the
loader in `/usr/lib`, which is allowed. The loader then opens `/tmp/x` and maps it into
memory as executable code, and Torju has no hook there. The same works for a memfd,
with `ld-linux-x86-64.so.2 /proc/self/fd/N`.

The [threat model](docs/threat-model.md#known-gaps) lists this as a known gap. It is
already closed for web servers and PHP by default, because `service-tools` includes the
loader.

## Goal

Starting a file through the loader gives the same answer as starting it directly, for
every rule about where a program is.

### Decisions

| Question | Decision |
| --- | --- |
| Scope | Only processes that were started directly through a loader |
| Default | No new option. The action of the matching rule applies |
| Rules | All that apply to a direct start: `world-writable-dirs`, `[[rule]]` entries including `allow`, `memfd` and `unresolvable-path` |
| Which loaders | Any file with the usual name of a loader, in any directory or container |
| Events | `"event":"exec"`, without new fields |
| Kernel refuses the new programs | Log a problem and carry on with the other protections |

### Not included

- Libraries from blocked directories in other processes, such as `LD_PRELOAD=/tmp/x.so ls`.
  This stays a known gap, so an attacker who can build a library still has a way in.
  Blocking it would break software that unpacks libraries to `/tmp`.
- Interpreters given a script.
- Changes to `service-tools`, `service-shells` and `service-files`.

## Behaviour

With the default configuration:

| Action | Result |
| --- | --- |
| `ld-linux-x86-64.so.2 /tmp/x` | Blocked, `world-writable-dirs` |
| `ld-linux-x86-64.so.2 /proc/self/fd/N`, a memfd | Blocked, `memfd` |
| `ld-linux-x86-64.so.2 --preload /tmp/x.so /usr/bin/true` | The library is blocked, `world-writable-dirs`. The loader ignores this, and `true` runs |
| `ld-linux-x86-64.so.2 /usr/bin/true` | Allowed |
| `/usr/bin/true`, started normally | Allowed; the new checks do not apply |
| `ldd /usr/bin/true` | Allowed |
| `ldd /tmp/x` | **Fails**, and is reported as a block |

- The loader itself still starts. It fails when it maps the file, prints an error and
  exits with an error status. The shell does not see `Operation not permitted` from
  `execve`, as it does for a direct start. No code of the blocked file has run by then.
- The kernel cannot tell the program from its libraries, so the rules apply to all
  code that such a process loads.
- `ldd` starts the loader on the file, and cannot be told apart. Its arguments and
  environment are not practical to read in these hooks.

### Side effects to document

- `ldd` fails on files in blocked directories. This can affect builds in `/tmp`.
- An application that is normally started through its own loader can no longer load code
  from `/tmp` or from a memfd. Some JIT compilers and Java libraries do this. The
  remedies are an `allow` rule for the directory, or `"alert"` for the protection.
- Before 6.17, such an application cannot get executable huge pages. The kernel's internal
  mount for them has no namespace, like an unmounted filesystem. The remedy is
  `unresolvable-path = "alert"`, and also `memfd = "alert"` for a memfd with huge pages.

### Events

One JSON line for each refused or reported mapping, with the existing fields:

- `event` is `exec`, and `rule` and `action` are those of the matching rule.
- `path` is the file that was mapped, such as `/tmp/x`, not the loader.
- `pid` and `comm` are those of the loader process, for example `ld-linux-x86-64`.
  `ppid` and `parent_comm` are those of the process that started it.

In alert mode, one start can cause several events: one for each file and executable
segment, and `ldd` starts the loader more than once. The existing limiter applies.

## Design

### Recognise the loader

A process was started directly through a loader if the name of its executable
(`mm->exe_file`) is that of a loader. After a normal start, the executable is the
program, even though the kernel also maps the loader.

| Name | Loader |
| --- | --- |
| `ld-*` | glibc, including older versions such as `ld-2.31.so`, and musl |
| `ld.so*`, `ld64.so*` | Other names of glibc's loader |
| `libc.so`, exactly | musl, where `ld-musl-*` is a link to it |

The name comes from the dentry, as in `kernel::read_name`. It therefore does not depend
on links, bind mounts or the root directory, and works in containers without a list that
the agent has to maintain. GNU's linker, `ld`, does not match.

Someone who can copy or rename a loader can evade this, but only in a place where they
could run the payload directly. That is the existing gap "Other writable directories".

### Hook `mmap_file`

Arguments: `file`, `reqprot`, `prot`, `flags`, and the previous result. It runs for every
mapping of every process, so the cheapest checks come first:

1. Return the previous result if it is not zero.
2. Return 0 unless `prot` contains `PROT_EXEC`. Use `prot`, not `reqprot`: only `prot`
   includes what the kernel adds for `READ_IMPLIES_EXEC`.
3. Return 0 if `file` is null, which means anonymous memory. Kernels after 6.18 require
   this check.
4. Return 0 unless the process was started through a loader.
5. Return 0 if the inode of `file` cannot be read. This is the check for null again: from
   6.5 to 6.18, the verifier assumes that `file` is never null, and removes step 3 if
   nothing else leads to the same instructions. JIT compilers would then be blocked.
6. Apply the location rules, report, and return `-EPERM` for a block.

Step 6 is what `check` in `torju-ebpf/src/main.rs` does, without `check_service`:
the path in `RULES`, the directories in `MARKED`, `unresolvable-path` and unmounted
filesystems. Both hooks use the function `decide`, so that the answers cannot drift apart.
The exemption for trusted callers never applies here, because the current program is the
loader. `SCRATCH` can be shared, because a thread is never
in both hooks at once. If there is no room in it, `unresolvable-path` applies, as today.

`bpf_d_path` is allowed in this hook: it is in the kernel's list of sleepable LSM hooks
in 5.14, 5.15, 6.1, 6.8, 6.12 and 6.18.

### Hook `file_mprotect` (separate pull request)

Corrections to make there:

- Only check processes started through musl's loader: `ld-musl-*` and `libc.so`. glibc does
  not need this hook. Step 6 would also block any process started through its loader that
  makes the code of a library writable, and then executable again.
- With `NO_OFFSET`, the program would load and do nothing. The agent must notice that a field
  is missing, and report that the check is incomplete.
- `event.rs` prints kinds that it does not know as `write`, so the new one needs its own case.
- On overlayfs, `vm_file` is the file of the underlying filesystem, whose directories are not
  in `MARKED`. In most containers, step 6 applies even if there is a rule for the directory.

`mmap_file` alone is not enough. If a file has a `DT_TEXTREL` entry, musl maps it and
then makes all of it readable, writable and executable with `mprotect`
(`map_library` in `ldso/dynlink.c`). An attacker could build a program without
executable segments, which `mmap_file` would let through. glibc does not do this: it
only gives segments the permissions that the file asks for.

Arguments: `vma`, `reqprot`, `prot`, and the previous result.

1. Return the previous result if it is not zero.
2. Return 0 unless `prot` contains `PROT_EXEC`.
3. Return 0 if `vma->vm_file` is null, or `vma->vm_flags` already contains `VM_EXEC`:
   `mmap_file` has checked that mapping.
4. Return 0 unless the process was started through a loader.
5. Look for a rule in `MARKED`, walking up from the file. If there is one, it applies.
6. Otherwise, `unresolvable-path` applies.

`bpf_d_path` is not allowed in this hook, so a path such as a container's own `/tmp`
cannot be checked. Step 6 follows the principle "fail closed, visibly". What it can
break is narrow: a file with `DT_TEXTREL`, on musl, started directly through the loader.

The event has no path from `bpf_d_path` either. Send the names from `kernel::names` and
the device, as `EVENT_WRITE` does, with a new internal kind that the agent also prints as
`exec`.

### Agent

- `btf.rs`: add `vm_area_struct.vm_file` and `vm_area_struct.vm_flags`. They must be
  optional (`NO_OFFSET`), so that a kernel without them only loses this protection.
- `agent.rs`: load and attach the new programs separately from `HOOKS`, whose failure is
  fatal. Generalise `protect_files` for this. If `file_mprotect` fails, keep
  `mmap_file`. Do this before `protection active` is logged.
- On failure, log: `problem: programs started through the dynamic loader are not checked
  on this kernel: <error>`. If only `file_mprotect` fails, say that the check is
  incomplete for musl.
- `event.rs`: decode the new kind.

Mappings that exist when the agent starts are not checked, like programs that are
already running.

## Tests

In `tests/vm/scenarios.sh`. Each `denied` scenario needs a control that passes without
the agent, as `CONTRIBUTING.md` requires.

| Scenario | Expected |
| --- | --- |
| Loader with `/tmp/x`, `/var/tmp/x` and `/dev/shm/x`, as root and as a user | Denied. Replaces the `known_gap` line |
| Loader with a memfd | Denied, rule `memfd` |
| Loader with a file reached through a link and a bind mount of `/tmp` | Denied |
| Loader in a `chroot`, itself outside of `/tmp`, with `/tmp` mounted inside | Denied |
| Loader with `--preload /tmp/x.so /usr/bin/cat /proc/self/maps` | No executable memory of the library. The exit status does not tell |
| Loader copied to `/opt/ld-test.so`, with `/tmp/x` | Denied |
| Loader inside a container, with the container's own `/tmp/x` | Denied |
| Loader with `/usr/bin/true` and `/opt/x` | Allowed |
| `ldd /usr/bin/true` | Allowed |
| `ldd /tmp/x` | Denied |
| Loader with a program that gets executable memory without a file | Allowed |
| The same with huge pages: anonymous, shared and in a memfd | Before 6.17 denied, and allowed with the workarounds |
| Loader named `ld.so.1`, `ld64.so.2` and `libc.so`, with `/tmp/x` | Denied |
| Loader named `libc.so.6`, with `/tmp/x` | `known_gap` |
| Loader with a file on an unmounted filesystem | Denied, rule `unresolvable-path` |
| Loader with a memfd and `memfd = "alert"` | Allowed, and reported |
| Many starts through the loader at the same time | All answers are right |
| Kernel that refuses `mmap_file` | Reported, and the other protections work |
| Program in `/usr/bin` that loads a library from `/tmp` | `known_gap`, so that a wider block is noticed |
| `[[rule]]` that blocks a directory or one program, with the loader | Denied |
| `allow` rule in `/tmp/ci/`, with the loader | Allowed |
| `"alert"` rule, with the loader | Allowed, and reported |
| `mprotect` on a file in `/tmp`, in a process named like a loader | Denied |
| The same `mprotect` in a process with another name | Allowed |
| Event of the loader | `"event":"exec"`, `"path":"/tmp/x"`, `"comm":"ld-linux-x86-64"` |

The `mprotect` tests do not need musl: copy Python to `/opt/ld-musl-python`, and let a new
mode of `payload.py` map a file as readable and then make it executable.

Unit tests: the new event kind is printed as `exec`, and optional offsets that are
missing do not fail.

## Documentation

- `docs/threat-model.md`:
  - Remove the row about the dynamic loader. The text "The third and fourth gaps" below
    the table then becomes "The second and third gaps".
  - Add a gap: musl's loader with a file that has `DT_TEXTREL`, until `file_mprotect`.
  - Add a gap: a loader installed under an unusual name.
  - Add a gap, not tested: a file without executable code that only steers code in
    system libraries, for example through its relocations.
  - Add the two side effects above to the limitations.
- `docs/architecture.md`: the two hooks, why the loader is recognised by name, and why
  `mmap_file` is not enough.
- `README.md`: the table of protections, the paragraph about what blocking `/tmp` can
  stop, and item 3 of the roadmap.
- `dist/config.toml`: the comments of `world-writable-dirs` and `memfd`.
- `CHANGELOG.md`: this blocks more by default, also with an existing configuration, so it
  needs a minor version. Name `ldd` and bundled loaders.

## Done when

- [ ] All scenarios above pass on 6.1, 6.12 and 6.18, which CI tests.
- [ ] On 5.14, 5.15 and 6.8 (Ubuntu 24.04), blocking was checked by hand, or the agent logs the problem and
      the other protections work.
- [ ] The existing scenarios pass unchanged, except the replaced `known_gap`.
- [ ] The pull request states the cost of `mmap_file`, measured as the time to start
      `/usr/bin/true` many times with and without it.
- [ ] The documentation above is updated.

## To confirm during implementation

These come from reading source code and have not been tried:

- The verifier accepts both programs on every kernel above.
- The `DT_TEXTREL` route works on a real musl system. If it does not, leave out
  `file_mprotect`.
