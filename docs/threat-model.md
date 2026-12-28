# Threat model

Torju protects a server against an attacker who has gained code execution in a
service, or a login as an unprivileged user, and who tries to run their own
programs. It also stops an attacker in a service from changing the files that
would let them come back.

## Out of scope

- **An attacker with root privileges.** They can stop the agent. Torju aims to
  act before that point. The restrictions of a service still apply if one of its
  processes becomes root, but root has other ways, such as asking systemd to run a
  command.
- **Kernel exploits.** An attacker who controls the kernel controls Torju.
- **Code that runs inside the exploited process**, without executing a program or
  changing a protected file.

## Known gaps

The end-to-end tests exercise the gaps marked with ✓, so this list is updated
when one is closed.

| Gap | Tested | Example |
| --- | --- | --- |
| Interpreters given a script | ✓ | `sh /tmp/script`, `python3 -c '...'` |
| New filesystems in a user namespace | ✓ | `unshare -rm sh -c 'mount -t tmpfs x /mnt; cp /tmp/x /mnt; /mnt/x'`, or an overlay with a lower directory in `/tmp` |
| Filesystems mounted below a blocked directory, when bind mounted elsewhere | ✓ | With a tmpfs on `/tmp/a`: `unshare -rm sh -c 'mount --bind /tmp/a /mnt; /mnt/x'` |
| A container's own `/tmp`, for its root user or in a user namespace | | `chroot /tmp /x` inside the container |
| Shared libraries in blocked directories, unless the program is started through the dynamic loader | ✓ | `LD_PRELOAD=/tmp/x.so ls` |
| Files that only become executable after they were mapped, in a program that is started through the dynamic loader | | `mprotect` on a file from `/tmp`. musl's loader does this itself for a file that has text relocations and no executable segment: `ld-musl-x86_64.so.1 /tmp/x` on Alpine |
| Programs that change which file counts as their executable, after they were started through the dynamic loader | | `prctl(PR_SET_MM, PR_SET_MM_MAP, ...)` in a user namespace |
| Programs in `/tmp`, `/var/tmp` and `/dev/shm` that root starts through the dynamic loader outside of a service, also in a container | ✓ | `sudo /lib64/ld-linux-x86-64.so.2 /tmp/x` |
| A dynamic loader with an unusual name | ✓ | A loader installed as `/opt/app/loader`, or a hard link with that name |
| Services that are started through the dynamic loader: what they start is not restricted | ✓ | `/lib64/ld-linux-x86-64.so.2 /usr/sbin/nginx`, or a bundle that starts Node.js in this way |
| Files without executable code that only steer the code of system libraries, given to the dynamic loader | | Through their relocations |
| Files opened by handle, which needs `CAP_DAC_READ_SEARCH` | | `open_by_handle_at` |
| Shells and interpreters started by a service, unless `service-shells = "block"` | ✓ | A reverse shell with `bash` |
| Code that a service runs itself | ✓ | A web shell in PHP, PHP's `copy()` to download a file, or reading passwords from the site's configuration |
| Files that run later and that the `files` list does not name | ✓ | `~/.bashrc`, `/etc/apt/apt.conf.d/`, or the site's own scripts that a cron job runs |
| Links, directories and renamed files on a filesystem that is mounted below a protected directory | ✓ | `ln -s` on a separate filesystem on `/etc/systemd/system`; add its path to `files` |
| Protected names on filesystems that ignore case, and snapshots of btrfs | | `AUTHORIZED_KEYS` on ext4 with the `casefold` feature; a snapshot created with the name of a protected directory |
| Tools that the lists of `[services]` do not name, or a copy of one | | `openssl s_client`, `git clone`, `cp /usr/bin/wget ~/x` |
| `busybox` as a tool, because it counts as a shell | | `wget` in containers based on Alpine |
| Processes that another service starts on request | | `systemd-run`, `ssh localhost`, the Docker socket |
| Processes of the same user that no service started, by attaching to them | | `ptrace` on a cron job of `www-data`; prevented by `sysctl kernel.yama.ptrace_scope=1` |
| Other writable directories | | `~/x`, `/run/lock/x`; add rules for those that matter to you |

The second and third gaps can be closed today by disabling unprivileged user namespaces, if
nothing on the server needs them: `sysctl kernel.unprivileged_userns_clone=0` on
Debian, or `user.max_user_namespaces=0` elsewhere.

## Limitations

- There is no protection before the agent starts at boot, or while it restarts.
- Only the programs listed in `[services]` are followed. By default, these are
  common web servers and PHP, whose tools are blocked, and applications on Node.js
  and Java, whose tools are only reported unless `service-apps = "block"`.
  Applications in Python, Ruby or Go are not followed.
- Node.js installed with nvm for a user other than root must be added with its
  path, and so must a Java that comes with an application, as with Elasticsearch.
- `ldd` fails for files in blocked directories, and this is reported as a block. It starts
  the dynamic loader on the file, which cannot be told apart from running it. It then says
  "not a dynamic executable", so that a script can take the file for a static program. This
  can affect builds in `/tmp`. A rule that allows the build directory helps. Root is only
  affected in directories of your own rules.
- An application that is started through its own dynamic loader, as some bundles are,
  cannot load code from blocked directories or from memory (`memfd_create`), which some
  JIT compilers do. Allow the directory, or set the protection to `"alert"`.
- The exemption of `trusted-runtimes` for programs in memory only applies if the runtime
  starts them directly, not through the dynamic loader.
- Before version 6.17 of the kernel, such an application cannot get executable huge pages
  either, which a JIT compiler may use: anonymous memory (`MAP_HUGETLB`), System V shared
  memory or a memfd. The kernel keeps them on a filesystem that looks like an unmounted
  one, so `unresolvable-path` blocks them. Programs that are started normally are not
  affected. There are two workarounds, and a rule that allows a directory is not one:
  - For anonymous and shared memory: `unresolvable-path = "alert"`.
  - For a memfd with huge pages: `unresolvable-path = "alert"` and `memfd = "alert"`. From
    version 6.17, `memfd = "alert"` is enough.

  These settings apply to all programs and users: what the protection would block is then
  only reported.
- `service-files` covers changes to the content, name and place of files. A service
  that has the permission can still delete or empty them, or change who may write to
  them.
- Programs with a path longer than 4096 bytes, or more than 128 directories deep, are
  always blocked and reported, even with `unresolvable-path = "off"`. No rule can allow
  them. This includes libraries that a program loads if it is started through the dynamic
  loader. For paths that are too long, `path` is empty in the event.
- With `unresolvable-path = "alert"` or `"off"`, programs in memory (`memfd`) are not
  blocked while the table for paths is full. The same goes for other rules that only
  match by path, such as those for a container's own `/tmp`. The table has room for 1024
  programs that start at the same moment, so this is unlikely. The default setting
  blocks every program in that case.
- `service-files` looks at most 128 directories up from a file. What is deeper below a
  listed directory is not protected.
- `service-files` stops services from mounting filesystems, but not in a container or
  another mount namespace, unless what they mount there also appears on the host.
- Before version 6.2, the kernel allows an operation without a check if the same check is
  interrupted on the same processor. This only happens if the kernel is fully
  preemptible: `linux-lowlatency`, real-time kernels, or `preempt=full`. Under heavy
  load, some blocked programs then run. This is more likely through the dynamic loader,
  because that check runs each time any program maps memory. Version 6.1.54 also has the
  fix. Torju logs a warning at the start, and cannot prevent this.
- After 1000 events with the same rule and user within 30 seconds, the others are only
  counted. An attacker can hide which program they started among many reports of the
  same rule, but not that something happened.
- In a container, `service-files` covers `authorized_keys`, and the directories of
  the host that the container can see, but not its own `/etc`.
- What a web server starts is restricted like the web server, whatever it is. This
  includes applications in Python or Ruby that Apache or nginx start themselves, as
  Phusion Passenger does.
- With `service-apps`, everything that runs on Node.js or Java counts as an
  application, including `npm`, build tools and editors. On a development machine,
  this causes many reports.
- `torju check` shows which services it found. A service in an unusual directory
  must be added to `[services]`. If it has a usual name, it is restricted when the
  agent starts, but no longer after the service restarts.
- After the agent restarts, it does not recognise what a service left running
  before it, if the service itself has ended or the process was detached. The
  same is true for a service in a container that has changed its name.
- If `/proc` is mounted with `hidepid=` and `gid=`, services that are already
  running are not restricted until they restart. The agent logs this. To avoid
  it, run `sudo systemctl edit torju` and add that group, so that updates keep it:
  `[Service]`, then `SupplementaryGroups=` with its name on the next line.
- Restrictions also apply to programs that a site starts on purpose, directly or
  not. With Exim, for example, a script that receives a mail sent by a site can be
  one of them.
- Paths are seen from the calling process's root directory. In a container, a
  rule for `/tmp/` therefore covers the container's own `/tmp`.
- If a service changes a file on a filesystem that only its container can see, `path` in
  the event starts at the root of that filesystem. It can look like a path of the host,
  such as `/etc/passwd`.
- Rootless container runtimes that run themselves from a memfd or an unmounted
  filesystem are blocked, because they do not run as root. So are those in a directory
  that `trusted-runtimes` does not list. Their containers then do not start.
- After a file, directory or link named by a rule is replaced, it can take two
  seconds until the rule fully applies again.
- Other security tools can report that Torju opens `/etc/shadow` and `/etc/sudoers`, as
  Falco does with its rule "Read sensitive file untrusted". This happens when Torju
  starts and when one of these files is replaced, for example by `passwd`. Torju only
  opens them with `O_PATH`, to identify them, and never reads them.
- The agent keeps the files and directories of rules open, so a filesystem that contains
  one cannot be unmounted while it runs, except with `umount --lazy`.
