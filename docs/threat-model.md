# Threat model

Torju protects a server against an attacker who has gained code execution in a guarded
service: a web server, PHP, or a systemd service that the configuration names. It limits what
they can start, and which files they can change to come back. It does not limit what they
compute or read.

## Out of scope

- **Attackers who did not come through a guarded service**, such as a local user or somebody
  with a stolen SSH key.
- **Containers.** What runs in one is not guarded, web servers included. Neither is a Docker API
  that is reachable over the network.
- **Kernel exploits.** An attacker who controls the kernel controls Torju.
- **Code that runs inside the exploited process**, without starting a program or
  changing a protected file. A web shell in PHP can read the database and change the site.
- **Reading secrets**, such as `/etc/shadow` or SSH keys. This mainly concerns services that
  run as root.
- **An attacker who becomes root in another way.** They can stop the agent. A guarded process
  that becomes root is still restricted, but root has other ways, such as asking systemd to
  run a command.

## Known gaps

The end-to-end tests exercise the gaps marked with ✓, so this list is updated
when one is closed.

In all modes:

| Gap | Tested | Example |
| --- | --- | --- |
| Code that a service runs itself | ✓ | A web shell in PHP, or PHP's `copy()` to download a file |
| What an allowed interpreter runs, or one that is the program of the service | ✓ | `sh /tmp/script`, `python3 -c '...'`, `node -e '...'`, and what a shell does by itself, such as `/dev/tcp` in bash |
| Libraries that a service can write to | | `LD_PRELOAD=/tmp/x.so` with an allowed program |
| Files that run later and that are not protected | ✓ | `~/.bashrc`, `/etc/apt/apt.conf.d/`, or the site's own scripts that a cron job runs |
| What systemd starts for a service, if the service can change it | | A script in `ExecStartPre=` that belongs to the user of the service. It always runs. Torju warns about this for named services |
| Processes that another service starts on request | | `systemd-run`, `ssh localhost`, the Docker socket |
| Processes of the same user that are not guarded, by attaching to them | | `ptrace` on a cron job of `www-data`; prevented by `sysctl kernel.yama.ptrace_scope=1` |
| Links, directories and renamed files on a filesystem that is mounted below a protected directory | ✓ | `ln -s` on a separate filesystem on `/etc/systemd/system` |
| Protected names on filesystems that ignore case, and snapshots of btrfs | | `AUTHORIZED_KEYS` on ext4 with the `casefold` feature; a snapshot created with the name of a protected directory |

Only in `basic`, the default for web servers and PHP. `enforce` closes these:

| Gap | Tested | Example |
| --- | --- | --- |
| Shells and interpreters, which are only reported | ✓ | A reverse shell with `bash` |
| Tools that Torju does not know, and copies of those that it does | | `openssl s_client`, `git clone`, `cp /usr/bin/wget ~/x` |
| `busybox` as a tool, because it counts as a shell | | `busybox wget` |
| Programs in other directories that the service can write to | | `~/x`, `/run/lock/x` |
| Filesystems in a user namespace of its own | ✓ | `unshare -rm sh -c 'mount -t tmpfs x /mnt; cp /tmp/x /mnt; /mnt/x'`, or an overlay with a lower directory in `/tmp` |
| Filesystems mounted below a blocked directory, when bind mounted elsewhere | ✓ | With a tmpfs on `/tmp/a`: `unshare -rm sh -c 'mount --bind /tmp/a /mnt; /mnt/x'` |

## Limitations

### When guarding starts

- There is no protection before the agent starts at boot, or while it restarts. What a
  service left running then is guarded again, if it belongs to a named service or its parents
  still lead to a web server.
- Other services than web servers and PHP are not guarded until their unit is named. This
  includes applications on Node.js, Java, Python, Ruby or Go, sockets that systemd opens for
  a service, and services that only listen on a unix socket.
- A web server or PHP does not guard the rest of its unit, unless that is named. Package updates
  and certbot run `nginx -t`, for example, and must go on working.
- If `/proc` is mounted with `hidepid=` and `gid=`, services that are already
  running are not guarded until they restart. The agent logs this. To avoid
  it, run `sudo systemctl edit torju` and add that group, so that updates keep it:
  `[Service]`, then `SupplementaryGroups=` with its name on the next line.
- A web server in an unusual directory is not recognised when it starts. `torju check` shows those that were
  found. When Torju looks for running processes, it also goes by the name of the process. It does so when it
  starts, when the configuration or the installed web servers change, and after events were lost. So it can guard such a web
  server from then on, until that restarts. Naming its unit guards it in both cases.
- For the same reason, any other program whose process has the name of a web server or PHP, such as `nginx` or
  `php-fpm`, can be guarded then, with everything it starts. The name alone decides, and a process can choose it.
- Instances of a template, such as `app@NAME.service`, have to be named one by one. If their names are
  not known in advance, as with `Accept=yes` in a socket, they cannot be guarded.
- An attacker can have replaced the main process of a named service with systemd before Torju starts.
  This looks like a service that systemd is still starting, so its processes may not be guarded until
  90 seconds after Torju has started or the service was named, or a little later if systemd does not
  answer. The other way
  round, if systemd really takes that long to start a service, its command is checked like any
  other. The log says so if it is blocked.
- A service that was running before Torju can hide from it with a chain of processes that only start the
  next one, if they are faster than Torju can read them. In a test on Linux 5.15 with systemd 249, Torju found
  the chains with `fork` in all 111 starts. It missed at least one in 14 of 105 starts when they used `clone` with shared
  memory, and warned in only 2 of these 14.
- Such a service can also hide in a control group with a path of more than 4096 bytes. Torju warns about that, and
  if new threads keep appearing. Restarting the service after Torju has started closes this and the one above.
- Whoever can create processes very quickly can keep systemd so busy that it starts Torju late, or not
  at all until that ends. With many threads that come and go, they can also delay the start of Torju itself by some
  seconds. Without Torju, nothing is guarded.
- A web server that was just installed is guarded once the agent has noticed it, usually within
  milliseconds. One that starts before that is found afterwards.
- A web server in a container that shares the PID namespace of the host (`--pid=host`) cannot be
  told apart from one on the host, and is guarded.
- Named services are recognised by their control group. This needs version 2 of control groups, which
  all supported systems use by default. Torju warns if systemd does not.
- What a web server starts is restricted like the web server, whatever it is. This
  includes applications in Python or Ruby that Apache or nginx start themselves, as
  Phusion Passenger does, and a script that receives a mail sent by a site with Exim.

### Allowed programs

- **Torju believes the owner that a filesystem reports.** So allowed programs must not be on a
  filesystem whose content someone other than root controls, such as a network share. With FUSE, the
  directory where it is mounted has to belong to root too.
- Who can change a program is checked when it starts. Somebody who opened it for writing while
  it belonged to them, before `chown root`, can still change it. Install programs as root
  instead.
- After a link or directory on the way to an allowed program has changed, the new program is blocked
  until the agent has noticed. This usually takes a few milliseconds, up to about half a second if there are
  several changes in a row, as when a link is replaced, and longer while many files
  change, for example during an upgrade of the system.
- A program is allowed by its place on the host. If a service has another root directory
  (`RootDirectory=`) and its own program comes from elsewhere through `BindPaths=`, the
  agent does not find it, so allow it with its path on the host.
- `learn` and `basic` cannot report a program that did not run during that time, for example because a service only
  needs it after a crash. Under `enforce`, it is blocked when it is needed. This is safe, but the service can fail at a bad
  moment.
- An interpreter that `ExecStart=` names directly, such as `node` or `python3`, is the program of
  the service, so the service can start it again with any script.
- If systemd was updated, but PID 1 still runs the old version when Torju starts, named services
  are not recognised when they start, or their commands are checked like any other program. The
  packages of systemd run `systemctl daemon-reexec`, which prevents this.

### Protected files

- **If the kernel refuses the eBPF programs for files, services can change protected files, replace the programs
  that they may start, and mount filesystems.** What they may start is still limited, so `allow` applies as before.
  The log and `torju check` say so. No supported kernel is known to refuse them.
- What a service has already opened for writing stays open. So after something was removed from `allow-write`,
  or a file became protected in another way, restart the service.
- While a change of the configuration is applied, a check that has just begun can use the old rules with the
  new mode. It can then refuse a change to a file that both the old and the new configuration allow. This
  only concerns that one check, and never allows what both refuse.
- A service that has the permission can still delete or empty protected files, or change who
  may write to them. It cannot delete or empty the files of Torju, or change their owner or mode. It can
  delete an allowed program, but not put something else in its place.
- ACLs are not covered. A service that runs as root can use one to let another user change a protected
  file, also those of Torju, and then needs a process of that user that is not guarded. An
  allowed program with such an ACL is blocked.
- At most 128 directories above a file are looked at. What is deeper below a
  protected directory is not protected.
- Mounting is refused in the mount namespace of the host, and where the result also
  appears there, but not in other mount namespaces.

### Everything else

- Programs with a path longer than 4096 bytes, or more than 128 directories deep, count as
  programs whose place is unknown.
- An event has room for 32 names and at least 768 bytes of a path. If the path is longer, `path` contains only its
  end, and `path_truncated` is `true`. The log then does not say how to allow the program, because
  that needs the whole path.
- If the kernel has no memory left to follow a new thread or process of a guarded service, or the table for
  them is full, creating it fails with `EAGAIN`, also in `learn`. Otherwise it would not be guarded.
- Before version 6.2, the kernel allows an operation without a check if the same check is
  interrupted on the same processor. This only happens if the kernel is fully
  preemptible: `linux-lowlatency`, real-time kernels, or `preempt=full`. Under heavy
  load, some blocked programs then run. Version 6.1.54 also has the fix. Torju logs a
  warning at the start, and cannot prevent this.
- What is only reported is reported once for each service and program, until the agent starts
  again. Programs and files with a name of 63 bytes or more are reported every time. After 1000 events with the same rule and user within 30 seconds, the others are only
  counted. An attacker can hide which program they started among many events of the
  same rule, but not that something happened.
- Events can be lost if very many arrive while the agent is busy, for example while it asks
  systemd. The log says how many. What is guarded stays guarded, and is still blocked. But an event can also say that a
  process could not be guarded when it started. So Torju looks for such processes after a loss, at most every 10
  seconds, and until then they are not guarded.
- If a service changes a file on a filesystem that the host cannot see, `path` in
  the event starts at the root of that filesystem. It can look like a path of the host,
  such as `/etc/passwd`.
- Other security tools can report that Torju opens `/etc/shadow` and `/etc/sudoers`, as
  Falco does with its rule "Read sensitive file untrusted". This happens when Torju
  starts and when one of these files is replaced, for example by `passwd`. Torju only
  opens them with `O_PATH`, to identify them, and never reads them.
- The agent keeps protected files and the directories of allowed programs open, so a filesystem
  that contains one cannot be unmounted while it runs, except with `umount --lazy`.
