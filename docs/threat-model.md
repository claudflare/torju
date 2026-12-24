# Threat model

LinEDR protects a server against an attacker who has gained code execution in a
service, or a login as an unprivileged user, and who tries to run their own
programs.

## Out of scope

- **An attacker with root privileges.** They can stop the agent. LinEDR aims to
  act before that point.
- **Kernel exploits.** An attacker who controls the kernel controls LinEDR.
- **Code that runs inside the exploited process**, without executing a program.

## Known gaps

The end-to-end tests exercise the gaps marked with ✓, so this list is updated
when one is closed.

| Gap | Tested | Example |
| --- | --- | --- |
| Interpreters given a script | ✓ | `sh /tmp/script`, `python3 -c '...'` |
| The dynamic loader given a program | ✓ | `/lib64/ld-linux-x86-64.so.2 /tmp/x` |
| New filesystems in a user namespace | ✓ | `unshare -rm sh -c 'mount -t tmpfs x /mnt; cp /tmp/x /mnt; /mnt/x'` |
| Shared libraries in blocked directories | | `LD_PRELOAD=/tmp/x.so ls` |
| Other writable directories | | `~/x`, `/run/lock/x`; add rules for those that matter to you |

The third gap can be closed today by disabling unprivileged user namespaces, if
nothing on the server needs them: `sysctl kernel.unprivileged_userns_clone=0` on
Debian, or `user.max_user_namespaces=0` elsewhere.

## Limitations

- There is no protection before the agent starts at boot, or while it restarts.
- Paths are seen from the calling process's root directory. In a container, a
  rule for `/tmp/` therefore covers the container's own `/tmp`.
- Rootless container runtimes that run themselves from a memfd are blocked by
  the `memfd` protection, because they do not run as root.
- A directory created or replaced while the agent runs is recognised by its path
  at once, but by its identity only after up to two seconds.
- The agent keeps the directories of rules open, so a filesystem that contains
  one cannot be unmounted while it runs, except with `umount --lazy`.
