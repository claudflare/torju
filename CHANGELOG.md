# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

## [0.4.0-rc1] - 2026-12-31

**This is a release candidate for 0.4.0.** To try it, download the files from its release page. The links in the README
lead to the last stable version.

Torju now guards **services that are exposed to the network**, with everything they start, and
leaves the rest of the machine alone. It can limit any systemd service to the programs that it needs.

**The configuration of 0.3 is not used any more.** If you have not changed it, the package replaces
it. If you keep a file that you have changed, only the defaults apply, and Torju says so.
[The new one](README.md#configuration) has three keys. If you had `service-shells = "block"`, use
`mode = "enforce"` for your web server and PHP.

### No longer protected

- **Programs in `/tmp`, `/var/tmp`, `/dev/shm` and in memory that no guarded service has started.**
  Administrators, installers, builds and cron jobs can start them again. The same goes for programs whose place
  cannot be determined.
- **Web servers and PHP in containers.**
- **Applications on Node.js and Java**, until you name their systemd service in the configuration.
- Your own rules for paths (`[[rule]]`), and your own lists of tools, shells, services and files.

### Added

- Name a systemd service in the configuration to guard it from its start, in one of the
  modes `learn`, `basic`, `enforce` and `off`. With `enforce`, it can only start its own program
  and what `allow` lists. What systemd itself starts for it always runs. SSH, user sessions and
  container runtimes are never guarded.
- `allow` and `allow-write` for exceptions, for each service. The kernel checks at every start that
  only root can change an allowed program.
- The log says what to add to the configuration to allow something that was blocked.
- Torju notices changes of the configuration by itself, without a restart. A file with a mistake
  is rejected, and the last valid one stays in use, also after a restart.
- `torju check FILE` checks a file before it is installed. It warns about names of services that do not
  exist, and about programs that others than root can change.
- Events have the new fields `service` and `mode`, and there is a new rule, `not-allowed`.
- Guarded services cannot change the files of Torju, or the programs that they may start.
- Linux 5.14 (AlmaLinux 9), 5.15 and 6.8 are tested for each change, and systemd 249, 252, 255 and 257.

### Changed

- What Torju blocks now fails with "Permission denied" (`EACCES`) instead of "Operation not
  permitted" (`EPERM`). Node.js throws the latter as an exception where applications do not
  expect one, when they start a program.
- What is only reported is reported once for each service and program, until Torju starts again.
- Torju uses about a third of the memory. It kept what it had only needed for its start.
- Changed programs, links and directories are noticed at once instead of every two seconds.
- `purge` also deletes `/var/lib/torju`, which holds a copy of the last valid configuration.

### Removed

- `[builtin]`, `[services]` and `[[rule]]`, with `trusted-runtimes` and `service-apps`. Container
  runtimes are not restricted any more, so they need no exception.

### Fixed

- Events about files on a filesystem that was just mounted could show an incomplete path.
- A version of PHP that was just installed in a new directory, as from Remi's repository, was only
  guarded after its next restart.

## [0.3.1] - 2026-12-28

**If you use Linux 7.4, update soon:** `service-files` does not work there with older
versions. Also update soon if you have a rule that blocks a link to an essential program,
such as `/usr/bin/rbash`, which leads to `bash` on Debian. After an upgrade of the system,
that rule could block `bash` itself for the whole machine.

**If you have rules of your own**, run `torju check`. A rule for a single program no longer
applies to a directory. If it was meant to, add a `/` to the end of its path.

If you have changed the configuration, `apt` can ask what to do with it. The default
answer keeps yours, which is fine: only comments have changed.

### Fixed

- Torju no longer opens the files of rules and of `service-files` again every two
  seconds, but only those that are new or were replaced. [Falco](https://falco.org)
  reported each time that `/etc/shadow` and `/etc/sudoers` were opened, about 86,000 times
  a day. It still does when Torju starts, and when one of these files is replaced.
- On btrfs, Torju did not always notice that a subvolume was deleted and replaced by
  another one. Services could then change files in it that `service-files` lists.
- On Linux 7.4, `service-files` did not work, and Torju only said so in its log. The
  other protections were not affected.
- If a rule that blocks leads to an essential program such as `bash` or `systemctl`, for
  example through a link, Torju ignores it. After an upgrade replaced that program, the
  rule did apply, and blocked it for the whole machine.
- After a link in the path of a rule was changed, for example `current` in a directory with
  several releases, the rule still applied to the old target too, and a rule that allows
  something in a blocked directory did not apply to the new one. This lasted until Torju
  was restarted.
- If the path of a rule for a program was a directory, the rule applied to everything in it,
  although `torju check` says that it does not. If you relied on this, add a `/` to the end
  of the path.
- An entry of `programs` or `apps` with the same name as PID 1, for example `init`, made
  Torju treat all programs that were already running as a service.
- With `service-files` or `service-apps` set to `"alert"`, which is the default for
  Node.js and Java, Torju did not report a protected file that was created empty, without
  write access.
- Events that could not be written, for example because the disk is full, are now counted
  and logged like other lost events.
- `torju check` printed control characters in names, so that a terminal could act on them.
- Events about the root directory had an empty `path`. It is now `/`.
- An update of the Debian package restarted Torju even if `policy-rc.d` forbids that.
- With `unresolvable-path = "off"`, a service that started while the table of threads was
  full was not restricted, and nothing was reported. It is now always reported. The table
  can only be full if the limit on threads was raised after Torju started.
- If the kernel refused to change or remove a mark of a file, Torju tried again every two
  seconds, but did not say so. It now logs the error.

## [0.3.0] - 2026-12-27

**This version blocks more, even if you have set `unresolvable-path` to `"off"`:**
programs with a path over 4096 bytes, or more than 128 directory levels deep, can no
longer run. **If you filter events by rule**, note that such programs below `/tmp`,
`/var/tmp` and `/dev/shm` are now reported as `world-writable-dirs` instead of
`unresolvable-path`.

If you have changed the configuration, `apt` can ask what to do with it. The default
answer keeps yours, and the new behaviour is active anyway.

### Changed

- Programs with a path over 4096 bytes, or more than 128 directory levels deep, are always
  blocked and reported, even if `unresolvable-path` is set to `"alert"` or `"off"`. No
  rule can allow them. With the default setting, they were blocked before. The setting
  still applies to filesystems that were unmounted while in use.
- If another rule blocks such a program too, the event names that rule instead of
  `unresolvable-path`.

### Fixed

- With `unresolvable-path` set to `"alert"` or `"off"`, very deep directories and very
  long paths were a way around the other rules: programs below `/tmp` or another blocked
  directory could run, and so could the tools that `service-tools` blocks.

## [0.2.0] - 2026-12-26

**This version blocks more by default**, see `service-files` below. If you have changed
the configuration, `apt` can ask what to do with it. The default answer keeps yours, and
the new protection is active anyway.

### Added

- `service-files` stops web servers and PHP, and everything they start, from changing
  files that would let an attacker come back: `authorized_keys`, cron jobs, systemd
  units, accounts, `sudo` rules and others. For Node.js and Java, this is only
  reported by default. **It is active after an update**, even with an existing
  configuration. If your sites manage such files, use `crontab` or `at`, or store
  files named `authorized_keys`, set it to `"alert"`, or change the new list `files`
  in `[services]`. If they mount filesystems, only `"alert"` or `"off"` helps. A rule
  of yours that is called `service-files` needs another name.
- Events with `"event":"write"` report these changes, and `"event":"mount"` an attempt
  to mount a filesystem. `path` is the file or directory.
- The container runtimes of K3s, RKE2, and of the Docker and MicroK8s snaps are trusted
  by default. If you have set `trusted-runtimes`, add the ones that you need.
- A warning on kernels that can skip checks under load: those older than 6.1.54 that
  are fully preemptible.

### Changed

- After 1000 events with the same rule and user within 30 seconds, the agent only
  counts the others and logs their number. Before, the limit of the journal applied to
  all events together, so that any user could hide those of others.
- Control characters in names are written as `\u009b`, for example, so that a terminal
  does not act on them.

### Fixed

- An entry of `[services]` with `/*/` that matches very many directories no longer
  replaces others, such as nginx. This is also logged now. The user who owns the
  directory, for example that of nvm, could cause this.
- An entry with `/*/` and a final `*` no longer ends the agent if a directory has a
  very long name.
- Services that start new processes very quickly are followed completely when the agent
  starts.
- After a file or directory is replaced, the rules apply to it again after two seconds,
  and not up to four.
- `torju check` reports `trusted-runtimes` that are ignored. More than 64 no longer
  prevent other updates of the lists.
- A very high `kernel.threads-max` no longer takes a lot of memory or prevents the start.

## [0.1.2] - 2026-12-25

If you updated from 0.1.0 to 0.1.1, check that `systemctl is-enabled torju` says
`enabled`. If it does not: `sudo systemctl enable --now torju`.

### Fixed

- An update no longer takes a service that has never run for one that was stopped
  or disabled on purpose, which left it off.
- The package can be installed while the service is masked, and says how to switch
  to the new version.
- Removing or purging the package no longer turns off a Torju that was installed
  by hand, and lets it take over if it was not running yet.
- The documentation recommends `systemctl edit torju` for changes to the service,
  because an update replaces `torju.service`.

## [0.1.1] - 2026-12-25

If you followed the steps of 0.1.0 to enable the BPF LSM, add `integrity` before
`bpf` in the `lsm=` parameter, then run `sudo update-grub`. Without it, kernels
that use an IMA policy may not boot.

### Fixed

- The `lsm=` parameter that Torju prints no longer turns off `integrity`.
- The package enables the service when systemd is not running, for example while
  building an image, and after an installation that was interrupted.
- The package says when a version that was installed by hand is still used, and
  when the service is disabled.
- An update leaves a service alone that was stopped or disabled.
- After the reboot that enables the BPF LSM, the service starts by itself.
- While the BPF LSM is off, the service no longer restarts every second.

## [0.1.0] - 2026-12-25

The first release. It is at an early stage: try it on a test machine first, and
read the [known gaps](https://github.com/clsouto/torju/blob/v0.1.0/docs/threat-model.md#known-gaps).

### Added

- Block programs in `/tmp`, `/var/tmp` and `/dev/shm`, programs that only exist
  in memory, and programs whose location cannot be determined.
- Block download and network tools started by a web server or PHP, and report
  shells and interpreters started by them.
- Report the same for applications on Node.js and Java, or block it with
  `service-apps`.
- Custom rules to block, allow or report programs by path.
- Events as JSON lines on standard output.
- `torju check` to validate a configuration.
- A hardened systemd service, and a package for Debian and Ubuntu.

[Unreleased]: https://github.com/clsouto/torju/compare/v0.4.0-rc1...HEAD
[0.4.0-rc1]: https://github.com/clsouto/torju/compare/v0.3.1...v0.4.0-rc1
[0.3.1]: https://github.com/clsouto/torju/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/clsouto/torju/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/clsouto/torju/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/clsouto/torju/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/clsouto/torju/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/clsouto/torju/releases/tag/v0.1.0
