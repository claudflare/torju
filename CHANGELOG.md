# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- `service-files` stops web servers and PHP, and everything they start, from changing
  files that would let an attacker come back: `authorized_keys`, cron jobs, systemd
  units, accounts, `sudo` rules and others. For Node.js and Java, this is only
  reported by default. **It is active after an update**, even with an existing
  configuration. If your sites manage such files, use `crontab` or `at`, or store
  files named `authorized_keys`, set it to `"alert"`, or change the new list `files`
  in `[services]`. A rule of yours that is called `service-files` needs another name.
- Events with `"event":"write"` report these changes, and `"event":"mount"` an attempt
  to mount a filesystem. `path` is the file or directory.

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
read the [known gaps](https://github.com/claudflare/torju/blob/v0.1.0/docs/threat-model.md#known-gaps).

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

[Unreleased]: https://github.com/claudflare/torju/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/claudflare/torju/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/claudflare/torju/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/claudflare/torju/releases/tag/v0.1.0
