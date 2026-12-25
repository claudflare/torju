# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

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

[Unreleased]: https://github.com/claudflare/torju/compare/v0.1.1...HEAD
[0.1.1]: https://github.com/claudflare/torju/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/claudflare/torju/releases/tag/v0.1.0
