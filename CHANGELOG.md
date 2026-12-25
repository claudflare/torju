# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project follows [Semantic Versioning](https://semver.org).

## [Unreleased]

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

[Unreleased]: https://github.com/claudflare/torju/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/claudflare/torju/releases/tag/v0.1.0
