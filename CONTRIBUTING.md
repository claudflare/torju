# Contributing to Torju

Thank you for your interest! Bug reports, bypasses and ideas are as welcome as
code. For anything larger than a small fix, please open an issue first so that
we can agree on the approach. Please report vulnerabilities
[privately](SECURITY.md).

## Principles

1. **Never break the host.** A false positive that stops a server from working
   is as serious as a missed attack. New built-in rules need a strong case.
2. **Decide in the kernel.** Blocking must not depend on the agent keeping up.
3. **Fail closed, visibly.** When a check cannot be made, block and report it.
4. **Be honest about gaps.** Document known bypasses in the
   [threat model](docs/threat-model.md) and test them.
5. **A configuration error must never silently weaken protection.** Reject the file, go
   on with the last valid one, and say so.
6. **A better default before a new option.** Three keys are all there is. A new one needs a
   strong case.
7. **Stay light.** Every dependency and every instruction in the hook has a
   cost. Justify both.

## Setup

Follow the build steps in the [README](README.md#build-from-source). Clippy for the
eBPF programs needs another component:

```sh
rustup component add clippy --toolchain nightly-2026-12-24
```

The end-to-end tests also need KVM and
[virtme-ng](https://github.com/arighi/virtme-ng), plus `runc`, `busybox-static`,
`python3`, `wget` and `curl`. On Debian 13 or newer:

```sh
sudo apt install virtme-ng qemu-system-x86 virtiofsd busybox-static runc python3 wget curl \
    libarchive-tools mmdebstrap debian-archive-keyring ubuntu-keyring
```

The last four are for the kernel of AlmaLinux 9 and for the systems with their own systemd.

The first run downloads PHP, Apache and the tools for btrfs with `apt-get` into
`target/`, without installing them. On distributions without `apt`, set `SKIP_PHP=1` to
leave out the PHP test. The btrfs scenario is then skipped too.

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
.github/clippy-ebpf.sh
cargo test
tests/vm/run.sh              # KERNEL=v6.1 tests another kernel version
tests/systemd/run.sh         # systems with systemd 249, 252, 255 and 257
```

While you work on something, run only the tests that concern it, by the start of their
names: `tests/vm/run.sh scenarios` or `tests/vm/run.sh files-allowed services`. The list is in
[run.sh](tests/vm/run.sh). For systemd, name parts and versions: `tests/systemd/run.sh php 249`.
Each VM takes about 1 GB of memory, and `JOBS=2` limits how many run at once. Your user must be able to use `/dev/kvm`, or the tests take many
times longer: `sudo usermod -aG kvm $USER`, then log in again.

The VM tests boot a disposable machine, so that a faulty rule cannot affect
yours. Please do not test blocking rules directly on a machine you depend on.

Tests that need systemd as PID 1 are in `tests/systemd`. The first run builds one system for
each version, which takes a few minutes and 3 GB in `target/`.

For each pull request, CI runs them on Linux 5.14 (the kernel of AlmaLinux 9), 5.15.227, 6.1,
6.8, 6.12, 6.18 and 7.4, with one version of systemd on each of four kernels. The
workflow "Kernel updates" runs them each week on the newest updates of 6.1, 6.12 and 6.18
and on the latest stable kernel, and can also be started by hand. To do the same:

```sh
kernel=$(.github/newest-kernel.py 6.1) &&    # or "stable" instead of 6.1
    KERNEL=$kernel tests/vm/run.sh
```

## Rules

- **Tests.** A change to what gets blocked needs a VM scenario that fails
  without it. For a `denied` scenario, add a control that shows the same action
  works without the agent.
- **Unsafe code.** Every `unsafe` block has a `SAFETY:` comment saying why it is
  sound, not what it does.
- **Commits.** Use [Conventional Commits](https://www.conventionalcommits.org)
  (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `refactor:`, `chore:`). One logical
  change per commit, with the reason in the body.
- **Branches.** `main` always builds and passes the tests. Changes go through
  pull requests, including the maintainers' own.
- **Changelog.** Add user-visible changes to the `Unreleased` section of
  [CHANGELOG.md](CHANGELOG.md).
- **Versions.** [Semantic Versioning](https://semver.org). The configuration
  format and the JSON fields are the public interface. Before 1.0, minor
  versions may change them.

## Releases

1. In a pull request, set the version in `Cargo.toml`, run `cargo check` to update
   `Cargo.lock`, and give the `Unreleased` section of the changelog its version.
2. After the merge, push a signed tag: `git tag -s v1.2.3 -m "Torju v1.2.3"`, then
   `git push origin v1.2.3`.
3. CI runs all tests, builds the package and archive, and drafts a release. Check it, and
   publish it.

## License

Contributions are licensed under the same terms as the crate they change, as
described in the [README](README.md#license).
