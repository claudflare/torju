# LinEDR

A light eBPF-based EDR for Linux servers that **blocks by default**, written in
Rust with [aya](https://aya-rs.dev).

Many attacks on a server end the same way: the attacker exploits a service,
drops a program somewhere writable, and runs it. LinEDR refuses to run it. The
decision is made inside the kernel, before the program starts, rather than by
killing it afterwards.

> [!WARNING]
> LinEDR is at an early stage. It raises the cost of an attack, but there are
> [known ways around it](docs/threat-model.md). Do not rely on it as your only
> protection, and try it on a test machine first.

## What it does today

Without any configuration, LinEDR blocks and reports the execution of:

| Protection | Blocks |
| --- | --- |
| `world-writable-dirs` | Programs and scripts in `/tmp`, `/var/tmp` and `/dev/shm` |
| `memfd` | Programs that only exist in memory, except those started by container runtimes |
| `unresolvable-path` | Programs whose path the kernel cannot resolve, such as paths over 4096 bytes |

You can add rules for your own paths, and switch each protection to alert-only
or off.

## Requirements

- Linux with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`. The end-to-end
  tests have passed on 6.1, 6.12 and 6.18, on x86-64.
- `bpf` listed in `/sys/kernel/security/lsm`. If it is missing, add it to the
  `lsm=` kernel parameter and reboot. LinEDR prints the exact value to use.

## Build and install

You need [rustup](https://rustup.rs) and
[bpf-linker](https://github.com/aya-rs/bpf-linker#installation).

```sh
rustup toolchain install nightly-2026-12-24 --profile minimal --component rust-src
cargo build --release

sudo install -m 755 target/release/linedr /usr/local/sbin/linedr
sudo install -D -m 644 dist/config.toml /etc/linedr/config.toml
sudo install -m 644 dist/linedr.service /etc/systemd/system/linedr.service
sudo systemctl enable --now linedr
```

To see it work:

```console
$ cp /usr/bin/true /tmp/dropped && /tmp/dropped
bash: /tmp/dropped: Operation not permitted
$ journalctl -u linedr -o cat -n 1
{"time":"2026-12-25T09:30:00.000Z","event":"exec","action":"block","rule":"world-writable-dirs","path":"/tmp/dropped","path_truncated":false,"pid":4242,"comm":"bash","ppid":4200,"parent_comm":"sshd","uid":1000,"gid":1000}
```

If something you need is blocked, `sudo systemctl stop linedr` lifts every
restriction immediately.

## Configuration

[`dist/config.toml`](dist/config.toml) documents every option. For example, to
let a CI runner build in one directory and protect an upload directory:

```toml
[[rule]]
name = "ci-builds"
path = "/tmp/ci/"
action = "allow"

[[rule]]
name = "no-exec-from-uploads"
path = "/var/www/uploads/"
action = "block"
```

The longest matching path wins. `linedr check` validates the file and prints the
resulting rules. LinEDR refuses rules that would block essential programs such
as the shell or the init system. Restart the service to apply changes.

## Documentation

- [Architecture](docs/architecture.md): how it works, and why it is built this way
- [Threat model](docs/threat-model.md): what it protects against, and known gaps
- [Contributing](CONTRIBUTING.md): project rules and development setup
- [Security policy](SECURITY.md): how to report a vulnerability

## Roadmap

1. **Program execution**: path rules, memfd *(done)*
2. **Close the known gaps**: code loaded with `mmap`, bind mounts, interpreters
3. **Process ancestry**: stop a web server or database from starting a shell
4. **Sensitive files**: SSH keys, `/etc/shadow`, cron and systemd units
5. **Outbound connections**: reverse shells and command-and-control traffic

## Related projects

[Falco](https://falco.org) and [Tracee](https://github.com/aquasecurity/tracee)
focus on detection, [Tetragon](https://tetragon.io) on observability and
enforcement with a Kubernetes focus, and [Kunai](https://github.com/kunai-project/kunai)
on threat-hunting telemetry. LinEDR aims to be a small tool that protects a
single server as soon as it is installed.

## License

The userspace agent and shared code are licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option. The eBPF programs in
`linedr-ebpf` are licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL2),
because the kernel only gives GPL-compatible programs access to the features
they need.
