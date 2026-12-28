# Torju

A light eBPF-based EDR for Linux servers that **blocks by default**, written in
Rust with [aya](https://aya-rs.dev). *Torju* is Finnish for "repel!" and is
pronounced "TOR-yoo".

Many attacks on a server end the same way: the attacker exploits a service,
drops a program in a temporary directory or in memory, and runs it. Torju
refuses to run it. The decision is made inside the kernel, before the program
starts, rather than by killing it afterwards.

![An attacker downloads and runs a bot through a vulnerable PHP page. With Torju, both wget and the bot are blocked.](docs/demo/demo.gif)

The [recording](docs/demo/guest.sh) runs in a disposable VM. The page stands in
for an exploit such as PHP2Shell, and the bot is harmless.

> [!WARNING]
> Torju is at an early stage. It raises the cost of an attack, but there are
> [known ways around it](docs/threat-model.md). Do not rely on it as your only
> protection, and try it on a test machine first.

## What it does today

Without any configuration, Torju blocks and reports the programs and changes to
sensitive files in this table:

| Protection | Applies to |
| --- | --- |
| `world-writable-dirs` | Programs, and scripts started directly, in `/tmp`, `/var/tmp` and `/dev/shm`. Also programs there that a service, or a user other than root, starts through the dynamic loader |
| `memfd` | Programs that only exist in memory, except when started by root with one of the container runtimes in [`trusted-runtimes`](dist/config.toml) |
| `unresolvable-path` | Programs whose location cannot be determined, such as paths over 4096 bytes |
| `service-tools` | Download and network tools, such as `wget`, `curl` and `nc`, started by a web server or PHP |
| `service-shells` | Shells and interpreters, such as `sh` and `python3`, started by a web server or PHP. **Only reported by default** |
| `service-files` | Changes by a web server or PHP to files that would let an attacker come back: `authorized_keys`, cron jobs, systemd units, accounts, `sudo` rules and [others](dist/config.toml). Also mounting filesystems, which could contain such files |

The last three cover everything the service starts, directly or not, and leave
administrators alone. By default, a reverse shell or a downloaded script is
therefore only reported. Set `service-shells = "block"` to stop them, unless your
sites use CGI scripts or the PHP functions `mail()`, `exec()`, `system()`,
`shell_exec()`, `popen()` or `proc_open()`, which need a shell.

The [tests](tests/vm/php.sh) run commands like those reported after PHP2Shell
(CVE-2026-109618 and CVE-2026-109619) from PHP pages, with PHP-FPM and with
Apache. They do not run the exploit. Torju limits what an attacker can do next,
but code that runs inside PHP, such as a web shell, can still read files and
change those of the site. Install the updates too.

Applications that run on **Node.js or Java** are followed in the same way, but
what they start or change is only reported by default, unless a web server
started them: many use such tools on purpose, and
so do `npm` and other development tools. Set `service-apps = "block"` to treat
them like web servers. Apart from changes to these files, code that runs inside the
application itself is not affected.

You can add rules for your own paths, and switch each protection to alert-only
or off.

Mounting `/tmp` with `noexec` is a good idea too. Torju adds coverage for
programs in memory, exceptions for specific directories, protection of
directories that are not separate filesystems, and a record of the attempts.

## Requirements

- Linux with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`. The end-to-end
  tests have passed on 6.1, 6.12, 6.18 and 7.4, on x86-64. Blocking was also checked
  on the kernels of Ubuntu 22.04 (5.15) and AlmaLinux 9 (5.14), but on 5.14 not yet for
  programs started through the dynamic loader. A kernel that is
  older than 6.1.54 and fully preemptible, such as `linux-lowlatency`, can
  [skip checks under load](docs/threat-model.md#limitations). Torju warns about it.
- `bpf` listed in `/sys/kernel/security/lsm`. If it is missing, add it to the
  `lsm=` kernel parameter and reboot. Torju prints the exact value to use.
  Debian 13, and RHEL 9 and 10, need no change.

## Install

### Debian and Ubuntu

For Debian 12, Ubuntu 22.04 and newer, on x86-64:

```sh
curl -fLO https://github.com/claudflare/torju/releases/latest/download/torju_amd64.deb
sudo apt install ./torju_amd64.deb
```

Torju starts right away, and again after each reboot. If your system needs a
kernel parameter first, as Ubuntu does by default, the installation prints what to do.

A notice at the end that the download was "performed unsandboxed" is harmless: it
only means that `apt` could not read your home directory as a restricted user.

To update, run the same two commands again. If you have changed the configuration,
`apt` can ask what to do with it. The default answer keeps yours. In a script, nobody
can answer, and the update would stop half-way. Use this command there:

```sh
sudo apt-get install -y -o Dpkg::Options::=--force-confold ./torju_amd64.deb
```

To remove it: `sudo apt remove torju`. With `purge` instead of `remove`, this also
deletes `/etc/torju/config.toml`, even if a Torju installed by hand uses it.

### Other distributions

For RHEL, AlmaLinux and Rocky Linux 9 and 10, and others with glibc 2.34 or
newer, on x86-64. SELinux can stay on. RHEL 8 is too old.

```sh
curl -fLO https://github.com/claudflare/torju/releases/latest/download/torju-x86_64-linux.tar.gz
tar -xzf torju-x86_64-linux.tar.gz
cd torju-x86_64-linux

sudo install -m 755 torju /usr/local/sbin/torju
sudo install -D -m 644 config.toml /etc/torju/config.toml
sudo install -m 644 torju.service /etc/systemd/system/torju.service
sudo systemctl enable --now torju
```

If `sudo` does not find `torju` later, use `sudo /usr/local/sbin/torju`.

To update, download and unpack the archive again. Then replace only the program
and the service, so that your configuration is kept. Changes made directly to
`torju.service` are lost, so make them with `sudo systemctl edit torju` instead.

```sh
sudo install -m 755 torju /usr/local/sbin/torju
sudo install -m 644 torju.service /etc/systemd/system/torju.service
sudo systemctl daemon-reload
sudo systemctl restart torju
```

### Check that it works

```console
$ cp /usr/bin/true /tmp/dropped && /tmp/dropped
bash: /tmp/dropped: Operation not permitted
$ sudo journalctl -u torju -o cat -n 1
{"time":"2026-12-25T09:30:00.000Z","event":"exec","action":"block","rule":"world-writable-dirs","path":"/tmp/dropped","path_truncated":false,"pid":4242,"comm":"bash","ppid":4200,"parent_comm":"bash","uid":1000,"gid":1000}
```

Blocking `/tmp` can also stop legitimate programs: some installers, `go run`,
container builds that run scripts from their own `/tmp`, and containers whose
volumes are stored in the host's `/tmp`. Except for root, `ldd` fails for files in
`/tmp`, and so do applications that are started through their own dynamic loader and load
code from there. To see what would be affected on your server, start with
`world-writable-dirs = "alert"`.
Likewise, start with `service-tools = "alert"` if your sites may run tools such
as `curl`, and add a rule that allows each one they need. If your
sites manage cron jobs or accounts, use `crontab` or `at`, or store files named
`authorized_keys`, as a backup of a home directory in Nextcloud can, set
`service-files = "alert"` or shorten the `files` list. If they mount filesystems, for
example with `sshfs` or `rclone mount`, only `service-files = "alert"` or `"off"`
helps. If something you need is blocked, `sudo systemctl stop torju` lifts every
restriction immediately.

### Check the download

This is optional. Each release has a `SHA256SUMS` file, and a signed proof that
GitHub built the files from this repository. With the
[GitHub CLI](https://cli.github.com) 2.67 or newer (`gh --version`):

```sh
gh attestation verify torju_amd64.deb --repo claudflare/torju
```

### Build from source

You need [rustup](https://rustup.rs) with stable Rust 1.98 or newer, and
[bpf-linker](https://github.com/aya-rs/bpf-linker#installation). In a clone of
this repository:

```sh
rustup toolchain install nightly-2026-12-24 --profile minimal --component rust-src
cargo build --release

sudo install -m 755 target/release/torju /usr/local/sbin/torju
sudo install -D -m 644 dist/config.toml /etc/torju/config.toml
sudo install -m 644 dist/torju.service /etc/systemd/system/torju.service
sudo systemctl enable --now torju
```

## Configuration

[`dist/config.toml`](dist/config.toml) documents every option. For example, to
protect an upload directory, except for one that holds trusted tools:

```toml
[[rule]]
name = "no-exec-from-uploads"
path = "/var/www/uploads/"
action = "block"

[[rule]]
name = "upload-converters"
path = "/var/www/uploads/bin/"
action = "allow"
```

The longest matching path wins. A rule that allows a single program, such as
`/usr/bin/curl`, also lets web servers and PHP start it. `sudo torju check`
validates the file and prints the resulting rules, with the web servers, PHP
versions and applications it found. Torju ignores rules that would block essential
programs such as the shell or the init system. Restart the service to apply
changes.

## Documentation

- [Architecture](docs/architecture.md): how it works, and why it is built this way
- [Threat model](docs/threat-model.md): what it protects against, and known gaps
- [Contributing](CONTRIBUTING.md): project rules and development setup
- [Security policy](SECURITY.md): how to report a vulnerability

## Roadmap

1. **Program execution**: path rules, memfd *(done)*
2. **Process ancestry**: restrict what web servers, PHP, Node.js and Java can start *(done)*
3. **Close the known gaps**: the dynamic loader *(done for glibc, partly for musl)*,
   libraries, interpreters
4. **Sensitive files**: changes to SSH keys, accounts, cron and systemd units by
   services *(done)*, and reading private keys and `/etc/shadow`
5. **Outbound connections**: reverse shells and command-and-control traffic
6. **Event forwarding**: send events to a SIEM, with tested examples for common log
   collectors, and to simple webhooks for alerts

## Related projects

[Falco](https://falco.org) and [Tracee](https://github.com/aquasecurity/tracee)
focus on detection, [Tetragon](https://tetragon.io) on observability and
enforcement with a Kubernetes focus, and [Kunai](https://github.com/kunai-project/kunai)
on threat-hunting telemetry. [Shirudo](https://github.com/shirudo-dev/shirudo)
deploys shields written for specific vulnerabilities until a patch is installed.
Torju aims to be a small tool that protects a
single server as soon as it is installed.

## License

The userspace agent and shared code are licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option. The eBPF programs in
`torju-ebpf` are licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL2),
because the kernel only gives GPL-compatible programs access to the features
they need.
