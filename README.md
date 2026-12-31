<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/torju-logo-on-dark.svg">
    <img src="docs/brand/torju-logo-on-light.svg" alt="Torju" width="240">
  </picture>
</h1>

Torju stops what an attacker does **after** breaking into a service of your Linux server, such
as a website on PHP or Node.js. It is written in Rust with [aya](https://aya-rs.dev) and eBPF.
*Torju* is Finnish for "repel!" and is pronounced "TOR-yoo".

![An attacker downloads and runs a bot through a vulnerable PHP page. With Torju, both wget and the bot are blocked.](docs/demo/demo.gif)

Someone gets in through a website, and wants to download their bot and run it. If Torju guards
the service behind it, they can do neither. The kernel refuses before the program starts, rather
than killing it afterwards. The [recording](docs/demo/guest.sh) runs in a disposable VM. Its
website is a PHP page that stands in for an exploit such as PHP2Shell, and the bot is harmless.

- **Web servers, such as nginx and Apache, and PHP are guarded at once**, without any
  configuration.
- **Node.js, Java, Python, Ruby, Go and others**: any application that runs as a systemd service,
  such as an Express or Next.js server, is guarded once you
  [name its service](#a-nodejs-application). You can also limit it to the programs that it needs.
- **Everything else is left alone**: your shell, installers, builds, cron jobs.
- **Containers are not guarded**, and neither is a web server inside one.

> [!WARNING]
> Torju is at an early stage. It raises the cost of an attack, but there are
> [known ways around it](docs/threat-model.md). Do not rely on it as your only
> protection, and try it on a test machine first.

## Which sites

A PHP site is guarded as soon as Torju is installed. A static site, such as a built React app, is
only files that nginx or Apache serves, and both are guarded. A site with a server of its own,
such as Express or Next.js, is a separate service, even if nginx passes the requests on to it: nginx
is guarded at once, but the application only once you name it. Finding services by their open port
is planned for version 0.5.

## What it does

Torju follows a service with everything it starts, directly or not, even if that detaches
itself. Web servers and PHP are in the mode `basic` after the installation. For any other
service, you [choose the mode](#configuration):

| What the service, or anything it started, tries | Rule | `basic` | `enforce` |
| --- | --- | --- | --- |
| Start a program in `/tmp`, `/var/tmp` or `/dev/shm` | `world-writable-dirs` | **blocked** | **blocked** |
| Start a program that only exists in memory | `memfd` | **blocked** | **blocked** |
| Start a program whose place cannot be determined | `unresolvable-path` | **blocked** | **blocked** |
| Start a download or network tool, such as `wget`, `curl` or `nc`, or the dynamic loader | `service-tools` | **blocked** | **blocked** |
| Start a shell or interpreter, such as `sh` or `python3` | `service-shells` | reported | **blocked** |
| Start any other program that you have not allowed | `not-allowed` | reported | **blocked** |
| Change a file that would let an attacker come back: SSH keys, cron jobs, systemd units, accounts, `sudo` rules and [others](torju/src/files.rs). Mount a filesystem, which could contain such files | `service-files` | **blocked** | **blocked** |

So in `basic`, a reverse shell or a downloaded script is only reported: many sites need a
shell, for `mail()` in PHP or for `exec()` in PHP and Node.js. [`enforce`](#configuration) blocks
them.

The [tests](tests/vm/php.sh) run commands like those reported after PHP2Shell
(CVE-2026-109618 and CVE-2026-109619) from PHP pages, with PHP-FPM and with
Apache. They do not run the exploit. Torju limits what an attacker can start and change, but
code that runs inside the service itself, such as a web shell in PHP, can still read files and
change those of the site. Install the updates too.

## Requirements

- Debian 12 or 13, Ubuntu 22.04 or 24.04, or RHEL, AlmaLinux or Rocky Linux 9 or 10, on
  x86-64. Others can work too, if they have systemd 249 or newer, glibc 2.34 or newer, and a
  kernel with `CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y`. The tests run on Linux 5.14 (the
  kernel of AlmaLinux 9), 5.15, 6.1, 6.8, 6.12, 6.18 and 7.4.
- `bpf` listed in `/sys/kernel/security/lsm`. If it is missing, add it to the
  `lsm=` kernel parameter and reboot. Torju prints the exact value to use.
  Debian 13, and RHEL 9 and 10, need no change.

A kernel that is older than 6.1.54 and fully preemptible, such as `linux-lowlatency`, can
[skip checks under load](docs/threat-model.md#limitations). Torju warns about it.

## Install

### Debian and Ubuntu

For Debian 12, Ubuntu 22.04 and newer, on x86-64:

```sh
curl -fLO https://github.com/clsouto/torju/releases/latest/download/torju_amd64.deb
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

**From 0.3 or older:** a configuration of that version is not used any more, see the
[changelog](CHANGELOG.md). The defaults apply until you replace it.

To remove it: `sudo apt remove torju`. With `purge` instead of `remove`, this also
deletes `/etc/torju/config.toml`, even if a Torju installed by hand uses it.

### Other distributions

For RHEL, AlmaLinux and Rocky Linux 9 and 10, and others with glibc 2.34 or
newer, on x86-64. SELinux can stay on. RHEL 8 is too old.

```sh
curl -fLO https://github.com/clsouto/torju/releases/latest/download/torju-x86_64-linux.tar.gz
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

**From 0.3 or older**, also replace `/etc/torju/config.toml` with the new `config.toml`, or with
a [configuration](#configuration) of your own. The old one is not used any more.

### Check that it works

This copy of `bash` has a name that counts as PHP. Without Torju, it can start `curl`:

```console
$ sudo cp /bin/bash /usr/local/sbin/php-fpm-test
$ /usr/local/sbin/php-fpm-test -c 'curl --version'
/usr/local/sbin/php-fpm-test: line 1: /usr/bin/curl: Permission denied
$ sudo journalctl -u torju -o cat -n 2
torju: a web server or PHP was not allowed to start /usr/bin/curl (service-tools). It is in no unit, so nothing can be allowed for it
{"time":"2026-12-30T09:30:00.000Z","event":"exec","action":"block","rule":"service-tools","service":null,"mode":"basic","path":"/usr/bin/curl","path_truncated":false,"pid":4242,"comm":"php-fpm-test","ppid":4200,"parent_comm":"bash","uid":1000,"gid":1000}
$ sudo rm /usr/local/sbin/php-fpm-test
```

`sudo torju check` shows which web servers and PHP versions Torju has found.

**If something you need is blocked**, the log says so, and what to add to the configuration to
allow it. `sudo systemctl stop torju` lifts every restriction immediately.

### Check the download

This is optional. Each release has a `SHA256SUMS` file, and a signed proof that
GitHub built the files from this repository. With the
[GitHub CLI](https://cli.github.com) 2.67 or newer (`gh --version`):

```sh
gh attestation verify torju_amd64.deb --repo clsouto/torju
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

Torju needs none for web servers and PHP. To guard another service, such as
[an application on Node.js](#a-nodejs-application), Java, Python, Ruby or Go, or to allow something,
name the systemd service in `/etc/torju/config.toml`:

```toml
[service."php8.4-fpm"]
mode = "enforce"
allow = ["/usr/bin/sh", "/usr/sbin/sendmail"]

[service.control-panel]
mode = "learn"
allow-write = ["/etc/cron.d/"]
```

| Key | Meaning |
| --- | --- |
| `mode` | `"learn"` only reports. `"basic"` blocks what attackers do first, and reports the rest. `"enforce"` blocks everything that is not allowed. `"off"` does nothing |
| `allow` | Programs that the service and everything it starts may start. A script needs its interpreter too |
| `allow-write` | Protected files or directories that the service may change |

There is nothing else to set. A named service is guarded from its start. What systemd itself
starts for it always runs, and the program in `ExecStart=` may start itself again, unless it is a
shell or a download tool. SSH, user sessions and container runtimes are never guarded, even if you
name them.

Changes apply at once, and the log says if something is wrong. A file with an error is not used:
the last valid configuration stays. `sudo torju check FILE` checks a file before you
install it.

### A Node.js application

This is the same for Express, Next.js and any other server on Node.js. Here, systemd runs it as
`myapp.service`:

```ini
[Service]
User=myapp
WorkingDirectory=/srv/myapp
ExecStart=/usr/bin/node server.js
```

Start with `basic`. It blocks download tools and programs in `/tmp`, for example, and reports what
else the application starts:

```toml
[service.myapp]
mode = "basic"
```

Once you know [what it needs](#limit-a-service-to-what-it-needs), change the section to `enforce`.
This application converts videos, so it may start `ffmpeg`, and no other program. If yours starts
none, leave `allow` out:

```toml
[service.myapp]
mode = "enforce"
allow = ["/usr/bin/ffmpeg"]
```

- `node` itself needs no entry, so the application can still use several processors. But an attacker
  can start `node` too, [with any code](docs/threat-model.md#known-gaps).
- Name `node` directly in `ExecStart=`, as above. With `npm start` there, `enforce` blocks `node`
  until you allow it, and the shell that `npm` uses.

For Java, Python, Ruby and Go, name the service in the same way.

### Limit a service to what it needs

1. Give it `mode = "basic"`, then restart and reload the service. Some programs only run then.
2. Use it for some days. This shows what `enforce` would block, once for each program:
   `sudo journalctl -u torju -o cat | grep '"action":"alert"'`
3. Add what it needs to `allow`, and change the mode to `"enforce"`.
4. Look at the log again after the next updates, reboots and crashes.

The last step matters because `learn` and `basic` only report what runs during that time. Some
programs only run in rare cases: MariaDB, for example, starts `/usr/bin/mariadb-admin` only after a
crash. Under `enforce`, they are blocked, and the log says what to add.

A program can only be allowed if root owns it and all directories above it, and nobody else can
write to them. Otherwise, an attacker could replace it. `torju check` says what to change.

## Documentation

- [Architecture](docs/architecture.md): how it works, and why it is built this way
- [Threat model](docs/threat-model.md): what it protects against, and known gaps
- [Contributing](CONTRIBUTING.md): project rules and development setup
- [Security policy](SECURITY.md): how to report a vulnerability

Ideas for later are in [docs/ideas](docs/ideas), and [SPEC.md](SPEC.md) says what comes next:
finding every service that listens on a port, and commands to see what a service does and to
allow it.

## Related projects

[Falco](https://falco.org) and [Tracee](https://github.com/aquasecurity/tracee)
focus on detection, [Tetragon](https://tetragon.io) on observability and
enforcement with a Kubernetes focus, and [Kunai](https://github.com/kunai-project/kunai)
on threat-hunting telemetry. [Shirudo](https://github.com/shirudo-dev/shirudo)
deploys shields written for specific vulnerabilities until a patch is installed.
Torju aims to be a small tool that protects the services of a
single server as soon as it is installed.

## License

The userspace agent and shared code are licensed under [MIT](LICENSE-MIT) or
[Apache-2.0](LICENSE-APACHE), at your option. The eBPF programs in
`torju-ebpf` are licensed under [MIT](LICENSE-MIT) or [GPL-2.0](LICENSE-GPL2),
because the kernel only gives GPL-compatible programs access to the features
they need.
