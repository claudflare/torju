# Idea: restrict where a service connects

Status: an idea, without a release. Moved here from [the spec](../../SPEC.md), which must not make it harder.

## Problem

Torju limits what a hacked service can start and change. The code inside the service can still open
connections itself. A web shell in PHP can download files with `copy()`, send out the
database, or attack other servers. If a shell is allowed, `/dev/tcp` in bash gives the attacker
a reverse shell without another program.

## Idea

Most services connect to a few fixed places: a database, a mail server, an API. Torju could learn where each
service connects, and then restrict it, like the programs that it starts:

- The same modes: `learn` reports, `enforce` blocks what is not allowed.
- The same commands: `torju status` shows the connections that were seen, and `torju enforce` proposes them.
- One more key in the configuration, for example `allow-connect`.

## What it would stop

- Reverse shells and connections to command-and-control servers.
- Downloads by the service itself, without `wget` or `curl`.
- Attacks on other servers in the same network, and sending out data to a place of the attacker's choice.

## Open questions

- **Names or addresses?** The kernel sees addresses. APIs and content delivery networks change theirs all
  the time, and many sites share one.
- **DNS** can carry data by itself, and nearly every service needs it. A local resolver hides who asked.
- **Applications that connect anywhere on purpose**, such as WordPress for updates, webhooks and link previews. Is a
  restriction to ports, or to "nothing in the private network", enough for them?
- **Default**: can `basic` block anything here without breaking a site?
- **Replies**: connections that a service accepts must never be affected.
- **Hooks**: `socket_connect` and `socket_sendmsg` see most of it. What about io_uring, raw sockets, and sockets that were passed
  on by another process?
- **Cost** for a busy proxy that opens a connection for each request.
