# Shared by the scenarios that need systemd. See tests/systemd/run.sh.
set -uo pipefail

grep -q 'torju\.part=' /proc/cmdline && [ "$(systemd-detect-virt)" != none ] || {
    echo "refusing to run outside of the test VM, use tests/systemd/run.sh" >&2
    exit 1
}
tests=/opt/torju-test
work=/run/torju-test
config=/etc/torju/config.toml
torju=/usr/local/sbin/torju
agent=
mkdir -p $work
ln -sf ../torju-test.events $work/events
ln -sf ../torju-test.log $work/log
version=$(systemctl --version | awk 'NR == 1 { print $2 }' | grep -o '^[0-9]*')
source $tests/checks.sh
echo "systemd $version, Linux $(uname -r)"

start() {
    : >$work/events
    : >$work/log
    if systemctl start torju; then agent=yes; return; fi
    echo "the agent did not start:"; cat $work/log
    journalctl -u torju -n 20 --no-pager -o cat
    exit 1
}
stop() { systemctl stop torju; agent=; }
# Creates a unit from what it reads.
service() { cat >/etc/systemd/system/$1.service; }

# These services do what `ask` tells them, see app.py.
# Usage: ask SERVICE PROGRAM [ARGUMENT]...     (fails if the service cannot start it)
asked=0
ask() {
    local directory=$work/$1 result
    shift
    asked=$((asked + 1))
    echo "$*" >"$directory/$asked.new"
    mv "$directory/$asked.new" "$directory/$asked.command"
    for _ in $(seq 100); do
        if [ -e "$directory/$asked.result" ]; then
            result=$(<"$directory/$asked.result")
            return "$result"
        fi
        sleep 0.1
    done
    return 124
}
# Usage: app NAME [LINE OF THE UNIT]...     (creates such a service)
app() {
    { printf '%s\n' '[Service]' "ExecStart=/usr/bin/python3 $tests/app.py $work/$1" "${@:2}"; } | service "$1"
}
# Starts such a service, or restarts it, and waits until it is ready.
# Usage: ready SERVICE start|restart
ready() {
    local file=${work:?}/${1:?}/ready
    [ ! -e "$file" ] || unlink "$file"
    systemctl "$2" "$1" || return 1
    for _ in $(seq 100); do
        [ ! -e "$file" ] || return 0
        is_active "$1" || return 1
        sleep 0.1
    done
    return 124
}
# The programs that a service could not start, once each.
blocked() {
    sleep 0.3
    python3 -c '
import json, sys
paths = set()
for line in open(sys.argv[2]):
    event = json.loads(line)
    if event["service"] == sys.argv[1] and event["action"] == "block" and event["event"] == "exec":
        paths.add(event["path"])
print("\n".join(sorted(paths)))' "$1" $work/events || echo "the events cannot be read"
}
# Allows what a service needs, as an administrator would do it: allow what was blocked, and
# try again. Leaves the list in `programs`.
# Usage: allow_what_is_blocked SERVICE [COMMAND THAT STARTS IT]...
allow_what_is_blocked() {
    local name=$1 more round
    shift
    [ $# != 0 ] || set -- systemctl restart "$name"
    programs=()
    for round in $(seq 15); do
        mapfile -t more < <(blocked "$name")
        mapfile -t programs < <(printf '%s\n' "${programs[@]}" "${more[@]}" | grep . | sort -u)
        section "$name" enforce "${programs[@]}" | configure
        : >$work/events
        systemctl reset-failed "$name" 2>/dev/null
        "$@" 2>/dev/null && [ -z "$(blocked "$name")" ] && break
    done
    echo "      after $round rounds: ${programs[*]}"
}
nothing_blocked() {
    local paths
    paths=$(blocked "$2")
    if [ -z "$paths" ]; then pass "$1"; else fail "$1, but these were blocked:"; echo "$paths"; fi
}
# Prints a section: section SERVICE MODE [ALLOWED PROGRAM]...
section() {
    local name=$1 mode=$2
    shift 2
    printf '[service."%s"]\nmode = "%s"\nallow = [\n' "$name" "$mode"
    [ $# = 0 ] || printf '    "%s",\n' "$@"
    printf ']\n'
}
is_active() { [ "$(systemctl is-active "$1")" = active ]; }
