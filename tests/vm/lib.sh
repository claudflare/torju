# Shared by the test scripts that run as root inside the VM started by run.sh.
# Usage: SCRIPT TORJU_BINARY
set -uo pipefail

[ "$(systemd-detect-virt 2>/dev/null)" != none ] && grep -q virtme /proc/cmdline || {
    echo "refusing to run outside of the test VM, use tests/vm/run.sh" >&2
    exit 1
}

here=$(dirname "$(readlink -f "$0")")
torju=$1
work=/run/torju-test
failures=0
agent=

mkdir -p $work
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; failures=$((failures + 1)); }
allowed() { local name=$1; shift; if "$@" >/dev/null 2>&1; then pass "$name"; else fail "$name (was denied)"; fi; }
# A program that is missing (127) or takes too long (124) was not denied.
denied() {
    local name=$1 status
    shift
    "$@" >/dev/null 2>&1
    status=$?
    case $status in
    0) fail "$name (was allowed)" ;;
    124 | 127) fail "$name (was not denied, status $status)" ;;
    *) pass "$name (status $status)" ;;
    esac
}
# Documented gaps. If one starts being denied, update docs/threat-model.md.
known_gap() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "gap   $name"; else fail "$name is now denied, update the docs"; fi; }
logged() {
    local name=$1 pattern=$2
    for _ in $(seq 30); do grep -qE "$pattern" $work/events && { pass "$name"; return; }; sleep 0.1; done
    fail "$name (no event matching $pattern)"
}

# The agent keeps its files here.
state=/var/lib/torju
mkdir -p $state && mount -t tmpfs -o mode=700 tmpfs $state

# These VMs do not run systemd. A unit is a control group with its name, and `systemctl`
# is a script that answers from files.
units=$work/units
groups=/sys/fs/cgroup
fake_systemd() {
    mkdir -p $units /run/systemd/generator
    mountpoint -q $groups || mount -t cgroup2 cgroup2 $groups
    mountpoint -q /usr/local/sbin || mount -t tmpfs -o mode=755 tmpfs /usr/local/sbin
    cat >/usr/local/sbin/systemctl <<EOF
#!/bin/bash
[ ! -e $work/systemd-is-down ] || exit 1
echo "\$*" >>$work/asked
for argument in "\$@"; do
    case \$argument in
    list-unit-files) for unit in $units/*; do echo "\${unit##*/} static -"; done; exit ;;
    *.service)
        if [ -e "$units/\$argument" ]; then cat "$units/\$argument"
        else printf 'Id=%s\\nNames=%s\\nLoadState=not-found\\nActiveState=inactive\\n' "\$argument" "\$argument"; fi
        echo ;;
    esac
done
EOF
    chmod +x /usr/local/sbin/systemctl
}
# Usage: unit NAME PROGRAM [PROPERTY]...
unit() {
    local name=$1 program=$2
    shift 2
    mkdir -p $groups/$name.service
    {
        printf '%s\n' "Id=$name.service" "Names=$name.service" LoadState=loaded ActiveState=active \
            "ControlGroup=/$name.service" "ExecStart={ path=$program ; argv[]=$program ; }" "$@"
    } >$units/$name.service
}
# Another name for a unit.
alias_of() { ln -sfn "$2.service" "$units/$1.service"; }
# Runs a program as a part of a unit: in_unit NAME PROGRAM [ARGUMENT]...
in_unit() { (echo $BASHPID >"$groups/$1.service/cgroup.procs" && shift && exec "$@"); }
# What systemd does when it reads the unit files again.
daemon_reload() { rm -rf /run/systemd/generator; mkdir /run/systemd/generator; }

# Replaces the configuration with what it reads. If the agent runs, this waits until it
# has reacted.
config=/etc/torju/config.toml
mkdir -p ${config%/*} && mount -t tmpfs tmpfs ${config%/*}
configure() {
    local before
    before=$(reactions)
    cat >$config.new && mv $config.new $config
    [ -z "$agent" ] || for _ in $(seq 50); do [ "$(reactions)" != "$before" ] && return; sleep 0.1; done
}
reactions() { cat $work/log 2>/dev/null | grep -cE 'the configuration was changed|Still using|stay as they were'; }

start() {
    : >$work/events
    "$torju" "$@" run >$work/events 2>$work/log &
    agent=$!
    # Without KVM, the kernel takes seconds to verify the programs.
    for _ in $(seq 200); do
        grep -q 'protection active' $work/log && return
        kill -0 $agent 2>/dev/null || break
        sleep 0.1
    done
    echo "the agent did not start:"; cat $work/log
    exit 1
}
stop() { kill $agent; wait $agent; agent=; }
nothing_logged() {
    sleep 0.3
    if [ -s $work/events ]; then fail "$1, but there are events:"; head -5 $work/events; else pass "$1"; fi
}
# Waits until the log has a line with this pattern.
said() {
    for _ in $(seq 50); do grep -qE -- "$1" $work/log && return; sleep 0.1; done
    return 1
}
# The same for a check. Shows the log if there is none.
reported() {
    if said "$2"; then pass "$1"; else fail "$1 (nothing in the log matches $2):"; sed 's/^/      /' $work/log; fi
}
not_reported() { if grep -E -- "$2" $work/log; then fail "$1"; else pass "$1"; fi; }

# Runs a service that waits before it runs a command, and reports whether that worked:
# waiting SERVICE COMMAND, and later `it_ran`.
waiting() {
    rm -f $work/go $work/result
    "$1" -c "until [ -e $work/go ]; do sleep 0.1; done; $2 && touch $work/result" >/dev/null 2>&1 &
    waiting=$!
}
it_ran() { touch $work/go; wait $waiting; [ -e $work/result ]; }
# A program of a filesystem that is not mounted any more. It exists for as long as this
# script runs.
unmounted_program() {
    mkdir -p $work/gone && mount -t tmpfs tmpfs $work/gone &&
        cp /usr/bin/true $work/gone/x && exec {gone}<$work/gone/x && umount -l $work/gone &&
        unmounted=/proc/$$/fd/$gone
}

tracing=/sys/kernel/tracing
# Records which files the agent opens from now on, except directories. inotify and
# fanotify do not report files that are opened with O_PATH.
watch_opens() {
    local directory
    directory=$(python3 -c 'import os; print(os.O_DIRECTORY)')
    [ -e $tracing/trace ] || mount -t tracefs tracefs $tracing
    [ -e $tracing/events/torju ] && echo 0 >$tracing/events/torju/opens/enable
    echo 'p:torju/opens do_sys_openat2 name=+0($arg2):ustring flags=+0($arg3):x64' >$tracing/kprobe_events &&
        echo "common_pid == $agent && !(flags & $directory)" >$tracing/events/torju/opens/filter &&
        echo >$tracing/trace &&
        echo 1 >$tracing/events/torju/opens/enable ||
        fail "the files that the agent opens can be recorded"
}
# The last part of their paths, because the agent opens one part after the other.
opened() { sed -n 's/.* name="\{0,1\}\([^"]*\)"\{0,1\} flags=.*/\1/p' $tracing/trace; }
opened_times() { [ "$(opened | grep -cxF -- "$1")" = "$2" ]; }
# Shows what was opened if there is something.
nothing_opened() {
    local name=$1 names
    names=$(opened | sort | uniq -c)
    if [ -z "$names" ]; then pass "$name"; else fail "$name, but these were, with the number of times:"; echo "$names"; fi
}

# Whether this VM runs that part of the script. run.sh starts a VM for each `part`, and
# without one, everything runs.
part=
parts=0
runs() { [ "${part:-$1}" = "$1" ] && parts=$((parts + 1)); }

finish() {
    echo
    # A misspelled part must not look like a success.
    [ $parts != 0 ] || [ -z "$part" ] || fail "there is no part $part"
    if [ $failures = 0 ]; then echo "ALL SCENARIOS PASSED"; else echo "$failures SCENARIOS FAILED"; exit 1; fi
}
