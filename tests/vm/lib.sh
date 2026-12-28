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

# Like `denied`, for the loader. Also expects a new event with this rule and path from the
# loader, because the check could otherwise pass for an unrelated reason. The variable `comm`
# is the start of the loader's name, if it is not `ld-`.
loader_denied() {
    local name=$1 rule=$2 path=$3 seen pattern
    shift 3
    seen=$(wc -l <$work/events)
    if "$@" >/dev/null 2>&1; then fail "$name (was allowed)"; return; fi
    pattern="\"event\":\"exec\",\"action\":\"block\",\"rule\":\"$rule\",\"path\":\"$path\".*\"comm\":\"${comm:-ld-}"
    for _ in $(seq 30); do
        tail -n +$((seen + 1)) $work/events | grep -E "$pattern" >/dev/null && { pass "$name"; return; }
        sleep 0.1
    done
    fail "$name (no new event matching $pattern)"
}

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
stop() { kill $agent; wait $agent; }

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
