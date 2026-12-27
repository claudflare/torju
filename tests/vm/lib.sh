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
denied() { local name=$1; shift; if "$@" >/dev/null 2>&1; then fail "$name (was allowed)"; else pass "$name"; fi; }
# Documented gaps. If one starts being denied, update docs/threat-model.md.
known_gap() { local name=$1; shift; if "$@" >/dev/null 2>&1; then echo "gap   $name"; else fail "$name is now denied, update the docs"; fi; }
logged() {
    local name=$1 pattern=$2
    for _ in $(seq 30); do grep -qE "$pattern" $work/events && { pass "$name"; return; }; sleep 0.1; done
    fail "$name (no event matching $pattern)"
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
