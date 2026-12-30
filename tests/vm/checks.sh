# Checks for the tests in VMs, with virtme and with systemd. Needs these variables:
#   work     a directory for the output of the agent, in `events` and `log`
#   config   the configuration of the agent
#   agent    not empty while the agent runs
failures=0

pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; failures=$((failures + 1)); }
allowed() {
    local name=$1 status
    shift
    "$@" >/dev/null 2>&1
    status=$?
    if [ $status = 0 ]; then pass "$name"; else fail "$name (was denied, status $status)"; fi
}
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

# Replaces the configuration with what it reads. If the agent runs, this waits until it
# has reacted.
configure() {
    local before
    before=$(reactions)
    cat >$config.new && mv $config.new $config
    [ -z "$agent" ] || for _ in $(seq 50); do [ "$(reactions)" != "$before" ] && return; sleep 0.1; done
}
# Whether the copy contains this, or does soon. The agent writes it after everything else.
copied() {
    for _ in $(seq 50); do grep -qF -- "$1" $state/config.toml 2>/dev/null && return; sleep 0.1; done
    return 1
}
# The same for what `torju check` says. It gets some of that from a file of the agent.
check_says() {
    for _ in $(seq 25); do "$torju" check 2>&1 >/dev/null | grep -E -- "$1" >/dev/null && return; sleep 0.2; done
    return 1
}
check_says_nothing() { ! "$torju" check 2>&1 >/dev/null | grep -E -- "$1"; }
reactions() { cat $work/log 2>/dev/null | grep -cE 'the configuration was changed|Still using|stay as they were'; }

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
