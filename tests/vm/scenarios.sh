#!/usr/bin/env bash
# End-to-end scenarios. Runs as root inside the VM started by run.sh.
set -uo pipefail

[ "$(systemd-detect-virt 2>/dev/null)" != none ] && grep -q virtme /proc/cmdline || {
    echo "refusing to run outside of the test VM, use tests/vm/run.sh" >&2
    exit 1
}

here=$(dirname "$(readlink -f "$0")")
linedr=$1
work=/run/linedr-test
failures=0
agent=

mkdir -p $work
# The VM shares the host's files read-only, so give it its own writable ones.
for dir in /tmp /var/tmp /dev/shm /opt /mnt; do
    mount -t tmpfs -o mode=1777 tmpfs $dir
done
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
cp "$here/payload.py" $work/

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
as_user() { setpriv --reuid 65534 --regid 65534 --clear-groups "$@"; }
payload() { python3 $work/payload.py "$@"; }

start() {
    : >$work/events
    "$linedr" "$@" run >$work/events 2>$work/log &
    agent=$!
    for _ in $(seq 50); do grep -q 'protection active' $work/log && return; sleep 0.1; done
    echo "the agent did not start:"; cat $work/log
    exit 1
}
stop() { kill $agent; wait $agent; }

for dir in /tmp /var/tmp /dev/shm /opt /mnt; do cp /usr/bin/true $dir/x; done
printf '#!/bin/sh\nexit 0\n' >/tmp/script; chmod +x /tmp/script
ln -s /tmp/x /opt/link

bundle=/run/linedr-bundle
mkdir -p $bundle/rootfs/bin
cp /bin/busybox $bundle/rootfs/bin/
(cd $bundle && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"/"\/bin\/busybox", "true"/' config.json)
container() { runc run --no-pivot --bundle $bundle linedr-test; }

# Without these, a "denied" check below could pass for an unrelated reason.
echo "== control: everything works without the agent"
for dir in /tmp /var/tmp /dev/shm; do allowed "$dir/x" as_user $dir/x; done
allowed "script" /tmp/script
allowed "deleted file" payload deleted /tmp
allowed "memfd as root" payload memfd x
allowed "memfd as user" as_user python3 $work/payload.py memfd x
allowed "path longer than PATH_MAX" payload long_path /opt
allowed "container" container || true
container 2>&1 | tail -5

echo "== default policy"
start
allowed "programs elsewhere run" /opt/x
for dir in /tmp /var/tmp /dev/shm; do
    denied "root cannot run $dir/x" $dir/x
    denied "users cannot run $dir/x" as_user $dir/x
done
denied "script with a shebang in /tmp" /tmp/script
denied "symbolic link to /tmp" /opt/link
denied "relative path" sh -c 'cd /tmp && exec ./x'
denied "/proc/self/root prefix" /proc/self/root/tmp/x
denied "deleted file in /tmp" payload deleted /tmp
denied "chroot into a parent of /tmp" chroot / /tmp/x
denied "memfd as root" payload memfd x
denied "memfd as user" as_user python3 $work/payload.py memfd x
denied "memfd named like a system program" payload memfd /usr/bin/true
denied "path longer than PATH_MAX" payload long_path /opt
logged "event for /tmp" '"action":"block","rule":"world-writable-dirs","path":"/tmp/x"'
logged "event for a user" '"path":"/tmp/x".*"uid":65534'
logged "event for memfd" '"rule":"memfd","path":"/memfd:x \(deleted\)".*"comm":"python3"'
logged "event for the long path" '"rule":"unresolvable-path"'

echo "== container runtime"
allowed "runc can start a container" container

echo "== race: blocked and harmless programs on every CPU"
hammer() { local n=0; for _ in $(seq 100); do "$1" 2>/dev/null && n=$((n + 1)); done; echo $n >"$2"; }
for i in $(seq 8); do
    hammer /tmp/x $work/bad.$i & pids[i]=$!
    hammer /opt/x $work/good.$i & pids[i + 8]=$!
done
wait "${pids[@]}"
total() { cat "$@" | awk '{ n += $1 } END { print n }'; }
[ "$(total $work/bad.*)" = 0 ] && pass "800 blocked runs, none got through" || fail "some blocked programs ran"
[ "$(total $work/good.*)" = 800 ] && pass "800 harmless runs, none were denied" || fail "some harmless programs were denied"

echo "== known gaps"
known_gap "interpreter given a script" sh /tmp/script
known_gap "dynamic loader given a program" /lib64/ld-linux-x86-64.so.2 /tmp/x
known_gap "bind mount of /tmp in a user namespace" as_user unshare -rm sh -c 'mount --bind /tmp /mnt && /mnt/x'

stop
allowed "stopping the agent lifts the block" /tmp/x

echo "== custom policy"
mkdir -p /tmp/ci
cp /usr/bin/true /tmp/ci/x
cp /usr/bin/true /opt/xy
cat >$work/config.toml <<'EOF'
[builtin]
memfd = "alert"
[[rule]]
name = "ci"
path = "/tmp/ci/"
action = "allow"
[[rule]]
name = "exact"
path = "/opt/x"
action = "block"
[[rule]]
name = "watch"
path = "/var/tmp/"
action = "alert"
EOF
start --config $work/config.toml
allowed "allow rule inside a blocked directory" /tmp/ci/x
denied "rest of the blocked directory" /tmp/x
denied "exact rule" /opt/x
allowed "exact rule does not match longer names" /opt/xy
allowed "alert rule does not block" /var/tmp/x
allowed "memfd in alert mode" payload memfd x
logged "alert event" '"action":"alert","rule":"watch","path":"/var/tmp/x"'
stop

echo
if [ $failures = 0 ]; then echo "ALL SCENARIOS PASSED"; else echo "$failures SCENARIOS FAILED"; exit 1; fi
