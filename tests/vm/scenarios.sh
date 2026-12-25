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
mkdir -p /tmp/ci /tmp/fake/tmp/ci
cp /bin/busybox /tmp/busybox
cp /bin/busybox /tmp/fake/tmp/ci/busybox
in_chroot() { as_user unshare -r chroot "$1" "$2" true; }
in_bind_mount() { as_user unshare -rm sh -c 'mount --rbind /tmp /mnt && /mnt/x'; }
mkdir -p /tmp/nested /tmp/sub
mount -t tmpfs tmpfs /tmp/nested
cp /bin/busybox /usr/bin/true /tmp/nested/
cp /usr/bin/true /tmp/sub/
in_nested_bind_mount() { as_user unshare -rm sh -c 'mount --bind /tmp/nested /mnt && /mnt/true'; }
in_overlay() {
    as_user unshare -rm sh -c 'mount -t tmpfs tmpfs /mnt && mkdir /mnt/e /mnt/m &&
        mount -t overlay -o lowerdir=/tmp/sub:/mnt/e overlay /mnt/m && /mnt/m/true'
}

echo "== control: everything works without the agent"
for dir in /tmp /var/tmp /dev/shm; do allowed "$dir/x" as_user $dir/x; done
allowed "script" /tmp/script
allowed "deleted file" payload deleted /tmp
allowed "memfd as root" payload memfd x
allowed "memfd as user" as_user python3 $work/payload.py memfd x
allowed "path longer than PATH_MAX" payload long_path /opt
allowed "container" container
allowed "symbolic link" /opt/link
allowed "relative path" sh -c 'cd /tmp && exec ./x'
allowed "/proc/self/root prefix" /proc/self/root/tmp/x
allowed "memfd named like a system program" payload memfd /usr/bin/true
allowed "chroot to /tmp" in_chroot /tmp /busybox
allowed "chroot that imitates an allowed path" in_chroot /tmp/fake /tmp/ci/busybox
allowed "chroot to a filesystem below /tmp" in_chroot /tmp/nested /busybox
allowed "bind mount of /tmp" in_bind_mount
allowed "detached mount" payload detached_mount /tmp
allowed "detached mount as user" as_user unshare -rm python3 $work/payload.py detached_mount /tmp
allowed "unmounted filesystem" payload unmounted /tmp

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
denied "chroot to /tmp" in_chroot /tmp /busybox
denied "chroot to a filesystem below /tmp" in_chroot /tmp/nested /busybox
denied "bind mount of /tmp" in_bind_mount
denied "detached mount" payload detached_mount /tmp
denied "detached mount as user" as_user unshare -rm python3 $work/payload.py detached_mount /tmp
denied "unmounted filesystem" payload unmounted /tmp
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
known_gap "new filesystem in a user namespace" as_user unshare -rm sh -c 'mount -t tmpfs tmpfs /mnt && cp /usr/bin/true /mnt/y && /mnt/y'
known_gap "overlay in a user namespace" in_overlay
known_gap "bind mount of a filesystem below /tmp" in_nested_bind_mount

stop
allowed "stopping the agent lifts the block" /tmp/x

echo "== custom policy"
mkdir -p /opt/uploads /mnt/volume
cp /usr/bin/true /opt/uploads/x
mount --bind /opt/uploads /mnt/volume
ln -s /run/linedr-late /run/linedr-link
# A copy that belongs to root, as container runtimes do.
cp "$(readlink -f /usr/bin/python3)" /opt/trusted
cp /usr/bin/true /tmp/ci/x
cp /usr/bin/true /opt/xy
cp /usr/bin/true /tmp/tool
cp /bin/busybox /opt/busybox
mkdir -p /run/linedr-rel1 /run/linedr-rel2
cp /usr/bin/true /run/linedr-rel2/x
ln -s linedr-rel1 /run/linedr-current
cat >$work/config.toml <<'EOF'
[builtin]
trusted-runtimes = ["/opt/trusted"]
[[rule]]
name = "ci"
path = "/tmp/ci/"
action = "allow"
[[rule]]
name = "tool"
path = "/tmp/tool"
action = "allow"
[[rule]]
name = "exact-static"
path = "/opt/busybox"
action = "block"
[[rule]]
name = "release"
path = "/run/linedr-current/"
action = "block"
[[rule]]
name = "exact"
path = "/opt/x"
action = "block"
[[rule]]
name = "uploads"
path = "/opt/uploads/"
action = "block"
[[rule]]
name = "late"
path = "/run/linedr-link/"
action = "block"
[[rule]]
name = "reckless"
path = "/usr/"
action = "block"
[[rule]]
name = "watch"
path = "/var/tmp/"
action = "alert"
EOF
start --config $work/config.toml
allowed "allow rule inside a blocked directory" /tmp/ci/x
denied "rest of the blocked directory" /tmp/x
allowed "allow rule for one program in a blocked directory" /tmp/tool
denied "exact rule" /opt/x
denied "exact rule through chroot" in_chroot /opt /busybox
allowed "exact rule does not match longer names" /opt/xy
allowed "alert rule does not block" /var/tmp/x
denied "chroot that imitates an allowed path" in_chroot /tmp/fake /tmp/ci/busybox
denied "blocked directory mounted elsewhere" /mnt/volume/x
denied "memfd from an untrusted caller" payload memfd x
allowed "memfd from a trusted caller" /opt/trusted $work/payload.py memfd x
denied "memfd from a trusted caller run by a user" as_user /opt/trusted $work/payload.py memfd x
allowed "unmounted filesystem from a trusted caller" /opt/trusted $work/payload.py unmounted /mnt
denied "unmounted filesystem from an untrusted caller" payload unmounted /mnt
ln -sfn linedr-rel2 /run/linedr-current; sleep 3
denied "link of a rule that was changed" /run/linedr-current/x
mkdir -p /run/linedr-late && cp /usr/bin/true /run/linedr-late/x
denied "directory created after the start, through a link" /run/linedr-link/x
grep -q 'could make this machine unusable' $work/log && pass "blocking /usr is refused" || fail "blocking /usr is refused"
logged "alert event" '"action":"alert","rule":"watch","path":"/var/tmp/x"'
kill -HUP $agent; sleep 0.2
denied "still active after SIGHUP" /tmp/x
stop

echo "== alert mode"
printf '[builtin]\nmemfd = "alert"\n' >$work/config.toml
start --config $work/config.toml
allowed "memfd in alert mode" payload memfd x
logged "alert for memfd" '"action":"alert","rule":"memfd"'
stop

echo "== nobody reads the events"
mkfifo $work/fifo
sleep 60 <>$work/fifo & reader=$!
"$linedr" --config /dev/null run >$work/fifo 2>$work/log & agent=$!
for _ in $(seq 50); do grep -q 'protection active' $work/log && break; sleep 0.1; done
python3 -c "
import subprocess, os
for _ in range(6000):
    try: os.posix_spawn(\"/tmp/x\", [\"x\"], {})
    except PermissionError: pass
"
denied "blocking continues" /tmp/x
timeout 3 cat <$work/fifo >/dev/null
sleep 3
grep -q 'events were lost' $work/log && pass "lost events are reported" || fail "lost events are reported"
SECONDS=0
stop
[ $SECONDS -le 4 ] && pass "the agent stops" || fail "the agent took $SECONDS s to stop"
kill $reader

echo "== service"
# A second systemd in its own PID namespace, since the VM does not boot one.
mount -t tmpfs tmpfs /etc/systemd/system
mount -t tmpfs tmpfs /usr/local/sbin
install -m 755 "$linedr" /usr/local/sbin/linedr
cp "$here/../../dist/linedr.service" /etc/systemd/system/
mkdir /etc/systemd/system/linedr.service.d
printf '[Service]\nStandardError=append:%s\n' $work/service.log >/etc/systemd/system/linedr.service.d/log.conf
unshare -pf --mount-proc env container=test /usr/lib/systemd/systemd --system --unit=basic.target >$work/systemd.log 2>&1 &
in_systemd() { nsenter -t "$(pgrep -f 'systemd --system --unit=basic' | tail -1)" -m -p -- "$@"; }
for _ in $(seq 60); do in_systemd systemctl list-units >/dev/null 2>&1 && break; sleep 1; done
allowed "the service starts" in_systemd timeout 90 systemctl start linedr
grep -qs 'protection active' $work/service.log || {
    in_systemd systemctl status linedr --no-pager
    tail -n 20 $work/systemd.log $work/service.log
}
denied "the service blocks /tmp" /tmp/x
denied "the service blocks chroot to /tmp" in_chroot /tmp /busybox
denied "the service blocks a bind mount of /tmp" in_bind_mount
allowed "container under the service" container

echo
if [ $failures = 0 ]; then echo "ALL SCENARIOS PASSED"; else echo "$failures SCENARIOS FAILED"; exit 1; fi
