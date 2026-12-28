#!/usr/bin/env bash
# End-to-end scenarios. Runs as root inside the VM started by run.sh.
#
# Usage: scenarios.sh TORJU_BINARY [rules|limits]
source "$(dirname "$0")/lib.sh"
part=${2:-}

# The VM shares the host's files read-only, so give it its own writable ones.
for dir in /tmp /var/tmp /dev/shm /opt /mnt; do
    mount -t tmpfs -o mode=1777 tmpfs $dir
done
cp "$here/payload.py" $work/

as_user() { setpriv --reuid 65534 --regid 65534 --clear-groups "$@"; }
payload() { python3 $work/payload.py "$@"; }

for dir in /tmp /var/tmp /dev/shm /opt /mnt; do cp /usr/bin/true $dir/x; done
printf '#!/bin/sh\nexit 0\n' >/tmp/script; chmod +x /tmp/script
ln -s /tmp/x /opt/link
# Deeper than the agent looks for the directory of a rule.
deep=$(printf '/d%.0s' $(seq 130))
for dir in /tmp /opt; do mkdir -p $dir$deep; cp /usr/bin/true $dir$deep/x; done
cp /bin/busybox /tmp$deep/
mkdir -m 777 /tmp/user

bundle=/run/torju-bundle
mkdir -p $bundle/rootfs/bin
cp /bin/busybox $bundle/rootfs/bin/
(cd $bundle && runc spec && sed -i 's/"terminal": true/"terminal": false/; s/"sh"/"\/bin\/busybox", "true"/' config.json)
container() { runc run --no-pivot --bundle $bundle torju-test; }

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
for dir in /tmp /opt; do
    allowed "path longer than PATH_MAX below $dir" payload long_path $dir
    allowed "130 directories below $dir" $dir$deep/x
done
allowed "path longer than PATH_MAX as user" as_user python3 $work/payload.py long_path /tmp/user
allowed "path longer than PATH_MAX, 130 directories" as_user python3 $work/payload.py long_path /tmp/user 130
allowed "130 directories below a chroot to /tmp" in_chroot /tmp $deep/busybox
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
allowed "unmounted filesystem below /opt" payload unmounted /opt

if runs rules; then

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
denied "path longer than PATH_MAX, 130 directories" payload long_path /tmp 130
denied "130 directories below /opt" /opt$deep/x
denied "130 directories below a chroot to /tmp" in_chroot /tmp $deep/busybox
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
ln -s /run/torju-late /run/torju-link
# A copy that belongs to root, as container runtimes do.
cp "$(readlink -f /usr/bin/python3)" /opt/trusted
cp /usr/bin/true /tmp/ci/x
cp /usr/bin/true /opt/xy
cp /usr/bin/true /opt/replaced
cp /usr/bin/true /tmp/tool
cp /bin/busybox /opt/busybox
mkdir -p /run/torju-rel1 /run/torju-rel2
cp /usr/bin/true /run/torju-rel1/x
cp /usr/bin/true /run/torju-rel2/x
ln -s torju-rel1 /run/torju-current
mkdir /opt/uploads/bin1 /opt/uploads/bin2
cp /usr/bin/true /opt/uploads/bin1/x
cp /usr/bin/true /opt/uploads/bin2/x
ln -s bin1 /opt/uploads/bin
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
path = "/run/torju-current/"
action = "block"
[[rule]]
name = "exact"
path = "/opt/x"
action = "block"
[[rule]]
name = "exact-replaced"
path = "/opt/replaced"
action = "block"
[[rule]]
name = "uploads"
path = "/opt/uploads/"
action = "block"
[[rule]]
name = "converters"
path = "/opt/uploads/bin/"
action = "allow"
[[rule]]
name = "late"
path = "/run/torju-link/"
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
# Like a package manager that updates itself, and goes on with the new program or the old one.
later='import runpy, sys, time; time.sleep(3); sys.argv = sys.argv[1:]; runpy.run_path(sys.argv[0], run_name="__main__")'
/opt/trusted -c "$later" $work/payload.py memfd x >/dev/null 2>&1 &
old_caller=$!
sleep 0.3
cp /opt/trusted /opt/trusted.new && mv /opt/trusted.new /opt/trusted
sleep 0.2
allowed "memfd from a trusted caller that was just replaced" /opt/trusted $work/payload.py memfd x
allowed "memfd from the one before, which still runs" wait $old_caller
denied "directory of a rule, through a link" /run/torju-rel1/x
allowed "other directory" /run/torju-rel2/x
allowed "allow rule inside a blocked directory, through a link" /opt/uploads/bin1/x
denied "other directory" /opt/uploads/bin2/x
denied "program that will be replaced" /opt/replaced
ln -sfn torju-rel2 /run/torju-current; ln -sfn bin2 /opt/uploads/bin
rm /opt/replaced; mkdir -p /opt/replaced/sub; cp /usr/bin/true /opt/replaced/sub/x
sleep 3
denied "link of a rule that was changed" /run/torju-current/x
allowed "its old target" /run/torju-rel1/x
allowed "link of an allow rule that was changed" /opt/uploads/bin/x
denied "its old target" /opt/uploads/bin1/x
allowed "program below a directory that replaced the program of a rule" /opt/replaced/sub/x
allowed "that is reported" grep -q '/opt/replaced is a directory' $work/log
mkdir -p /run/torju-late && cp /usr/bin/true /run/torju-late/x
denied "directory created after the start, through a link" /run/torju-link/x
grep -q 'could make this machine unusable' $work/log && pass "blocking /usr is refused" || fail "blocking /usr is refused"
[ -z "$(sort $work/log | uniq -d)" ] && pass "each problem is reported once" || fail "each problem is reported once"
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

fi
if runs limits; then

# Programs that are too deep, or whose path is too long, are always blocked and reported.
# If something still leads to a rule that blocks them, the event names that rule.
for mode in alert off; do
    echo "== unresolvable-path = \"$mode\""
    printf '[builtin]\nunresolvable-path = "%s"\n' $mode >$work/config.toml
    start --config $work/config.toml
    denied "130 directories below /tmp" /tmp$deep/x
    denied "130 directories below /tmp as a user" as_user /tmp$deep/x
    logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs","path":"/tmp/d/d/'
    denied "130 directories below /opt" /opt$deep/x
    logged "event for /opt" '"action":"block","rule":"unresolvable-path","path":"/opt/d/d/'

    denied "path longer than PATH_MAX below /tmp" payload long_path /tmp
    logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs","path":"",.*"uid":0'
    denied "path longer than PATH_MAX below /tmp as a user" as_user python3 $work/payload.py long_path /tmp/user
    logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs","path":"",.*"uid":65534'
    denied "path longer than PATH_MAX below /opt" payload long_path /opt
    logged "event for /opt" '"action":"block","rule":"unresolvable-path","path":"",.*"comm":"python3".*"uid":0'

    denied "path longer than PATH_MAX, 130 directories" as_user python3 $work/payload.py long_path /tmp/user 130
    logged "event for it" '"action":"block","rule":"unresolvable-path","path":"",.*"uid":65534'
    denied "130 directories below a chroot to /tmp" in_chroot /tmp $deep/busybox
    logged "event for it" '"action":"block","rule":"unresolvable-path","path":"/d/d/.*"uid":65534'

    # The setting applies to everything else.
    allowed "unmounted filesystem" payload unmounted /opt
    [ $mode = off ] || logged "alert for it" '"action":"alert","rule":"unresolvable-path","path":"/x"'
    allowed "no room left to resolve paths" payload fill_scratch
    denied "program in /tmp" /tmp/x
    logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs","path":"",.*"comm":"bash"'
    allowed "program in /opt" /opt/x
    known_gap "memfd" payload memfd x
    stop
done

echo "== many events"
start --config /dev/null
flood() {
    python3 -c "
import os, sys
os.setuid(int(sys.argv[1]))
for _ in range(1500):
    try: os.execv('/tmp/x', ['x'])
    except PermissionError: pass" $1
}
flood 1001
payload memfd x 2>/dev/null
logged "event of another rule" '"rule":"memfd"'
sleep 1
written=$(grep -c '"uid":1001' $work/events)
[ $written = 1000 ] && pass "a flood is limited" || fail "a flood is limited ($written events)"
stop
grep -q '500 more events of the rule world-writable-dirs by user 1001 are not shown' $work/log && pass "the others are counted" || fail "the others are counted"

echo "== nobody reads the events"
mkfifo $work/fifo
sleep 60 <>$work/fifo & reader=$!
"$torju" --config /dev/null run >$work/fifo 2>$work/log & agent=$!
for _ in $(seq 50); do grep -q 'protection active' $work/log && break; sleep 0.1; done
# Fewer for each user than the agent shows.
python3 -c "
import os
for uid in range(1001, 1008):
    if not os.fork():
        os.setuid(uid)
        for _ in range(900):
            try: os.execv('/tmp/x', ['x'])
            except PermissionError: pass
        os._exit(0)
    os.wait()
"
denied "blocking continues" /tmp/x
timeout 3 cat <$work/fifo >/dev/null
sleep 3
grep -q 'events were lost' $work/log && pass "lost events are reported" || fail "lost events are reported"
SECONDS=0
stop
[ $SECONDS -le 4 ] && pass "the agent stops" || fail "the agent took $SECONDS s to stop"
kill $reader

echo "== events cannot be written"
"$torju" --config /dev/null run >/dev/full 2>$work/log & agent=$!
for _ in $(seq 200); do grep -q 'protection active' $work/log && break; sleep 0.1; done
for _ in 1 2 3; do denied "program in /tmp" /tmp/x; sleep 0.2; done
sleep 1
stop
lost=$(awk '/events were lost/ { n += $2 } END { print n + 0 }' $work/log)
[ "$lost" = 3 ] && pass "each lost event is counted once" || fail "each lost event is counted once ($lost of 3)"

echo "== marks cannot be changed"
cp /usr/bin/true /opt/marked
printf '[[rule]]\nname = "marked"\npath = "/opt/marked"\naction = "block"\n' >$work/config.toml
start --config $work/config.toml
denied "program of a rule" /opt/marked
allowed "the kernel refuses changes" python3 $here/freeze_map.py MARKED
rm /opt/marked
sleep 3
allowed "that is reported" grep -q 'cannot follow changed files: cannot remove a mark' $work/log
stop

echo "== service"
# A second systemd in its own PID namespace, since the VM does not boot one.
mount -t tmpfs tmpfs /etc/systemd/system
mount -t tmpfs tmpfs /usr/local/sbin
install -m 755 "$torju" /usr/local/sbin/torju
cp "$here/../../dist/torju.service" /etc/systemd/system/
# On some distributions, this service empties /tmp.
ln -s /dev/null /etc/systemd/system/systemd-tmpfiles-setup.service
# Takes seconds, and reads the libraries of the host.
ln -s /dev/null /etc/systemd/system/ldconfig.service
mkdir /etc/systemd/system/torju.service.d
printf '[Service]\nStandardError=append:%s\n' $work/service.log >/etc/systemd/system/torju.service.d/log.conf
unshare -pf --mount-proc env container=test /usr/lib/systemd/systemd --system --unit=basic.target >$work/systemd.log 2>&1 &
in_systemd() { nsenter -t "$(pgrep -f 'systemd --system --unit=basic' | tail -1)" -m -p -- "$@"; }
for _ in $(seq 60); do in_systemd systemctl list-units >/dev/null 2>&1 && break; sleep 1; done
allowed "the service starts" in_systemd timeout 90 systemctl start torju
grep -qs 'protection active' $work/service.log || {
    in_systemd systemctl status torju --no-pager
    tail -n 20 $work/systemd.log $work/service.log
}
allowed "the test programs are still there" test -x /tmp/x -a -x /tmp/busybox
denied "the service blocks /tmp" /tmp/x
denied "the service blocks chroot to /tmp" in_chroot /tmp /busybox
denied "the service blocks a bind mount of /tmp" in_bind_mount
allowed "container under the service" container

fi

finish
