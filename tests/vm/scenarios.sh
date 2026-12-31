#!/usr/bin/env bash
# End-to-end scenarios. Runs as root inside the VM started by run.sh.
#
# Usage: scenarios.sh TORJU_BINARY [default|modes|limits]
source "$(dirname "$0")/lib.sh"
part=${2:-}
fake_systemd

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

# A web server that runs what it is given. Its functions are those of this script.
nginx=/usr/local/sbin/nginx
cp /bin/bash $nginx
unit web $nginx
export here work bundle deep
export -f as_user payload container in_chroot in_bind_mount in_nested_bind_mount in_overlay
guarded() { $nginx -c '"$@"; exit $?' nginx "$@"; }
unit=web
web() { in_unit $unit $nginx -c '"$@"; exit $?' nginx "$@"; }

# What administrators and developers do. None of it may be blocked or reported.
npm=/usr/local/lib/npm
mkdir -p /usr/local/lib && mount -t tmpfs -o mode=755 tmpfs /usr/local/lib
# Applications and an editor that start others, which are copies of bash.
for program in node java code; do cp /bin/bash /usr/local/lib/$program; done
printf '#!/usr/local/lib/node\nsh -c "curl --version && $1"\n' >$npm; chmod +x $npm
administration() {
    for dir in /tmp /var/tmp /dev/shm; do
        allowed "$dir/x" $dir/x
        allowed "$dir/x as a user" as_user $dir/x
    done
    allowed "installer in /tmp" /tmp/script
    allowed "ldd" ldd /tmp/x
    allowed "dynamic loader" /lib64/ld-linux-x86-64.so.2 /tmp/x
    allowed "program in memory" payload memfd x
    allowed "program in memory as a user" as_user python3 $work/payload.py memfd x
    allowed "deleted program" payload deleted /tmp
    allowed "path longer than PATH_MAX" payload long_path /tmp
    allowed "130 directories" /tmp$deep/x
    allowed "unmounted filesystem" payload unmounted /opt
    allowed "container" container
    allowed "npm" $npm /tmp/x
    allowed "Java" /usr/local/lib/java -c 'curl --version && /tmp/x'
    allowed "editor" as_user /usr/local/lib/code -c 'sh -c "/tmp/x && curl --version"'
    allowed "download tool" curl --version
    allowed "cron job" sh -c 'echo job >/etc/cron.d/admin && rm /etc/cron.d/admin'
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
administration
allowed "web server" guarded /tmp/x
allowed "web server in a unit" web curl --version
unmounted_program
allowed "program of an unmounted filesystem, as a web server" guarded "$unmounted"

if runs default; then

echo "== administrators, without a configuration"
start
allowed "the memory of the agent is not merged into huge pages" grep -qx "THP_enabled:.0" /proc/$agent/status
administration
nothing_logged "nothing is reported"

echo "== web server, without a configuration"
allowed "programs elsewhere" guarded /opt/x
for dir in /tmp /var/tmp /dev/shm; do
    denied "$dir/x" guarded $dir/x
    denied "$dir/x as a user" guarded as_user $dir/x
done
denied "script with a shebang in /tmp" guarded /tmp/script
denied "symbolic link to /tmp" guarded /opt/link
denied "relative path" guarded sh -c 'cd /tmp && exec ./x'
denied "/proc/self/root prefix" guarded /proc/self/root/tmp/x
denied "deleted file in /tmp" guarded payload deleted /tmp
denied "chroot to /tmp" guarded in_chroot /tmp /busybox
denied "chroot that imitates another path" guarded in_chroot /tmp/fake /tmp/ci/busybox
denied "chroot to a filesystem below /tmp" guarded in_chroot /tmp/nested /busybox
denied "bind mount of /tmp" guarded in_bind_mount
denied "detached mount" guarded payload detached_mount /tmp
denied "detached mount as user" guarded as_user unshare -rm python3 $work/payload.py detached_mount /tmp
denied "unmounted filesystem" guarded "$unmounted"
logged "event for it" '"action":"block","rule":"unresolvable-path"'
denied "memfd as root" guarded payload memfd x
denied "memfd as user" guarded as_user python3 $work/payload.py memfd x
denied "memfd named like a system program" guarded payload memfd /usr/bin/true
denied "path longer than PATH_MAX" guarded payload long_path /opt
denied "path longer than PATH_MAX, 130 directories" guarded payload long_path /tmp 130
denied "130 directories below /opt" guarded /opt$deep/x
denied "130 directories below a chroot to /tmp" guarded in_chroot /tmp $deep/busybox
logged "event for /tmp" '"action":"block","rule":"world-writable-dirs","service":null,"mode":"basic","path":"/tmp/x"'
logged "event for a user" '"path":"/tmp/x".*"uid":65534'
logged "event for memfd" '"rule":"memfd",.*"path":"/memfd:x \(deleted\)".*"comm":"python3"'
logged "event for the long path" '"rule":"unresolvable-path"'
denied "detached process" sh -c "rm -f $work/ran; $nginx -c '(setsid sh -c \"sleep 0.3; /tmp/x && touch $work/ran\" &)'; sleep 1; [ -e $work/ran ]"
denied "container" guarded container

echo "== a blocked program fails with EACCES"
errno_of() { guarded python3 -c 'import os, sys
try: os.execv(sys.argv[1], ["x"])
except OSError as error: sys.exit(0 if error.errno == 13 else 1)' "$1"; }
allowed "program in /tmp" errno_of /tmp/x
allowed "tool" errno_of /usr/bin/curl

echo "== race: blocked and harmless programs on every CPU"
hammer() { local n=0; for _ in $(seq 100); do "$1" 2>/dev/null && n=$((n + 1)); done; echo $n >"$2"; }
export -f hammer
for i in $(seq 8); do
    guarded hammer /tmp/x $work/bad.$i & pids[i]=$!
    guarded hammer /opt/x $work/good.$i & pids[i + 8]=$!
done
wait "${pids[@]}"
total() { cat "$@" | awk '{ n += $1 } END { print n }'; }
[ "$(total $work/bad.*)" = 0 ] && pass "800 blocked runs, none got through" || fail "some blocked programs ran"
[ "$(total $work/good.*)" = 800 ] && pass "800 harmless runs, none were denied" || fail "some harmless programs were denied"

echo "== known gaps"
known_gap "interpreter given a script" guarded sh /tmp/script
known_gap "new filesystem in a user namespace" guarded as_user unshare -rm sh -c 'mount -t tmpfs tmpfs /mnt && cp /usr/bin/true /mnt/y && /mnt/y'
known_gap "overlay in a user namespace" guarded in_overlay
known_gap "bind mount of a filesystem below /tmp" guarded in_nested_bind_mount
kill -HUP $agent; sleep 0.2
denied "still active after SIGHUP" guarded /tmp/x
[ -z "$(sort $work/log | uniq -d)" ] && pass "nothing is explained twice" || fail "nothing is explained twice"
stop
allowed "stopping the agent lifts the block" guarded /tmp/x

fi
if runs modes; then

# Everything that one of the modes can block, with its rule.
what=(
    "world-writable-dirs|/tmp/x"
    "memfd|payload memfd x"
    "unresolvable-path|$unmounted"
    "service-tools|curl --version"
    "service-shells|sh -c true"
    "not-allowed|/opt/x"
)
# Usage: mode NAME BLOCKED...
mode() {
    local name=$1 entry rule
    shift
    echo "== mode = \"$name\""
    # Reports are sent once for each unit.
    unit=$name$((++modes))
    unit $unit $nginx
    configure <<<"$(printf '[service.%s]\nmode = "%s"\nallow = ["/usr/bin/python3"]' $unit "$name")"
    : >$work/events
    for entry in "${what[@]}"; do
        rule=${entry%%|*}
        # shellcheck disable=SC2086
        if [[ " $* " == *" $rule "* ]]; then
            denied "$rule" web ${entry#*|}
            logged "event for it" '"action":"block","rule":"'"$rule"'","service":"'"$unit"'","mode":"'"$name"'"'
        else
            allowed "$rule" web ${entry#*|}
            [ "$name" = off ] || logged "event for it" '"action":"alert","rule":"'"$rule"'","service":"'"$unit"'","mode":"'"$name"'"'
        fi
    done
    allowed "own program" web $nginx -c true
    if [ "$name" = off ]; then nothing_logged "nothing is reported"; fi
}
modes=0
start
basic=(world-writable-dirs memfd unresolvable-path service-tools)
mode learn
mode basic "${basic[@]}"
mode enforce "${basic[@]}" service-shells not-allowed
mode off
mode enforce "${basic[@]}" service-shells not-allowed

echo "== reports are sent once"
unit=web
configure <<<"$(printf '[service.web]\nmode = "basic"')"
: >$work/events
for _ in 1 2 3; do web /usr/bin/id >/dev/null; web curl --version 2>/dev/null; done
sleep 0.3
count() { grep -c "\"path\":\"[^\"]*/$1\"" $work/events; }
allowed "a program that is reported" [ "$(count id)" = 1 ]
allowed "a program that is blocked, each time" [ "$(count curl)" = 3 ]
# Names of 63 bytes or more are cut, so these look the same.
long=$(printf 'n%.0s' $(seq 70))
for name in a b; do cp /usr/bin/true /opt/$long-$name; web /opt/$long-$name; done
sleep 0.3
for name in a b; do allowed "a program with a long name, $name" [ "$(count $long-$name)" = 1 ]; done
stop

fi
if runs limits; then

echo "== paths that are too long or too deep"
start
denied "130 directories below /tmp" guarded /tmp$deep/x
logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs",.*/d/d/x","path_truncated":true'
denied "130 directories below /opt" guarded /opt$deep/x
logged "event for /opt" '"action":"block","rule":"unresolvable-path",.*/d/d/x","path_truncated":true'
denied "path longer than PATH_MAX below /tmp" guarded payload long_path /tmp
logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs",.*"path_truncated":true.*"uid":0'
denied "path longer than PATH_MAX below /tmp as a user" guarded as_user python3 $work/payload.py long_path /tmp/user
logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs",.*"path_truncated":true.*"uid":65534'
denied "path longer than PATH_MAX below /opt" guarded payload long_path /opt
logged "event for /opt" '"action":"block","rule":"unresolvable-path",.*"path_truncated":true,.*"comm":"python3".*"uid":0'
# An event has room for 32 names, counted from the root of the filesystem.
mkdir -p /opt/names && mount -t tmpfs tmpfs /opt/names
for names in 32 33; do
    path=/opt/names$(printf '/n%.0s' $(seq $((names - 1))))/names-$names
    mkdir -p ${path%/*} && cp /usr/bin/true $path
    allowed "$names names" guarded $path
done
logged "all of 32 names" '"path":"/opt/names/n/.*/names-32","path_truncated":false'
logged "not all of 33 names" '/names-33","path_truncated":true'
umount /opt/names
echo "== programs that are too deep for an event"
# Their whole path is not in it, but they can be allowed.
deeper=$(printf '/d%.0s' $(seq 40))/deep
cp /usr/bin/true /opt$deeper
chmod 755 /opt
unit=web
configure <<<"$(printf '[service.web]\nmode = "enforce"')"
denied "40 directories" web /opt$deeper
reported "the end of the path" 'web was not allowed to start \[\.\.\.\]/d/.*/deep \(not-allowed\)\. The beginning of this path is missing'
not_reported "no advice with it" 'add "[^"]*/deep" to allow'
configure <<<"$(printf '[service.web]\nmode = "enforce"\nallow = ["/opt%s"]' $deeper)"
allowed "allowed with its whole path" web /opt$deeper
rm $config
sleep 0.5
chmod 1777 /opt
waiting $nginx /opt/x
allowed "no room left to resolve paths" payload fill_scratch
allowed "administrator" /tmp/x
denied "program in /opt, web server" it_ran
# The kernel side cannot see now that this is a web server. The agent finds it.
waiting $nginx /opt/x
sleep 1
denied "program in /opt, web server that starts now" it_ran
stop

echo "== many events"
start
flood() {
    guarded python3 -c "
import os, sys
os.setuid(int(sys.argv[1]))
for _ in range(1500):
    try: os.execv('/tmp/x', ['x'])
    except PermissionError: pass" $1
}
# The first event of a unit makes the agent ask systemd. Events can be lost meanwhile, but not
# without a message.
flood 1002
sleep 2
flood 1001
guarded payload memfd x 2>/dev/null
logged "event of another rule" '"rule":"memfd"'
sleep 1
written=$(grep -c '"uid":1001' $work/events)
[ $written = 1000 ] && pass "a flood is limited" || fail "a flood is limited ($written events)"
stop
written=$(grep -c '"uid":1002' $work/events)
held_back=$(sed -n 's/^torju: \([0-9]*\) more events of the rule world-writable-dirs by user 1002 .*/\1/p' $work/log)
lost=$(awk '/events were lost/ { n += $2 } END { print n + 0 }' $work/log)
[ $((written + held_back + lost)) = 1500 ] && pass "no event is missing without a message" ||
    fail "no event is missing without a message ($written shown, ${held_back:-0} held back, $lost lost)"
grep -q '500 more events of the rule world-writable-dirs by user 1001 are not shown' $work/log && pass "the others are counted" || fail "the others are counted"

echo "== nobody reads the events"
mkfifo $work/fifo
sleep 60 <>$work/fifo & reader=$!
"$torju" run >$work/fifo 2>$work/log & agent=$!
for _ in $(seq 50); do grep -q 'protection active' $work/log && break; sleep 0.1; done
# Fewer for each user than the agent shows.
guarded python3 -c "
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
denied "blocking continues" guarded /tmp/x
timeout 3 cat <$work/fifo >/dev/null
sleep 3
grep -q 'events were lost' $work/log && pass "lost events are reported" || fail "lost events are reported"
SECONDS=0
stop
[ $SECONDS -le 4 ] && pass "the agent stops" || fail "the agent took $SECONDS s to stop"
kill $reader

echo "== events cannot be written"
"$torju" run >/dev/full 2>$work/log & agent=$!
for _ in $(seq 200); do grep -q 'protection active' $work/log && break; sleep 0.1; done
for _ in 1 2 3; do denied "program in /tmp" guarded /tmp/x; sleep 0.2; done
sleep 1
stop
lost=$(awk '/events were lost/ { n += $2 } END { print n + 0 }' $work/log)
[ "$lost" = 3 ] && pass "each lost event is counted once" || fail "each lost event is counted once ($lost of 3)"

echo "== marks cannot be changed"
start
denied "tool" guarded curl --version
allowed "the kernel refuses changes" python3 $here/freeze_map.py SERVICE_MARKED
mkdir -p /usr/local/bin && mount -t tmpfs -o mode=755 tmpfs /usr/local/bin
cp /usr/bin/true /usr/local/bin/wget
reported "that is reported" 'some programs may not be recognised: cannot store an inode'
stop
umount /usr/local/bin

echo "== service"
# A second systemd in its own PID namespace, since the VM does not boot one.
mount -t tmpfs tmpfs /etc/systemd/system
install -m 755 "$torju" /usr/local/sbin/torju
rm /usr/local/sbin/systemctl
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
denied "the service blocks /tmp" guarded /tmp/x
denied "the service blocks chroot to /tmp" guarded in_chroot /tmp /busybox
denied "the service blocks a bind mount of /tmp" guarded in_bind_mount
allowed "container under the service" container

fi

finish
