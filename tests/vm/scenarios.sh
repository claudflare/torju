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
container() { runc run --no-pivot --bundle "${1:-$bundle}" torju-test; }

# Programs started through the dynamic loader.
loader=/lib64/ld-linux-x86-64.so.2
library() { $loader --list /usr/bin/python3 | awk -v name="$1" '$1 == name { print $3 }'; }
cp "$(library libm.so.6)" /tmp/x.so
cp $loader /opt/ld-2.31.so
ln -s $loader /opt/not-a-loader
other_loader_names="ld.so.1 ld64.so.2 libc.so ld-musl-x86_64.so.1 ld-uClibc.so.0 ld64-uClibc.so.0"
for name in $other_loader_names libc.so.6; do cp $loader /opt/$name; done
# Not loaders, only their names start in a similar way.
not_loaders="ld-tool ld-2to3 ld-linker ld-music"
for name in $not_loaders; do cp /usr/bin/cat /opt/$name; done
preloads_library() { LD_PRELOAD=/tmp/x.so "$1" /proc/self/maps | grep ' r-xp .* /tmp/x\.so$' >/dev/null; }
# The loader itself must be outside of /tmp, or it would be blocked instead of the program.
loader_bundle=/run/torju-loader-bundle
mkdir -p $loader_bundle/rootfs/lib $loader_bundle/rootfs/tmp /mnt/jail/lib /mnt/jail/tmp-of-host
for root in $loader_bundle/rootfs /mnt/jail; do
    cp $loader $root/
    cp "$(library libc.so.6)" $root/lib/
done
cp /usr/bin/true $loader_bundle/rootfs/tmp/x
sed 's|"/bin/busybox", "true"|"/ld-linux-x86-64.so.2", "--library-path", "/lib", "/tmp/x"|' \
    $bundle/config.json >$loader_bundle/config.json
# The same as a user of the container that is not root.
loader_user_bundle=/run/torju-loader-user-bundle
cp -r $loader_bundle $loader_user_bundle
sed -i 's/"uid": 0/"uid": 65534/' $loader_user_bundle/config.json
loader_in_bind_mount() { as_user unshare -rm sh -c 'mount --rbind /tmp /mnt && "$0" /mnt/x' $loader; }
loader_in_chroot() {
    as_user unshare -rm sh -c 'mount --rbind /tmp /mnt/jail/tmp-of-host &&
        chroot /mnt/jail /ld-linux-x86-64.so.2 --library-path /lib "/tmp-of-host$0"' "${1:-/x}"
}
# Whether cat, started by this command, can run the code of the library /tmp/x.so. The exit
# status does not tell, because the loader ignores a library that it cannot preload. It can
# leave a part of it in memory that is not executable.
loads_library() { "$@" /usr/bin/cat /proc/self/maps | grep ' r-xp .* /tmp/x\.so$' >/dev/null; }

# As dracut does for each program in the initramfs that it builds. If ldd fails, dracut takes
# the program for a static one, and leaves out its libraries without an error.
initramfs=/var/tmp/dracut.x/initramfs
mkdir -p $initramfs; cp /usr/bin/true $initramfs/
finds_libraries() { "$@" ldd $initramfs/true | grep -q 'libc\.so'; }

in_loader() { $loader /usr/bin/python3 $work/payload.py "$@"; }
echo 16 >/proc/sys/vm/nr_hugepages
# Whether the kernel has at least this version.
kernel_is() { [ "$(printf '%s\n' "$1" "$(uname -r)" | sort -V | head -1)" = "$1" ]; }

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
for dir in /tmp /var/tmp /dev/shm; do
    allowed "loader with $dir/x" $loader $dir/x
    allowed "loader with $dir/x as user" as_user $loader $dir/x
done
allowed "loader with a memfd" payload memfd_in_loader $loader
allowed "loader with a symbolic link" $loader /opt/link
allowed "loader with a bind mount of /tmp" loader_in_bind_mount
allowed "loader in a chroot that contains /tmp" loader_in_chroot
allowed "copy of the loader" /opt/ld-2.31.so /tmp/x
allowed "loader through a link with another name" /opt/not-a-loader /tmp/x
allowed "loader in a container" container $loader_bundle
allowed "loader in a container as user" container $loader_user_bundle
allowed "libraries of a program in /var/tmp as user" finds_libraries as_user
allowed "loader with a library in /tmp" loads_library $loader --preload /tmp/x.so
allowed "ldd in /tmp" ldd /tmp/x
for name in $other_loader_names; do allowed "loader named $name" /opt/$name /tmp/x; done
for name in $not_loaders; do allowed "program named $name with a library in /tmp" preloads_library /opt/$name; done
allowed "loader with an unmounted filesystem" payload unmounted /opt $loader
for dir in /tmp /opt; do
    allowed "loader, 130 directories below $dir" $loader $dir$deep/x
    allowed "loader, path longer than PATH_MAX below $dir" payload long_path $dir 25 $loader
done
allowed "loader, path longer than PATH_MAX, 130 directories" as_user python3 $work/payload.py long_path /tmp/user 130 $loader
allowed "loader in a chroot, 130 directories below /tmp" loader_in_chroot $deep/x
for kind in huge_pages huge_pages_shared huge_pages_memfd; do
    allowed "executable $kind through the loader" in_loader $kind
done
allowed "unmounted filesystem below /opt" payload unmounted /opt

if runs rules; then

echo "== default policy"
start
if grep -q 'dynamic loader are not checked' $work/log; then
    fail "the loader is checked on this kernel"
else
    pass "the loader is checked on this kernel"
fi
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

echo "== dynamic loader"
only_memfd() {
    payload memfd_in_loader $loader && return 1
    for _ in $(seq 30); do tail -n +$((seen + 1)) $work/events | grep -q '"rule":"memfd"' && break; sleep 0.1; done
    [ "$(tail -n +$((seen + 1)) $work/events | wc -l)" = 1 ]
}
for dir in /tmp /var/tmp /dev/shm; do
    loader_denied "users cannot run $dir/x through the loader" world-writable-dirs $dir/x as_user $loader $dir/x
done
loader_denied "memfd" memfd '/memfd:x \(deleted\)' payload memfd_in_loader $loader
loader_denied "symbolic link to /tmp" world-writable-dirs /tmp/x as_user $loader /opt/link
loader_denied "bind mount of /tmp" world-writable-dirs /mnt/x loader_in_bind_mount
loader_denied "chroot that contains /tmp" world-writable-dirs /tmp-of-host/x loader_in_chroot
loader_denied "copy of the loader" world-writable-dirs /tmp/x as_user /opt/ld-2.31.so /tmp/x
comm=not-a-loader loader_denied "loader through a link with another name" world-writable-dirs /tmp/x \
    as_user /opt/not-a-loader /tmp/x
loader_denied "/tmp of a container" world-writable-dirs /tmp/x container $loader_user_bundle
loader_denied "library in /tmp" world-writable-dirs '/tmp/x\.so' loads_library as_user $loader --preload /tmp/x.so
loader_denied "ldd in /tmp" world-writable-dirs /tmp/x as_user ldd /tmp/x
for name in $other_loader_names; do
    # The kernel cuts it to 15 characters.
    comm=${name:0:15} loader_denied "loader named $name" world-writable-dirs /tmp/x as_user /opt/$name /tmp/x
done
for name in $not_loaders; do
    allowed "program named $name, which is not a loader" preloads_library /opt/$name
done
loader_denied "unmounted filesystem" unresolvable-path /x payload unmounted /opt $loader
allowed "program whose preloaded library is blocked" as_user $loader --preload /tmp/x.so /usr/bin/true
logged "event of the loader" '"event":"exec","action":"block","rule":"world-writable-dirs","path":"/tmp/x",.*"comm":"ld-linux-x86-64","ppid"'
# Root needs this to build an initramfs, see above.
seen=$(wc -l <$work/events)
allowed "root finds the libraries of a program in /var/tmp" finds_libraries
for dir in /tmp /var/tmp /dev/shm; do known_gap "root runs $dir/x through the loader" $loader $dir/x; done
known_gap "root of a container runs /tmp/x through the loader" container $loader_bundle
allowed "root cannot run a memfd in this way either, and only that is reported" only_memfd
allowed "system program through the loader" $loader /usr/bin/true
allowed "program elsewhere through the loader" $loader /opt/x
allowed "ldd for a system program" ldd /usr/bin/true
allowed "executable memory without a file" in_loader anonymous
allowed "executable huge pages after a normal start" payload huge_pages
if kernel_is 6.17; then
    allowed "executable huge pages" in_loader huge_pages
    allowed "executable huge pages, shared" in_loader huge_pages_shared
else
    # A limitation. If one of these fails, update docs/threat-model.md.
    loader_denied "limitation: executable huge pages" unresolvable-path '/anon_hugepage \(deleted\)' in_loader huge_pages
    loader_denied "limitation: executable huge pages, shared" unresolvable-path '/SYSV[^"]*' in_loader huge_pages_shared
fi

echo "== container runtime"
allowed "runc can start a container" container

echo "== race: blocked and harmless programs on every CPU"
hammer() {
    local n=0 result=$1
    shift
    for _ in $(seq 100); do "$@" 2>/dev/null && n=$((n + 1)); done
    echo $n >"$result"
}
for i in $(seq 8); do
    hammer $work/bad.$i /tmp/x & pids[i]=$!
    hammer $work/good.$i /opt/x & pids[i + 8]=$!
done
wait "${pids[@]}"
total() { cat "$@" | awk '{ n += $1 } END { print n }'; }
[ "$(total $work/bad.*)" = 0 ] && pass "800 blocked runs, none got through" || fail "some blocked programs ran"
[ "$(total $work/good.*)" = 800 ] && pass "800 harmless runs, none were denied" || fail "some harmless programs were denied"
for i in $(seq 8); do
    hammer $work/loader-bad.$i as_user $loader /tmp/x & pids[i]=$!
    hammer $work/loader-good.$i $loader /opt/x & pids[i + 8]=$!
done
wait "${pids[@]}"
[ "$(total $work/loader-bad.*)" = 0 ] && pass "800 blocked runs through the loader, none got through" || fail "some blocked programs ran through the loader"
[ "$(total $work/loader-good.*)" = 800 ] && pass "800 harmless runs through the loader, none were denied" || fail "some harmless programs were denied through the loader"

echo "== known gaps"
known_gap "interpreter given a script" sh /tmp/script
known_gap "loader with an unusual name" /opt/libc.so.6 /tmp/x
known_gap "library in /tmp, loaded by a program elsewhere" loads_library env LD_PRELOAD=/tmp/x.so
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
name = "devices"
path = "/dev/"
action = "block"
[[rule]]
name = "watch"
path = "/var/tmp/"
action = "alert"
EOF
allowed "control: loader with a program in a directory that will be blocked" $loader /opt/uploads/x
start --config $work/config.toml
allowed "allow rule inside a blocked directory" /tmp/ci/x
allowed "allow rule inside a blocked directory, through the loader" as_user $loader /tmp/ci/x
loader_denied "exact rule, through the loader" exact /opt/x $loader /opt/x
loader_denied "rule for the directory above /dev/shm, through the loader as root" devices /dev/shm/x $loader /dev/shm/x
loader_denied "directory rule, through the loader" uploads /opt/uploads/x $loader /opt/uploads/x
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
loader_denied "memfd from a trusted caller, through the loader" memfd '/memfd:x \(deleted\)' \
    /opt/trusted $work/payload.py memfd_in_loader $loader
allowed "unmounted filesystem from a trusted caller" /opt/trusted $work/payload.py unmounted /mnt
denied "unmounted filesystem from an untrusted caller" payload unmounted /mnt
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
allowed "alert rule does not block the loader" $loader /var/tmp/x
logged "alert event of the loader" '"action":"alert","rule":"watch","path":"/var/tmp/x",.*"comm":"ld-linux-x86-64"'
cp $loader /var/tmp/ld-linux-x86-64.so.2; cp /usr/bin/true /var/tmp/after
allowed "alert rule for the loader itself" /var/tmp/ld-linux-x86-64.so.2 /usr/bin/true
/var/tmp/after
logged "event of a later program" '"path":"/var/tmp/after"'
allowed "one event for the loader itself" [ "$(grep -c '"path":"/var/tmp/ld-linux' $work/events)" = 1 ]
kill -HUP $agent; sleep 0.2
denied "still active after SIGHUP" /tmp/x
stop

echo "== alert mode"
printf '[builtin]\nmemfd = "alert"\n' >$work/config.toml
start --config $work/config.toml
allowed "memfd in alert mode" payload memfd x
logged "alert for memfd" '"action":"alert","rule":"memfd"'
allowed "memfd through the loader in alert mode" payload memfd_in_loader $loader
logged "alert for memfd through the loader" '"action":"alert","rule":"memfd",.*"comm":"ld-'
if kernel_is 6.17; then
    allowed "executable memfd with huge pages in alert mode" in_loader huge_pages_memfd
else
    loader_denied "limitation: executable memfd with huge pages, only memfd in alert mode" \
        unresolvable-path '/memfd:x \(deleted\)' in_loader huge_pages_memfd
fi
stop

echo "== workarounds for huge pages"
printf '[builtin]\nunresolvable-path = "alert"\n' >$work/config.toml
start --config $work/config.toml
allowed "executable huge pages" in_loader huge_pages
allowed "executable huge pages, shared" in_loader huge_pages_shared
kernel_is 6.17 || logged "alert for huge pages" '"action":"alert","rule":"unresolvable-path","path":"/anon_hugepage \(deleted\)"'
loader_denied "a memfd still needs memfd in alert mode" memfd '/memfd:x \(deleted\)' in_loader huge_pages_memfd
loader_denied "/tmp is still blocked" world-writable-dirs /tmp/x as_user $loader /tmp/x
stop
printf '[builtin]\nunresolvable-path = "alert"\nmemfd = "alert"\n' >$work/config.toml
start --config $work/config.toml
allowed "executable memfd with huge pages" in_loader huge_pages_memfd
denied "/tmp is still blocked, directly" /tmp/x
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

    loader_denied "loader, 130 directories below /tmp" world-writable-dirs /tmp$deep/x as_user $loader /tmp$deep/x
    loader_denied "loader, 130 directories below /tmp, as root" unresolvable-path /tmp$deep/x $loader /tmp$deep/x
    loader_denied "loader, 130 directories below /opt" unresolvable-path /opt$deep/x $loader /opt$deep/x
    loader_denied "loader, path longer than PATH_MAX below /tmp" world-writable-dirs "" \
        as_user python3 $work/payload.py long_path /tmp/user 25 $loader
    loader_denied "loader, path longer than PATH_MAX below /opt" unresolvable-path "" payload long_path /opt 25 $loader
    loader_denied "loader, path longer than PATH_MAX, 130 directories" unresolvable-path "" \
        as_user python3 $work/payload.py long_path /tmp/user 130 $loader
    loader_denied "loader in a chroot, 130 directories below /tmp" unresolvable-path /tmp-of-host$deep/x \
        loader_in_chroot $deep/x

    # The setting applies to everything else.
    allowed "unmounted filesystem" payload unmounted /opt
    [ $mode = off ] || logged "alert for it" '"action":"alert","rule":"unresolvable-path","path":"/x"'
    allowed "unmounted filesystem through the loader" payload unmounted /opt $loader
    allowed "no room left to resolve paths" payload fill_scratch
    denied "program in /tmp" /tmp/x
    logged "event of the rule for /tmp" '"action":"block","rule":"world-writable-dirs","path":"",.*"comm":"bash"'
    allowed "program in /opt" /opt/x
    loader_denied "program in /tmp through the loader" world-writable-dirs "" as_user $loader /tmp/x
    allowed "program in /opt through the loader" $loader /opt/x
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
unshared=$!
# Not by its command line: until they start their program, its children have the same.
in_systemd() { nsenter -t "$(pgrep -P $unshared)" -m -p -- "$@"; }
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
