#!/usr/bin/env bash
# Checks which programs an enforced service can start: those on its allowlist, as long as
# nobody but root can change them.
#
# Usage: programs.sh TORJU_BINARY [conditions|places|updates|switches|unprotected]
source "$(dirname "$0")/lib.sh"
part=${2:-}

fake_systemd
modprobe -a fuse overlay 2>/dev/null
for dir in /opt /srv /usr/local/bin /mnt; do mount -t tmpfs -o mode=755 tmpfs $dir; done
nginx=/usr/local/sbin/nginx
cp /bin/bash $nginx
unit app $nginx
app() { in_unit app $nginx -c '"$@"; exit $?' nginx "$@"; }
export here work
# What the service needs for some of the attacks below.
helpers='"/usr/bin/unshare", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/python3", "/usr/bin/cp", "/usr/sbin/chroot"'
# Usage: allow PATH...
allow() {
    local list=$helpers path
    for path in "$@"; do list="$list, \"$path\""; done
    configure <<<"$(printf '[service.app]\nmode = "enforce"\nallow = [%s]\n[service.other]\nmode = "enforce"' "$list")"
    sleep 0.3
}
# Waits until something works after a change, which the agent has to notice first. Even replacing one
# link is several changes, and the agent makes a pause between them, of up to 0.5 s. In this VM, it
# takes much longer than on a disk to look up the built-in lists.
# Usage: soon_allowed NAME COMMAND...
soon_allowed() {
    local name=$1 since took
    shift
    since=$(date +%s%N)
    until "$@" >/dev/null 2>&1; do
        [ $(($(date +%s%N) - since)) -lt 5000000000 ] || break
        sleep 0.01
    done
    took=$((($(date +%s%N) - since) / 1000000))
    echo "      blocked for $took ms"
    allowed "$name" [ $took -lt 1000 ]
}
tool=/opt/tools/bin/convert
mkdir -p ${tool%/*}
new_tool() { cp /usr/bin/true $tool.new && mv $tool.new $tool; }
new_tool

if runs conditions; then

echo "== control: everything can be started without the agent"
allowed "program" app $tool
start
allow
denied "program that is not allowed" app $tool
allow $tool
allowed "allowed program" app $tool
sleep 0.3
: >$work/events
app $tool
nothing_logged "it is not reported"

echo "== replaced by a program that others can change"
# Usage: unsafe NAME PATTERN BREAK FIX. PATTERN is for the message.
unsafe() {
    eval "$3"
    denied "$1" app $tool
    reported "the reason, and what to do" "$2"
    eval "$4"
    allowed "$1, fixed" app $tool
}
unsafe "owner" 'user "www-data" can change /opt/tools/bin/convert.*chown root: /opt/tools/bin/convert' \
    "chown www-data $tool" "chown root: $tool"
unsafe "group" 'group "www-data" can change /opt/tools/bin/convert.*chmod g-w' \
    "chgrp www-data $tool; chmod g+w $tool" "chmod g-w $tool"
unsafe "everyone" 'every user can change /opt/tools/bin/convert.*chmod o-w' "chmod o+w $tool" "chmod o-w $tool"
unsafe "directory" 'user "www-data" can change /opt/tools/bin\..*chown -R root: /opt/tools/bin' \
    "chown www-data ${tool%/*}" "chown root: ${tool%/*}"
unsafe "directory above" 'every user can change /opt/tools\..*chmod o-w /opt/tools' "chmod o+w /opt/tools" "chmod o-w /opt/tools"
# setfacl may be missing, so write the list: www-data can write.
acl() {
    python3 - "$1" "$2" <<'EOF'
import os, struct, sys
entries = [(1, 7, -1), (2, int(sys.argv[2]), 33), (4, 5, -1), (16, int(sys.argv[2]), -1), (32, 5, -1)]
data = struct.pack("<I", 2) + b"".join(struct.pack("<HHi", *entry) for entry in entries)
os.setxattr(sys.argv[1], "system.posix_acl_access", data)
EOF
}
unsafe "access control list" 'someone in the access control list can change /opt/tools/bin/convert.*setfacl -b' \
    "acl $tool 7" "acl $tool 5"
allowed "sticky directory of everyone is not enough" chmod 1777 ${tool%/*}
denied "program in it" app $tool
chmod 755 ${tool%/*}
allowed "fixed" app $tool

echo "== torju check says why"
chown www-data $tool
allowed "it does not fail" "$torju" check
"$torju" check 2>$work/check >/dev/null
allowed "it warns" grep -q '"app" may not start /opt/tools/bin/convert: user "www-data" can change' $work/check
chown root $tool

echo "== long names"
long62=/opt/tools/$(printf 'n%.0s' $(seq 62))
long63=/opt/tools/$(printf 'n%.0s' $(seq 63))
cp /usr/bin/true $long62; cp /usr/bin/true $long63
allow $tool $long62 $long63
allowed "62 bytes" app $long62
denied "63 bytes" app $long63
reported "the reason" 'is longer than 62 bytes, so it cannot be told apart'

echo "== missing program"
allow $tool /opt/tools/missing
reported "it is reported" '"app" may not start /opt/tools/missing: /opt/tools/missing does not exist'
allowed "the others still work" app $tool
denied "still enforced" app /usr/bin/id
cp /usr/bin/true /opt/tools/missing
sleep 0.3
allowed "it works once it is there" app /opt/tools/missing

echo "== scripts"
printf '#!/bin/sh\nexit 0\n' >/opt/tools/script; chmod +x /opt/tools/script
allow /opt/tools/script
denied "script without its interpreter" app /opt/tools/script
allow /opt/tools/script /bin/sh
allowed "script with its interpreter" app /opt/tools/script
allow /bin/sh
denied "script that is not allowed" app /opt/tools/script
allowed "what the shell does itself" app /bin/sh -c 'exit 0'
denied "what the shell starts" app /bin/sh -c '/usr/bin/id; exit $?'
stop

fi
if runs places; then

start
echo "== mount points"
# A program of root on a filesystem of root, whose mount point is hidden by it.
mkdir -p /srv/www/data /srv/unsafe
chown www-data /srv/www/data; chmod 777 /srv/www/data
mount -t tmpfs -o mode=755 tmpfs /srv/www/data
cp /usr/bin/true /srv/www/data/x
allow /srv/www/data/x
allowed "mount point of a user" app /srv/www/data/x
chown www-data /srv/www
denied "directory of a user above the mount point" app /srv/www/data/x
chown root /srv/www
allowed "fixed" app /srv/www/data/x
chown www-data /srv/www/data
denied "root of the mounted filesystem belongs to a user" app /srv/www/data/x
mkdir -p /srv/overlay/{lower,upper,work,merged}
cp /usr/bin/true /srv/overlay/lower/x
if mount -t overlay -o lowerdir=/srv/overlay/lower,upperdir=/srv/overlay/upper,workdir=/srv/overlay/work overlay /srv/overlay/merged; then
    allow /srv/overlay/merged/x
    allowed "overlay" app /srv/overlay/merged/x
else fail "overlayfs can be used"; fi

echo "== FUSE"
# A filesystem that says that all of its files belong to root.
# Usage: fuse [USER_ID]
fuse() { python3 "$here/fuse_root.py" "$mounted" /usr/bin/true "$@" >$work/fuse 2>&1 & fuse=$!; for _ in $(seq 50); do [ -e "$mounted/x" ] && return; sleep 0.1; done; cat $work/fuse; return 1; }
mounted=/srv/fuse-root
mkdir $mounted
if fuse; then
    allow $mounted/x
    allowed "mounted by root in a directory of root" app $mounted/x
    umount -l $mounted; kill $fuse
else fail "FUSE can be used"; fi
mounted=/srv/fuse-user/m
mkdir -p $mounted; chown -R www-data /srv/fuse-user
if fuse 33; then
    allow $mounted/x
    denied "in a directory of a user" app $mounted/x
    reported "the reason" 'user "www-data" can change /srv/fuse-user'
    umount -l $mounted; kill $fuse
else fail "FUSE can be used"; fi
mounted=/srv/fuse-point
mkdir -p $mounted; chown www-data $mounted
if fuse 33; then
    allow $mounted/x
    denied "mounted on a directory of a user" app $mounted/x
    reported "the reason" 'user "www-data" decides what is in /srv/fuse-point'
    umount -l $mounted; kill $fuse
else fail "FUSE can be used"; fi

echo "== another program at an allowed path"
allow $tool
mkdir -p /srv/root/opt/tools/bin /srv/other
# A program that needs no libraries.
static=/sbin/ldconfig.real # /sbin/ldconfig is a script on Ubuntu
[ -e $static ] || static=/sbin/ldconfig
cp $static /srv/root/opt/tools/bin/convert
cp $static /srv/other/convert
in_root() { unshare -rm sh -c "mount --bind /srv/other ${tool%/*} && $tool --version"; }
allowed "control: chroot" chroot /srv/root $tool --version
denied "chroot" app /usr/sbin/chroot /srv/root $tool --version
allowed "control: mounted over it" in_root
denied "mounted over it" app /usr/bin/unshare -rm $nginx -c "/usr/bin/mount --bind /srv/other ${tool%/*} && $tool --version; exit \$?"
# The program that is put there is one that the service may start, under its own name.
on_tmpfs="/usr/bin/mount -t tmpfs tmpfs ${tool%/*} && /usr/bin/cp $static $tool || exit 124; $tool --version; exit \$?"
allowed "control: tmpfs in a user namespace" unshare -rm $nginx -c "$on_tmpfs"
denied "tmpfs in a user namespace" app /usr/bin/unshare -rm $nginx -c "$on_tmpfs"
denied "same name in another directory" app /srv/other/convert --version
ln $tool /opt/tools/bin/other-name
denied "hard link with another name" app /opt/tools/bin/other-name

echo "== a forged /proc/PID/exe"
forge=/opt/tools/bin/forge-exe
cc -O1 -o $forge $here/forge_exe.c
allow $forge
allowed "control: it can be forged" unshare -r $forge /usr/bin/id
app /usr/bin/unshare -r $forge /usr/bin/id >/dev/null 2>&1
status=$?
# Any other status means that the forgery failed, not that the program was denied.
allowed "it does not make a program the own one" [ $status = 126 ]
logged "event for the program" '"rule":"not-allowed","service":"app","mode":"enforce","path":"/usr/bin/id"'

echo "== only for the service that has it"
unit other $nginx
daemon_reload
sleep 1.5
denied "other enforced service" in_unit other $nginx -c "$tool; exit \$?"
allowed "service without a configuration" $nginx -c "$tool"
allowed "its own program" in_unit other $nginx -c "$nginx -c true"
stop

fi
if runs updates; then

echo "== own program after an update"
start
allow
allowed "before" app $nginx -c true
cp /bin/bash $nginx.new && mv $nginx.new $nginx
allowed "right after it was replaced" app $nginx -c true
chown www-data $nginx
denied "owner" app $nginx -c true
chown root $nginx
allowed "fixed" app $nginx -c true

echo "== links"
for release in 1 2; do mkdir -p /opt/release-$release; cp /usr/bin/true /opt/release-$release/run; done
ln -s release-1 /opt/current
allow /opt/current/run
allowed "allowed program behind a link" app /opt/current/run
sleep 1.5 # What came before is over.
ln -sfn release-2 /opt/current
soon_allowed "another target, within a second" app /opt/current/run
denied "its old target" app /opt/release-1/run
# The same as root does it with a directory.
mv /opt/release-2 /opt/release-3; mkdir /opt/release-2; cp /usr/bin/true /opt/release-2/run
soon_allowed "directory that was replaced, within a second" app /opt/current/run

echo "== replaced all the time, while a service starts it"
allow $tool
app $nginx -c "
failed=0; count=0
until [ -e $work/replaced ]; do $tool || failed=\$((failed + 1)); count=\$((count + 1)); done
echo \"\$failed of \$count failed\" >$work/starts" 2>/dev/null &
starts=$!
for _ in $(seq 500); do new_tool; done
touch $work/replaced
wait $starts
echo "      $(cat $work/starts)"
allowed "no start fails" grep -q '^0 of [1-9][0-9]' $work/starts
stop

fi
if runs switches; then

echo "== rules that change all the time, while programs start"
start
allow $tool
rm -f $work/done
app $nginx -c "
failed=0; count=0
until [ -e $work/done ]; do
    $tool || failed=\$((failed + 1))
    ! /usr/bin/id >/dev/null 2>&1 || failed=\$((failed + 1))
    count=\$((count + 1))
done
echo \"\$failed of \$count wrong\" >$work/answers" 2>/dev/null &
answers=$!
for i in $(seq 100); do
    printf '[service.app]\nmode = "enforce"\nallow = ["%s", "/usr/bin/env-%s"]\n' $tool $i >$config.new
    mv $config.new $config
    sleep 0.05
done
touch $work/done
wait $answers
echo "      $(cat $work/answers), after $(reactions) changes"
allowed "no wrong answer" grep -q '^0 of [1-9][0-9]' $work/answers
allowed "the rules did change" [ "$(reactions)" -ge 20 ]

echo "== the rules of the last of several services cannot be prepared"
unit other $nginx
daemon_reload
other() { in_unit other $nginx -c '"$@"; exit $?' nginx "$@"; }
rules() { printf '[service.app]\nmode = "enforce"\nallow = [%s]\n[service.other]\nmode = "enforce"\nallow = [%s]\n' "$1" "$2"; }
configure <<<"$(rules "\"$tool\"" "\"$tool\"")"
allowed "both have their program" app $tool
allowed "both have their program" other $tool
sleep 2 # The old rules are gone.
# There is room for the first one, but not for the second.
allowed "the map is almost full" python3 $here/fill_map.py ALLOWED_PROGRAMS 4
configure <<<"$(rules "\"/usr/bin/id\"" "\"/usr/bin/id\", \"/usr/bin/true\", \"/usr/bin/env\", \"/usr/bin/cat\", \"/usr/bin/tr\"")"
reported "that is reported" 'cannot add an allowed program or file.*The rules stay as they were'
denied "the first service did not get new rules" app /usr/bin/id
allowed "it has the old ones" app $tool
allowed "so has the other one" other $tool
stop

fi
if runs unprotected; then

late=/srv/tools/late
mkdir -p ${late%/*}
cp /usr/bin/true $late
ulimit -n 20000 # systemd permits more.
start

echo "== more programs than can be protected"
allow $late
allowed "control: the program" app $late
denied "changing it" app $nginx -c "echo x >>$late; exit \$?"
# These come first, and the directories above them count too. There is room for 4096.
below=$(printf '/d%.0s' $(seq 80))
for i in $(seq 60); do mkdir -p /opt/many/$i$below; many+=(/opt/many/$i$below/x); done
for i in $(seq 100); do mkdir /opt/many/last-$i; many+=(/opt/many/last-$i/x); done
allow # What is in use would keep its place.
allow "${many[@]}" $late
denied "one that is not protected" app $late
why="\"app\" may not start $late, although this is allowed: Torju cannot protect it.*too many files"
reported "the reason" "warning: $why"
reported "it is explained" "app was not allowed to start $late .*on the allowlist, but Torju cannot protect it"
allowed "torju check says why" check_says "$why"
allow $late
allowed "it can start again" app $late
denied "changing it" app $nginx -c "echo x >>$late; exit \$?"
sleep 0.5
"$torju" check 2>$work/check >/dev/null
denied "torju check has nothing to say about it" grep -q "$late" $work/check

echo "== two configurations that fit, but not together"
# `late` comes last, and is in both. The service tries all the time to start and to change it.
for i in $(seq 200 270); do mkdir -p /opt/many/$i$below; done
# The small ones take the last places.
half() {
    local i list=()
    for i in $(seq $1 $2); do list+=(/opt/many/$i$below/x); done
    for i in $(seq 100); do list+=(/opt/many/last-$i/x); done
    allow "${list[@]}" $late
}
half 1 30
allowed "control: the first one" app $late
half 200 230
allowed "control: the second one" app $late
rm -f $work/stop
app $nginx -c "
failed=0; count=0; changed=0
until [ -e $work/stop ]; do
    $late || failed=\$((failed + 1)); count=\$((count + 1))
    { : >>$late; } 2>/dev/null && changed=\$((changed + 1))
done
echo \$failed \$count \$changed >$work/tried" 2>/dev/null &
trying=$!
for _ in 1 2 3 4 5; do half 1 30; half 200 230; done
touch $work/stop; wait $trying
read -r failed count changed <$work/tried
echo "      $failed of $count starts failed, $changed changes were possible"
allowed "it was tried often" [ $count -gt 100 ]
allowed "each start works" [ $failed = 0 ]
allowed "no change works" [ $changed = 0 ]
allowed "both fit" check_says_nothing 'Torju cannot protect'
allow $late
# What is not allowed any more loses its protection the next time that the agent looks at the files.
touch ${late%/*}/other; sleep 1.5

echo "== the kernel side has no room left for names"
allowed "no room is left" python3 $here/fill_map.py PROTECTED_NAMES 0
allow $late $tool
denied "a program that is new" app $tool
reported "the reason" "\"app\" may not start $tool, although this is allowed: Torju cannot protect it.*cannot add a protected file"
allowed "torju check says why" check_says "\"app\" may not start $tool, although this is allowed"
allowed "one that was protected before" app $late
stop

fi

finish
