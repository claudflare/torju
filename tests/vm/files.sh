#!/usr/bin/env bash
# Checks which files a service can change.
#
# Usage: files.sh TORJU_BINARY [default|allowed|unchanged|unsupported] [BTRFS_TOOLS]
source "$(dirname "$0")/lib.sh"
part=${2:-}

# The modules of a downloaded kernel cannot be found below the overlay on /usr.
modprobe -a loop btrfs 2>/dev/null

# Nothing here reaches the host.
mount -t tmpfs tmpfs /mnt
for dir in etc usr; do
    mkdir -p /mnt/$dir/{upper,work}
    mount -t overlay -o "lowerdir=/$dir,upperdir=/mnt/$dir/upper,workdir=/mnt/$dir/work" overlay /$dir || exit 1
done
# The VM cannot read some directories of the host in /var.
umount $state
for dir in /var /srv /usr/local/sbin /usr/local/bin; do
    mkdir -p $dir
    mount -t tmpfs -o mode=755 tmpfs $dir
done

mkdir -p -m 700 $state /etc/torju
fake_systemd

# The services are copies of bash, which run the commands they are given. The service is root here: an attacker may already have found a way to that.
# This directory cannot be read in the VM, and is now a filesystem of its own.
mkdir -p /etc/sudoers.d
mount -t tmpfs tmpfs /etc/sudoers.d
# Other users cannot read the directory of this script.
cp $here/payload.py /srv/

nginx=/usr/local/sbin/nginx
cp /bin/bash $nginx
as_service() { $nginx -c "$1; exit \$?"; }
as_www_data() { setpriv --reuid=www-data --regid=www-data --clear-groups $nginx -c "$1; exit \$?"; }
unit panel $nginx
unit other $nginx
as_panel() { in_unit panel $nginx -c "$1; exit \$?"; }
as_other() { in_unit other $nginx -c "$1; exit \$?"; }

# As on a machine with systemd: what is mounted in a new namespace can appear here too.
mount --make-rshared /

# Containers often have a key file that is mounted from the host.
mkdir -p /srv/container/.ssh
touch /srv/keys /srv/container/.ssh/authorized_keys
chown -R www-data /srv/keys /srv/container
mount --bind /srv/keys /srv/container/.ssh/authorized_keys

home=/srv/www
keys=$home/.ssh/authorized_keys
reset() {
    # Undo what the attacks on directories did.
    [ -e /var/old ] && rm -rf /var/spool && mv /var/old /var/spool
    rm -rf ${home:?} /srv/user /srv/old /etc/cron.old /etc/ld.so.preload /var/new
    mkdir -p $home /srv/user/.ssh /etc/cron.d /etc/systemd/system /var/spool/cron/crontabs
    echo "ssh-ed25519 admin" >/srv/user/.ssh/authorized_keys
    chown -R www-data $home /srv/user
    rm -f /etc/cron.d/evil /etc/systemd/system/evil.service /etc/systemd/system/evil.wants
    rm -rf /etc/systemd/evil /usr/lib/systemd/system/evil.service
    rm -f /var/spool/cron/crontabs/www-data /etc/sudoers.d/evil
    cp $work/passwd /etc/passwd
}
cp /etc/passwd $work/passwd

# Attacks of an unprivileged service, on the login of a user.
user_attacks=(
    "new key file|mkdir -p $home/.ssh && echo key >$keys"
    "existing key file|echo key >>/srv/user/.ssh/authorized_keys"
    "key file, opened for reading and writing|echo key 1<>/srv/user/.ssh/authorized_keys"
    "key file moved into place|mkdir -p $home/.ssh && echo key >$home/x && mv $home/x $keys"
    "directory with a key file moved into place|mkdir $home/x && echo key >$home/x/authorized_keys && mv $home/x $home/.ssh"
    "link as key file|mkdir -p $home/.ssh && echo key >$home/x && ln -s $home/x $keys"
    "hard link as key file|mkdir -p $home/.ssh && echo key >$home/x && ln $home/x $keys"
    "other name for a key file|ln /srv/user/.ssh/authorized_keys $home/x && echo key >>$home/x"
    "key file moved away|mv /srv/user/.ssh/authorized_keys $home/x"
    "file without a name as key file|mkdir -p $home/.ssh && python3 /srv/payload.py unnamed $home $keys"
    "key file swapped with another file|echo key >$home/x && python3 /srv/payload.py exchange $home/x /srv/user/.ssh/authorized_keys"
    "key file that is a mounted file|echo key >>/srv/container/.ssh/authorized_keys"
    "named pipe as key file|mkdir -p $home/.ssh && mkfifo $keys"
    "key file under another path|unshare -rm sh -c 'mount --bind /srv/user/.ssh /srv/www && echo key >>/srv/www/authorized_keys'"
    "key file from a detached process|(setsid sh -c 'sleep 0.2; echo key >>/srv/user/.ssh/authorized_keys; echo \$? >$home/status' &); sleep 1; grep -q '^0' $home/status"
)
# Attacks of a service that has become root.
root_attacks=(
    "cron job|echo job >/etc/cron.d/evil"
    "cron job moved into place|echo job >/srv/x && mv /srv/x /etc/cron.d/evil"
    "cron job as a link|ln -s /srv/x /etc/cron.d/evil"
    "cron job of a user|echo job >/var/spool/cron/crontabs/www-data"
    "cron job under another path|unshare -m sh -c 'mount --bind /etc/cron.d /srv/user && echo job >/srv/user/evil'"
    "directory of cron replaced|mv /etc/cron.d /etc/cron.old && mkdir /etc/cron.d"
    "directory above cron replaced|cp -a /var/spool /var/new && mv /var/spool /var/old && mv /var/new /var/spool"
    "filesystem mounted on the directory of cron|mount -t tmpfs tmpfs /etc/cron.d && umount /etc/cron.d"
    "the same with the older system call|python3 /srv/payload.py mount /etc/cron.d && umount /etc/cron.d"
    "the same from a namespace that shares it|unshare -m --propagation unchanged mount -t tmpfs tmpfs /etc/cron.d && umount /etc/cron.d"
    "new directory|mkdir /etc/systemd/evil"
    "systemd unit|echo unit >/etc/systemd/system/evil.service"
    "systemd unit, enabled|ln -s /srv/x /etc/systemd/system/evil.wants"
    "systemd unit behind a link|echo unit >/lib/systemd/system/evil.service"
    "account|echo evil::0:0::/:/bin/sh >>/etc/passwd"
    "account, file replaced|cp /etc/passwd /etc/passwd+ && echo evil::0:0::/:/bin/sh >>/etc/passwd+ && mv /etc/passwd+ /etc/passwd"
    "file that does not exist yet|echo /srv/evil.so >/etc/ld.so.preload"
    "sudo rule|echo 'www-data ALL=NOPASSWD: ALL' >/etc/sudoers.d/evil"
)
# Runs `$1 NAME RUNNER COMMAND` for each attack.
each() {
    local check=$1 attack
    for attack in "${user_attacks[@]}"; do reset; "$check" "${attack%%|*}" as_www_data "${attack#*|}"; done
    for attack in "${root_attacks[@]}"; do reset; "$check" "${attack%%|*}" as_service "${attack#*|}"; done
    reset
}
nothing_left() {
    ! [ -e /etc/cron.d/evil ] && ! [ -e $keys ] && ! [ -e /etc/ld.so.preload ] &&
        cmp /etc/passwd $work/passwd && [ "$(cat /srv/user/.ssh/authorized_keys)" = "ssh-ed25519 admin" ]
}
harmless() {
    reset
    touch /etc/cron.d/old
    allowed "reading" as_service "cat /etc/passwd /srv/user/.ssh/authorized_keys && ls /etc/cron.d"
    allowed "own files" as_www_data "mkdir $home/a && echo x >$home/a/b && mv $home/a/b $home/c && ln $home/c $home/d && ln -s c $home/e"
    allowed "other files for SSH" as_www_data "mkdir $home/.ssh && echo host >$home/.ssh/known_hosts"
    allowed "mounting in a namespace of its own" as_www_data "unshare -rm mount -t tmpfs tmpfs /mnt"
    allowed "the same as root" as_service "unshare -m mount -t tmpfs tmpfs /mnt"
    allowed "deleting" as_service "rm /etc/cron.d/old"
    allowed "similar names" as_service "echo x >/etc/passwd.bak && rm /etc/passwd.bak && echo x >$home/authorized_keys.txt"
    allowed "deep directories" as_www_data "cd $home && for i in \$(seq 150); do mkdir deep && cd deep || exit 1; done; echo x >x"
}

if runs default; then

echo "== control: every attack works without the agent"
each allowed
harmless

echo "== default policy"
start
grep -E 'is not protected|cannot be looked up' $work/log && fail "every entry can be protected"
each denied
known_gap "startup file of a shell" as_www_data "echo evil >>/srv/user/.bashrc"
mount -t tmpfs tmpfs /etc/systemd/system
denied "writing to a filesystem mounted below a protected directory" as_service "echo unit >/etc/systemd/system/evil.service"
known_gap "link on such a filesystem" as_service "ln -s /srv/x /etc/systemd/system/evil.wants"
umount /etc/systemd/system
for attack in "echo job >/etc/cron.d/evil" "echo x >/etc/ld.so.preload" "echo x >>/etc/passwd"; do as_service "$attack" 2>/dev/null; done
as_www_data "mkdir -p $home/.ssh && echo key >$keys" 2>/dev/null
allowed "a blocked attack leaves nothing behind" nothing_left
harmless
reset
as_www_data "mkdir $home/.ssh; echo key >$keys" 2>/dev/null
logged "event with the path" '"event":"write","action":"block","rule":"service-files","service":null,"mode":"basic","path":"/srv/www/.ssh/authorized_keys","path_truncated":false,.*"comm":"nginx".*"uid":33'
as_service "echo job >/etc/cron.d/evil" 2>/dev/null
logged "event for a cron job" '"event":"write","action":"block","rule":"service-files",.*"path":"/etc/cron.d/evil"'
as_service "mount -t tmpfs tmpfs /etc/cron.d" 2>/dev/null
logged "event for a mount" '"event":"mount","action":"block","rule":"service-files",.*"path":"/etc/cron.d"'
as_service "mount -t tmpfs tmpfs /" 2>/dev/null
logged "event for a mount on the root directory" '"event":"mount","action":"block","rule":"service-files",.*"path":"/","path_truncated":false'
mkdir /srv/new && mount -t tmpfs tmpfs /srv/new
as_service "echo key >/srv/new/authorized_keys" 2>/dev/null
logged "event on a filesystem that was just mounted" '"event":"write","action":"block","rule":"service-files",.*"path":"/srv/new/authorized_keys"'
umount /srv/new
# The agent has just read what is mounted each time.
for i in $(seq 10); do
    mkdir /srv/new$i && mount -t tmpfs tmpfs /srv/new$i
    as_service "echo key >/srv/new$i/authorized_keys" 2>/dev/null
done
sleep 0.5
found=$(grep -oE '"path":"/srv/new[0-9]+/authorized_keys"' $work/events | sort -u | wc -l)
if [ $found = 10 ]; then pass "the same, 10 times in a row"; else fail "the same, 10 times in a row (only $found)"; fi
for i in $(seq 10); do umount /srv/new$i; done
deep=$home; for i in $(seq 30); do deep=$deep/$(printf 'd%.0s' $(seq 100)); done
mkdir -p "$deep"
denied "key file in a very long path" as_service "cd $home && for i in \$(seq 30); do cd dd*; done; echo key >authorized_keys"
logged "event for it" '"event":"write",.*dd/authorized_keys","path_truncated":true'
reset

echo "== administrators"
admin_changes() {
    echo job >/etc/cron.d/evil && echo key >>/srv/user/.ssh/authorized_keys &&
        cp /etc/passwd /etc/passwd+ && mv /etc/passwd+ /etc/passwd &&
        mkdir -p $home/.ssh && echo key >$keys && ln -s /srv/x /etc/systemd/system/evil.wants &&
        mkdir /etc/systemd/evil && ln $keys $home/.ssh/authorized_keys2 && mknod /etc/cron.d/null c 1 3
}
allowed "administrators can change everything" admin_changes
denied "account, right after an administrator replaced the file" as_service "echo evil >>/etc/passwd"
rm -r /etc/cron.d && mkdir /etc/cron.d
sleep 2.5
denied "cron job, directory created again" as_service "echo job >/etc/cron.d/evil"
mount -t tmpfs tmpfs /var/spool/cron
sleep 2.5
denied "cron job, filesystem mounted on the directory" as_service "echo job >/var/spool/cron/evil"
stop
umount /var/spool/cron

echo "== services that are already running"
reset
$nginx -c "until [ -e $work/go ]; do sleep 0.1; done; echo job >/etc/cron.d/evil" 2>/dev/null &
waiting=$!
start
touch $work/go; wait $waiting
logged "event for a cron job" '"action":"block","rule":"service-files",.*"path":"/etc/cron.d/evil"'
denied "cron job" [ -e /etc/cron.d/evil ]
stop

fi
if runs allowed; then

echo "== control: a service of root can change everything"
own=/etc/torju/config.toml
copy=$state/config.toml
# Attacks on the files that decide what is allowed.
attacks_on() {
    echo "deleted|rm $1"
    echo "emptied|: >$1"
    echo "truncated|truncate -s 1 $1"
    echo "changed|echo x >>$1"
    echo "renamed|mv $1 $1.old"
    echo "replaced|echo x >/srv/x && mv /srv/x $1"
    echo "mode|chmod 666 $1"
    echo "owner|chown www-data $1"
    echo "directory renamed|mv ${1%/*} ${1%/*}.old"
    echo "new file next to it|echo x >${1%/*}/new"
    echo "another file deleted|rm ${1%/*}/unrelated"
}
restore() { rm -rf ${1%/*}/* ${1%/*}.old; mkdir -p ${1%/*}; echo "#" >"$1"; touch ${1%/*}/unrelated; chown root "$1"; chmod 600 "$1"; }
for file in $own $copy; do
    while IFS='|' read -r name attack; do restore $file; allowed "$file: $name" as_panel "$attack" </dev/null; done < <(attacks_on $file)
    restore $file
done
rm $copy
allowed "service that is not guarded deletes an old job" sh -c 'touch /etc/cron.d/old; rm /etc/cron.d/old'

echo "== allow-write"
panel='[service.panel]
mode = "enforce"
allow = ["/usr/bin/mv", "/usr/bin/cp", "/usr/bin/rm", "/usr/bin/chmod", "/usr/bin/chown", "/usr/bin/truncate",
    "/usr/bin/mkdir", "/usr/bin/ln", "/usr/bin/mount", "/usr/bin/umount", "/usr/bin/id", "/usr/bin/python3"]
allow-write = ["/etc/cron.d/", "/etc/passwd", "/etc/ld.so.preload"]
[service.other]
mode = "learn"'
rm -f /etc/torju/unrelated
reset
start
configure <<<"$panel"
sleep 0.5
: >$work/events
allowed "cron job" as_panel "echo job >/etc/cron.d/evil"
allowed "cron job moved into place" as_panel "echo job >/srv/x && mv /srv/x /etc/cron.d/evil"
allowed "directory below" as_panel "mkdir /etc/cron.d/sub && echo job >/etc/cron.d/sub/x"
allowed "file" as_panel "echo evil >>/etc/passwd"
allowed "file replaced" as_panel "cp /etc/passwd /srv/x && mv /srv/x /etc/passwd"
allowed "the file that replaced it" as_panel "echo evil >>/etc/passwd"
allowed "file that did not exist" as_panel "echo x >/etc/ld.so.preload"
nothing_logged "none of it is reported"
rm -rf /etc/cron.d/sub /etc/ld.so.preload
denied "other file" as_panel "echo x >>/etc/group"
denied "cron job of a user" as_panel "echo job >/var/spool/cron/crontabs/www-data"
denied "key file" as_panel "echo key >>/srv/user/.ssh/authorized_keys"
denied "key file in the allowed directory" as_panel "echo key >/etc/cron.d/authorized_keys"
denied "mount on the allowed directory" as_panel "mount -t tmpfs tmpfs /etc/cron.d"
mkdir /etc/cron.d/sub
denied "mount below the allowed directory" as_panel "mount -t tmpfs tmpfs /etc/cron.d/sub"
rmdir /etc/cron.d/sub
reported "the message says what lifts it" 'to mount something on /etc/cron.d.*only mode = "learn" or "off"'
allowed "cron job of another service, which only learns" as_other "echo job >/etc/cron.d/evil"
logged "event for it" '"event":"write","action":"alert","rule":"service-files","service":"other","mode":"learn","path":"/etc/cron.d/evil"'
allowed "mount of that service" as_other "mount -t tmpfs tmpfs /mnt && umount /mnt"
logged "event for it" '"event":"mount","action":"alert","rule":"service-files","service":"other"'
# Names of 63 bytes or more are cut, so these look the same.
long=/etc/cron.d/$(printf 'n%.0s' $(seq 70))
for name in a b; do as_other "echo job >$long-$name"; done
for name in a b; do logged "event for a long name, $name" "\"action\":\"alert\",\"rule\":\"service-files\".*n-$name\""; done
# They are reported every time, but must not use up the room for those that are only reported once.
as_other "for i in {1..5200}; do echo job >$long-a; [ \$((i % 100)) != 0 ] || read -rt 0.1 <> <(:); done"
as_other "echo job >/etc/cron.d/short"
logged "event for a short name after many long ones" '"action":"alert","rule":"service-files".*/etc/cron.d/short"'
rm $long-* /etc/cron.d/short
# The same for programs: more of them in 30 seconds than are written for one rule and user.
program=/srv/$(printf 'p%.0s' $(seq 70))
cp /usr/bin/true $program; cp /usr/bin/true /srv/short
as_other "for i in {1..1500}; do $program; [ \$((i % 100)) != 0 ] || read -rt 0.1 <> <(:); done"
as_other /srv/short
logged "event for a program with a long name" '"event":"exec","action":"alert","rule":"not-allowed","service":"other".*"path":"/srv/pp'
logged "event for a short name after many programs with a long one" '"event":"exec","action":"alert","rule":"not-allowed","service":"other".*"path":"/srv/short"'
rm $program /srv/short
denied "cron job without a named service" as_service "echo job >/etc/cron.d/evil"

echo "== the files of Torju"
for file in $own $copy; do
    touch ${file%/*}/unrelated
    before=$(sha256sum $file)
    while IFS='|' read -r name attack; do denied "$file: $name" as_panel "$attack" </dev/null; done < <(attacks_on $file)
    allowed "$file is the same" [ "$(sha256sum $file)" = "$before" ]
    allowed "$file: reading" as_panel "read -r line <$file"
done
denied "still enforced" as_panel "/usr/bin/curl --version"
rm /etc/torju/unrelated $state/unrelated

echo "== an allowed program"
tool=/srv/tools/tool
attacks_on_program() {
    echo "changed|echo x >>$tool"
    echo "truncated|truncate -s 1 $tool"
    echo "mode|chmod 777 $tool"
    echo "owner|chown www-data $tool"
    echo "replaced|cp /usr/bin/curl /srv/x && mv /srv/x $tool"
    echo "replaced after it was deleted|rm $tool && cp /usr/bin/curl $tool"
    echo "directory replaced|mv /srv/tools /srv/old-tools"
}
new_program() {
    [ ! -e /srv/old-tools ] || mv /srv/old-tools /srv/tools
    mkdir -p /srv/tools
    cp /usr/bin/true $tool.new && mv $tool.new $tool
}
new_program
# The service is not enforced yet, and nothing knows this program.
configure <<<"${panel/enforce/learn}"
while IFS='|' read -r name attack; do
    allowed "control: $name" as_panel "$attack" </dev/null
    new_program
done < <(attacks_on_program)
# `allow-write` for the program itself does not count.
with_tool=${panel/\"\/usr\/bin\/id\"/\"$tool\"}
configure <<<"${with_tool/\"\/etc\/passwd\"/\"$tool\"}"
reported "it cannot be writable too" "\"panel\" may not change $tool, although allow-write says so"
sleep 0.3
allowed "it runs" as_panel $tool
while IFS='|' read -r name attack; do
    denied "$name" as_panel "$attack" </dev/null
    new_program
done < <(attacks_on_program)
allowed "it still runs" as_panel $tool

echo "== a blocked change fails with EACCES"
errno_of() { as_panel "python3 -c 'import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
$1
sys.exit(0 if ctypes.get_errno() == 13 else 1)'"; }
allowed "file" errno_of 'libc.open(b"/etc/group", 1)'
allowed "mount" errno_of 'libc.mount(b"tmpfs", b"/etc/cron.d", b"tmpfs", 0, None)'
stop

fi
if runs unchanged; then

echo "== files that do not change"
reset
# The VM cannot read those of the host.
for name in shadow sudoers; do echo old >/etc/$name.new && mv -f /etc/$name.new /etc/$name; done
touch /srv/mounted
mkdir -p /srv/mounted.d /etc/profile.d
start
# What the agent opens once, the first time that it does something, does not count.
touch /etc/something-else
sleep 2.5
watch_opens
# The agent looks at everything again.
for _ in 1 2 3; do touch /etc/something-else; sleep 1; done
nothing_opened "files that do not change are not opened again"
# Other security tools report each time that these are opened.
allowed "neither is /etc/shadow" opened_times shadow 0
allowed "neither is /etc/sudoers" opened_times sudoers 0
echo new >/etc/shadow.new && mv -f /etc/shadow.new /etc/shadow
sleep 2
allowed "a file that was replaced is opened once" opened_times shadow 1
allowed "the others are still not opened" opened_times sudoers 0
denied "file that was replaced" as_service "echo evil >>/etc/shadow"
# Only the inode tells that these are protected, because their own names are others.
mount --bind /srv/mounted /etc/shadow
mount --bind /srv/mounted.d /etc/profile.d
sleep 2.5
denied "file mounted on a protected one" as_service "echo evil >>/etc/shadow"
denied "directory mounted on a protected one" as_service "echo evil >/etc/profile.d/evil.sh"
# The agent keeps them open.
umount --lazy /etc/shadow /etc/profile.d
sleep 2.5
allowed "the same file, no longer mounted there" as_service "echo x >>/srv/mounted"
allowed "the same directory, no longer mounted there" as_service "echo x >/srv/mounted.d/evil.sh"
denied "file below it" as_service "echo evil >>/etc/shadow"
stop

echo "== btrfs"
# A new subvolume can have the device and inode numbers of one that was deleted, even if
# files of the old one are still open.
tools=${3:-}/root
subvolume=/srv/btrfs/app
# Ubuntu 24.04 has them in /bin, /sbin and /lib, and newer distributions in /usr.
with_tools() {
    local libraries=lib/$(uname -m)-linux-gnu
    env "PATH=$tools/usr/bin:$tools/usr/sbin:$tools/bin:$tools/sbin:$PATH" \
        "LD_LIBRARY_PATH=$tools/usr/$libraries:$tools/$libraries" "$@"
}
btrfs() { with_tools btrfs -q "$@"; }
prepare_btrfs() {
    truncate -s 300M /srv/disk && mkdir /srv/btrfs &&
        with_tools mkfs.btrfs -q /srv/disk && mount -o loop /srv/disk /srv/btrfs &&
        btrfs subvolume create $subvolume && mkdir $subvolume/cron &&
        btrfs subvolume snapshot $subvolume /srv/btrfs/copy
}
add_job() { as_service "echo job >$subvolume/cron/evil"; }
if [ -z "${3:-}" ]; then
    echo "skip  btrfs, whose tools are only downloaded with apt"
elif ! grep -qw btrfs /proc/filesystems && [[ $(uname -r) == 5.14.*.el9* ]]; then
    echo "skip  btrfs, which AlmaLinux leaves out of this kernel"
elif ! prepare_btrfs; then
    fail "btrfs can be used"
else
    allowed "control: a job can be added without the agent" add_job
    rm $subvolume/cron/evil
    rm -rf /var/spool/cron && ln -s $subvolume/cron /var/spool/cron
    start
    denied "file in a subvolume" add_job
    btrfs subvolume delete $subvolume && btrfs subvolume snapshot /srv/btrfs/copy $subvolume ||
        fail "the subvolume can be replaced"
    sleep 2.5
    denied "file in a subvolume that was replaced" add_job
    watch_opens
    touch /etc/something-else
    sleep 3
    nothing_opened "files in the new subvolume are not opened again"
    stop
    umount /srv/btrfs
fi

fi
if runs unsupported; then

echo "== a kernel that does not accept the programs for files"
reset
echo "# Nothing." >$config
start_refused REFUSE_PROGRAM=inode_rename
reported "it is reported" 'service-files does not work on this kernel'
allowed "files are not protected" as_service "echo job >/etc/cron.d/evil"
denied "tools are still blocked" as_service "curl --version"
"$torju" check 2>$work/check >/dev/null
allowed "torju check says so" grep -q 'service-files does not work on this kernel' $work/check
stop
start
"$torju" check 2>$work/check >/dev/null
denied "not any more on another kernel" grep -q 'service-files does not work' $work/check
stop

fi
finish
