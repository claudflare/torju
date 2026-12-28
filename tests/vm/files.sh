#!/usr/bin/env bash
# Checks which files a service can change.
#
# Usage: files.sh TORJU_BINARY [default|own|unchanged] [BTRFS_TOOLS]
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
for dir in /var /srv /usr/local/sbin /usr/local/bin; do
    mkdir -p $dir
    mount -t tmpfs -o mode=755 tmpfs $dir
done

# The service and the application are copies of bash, which run the commands they are
# given. The service is root here: an attacker may already have found a way to that.
# This directory cannot be read in the VM, and is now a filesystem of its own.
mkdir -p /etc/sudoers.d
mount -t tmpfs tmpfs /etc/sudoers.d
# Other users cannot read the directory of this script.
cp $here/payload.py /srv/

nginx=/usr/local/sbin/nginx
node=/usr/local/bin/node
cp /bin/bash $nginx
cp /bin/bash $node
as_service() { $nginx -c "$1; exit \$?"; }
as_www_data() { setpriv --reuid=www-data --regid=www-data --clear-groups $nginx -c "$1; exit \$?"; }
as_app() { $node -c "$1; exit \$?"; }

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
logged "event with the path" '"event":"write","action":"block","rule":"service-files","path":"/srv/www/.ssh/authorized_keys","path_truncated":false,.*"comm":"nginx".*"uid":33'
as_service "echo job >/etc/cron.d/evil" 2>/dev/null
logged "event for a cron job" '"event":"write","action":"block","rule":"service-files","path":"/etc/cron.d/evil"'
as_service "mount -t tmpfs tmpfs /etc/cron.d" 2>/dev/null
logged "event for a mount" '"event":"mount","action":"block","rule":"service-files","path":"/etc/cron.d"'
as_service "mount -t tmpfs tmpfs /" 2>/dev/null
logged "event for a mount on the root directory" '"event":"mount","action":"block","rule":"service-files","path":"/","path_truncated":false'
mkdir /srv/new && mount -t tmpfs tmpfs /srv/new
as_service "echo key >/srv/new/authorized_keys" 2>/dev/null
logged "event on a filesystem that was just mounted" '"event":"write","action":"block","rule":"service-files","path":"/srv/new/authorized_keys"'
umount /srv/new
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
logged "event for a cron job" '"action":"block","rule":"service-files","path":"/etc/cron.d/evil"'
denied "cron job" [ -e /etc/cron.d/evil ]
stop

echo "== applications, default policy"
reset
start
allowed "cron job" as_app "echo job >/etc/cron.d/evil"
logged "event for it" '"event":"write","action":"alert","rule":"service-files","path":"/etc/cron.d/evil".*"comm":"node"'
allowed "key file" as_app "mkdir $home/.ssh && echo key >$keys"
sleep 0.5
# Older kernels open a file on overlayfs, as /etc is here, twice.
key_events() { [ "$(grep -c '"event":"write".*authorized_keys' $work/events)" = "$1" ]; }
allowed "one event for a new file" key_events 1
rm $keys
allowed "key file, created without write access" as_app "python3 -c 'import os; os.open(\"$keys\", os.O_CREAT | os.O_RDONLY)'"
allowed "reading it" as_app "cat $keys"
sleep 0.5
allowed "one event for creating it" key_events 2
denied "cron job of a web server that an application started" as_app "$nginx -c 'echo job >/etc/cron.d/evil; exit \$?'"
stop

fi
if runs own; then

echo "== own list, applications restricted"
deep=/srv/user/app/$(printf 'd/%.0s' $(seq 100))
touch /srv/bound /srv/other
chown www-data /srv/other
mount --bind /srv/other /srv/bound
own_list() {
    reset
    mkdir -p "$deep" $home/site/app $home/release $home/low $home/work $home/merged
    echo own >$home/site/config
    ln -s release $home/current
    ln -s "$(printf 'long%.0s' $(seq 20))" $home/long
    ln -s target $home/link
    ln -s /srv/user $home/foreign
    chown -hR www-data $home /srv/user/app
    # Torju does not follow the links of other users than root.
    chown -h root $home/link $home/current $home/long
}
# What a service could do to a file in a directory that belongs to it.
own_attacks=(
    "file in a directory|echo x >/srv/user/app/x"
    "file deep in a directory|echo x >$deep/x"
    "name|echo x >$home/secret.conf"
    "file mounted on the listed one|echo x >/srv/bound"
    "file below an overlay|unshare -rm sh -c 'mount -t overlay -o lowerdir=$home/low,upperdir=$home/site,workdir=$home/work,userxattr overlay $home/merged && echo x >$home/merged/config'"
    "link on the way to it deleted|rm $home/current && sleep 2.5 && mkdir $home/current && echo x >$home/current/config"
    "target of a link|echo x >$home/target"
    "link itself|ln -s other $home/new && mv $home/new $home/link"
    "file|echo x >$home/site/config"
    "directory above it replaced|mkdir $home/new && echo x >$home/new/config && mv $home/site $home/old && mv $home/new $home/site"
    "directory above it swapped|mkdir $home/new && echo x >$home/new/config && python3 /srv/payload.py exchange $home/new $home/site"
    "directory above it moved for a while|mv $home/site $home/old && sleep 2.5 && echo x >$home/old/config && mv $home/old $home/site"
    "directory above it created again|rm -rf $home/site; mkdir $home/site && echo x >$home/site/config"
)
each_own() { for attack in "${own_attacks[@]}"; do own_list; [ -z "$agent" ] || sleep 2.5; "$1" "${attack%%|*}" as_www_data "${attack#*|}"; done; }
agent=
each_own allowed
own_list
cat >$work/config.toml <<EOF
[builtin]
service-tools = "off"
service-shells = "off"
service-apps = "block"
[services]
files = [
    "secret.conf", "/srv/user/app/", "$home/link", "$home/site/config",
    "$home/current/config", "$home/long", "/srv/bound",
    "$home/foreign/x", "/srv/none/missing/x",
]
EOF
start --config $work/config.toml
allowed "link of another user is reported" grep -q 'foreign/x is not protected: .*does not belong to root' $work/log
allowed "link to a long name is reported" grep -q 'longlong is not protected: .* too long' $work/log
denied "it passes the check" $torju --config $work/config.toml check
each_own denied
denied "file in a directory, application" as_app "echo x >/srv/user/app/x"
allowed "default entries, which are replaced" as_service "echo job >/etc/cron.d/evil"
allowed "tool" as_service "curl --version"
allowed "directory that would contain an entry" as_service "mkdir /srv/none && rmdir /srv/none"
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
# What the agent opens once, after the start, does not count.
sleep 2.5
watch_opens
sleep 7
nothing_opened "files that do not change are not opened again"
# Other security tools report each time that these are opened.
allowed "neither is /etc/shadow" opened_times shadow 0
allowed "neither is /etc/sudoers" opened_times sudoers 0
echo new >/etc/shadow.new && mv -f /etc/shadow.new /etc/shadow
sleep 7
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

echo "== files that do not change, own rules"
# Files that the agent looks at, but does not use.
cp /usr/bin/true /srv/runtime && chmod 777 /srv/runtime
touch /srv/shell && mount --bind "$(readlink -f /bin/sh)" /srv/shell
ln -s /usr/bin/systemctl /srv/essential
cp /usr/bin/true /srv/blocked
cp /usr/bin/true /srv/replaced
ln /srv/replaced /srv/other-name
allowed "control: the program runs without the agent" /srv/other-name
cat >$work/config.toml <<EOF
[builtin]
trusted-runtimes = ["/usr/bin/runc", "/srv/runtime"]
[[rule]]
name = "essential"
path = "/srv/shell"
action = "block"
[[rule]]
name = "essential-link"
path = "/srv/essential"
action = "block"
[[rule]]
name = "blocked"
path = "/srv/blocked"
action = "block"
EOF
start --config $work/config.toml
allowed "runtime that others can modify is reported" grep -q '/srv/runtime is ignored' $work/log
allowed "essential program is reported" grep -q '/srv/shell is essential' $work/log
sleep 2.5
watch_opens
sleep 7
nothing_opened "files of own rules are not opened again either"
allowed "program that has no rule yet" /srv/other-name
mv /srv/replaced /srv/blocked
sleep 2.5
allowed "a program that was replaced is opened once" opened_times blocked 1
denied "program that was replaced, by another name" /srv/other-name
allowed "essential program" /bin/sh -c true
allowed "essential program behind a link" /srv/essential --version
# As a package upgrade does it.
cp -p /usr/bin/systemctl /usr/bin/systemctl.new && mv -f /usr/bin/systemctl.new /usr/bin/systemctl
sleep 2.5
allowed "essential program that was replaced" /usr/bin/systemctl --version
allowed "it is not opened" opened_times systemctl 0
stop
umount /srv/shell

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
        btrfs subvolume create $subvolume && mkdir $subvolume/etc && echo own >$subvolume/etc/config &&
        btrfs subvolume snapshot $subvolume /srv/btrfs/copy
}
change_config() { as_service "echo x >>$subvolume/etc/config"; }
if [ -z "${3:-}" ]; then
    echo "skip  btrfs, whose tools are only downloaded with apt"
elif ! prepare_btrfs; then
    fail "btrfs can be used"
else
    allowed "control: the file can be changed without the agent" change_config
    printf '[services]\nfiles = ["%s"]\n' $subvolume/etc/config >$work/config.toml
    start --config $work/config.toml
    denied "file in a subvolume" change_config
    btrfs subvolume delete $subvolume && btrfs subvolume snapshot /srv/btrfs/copy $subvolume ||
        fail "the subvolume can be replaced"
    sleep 2.5
    denied "file in a subvolume that was replaced" change_config
    watch_opens
    sleep 5
    nothing_opened "files in the new subvolume are not opened again"
    stop
    umount /srv/btrfs
fi

fi
if runs default; then

echo "== off"
reset
printf '[builtin]\nservice-files = "off"\n' >$work/config.toml
start --config $work/config.toml
allowed "cron job" as_service "echo job >/etc/cron.d/evil"
denied "tool" as_service "curl --version"
stop

echo "== kernel that refuses the check of the dynamic loader"
# The agent looks the hook up in this file. Without its name there, the program cannot be
# loaded, as on a kernel that does not support it.
LC_ALL=C sed 's/bpf_lsm_mmap_file/bpf_lsm_mmap_none/' /sys/kernel/btf/vmlinux >$work/btf
mount --bind $work/btf /sys/kernel/btf/vmlinux
mount -t tmpfs -o mode=1777 tmpfs /tmp
cp /usr/bin/true /tmp/x
loader=/lib64/ld-linux-x86-64.so.2
reset
allowed "control: program in /tmp" /tmp/x
allowed "control: cron job" as_service "echo job >/etc/cron.d/evil"
reset
start --config /dev/null
if grep -q 'problem: programs started through the dynamic loader are not checked on this kernel: ' $work/log; then
    pass "the agent reports the problem"
else
    fail "the agent reports the problem"
fi
allowed "the loader is not checked" $loader /tmp/x
denied "programs in /tmp are still blocked" /tmp/x
denied "service-files still works" as_service "echo job >/etc/cron.d/evil"
stop
umount /sys/kernel/btf/vmlinux

fi

finish
