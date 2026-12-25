#!/usr/bin/env bash
# Installs, updates and removes the Debian package.
#
# Usage: package.sh TORJU_BINARY PACKAGE
source "$(dirname "$0")/lib.sh"

exec 3>&1
package=$2
# Changes to the system stay in memory.
layers=$work/layers
mkdir -p $layers
mount -t tmpfs tmpfs $layers
for dir in etc usr var; do
    mkdir -p $layers/$dir/{upper,work}
    mount -t overlay -o "lowerdir=/$dir,upperdir=$layers/$dir/upper,workdir=$layers/$dir/work" overlay /$dir || exit 1
done
# The VM cannot read these files of the host. dpkg creates new ones.
rm -f /var/lib/dpkg/{lock,lock-frontend,triggers/Lock}
# systemd would wait for the disks of the host.
: >/etc/fstab
rm -f /etc/systemd/system/torju.service /usr/local/sbin/torju
mount -t tmpfs -o mode=1777 tmpfs /tmp
cp /bin/true /tmp/x

# See scenarios.sh for why there is a second systemd.
unshare -pf --mount-proc env container=test /usr/lib/systemd/systemd --system --unit=basic.target >$work/systemd.log 2>&1 &
in_systemd() { nsenter -t "$(pgrep -f 'systemd --system --unit=basic' | tail -1)" -m -p -- "$@"; }
for _ in $(seq 60); do in_systemd systemctl list-units >/dev/null 2>&1 && break; sleep 1; done
run_dpkg() {
    in_systemd timeout 120 dpkg --force-depends "$@" >$work/dpkg 2>&1 && return
    # The checks hide the output of what they run.
    sed 's/^/      /' $work/dpkg >&3
    return 1
}
installed() { run_dpkg -i "$package"; }
is_active() { in_systemd systemctl is-active torju; }
# A second systemd sees a copy of the mounts, so change the file in there.
without_bpf() { echo lockdown,capability,yama >$work/lsm; in_systemd mount --bind $work/lsm /sys/kernel/security/lsm; }
with_bpf() { in_systemd umount /sys/kernel/security/lsm; }

allowed "control: /tmp is not blocked" /tmp/x

echo "== system that is not ready"
without_bpf
allowed "installation" installed
allowed "it prints the kernel parameter" grep -q 'lsm=lockdown,capability,yama,bpf$' $work/dpkg
denied "service" is_active
with_bpf
allowed "removal" run_dpkg --purge torju
denied "configuration after a purge" in_systemd test -e /etc/torju

echo "== installation"
allowed "installation" installed
allowed "service" is_active
allowed "service after a reboot" in_systemd systemctl is-enabled torju
denied "/tmp" /tmp/x
allowed "configuration is valid" in_systemd /usr/sbin/torju check

echo "== update"
in_systemd sh -c 'echo "# mine" >>/etc/torju/config.toml'
allowed "update" installed
allowed "service" is_active
denied "/tmp" /tmp/x
allowed "own configuration is kept" in_systemd grep -q '^# mine' /etc/torju/config.toml
in_systemd systemctl disable --now torju 2>/dev/null
allowed "update while disabled" installed
denied "disabled service" is_active

echo "== removal"
in_systemd systemctl enable --now torju 2>/dev/null
in_systemd systemctl is-active torju; allowed "removal" run_dpkg -r torju
# TEMPORARY
/tmp/x || { cat $work/dpkg; pgrep -ax torju; in_systemd systemctl status torju --no-pager; in_systemd systemctl list-jobs --no-pager; sleep 2; /tmp/x; echo "after 2 s: $?"; pgrep -ax torju; tail -n 20 $work/systemd.log; }
allowed "/tmp is not blocked any more" /tmp/x
allowed "installation after a removal" installed
allowed "service" is_active
allowed "own configuration is still there" in_systemd grep -q '^# mine' /etc/torju/config.toml

finish
