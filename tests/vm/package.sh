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
# On some distributions, this service empties /tmp.
ln -sf /dev/null /etc/systemd/system/systemd-tmpfiles-setup.service
# systemd would wait for the disks of the host.
: >/etc/fstab
rm -f /etc/systemd/system/torju.service /usr/local/sbin/torju
mount -t tmpfs -o mode=1777 tmpfs /tmp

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
# The file is new each time: if it were missing, that would look like a block.
dropped() { cp /bin/true /tmp/x || exit 1; /tmp/x; }
is_active() { in_systemd systemctl is-active torju; }
is_enabled() { in_systemd systemctl is-enabled torju; }
# A second systemd sees a copy of the mounts, so change the file in there.
without_bpf() { echo lockdown,capability,yama >$work/lsm; in_systemd mount --bind $work/lsm /sys/kernel/security/lsm; }
with_bpf() { in_systemd umount /sys/kernel/security/lsm; }

allowed "control: /tmp is not blocked" dropped

echo "== system that is not ready"
without_bpf
allowed "installation" installed
allowed "it prints the kernel parameter" grep -q 'lsm=lockdown,capability,yama,integrity,bpf$' $work/dpkg
allowed "service after a reboot" is_enabled
denied "service" in_systemd timeout 60 systemctl start torju
sleep 3
allowed "it waits for the reboot" in_systemd systemctl is-failed torju
with_bpf
allowed "removal" run_dpkg --purge torju
denied "configuration after a purge" in_systemd test -e /etc/torju

echo "== systemd is not running"
in_image() { in_systemd unshare -m sh -c 'mount -t tmpfs tmpfs /run/systemd && dpkg --force-depends -i "$1"' sh "$package"; }
allowed "installation" in_image
in_systemd systemctl daemon-reload
allowed "service after a reboot" is_enabled
allowed "removal" run_dpkg --purge torju

echo "== installation that is interrupted"
mkdir $work/bin
cat >$work/bin/systemctl <<'EOF'
#!/bin/sh
[ "$1" != daemon-reload ] || exit 1
exec /usr/bin/systemctl "$@"
EOF
chmod +x $work/bin/systemctl
interrupted() { in_systemd env PATH="$work/bin:$PATH" dpkg --force-depends -i "$package"; }
denied "installation" interrupted
allowed "second attempt" run_dpkg --configure -a
allowed "service" is_active
allowed "service after a reboot" is_enabled
allowed "removal" run_dpkg --purge torju

echo "== installed by hand before"
install -D -m 755 "$torju" /usr/local/sbin/torju
cp "$here/../../dist/torju.service" /etc/systemd/system/
in_systemd systemctl daemon-reload
in_systemd systemctl enable --now torju 2>/dev/null
running_program() { in_systemd systemctl show -P ExecStart torju | grep -q "path=$1 " && is_active; }
allowed "installation" installed
allowed "it warns" grep -q 'THAT VERSION IS STILL USED' $work/dpkg
grep '^  sudo ' $work/dpkg | sed 's/sudo //' >$work/steps
allowed "the printed steps" in_systemd sh -e $work/steps
allowed "the package is used" running_program /usr/sbin/torju
allowed "service after a reboot" is_enabled
allowed "removal" run_dpkg --purge torju

echo "== installation"
allowed "installation" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
denied "/tmp" dropped
allowed "configuration is valid" in_systemd /usr/sbin/torju check

echo "== update"
in_systemd sh -c 'echo "# mine" >>/etc/torju/config.toml'
allowed "update" installed
allowed "service" is_active
denied "/tmp" dropped
allowed "own configuration is kept" in_systemd grep -q '^# mine' /etc/torju/config.toml
in_systemd systemctl disable --now torju 2>/dev/null
allowed "update while disabled" installed
denied "disabled service" is_active
denied "disabled service after a reboot" is_enabled
allowed "it says so" grep -q 'service is disabled' $work/dpkg

echo "== removal"
in_systemd systemctl enable --now torju 2>/dev/null
allowed "removal" run_dpkg -r torju
allowed "/tmp is not blocked any more" dropped
allowed "installation after a removal" installed
allowed "service" is_active
allowed "own configuration is still there" in_systemd grep -q '^# mine' /etc/torju/config.toml

finish
