#!/usr/bin/env bash
# Installs, updates and removes the Debian package.
#
# Usage: package.sh TORJU_BINARY PACKAGE OLD_PACKAGE [ready|masked|by-hand|old|journal|update|previous]
#            (the old package is 0.3.1 for "previous", and 0.1.0 for the others)
source "$(dirname "$0")/lib.sh"

exec 3>&1
package=$2
old_package=$3
part=${4:-}
# Changes to the system stay in memory.
layers=$work/layers
mkdir -p $layers
mount -t tmpfs tmpfs $layers
for dir in etc usr var; do
    mkdir -p $layers/$dir/{upper,work}
    mount -t overlay -o "lowerdir=/$dir,upperdir=$layers/$dir/upper,workdir=$layers/$dir/work" overlay /$dir || exit 1
done
# The packages of the host, from run.sh.
mount -t tmpfs tmpfs /var/lib/dpkg
tar -xf "$here/../../target/vm/dpkg.tar" -C /var/lib || exit 1
# Not needed here, and slow.
rm -f /etc/dpkg/dpkg.cfg.d/needrestart
# On some distributions, this service empties /tmp.
ln -sf /dev/null /etc/systemd/system/systemd-tmpfiles-setup.service
# Takes seconds, and reads the libraries of the host.
ln -sf /dev/null /etc/systemd/system/ldconfig.service
# These jobs of the host would lock the list of packages.
for unit in apt-daily apt-daily-upgrade; do
    ln -sf /dev/null /etc/systemd/system/$unit.timer
    ln -sf /dev/null /etc/systemd/system/$unit.service
done
# systemd would wait for the disks of the host.
: >/etc/fstab
# These read the configuration of the host each time that systemd reloads.
mount -t tmpfs tmpfs /usr/lib/systemd/system-generators
rm -f /etc/systemd/system/torju.service /usr/local/sbin/torju
mount -t tmpfs -o mode=1777 tmpfs /tmp

# See scenarios.sh for why there is a second systemd.
unshare -pf --mount-proc env container=test /usr/lib/systemd/systemd --system --unit=basic.target >$work/systemd.log 2>&1 &
in_systemd() { nsenter -t "$(pgrep -f 'systemd --system --unit=basic' | tail -1)" -m -p -- "$@"; }
for _ in $(seq 60); do in_systemd systemctl list-units >/dev/null 2>&1 && break; sleep 1; done
# systemd forgets a service that has stopped, unless another unit refers to it. On
# a real system, that is multi-user.target.
cat >/etc/systemd/system/holder.service <<'EOF'
[Unit]
After=torju.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
EOF
# Also makes systemd forget that the service ran, as a reboot does.
hold() {
    in_systemd systemctl stop holder 2>/dev/null
    in_systemd systemctl daemon-reload
    in_systemd systemctl start holder
}
hold
run_dpkg() {
    in_systemd timeout 120 dpkg --force-depends "$@" >$work/dpkg 2>&1 && return
    # The checks hide the output of what they run.
    sed 's/^/      /' $work/dpkg >&3
    return 1
}
installed() { run_dpkg -i "$package"; }
in_image() { in_systemd unshare -m sh -c 'mount -t tmpfs tmpfs /run/systemd && dpkg --force-depends -i "$1"' sh "$1"; }
purged() { run_dpkg --purge torju && hold; }
old_installed() { run_dpkg -i "$old_package"; }
# The file is new each time: if it were missing, that would look like a block.
dropped() { cp /bin/true /tmp/x || exit 1; /tmp/x; }
# What a web server must not do, and an administrator can.
mkdir -p /etc/cron.d
cp /bin/bash /usr/local/sbin/nginx
cron_job() { rm -f /etc/cron.d/evil; $1 -c 'echo job >/etc/cron.d/evil; exit $?'; }
web_program() { cp /bin/true /tmp/x || exit 124; /usr/local/sbin/nginx -c '/tmp/x; exit $?'; }
event_for_cron_job() {
    for _ in $(seq 30); do
        in_systemd journalctl -u torju -o cat | grep -q '"action":"block","rule":"service-files",.*"path":"/etc/cron.d/evil"' && return
        sleep 0.5
    done
    in_systemd journalctl -u torju -o cat -n 5 >&3
    return 1
}
is_active() { in_systemd systemctl is-active torju; }
# A program that an update has replaced is shown as "(deleted)".
running_file() { [ "$(in_systemd sh -c 'readlink /proc/$(systemctl show -P MainPID torju)/exe')" = "$1" ]; }
follow_steps() { grep '^  sudo ' $work/dpkg | sed 's/sudo //' >$work/steps; in_systemd sh -e $work/steps; }
is_enabled() { in_systemd systemctl is-enabled torju; }
# A second systemd sees a copy of the mounts, so change the file in there.
lsm_list() { echo "$1" >$work/lsm; in_systemd mount --bind $work/lsm /sys/kernel/security/lsm; }
without_bpf() { lsm_list lockdown,capability,yama; }
with_bpf() { in_systemd umount /sys/kernel/security/lsm; }

allowed "control: /tmp is not blocked" dropped
allowed "control: a web server can add a cron job" cron_job /usr/local/sbin/nginx
allowed "control: a web server can start programs in /tmp" web_program

if runs ready; then

echo "== system that is not ready"
without_bpf
allowed "installation" installed
allowed "it prints the kernel parameter" grep -q 'lsm=lockdown,capability,yama,integrity,bpf$' $work/dpkg
allowed "service after a reboot" is_enabled
denied "service" in_systemd timeout 60 systemctl start torju
sleep 3
allowed "it waits for the reboot" in_systemd systemctl is-failed torju
with_bpf
allowed "update of a service that failed" installed
allowed "service" is_active
denied "cron job of a web server" cron_job /usr/local/sbin/nginx
allowed "event for it" event_for_cron_job
allowed "cron job of an administrator" cron_job bash
allowed "removal" purged
denied "configuration after a purge" in_systemd test -e /etc/torju
denied "last valid configuration after a purge" in_systemd test -e /var/lib/torju

echo "== list of LSMs that cannot be read"
lsm_list ""
allowed "installation" installed
denied "it prints a kernel parameter" grep -q 'lsm=' $work/dpkg
allowed "service" is_active
with_bpf
allowed "removal" purged

echo "== systemd is not running"
allowed "installation" in_image "$package"
in_systemd systemctl daemon-reload
allowed "service after a reboot" is_enabled
allowed "removal" purged

allowed "installation of 0.1.0" in_image "$old_package"
in_systemd systemctl daemon-reload
allowed "update" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
allowed "removal" purged

fi
if runs masked; then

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
allowed "removal" purged
denied "installation" interrupted
allowed "another installation" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
allowed "removal" purged

echo "== masked service"
in_systemd systemctl mask torju 2>/dev/null
allowed "installation" installed
allowed "it says so" grep -q 'service is masked' $work/dpkg
denied "service" is_active
allowed "the printed steps" follow_steps
allowed "service" is_active
in_systemd systemctl mask torju 2>/dev/null
allowed "update while masked and running" installed
allowed "the printed steps" follow_steps
allowed "the new version is used" running_file /usr/sbin/torju
allowed "removal" purged
in_systemd systemctl mask torju 2>/dev/null
allowed "installation" installed
in_systemd systemctl unmask torju 2>/dev/null
in_systemd systemctl enable --now torju 2>/dev/null
in_systemd systemctl disable --now torju 2>/dev/null
allowed "update while disabled" installed
denied "disabled service" is_active
denied "disabled service after a reboot" is_enabled
allowed "removal" purged

fi
if runs by-hand; then

by_hand() {
    install -D -m 755 "$torju" /usr/local/sbin/torju
    cp "$here/../../dist/torju.service" /etc/systemd/system/
    in_systemd systemctl daemon-reload
    in_systemd systemctl enable --now torju 2>/dev/null
}
running_program() { in_systemd systemctl show -P ExecStart torju | grep -q "path=$1 " && is_active; }

echo "== installed by hand after a removal"
allowed "installation" installed
allowed "removal" run_dpkg -r torju
by_hand
allowed "purge" run_dpkg --purge torju
allowed "it is still used" running_program /usr/local/sbin/torju
allowed "service after a reboot" is_enabled

allowed "installation" installed
allowed "purge" purged
allowed "it is still used" running_program /usr/local/sbin/torju
allowed "service after a reboot" is_enabled
in_systemd systemctl disable --now torju 2>/dev/null
rm /etc/systemd/system/torju.service /usr/local/sbin/torju
hold
allowed "installation without it" installed
allowed "service" is_active
by_hand # Does not restart the service.
allowed "the package is still used" running_file /usr/sbin/torju
allowed "removal" run_dpkg -r torju
allowed "it is used instead" running_file /usr/local/sbin/torju

echo "== installed by hand before"
allowed "installation" installed
allowed "it warns" grep -q 'THAT VERSION IS STILL USED' $work/dpkg
allowed "the printed steps" follow_steps
allowed "the package is used" running_program /usr/sbin/torju
allowed "service after a reboot" is_enabled
allowed "removal" purged

fi
if runs old; then

echo "== update from 0.1.0"
allowed "installation of 0.1.0" old_installed
allowed "update" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
allowed "removal" purged
allowed "installation of 0.1.0" old_installed
in_systemd systemctl disable --now torju 2>/dev/null
allowed "update while disabled" installed
denied "disabled service" is_active
denied "disabled service after a reboot" is_enabled
allowed "removal" purged
allowed "installation of 0.1.0" old_installed
allowed "removal of 0.1.0" run_dpkg -r torju
allowed "installation after a removal" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
allowed "removal" purged

fi
if runs journal; then

echo "== update from 0.1.0 with an empty journal"
allowed "installation of 0.1.0" old_installed
in_systemd systemctl disable --now torju 2>/dev/null
hold
mkdir $work/no-journal
printf '#!/bin/sh\n' >$work/no-journal/journalctl
chmod +x $work/no-journal/journalctl
without_journal() { in_systemd env PATH="$work/no-journal:$PATH" dpkg --force-depends -i "$package"; }
allowed "update while disabled, with an empty journal" without_journal
denied "disabled service" is_active
denied "disabled service after a reboot" is_enabled
allowed "removal" purged
allowed "installation of 0.1.0" old_installed
in_systemd systemctl disable torju 2>/dev/null
allowed "update while disabled but running" without_journal
denied "disabled service after a reboot" is_enabled
allowed "removal" purged
allowed "installation of 0.1.0 in an image" in_image "$old_package"
sleep 1
cat /etc/machine-id >$work/machine-id # Newer, as after a first boot.
in_systemd mount --bind $work/machine-id /etc/machine-id
in_systemd systemctl daemon-reload
allowed "update with an empty journal" without_journal
allowed "service" is_active
allowed "service after a reboot" is_enabled
in_systemd umount /etc/machine-id
allowed "removal" purged
without_bpf
allowed "installation of 0.1.0 without the BPF LSM" old_installed
denied "service" in_systemd systemctl start torju
allowed "update" installed
allowed "it prints the kernel parameter" grep -q 'lsm=lockdown,capability,yama,integrity,bpf$' $work/dpkg
allowed "service after a reboot" is_enabled
with_bpf
allowed "removal" purged

fi
if runs update; then

echo "== installation"
allowed "installation" installed
allowed "service" is_active
allowed "service after a reboot" is_enabled
denied "program in /tmp, web server" web_program
allowed "program in /tmp, administrator" dropped
allowed "configuration is valid" in_systemd /usr/sbin/torju check
allowed "the last valid configuration is kept" in_systemd test -s /var/lib/torju/config.toml

echo "== update"
in_systemd sh -c 'echo "# mine" >>/etc/torju/config.toml'
allowed "update" installed
allowed "service" is_active
denied "program in /tmp, web server" web_program
allowed "own configuration is kept" in_systemd grep -q '^# mine' /etc/torju/config.toml
main_pid() { in_systemd systemctl show -P MainPID torju; }
pid=$(main_pid)
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod +x /usr/sbin/policy-rc.d
allowed "update while policy-rc.d forbids to restart services" installed
allowed "the service still runs" is_active
allowed "it was not restarted" [ "$(main_pid)" = "$pid" ]
rm /usr/sbin/policy-rc.d
allowed "update" installed
allowed "service" is_active
denied "the old process still runs" [ "$(main_pid)" = "$pid" ]
in_systemd systemctl stop torju
allowed "update while stopped" installed
denied "stopped service" is_active
allowed "it says so" grep -q 'Torju was stopped' $work/dpkg
allowed "stopped service after a reboot" is_enabled
in_systemd systemctl start torju
in_systemd systemctl disable --now torju 2>/dev/null
allowed "update while disabled" installed
denied "disabled service" is_active
denied "disabled service after a reboot" is_enabled
without_bpf
allowed "update while disabled, without the BPF LSM" installed
allowed "it prints the kernel parameter" grep -q 'lsm=lockdown,capability,yama,integrity,bpf$' $work/dpkg
with_bpf
allowed "update while disabled" installed
allowed "it says so" grep -q 'service is disabled' $work/dpkg

echo "== removal"
in_systemd systemctl enable --now torju 2>/dev/null
allowed "removal" run_dpkg -r torju
allowed "nothing is blocked any more" web_program
allowed "installation after a removal" installed
allowed "service" is_active
allowed "own configuration is still there" in_systemd grep -q '^# mine' /etc/torju/config.toml

fi
if runs previous; then

old_message() { grep -q 'IS NOT USED ANY MORE' $work/dpkg; }
log() { in_systemd journalctl -u torju -o cat; }
echo "== update from 0.3.1 with its configuration"
allowed "installation of 0.3.1" old_installed
denied "control: 0.3.1 blocks /tmp for everyone" dropped
allowed "update" installed
allowed "service" is_active
denied "the file of 0.3 is still there" in_systemd grep -q builtin /etc/torju/config.toml
denied "it warns about it" old_message
denied "program in /tmp, web server" web_program
allowed "program in /tmp, administrator" dropped
allowed "torju check" in_systemd /usr/sbin/torju check
allowed "removal" purged

echo "== update from 0.3.1 with a changed configuration"
allowed "installation of 0.3.1" old_installed
in_systemd sed -i 's/^service-shells = .*/service-shells = "block"/' /etc/torju/config.toml
in_systemd systemctl restart torju
denied "control: 0.3.1 blocks shells" /usr/local/sbin/nginx -c '/bin/sh -c true; exit $?'
# What dpkg does if someone presses Enter at its question.
allowed "update that keeps the file" run_dpkg --force-confold -i "$package"
allowed "it says that this file is not used" old_message
allowed "service" is_active
denied "torju check" in_systemd /usr/sbin/torju check
log >$work/journal
allowed "the log says why" grep -q 'belongs to a file for Torju 0.3.*Using the built-in defaults' $work/journal
denied "program in /tmp, web server" web_program
denied "cron job of a web server" cron_job /usr/local/sbin/nginx
in_systemd sh -c 'printf "[service.holder]\nmode = \"basic\"\n" >/etc/torju/config.toml'
allowed "a new file is valid" in_systemd /usr/sbin/torju check
allowed "another update" installed
denied "it says something about the file" old_message
allowed "service" is_active
allowed "own configuration is kept" in_systemd grep -q 'service.holder' /etc/torju/config.toml
allowed "removal" purged

fi

finish
