# Runs in the VM before systemd, with the directory of the system as its argument.
new=$1
tests=/opt/torju-test
part=$(sed 's/.*torju.part=\([a-z]*\).*/\1/' /proc/cmdline)
units=$new/etc/systemd/system
mkdir -p "$units/multi-user.target.wants" "$units/torju.service.d" "$new/etc/torju"

# Only what a scenario needs is started.
for name in nginx apache2 ssh sshd docker containerd podman podman-restart podman-auto-update; do
    unlink "$units/multi-user.target.wants/$name.service"
done 2>/dev/null
for link in "$units"/multi-user.target.wants/php* "$units"/timers.target.wants/* "$units"/sockets.target.wants/*; do
    unlink "$link"
done 2>/dev/null

cat >"$units/scenarios.service" <<EOF
[Unit]
Description=Scenarios for Torju
SuccessAction=poweroff-immediate
FailureAction=poweroff-immediate
[Service]
Type=oneshot
ExecStart=/bin/bash $tests/$part.sh
StandardOutput=file:/dev/ttyS1
StandardError=inherit
TimeoutStartSec=380
EOF
ln -s ../scenarios.service "$units/multi-user.target.wants/"
# Where the scenarios look for the output of the agent.
cat >"$units/torju.service.d/output.conf" <<EOF
[Service]
StandardOutput=append:/run/torju-test.events
StandardError=append:/run/torju-test.log
EOF
# This part tests the start of the system with the agent.
if [ "$part" = boot ]; then . "$new$tests/prepare-boot.sh"; fi
