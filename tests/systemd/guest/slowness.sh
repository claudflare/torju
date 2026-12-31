# As in imitation.sh, a main process looks like systemd and is always a new one. But here, systemd
# takes seconds to answer whether it is about to start a command with it.
source /opt/torju-test/lib.sh

systemd=$(readlink -f /proc/1/exe)
service renewed <<EOF
[Service]
Type=notify
NotifyAccess=all
Environment=LD_PRELOAD=/opt/torju-test/renew.so RENEW=$work/renewed
ExecStart=$systemd --user
EOF
systemctl daemon-reload
status() { unlink $work/$1; sleep 1.2; cat $work/$1; }

echo "== control: it works without the agent"
allowed "start" systemctl start renewed
allowed "program" [ "$(status renewed)" = 0 ]

echo "== the agent starts"
# Only the agent sees this one.
systemctl=$(readlink -f "$(command -v systemctl)")
cp $systemctl /opt/systemctl
printf '#!/bin/sh\n/opt/systemctl "$@"\nstatus=$?\nsleep 6\nexit $status\n' >/opt/slow
chmod 755 /opt/slow
mkdir -p /etc/systemd/system/torju.service.d
printf '[Service]\nBindReadOnlyPaths=/opt/slow:%s\n' $systemctl >/etc/systemd/system/torju.service.d/slow.conf
systemctl daemon-reload
section renewed enforce >$config
start

# The last question can begin shortly before the 90 seconds are over.
echo "== after 90 seconds"
sleep 110
allowed "it is still active" is_active renewed
allowed "its programs are blocked" [ "$(status renewed)" = 126 ]

finish
