# The main process of a service replaces itself with systemd before the agent starts. It then looks
# like a process with which systemd is about to start the command of the service.
source /opt/torju-test/lib.sh

systemd=$(readlink -f /proc/1/exe)
units=/root/.config/systemd/user
app fake Delegate=yes "Environment=XDG_RUNTIME_DIR=$work/runtime HOME=/root"
mkdir -p $work/runtime $units
cat >$units/x.service <<EOF
[Service]
Type=oneshot
ExecStart=/usr/bin/touch $work/ran
EOF
mkfifo $work/fifo
cat >/opt/repeat.sh <<EOF
while :; do
    /usr/bin/id >/dev/null 2>&1
    echo \$? >$work/status
    read -r -t 0.2 _ <>$work/fifo
done
EOF
printf '[Service]\nExecStart=/bin/bash /opt/repeat.sh\n' >$units/repeat.service
systemctl daemon-reload

main_pid() { systemctl show -P MainPID fake; }
of_manager() { XDG_RUNTIME_DIR=$work/runtime timeout 10 systemctl --user "$@"; }
start_unit() { of_manager start x.service && [ -e $work/ran ]; }
status() { unlink $work/status; sleep 0.5; return "$(<$work/status)"; }

started=$(</proc/uptime)
allowed "start" ready fake start
echo "become $systemd --user" >$work/fake/1.new
mv $work/fake/1.new $work/fake/1.command
for _ in $(seq 100); do [ -S $work/runtime/systemd/private ] && break; sleep 0.1; done
allowed "the main process is systemd" [ "$(readlink /proc/$(main_pid)/exe)" = "$systemd" ]

echo "== control: it works without the agent"
allowed "unit of systemd --user" start_unit
unlink $work/ran
allowed "unit that keeps running" of_manager start repeat.service
sleep 0.5
allowed "program of it" status

echo "== the agent starts"
section fake enforce "$systemd" /usr/lib/systemd/systemd-executor >$config
start
sleep 2
denied "program of what was running" status

echo "== the process is older than 90 seconds"
now=$(</proc/uptime)
sleep $((${started%%.*} + 93 - ${now%%.*}))
allowed "it is still the main process" [ "$(readlink /proc/$(main_pid)/exe)" = "$systemd" ]
denied "unit of systemd --user" start_unit
allowed "nothing ran" [ ! -e $work/ran ]
logged "event for it" '"action":"block","rule":"not-allowed","service":"fake","mode":"enforce","path":"'"$(readlink -f /usr/bin/touch)"'"'

finish
