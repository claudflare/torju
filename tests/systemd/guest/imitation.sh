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
    echo \$? >$work/\$1
    read -r -t 0.2 _ <>$work/fifo
done
EOF
for name in repeat later; do
    printf '[Service]\nExecStart=/bin/bash /opt/repeat.sh %s\n' $name >$units/$name.service
done
# One whose main process is always a new one.
service renewed <<EOF
[Service]
Type=notify
NotifyAccess=all
Environment=LD_PRELOAD=/opt/torju-test/renew.so RENEW=$work/renewed
ExecStart=$systemd --user
EOF
service chain <<EOF
[Service]
Environment=LD_PRELOAD=/opt/torju-test/renew.so CHAIN=$work/chain
ExecStart=/bin/sleep infinity
EOF
systemctl daemon-reload

main_pid() { systemctl show -P MainPID fake; }
of_manager() { XDG_RUNTIME_DIR=$work/runtime timeout 10 systemctl --user "$@"; }
start_unit() { of_manager start x.service && [ -e $work/ran ]; }
# Usage: status FILE     (what the program in the background returned the last time)
status() { unlink $work/$1; sleep 1.2; cat $work/$1; }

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
allowed "program of it" [ "$(status repeat)" = 0 ]
allowed "start of the one that is renewed" systemctl start renewed
first=$(systemctl show -P MainPID renewed)
for _ in $(seq 25); do [ "$(systemctl show -P MainPID renewed)" != $first ] && break; sleep 1; done
allowed "it has another main process" [ "$(systemctl show -P MainPID renewed)" != $first ]
allowed "it is active" is_active renewed
allowed "program of it" [ "$(status renewed)" = 0 ]

echo "== processes that are gone at once"
systemctl start chain
sleep 0.2
touch $work/chain
sleep 0.7
allowed "control: they start programs" [ "$(cat $work/chain.[1-4] | sort -u)" = 0 ]
section chain enforce >$config
escaped=0 rounds=${CHAIN_ROUNDS:-8}
for round in $(seq $rounds); do
    rm -f $work/chain*
    systemctl restart chain
    sleep 0.1
    systemctl restart torju
    touch $work/chain
    sleep 0.7
    for i in 1 2 3 4; do [ "$(cat $work/chain.$i)" = 126 ] || escaped=$((escaped + 1)); done
    systemctl stop torju
done
allowed "none escapes, $rounds times 4 ($escaped did)" [ $escaped = 0 ]
systemctl stop chain

echo "== the agent starts"
{ section fake enforce "$systemd" /usr/lib/systemd/systemd-executor; section renewed enforce; } >$config
start
sleep 2
allowed "program of what was running is blocked" [ "$(status repeat)" = 126 ]
of_manager start later.service
sleep 1.5
allowed "program of what it starts now is blocked soon" [ "$(status later)" = 126 ]

echo "== after 90 seconds"
sleep 91
allowed "the other one is still active" is_active renewed
allowed "its programs are blocked" [ "$(status renewed)" = 126 ]
allowed "it is still the main process" [ "$(readlink /proc/$(main_pid)/exe)" = "$systemd" ]
denied "unit of systemd --user" start_unit
allowed "nothing ran" [ ! -e $work/ran ]
logged "event for it" '"action":"block","rule":"not-allowed","service":"fake","mode":"enforce","path":"'"$(readlink -f /usr/bin/touch)"'"'

finish
