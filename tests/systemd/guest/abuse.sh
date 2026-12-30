# A guarded service tries to be treated like something that systemd starts.
source /opt/torju-test/lib.sh

systemd=$(readlink -f /proc/1/exe)
executor=/usr/lib/systemd/systemd-executor
programs=("$systemd")
[ ! -e $executor ] || programs+=($executor)
app abuse Delegate=yes "Environment=XDG_RUNTIME_DIR=$work/runtime HOME=/root"
mkdir -p $work/runtime /root/.config/systemd/user
cat >/root/.config/systemd/user/x.service <<EOF
[Service]
Type=oneshot
ExecStart=/usr/bin/touch $work/user-unit-ran
EOF
systemctl daemon-reload

# systemd as a program of the service, which leaves its parent so that PID 1 adopts it, and
# starts a unit.
start_manager() {
    [ ! -e $work/runtime/systemd/private ] || unlink $work/runtime/systemd/private
    ask abuse orphan "$systemd" --user
    for _ in $(seq 100); do [ -S $work/runtime/systemd/private ] && break; sleep 0.1; done
    [ -S $work/runtime/systemd/private ] || { echo "systemd --user does not run"; return 124; }
    manager=$(pgrep -f "^$systemd --user" | head -1)
    # PID 1 adopts it.
    [ "$(awk '/^PPid/ { print $2 }' /proc/$manager/status)" = 1 ] || { echo "it was not adopted"; return 124; }
}
# Usage: unit_of_manager     (also ends the manager)
unit_of_manager() {
    local result
    XDG_RUNTIME_DIR=$work/runtime timeout 10 systemctl --user start x.service
    result=$?
    kill -9 $manager
    [ $result = 0 ] && [ -e $work/user-unit-ran ]
}
user_unit() { start_manager && unit_of_manager; }

echo "== control: it works without the agent"
allowed "start" ready abuse start
allowed "unit of systemd --user" user_unit
systemctl stop abuse

echo "== enforced, with systemd allowed"
unlink $work/user-unit-ran
section abuse enforce "${programs[@]}" >$config
start
allowed "start" ready abuse restart
denied "unit of systemd --user" user_unit
allowed "nothing ran" [ ! -e $work/user-unit-ran ]
logged "event for it" '"action":"block","rule":"not-allowed","service":"abuse","mode":"enforce","path":"'"$(readlink -f /usr/bin/touch)"'"'
if [ -e $executor ]; then
    allowed "systemd-executor can be started" ask abuse $executor --version
    logged_before=$(grep -c /usr/bin/id $work/events)
    ask abuse orphan $executor --deserialize 0
    denied "the service starts another program after that" ask abuse /usr/bin/id
    allowed "that was the first event for it" [ "$logged_before" = 0 ]
else
    echo "skip  systemd-executor: systemd $version does not have it"
fi
ask abuse orphan /usr/bin/who
logged "another program, detached" '"action":"block",.*"service":"abuse",.*"path":"/usr/bin/who"'

echo "== left over from before the agent started"
systemctl stop abuse
stop
allowed "start" ready abuse start
allowed "systemd --user" start_manager
start
denied "unit of systemd --user" unit_of_manager
allowed "nothing ran" [ ! -e $work/user-unit-ran ]

echo "== not allowed"
section abuse enforce | configure
denied "systemd" ask abuse "$systemd" --version
[ ! -e $executor ] || denied "systemd-executor" ask abuse $executor --version

finish
