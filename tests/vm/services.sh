#!/usr/bin/env bash
# Checks which programs count as a web server or PHP, what applies to those they start, and
# that nothing lifts it.
#
# Usage: services.sh TORJU_BINARY [running|threads|later|default|builtin|full]
source "$(dirname "$0")/lib.sh"
part=${2:-}

fake_systemd
for dir in /opt /srv /usr/local/bin /usr/local/lib /usr/local/apache2 /usr/local/nginx \
    /usr/local/openresty /usr/local/lsws; do
    mkdir -p $dir
    mount -t tmpfs -o mode=755 tmpfs $dir
done

# The services are copies of bash, which run the commands they are given.
nginx=/usr/local/sbin/nginx
remi=/opt/remi/php84/root/usr/sbin/php-fpm
node=/usr/local/bin/node
mkdir -p ${remi%/*}
cp /bin/bash $nginx
cp /bin/bash $remi
cp /bin/bash $node
unit web $nginx

# An unusual interpreter, multi-call programs, and a link that will change.
cp /bin/bash /usr/local/lib/platform-python3.6
ln -s /usr/local/lib/platform-python3.6 /usr/local/bin/python3
cp "$(command -v busybox)" /usr/local/bin/busybox
ln -s busybox /usr/local/bin/wget
ln -s busybox /usr/local/bin/ash
cp /bin/true /usr/local/lib/netcat-a
cp /bin/true /usr/local/lib/netcat-b
ln -s /usr/local/lib/netcat-a /usr/local/bin/nc

python=/usr/local/bin/python3
nc=/usr/local/bin/nc
ash=/usr/local/bin/ash
# An executable that the kernel starts to load, and then refuses.
broken=/usr/local/sbin/httpd
head -c 100 /bin/true >$broken
chmod +x $broken

# Tries to execute the first argument, and then executes the others instead.
fails_then() {
    /usr/bin/python3 -c 'import os, sys
try:
    os.execv(sys.argv[1], ["service"])
except OSError:
    os.execv(sys.argv[2], sys.argv[2:])' "$@"
}
under_another_path() { unshare -rm $nginx -c 'mount --bind /usr/bin/wget /usr/bin/curl; curl --version; exit $?'; }

cp "$here/payload.py" $work/
long_path() { unshare -rm $nginx -c "/usr/bin/python3 $work/payload.py long_mount /srv /usr/bin/curl --version; exit \$?"; }

# Programs that are never guarded themselves, as copies of bash: they start others as a
# session of sshd or a container would.
sshd=/usr/local/sbin/sshd
dockerd=/usr/local/bin/dockerd
cp /bin/bash $sshd
cp /bin/bash $dockerd
in_container() { unshare -pf --mount-proc sh -c 'curl --version; exit $?'; }
runtime() { $dockerd -c 'in_container; exit $?'; }
export dockerd
export -f in_container runtime
printf '#!/usr/bin/curl --version\n' >/srv/as-nginx
chmod +x /srv/as-nginx
as_nginx() { unshare -rm $node -c "mount --bind /srv/as-nginx $nginx; $nginx; exit \$?"; }

echo "== control: everything works without the agent"
allowed "service" $nginx -c 'curl --version && sh -c true'
allowed "service in a directory given by a star" $remi -c 'curl --version'
allowed "links" sh -c "$python -c true && $nc && $ash -c true && busybox wget --help"
allowed "tool after a failed start of a service" fails_then $broken /usr/bin/curl --version
allowed "tool under another path" under_another_path
allowed "tool under a path longer than PATH_MAX" long_path
allowed "sshd of a service" $nginx -c "$sshd -c 'curl --version; exit \$?'; exit \$?"
allowed "container of a service" $nginx -c 'runtime; exit $?'
allowed "script that pretends to be a service" as_nginx

if runs running; then

echo "== services that are already running"
ln -s nginx /usr/local/sbin/webserver
waiting $nginx 'curl --version'; start
denied "tool" it_ran
stop
waiting /usr/local/sbin/webserver 'curl --version'; start
denied "tool, service started by another name" it_ran
stop

# A name that is not valid UTF-8.
mkdir -p $groups/$'odd-\xff'
waiting $nginx 'curl --version'; echo $waiting >$groups/$'odd-\xff'/cgroup.procs; start
denied "tool, control group with an odd name" it_ran
stop

# Every process descends from PID 1.
cp /usr/bin/true /tmp/x 2>/dev/null
waiting $nginx 'curl --version'; start
allowed "tool outside of services" curl --version
denied "tool, service next to it" it_ran
stop

# A tool started by another thread than the first one.
threaded=/usr/local/sbin/caddy
cp "$(readlink -f /usr/bin/python3)" $threaded
rm -f $work/go $work/result
PYTHONHOME=/usr $threaded -c "
import os, subprocess, threading, time
def wait():
    while not os.path.exists('$work/go'):
        time.sleep(0.1)
    if subprocess.run(['curl', '--version']).returncode == 0:
        open('$work/result', 'w').close()
threading.Thread(target=wait).start()" >/dev/null 2>&1 &
waiting=$!
sleep 1; start
denied "tool, service with several threads" it_ran
stop

echo "== a unit that is named while it runs"
# None of this is a web server, and one process has left its parent.
unit app $node
rm -f $work/go $work/result $work/result2
in_unit app $node -c "
(setsid $node -c 'until [ -e $work/go ]; do sleep 0.1; done; sh -c true && touch $work/result2' &)
until [ -e $work/go ]; do sleep 0.1; done; sh -c true && touch $work/result" >/dev/null 2>&1 &
waiting=$!
mkdir -p $groups/app.service/$'odd-\xff'
rm -f $work/result3
(echo $BASHPID >$groups/app.service/$'odd-\xff'/cgroup.procs
exec $node -c "until [ -e $work/go ]; do sleep 0.1; done; sh -c true && touch $work/result3") >/dev/null 2>&1 &
start
configure <<<"$(printf '[service.app]\nmode = "enforce"')"
allowed "the processes are found" said '[3-9] running processes of 1 services'
denied "shell" it_ran
logged "event for the shell" '"action":"block","rule":"service-shells","service":"app"'
sleep 0.3
denied "shell, detached process" test -e $work/result2
denied "shell, control group with an odd name" test -e $work/result3
stop

# As the systemd service runs it, on a server that hides processes.
rm $config
unlimited=$torju
torju=$work/limited
cat >$torju <<EOF
#!/bin/sh
exec setpriv --bounding-set=-all,+bpf,+perfmon,+dac_read_search --inh-caps=-all $unlimited "\$@"
EOF
chmod +x $torju
waiting $nginx 'curl --version'; start
denied "tool, agent with few capabilities" it_ran
stop
mount -o remount,hidepid=2,gid=1234 /proc
start
reported "hidden processes are reported" 'already running are not guarded.*hidepid'
stop
# The workaround in docs/threat-model.md.
sed -i 's/setpriv /&--groups 1234 /' $torju
waiting $nginx 'curl --version'; start
denied "tool, agent in the group that sees all processes" it_ran
stop
mount -o remount,hidepid=0,gid=0 /proc
torju=$unlimited

fi
if runs later; then

in_web() { in_unit web $nginx "$@"; }
in_app() { in_unit app $node "$@"; }
unit app $node

echo "== a web server whose unit is no longer off"
printf '[service.web]\nmode = "off"\n' >$config
start
waiting in_web 'curl --version'
allowed "control: tool, while it is off" it_ran
waiting in_web 'curl --version'
sleep 0.5
configure <<<"# Nothing."
# The agent looks for running processes after it has said that the configuration was changed.
reported "it is found" '[1-9][0-9]* running process.* guarded'
denied "tool, web server that was running" it_ran
allowed "administrator" curl --version
stop

echo "== the rules cannot be applied when the agent starts"
printf '[service.app]\nmode = "enforce"\nallow = ["/usr/bin/true"]\n' >$config
waiting in_app 'sh -c true'
touch $work/refuse
rm -f $state/config.toml
start_refused REFUSE_MAP=ALLOWED_PROGRAMS REFUSE_WHILE=$work/refuse SLOW_FSYNC=1000000
reported "it is reported" 'some rules may not apply: cannot add an allowed program'
printf '[service.app]\nmode = "enforce"\nallow = ["/usr/bin/env"]\n' >$config.new
sleep 1
# At once, or the agent could still apply the first file.
rm $work/refuse && mv $config.new $config
reported "a later file can be applied" 'the configuration was changed'
reported "it is found" '[1-9][0-9]* running process.* guarded'
denied "it does not wait for the disk" test -e $state/config.toml
denied "shell, service that was running" it_ran
# `touch` is not allowed either, so this alone would not say that the shell was blocked.
logged "event for the shell" '"action":"block","rule":"service-shells","service":"app"'
allowed "the copy is written then" copied /usr/bin/env
stop
rm $config

echo "== the search for running processes fails"
printf '[service.app]\nmode = "enforce"\n' >$config
waiting in_app 'sh -c true'
touch $work/refuse
start_refused REFUSE_MAP=TASK_SCAN REFUSE_WHILE=$work/refuse
reported "it is reported" 'services that are already running are not guarded'
allowed "torju check says so" check_says 'services that are already running are not guarded'
rm $work/refuse
for _ in $(seq 15); do grep -qE '[1-9][0-9]* running process.* guarded' $work/log && break; sleep 1; done
reported "it is repeated" '[1-9][0-9]* running process.* guarded'
denied "shell, service that was running" it_ran
logged "event for the shell" '"action":"block","rule":"service-shells","service":"app"'
denied "torju check has nothing to say any more" sh -c "sleep 0.5; $torju check 2>&1 | grep 'already running'"
stop
rm $config

echo "== events are lost"
start
rm -f $work/flood
$nginx -c "exec /usr/bin/python3 -c '
import os, time
while not os.path.exists(\"$work/flood\"): time.sleep(0.1)
for _ in range(1500):
    try: os.execv(\"/usr/bin/curl\", [\"curl\"])
    except PermissionError: pass'" &
flood=$!
sleep 1
# Without room for a path, only the agent can find a web server that starts, once it is told.
allowed "no room is left to resolve paths" python3 $work/payload.py fill_scratch
kill -STOP $agent
touch $work/flood
wait $flood
waiting $nginx 'curl --version'
sleep 0.5
kill -CONT $agent
reported "they are reported" 'events were lost'
sleep 1.5
denied "tool, web server that has started meanwhile" it_ran
stop

fi
if runs threads; then

echo "== many threads"
# The agent sizes its table for this many threads.
threads_max=$(cat /proc/sys/kernel/threads-max)
echo 1500 >/proc/sys/kernel/threads-max
start
ulimit -n 20000
$nginx -c "exec /usr/bin/python3 $here/dead_threads.py 3000 $work/ready" >$work/threads 2>&1 &
attacker=$!
for _ in $(seq 200); do [ -s $work/ready ] && break; sleep 0.1; done
# Older kernels do not have the flag that dead_threads.py uses.
[ "$(uname -r | cut -d. -f1)" -lt 6 ] ||
    allowed "dead threads were kept in memory" grep -q '^3000$' $work/ready
allowed "other services can still start processes" $nginx -c '/bin/true && /bin/true'
denied "tool" $nginx -c 'curl --version; exit $?'
kill $attacker; wait $attacker 2>/dev/null
stop
# Raising the limit later leaves the table too small.
echo "$threads_max" >/proc/sys/kernel/threads-max
living_threads() {
    $nginx -c 'exec /usr/bin/python3 -c "
import threading
threading.stack_size(65536)
end = threading.Event()
threads = [threading.Thread(target=end.wait) for _ in range(3000)]
try:
    for thread in threads: thread.start()
finally: end.set()"'
}
start
allowed "many threads, table of the right size" living_threads
stop
echo 1500 >/proc/sys/kernel/threads-max
start
echo "$threads_max" >/proc/sys/kernel/threads-max
denied "more threads than the table has room for" living_threads
allowed "service after that" $nginx -c '/bin/true && /bin/true'
stop

# While the table is full, a service that starts cannot be followed.
unit app $node
rm -f $work/go
in_unit app $node -c "until [ -e $work/go ]; do sleep 0.1; done" &
running=$!
echo 1500 >/proc/sys/kernel/threads-max
start
echo "$threads_max" >/proc/sys/kernel/threads-max
rm -f $work/ready
$nginx -c 'exec /usr/bin/python3 -c "
import sys, threading, time
threading.stack_size(65536)
try:
    while True: threading.Thread(target=time.sleep, args=(1000,), daemon=True).start()
except RuntimeError: open(sys.argv[1], \"w\").write(\"full\")
time.sleep(1000)" '$work/ready &
filler=$!
for _ in $(seq 200); do [ -s $work/ready ] && break; sleep 0.1; done
allowed "the table is full" [ -s $work/ready ]
denied "service that cannot be followed" $nginx -c '/bin/true && /bin/true'
logged "event for it" '"action":"block","rule":"too-many-service-threads",.*"path":"/usr/local/sbin/nginx"'
allowed "administrator" /bin/true
configure <<<"$(printf '[service.app]\nmode = "learn"')"
reported "processes of a named service that cannot be guarded" 'warning: [0-9]+ processes of "app" are not guarded, because there are too many threads'
allowed "torju check says so too" check_says 'processes of "app" are not guarded'
kill $filler; touch $work/go; wait $filler $running 2>/dev/null
stop

fi
if runs default; then

echo "== web server or PHP"
start
denied "tool" $nginx -c 'curl --version; exit $?'
denied "tool, from a directory given by a star" $remi -c 'curl --version; exit $?'
denied "tool behind a link" $nginx -c "$nc; exit \$?"
ln -sfn /usr/local/lib/netcat-b $nc
sleep 0.5
denied "tool behind a link that has changed" $nginx -c "$nc; exit \$?"
allowed "shell in busybox" $nginx -c "$ash -c true"
denied "tool under another path" under_another_path
denied "tool under a path longer than PATH_MAX" long_path
logged "event for it" '"action":"block","rule":"service-tools",.*"path":"/usr/bin/curl"'
allowed "tool after a failed start of a service" fails_then $broken /usr/bin/curl --version
allowed "tool outside of services" curl --version
allowed "interpreter behind a link" $nginx -c "$python -c true"
logged "event for it" '"action":"alert","rule":"service-shells",.*"path":"/usr/local/lib/platform-python3.6"'
denied "dynamic loader" $nginx -c '/lib64/ld-linux-x86-64.so.2 /usr/bin/curl --version; exit $?'

echo "== nothing ends the restrictions"
denied "sshd that a service starts" $nginx -c "$sshd -c 'curl --version; exit \$?'; exit \$?"
denied "container runtime that a service starts" $nginx -c "$dockerd -c 'curl --version; exit \$?'; exit \$?"
denied "container of a service" $nginx -c 'runtime; exit $?'
denied "tool in another control group" $nginx -c "mkdir -p $groups/other && echo \$\$ >$groups/other/cgroup.procs && curl --version; exit \$?"
denied "tool that pretends to be a service" $nginx -c "$(declare -f as_nginx); nginx=$nginx node=$node as_nginx; exit \$?"
denied "tool, after it has started systemd-executor" $nginx -c "/usr/lib/systemd/systemd-executor --help || true; curl --version; exit \$?"
allowed "sshd that no service has started" $sshd -c 'curl --version'
allowed "container that no service has started" runtime
allowed "Node.js without a named unit" $node -c 'curl --version && sh -c true'
denied "web server that Node.js starts" $node -c "$nginx -c 'curl --version; exit \$?'; exit \$?"

echo "== a unit that runs a web server for a moment"
unit certbot $node
check_and_go_on="$nginx -c true; curl --version && echo job >/etc/cron.d/certbot && rm /etc/cron.d/certbot"
allowed "the rest of the unit is not guarded" in_unit certbot $node -c "$check_and_go_on"
# The same for units that start later, whose web server the agent has seen by then.
allowed "neither is it the next time" in_unit certbot $node -c "$check_and_go_on"

echo "== what is never guarded"
unit user@1000 $node
unit ssh $sshd
printf '[service."user@1000"]\nmode = "basic"\n[service.ssh]\nmode = "enforce"\n' | configure
reported "session of a user" '"user@1000" is never guarded'
reported "sshd" '"ssh" is never guarded'
allowed "program in a session" in_unit user@1000 $node -c 'curl --version'
allowed "program below sshd" in_unit ssh $sshd -c 'curl --version'
denied "web server in a session" in_unit user@1000 $nginx -c 'curl --version; exit $?'
denied "web server below sshd" in_unit ssh $nginx -c 'curl --version; exit $?'

echo "== a service that wants to look like sshd"
mkdir /srv/venv
ln -s $node /srv/venv/python
chown -h www-data /srv/venv /srv/venv/python
unit app /srv/venv/python
daemon_reload
waiting() { rm -f $work/result; in_unit app $node -c "until [ -e $work/go ]; do sleep 0.1; done; /usr/bin/id && touch $work/result" >/dev/null 2>&1 & waiting=$!; }
rm -f $work/go
waiting
# Without `sleep`, it would cause too many events for the log.
printf '[service.app]\nmode = "enforce"\nallow = ["/usr/bin/sleep"]\n' | configure
sleep 0.5
ln -sfn $sshd /srv/venv/python
daemon_reload
touch /usr/local/bin/something # The agent looks everything up again.
sleep 1.5
denied "its link leads to sshd now" it_ran
logged "event for it" '"action":"block","rule":"not-allowed","service":"app","mode":"enforce","path":"/usr/bin/id"'
not_reported "it counts as sshd" '"app" is never guarded'

echo "== a unit whose control group has another name"
unit io $node
rmdir $groups/io.service
mkdir $groups/_io.service
sed -i 's|^ControlGroup=.*|ControlGroup=/_io.service|' $units/io.service
printf '[service.io]\nmode = "enforce"\n' | configure
allowed "a web server in it" in_unit _io $nginx -c true
denied "it is enforced" in_unit _io $nginx -c '/usr/bin/id; exit $?'
logged "event with the name of the unit" '"action":"block","rule":"not-allowed","service":"io"'
rm $config

echo "== own program"
allowed "after it was started" in_unit web $nginx -c "$nginx -c true"
sleep 1
: >$work/events
in_unit web $nginx -c "$nginx -c true"
nothing_logged "it is not reported"
stop

fi
if runs builtin; then

# Every program that is known by name has to be recognised, or it would silently not be
# guarded. The list comes from the source, and `*` stands for something here.
list=$(sed -n '/^const WEB: /,/^\];/s/^ *"\(.*\)",$/\1/p' "$here/../../torju/src/services.rs")
[ "$(wc -w <<<"$list")" -ge 20 ] && pass "the list is read" || fail "the list is read: $list"
mount -t tmpfs -o mode=755 tmpfs /usr/local/sbin
rm -rf /opt/remi
start
nothing_logged "nothing is guarded yet"
for entry in $list; do
    case $entry in
    /*) paths=$entry ;;
    *) paths="/usr/local/sbin/$entry /usr/local/bin/$entry" ;;
    esac
    for path in $paths; do
        for name in 8.4 x; do
            program=${path//\*/$name}
            mkdir -p "${program%/*}"
            cp /bin/bash "$program"
            programs+=("$program")
            [ "$program" != "$path" ] || break
        done
    done
done
sleep 1
for program in "${programs[@]}"; do
    denied "$program" "$program" -c 'curl --version; exit $?'
done
# A package creates the directories one after the other.
new=/opt/remi/php85/root/usr/sbin
sleep 1
mkdir /opt/remi/php85
sleep 1
mkdir -p $new
sleep 1
cp /bin/bash $new/php-fpm
sleep 1
denied "a new version" $new/php-fpm -c 'curl --version; exit $?'
# In a directory that the agent has not seen.
allowed "the same name elsewhere" cp /bin/bash /srv/nginx
allowed "is not guarded" /srv/nginx -c 'curl --version; exit $?'
stop
start
for program in "${programs[@]}"; do
    denied "$program, at the start" "$program" -c 'curl --version; exit $?'
done
rm -rf /opt/plesk
sleep 1
mkdir -p /opt/plesk/php/8.5/sbin && cp /bin/bash /opt/plesk/php/8.5/sbin/php-fpm
waiting /opt/plesk/php/8.5/sbin/php-fpm 'curl --version'
sleep 1.5
denied "one that starts at once" it_ran
stop

fi
if runs full; then

# A small web server that only waits.
waiter=/usr/local/sbin/caddy
cp "$(command -v busybox)" $waiter
start
echo "== units that come and go"
unit first $nginx
rm -f $work/go $work/tried $work/escaped
in_unit first $nginx -c "(setsid $nginx -c 'until [ -e $work/go ]; do sleep 0.1; done
    curl --version && : >$work/escaped; : >$work/tried' &)" >/dev/null 2>&1
for i in $(seq 700); do
    mkdir $groups/unit-$i.service
    in_unit unit-$i $nginx -c true
    rmdir $groups/unit-$i.service
done
sleep 1.5
touch $work/go
for _ in $(seq 50); do [ -e $work/tried ] && break; sleep 0.1; done
allowed "a detached process is still there" [ -e $work/tried ]
allowed "it is still guarded" [ ! -e $work/escaped ]
logged "its events have the name of its unit" '"action":"block","rule":"service-tools","service":"first"'
unit later $nginx
denied "a unit that starts later" in_unit later $nginx -c 'curl --version; exit $?'
logged "its events have its name" '"action":"block","rule":"service-tools","service":"later"'

echo "== too many units"
for i in $(seq 1100); do
    mkdir $groups/many-$i.service
    (echo $BASHPID >$groups/many-$i.service/cgroup.procs; exec -a sleep $waiter 1000) &
done
sleep 1
unit last $nginx
denied "web server in one more" in_unit last $nginx -c 'curl --version; exit $?'
reported "it says so" 'there are too many services. "(many-[0-9]*|last)" is guarded, but nothing can be allowed for it'
logged "event without a name" '"action":"block","rule":"service-tools","service":null'
pkill -x -f 'sleep 1000'
sleep 4
in_unit last $nginx -c 'curl --version'
logged "there is room again" '"action":"block","rule":"service-tools","service":"last"'

echo "== too many reports"
allowed "no room is left" python3 $here/fill_map.py SEEN 0
: >$work/events
for _ in 1 2 3; do in_unit later $nginx -c /usr/bin/id >/dev/null; done
sleep 0.5
count=$(grep -ac '"action":"alert",.*"path":"/usr/bin/id"' $work/events)
allowed "each start is reported" [ "$count" = 3 ]
[ "$count" = 3 ] || { echo "$count events:"; tr -d '\0' <$work/events | cut -c1-400; }
denied "still guarded" in_unit later $nginx -c 'curl --version; exit $?'
stop

fi

finish
