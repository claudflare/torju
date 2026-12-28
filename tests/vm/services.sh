#!/usr/bin/env bash
# Checks which programs count as a service, and what applies to those they start.
#
# Usage: services.sh TORJU_BINARY [running|default|config]
source "$(dirname "$0")/lib.sh"
part=${2:-}

for dir in /opt /srv /usr/lib/jvm /usr/local/bin /usr/local/sbin /usr/local/lib; do
    mkdir -p $dir
    mount -t tmpfs -o mode=755 tmpfs $dir
done

# The services are copies of bash, which run the commands they are given.
nginx=/usr/local/sbin/nginx
remi=/opt/remi/php84/root/usr/sbin/php-fpm
script=/srv/app
mkdir -p ${remi%/*}
cp /bin/bash $nginx
cp /bin/bash $remi
printf '#!/bin/bash\neval "$1"\n' >$script
chmod +x $script

# Applications, which are copies of bash too.
node=/usr/local/bin/node
java=/usr/lib/jvm/java-21/bin/java
mkdir -p ${java%/*}
cp /bin/bash $node
cp /bin/bash $java
printf '#!%s\neval "$1"\n' $node >/srv/app.js
chmod +x /srv/app.js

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
    python3 -c 'import os, sys
try:
    os.execv(sys.argv[1], ["service"])
except OSError:
    os.execv(sys.argv[2], sys.argv[2:])' "$@"
}
under_another_path() { unshare -rm $nginx -c 'mount --bind /usr/bin/wget /usr/bin/curl; curl --version; exit $?'; }

cp "$here/payload.py" $work/
long_path() { unshare -rm $nginx -c "/usr/bin/python3 $work/payload.py long_mount /srv /usr/bin/curl --version; exit \$?"; }

loader=$(ls /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1 2>/dev/null)
sh=$(readlink -f /bin/sh)

echo "== control: everything works without the agent"
allowed "loader" $nginx -c "$loader /bin/sh -c true && $loader /usr/bin/curl --version"
# A shell that init adopts, because the process that started it ends.
detached_shell() {
    rm -f $work/detached
    $nginx -c "setsid --fork $loader /bin/sh -c 'touch $work/detached'"
    for _ in $(seq 20); do [ -e $work/detached ] && return; sleep 0.1; done
    return 1
}
allowed "detached shell through the loader" detached_shell
cp /usr/bin/true /tmp/x
allowed "loader with a program in /tmp" $nginx -c "$loader /tmp/x"
allowed "service" $nginx -c 'curl --version && sh -c true'
allowed "service in a directory given by a star" $remi -c 'curl --version'
allowed "service that is a script" $script 'curl --version && sh -c true'
allowed "links" sh -c "$python -c true && $nc && $ash -c true && busybox wget --help"
allowed "tool after a failed start of a service" fails_then $broken /usr/bin/curl --version
allowed "tool under another path" under_another_path
allowed "tool under a path longer than PATH_MAX" long_path

for app in $node $java /srv/app.js; do
    [ $app = /srv/app.js ] && flag= || flag=-c
    allowed "$app" $app $flag 'curl --version && sh -c true'
done
as_nginx() { unshare -rm $node -c "mount --bind /srv/as-nginx $nginx; $nginx; exit \$?"; }
printf '#!/usr/bin/curl --version\n' >/srv/as-nginx
chmod +x /srv/as-nginx
allowed "application that pretends to start a service" as_nginx

# Runs a service that waits before it starts a tool, and reports whether it could.
waiting() {
    rm -f $work/go $work/result
    "$1" -c "until [ -e $work/go ]; do sleep 0.1; done; curl --version && touch $work/result" >/dev/null 2>&1 &
    waiting=$!
}
tool_ran() { touch $work/go; wait $waiting; [ -e $work/result ]; }

if runs running; then

echo "== services that are already running"
ln -s nginx /usr/local/sbin/webserver
waiting $nginx; start
denied "tool" tool_ran
stop
waiting /usr/local/sbin/webserver; start
denied "tool, service started by another name" tool_ran
stop

# Every process descends from PID 1. This service is not on the machine, so only its name
# can match.
printf '[services]\nprograms = ["nginx", "/opt/vendor/%s"]\n' "$(cat /proc/1/comm)" >$work/config.toml
waiting $nginx; start --config $work/config.toml
allowed "tool outside of services, service with the name of PID 1" curl --version
denied "tool, service next to it" tool_ran
stop

# A tool started by another thread than the first one.
threaded=/usr/local/sbin/caddy
cp "$(readlink -f "$(command -v python3)")" $threaded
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
denied "tool, service with several threads" tool_ran
stop

# As the systemd service runs it, on a server that hides processes.
unlimited=$torju
torju=$work/limited
cat >$torju <<EOF
#!/bin/sh
exec setpriv --bounding-set=-all,+bpf,+perfmon,+dac_read_search --inh-caps=-all $unlimited "\$@"
EOF
chmod +x $torju
waiting $nginx; start
denied "tool, agent with few capabilities" tool_ran
stop
mount -o remount,hidepid=2,gid=1234 /proc
start
if grep -q 'already running are not restricted.*hidepid' $work/log; then pass "hidden processes are reported"
else fail "hidden processes are reported"; fi
stop
# The workaround in docs/threat-model.md.
sed -i 's/setpriv /&--groups 1234 /' $torju
waiting $nginx; start
denied "tool, agent in the group that sees all processes" tool_ran
stop
mount -o remount,hidepid=0,gid=0 /proc
torju=$unlimited

echo "== many threads"
# The agent sizes its table for this many threads.
threads_max=$(cat /proc/sys/kernel/threads-max)
echo 1500 >/proc/sys/kernel/threads-max
start
ulimit -n 20000
$nginx -c "exec python3 $here/dead_threads.py 3000 $work/ready" >$work/threads 2>&1 &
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
    $nginx -c 'exec python3 -c "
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
printf '[builtin]\nunresolvable-path = "off"\n' >$work/config.toml
echo 1500 >/proc/sys/kernel/threads-max
start --config $work/config.toml
echo "$threads_max" >/proc/sys/kernel/threads-max
rm -f $work/ready
$nginx -c 'exec python3 -c "
import sys, threading, time
threading.stack_size(65536)
try:
    while True: threading.Thread(target=time.sleep, args=(1000,), daemon=True).start()
except RuntimeError: open(sys.argv[1], \"w\").write(\"full\")
time.sleep(1000)" '$work/ready &
filler=$!
for _ in $(seq 200); do [ -s $work/ready ] && break; sleep 0.1; done
allowed "the table is full" [ -s $work/ready ]
allowed "service that cannot be followed" $nginx -c '/bin/true && /bin/true'
logged "event for it" '"action":"alert","rule":"too-many-service-threads","path":"/usr/local/sbin/nginx"'
kill $filler; wait $filler 2>/dev/null
stop

fi
if runs default; then

echo "== default policy"
start
denied "tool" $nginx -c 'curl --version; exit $?'
denied "tool, from a directory given by a star" $remi -c 'curl --version; exit $?'
denied "tool behind a link" $nginx -c "$nc; exit \$?"
ln -sfn /usr/local/lib/netcat-b $nc
sleep 2.5
denied "tool behind a link that has changed" $nginx -c "$nc; exit \$?"
allowed "shell in busybox" $nginx -c "$ash -c true"
allowed "tool after a failed start of a service" fails_then $broken /usr/bin/curl --version
allowed "tool outside of services" curl --version
allowed "interpreter behind a link" $nginx -c "$python -c true"
logged "event for it" '"action":"alert","rule":"service-shells","path":"/usr/local/lib/platform-python3.6"'
stop

echo "== applications, default policy"
start
allowed "tool" $java -c 'curl --version'
logged "event for it" '"action":"alert","rule":"service-tools","path":"/usr/bin/curl".*"comm":"java"'
allowed "shell" $node -c '/bin/sh -c true'
logged "event for it" '"action":"alert","rule":"service-shells".*"comm":"node"'
allowed "script" /srv/app.js 'curl --version'
logged "event for it" '"action":"alert","rule":"service-tools".*"comm":"app.js"'
denied "tool of a web server that an application started" $node -c "$nginx -c 'curl --version; exit \$?'; exit \$?"
denied "tool of an application that a web server started" $nginx -c "$node -c 'curl --version; exit \$?'; exit \$?"
stop

waiting $java; start
allowed "tool, already running" tool_ran
logged "event for it" '"action":"alert","rule":"service-tools","path":"/usr/bin/curl".*"comm":"java"'
stop

echo "== applications, not only reported"
printf '[builtin]\nservice-shells = "block"\nservice-apps = "block"\n' >$work/config.toml
start --config $work/config.toml
for app in $node $java; do
    denied "tool, $app" $app -c 'curl --version; exit $?'
    denied "shell, $app" $app -c 'sh -c true; exit $?'
done
allowed "its own program" $node -c "$node -c true"
denied "tool of its own program" $node -c "$node -c 'curl --version; exit \$?'; exit \$?"
denied "another runtime" $java -c "$node -c true; exit \$?"
denied "tool that pretends to be the interpreter of a service" as_nginx
stop
waiting $node; start --config $work/config.toml
denied "tool, already running" tool_ran
stop

echo "== applications off"
printf '[builtin]\nservice-apps = "off"\n' >$work/config.toml
start --config $work/config.toml
allowed "tool" $node -c 'curl --version'
denied "tool of a web server" $nginx -c 'curl --version; exit $?'
if grep -q '"comm":"node"' $work/events; then fail "nothing is reported"; else pass "nothing is reported"; fi
stop

fi
if runs config; then

echo "== directories that others create"
# The user of an application owns the directory that the star stands for.
nvm=/srv/deploy/.nvm/versions/node
mkdir -p $nvm
cat >$work/config.toml <<EOF
[services]
apps = ["node", "$nvm/*/bin/node", "$nvm/*/bin/node-*"]
EOF
start --config $work/config.toml
python3 -c "import os
for i in range(1100): os.makedirs(f'$nvm/v{i}/bin')
os.makedirs('$nvm/' + 'd' * 250 + '/bin')"
for _ in $(seq 100); do grep -q 'too many programs' $work/log && break; sleep 0.1; done
grep -q '"/srv/deploy/.*too many programs' $work/log && pass "the entry is reported" || fail "the entry is reported"
grep -q 'd/bin/node-\* is too long' $work/log && pass "a long path is reported" || fail "a long path is reported"
sleep 3
denied "tool of a web server" $nginx -c 'curl --version; exit $?'
stop
start --config $work/config.toml
denied "tool of a web server, after a restart" $nginx -c 'curl --version; exit $?'
stop
rm -r /srv/deploy

echo "== many trusted runtimes"
runtimes=
for i in $(seq 65); do touch /srv/runtime-$i; runtimes="$runtimes\"/srv/runtime-$i\", "; done
printf '[builtin]\ntrusted-runtimes = [%s]\n' "$runtimes" >$work/config.toml
denied "torju check" "$torju" --config $work/config.toml check
start --config $work/config.toml
grep -q 'more than 64' $work/log && pass "they are reported" || fail "they are reported"
denied "file of a web server" $nginx -c 'echo key >/srv/authorized_keys; exit $?'
stop
chmod 666 /srv/runtime-1
printf '[builtin]\ntrusted-runtimes = ["/srv/runtime-1"]\n' >$work/config.toml
denied "torju check, a runtime that others can modify" "$torju" --config $work/config.toml check
printf '[builtin]\ntrusted-runtimes = ["/srv/runtime-2"]\n' >$work/config.toml
allowed "torju check, one that they cannot" "$torju" --config $work/config.toml check
rm /srv/runtime-*

echo "== shells off"
printf '[builtin]\nservice-shells = "off"\n' >$work/config.toml
start --config $work/config.toml
allowed "shell in busybox" $nginx -c "$ash -c true"
denied "tool" $nginx -c 'curl --version; exit $?'
stop

for mode in alert off; do
    echo "== unresolvable-path = \"$mode\""
    printf '[builtin]\nunresolvable-path = "%s"\n' $mode >$work/config.toml
    start --config $work/config.toml
    denied "tool under a path longer than PATH_MAX" long_path
    logged "event for it" '"action":"block","rule":"service-tools","path":""'
    stop
done

for mode in alert off; do
    echo "== shells blocked, service-tools = \"$mode\""
    printf '[builtin]\nservice-shells = "block"\nservice-tools = "%s"\n' $mode >$work/config.toml
    start --config $work/config.toml
    denied "shell" $nginx -c '/bin/sh -c true; exit $?'
    loader_denied "shell through the loader" service-shells "$sh" $nginx -c "$loader /bin/sh -c true; exit \$?"
    loader_denied "shell through the loader, detached" service-shells "$sh" detached_shell
    # Outside of services, root could.
    loader_denied "program in /tmp through the loader, as root" world-writable-dirs /tmp/x \
        $nginx -c "$loader /tmp/x; exit \$?"
    seen=$(wc -l <$work/events)
    allowed "tool through the loader" $nginx -c "$loader /usr/bin/curl --version"
    allowed "other program through the loader" $nginx -c "$loader /usr/bin/true"
    allowed "shell through the loader, outside of services" $loader /bin/sh -c true
    if [ $mode = alert ]; then
        logged "event for the tool" '"action":"alert","rule":"service-tools","path":"/usr/bin/curl".*"comm":"ld-'
    fi
    # Later events are written after those of the loader.
    denied "interpreter" $nginx -c '/usr/bin/python3 -c 1; exit $?'
    logged "event for it" '"action":"block","rule":"service-shells","path":"/usr/bin/python3'
    # One for each start, and none for the loader's own file when it is mapped.
    expected=0; [ $mode = off ] || expected=2
    allowed "$expected events for the loader itself" \
        [ "$(tail -n +$((seen + 1)) $work/events | grep -c '"path":"[^"]*/ld-')" = $expected ]
    stop
done

echo "== loader allowed for services, with an exception"
cat >$work/config.toml <<EOF
[builtin]
service-apps = "alert"
[[rule]]
name = "loader-is-needed"
path = "$(readlink -f $loader)"
action = "allow"
[[rule]]
name = "wget-is-needed"
path = "/usr/bin/wget"
action = "allow"
EOF
start --config $work/config.toml
loader_denied "tool through the loader" service-tools /usr/bin/curl $nginx -c "$loader /usr/bin/curl --version; exit \$?"
allowed "exception through the loader" $nginx -c "$loader /usr/bin/wget --version"
allowed "other program through the loader" $nginx -c "$loader /usr/bin/true"
allowed "tool of an application through the loader" $node -c "$loader /usr/bin/curl --version"
logged "event for it" '"action":"alert","rule":"service-tools","path":"/usr/bin/curl".*"comm":"ld-'
known_gap "tool of a service that was started through the loader" $loader $nginx -c 'curl --version; exit $?'
stop

echo "== shells blocked, own service, exceptions"
cat >$work/config.toml <<EOF
[builtin]
service-shells = "block"
[services]
programs = ["nginx", "$script"]
[[rule]]
name = "curl-is-needed"
path = "/usr/bin/curl"
action = "allow"
EOF
start --config $work/config.toml
allowed "service that is a script" $script true
allowed "exception" $script 'curl --version'
denied "shell" $script 'sh -c true'
denied "tool" $script "$nc"
denied "interpreter behind a link" $nginx -c "$python -c true; exit \$?"
allowed "interpreter outside of services" $python -c true
denied "tool under the path of an exception" under_another_path
stop

fi

finish
