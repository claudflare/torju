# Applications and wrappers, enforced: what systemd starts runs, what that starts is denied
# until it is allowed.
source /opt/torju-test/lib.sh

# ExecStartPre= with a shell. A shell reports a blocked program as 126.
app prepared "ExecStartPre=/bin/sh -c '/usr/bin/id >/dev/null; echo \$\$? >$work/prepared.status'" \
    "ExecStartPost=/bin/sh -c 'exit 0'" 'ExecReload=/bin/kill -HUP $MAINPID'
app worker "ExecReload=/bin/true"
app strict "ExecReload=/bin/true" User=www-data ProtectSystem=strict PrivateTmp=yes PrivateUsers=yes \
    "ReadWritePaths=$work"
mkdir $work/strict && chown www-data $work/strict

# With another root directory, where the programs have other paths than on the host. The own
# program is a shell, under a name that Torju does not know.
root=/srv/root
mkdir -p $root/bin $root/proc $root/dev $root/sys $root/run
for name in app sleep mv true id; do cp "$(command -v busybox)" $root/bin/$name; done
cat >$root/loop.sh <<EOF
PATH=/bin
mkdir=$work/rooted
: >$work/rooted/ready
while :; do
    for command in $work/rooted/*.command; do
        [ -e "\$command" ] || continue
        result=\${command%.command}
        read -r line <"\$command"
        /bin/mv "\$command" "\$result.taken"
        \$line >/dev/null 2>&1
        echo \$? >"\$result.part"
        /bin/mv "\$result.part" "\$result.result"
    done
    /bin/sleep 0.1
done
EOF
mkdir $work/rooted
service rooted <<EOF
[Service]
RootDirectory=$root
MountAPIVFS=yes
BindPaths=$work
ExecStart=@/bin/app sh /loop.sh
ExecReload=@/bin/app true
EOF

# Two commands, each of which starts the other one's program. "env" starts its arguments.
mkdir /opt/pair
cp /usr/bin/env /opt/pair/first
cp /usr/bin/env /opt/pair/second
service pair <<EOF
[Service]
Type=oneshot
ExecStart=/opt/pair/first /opt/pair/second
ExecStart=/opt/pair/second /opt/pair/first
EOF

cat >/opt/pair/npm <<EOF
#!/usr/bin/env node
require('child_process').spawnSync('sh', ['-c', 'python3 $tests/app.py $work/npm'], {stdio: 'inherit'});
EOF
chmod +x /opt/pair/npm
wrapped() {
    service $1 <<EOF
[Service]
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$2
EOF
}
wrapped env "/usr/bin/env python3 $tests/app.py $work/env"
wrapped shell "/bin/sh -c 'python3 $tests/app.py $work/shell; true'"
wrapped npm /opt/pair/npm

# A Node.js application on a unix socket.
cat >/opt/pair/app.js <<'EOF'
const { execFile, fork } = require('child_process');
const fs = require('fs');
if (process.argv[2] === 'child') {
    process.send('forked');
    process.disconnect();
} else {
    const socket = process.argv[2];
    process.on('uncaughtException', (e) => { console.log('uncaught', e.message); process.exit(1); });
    try { fs.unlinkSync(socket); } catch (e) { }
    require('http').createServer((request, response) => {
        if (request.url === '/id') {
            execFile('/usr/bin/id', (error) => response.end(error ? String(error.code) : 'ran'));
        } else if (request.url === '/fork') {
            const child = fork(__filename, ['child']);
            child.on('error', (error) => response.end(String(error.code)));
            child.on('message', (message) => response.end(message));
        } else response.end('ok');
    }).listen(socket);
}
EOF
service node <<EOF
[Service]
ExecStart=/usr/bin/node /opt/pair/app.js $work/node.sock
ExecReload=/bin/true
EOF
node() {
    local answer
    for _ in $(seq 50); do
        answer=$(curl -s --max-time 5 --unix-socket $work/node.sock "http://localhost/$1") && break
        sleep 0.1
    done
    [ "$answer" = "$2" ] || { echo "$answer"; return 1; }
}
systemctl daemon-reload
services="prepared worker strict rooted"
# Usage: program SERVICE     (one that the service can only start if it is allowed)
program() { if [ $1 = rooted ]; then echo /bin/true; else echo /usr/bin/id; fi; }
on_host() { if [ $1 = rooted ]; then echo $root/bin/true; else echo /usr/bin/id; fi; }

echo "== control: everything works without the agent"
for name in $services env shell npm; do
    allowed "$name: start" ready $name start
    allowed "$name: program" ask $name "$(program $name)"
    systemctl stop $name
done
allowed "ExecStartPre=" grep -qx 0 $work/prepared.status
allowed "two commands" systemctl start pair
allowed "node: start" systemctl start node
allowed "node: program" node id ran
systemctl stop node

echo "== enforced"
helpers="$root/bin/sleep $root/bin/mv"
{
    for name in prepared worker strict pair node env shell npm; do section $name enforce; done
    section rooted enforce $helpers
} >$config
start
for name in $services; do
    for action in start restart; do
        allowed "$name: $action" ready $name $action
        denied "$name: program" ask $name "$(program $name)"
    done
    allowed "$name: reload" systemctl reload $name
    logged "$name: event with the path on the host" \
        '"action":"block","rule":"not-allowed","service":"'$name'","mode":"enforce","path":"'"$(on_host $name)"'"'
done
allowed "ExecStartPre= ran, but not what it starts" grep -qx 126 $work/prepared.status
allowed "two commands" systemctl start pair
nothing_blocked "nothing was blocked for them" pair
for action in start reload restart; do
    allowed "node: $action" systemctl $action node
    allowed "node: another process of its own" node fork forked
    allowed "node: the error reaches the callback" node id EACCES
    allowed "node: it goes on" node "" ok
done
for name in env shell npm; do denied "wrapper: $name" ready $name start; done

echo "== with what they need"
{
    for name in prepared worker strict node; do section $name enforce /usr/bin/id; done
    section rooted enforce $helpers $root/bin/true
} | configure
allowed "prepared: restart" ready prepared restart
allowed "ExecStartPre=" grep -qx 0 $work/prepared.status
for name in $services; do
    allowed "$name: program" ask $name "$(program $name)"
    denied "$name: another program" ask $name "$(if [ $name = rooted ]; then echo /bin/id; else command -v env; fi)"
done
allowed "node: program" node id ran
for name in env shell npm; do
    allow_what_is_blocked $name ready $name restart
    allowed "wrapper: $name" ready $name restart
    allowed "wrapper: $name, not the own program" grep -q '/python3' <<<"${programs[*]}"
    nothing_blocked "wrapper: $name, nothing was blocked" $name
done

echo "== own program after an update"
section node enforce | configure
program=$(readlink -f /usr/bin/node)
cp $program $program.new && mv $program.new $program
allowed "node: another process of its own" node fork forked
denied "node: another program" node id ran

echo "== nginx"
answers() { curl -s -o /dev/null --max-time 5 http://127.0.0.1/; }
section nginx enforce | configure
for action in start reload restart; do
    allowed "$action" systemctl $action nginx
    sleep 0.3
    allowed "page" answers
done
program=$(readlink -f /usr/sbin/nginx)
cp $program $program.new && mv $program.new $program
before=$(cat /run/nginx.pid)
kill -USR2 $before
# For a moment, there is no such file.
for _ in $(seq 50); do [ -s /run/nginx.pid ] && ! grep -qx $before /run/nginx.pid && break; sleep 0.1; done
after=$(cat /run/nginx.pid)
allowed "the new program was started by signal" [ "$after" != $before ]
allowed "it is the new file" [ "$(readlink /proc/$after/exe)" = $program ]
kill -QUIT $before
sleep 0.5
allowed "page" answers
nothing_blocked "nothing was blocked" nginx

finish
