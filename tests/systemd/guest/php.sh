# PHP-FPM as the distribution runs it.
source /opt/torju-test/lib.sh

unit=$(basename /lib/systemd/system/php*-fpm.service .service)
export SOCKET=/run/php/$unit.sock
mkdir -p /srv/www
# Before a process of this user runs. For the last scenario.
usermod -s /bin/bash -d /srv/www www-data
echo '<?php if (isset($_POST["c"])) system($_POST["c"]); else echo 6 * 7;' >/srv/www/page.php
answers() { [ "$(python3 $tests/fastcgi.py /srv/www/page.php 2>&1 | tail -1)" = 42 ]; }
# Whether a page can run a command.
page() { python3 $tests/fastcgi.py /srv/www/page.php "c=$1 >/dev/null 2>&1 && echo ran" | grep -qx ran; }
own_program() { readlink /proc/"$(systemctl show -P MainPID $unit)"/exe; }

echo "== control: everything works without the agent"
allowed "start" systemctl start $unit
allowed "page" answers
allowed "shell" page true
allowed "id" page id
systemctl stop $unit

echo "== enforced"
section $unit enforce >$config
start
for action in start reload restart; do
    allowed "$action" systemctl $action $unit
    sleep 0.5
    allowed "it runs" is_active $unit
    allowed "page" answers
    denied "shell" page true
done
logged "event for it" '"action":"block","rule":"service-shells","service":"'$unit'","mode":"enforce"'

echo "== with what it needs"
allow_what_is_blocked $unit
for action in reload restart; do
    allowed "$action" systemctl $action $unit
    sleep 0.5
    allowed "page" answers
done
allowed "shell" page true
nothing_blocked "nothing was blocked" $unit
denied "a program that is not in the list" page id
denied "download" page 'curl --version'

echo "== after an update"
program=$(own_program)
cp $program $program.new && mv $program.new $program
allowed "reload" systemctl reload $unit
sleep 1
allowed "it runs" is_active $unit
allowed "page" answers
allowed "the new program is used" [ "$(own_program)" = "$program" ]
allowed "restart" systemctl restart $unit
allowed "page" answers

echo "== an sshd that PHP starts"
mkdir -p /srv/www/ssh /run/sshd
ssh-keygen -q -t ed25519 -N '' -f /srv/www/ssh/host
ssh-keygen -q -t ed25519 -N '' -f /root/key
cp /root/key.pub /srv/www/ssh/authorized
cat >/srv/www/ssh/config <<EOF
Port 2222
HostKey /srv/www/ssh/host
AuthorizedKeysFile /srv/www/ssh/authorized
StrictModes no
UsePAM no
PidFile none
EOF
chown -R www-data /srv/www
login() { ssh -p 2222 -i /root/key -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5 www-data@127.0.0.1 "$@"; }
section $unit basic | configure
allowed "it starts" page '/usr/sbin/sshd -f /srv/www/ssh/config'
allowed "login" login true
denied "download in this session" login curl --version
cp /bin/true /tmp/x
denied "program in /tmp in this session" login /tmp/x
logged "event for it" '"action":"block","rule":"world-writable-dirs","service":"'$unit'","mode":"basic","path":"/tmp/x"'
logged "event for it" '"action":"block","rule":"service-tools","service":"'$unit'","mode":"basic","path":"/usr/bin/curl"'
stop
allowed "control: without the agent, the download works" login curl --version
allowed "control: the program in /tmp too" login /tmp/x

finish
