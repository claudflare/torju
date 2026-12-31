# When the agent asks systemd, and what it does with the answer.
source /opt/torju-test/lib.sh

tracing=/sys/kernel/tracing
[ -e $tracing/trace ] || mount -t tracefs tracefs $tracing
# Counts the programs that the agent starts. It starts nothing but systemctl.
watch_agent() {
    echo "parent_pid == $(systemctl show -P MainPID torju)" >$tracing/events/sched/sched_process_fork/filter
    echo 1 >$tracing/events/sched/sched_process_fork/enable
    echo >$tracing/trace
}
questions() { grep -c sched_process_fork: $tracing/trace; }
# Usage: asked NAME AT_LEAST AT_MOST
asked() {
    local count
    sleep 1.5
    count=$(questions)
    if [ "$count" -ge $2 ] && [ "$count" -le $3 ]; then pass "$1 ($count times)"; else fail "$1 ($count times)"; fi
    echo >$tracing/trace
}

cp /usr/bin/env /opt/first
cp /usr/bin/env /opt/second
cp /bin/bash /usr/local/sbin/nginx
app site
# The own program of this unit changes later.
own() { printf '[Service]\nType=oneshot\nExecStart=/opt/%s /bin/true\n' $1 | service own; }
own first
for i in 1 2 3; do printf '[Service]\nType=oneshot\nExecStart=/bin/true\n' | service other$i; done
systemctl daemon-reload
{ section site enforce; section own enforce /bin/true; } >$config
start
allowed "start" ready site start
watch_agent
sleep 1
echo >$tracing/trace

echo "== nothing happens"
sleep 1.5
asked "it does not ask" 0 0

echo "== units start and stop"
for _ in 1 2 3; do systemctl start other1 other2 other3; done
asked "units that are not guarded" 0 0
systemd-run -q --wait --unit=web /usr/local/sbin/nginx -c true
asked "a new unit that is guarded" 1 2

echo "== unit files change"
printf '[Service]\nType=oneshot\nExecStart=/bin/false\n' | service other1
asked "a file is written, but not read" 0 0
systemctl daemon-reload
asked "daemon-reload" 1 1
own second
systemctl daemon-reload
asked "the own program changes" 1 1
allowed "start" systemctl start own
echo >$tracing/trace

echo "== an alias that appears later"
{ section site enforce; section other-name learn; section own enforce /bin/true; } | configure
reported "until then, it is unknown" 'there is no service "other-name"'
ln -s site.service /etc/systemd/system/other-name.service
systemctl daemon-reload
reported "two sections are for one unit" 'two sections are for the service "site"'
denied "the rules stay" ask site /usr/bin/id
"$torju" check >$work/check 2>&1
allowed "torju check says so too" grep -q 'two sections are for the service "site"' $work/check
unlink /etc/systemd/system/other-name.service
systemctl daemon-reload

echo "== the alias of a real unit"
fpm=$(basename /lib/systemd/system/php*-fpm.service .service)
ln -s /lib/systemd/system/$fpm.service /etc/systemd/system/php-alias.service
systemctl daemon-reload
{ section php-alias enforce; section site enforce; } | configure
not_reported "it is known" 'there is no service "php-alias"'
allowed "start" systemctl restart $fpm
for pid in $(systemctl show -P MainPID $fpm); do
    logged "the unit has its real name in events" '"service":"'$fpm'","mode":"enforce"'
done

finish
