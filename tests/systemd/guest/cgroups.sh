# systemd with the old version of control groups, which the kernel side cannot use. Nobody must
# believe that a named service is guarded.
source /opt/torju-test/lib.sh

cp /bin/bash /usr/local/sbin/nginx
app site
section site enforce >$config
warns() { grep -q 'cgroup v1.*sections in the configuration have no effect' "$1"; }

allowed "systemd uses only the old version" grep -q ':name=systemd:/init.scope' /proc/1/cgroup
denied "systemd uses the new version" grep -q '^0::/.' /proc/1/cgroup
start
allowed "start" ready site start
allowed "the agent warns" warns $work/log
$torju check >/dev/null 2>$work/check
allowed "torju check warns" warns $work/check
cp /bin/true /tmp/x
denied "a web server is still guarded" nginx -c '/tmp/x; exit $?'
event '"action":"block","rule":"world-writable-dirs"'

finish
