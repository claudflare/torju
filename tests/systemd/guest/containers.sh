# Containers are not guarded, units with their own PID namespace are. This part is for Podman,
# Docker and unshare. With "nspawn" as its argument, it is for systemd-nspawn instead.
source /opt/torju-test/lib.sh
kind=${1:-}

mkdir -p /out /ov
cp /bin/bash /usr/local/sbin/nginx
mount -t tmpfs tmpfs /ov
# Each container has a copy of this system, without the scenarios and the agent.
copy_of_system() {
    local root=/ov/$1/root name
    mkdir -p /ov/$1/upper /ov/$1/work $root
    mount -t overlay -o lowerdir=/,upperdir=/ov/$1/upper,workdir=/ov/$1/work overlay $root
    unlink $root/etc/systemd/system/multi-user.target.wants/scenarios.service
    for name in torju docker containerd ssh nginx apache2 systemd-networkd systemd-resolved; do
        ln -sf /dev/null $root/etc/systemd/system/$name.service
    done
    : >$root/etc/machine-id
    : >$root/etc/fstab
    printf '[Service]\nExecStart=/opt/torju-test/inner.sh %s\n' $1 >$root/etc/systemd/system/app.service
    ln -s ../app.service $root/etc/systemd/system/multi-user.target.wants/app.service
}
if [ "$kind" = nspawn ]; then containers="nspawn boot-nspawn"; else containers="pod split orphan boot-podman"; fi
for name in $containers; do copy_of_system $name; done
podman="/usr/bin/podman run --rm --network=none -v /out:/out"
nspawn="/usr/bin/systemd-nspawn -q --register=no --private-network --bind=/out"
# The first process of a PID namespace ignores SIGTERM.
unit() { { printf '[Service]\nKillSignal=SIGKILL\n'; printf '%s\n' "${@:2}"; } | service $1; }
unit pod "ExecStart=$podman --rootfs /ov/pod/root $tests/loop.sh pod"
unit split Delegate=yes Type=notify NotifyAccess=all \
    "ExecStart=$podman --sdnotify=conmon --cgroups=split --rootfs /ov/split/root $tests/loop.sh split"
# If nspawn were killed, its mounts and processes would stay.
clean_stop="KillMode=mixed KillSignal=SIGTERM"
unit nspawn Delegate=yes $clean_stop "ExecStart=$nspawn --keep-unit -M one -D /ov/nspawn/root $tests/loop.sh nspawn"
unit orphan Delegate=yes KillMode=process \
    "ExecStart=$podman --cgroups=split --rootfs /ov/orphan/root $tests/loop.sh orphan"
unit unshare "ExecStart=/usr/bin/unshare --pid --fork --mount-proc $tests/loop.sh unshare"
unit boot-nspawn Delegate=yes $clean_stop \
    "ExecStart=$nspawn --keep-unit -M two --boot -D /ov/boot-nspawn/root"
unit boot-podman Delegate=yes "ExecStart=$podman --systemd=always --rootfs /ov/boot-podman/root $(readlink -f /proc/1/exe)"
[ "$kind" = nspawn ] || containers+=" unshare"
units="plain"
unit plain "ExecStart=$tests/loop.sh plain"
if [ $version -ge 257 ]; then
    units+=" private threads changed"
    unit private PrivatePIDs=yes "ExecStart=$tests/loop.sh private"
    unit changed PrivatePIDs=yes "ExecStart=$tests/loop.sh changed"
    unit threads PrivatePIDs=yes "ExecStart=/usr/bin/python3 $tests/threads.py threads"
else
    echo "skip  PrivatePIDs=yes: systemd $version does not have it"
fi
app app
systemctl daemon-reload

# The next result of a loop.
result() {
    [ ! -e "/out/$1" ] || unlink "/out/$1"
    for _ in $(seq 150); do [ -e "/out/$1" ] && break; sleep 0.1; done
    # The first one can be from before.
    unlink "/out/$1" || return 124
    for _ in $(seq 50); do [ -e "/out/$1" ] && return "$(<"/out/$1")"; sleep 0.1; done
    return 124
}
docker_container() {
    dockerd --iptables=false --ip6tables=false --bridge=none >$work/dockerd.log 2>&1 &
    api() { curl -sS --fail-with-body --unix-socket /run/docker.sock -H "Content-Type: application/$1" "${@:2}"; }
    for _ in $(seq 200); do api json http://d/version >/dev/null && break; sleep 0.1; done
    mkdir -p $work/image/{usr,proc,sys,dev,tmp,etc,out,opt} &&
        ln -s usr/bin usr/lib usr/lib64 $work/image/ &&
        tar -C $work/image -cf $work/image.tar . &&
        api x-tar --data-binary @$work/image.tar 'http://d/images/create?fromSrc=-&repo=image' &&
        api json -d '{"Image":"image","Cmd":["'$tests'/loop.sh","docker"],"HostConfig":{"NetworkMode":"none",
            "Binds":["/usr:/usr:ro","/opt:/opt:ro","/out:/out"]}}' 'http://d/containers/create?name=loop' &&
        api json -X POST http://d/containers/loop/start
}
# With `systemctl restart`, systemd 249 sometimes cannot start a unit, with or without the
# agent: processes that it has killed are not gone yet.
restart() {
    systemctl stop "$@"
    for name in "$@"; do
        for _ in $(seq 50); do [ -d /sys/fs/cgroup/system.slice/$name.service ] || break; sleep 0.1; done
    done
    systemctl start "$@"
}
judge() {
    for name in $units; do denied "unit: $name" result $name; done
    for name in $containers; do
        local before=$failures
        allowed "container: $name" result $name
        [ $failures = $before ] || systemctl status --no-pager -l -n 12 $name | cut -c1-300
    done
}

echo "== control: nothing is blocked without the agent"
allowed "start" systemctl start $units $containers
if [ "$kind" = nspawn ]; then :
elif command -v dockerd >/dev/null; then
    if ! docker_container >$work/docker.log 2>&1; then
        fail "the container of Docker can be started:"
        for file in $work/docker.log $work/dockerd.log; do tail -n 5 $file | cut -c1-600; done
    fi
    containers+=" docker"
else
    echo "skip  Docker: it is only in the system with systemd 257"
fi
for name in $units $containers; do allowed "$name" result $name; done
# Its supervisor is gone, so PID 1 is its parent.
if [ "$kind" != nspawn ]; then
for pid in $(pgrep conmon); do ! grep -q orphan /proc/$pid/cgroup || kill -9 $pid; done
allowed "container without a supervisor" result orphan
fi
allowed "app" ready app start
systemctl stop app

echo "== the agent starts beside them"
# One unit does not say any more that it has a namespace.
if [ $version -ge 257 ]; then
    sed -i /PrivatePIDs/d /etc/systemd/system/changed.service
    systemctl daemon-reload
fi
section app enforce >$config
start
judge
allowed "app: start" ready app start
denied "app: program" ask app /usr/bin/id

echo "== they start again"
[ "$kind" = nspawn ] || systemctl kill -s KILL orphan 2>/dev/null
containers=${containers/ orphan/}
allowed "restart" restart $units ${containers/ docker/}
[ $version -lt 257 ] || grep -q PrivatePIDs /etc/systemd/system/changed.service || echo "      changed: without a namespace now"
judge

echo "== the agent was killed"
kill -9 "$(systemctl show -P MainPID torju)"
for _ in $(seq 100); do [ "$(grep -c 'protection active' $work/log)" = 2 ] && break; sleep 0.1; done
judge
denied "app: program" ask app /usr/bin/id

finish
