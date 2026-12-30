# Shared by the test scripts that run as root inside the VM started by run.sh.
# Usage: SCRIPT TORJU_BINARY
set -uo pipefail

[ "$(systemd-detect-virt 2>/dev/null)" != none ] && grep -q virtme /proc/cmdline || {
    echo "refusing to run outside of the test VM, use tests/vm/run.sh" >&2
    exit 1
}

here=$(dirname "$(readlink -f "$0")")
torju=$1
work=/run/torju-test
agent=

mkdir -p $work
mount -t securityfs securityfs /sys/kernel/security 2>/dev/null
config=/etc/torju/config.toml
mkdir -p ${config%/*} && mount -t tmpfs tmpfs ${config%/*}
source "$here/checks.sh"

# The agent keeps its files here.
state=/var/lib/torju
mkdir -p $state && mount -t tmpfs -o mode=700 tmpfs $state

# These VMs do not run systemd. A unit is a control group with its name, and `systemctl`
# is a script that answers from files.
units=$work/units
groups=/sys/fs/cgroup
fake_systemd() {
    mkdir -p $units /run/systemd/generator
    mountpoint -q $groups || mount -t cgroup2 cgroup2 $groups
    mountpoint -q /usr/local/sbin || mount -t tmpfs -o mode=755 tmpfs /usr/local/sbin
    cat >/usr/local/sbin/systemctl <<EOF
#!/bin/bash
[ ! -e $work/systemd-is-down ] || exit 1
[ ! -e $work/systemd-fails-once ] || { rm $work/systemd-fails-once; exit 1; }
echo "\$*" >>$work/asked
for argument in "\$@"; do
    case \$argument in
    list-unit-files) for unit in $units/*; do echo "\${unit##*/} static -"; done; exit ;;
    *.service)
        if [ -e "$units/\$argument" ]; then cat "$units/\$argument"
        else printf 'Id=%s\\nNames=%s\\nLoadState=not-found\\nActiveState=inactive\\n' "\$argument" "\$argument"; fi
        echo ;;
    esac
done
EOF
    chmod +x /usr/local/sbin/systemctl
}
# Usage: unit NAME PROGRAM [PROPERTY]...
unit() {
    local name=$1 program=$2
    shift 2
    mkdir -p $groups/$name.service
    {
        printf '%s\n' "Id=$name.service" "Names=$name.service" LoadState=loaded ActiveState=active \
            "ControlGroup=/$name.service" "ExecStart={ path=$program ; argv[]=$program ; }" "$@"
    } >$units/$name.service
}
# Another name for a unit.
alias_of() { ln -sfn "$2.service" "$units/$1.service"; }
# Runs a program as a part of a unit: in_unit NAME PROGRAM [ARGUMENT]...
in_unit() { (echo $BASHPID >"$groups/$1.service/cgroup.procs" && shift && exec "$@"); }
# What systemd does when it reads the unit files again.
daemon_reload() { rm -rf /run/systemd/generator; mkdir /run/systemd/generator; }

start() {
    : >$work/events
    "$torju" "$@" run >$work/events 2>$work/log &
    agent=$!
    # Without KVM, the kernel takes seconds to verify the programs.
    for _ in $(seq 200); do
        grep -q 'protection active' $work/log && return
        kill -0 $agent 2>/dev/null || break
        sleep 0.1
    done
    echo "the agent did not start:"; cat $work/log
    exit 1
}
stop() { kill $agent; wait $agent; agent=; }
# Starts the agent on a kernel that seems to refuse some calls, see refuse.c.
# Usage: start_refused VARIABLE=VALUE...
start_refused() {
    local usual=$torju
    allowed "the refusal can be built" cc -shared -fPIC -O1 -o $work/refuse.so "$here/refuse.c" -ldl
    torju=$work/refused
    printf '#!/bin/sh\nexec env LD_PRELOAD=%s %s %s "$@"\n' $work/refuse.so "$*" "$usual" >$torju
    chmod +x $torju
    start
    torju=$usual
}
# Runs a service that waits before it runs a command, and reports whether that worked:
# waiting SERVICE COMMAND, and later `it_ran`.
waiting() {
    rm -f $work/go $work/result
    "$1" -c "until [ -e $work/go ]; do sleep 0.1; done; $2 && touch $work/result" >/dev/null 2>&1 &
    waiting=$!
}
it_ran() { touch $work/go; wait $waiting; [ -e $work/result ]; }
# A program of a filesystem that is not mounted any more. It exists for as long as this
# script runs.
unmounted_program() {
    mkdir -p $work/gone && mount -t tmpfs tmpfs $work/gone &&
        cp /usr/bin/true $work/gone/x && exec {gone}<$work/gone/x && umount -l $work/gone &&
        unmounted=/proc/$$/fd/$gone
}

tracing=/sys/kernel/tracing
# Records which files the agent opens from now on, except directories. inotify and
# fanotify do not report files that are opened with O_PATH.
watch_opens() {
    local directory
    directory=$(python3 -c 'import os; print(os.O_DIRECTORY)')
    [ -e $tracing/trace ] || mount -t tracefs tracefs $tracing
    [ -e $tracing/events/torju ] && echo 0 >$tracing/events/torju/opens/enable
    echo 'p:torju/opens do_sys_openat2 name=+0($arg2):ustring flags=+0($arg3):x64' >$tracing/kprobe_events &&
        echo "common_pid == $agent && !(flags & $directory)" >$tracing/events/torju/opens/filter &&
        echo >$tracing/trace &&
        echo 1 >$tracing/events/torju/opens/enable ||
        fail "the files that the agent opens can be recorded"
}
# The last part of their paths, because the agent opens one part after the other.
opened() { sed -n 's/.* name="\{0,1\}\([^"]*\)"\{0,1\} flags=.*/\1/p' $tracing/trace; }
opened_times() { [ "$(opened | grep -cxF -- "$1")" = "$2" ]; }
# Shows what was opened if there is something.
nothing_opened() {
    local name=$1 names
    names=$(opened | sort | uniq -c)
    if [ -z "$names" ]; then pass "$name"; else fail "$name, but these were, with the number of times:"; echo "$names"; fi
}
