#!/usr/bin/env bash
# Checks that a mistake in the configuration never silently weakens the protection: each case
# in the table of SPEC.md, on a change and at the start.
#
# Usage: config.sh TORJU_BINARY [change|writing|unreadable|rejected|missing|systemd|warnings|kills|kills-again|order|leases|open|asking]
source "$(dirname "$0")/lib.sh"
part=${2:-}

fake_systemd
mkdir -p /usr/local/bin && mount -t tmpfs -o mode=755 tmpfs /usr/local/bin
nginx=/usr/local/sbin/nginx
cp /bin/bash $nginx
copy=$state/config.toml
for name in web shop cron; do unit $name $nginx; done
in_web() { in_unit web $nginx -c '"$@"; exit $?' nginx "$@"; }
in_shop() { in_unit shop $nginx -c '"$@"; exit $?' nginx "$@"; }
export here work

# Both are enforced, and may start one program.
valid='[service.web]
mode = "enforce"
allow = ["/usr/bin/true"]
[service.shop]
mode = "enforce"'
# Whether these rules apply. They differ from the defaults in what is blocked.
enforced() { in_web /usr/bin/true && ! in_web /usr/bin/id >/dev/null 2>&1; }
# The defaults still block tools.
defaults() { in_web /usr/bin/id >/dev/null && ! in_web curl --version >/dev/null 2>&1; }

# Files that are rejected: NAME|PATTERN|CONTENT, with \n for the end of a line.
long=$(printf 'n%.0s' $(seq 250))
rejected=(
    'unknown key|unknown field `allows`|[service.web]\nmode = "enforce"\nallows = ["/usr/bin/true"]\n'
    'unknown section|unknown field `defaults`|[defaults]\nmode = "off"\n'
    'missing mode|missing field `mode`|[service.web]\nallow = ["/usr/bin/true"]\n'
    'invalid mode|unknown variant `of`|[service.web]\nmode = "of"\n'
    'relative path|"bin/sh" is not an absolute path|[service.web]\nmode = "enforce"\nallow = ["bin/sh"]\n'
    'path with a star|contains a wildcard|[service.web]\nmode = "enforce"\nallow = ["/usr/bin/*"]\n'
    'directory in allow|is a directory|[service.web]\nmode = "enforce"\nallow = ["/usr/bin/"]\n'
    'own files in allow-write|could lift its own restrictions|[service.web]\nmode = "enforce"\nallow-write = ["/var/lib/torju/x"]\n'
    "name that is too long|is too long for the name|[service.$long]\nmode = \"off\"\n"
    'own service|Torju cannot guard its own service|[service.torju]\nmode = "learn"\n'
    'own service, switched off|Torju cannot guard its own service|[service."torju.service"]\nmode = "off"\n'
    'own service, through an alias|Torju cannot guard its own service|[service.guardian]\nmode = "off"\n'
    'two sections for a service|two sections are for the service "web"|[service.web]\nmode = "off"\n[service."web.service"]\nmode = "enforce"\n'
    'two sections, through an alias|two sections are for the service "web"|[service.web]\nmode = "off"\n[service.www]\nmode = "enforce"\n'
    'file of 0.3|belongs to a file for Torju 0.3|[builtin]\nmemfd = "off"\n'
    'mix with a file of 0.3|belongs to a file for Torju 0.3|[service.web]\nmode = "off"\n[[rule]]\nname = "x"\npath = "/x"\naction = "allow"\n'
    'services of 0.3|belongs to a file for Torju 0.3|[services]\nprograms = ["nginx"]\n'
    'no TOML|config.toml is not valid: line 1: |mode = \n'
    'typo in the name of an enforced service|enforced service "web" is gone, and "wbe".*probably a typo|[service.wbe]\nmode = "enforce"\n[service.shop]\nmode = "enforce"\n'
)
alias_of www web
unit torju /usr/sbin/torju
alias_of guardian torju
write() { printf "$1" >$config.new && mv $config.new $config; }

if runs change || runs unreadable; then

echo "== control: nothing is blocked without the agent"
allowed "both programs" in_web /usr/bin/id
allowed "tool" in_web curl --version

printf '%s\n' "$valid" | configure
start
allowed "the rules apply" enforced

fi
if runs change; then

echo "== a file that is rejected, on a change"
write '[service.web]\nmode = "enforce"\nallows = []\n'
reported "a mistake" 'unknown field `allows`'
printf '%s\n' "$valid" | configure
sleep 0.3
: >$work/log
write '[service.web]\nmode = "enforce"\nallows = []\n'
reported "the same mistake again" 'unknown field `allows`'
printf '%s\n' "$valid" | configure
sleep 0.3
for entry in "${rejected[@]}"; do
    IFS='|' read -r name pattern content <<<"$entry"
    configure < <(printf "$content")
    allowed "$name: the rules stay" enforced
    reported "$name: the reason" "warning: .*$pattern.*Still using the last valid configuration"
    write "$content"
    denied "$name: torju check" "$torju" check
done
stop

fi
if runs writing; then

echo "== a file that is still being written"
printf '%s\n' "$valid" | configure
start
# As a slow copy, whose first part alone would be valid.
exec 4>$config
printf '[service.web]\nmode = "enforce"\n' >&4
# The agent also reads the file when systemd reads the unit files again.
daemon_reload
sleep 1
allowed "the first part does not count" enforced
printf 'allow = ["/usr/bin/true", "/usr/bin/id"]\n[service.shop]\nmode = "enforce"\n' >&4
exec 4>&-
reported "the whole file does" 'the configuration was changed'
allowed "its program" in_web /usr/bin/id
allowed "it was read once" [ "$(reactions)" = 1 ]

echo "== directories that change without a pause"
# The agent watches this one, because of the built-in list.
for i in 1 2 3; do
    python3 -c '
import os, sys
path = "/usr/local/bin/noise" + sys.argv[1]
while True:
    os.close(os.open(path, os.O_CREAT | os.O_WRONLY))
    os.unlink(path)' $i &
    noise+=($!)
done
sleep 1
for pid in "${noise[@]}"; do allowed "control: files are created and deleted" kill -0 $pid; done
printf '%s\n' "$valid" | configure
allowed "a new configuration applies" enforced
denied "event: a program that is not allowed" in_web /usr/bin/who
logged "event" '"action":"block",.*"path":"/usr/bin/who"'
ticks() { awk '{ print $14 + $15 }' /proc/$agent/stat; }
before=$(ticks)
sleep 2
used=$((($(ticks) - before) / 2))
echo "      the agent uses $used % of a CPU"
allowed "it leaves most of the time to others" [ $used -lt 60 ]
stop_time() { local since=$(date +%s%N); stop; echo $((($(date +%s%N) - since) / 1000000)); }
stop_time >$work/busy
kill "${noise[@]}"
start
stop_time >$work/idle
# The kernel takes about 0.1 s for each program that is detached.
echo "      it took $(<$work/busy) ms to stop, and $(<$work/idle) ms without these changes"
allowed "it still stops" [ $(<$work/busy) -lt $(($(<$work/idle) + 5000)) ]

fi
if runs unreadable; then

before=$(reactions)
: >$config
for _ in $(seq 50); do [ "$(reactions)" != "$before" ] && break; sleep 0.1; done
allowed "file of zero bytes: the rules stay" enforced
reported "file of zero bytes: the reason" 'the file is empty.*Still using the last valid configuration'
rm $config
reported "file is missing: the reason" 'config.toml is missing. Still using the last valid configuration'
allowed "file is missing: the rules stay" enforced
mkdir $config
reported "file cannot be read: the reason" 'cannot read .*Still using the last valid configuration'
allowed "file cannot be read: the rules stay" enforced
rmdir $config
allowed "the copy is still the valid one" grep -q '/usr/bin/true' $copy

echo "== files that are accepted"
configure <<<"$valid"
configure <<<"# Nothing."
reported "sections of enforced services that are gone" 'warning: "web" is no longer enforced: its section is gone'
allowed "the defaults apply" defaults
configure <<<"$valid"
allowed "the rules apply again" enforced
configure < <(printf '[service.shop]\nmode = "enforce"\n[service.cron]\nmode = "learn"\n')
allowed "gone, with a new name that exists" defaults
rm $units/web.service
configure <<<"$valid"
configure < <(printf '[service.shop]\nmode = "enforce"\n[service.wbe]\nmode = "enforce"\n')
allowed "gone, and its unit too, with a new name that is unknown" defaults
unit web $nginx
daemon_reload
reported "unknown service, with a suggestion" 'there is no service "wbe".*did you mean "web"\?'
configure < <(printf '[service.www]\nmode = "enforce"\nallow = ["/usr/bin/true"]\n[service.shop]\nmode = "enforce"\n')
allowed "alias" enforced
allowed "the copy has the real name" copied '[service."web.service"]'
configure <<<"$valid"
allowed "the real name instead of the alias" enforced
not_reported "that is no reason to warn" '"www" is no longer enforced'
printf '# mine\n' >>$config
sleep 1
allowed "file that was changed in place" enforced
stop

fi
# Usage: at_start NAME CHECK SOURCE. Starts the agent with the current files.
at_start() {
    start
    allowed "$1" "$2"
    [ -z "$3" ] || reported "$1: the log says so" "$3"
    stop
}
last='Using the last valid configuration'
none='Using the built-in defaults, because there is no valid configuration yet'
printf '%s\n' "$valid" >$config
if runs rejected || runs missing; then
at_start "valid file, no copy" enforced ""
allowed "it has a copy now" test -s $copy
cp $copy $work/copy
fi

if runs rejected; then
# Some are only wrong with systemd, or compared with the copy.
for index in 0 2 11 13 14 17 18; do
    IFS='|' read -r name pattern content <<<"${rejected[$index]}"
    cp $work/copy $copy
    write "$content"
    at_start "$name, with a copy" enforced "$pattern.*$last"
done

fi
if runs missing; then

IFS='|' read -r _ _ content <<<"${rejected[0]}"
write "$content"
rm -f $copy
at_start "rejected, without a copy" defaults "$none"
: >$copy
at_start "rejected, with an empty copy" defaults "the last valid configuration is lost"
head -c 60 $work/copy >$copy
at_start "rejected, with a damaged copy" defaults "$none"
cp $work/copy $copy
rm $config
at_start "missing, with a copy" enforced "is missing. $last"
rm $copy
at_start "missing, without a copy" defaults "is missing. $none"
cp $work/copy $copy
echo "# Nothing." >$config
at_start "sections that were removed while the agent was stopped" defaults '"web" is no longer enforced'
printf '%s\n' "$valid" >$config
echo x >$copy
at_start "valid file, with a damaged copy" enforced "the last valid configuration is lost"
allowed "the copy is valid again" cmp $copy $work/copy
# A valid file wins over the copy.
printf '[service.web]\nmode = "basic"\n[service.shop]\nmode = "enforce"\n' >$config
at_start "valid file that differs from the copy" defaults ""

fi
if runs systemd; then

# Every question, also the one for the names of all units.
asked() { wc -l <$work/asked; }
echo "== systemd cannot be asked"
printf '%s\n' "$valid" >$config
touch $work/systemd-is-down
start
allowed "the names are used as written" enforced
reported "that is reported" 'names and programs of services could not be checked: cannot ask systemd'
denied "there is no copy, because it needs the real names" test -e $copy
"$torju" check >/dev/null 2>$work/check
allowed "torju check does not fail" [ $? = 0 ]
allowed "it says that the agent may reject the file" grep -q 'the agent may still reject this file' $work/check
rm $work/systemd-is-down
for _ in $(seq 150); do [ -e $copy ] && break; sleep 0.1; done
allowed "the agent asks again" test -e $copy
allowed "own program" in_web $nginx -c true

echo "== systemd is asked only when something has changed"
# An unknown name takes a second question, for a suggestion.
configure < <(printf '%s\n[service.missing]\nmode = "basic"\n' "$valid")
reported "unknown name" 'there is no service "missing"'
sleep 1.5
before=$(asked)
allowed "programs start" in_web /usr/bin/true
# The agent watches this directory, and a mount could matter too.
for i in 1 2 3; do cp /usr/bin/true /usr/local/bin/something-$i; mount -t tmpfs tmpfs /mnt; umount /mnt; sleep 0.7; done
allowed "not for this" [ "$(asked)" = "$before" ]
printf '%s\n' "$valid" | configure
sleep 0.5
before=$(asked)
cp /usr/bin/true /usr/local/bin/other-server
sed -i 's|^ExecStart=.*|ExecStart={ path=/usr/local/bin/other-server ; argv[]=/usr/local/bin/other-server ; }|' $units/web.service
denied "new own program, before systemd has read the unit file" in_web /usr/local/bin/other-server
daemon_reload
sleep 1
allowed "new own program" in_web /usr/local/bin/other-server
denied "the one before" in_web $nginx -c true
allowed "systemd was asked once" [ "$(asked)" = $((before + 1)) ]
unit web $nginx
daemon_reload
sleep 1.5
before=$(asked)
unit new $nginx
in_unit new $nginx -c true
sleep 1
allowed "once for a new unit" [ "$(asked)" = $((before + 1)) ]
in_unit new $nginx -c true
sleep 1
allowed "not again when it starts again" [ "$(asked)" = $((before + 1)) ]

echo "== an alias that appears later"
configure < <(printf '%s\n[service.site]\nmode = "learn"\n' "$valid")
reported "until then, it is unknown" 'there is no service "site"'
alias_of site web
daemon_reload
reported "two sections are for one service now" 'two sections are for the service "web".*Still using the last valid configuration'
allowed "the rules stay" enforced
stop
start
reported "after a restart" 'two sections are for the service "web".*Using the last valid configuration'
denied "the stricter mode applies, with only what both allow" in_web /usr/bin/true
stop
rm $units/site.service

fi
if runs warnings; then

cp /bin/bash /usr/local/bin/sshd
unit ssh /usr/local/bin/sshd
unit shared $nginx "ExecStartPre={ path=/usr/local/bin/prepare ; argv[]=/usr/local/bin/prepare ; }"
cp /usr/bin/true /usr/local/bin/prepare; chown www-data /usr/local/bin/prepare
unit stopped $nginx; sed -i 's/^ActiveState=.*/ActiveState=inactive/; s/^ControlGroup=.*/ControlGroup=/' $units/stopped.service
{ printf '[service.%s]\nmode = "enforce"\n' ngnix ssh shared stopped; printf '[service.%s]\nmode = "off"\n' missing docker; } >$config
rm $copy
start
"$torju" check 2>$work/check >/dev/null
allowed "torju check does not fail" [ $? = 0 ]
# Usage: warning NAME PATTERN
warning() {
    reported "$1" "warning: $2"
    allowed "$1, once" [ "$(grep -cE "$2" $work/log)" = 1 ]
    allowed "$1, torju check" [ "$(grep -cE "$2" $work/check)" = 1 ]
}
unit nginx $nginx # For the next one.
daemon_reload; sleep 1
"$torju" check 2>$work/check >/dev/null
warning "misspelled name" 'there is no service "ngnix", so nothing is guarded for it: did you mean "nginx"'
warning "sshd" '"ssh" is never guarded: Torju does not guard sshd'
warning "command that others can change" '"shared": systemd starts /usr/local/bin/prepare for it, which is not safe: user "www-data" can change'
not_reported "stopped service" '"stopped"'
not_reported "services that are off" '"(missing|docker)"'
allowed "neither does torju check" sh -c "! grep -E 'stopped|missing|docker' $work/check"
allowed "sshd is not restricted" in_unit ssh /usr/local/bin/sshd -c 'curl --version'
stop

fi
if runs kills || runs kills-again; then

echo "== the agent is killed at any moment"
unit worker /usr/local/bin/worker
cp /bin/bash /usr/local/bin/worker
rules() { printf '[service.worker]\nmode = "enforce"\nallow = ["/usr/bin/true", "/usr/bin/env-%s"]\n' "$1"; }
rules 0 >$config
# A process of the unit that has left its parent, and tries something all the time.
in_unit worker /usr/local/bin/worker -c "(setsid /usr/local/bin/worker -c '
    until [ -e $work/done ]; do [ -e $work/try ] && { /usr/bin/id >/dev/null 2>&1 && : >$work/escaped; : >$work/tried; }; sleep 0.05; done' &)"
broken=0; escaped=0; untried=0
for i in $(seq 6); do
    start
    rm -f $work/tried $work/escaped; touch $work/try
    for _ in $(seq 50); do [ -e $work/tried ] && break; sleep 0.1; done
    [ -e $work/tried ] || untried=$((untried + 1))
    rm $work/try; sleep 0.1
    [ -e $work/escaped ] && escaped=$((escaped + 1))
    for j in 1 2 3; do rules $i$j >$config.new; mv $config.new $config; sleep 0.0$((RANDOM % 10)); done
    sleep 0.$((RANDOM % 5))$((RANDOM % 10))
    kill -9 $agent; wait $agent 2>/dev/null; agent=
    # Neither of the two may be cut.
    "$torju" check >/dev/null 2>&1 && "$torju" check $copy >/dev/null 2>&1 || broken=$((broken + 1))
done
rm -f $work/tried $work/escaped; touch $work/try
# The kernel can take a moment to remove the hooks of a process that was killed.
for _ in $(seq 50); do [ -e $work/escaped ] && break; sleep 0.1; done
allowed "control: without the agent, the detached process can start it" [ -e $work/escaped ]
touch $work/done
allowed "file and copy are always complete" [ $broken = 0 ]
allowed "the detached process tried it after each start" [ $untried = 0 ]
allowed "the detached process is guarded after each start" [ $escaped = 0 ]

fi
if runs order; then

echo "== the copy is on the disk before it is used"
rules() { printf '[service.worker]\nmode = "enforce"\nallow = ["/usr/bin/true", "/usr/bin/env-%s"]\n' "$1"; }
unit worker /usr/local/bin/worker
rules 0 >$config
start
[ -e $tracing/trace ] || mount -t tracefs tracefs $tracing
for call in fsync rename renameat renameat2; do
    event=$tracing/events/syscalls/sys_enter_$call
    echo "common_pid == $agent" >$event/filter && echo 1 >$event/enable
done
echo >$tracing/trace
configure < <(rules last)
allowed "it was changed" copied env-last
sleep 0.3
calls=$(grep -oE 'sys_(fsync|rename)' $tracing/trace | tr '\n' ' ')
allowed "fsync of the file, rename, fsync of the directory" [ "$calls" = "sys_fsync sys_rename sys_fsync " ]
stop

fi
# Usage: write_first_part. The configuration stays open, and what is in it would be valid.
write_first_part() { exec 4>$config; printf '[service.web]\nmode = "enforce"\n' >&4; }
# Allows one more program.
write_the_rest() {
    printf 'allow = ["/usr/bin/true", "/usr/bin/id"]\n[service.shop]\nmode = "enforce"\n' >&4
    exec 4>&-
}
not_yet() { enforced && cmp -s $copy $work/copy; }
if runs leases; then

echo "== a filesystem without leases"
printf '%s\n' "$valid" | configure
start
stop
allowed "there is a copy" copied /usr/bin/true
sleep 3
start_refused REFUSE_LEASE=1
not_reported "an old file is used at once" 'still being written'
stop
printf '[service.web]\nmode = "enforce"\nallow = ["/usr/bin/true", "/usr/bin/env"]\n' >$config
start_refused REFUSE_LEASE=1
reported "one that was just written is not" 'config.toml is still being written. Using the last valid configuration'
sleep 3
reported "it applies after two seconds" 'the configuration was changed'
allowed "its new program" in_web /usr/bin/env true
stop

fi
if runs open; then

echo "== a file that stays open"
printf '%s\n' "$valid" | configure
start
cp $copy $work/copy
since=$SECONDS
write_first_part
sleep 3
daemon_reload
sleep 1
allowed "systemd has read the unit files again after 3 s" not_yet
# The agent looks at everything every 60 seconds.
sleep $((66 - (SECONDS - since)))
allowed "after more than a minute" not_yet
reported "the log says so" 'has .*/config.toml open for writing for a long time'
write_the_rest
reported "it is closed" 'the configuration was changed'
allowed "the whole file applies" in_web /usr/bin/id
allowed "it was read once" [ "$(reactions)" = 1 ]
# With two programs, the last one counts.
write_first_part
exec 5>>$config
exec 5>&-
sleep 1
allowed "one of two writers has closed it" in_web /usr/bin/id
write_the_rest
printf '%s\n' "$valid" | configure
stop

echo "== the agent starts meanwhile"
write_first_part
start 4>&- # Or the agent would have it open too.
allowed "the copy applies" not_yet
reported "the log says so" 'config.toml is still being written. Using the last valid configuration'
write_the_rest
reported "it is closed" 'the configuration was changed'
allowed "the whole file applies" in_web /usr/bin/id
printf '%s\n' "$valid" | configure
stop

echo "== without inotify, the agent looks every two seconds"
instances=$(cat /proc/sys/fs/inotify/max_user_instances)
echo 0 >/proc/sys/fs/inotify/max_user_instances
start
reported "control: it cannot be used" 'changes are noticed later than usual'
write_first_part
sleep 6
allowed "the first part does not count" not_yet
write_the_rest
reported "it is closed" 'the configuration was changed'
allowed "the whole file applies" in_web /usr/bin/id
stop
echo $instances >/proc/sys/fs/inotify/max_user_instances

fi
if runs asking; then

echo "== systemd does not answer the first question, but a later one about other units"
printf '[service.www]\nmode = "enforce"\nallow = ["/usr/bin/true"]\n[service.shop]\nmode = "enforce"\n' >$config
unit other $nginx
# The agent finds this web server, and asks about its unit.
in_unit other $nginx -c "until [ -e $work/done ]; do sleep 0.1; done" &
touch $work/systemd-fails-once
start
reported "it is reported" 'names and programs of services could not be checked'
allowed "it was asked about the other unit" grep -q ' other.service' $work/asked
denied "there is no copy yet" test -e $copy
# The agent asks again after 10 seconds.
for _ in $(seq 150); do [ -e $copy ] && break; sleep 0.1; done
allowed "the copy has the real name in the end" grep -qF '[service."web.service"]' $copy
allowed "the rules apply to it" enforced
touch $work/done
stop

fi

finish
