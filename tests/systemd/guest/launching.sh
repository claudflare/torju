# Units whose commands take systemd seconds to start, while the agent starts. What systemd starts
# must run, and what that starts is checked.
source /opt/torju-test/lib.sh

# It runs in the process that starts the command, after that has joined the control group.
printf 'session optional pam_exec.so quiet /bin/sleep 4.5625\n' >/etc/pam.d/slow
script=/opt/slow.sh
cat >$script <<EOF
echo ran >$work/\$1.command
/usr/bin/id >/dev/null 2>&1
echo \$? >$work/\$1.id
while :; do read -r -t 100 _ <>$work/fifo; done
EOF
mkfifo $work/fifo
names=(slow prepared)
unit() {
    printf '%s\n' '[Service]' PAMName=slow User=root "ExecStart=/bin/bash $script $1" "${@:2}" | service $1
}
unit slow
unit prepared "ExecStartPre=/bin/sh -c 'echo ran >$work/prepared.pre'"
if [ $version -ge 257 ]; then
    unit private PrivatePIDs=yes KillSignal=SIGKILL
    names+=(private)
else
    echo "skip  PrivatePIDs=yes: systemd $version does not have it"
fi
# These take longer than the agent waits.
sed 's/4\.5625/95/' /etc/pam.d/slow >/etc/pam.d/late
late=(late)
unit late PAMName=late TimeoutStartSec=infinity
if [ $version -ge 257 ]; then
    unit late-private PAMName=late TimeoutStartSec=infinity PrivatePIDs=yes KillSignal=SIGKILL
    late+=(late-private)
fi
systemctl daemon-reload
for name in "${names[@]}" "${late[@]}"; do section $name enforce; done >$config

# Usage: launch [COMMAND]...     (runs the command while systemd is about to start the units)
launch() {
    rm -f $work/*.command $work/*.id $work/*.pre
    systemctl start --no-block "${names[@]}"
    for _ in $(seq 100); do [ "$(pgrep -fc 'sleep 4\.5625')" -ge ${#names[@]} ] && break; sleep 0.02; done
    allowed "they are about to start" [ "$(pgrep -fc 'sleep 4\.5625')" -ge ${#names[@]} ]
    allowed "nothing has started yet" [ ! -e $work/slow.command ]
    "$@"
    for name in "${names[@]}"; do
        for _ in $(seq 100); do [ -e $work/$name.id ] && break; sleep 0.1; done
    done
}
has() { [ "$(cat $work/$1 2>/dev/null)" = $2 ]; }

echo "== control: without the agent"
launch true
for name in "${names[@]}"; do allowed "$name: it starts, and starts a program" has $name.id 0; done
systemctl stop "${names[@]}"

echo "== the agent starts in between"
systemctl start --no-block "${late[@]}"
late_since=$SECONDS
launch start
for name in "${names[@]}"; do
    allowed "$name: what systemd starts runs" has $name.command ran
    allowed "$name: it is guarded" has $name.id 126
done
allowed "prepared: ExecStartPre= too" has prepared.pre ran

echo "== more than 90 seconds"
for name in "${late[@]}"; do allowed "$name: nothing has started yet" [ ! -e $work/$name.command ]; done
sleep $((100 - (SECONDS - late_since)))
for name in "${late[@]}"; do
    denied "$name: its command is checked" test -e $work/$name.command
    reported "$name: the log says why" "$name was not allowed to start .*/bash \\(service-shells\\)\\. systemd was already starting this command .* took more than 90 seconds"
done
sed -i 's/ 95$/ 4.5625/' /etc/pam.d/late
sleep 7
systemctl start --no-block "${late[@]}"
sleep 7
for name in "${late[@]}"; do
    allowed "$name: it can start again, although this is slow" has $name.command ran
    allowed "$name: it is guarded" has $name.id 126
done

finish
