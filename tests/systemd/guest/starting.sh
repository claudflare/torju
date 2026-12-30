# Units that start at the same time as the agent, and systemd that does not answer at first.
source /opt/torju-test/lib.sh

names=()
for i in 1 2 3 4 5 6; do
    names+=(app$i)
    # The unit has several commands, so that one of them is always about to start.
    app app$i ExecStartPre=/bin/true ExecStartPre=/bin/true "ExecStartPre=/bin/sleep 0.0$i"
done
# The kernel uses names that start like the files of its controllers itself.
app io
app _named
systemctl daemon-reload
for name in "${names[@]}" io _named; do section $name enforce; done >$config
# Fails if a service can start this program, and also if it does not answer.
is_guarded() { ask $1 /usr/bin/id; [ $? = 13 ]; }

echo "== control: nothing is blocked without the agent"
for name in app1 io _named; do
    allowed "$name: start" ready $name start
    allowed "$name: program" ask $name /usr/bin/id
done

echo "== they start while the agent starts"
rounds=12 bad=0 failed=0
for round in $(seq $rounds); do
    systemctl stop torju "${names[@]}"
    for name in "${names[@]}"; do [ ! -e $work/$name/ready ] || unlink $work/$name/ready; done
    systemctl start --no-block torju
    # The agent takes about half a second. Each round begins at another moment of it.
    sleep 0.$(printf '%02d' $((round * 6)))
    systemctl start "${names[@]}" || failed=$((failed + 1))
    systemctl start torju
    for name in "${names[@]}"; do
        for _ in $(seq 50); do [ -e $work/$name/ready ] && break; sleep 0.05; done
        is_guarded $name || { bad=$((bad + 1)); echo "      $name is not guarded in round $round"; }
    done
done
agent=yes
allowed "every service is guarded, $rounds times ${#names[@]} services" [ $bad = 0 ]
allowed "all of them could start" [ $failed = 0 ]

echo "== names that systemd changes for the control group"
for name in io _named; do
    allowed "$name: its control group has another name" [ -d /sys/fs/cgroup/system.slice/_$name.service ]
    denied "$name: it was running before" ask $name /usr/bin/id
    logged "$name: event" '"action":"block","rule":"not-allowed","service":"'$name'"'
    allowed "$name: restart" ready $name restart
    denied "$name: after a restart" ask $name /usr/bin/id
done

echo "== systemd does not answer when the agent starts"
stop
if [ $version -ge 257 ]; then
    mkdir /out
    cp /bin/bash /usr/local/sbin/nginx
    printf '[Service]\nPrivatePIDs=yes\nExecStart=%s private\n' $tests/loop.sh | service private
    systemctl daemon-reload
    systemctl start private
    # The status of the next attempt.
    private() {
        unlink /out/private
        for _ in $(seq 50); do [ -e /out/private ] && return "$(</out/private)"; sleep 0.1; done
        return 124
    }
    sleep 0.5
    allowed "control: unit with PrivatePIDs=yes" private
else
    echo "skip  PrivatePIDs=yes: systemd $version does not have it"
fi
printf '#!/bin/sh\nexit 1\n' >/opt/no-answer
chmod 755 /opt/no-answer
systemctl=$(readlink -f "$(command -v systemctl)")
# Only the agent sees it.
mkdir -p /etc/systemd/system/torju.service.d
printf '[Service]\nBindReadOnlyPaths=/opt/no-answer:%s\n' $systemctl >/etc/systemd/system/torju.service.d/no-answer.conf
systemctl daemon-reload
# The agent writes it again once systemd has answered.
unlink /var/lib/torju/config.toml
start
reported "that is reported" 'names and programs of services could not be checked'
denied "a named service is guarded anyway" ask app1 /usr/bin/id
nsenter -m -t "$(systemctl show -P MainPID torju)" umount $systemctl
# It asks again after ten seconds.
for _ in $(seq 150); do [ -e /var/lib/torju/config.toml ] && break; sleep 0.1; done
allowed "it asks again" [ -e /var/lib/torju/config.toml ]
sleep 0.5
denied "after the answer" ask app1 /usr/bin/id
[ $version -lt 257 ] || denied "unit with PrivatePIDs=yes, after the answer" private

finish
