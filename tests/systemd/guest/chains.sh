# Processes and threads that are gone before the agent can read what they are, because they only
# start the next one. The agent has to find these, which use `fork`. It can miss faster ones, see
# docs/threat-model.md.
source /opt/torju-test/lib.sh

# Each round starts both again. Without StartLimitIntervalSec=0, systemd refuses the sixth start within
# ten seconds, and with SIGKILL as the signal to stop, it gives that signal as the reason.
service chain <<EOF
[Unit]
StartLimitIntervalSec=0
[Service]
Environment=LD_PRELOAD=/opt/torju-test/renew.so CHAIN=$work/chain
KillSignal=SIGKILL
TimeoutStopSec=3
ExecStart=/bin/sleep infinity
EOF
service threads <<EOF
[Unit]
StartLimitIntervalSec=0
[Service]
Environment=LD_PRELOAD=/opt/torju-test/renew.so THREADS=$work/threads
KillSignal=SIGKILL
TimeoutStopSec=3
ExecStart=/bin/sleep infinity
EOF
systemctl daemon-reload

results=(chain.1 chain.2 chain.3 chain.4 threads.1)
# Starts both services again. The old ones have to be gone before their results are removed: they
# write new ones all the time, and without the agent these look like those of an escape.
again() {
    systemctl stop chain threads
    rm -f $work/chain* $work/threads*
    systemctl start chain threads && return
    journalctl -u chain -u threads -n 10 --no-pager -o cat
    return 1
}
# Lets the last process of each chain try to start a program, and waits for all results.
try_all() {
    local name
    touch $work/chain $work/threads
    for name in "${results[@]}"; do
        for _ in $(seq 50); do [ -e $work/$name ] && break; sleep 0.1; done
    done
}

echo "== control: they start programs without the agent"
allowed "start" again
sleep 0.2
try_all
allowed "programs" [ "$(cat $work/chain.[1-4] $work/threads.1 | sort -u)" = 0 ]

echo "== the agent starts"
{ section chain enforce; section threads enforce; } >$config
processes=0 threads=0 lost=0 started=0 active=0 rounds=16
for round in $(seq $rounds); do
    again && started=$((started + 1))
    sleep 0.1
    systemctl restart torju && is_active torju && active=$((active + 1))
    try_all
    for name in "${results[@]}"; do
        case $(cat $work/$name 2>/dev/null) in
        126) ;;
        0) [ $name = threads.1 ] && threads=$((threads + 1)) || processes=$((processes + 1)) ;;
        *) lost=$((lost + 1)) ;;
        esac
    done
    systemctl stop torju
done
allowed "the services start in each round" [ $started = $rounds ]
allowed "the agent runs in each round" [ $active = $rounds ]
allowed "no process escapes, $rounds times 4 ($processes did)" [ $processes = 0 ]
allowed "no thread escapes, $rounds times ($threads did)" [ $threads = 0 ]
allowed "all have answered, except for $lost" [ $lost -le $((rounds / 4)) ]
systemctl stop chain threads

finish
