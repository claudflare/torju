# Processes and threads that are gone before the agent can read what they are, because they only
# start the next one.
source /opt/torju-test/lib.sh

service chain <<EOF
[Service]
Environment=LD_PRELOAD=/opt/torju-test/renew.so CHAIN=$work/chain
KillSignal=SIGKILL
TimeoutStopSec=3
ExecStart=/bin/sleep infinity
EOF
service threads <<EOF
[Service]
Environment=LD_PRELOAD=/opt/torju-test/renew.so THREADS=$work/threads
KillSignal=SIGKILL
TimeoutStopSec=3
ExecStart=/bin/sleep infinity
EOF
systemctl daemon-reload

echo "== control: they start programs without the agent"
systemctl start chain threads
sleep 0.2
touch $work/chain $work/threads
sleep 0.7
allowed "programs" [ "$(cat $work/chain.[1-4] $work/threads.1 | sort -u)" = 0 ]

echo "== the agent starts"
{ section chain enforce; section threads enforce; } >$config
processes=0 threads=0 lost=0 active=0 rounds=16
for round in $(seq $rounds); do
    rm -f $work/chain* $work/threads*
    # On a slow machine, this can fail while the old processes are being removed. Torju is stopped
    # then.
    for _ in 1 2 3; do systemctl restart chain threads && break; sleep 0.5; done
    sleep 0.1
    systemctl restart torju && is_active torju && active=$((active + 1))
    touch $work/chain $work/threads
    sleep 0.7
    for name in chain.1 chain.2 chain.3 chain.4 threads.1; do
        case $(cat $work/$name 2>/dev/null) in
        126) ;;
        0) [ $name = threads.1 ] && threads=$((threads + 1)) || processes=$((processes + 1)) ;;
        *) lost=$((lost + 1)) ;;
        esac
    done
    systemctl stop torju
done
allowed "the agent runs in each round" [ $active = $rounds ]
allowed "no process escapes, $rounds times 4 ($processes did)" [ $processes = 0 ]
allowed "no thread escapes, $rounds times ($threads did)" [ $threads = 0 ]
allowed "all have answered, except for $lost" [ $lost -le $((rounds / 4)) ]
systemctl stop chain threads

finish
