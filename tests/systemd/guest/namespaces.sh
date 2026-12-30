# Hundreds of units with their own PID namespace, and as many other namespaces, that come and
# go at the same time.
source /opt/torju-test/lib.sh

mkdir /out
cp /bin/bash /usr/local/sbin/nginx
try="/usr/local/sbin/nginx -c '/usr/bin/curl --version >/dev/null 2>&1'"
# Usage: count DIRECTORY STATUS
count() { cat /out/$1/* 2>/dev/null | grep -cx $2; }
units=250
others=1500
run_all() {
    mkdir -p /out/$1-units /out/$1-others
    (for i in $(seq $others); do unshare --pid --fork /bin/sh -c "$try; echo \$? >/out/$1-others/$i"; done) &
    for i in $(seq $units); do
        systemd-run -q --wait -p PrivatePIDs=yes --unit=$1-$i /bin/sh -c "$try; echo \$\$? >/out/$1-units/$i"
    done
    wait
}

echo "== control: nothing is blocked without the agent"
units=5 others=5 run_all control
allowed "units" [ "$(count control-units 0)" = 5 ]
allowed "other namespaces" [ "$(count control-others 0)" = 5 ]

echo "== with the agent"
start
run_all test
echo "      $(count test-units 126) of $units units were guarded, $(count test-others 0) of $others other namespaces were not"
allowed "every unit is guarded" [ "$(count test-units 126)" = $units ]
allowed "no other namespace is" [ "$(count test-others 0)" = $others ]
allowed "the agent still runs" [ "$(systemctl show -P NRestarts torju)" = 0 ]

finish
