# The agent starts with the system, next to a service that it has to guard.
source /opt/torju-test/lib.sh
agent=yes

for _ in $(seq 100); do is_active torju && [ -e $work/early/ready ] && break; sleep 0.1; done
allowed "the agent runs" is_active torju
reported "it is active" 'protection active'
not_reported "it could ask systemd" 'cannot ask systemd'
allowed "it is ready in the first minute" [ "$(systemctl show -P ActiveEnterTimestampMonotonic torju)" -lt 60000000 ]
allowed "it never failed" [ "$(systemctl show -P NRestarts torju)" = 0 ]
allowed "allowed program" ask early /bin/true
denied "another program" ask early /usr/bin/id
logged "event for it" '"action":"block","rule":"not-allowed","service":"early","mode":"enforce","path":"/usr/bin/id"'
systemctl stop dbus.socket dbus.service 2>/dev/null
allowed "restart without the message bus" systemctl restart torju
not_reported "it could ask systemd" 'cannot ask systemd'
denied "another program" ask early /usr/bin/id
allowed "torju check" "$torju" check
stop
allowed "control: without the agent, it can be started" ask early /usr/bin/id

finish
