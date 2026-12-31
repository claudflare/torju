# Apache as the distribution runs it: systemd starts a script, which starts the server.
source /opt/torju-test/lib.sh

answers() { curl -s -o /dev/null --max-time 5 http://127.0.0.1/; }

echo "== control: it works without the agent"
allowed "start" systemctl start apache2
allowed "page" answers
systemctl stop apache2

echo "== enforced"
section apache2 enforce >$config
start
denied "start" systemctl start apache2
denied "page" answers

echo "== with what it needs"
allow_what_is_blocked apache2
for action in reload restart reload; do
    allowed "$action" systemctl $action apache2
    sleep 0.7
    allowed "it runs" is_active apache2
    allowed "page" answers
done
nothing_blocked "nothing was blocked" apache2
allowed "stop" systemctl stop apache2

finish
