#!/bin/bash
# Reports all the time whether a web server can start a download tool here: 126 if it is
# guarded, 0 if it is not.
# Usage: loop.sh NAME
[ -z "$ODD_NAME" ] || printf "\377" >/proc/$$/comm
while :; do
    /usr/local/sbin/nginx -c '/usr/bin/curl --version >/dev/null 2>&1'
    echo $? >"/out/$1.new"
    mv "/out/$1.new" "/out/$1"
    sleep 0.2
done
