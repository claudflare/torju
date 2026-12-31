#!/bin/bash
# The same for a unit that has the name of an enforced one, but is in a container.
while :; do
    /usr/bin/id >/dev/null 2>&1
    echo $? >"/out/$1.new"
    mv "/out/$1.new" "/out/$1"
    sleep 0.2
done
