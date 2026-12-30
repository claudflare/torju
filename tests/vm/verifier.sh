#!/usr/bin/env bash
# Shows how many instructions the kernel's verifier checks for each program. It accepts up to
# a million, and small changes can multiply them: so there has to be room left.
#
# Usage: verifier.sh TORJU_BINARY
source "$(dirname "$0")/lib.sh"

limit=500000
fake_systemd
cp /bin/bash /usr/local/sbin/nginx
unit web /usr/local/sbin/nginx
cc -shared -fPIC -O1 -o $work/count.so $here/count_instructions.c -ldl
cat >$work/torju <<E2
#!/bin/sh
LD_PRELOAD=$work/count.so COUNT_INSTRUCTIONS=$work/counts exec $torju "\$@"
E2
chmod +x $work/torju
torju=$work/torju
printf '[service.web]\nmode = "enforce"\nallow = ["/usr/bin/true"]\n' >$config
start
allowed "the programs work" in_unit web /usr/local/sbin/nginx -c /usr/bin/true
denied "they block" in_unit web /usr/local/sbin/nginx -c '/usr/bin/id; exit $?'
loaded=$(python3 $here/count_programs.py $agent)
stop

echo "== instructions that the verifier has checked on $(uname -r)"
sort -k2 -nr $work/counts | awk '{ printf "      %-16s %7d  %4.1f %%\n", $1, $2, $2 / 10000 }'
allowed "there is a number for each of the $loaded programs" [ "$(wc -l <$work/counts)" -ge "$loaded" ]
allowed "all numbers are known" awk '$2 <= 0 { exit 1 }' $work/counts
allowed "none is above $limit" awk -v limit=$limit '$2 > limit { exit 1 }' $work/counts

finish
