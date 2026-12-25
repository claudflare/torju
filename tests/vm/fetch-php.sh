#!/usr/bin/env bash
# Unpacks PHP-FPM from the distribution's packages into the given directory,
# without installing it. Needs apt, but not root.
set -euo pipefail

target=$1
[ -e "$target/done" ] && exit 0
command -v apt-get >/dev/null || { echo "the PHP test needs apt, set SKIP_PHP=1 to skip it" >&2; exit 1; }

rm -rf "$target"
mkdir -p "$target/debs" "$target/root"
fpm=$(apt-cache depends php-fpm | awk '/Depends: php[0-9.]+-fpm/ { print $2; exit }')
cd "$target/debs"
apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks \
    --no-replaces --no-enhances "$fpm" | grep '^[a-z0-9]' | sort -u |
    while read -r package; do
        # Libraries of this machine are visible in the VM. PHP itself must be
        # unpacked in any case.
        [[ $package == php* ]] && { echo "$package"; continue; }
        dpkg-query -W -f '${Status}' "$package" 2>/dev/null | grep -q 'ok installed' || echo "$package"
    done | xargs apt-get download -q >/dev/null
for deb in *.deb; do dpkg-deb -x "$deb" ../root; done
touch "$target/done"
