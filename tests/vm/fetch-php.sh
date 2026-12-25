#!/usr/bin/env bash
# Unpacks PHP-FPM and Apache with PHP from the distribution's packages into the given directory,
# without installing it. Needs apt, but not root.
set -euo pipefail

target=$1
[ -e "$target/done-2" ] && exit 0
command -v apt-get >/dev/null || { echo "the PHP test needs apt, set SKIP_PHP=1 to skip it" >&2; exit 1; }

rm -rf "$target"
mkdir -p "$target/debs" "$target/root"
version=$(apt-cache depends php-fpm | awk '/Depends: php[0-9.]+-fpm/ { print $2; exit }')
version=${version%-fpm}
[ -n "$version" ] || { echo "apt does not know php-fpm, try apt-get update" >&2; exit 1; }
cd "$target/debs"
apt-cache depends --recurse --no-recommends --no-suggests --no-conflicts --no-breaks \
    --no-replaces --no-enhances "$version-fpm" "libapache2-mod-$version" apache2-bin |
    grep '^[a-z0-9]' | sort -u |
    while read -r package; do
        # Libraries of this machine are visible in the VM. PHP and Apache
        # must be unpacked in any case.
        [[ $package =~ ^(php|libapache2-mod-php|apache2-bin) ]] && { echo "$package"; continue; }
        dpkg-query -W -f '${Status}' "$package" 2>/dev/null | grep -q 'ok installed' || echo "$package"
    done | xargs apt-get download -q >/dev/null
for deb in *.deb; do dpkg-deb -x "$deb" ../root; done
touch "$target/done-2"
