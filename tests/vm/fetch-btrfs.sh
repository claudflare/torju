#!/usr/bin/env bash
# Unpacks the tools for btrfs from the distribution's packages into the given directory,
# without installing them. Needs apt, but not root.
set -euo pipefail

target=$1
[ -e "$target/done" ] && exit 0
rm -rf "$target"
mkdir -p "$target/debs"
cd "$target/debs"
# The other libraries that they need are on every machine with apt.
apt-get download -q btrfs-progs liblzo2-2 >/dev/null
for deb in *.deb; do dpkg-deb -x "$deb" ../root; done
touch "$target/done"
