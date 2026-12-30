#!/usr/bin/env bash
# Builds the system for a version of systemd as an image, from the packages of a distribution.
# Does not need root. Prints the path of the image, and does nothing if it exists already.
#
# Usage: build.sh 249|252|255|257
set -euo pipefail

cd "$(dirname "$0")/../.."
version=$1
packages=systemd,systemd-sysv,dbus,udev,kmod,procps,iproute2,curl,python3,php-fpm,apache2,nodejs
packages+=,podman,runc,crun,systemd-container,openssh-server,acl,util-linux,ca-certificates
packages+=,busybox-static,rpm
debian=(http://deb.debian.org/debian "main" debian-archive-keyring)
ubuntu=(http://archive.ubuntu.com/ubuntu "main,universe" ubuntu-archive-keyring)
case $version in
249) suite=jammy source=("${ubuntu[@]}") packages+=,nginx ;;
252) suite=bookworm source=("${debian[@]}") packages+=,nginx-light ;;
255) suite=noble source=("${ubuntu[@]}") packages+=,nginx ;;
257) suite=trixie source=("${debian[@]}") packages+=,nginx,docker.io,containerd ;;
*) echo "there is no system for systemd $version" >&2; exit 1 ;;
esac

directory=$PWD/target/systemd
# A change of this file means another image.
image=$directory/$version-$(sha256sum "$0" | cut -c1-12).img
echo "$image"
[ ! -e "$image" ] || exit 0
for program in mmdebstrap /usr/sbin/mke2fs; do
    command -v $program >/dev/null || { echo "$program is required" >&2; exit 1; }
done
keyring=${KEYRINGS:-/usr/share/keyrings}/${source[2]}.gpg
[ -e "$keyring" ] || { echo "$keyring is missing, install the package with it" >&2; exit 1; }

mkdir -p "$directory/tmp"
rm -f "$directory/$version"-*.img
# shellcheck disable=SC2016 # The inner shell expands these.
build='
set -euo pipefail
root=$TMPDIR/$1
rm -rf "$root"
trap "rm -rf \"$root\"" EXIT
mmdebstrap --mode=root --variant=apt --include="$3" --components="$5" --keyring="$6" \
    --aptopt="APT::Install-Recommends \"false\"" --aptopt="APT::Sandbox::User \"root\"" \
    "$2" "$root" "$4"
rm -f "$7.new"
/usr/sbin/mke2fs -q -t ext4 -L root -d "$root" "$7.new" 3G
mv "$7.new" "$7"'
# The files must belong to their real users, which needs a range of users.
namespace=()
[ "$(id -u)" = 0 ] || namespace=(unshare --map-auto --map-root-user --mount)
TMPDIR=$directory/tmp "${namespace[@]}" bash -c "$build" _ \
    "$version" "$suite" "$packages" "${source[0]}" "${source[1]}" "$keyring" "$image" >&2
