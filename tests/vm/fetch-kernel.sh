#!/usr/bin/env bash
# Downloads a kernel for the tests, unless it is there already, and prints its path. Its
# modules are in ../lib/modules or ../usr/lib/modules.
#
# Usage: tests/vm/fetch-kernel.sh VERSION
#
#   v5.14     the kernel of AlmaLinux 9
#   v5.15     5.15.227. With the original 5.15.0, files cannot be copied on the overlays that
#             the tests use, even without Torju
#   v6.1 ...  a mainline build of Ubuntu, which virtme-ng downloads
set -euo pipefail

version=$1
cache=$HOME/.cache/virtme-ng

if [ "$version" = v5.14 ]; then
    release=5.14.0-741.38.1.el9_9.x86_64
    directory=$cache/v5.14/x86_64
    kernel=$directory/boot/vmlinuz-$release
    if ! [ -e "$directory/done" ]; then
        command -v bsdtar >/dev/null || { echo "bsdtar is required (apt install libarchive-tools)" >&2; exit 1; }
        rm -rf "${directory:?}"
        mkdir -p "$directory/boot"
        cd "$directory"
        while read -r sum package; do
            # The second place has it once there is a newer minor version.
            for place in https://repo.almalinux.org/almalinux/9 https://vault.almalinux.org/9.9; do
                curl -fsSL --retry 3 -o package.rpm \
                    "$place/BaseOS/x86_64/os/Packages/$package-$release.rpm" && break
            done
            sha256sum --quiet -c <<<"$sum  package.rpm" >&2
            bsdtar -xf package.rpm
            unlink package.rpm
        done <<'EOF'
f8bc48ed8088b1249fe657d6d524451ee41e6c0be0e3c04f9843e618cffb3e7e kernel-core
dba9e65338a9e3413050851283d76148681e5276433fae94c0c3f894677a2d03 kernel-modules-core
f805541a48c9275e3e27cf3fede58c889b70a717c8addc698d4632a63065d9a8 kernel-modules
EOF
        mv "lib/modules/$release/vmlinuz" "$kernel"
        /usr/sbin/depmod -b "$directory" "$release"
        touch "$directory/done"
    fi
    echo "$kernel"
    exit
fi

[ "$version" != v5.15 ] || version=v5.15.227
find_kernel() { compgen -G "$cache/$version/*/boot/vmlinuz*" | head -1; }
if ! find_kernel >/dev/null; then
    SECONDS=0
    # vng insists on a terminal, which CI and editors do not provide: `script` creates one.
    timeout 600 script -qec "vng --run $version -- true" /dev/null </dev/null >/dev/null 2>&1 || true
    echo "downloading $version took $SECONDS s" >&2
fi
kernel=$(find_kernel) || { echo "$version cannot be downloaded" >&2; exit 1; }
# Since 7.0, the packages have the modules in usr/lib. virtme-ng 1.35, the version of Debian
# 13, only looks for them in lib.
directory=${kernel%/boot/*}
if [ -d "$directory/usr/lib/modules" ] && ! [ -e "$directory/lib" ]; then ln -s usr/lib "$directory/lib"; fi
echo "$kernel"
