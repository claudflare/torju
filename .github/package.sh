#!/usr/bin/env bash
# Builds the files of a release in target/release-files: a Debian package, an
# archive, their checksums and the release notes.
#
# Usage: .github/package.sh [TAG]   (refuses a tag that is not v<version>)
set -euo pipefail

cd "$(dirname "$0")/.."
out=target/release-files
rm -rf "$out"
mkdir -p "$out"

cargo build --release --locked
torju=${CARGO_TARGET_DIR:-target}/release/torju
version=$("$torju" --version | cut -d' ' -f2)
[ "${1:-v$version}" = "v$version" ] || {
    echo "the tag is $1, but the version in Cargo.toml is $version" >&2
    exit 1
}

# The README promises that this version of glibc is enough.
newest=$(objdump -T "$torju" | grep -o 'GLIBC_[0-9.]*' | sort -Vu | tail -1)
[ "$(printf '%s\n' "$newest" GLIBC_2.34 | sort -V | tail -1)" = GLIBC_2.34 ] || {
    echo "the program needs $newest" >&2
    exit 1
}

# The section of this version, without its title.
awk -v title="## [$version]" '
    index($0, title) == 1 { found = 1; next }
    found && !text && /^$/ { next }
    found && (/^## / || /^\[.*\]: /) { exit }
    found { text = 1; print }
' CHANGELOG.md >"$out/notes.md"
grep -q '[^[:space:]]' "$out/notes.md" || {
    echo "CHANGELOG.md has no section for $version" >&2
    exit 1
}

# The names have no version, so that the README can link to the latest release.
archive=$out/torju-x86_64-linux
mkdir "$archive"
install -m 755 "$torju" "$archive/"
install -m 644 dist/config.toml dist/torju.service README.md CHANGELOG.md LICENSE-* "$archive/"
tar -C "$out" --owner=0 --group=0 --numeric-owner --sort=name -czf "$archive.tar.gz" "${archive##*/}"
rm -r "$archive"

root=$out/deb
install -D -m 755 "$torju" "$root/usr/sbin/torju"
install -D -m 644 dist/config.toml "$root/etc/torju/config.toml"
mkdir -p "$root/usr/lib/systemd/system" "$root/usr/share/doc/torju" "$root/DEBIAN"
sed 's#/usr/local/sbin/#/usr/sbin/#' dist/torju.service >"$root/usr/lib/systemd/system/torju.service"
install -m 644 dist/debian/copyright CHANGELOG.md LICENSE-* "$root/usr/share/doc/torju/"
install -m 755 dist/debian/{preinst,postinst,prerm,postrm} "$root/DEBIAN/"
echo /etc/torju/config.toml >"$root/DEBIAN/conffiles"
# With "~", Debian sorts 1.0.0-rc.1 before 1.0.0.
cat >"$root/DEBIAN/control" <<EOF
Package: torju
Version: ${version/-/\~}
Architecture: amd64
Maintainer: clsouto <42270395+clsouto@users.noreply.github.com>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: libc6 (>= 2.34), libgcc-s1
Section: admin
Priority: optional
Homepage: https://github.com/clsouto/torju
Description: guards the exposed services of a server with eBPF
 Web servers and PHP cannot start download tools or programs from temporary
 directories, or change files that would let an attacker come back. Other
 services can be limited to the programs that they need. The decision is made
 inside the kernel, before the program starts.
EOF
chmod -R u=rwX,go=rX "$root"
dpkg-deb --root-owner-group -Zxz --build "$root" "$out/torju_amd64.deb" >/dev/null
rm -r "$root"

(cd "$out" && sha256sum -- *.deb *.tar.gz >SHA256SUMS)
