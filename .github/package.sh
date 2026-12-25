#!/usr/bin/env bash
# Builds the archive of a release, its checksum and its notes in target/release-files.
#
# Usage: .github/package.sh v1.2.3
set -euo pipefail

cd "$(dirname "$0")/.."
version=${1#v}
name=torju-$version-x86_64-linux
out=target/release-files

rm -rf "$out"
mkdir -p "$out/$name"

cargo build --release --locked
torju=${CARGO_TARGET_DIR:-target}/release/torju
[ "$("$torju" --version)" = "torju $version" ] || {
    echo "Cargo.toml has another version than $version" >&2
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

install -m 755 "$torju" "$out/$name/"
install -m 644 dist/config.toml dist/torju.service README.md CHANGELOG.md LICENSE-* "$out/$name/"
tar -C "$out" --owner=0 --group=0 --numeric-owner --sort=name -czf "$out/$name.tar.gz" "$name"
rm -r "${out:?}/$name"
(cd "$out" && sha256sum "$name.tar.gz" >SHA256SUMS)
