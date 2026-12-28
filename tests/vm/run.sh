#!/usr/bin/env bash
# Boots disposable VMs on the host's kernel (or KERNEL) and runs the end-to-end
# tests in them. The host is never modified and never runs the agent.
#
# Usage: tests/vm/run.sh
#        KERNEL=v6.1 tests/vm/run.sh   (downloads that version)
#        SKIP_PHP=1 tests/vm/run.sh    (on distributions without apt)
set -euo pipefail

cd "$(dirname "$0")/../.."
command -v vng >/dev/null || { echo "virtme-ng is required (apt install virtme-ng)" >&2; exit 1; }

cargo build --release
torju=${CARGO_TARGET_DIR:-$PWD/target}/release/torju
if command -v dpkg-deb >/dev/null; then .github/package.sh; fi
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
logs=$(mktemp -d)
cleanup() {
    # The VMs of an interrupted run would go on without this.
    for job in $(jobs -p); do pkill -P "$job" || true; done
    rm -rf "$logs"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# Usage: run_vm NAME SCRIPT [ARGUMENT]...
run_vm() {
    local name=$1 script=$2
    shift 2
    local guest="bash $PWD/tests/vm/$script $torju $*"
    local vm=(vng --run "$kernel" --user root --cpus 2 --memory 1G
        --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf" -- "$guest")
    # The time limit includes downloading a kernel. vng insists on a terminal,
    # which CI and editors do not provide: `script` creates one.
    timeout 900 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 |
        tr -d '\r' >"$logs/$name"
}

# The first VM downloads the kernel, so that the others find it.
if [[ $kernel == v* ]] && ! compgen -G "$HOME/.cache/virtme-ng/$kernel/*/boot/vmlinuz*" >/dev/null; then
    timeout 600 script -qec "vng --run $kernel -- true" /dev/null </dev/null >/dev/null 2>&1 || true
fi
# Since 7.0, the packages have the modules in usr/lib. virtme-ng 1.35, the version of
# Debian 13, only looks for them in lib.
if [[ $kernel == v* ]]; then
    for dir in "$HOME/.cache/virtme-ng/$kernel"/*/; do
        if [ -d "$dir/usr/lib/modules" ] && ! [ -e "$dir/lib" ]; then ln -s usr/lib "$dir/lib"; fi
    done
fi
tests=(scenarios services files)
run_vm scenarios scenarios.sh &
run_vm services services.sh &
btrfs=
if command -v apt-get >/dev/null; then
    btrfs=$PWD/target/vm/btrfs
    tests/vm/fetch-btrfs.sh "$btrfs"
fi
run_vm files files.sh "$btrfs" &
if [ -z "${SKIP_PHP:-}" ]; then
    tests+=(php-fpm php-apache)
    php=$PWD/target/vm/php
    if tests/vm/fetch-php.sh "$php"; then
        run_vm php-fpm php.sh "$php/root" fpm &
        run_vm php-apache php.sh "$php/root" apache &
    else
        echo "cannot get PHP, set SKIP_PHP=1 to leave out its tests" >&2
    fi
fi
if command -v dpkg-deb >/dev/null; then
    tests+=(package-install package-update)
    old=$PWD/target/vm/torju-0.1.0.deb
    sum=aa8914198dfa6a81e66a6f6daccabf836de96bf91100f377bc34d2907e3285aa
    if ! sha256sum --quiet -c <<<"$sum  $old" 2>/dev/null; then
        mkdir -p target/vm
        curl -fsSL -o "$old" https://github.com/claudflare/torju/releases/download/v0.1.0/torju_amd64.deb
        sha256sum --quiet -c <<<"$sum  $old"
    fi
    for part in install update; do
        run_vm package-$part package.sh "$PWD/target/release-files/torju_amd64.deb" "$old" $part &
    done
fi
wait

# The exit status of vng is not that of the guest, so look for a marker.
status=0
for name in "${tests[@]}"; do
    echo "=== $name"
    if ! { cat "$logs/$name" && grep -q '^ALL SCENARIOS PASSED' "$logs/$name"; }; then
        echo "=== $name FAILED"
        status=1
    fi
done
exit $status
