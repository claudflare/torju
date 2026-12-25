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
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

run_vm() {
    local name=$1 guest="bash $PWD/tests/vm/$1.sh $torju ${2:-}"
    local vm=(vng --run "$kernel" --user root --cpus 2 --memory 2G
        --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf" -- "$guest")
    # The time limit includes downloading a kernel. vng insists on a terminal,
    # which CI and editors do not provide: `script` creates one.
    timeout 600 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 |
        tr -d '\r' >"$logs/$name"
}

tests=(scenarios)
# The first VM downloads the kernel, so that the others find it.
if [[ $kernel == v* ]] && ! compgen -G "$HOME/.cache/virtme-ng/$kernel*" >/dev/null; then
    vng --run "$kernel" -- true </dev/null >/dev/null 2>&1 || true
fi
run_vm scenarios &
if [ -z "${SKIP_PHP:-}" ]; then
    tests+=(php)
    tests/vm/fetch-php.sh "$PWD/target/vm/php"
    run_vm php "$PWD/target/vm/php/root" &
fi
wait

# The exit status of vng is not that of the guest, so look for a marker.
status=0
for name in "${tests[@]}"; do
    echo "=== $name"
    cat "$logs/$name"
    grep -q '^ALL SCENARIOS PASSED' "$logs/$name" || status=1
done
exit $status
