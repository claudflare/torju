#!/usr/bin/env bash
# Boots a disposable VM on the host's kernel (or KERNEL) and runs the
# end-to-end tests in it. The host is never modified and never runs the agent.
#
# Usage: tests/vm/run.sh
#        KERNEL=v6.1 tests/vm/run.sh   (downloads that version)
set -euo pipefail

cd "$(dirname "$0")/../.."
command -v vng >/dev/null || { echo "virtme-ng is required (apt install virtme-ng)" >&2; exit 1; }

cargo build --release
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
log=$(mktemp)
trap 'rm -f "$log"' EXIT

guest="bash $PWD/tests/vm/scenarios.sh ${CARGO_TARGET_DIR:-$PWD/target}/release/linedr"
vm=(vng --run "$kernel" --user root --cpus 4 --memory 2G
    --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf" -- "$guest")

# The time limit includes downloading a kernel. vng insists on a terminal, which CI and editors do not provide: `script`
# creates one. The exit status is not that of the guest, so look for a marker.
timeout 600 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 | tr -d '\r' | tee "$log"
grep -q '^ALL SCENARIOS PASSED' "$log"
