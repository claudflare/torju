#!/usr/bin/env bash
# Boots disposable VMs on the host's kernel (or KERNEL) and runs the end-to-end
# tests in them. The host is never modified and never runs the agent.
#
# Usage: tests/vm/run.sh [NAME]...      (all tests, or those that start with a NAME:
#                                        "scenarios", "files-allowed", ...)
#        tests/vm/run.sh -NAME...      (leaves out those that start with a NAME)
#        KERNEL=v6.1 tests/vm/run.sh   (downloads that version, see fetch-kernel.sh)
#        SKIP_PHP=1 tests/vm/run.sh    (on distributions without apt)
#        JOBS=4 tests/vm/run.sh        (how many VMs run at the same time)
set -euo pipefail

cd "$(dirname "$0")/../.."
command -v vng >/dev/null || { echo "virtme-ng is required (apt install virtme-ng)" >&2; exit 1; }

# NAME SCRIPT [ARGUMENT]..., the slowest first. The parts of a script do not depend on
# each other. They often wait, for example for the kernel to detach the agent's programs, so
# a few more VMs than processors are faster.
php=$PWD/target/vm/php
btrfs=
if command -v apt-get >/dev/null; then btrfs=$PWD/target/vm/btrfs; fi
deb=$PWD/target/release-files/torju_amd64.deb
old=$PWD/target/vm/torju-0.1.0.deb
previous=$PWD/target/vm/torju-0.3.1.deb
all=(
    "config-change config.sh change"
    "package-masked package.sh $deb $old masked"
    "scenarios-limits scenarios.sh limits"
    "files-default files.sh default"
    "scenarios-default scenarios.sh default"
    "package-journal package.sh $deb $old journal"
    "package-ready package.sh $deb $old ready"
    "php-apache php.sh $php/root apache"
    "php-fpm php.sh $php/root fpm"
    "config-rejected config.sh rejected"
    "config-unreadable config.sh unreadable"
    "config-writing config.sh writing"
    "config-missing config.sh missing"
    "config-systemd config.sh systemd"
    "config-warnings config.sh warnings"
    "config-kills config.sh kills"
    "config-kills-again config.sh kills-again"
    "config-order config.sh order"
    "config-open config.sh open"
    "config-leases config.sh leases"
    "config-asking config.sh asking"
    "services-full services.sh full"
    "services-builtin services.sh builtin"
    "services-running services.sh running"
    "services-threads services.sh threads"
    "services-default services.sh default"
    "services-later services.sh later"
    "files-allowed files.sh allowed"
    "files-unchanged files.sh unchanged $btrfs"
    "files-unsupported files.sh unsupported"
    "programs-conditions programs.sh conditions"
    "programs-places programs.sh places"
    "programs-updates programs.sh updates"
    "programs-switches programs.sh switches"
    "programs-unprotected programs.sh unprotected"
    "scenarios-modes scenarios.sh modes"
    "verifier verifier.sh"
    "package-by-hand package.sh $deb $old by-hand"
    "package-update package.sh $deb $old update"
    "package-old package.sh $deb $old old"
    "package-previous package.sh $deb $previous previous"
)
# A misspelled name must not leave out tests, or run others than expected.
for argument in "$@"; do
    [[ -n ${argument#-} && " ${all[*]%% *}" == *" ${argument#-}"* ]] ||
        { echo "no test has the name ${argument#-}" >&2; exit 1; }
done
# Whether a test was asked for: by its name, or because only others are left out.
wanted() {
    local argument named=no result=1
    for argument in "${@:2}"; do
        case $argument in
        -*) [[ $1 != "${argument#-}"* ]] || return 1 ;;
        *) named=yes; [[ $1 != "$argument"* ]] || result=0 ;;
        esac
    done
    [ $named = no ] || return $result
}
tests=()
for test in "${all[@]}"; do
    name=${test%% *}
    [[ $name == php-* && -n ${SKIP_PHP:-} ]] && continue
    [[ $name == package-* ]] && ! command -v dpkg-deb >/dev/null && continue
    wanted "$name" "$@" && tests+=("$test")
done
[ ${#tests[@]} != 0 ] || { echo "no tests are left" >&2; exit 1; }
selected() { [[ " ${tests[*]%% *}" == *" $1-"* ]]; }

cargo build --release
torju=${CARGO_TARGET_DIR:-$PWD/target}/release/torju
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
if [[ $kernel == v* ]]; then kernel=$(tests/vm/fetch-kernel.sh "$kernel"); fi
lsm=landlock,lockdown,yama,integrity,apparmor,bpf
options=()
if [[ $kernel == *.el9* ]]; then
    # This kernel ignores the whole list if it does not know one of them.
    lsm=${lsm/apparmor,/}
    # It does not have the drivers for the small machine that virtme-ng uses otherwise.
    options=(--disable-microvm)
fi
logs=$(mktemp -d)
cleanup() {
    # The VMs of an interrupted run would go on without this.
    for job in $(jobs -p); do pkill -P "$job" || true; done
    rm -rf "$logs"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

processors=$(nproc)
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    jobs=$((processors + processors / 4))
else
    echo "WARNING: /dev/kvm cannot be used, so this takes many times longer. If the file" >&2
    echo "exists: sudo usermod -aG kvm \$USER, then log in again." >&2
    jobs=$((processors / 2))
fi
# Each VM takes about 500 MB.
by_memory=$(($(awk '/^MemAvailable/ { print $2 }' /proc/meminfo) / 700000))
[ $jobs -le $by_memory ] || jobs=$by_memory
[ $jobs -ge 1 ] || jobs=1
jobs=${JOBS:-$jobs}

# Usage: run_vm NAME SCRIPT [ARGUMENT]...
run_vm() {
    local name=$1 script=$2 result=FAILED
    shift 2
    local guest="bash $PWD/tests/vm/$script $torju $*"
    local vm=(vng --run "$kernel" "${options[@]}" --user root --cpus 2 --memory 1G
        --append "lsm=$lsm" -- "$guest")
    SECONDS=0
    # vng insists on a terminal, which CI and editors do not provide: `script` creates one.
    timeout 900 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 |
        tr -d '\r' >"$logs/$name" || true
    # The exit status of vng is not that of the guest, so look for a marker.
    if grep -q '^ALL SCENARIOS PASSED' "$logs/$name"; then
        result=passed
        touch "$logs/$name.passed"
    fi
    echo "$name $result after $SECONDS s" >&2
}

if selected files && [ -n "$btrfs" ]; then tests/vm/fetch-btrfs.sh "$btrfs"; fi
if selected php && ! tests/vm/fetch-php.sh "$php"; then
    echo "cannot get PHP, set SKIP_PHP=1 to leave out its tests" >&2
fi
if selected package; then
    .github/package.sh
    mkdir -p target/vm
    while read -r version sum file; do
        if ! sha256sum --quiet -c <<<"$sum  $file" 2>/dev/null; then
            curl -fsSL -o "$file" "https://github.com/clsouto/torju/releases/download/v$version/torju_amd64.deb"
            sha256sum --quiet -c <<<"$sum  $file"
        fi
    done <<EOF
0.1.0 aa8914198dfa6a81e66a6f6daccabf836de96bf91100f377bc34d2907e3285aa $old
0.3.1 2b889f9f11c2cec5e800439bc5b6b86caab682c961df09dba46c71f26daa8d0c $previous
EOF
    # dpkg reads thousands of small files each time, which takes seconds in a VM. Only root
    # can read the locks, and dpkg creates new ones.
    tar -cf target/vm/dpkg.tar -C /var/lib \
        --exclude=dpkg/lock --exclude=dpkg/lock-frontend --exclude=dpkg/triggers/Lock dpkg
fi

echo "${#tests[@]} VMs, $jobs at the same time" >&2
running=0
for test in "${tests[@]}"; do
    if [ $running -ge "$jobs" ]; then
        wait -n
        running=$((running - 1))
    fi
    read -ra arguments <<<"$test"
    run_vm "${arguments[@]}" &
    running=$((running + 1))
done
wait

status=0
for test in "${tests[@]}"; do
    name=${test%% *}
    echo "=== $name"
    cat "$logs/$name" || true
    [ -e "$logs/$name.passed" ] || { echo "=== $name FAILED"; status=1; }
done
# What was left out must not go unnoticed.
skipped=$(grep -h '^skip' "$logs"/* | sort -u || true)
if [ -n "$skipped" ]; then
    printf '=== not tested with %s\n%s\n' "${kernel##*/vmlinuz-}" "$skipped"
    [ -z "${GITHUB_STEP_SUMMARY:-}" ] ||
        printf '**Not tested with %s**\n\n%s\n' "${kernel##*/vmlinuz-}" "$skipped" >>"$GITHUB_STEP_SUMMARY"
fi
exit $status
