#!/usr/bin/env bash
# Boots disposable VMs on the host's kernel (or KERNEL) and runs the end-to-end
# tests in them. The host is never modified and never runs the agent.
#
# Usage: tests/vm/run.sh [NAME]...      (all tests, or those that start with a NAME:
#                                        "scenarios", "files-own", ...)
#        tests/vm/run.sh -NAME...      (leaves out those that start with a NAME)
#        KERNEL=v6.1 tests/vm/run.sh   (downloads that version)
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
all=(
    "package-masked package.sh $deb $old masked"
    "scenarios-limits scenarios.sh limits"
    "package-journal package.sh $deb $old journal"
    "files-default files.sh default"
    "package-ready package.sh $deb $old ready"
    "php-apache php.sh $php/root apache"
    "php-fpm php.sh $php/root fpm"
    "files-own files.sh own"
    "files-unchanged files.sh unchanged $btrfs"
    "scenarios-rules scenarios.sh rules"
    "services-running services.sh running"
    "package-by-hand package.sh $deb $old by-hand"
    "package-update package.sh $deb $old update"
    "package-old package.sh $deb $old old"
    "services-config services.sh config"
    "services-default services.sh default"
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
    local vm=(vng --run "$kernel" --user root --cpus 2 --memory 1G
        --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf" -- "$guest")
    SECONDS=0
    # The time limit includes downloading a kernel. vng insists on a terminal,
    # which CI and editors do not provide: `script` creates one.
    timeout 900 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 |
        tr -d '\r' >"$logs/$name" || true
    # The exit status of vng is not that of the guest, so look for a marker.
    if grep -q '^ALL SCENARIOS PASSED' "$logs/$name"; then
        result=passed
        touch "$logs/$name.passed"
    fi
    echo "$name $result after $SECONDS s" >&2
}

# The first VM downloads the kernel, so that the others find it.
if [[ $kernel == v* ]] && ! compgen -G "$HOME/.cache/virtme-ng/$kernel/*/boot/vmlinuz*" >/dev/null; then
    SECONDS=0
    timeout 600 script -qec "vng --run $kernel -- true" /dev/null </dev/null >/dev/null 2>&1 || true
    echo "downloading $kernel took $SECONDS s" >&2
fi
# Since 7.0, the packages have the modules in usr/lib. virtme-ng 1.35, the version of
# Debian 13, only looks for them in lib.
if [[ $kernel == v* ]]; then
    for dir in "$HOME/.cache/virtme-ng/$kernel"/*/; do
        if [ -d "$dir/usr/lib/modules" ] && ! [ -e "$dir/lib" ]; then ln -s usr/lib "$dir/lib"; fi
    done
fi
if selected files && [ -n "$btrfs" ]; then tests/vm/fetch-btrfs.sh "$btrfs"; fi
if selected php && ! tests/vm/fetch-php.sh "$php"; then
    echo "cannot get PHP, set SKIP_PHP=1 to leave out its tests" >&2
fi
if selected package; then
    .github/package.sh
    mkdir -p target/vm
    sum=aa8914198dfa6a81e66a6f6daccabf836de96bf91100f377bc34d2907e3285aa
    if ! sha256sum --quiet -c <<<"$sum  $old" 2>/dev/null; then
        curl -fsSL -o "$old" https://github.com/claudflare/torju/releases/download/v0.1.0/torju_amd64.deb
        sha256sum --quiet -c <<<"$sum  $old"
    fi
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
exit $status
