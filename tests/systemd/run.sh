#!/usr/bin/env bash
# Boots systems with their own systemd as PID 1 in disposable VMs and runs the scenarios that
# need one. The host is never modified and never runs the agent.
#
# Usage: tests/systemd/run.sh [VERSION | PART]...      (all versions and parts, or only these)
#        KERNEL=v6.1 tests/systemd/run.sh   (see tests/vm/fetch-kernel.sh, or a path)
#        JOBS=2 tests/systemd/run.sh        (how many VMs run at the same time)
set -euo pipefail

cd "$(dirname "$0")/../.."
all_versions=(249 252 255 257)
all_parts=(updates containers nspawn namespaces starting launching apps php apache abuse imitation slowness chains asking boot cgroups)
versions=()
parts=()
for argument in "$@"; do
    if [[ " ${all_versions[*]} " == *" $argument "* ]]; then versions+=("$argument")
    elif [[ " ${all_parts[*]} " == *" $argument "* ]]; then parts+=("$argument")
    else echo "there is no version or part $argument" >&2; exit 1; fi
done
[ ${#versions[@]} != 0 ] || versions=("${all_versions[@]}")
[ ${#parts[@]} != 0 ] || parts=("${all_parts[@]}")
for program in qemu-system-x86_64 busybox cpio /usr/sbin/modprobe; do
    command -v $program >/dev/null || { echo "$program is required" >&2; exit 1; }
done

kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
if [[ $kernel == v* ]]; then kernel=$(tests/vm/fetch-kernel.sh "$kernel"); fi
release=${kernel##*/vmlinuz-}
modules=${kernel%/boot/*}
[ -d "$modules/lib/modules/$release" ] || modules=$modules/usr

cargo build --release
torju=${CARGO_TARGET_DIR:-$PWD/target}/release/torju

directory=$PWD/target/systemd
mkdir -p "$directory"
work=$(mktemp -d "$directory/run.XXXXXX")
cleanup() {
    # The VMs of an interrupted run would go on without this.
    for job in $(jobs -p); do pkill -P "$job" || true; done
    rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

declare -A images builds
for version in "${versions[@]}"; do
    tests/systemd/build.sh "$version" >"$work/$version.image" 2>"$directory/$version.log" &
    builds[$version]=$!
done
for version in "${versions[@]}"; do
    wait "${builds[$version]}" ||
        { tail -20 "$directory/$version.log" >&2; echo "no system for $version" >&2; exit 1; }
    images[$version]=$(<"$work/$version.image")
done

# What comes before systemd: drivers that this kernel does not have built in, and the files of
# the tests. The system itself is never changed: QEMU throws away what the VM writes.
mkdir -p "$work"/root/{bin,proc,sys,dev,new,modules,files}
cp "$(command -v busybox)" "$work/root/bin/busybox"
cp tests/systemd/init "$work/root/init"
for module in virtio_pci virtio_blk ext4 overlay autofs4 fuse; do
    # What is built in has no line here.
    /usr/sbin/modprobe -d "$modules" -S "$release" --show-depends $module 2>/dev/null || true
done | awk '/^insmod/ && !seen[$2]++ { print $2 }' >"$work/modules"
while read -r file; do
    name=$(basename "$file" | sed 's/\.\(xz\|zst\)$//')
    case $file in
    *.xz) xz -dc "$file" ;;
    *.zst) zstd -dcq "$file" ;;
    *) cat "$file" ;;
    esac >"$work/root/modules/$name"
    echo "$name"
done <"$work/modules" >"$work/root/modules/order"

files=$work/root/files
mkdir -p "$files"/usr/local/sbin "$files"/etc/systemd/system "$files"/opt/torju-test
install -m 755 "$torju" "$files/usr/local/sbin/torju"
install -m 644 dist/torju.service "$files/etc/systemd/system/"
cp tests/systemd/guest/* tests/vm/{checks.sh,fastcgi.py} "$files/opt/torju-test/"
cc -shared -fPIC -O1 -pthread -o "$files/opt/torju-test/renew.so" tests/systemd/guest/renew.c
# Torju does not trust what others can change, and the VM gets these directories too.
find "$files" -type d -exec chmod 755 {} +
chmod -R go-w "$files"
(cd "$work/root" && find . | cpio -o -H newc -R 0:0 --quiet) >"$work/initramfs"

lsm=landlock,lockdown,yama,integrity,apparmor,bpf
# The kernel of AlmaLinux does not know this one, and would then ignore the list.
[[ $release != *.el9* ]] || lsm=${lsm/apparmor,/}
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    accelerate=(-enable-kvm -cpu host)
else
    echo "WARNING: /dev/kvm cannot be used, so this takes many times longer" >&2
    accelerate=(-cpu max)
fi
# Each VM takes up to 1200 MB.
jobs=$(nproc)
by_memory=$(($(awk '/^MemAvailable/ { print $2 }' /proc/meminfo) / 1300000))
[ "$jobs" -le $by_memory ] || jobs=$by_memory
[ "$jobs" -ge 1 ] || jobs=1
jobs=${JOBS:-$jobs}

# Usage: run_vm VERSION PART
run_vm() {
    local name=$1-$2 result=FAILED more=
    # The old version of control groups, without the new one next to it.
    [ $2 != cgroups ] || more="systemd.unified_cgroup_hierarchy=0 systemd.legacy_systemd_cgroup_controller=1"
    SECONDS=0
    TMPDIR=$directory timeout -k 5 400 qemu-system-x86_64 "${accelerate[@]}" -smp 2 -m 1200 \
        -nodefaults -no-reboot -display none -kernel "$kernel" -initrd "$work/initramfs" \
        -append "console=ttyS0 lsm=$lsm systemd.show_status=0 loglevel=4 panic=-1 $more torju.part=$2" \
        -drive "file=${images[$1]},format=raw,if=virtio,snapshot=on" \
        -serial "file:$work/$name.console" -serial "file:$work/$name.out" </dev/null >&2 || true
    if grep -q '^ALL SCENARIOS PASSED' "$work/$name.out"; then
        result=passed
        touch "$work/$name.passed"
    fi
    echo "$name $result after $SECONDS s" >&2
}

tests=()
for part in "${parts[@]}"; do
    for version in "${versions[@]}"; do
        # Units have PID namespaces of their own since systemd 257.
        if [ "$part" = namespaces ] && [ "$version" -lt 257 ]; then
            echo "skip $part with systemd $version: it does not have PrivatePIDs="
        elif [ "$part" = cgroups ] && [ "$version" -ge 257 ]; then
            echo "skip $part with systemd $version: it refuses to use the old control groups"
        else
            tests+=("$version $part")
        fi
    done
done
echo "${#tests[@]} VMs with $release, $jobs at the same time" >&2
running=0
for test in "${tests[@]}"; do
    if [ $running -ge "$jobs" ]; then
        wait -n
        running=$((running - 1))
    fi
    read -r version part <<<"$test"
    run_vm "$version" "$part" &
    running=$((running + 1))
done
wait

status=0
for test in "${tests[@]}"; do
    name=${test/ /-}
    echo "=== $name"
    tr -d '\r' <"$work/$name.out" || true
    [ ! -e "$work/$name.passed" ] || continue
    echo "=== $name FAILED, the last lines of the console:"
    tail -15 "$work/$name.console" | tr -d '\r' || true
    status=1
done
# What was left out must not go unnoticed.
skipped=$(cat "$work"/*.out | tr -d '\r' | grep '^skip' | sort -u || true)
[ -z "$skipped" ] || printf '=== not tested\n%s\n' "$skipped"
exit $status
