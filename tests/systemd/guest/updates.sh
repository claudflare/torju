# Package managers replace a program while a service starts it all the time.
source /opt/torju-test/lib.sh

seconds=20
mkdir -p $work/packages
for number in 1 2; do
    root=$work/packages/deb$number
    mkdir -p $root/usr/bin $root/DEBIAN
    # Not the same file in both, or the package manager could leave it.
    { cat "$(readlink -f /bin/true)"; echo $number; } >$root/usr/bin/deb-tool
    chmod 755 $root/usr/bin/deb-tool
    printf 'Package: tool\nVersion: %s\nArchitecture: all\nMaintainer: x\nDescription: x\n' $number >$root/DEBIAN/control
    dpkg-deb -b $root $work/packages/$number.deb >/dev/null
    cp $root/usr/bin/deb-tool $work/packages/rpm-tool
    cat >$work/packages/tool.spec <<EOF
Name: tool
Version: $number
Release: 1
Summary: x
License: x
BuildArch: noarch
%define _binaries_in_noarch_packages_terminate_build 0
%define _build_id_links none
%define __os_install_post %{nil}
%description
%install
mkdir -p %{buildroot}/usr/bin
cp $work/packages/rpm-tool %{buildroot}/usr/bin/
%files
%attr(755, root, root) /usr/bin/rpm-tool
EOF
    rpmbuild -bb --define "_topdir $work/rpm" --define "_rpmdir $work/packages" --define "_rpmfilename $number.rpm" \
        $work/packages/tool.spec >$work/rpmbuild 2>&1 || { fail "the RPM package can be built"; tail -5 $work/rpmbuild; }
done
rpm() { command rpm --dbpath $work/rpmdb --nodeps "$@"; }
allowed "installation with dpkg" dpkg -i $work/packages/1.deb
allowed "installation with rpm" rpm -i $work/packages/1.rpm

cat >/opt/starter.py <<'EOF'
"""Starts two programs all the time, and counts how often that works and fails."""
import collections, os, subprocess, sys
directory = sys.argv[1]
counts = collections.Counter()
open(f"{directory}/ready", "w").close()
while not os.path.exists(f"{directory}/stop"):
    for name in ("deb", "rpm"):
        try:
            subprocess.run([f"/usr/bin/{name}-tool"], check=True)
            counts[name, "started"] += 1
        except OSError as error:
            counts[name, error.strerror] += 1
with open(f"{directory}/counts", "w") as file:
    for (name, result), count in counts.items():
        print(name, count, result, file=file)
EOF
mkdir $work/starter
service starter <<EOF
[Service]
ExecStart=/usr/bin/python3 /opt/starter.py $work/starter
EOF
systemctl daemon-reload
section starter enforce /usr/bin/deb-tool /usr/bin/rpm-tool >$config
start
allowed "start" ready starter start
# Replaces the program with the other version, again and again.
replace() {
    local count=0
    SECONDS=0
    while [ $SECONDS -lt $seconds ]; do "$@" $work/packages/$((2 - count % 2)).$kind >/dev/null 2>&1 || { echo failed; return; }; count=$((count + 1)); done
    echo $count
}
kind=deb replace dpkg -i >$work/deb.count &
kind=rpm replace rpm -U --oldpackage --replacepkgs >$work/rpm.count &
wait
touch $work/starter/stop
for _ in $(seq 50); do [ -e $work/starter/counts ] && break; sleep 0.1; done
sed 's/^/      /' $work/starter/counts
for kind in deb rpm; do
    count=$(<$work/$kind.count)
    echo "      $kind: replaced $count times"
    allowed "$kind: it was replaced many times" [ "$count" -ge 20 ]
    allowed "$kind: it was started many times" [ "$(awk '$1 == "'$kind'" && $3 == "started" { print $2 }' $work/starter/counts)" -ge 200 ]
    denied "$kind: a start failed" grep "^$kind .*Permission denied" $work/starter/counts
done
allowed "no other start failed" [ "$(wc -l <$work/starter/counts)" = 2 ]
nothing_blocked "nothing was blocked" starter

finish
