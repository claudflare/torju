# The agent and a service that it guards start with the system.
ln -s ../torju.service "$units/multi-user.target.wants/"
cat >"$new/etc/torju/config.toml" <<EOF
[service.early]
mode = "enforce"
allow = ["/bin/true"]
EOF
cat >"$units/early.service" <<EOF
[Unit]
DefaultDependencies=no
After=local-fs.target
[Service]
ExecStart=/usr/bin/python3 $tests/app.py /run/torju-test/early
EOF
ln -s ../early.service "$units/multi-user.target.wants/"
