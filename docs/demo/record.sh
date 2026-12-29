#!/usr/bin/env bash
# Records demo.gif: runs the demo in a disposable VM, then adds typing and pauses.
# The commands and their output are real, and only the timing is not.
#
# Usage: AGG=PATH docs/demo/record.sh   (https://github.com/asciinema/agg)
set -euo pipefail

cd "$(dirname "$0")/../.."
cargo build --release
torju=${CARGO_TARGET_DIR:-$PWD/target}/release/torju
php=$PWD/target/vm/php
tests/vm/fetch-php.sh "$php"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

vm=(vng --run "/boot/vmlinuz-$(uname -r)" --user root --cpus 4 --memory 1G
    --append "lsm=landlock,lockdown,yama,integrity,apparmor,bpf"
    -- "bash $PWD/docs/demo/guest.sh $torju $php/root")
timeout 300 script -qec "$(printf '%q ' "${vm[@]}")" /dev/null </dev/null 2>&1 |
    tr -d '\r' >"$out/transcript"
grep -q '^@end' "$out/transcript" || { cat "$out/transcript"; exit 1; }

python3 - "$out/transcript" "$out/demo.cast" <<'EOF'
import json
import sys

PROMPTS = {"attacker": "\x1b[1;31mattacker$\x1b[0m ", "admin": "\x1b[1;32madmin#\x1b[0m "}
events, now = [], 0.5


def show(text, pause):
    global now
    events.append([round(now, 3), "o", text])
    now += pause


lines = open(sys.argv[1]).read().split("\n")
for line in lines[lines.index("@begin") + 1 : lines.index("@end")]:
    kind, _, text = line[1:].partition(" ") if line.startswith("@") else ("", "", line)
    if kind == "say":
        show(("\r\n" if events else "") + f"\x1b[1;36m# {text}\x1b[0m\r\n", 1.6)
    elif kind in PROMPTS:
        show(PROMPTS[kind], 0.4)
        for character in text:
            show(character, 0.014)
        show("\r\n", 0.5)
    else:
        colour = "\x1b[33m" if "Permission denied" in line or line.startswith(("block", "alert")) else ""
        show(f"{colour}{line}\x1b[0m\r\n", 0.5)
show("", 4)
show("", 0)
with open(sys.argv[2], "w") as file:
    for item in [{"version": 2, "width": 114, "height": 27}, *events]:
        print(json.dumps(item), file=file)
EOF
"${AGG:-agg}" --quiet --font-family "DejaVu Sans Mono" --font-size 15 --idle-time-limit 5 \
    --last-frame-duration 5 "$out/demo.cast" docs/demo/demo.gif
cp "$out/transcript" target/demo-transcript
