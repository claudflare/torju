#!/usr/bin/env bash
# Installs what CI needs to build LinEDR. The versions come from ci.yml.
set -euo pipefail

rustup toolchain install stable --profile minimal --component clippy,rustfmt
rustup default stable
rustup toolchain install "$EBPF_TOOLCHAIN" --profile minimal --component rust-src,clippy

archive=bpf-linker-x86_64-unknown-linux-musl.tar.zst
cd "$(mktemp -d)"
curl -sSfLO "https://github.com/aya-rs/bpf-linker/releases/download/$BPF_LINKER_VERSION/$archive"
echo "$BPF_LINKER_SHA256  $archive" | sha256sum --check
tar -xf "$archive"
install -m 755 bpf-linker "$HOME/.cargo/bin/bpf-linker"
