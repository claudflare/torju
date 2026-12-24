#!/usr/bin/env bash
# Lints the eBPF crate, which needs the toolchain and target that
# linedr/build.rs uses. Needs the clippy component of that toolchain.
set -euo pipefail

cd "$(dirname "$0")/.."
toolchain=$(sed -n 's/^const EBPF_TOOLCHAIN: &str = "\(.*\)";$/\1/p' linedr/build.rs)
RUSTFLAGS='--cfg bpf_target_arch="x86_64"' cargo "+$toolchain" clippy --locked \
    --package linedr-ebpf --target bpfel-unknown-none -Z build-std=core -- -D warnings
