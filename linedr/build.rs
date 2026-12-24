use aya_build::{Package, Toolchain};

/// Nightly toolchain used for the eBPF object, which needs `-Z build-std`.
/// Pinned so that builds are reproducible. Keep in sync with the CI workflow
/// and the README.
const EBPF_TOOLCHAIN: &str = "nightly-2026-12-24";

fn main() -> anyhow::Result<()> {
    // aya-build only tracks the eBPF crate itself, not what it depends on.
    for path in ["../linedr-common", "../Cargo.toml", "../Cargo.lock"] {
        println!("cargo::rerun-if-changed={path}");
    }
    aya_build::build_ebpf(
        [Package {
            name: "linedr-ebpf",
            root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../linedr-ebpf"),
            ..Default::default()
        }],
        Toolchain::Custom(EBPF_TOOLCHAIN),
    )
}
