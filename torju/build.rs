use aya_build::{Package, Toolchain};

/// Nightly toolchain used for the eBPF object, which needs `-Z build-std`.
/// Pinned so that builds are reproducible. Keep in sync with the CI workflows
/// and the README.
const EBPF_TOOLCHAIN: &str = "nightly-2026-12-24";

fn main() -> anyhow::Result<()> {
    // aya-build only tracks the eBPF crate itself, not what it depends on.
    for path in ["../torju-common", "../Cargo.toml", "../Cargo.lock"] {
        println!("cargo::rerun-if-changed={path}");
    }
    // Not `env!`: cargo keeps this program if the repository is moved, and would then build
    // everything again each time, because the old directory is missing.
    let root = std::env::var("CARGO_MANIFEST_DIR")? + "/../torju-ebpf";
    aya_build::build_ebpf(
        [Package {
            name: "torju-ebpf",
            root_dir: &root,
            ..Default::default()
        }],
        Toolchain::Custom(EBPF_TOOLCHAIN),
    )
}
