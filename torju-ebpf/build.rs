//! The kernel side counts with an atomic operation on 32 bits, which needs this feature of
//! the BPF virtual machine. All supported kernels have it.

fn main() {
    println!("cargo::rustc-link-arg-bins=--cpu-features=+alu32");
}
