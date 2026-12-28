//! Looks up whether the running kernel has a function.

use std::{
    fs::File,
    io::{BufRead as _, BufReader},
};

/// Whether the kernel has a function with this name. `None` if that is unknown.
pub fn exists(name: &str) -> Option<bool> {
    let name = format!(" {name}");
    let mut symbols = BufReader::new(File::open("/proc/kallsyms").ok()?);
    let mut line = Vec::new();
    let mut is_empty = true;
    while symbols.read_until(b'\n', &mut line).ok()? > 0 {
        if line.trim_ascii_end().ends_with(name.as_bytes()) {
            return Some(true);
        }
        line.clear();
        is_empty = false;
    }
    (!is_empty).then_some(false)
}
