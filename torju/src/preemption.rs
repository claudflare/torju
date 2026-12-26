//! Recognises kernels that can skip the checks.
//!
//! Before version 6.2, the kernel does not run an LSM program while the same program
//! is active on the same processor, and allows the operation instead. This can happen
//! if a task is interrupted in the middle of a check, so only on a kernel that is
//! fully preemptible. Version 6.1.54 and some distributions also have the fix.

use std::{
    fs::{self, File},
    io::{BufRead as _, BufReader},
};

/// A function that was added with the fix.
const FIXED_BY: &[u8] = b" __bpf_prog_enter_recur";

/// Whether checks can be skipped on this kernel. `false` if that is unknown.
pub fn can_skip_checks() -> bool {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let release = read("/proc/sys/kernel/osrelease");
    let kernel = Kernel {
        version: &read("/proc/version"),
        mode: &(read("/sys/kernel/debug/sched/preempt") + &read("/sys/kernel/debug/sched_preempt")),
        command_line: &read("/proc/cmdline"),
        config: &read(&format!("/boot/config-{}", release.trim())),
    };
    kernel.is_fully_preemptible() && has_fix() == Some(false)
}

fn has_fix() -> Option<bool> {
    let mut symbols = BufReader::new(File::open("/proc/kallsyms").ok()?);
    let mut line = Vec::new();
    let mut is_empty = true;
    while symbols.read_until(b'\n', &mut line).ok()? > 0 {
        if line.trim_ascii_end().ends_with(FIXED_BY) {
            return Some(true);
        }
        line.clear();
        is_empty = false;
    }
    (!is_empty).then_some(false)
}

/// Contents of files that tell how the kernel was built and started. Those that do
/// not exist are empty.
struct Kernel<'a> {
    version: &'a str,
    /// For example `none voluntary (full)`.
    mode: &'a str,
    command_line: &'a str,
    config: &'a str,
}

impl Kernel<'_> {
    fn is_fully_preemptible(&self) -> bool {
        let has_word = |word| self.version.split_whitespace().any(|other| other == word);
        if has_word("PREEMPT") || has_word("PREEMPT_RT") {
            return true;
        }
        if !has_word("PREEMPT_DYNAMIC") {
            return false;
        }
        // The mode is selected when the kernel starts, or later through this file.
        if let Some((_, mode)) = self.mode.split_once('(') {
            return mode.starts_with("full");
        }
        let mut parameters = self.command_line.split_whitespace().rev();
        match parameters.find_map(|parameter| parameter.strip_prefix("preempt=")) {
            Some(mode) => mode == "full",
            None => self.config.lines().any(|line| line == "CONFIG_PREEMPT=y"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preemption_is_recognised() {
        let dynamic = "Linux version 6.1.0 (gcc) #1 SMP PREEMPT_DYNAMIC Thu";
        for (version, mode, command_line, config, expected) in [
            ("Linux version 5.15.0 #1 SMP Thu", "", "", "", false),
            ("Linux version 5.15.0 #1 SMP PREEMPT Thu", "", "", "", true),
            (
                "Linux version 6.1.0 #1 SMP PREEMPT_RT Thu",
                "",
                "",
                "",
                true,
            ),
            (dynamic, "none (voluntary) full", "preempt=full", "", false),
            (dynamic, "none voluntary (full)", "", "", true),
            (dynamic, "", "quiet preempt=full", "", true),
            (dynamic, "", "preempt=none", "CONFIG_PREEMPT=y", false),
            (dynamic, "", "quiet", "CONFIG_SMP=y\nCONFIG_PREEMPT=y", true),
            (dynamic, "", "quiet", "CONFIG_PREEMPT_VOLUNTARY=y", false),
            ("", "", "", "", false),
        ] {
            let kernel = Kernel {
                version,
                mode,
                command_line,
                config,
            };
            let text = format!("{version} | {mode} | {command_line} | {config}");
            assert_eq!(kernel.is_fully_preemptible(), expected, "{text}");
        }
    }
}
