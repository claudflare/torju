//! Runs another program and reads what it writes.
//!
//! The standard library would need functions of glibc 2.39 for this. With an older one, such
//! as on RHEL 9 and Ubuntu 22.04, each start of Torju would then print a message.

use std::{
    ffi::CString,
    io::{self, PipeReader, PipeWriter, Read as _},
    mem::MaybeUninit,
    os::fd::{AsFd as _, AsRawFd as _},
    path::Path,
    ptr, thread,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, bail, ensure};
use rustix::{
    event::{PollFd, PollFlags, poll},
    process::{Pid, Signal, WaitOptions, kill_process, waitpid},
};

/// What the program can read from its environment.
const ENVIRONMENT: &[&str] = &["LC_ALL=C.UTF-8"];

/// Runs the program with this name in one of the directories of `search_path`, and returns
/// what it writes to its standard output. Fails if it fails, or takes longer than `timeout`.
pub fn output(
    name: &str,
    arguments: &[&str],
    search_path: &str,
    timeout: Duration,
) -> Result<String> {
    let program = search_path
        .split(':')
        .map(|directory| format!("{directory}/{name}"))
        .find(|path| Path::new(path).is_file())
        .with_context(|| format!("{name} does not exist"))?;
    // The child does not inherit either of the two.
    let (mut output, input) = io::pipe()?;
    let child =
        spawn(&program, arguments, &input).with_context(|| format!("cannot start {name}"))?;
    drop(input);
    let start = Instant::now();
    let answer = read(&mut output, timeout);
    // After its output, it only has to end.
    let mut kills = answer.is_err();
    let status = loop {
        if kills {
            // It has ended already if this fails.
            let _ = kill_process(child, Signal::KILL);
        }
        let options = if kills {
            WaitOptions::empty()
        } else {
            WaitOptions::NOHANG
        };
        match waitpid(Some(child), options) {
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
            Ok(Some((_, status))) => break status,
            Ok(None) => {
                kills = start.elapsed() >= timeout;
                thread::sleep(Duration::from_millis(1));
            }
        }
    };
    let answer = answer?;
    if let Some(signal) = status.terminating_signal() {
        bail!("{name} was ended by signal {signal}");
    }
    let status = status.exit_status().unwrap_or_default();
    ensure!(status == 0, "{name} failed with status {status}");
    Ok(answer)
}

/// Starts a program that writes to `output`.
fn spawn(program: &str, arguments: &[&str], output: &PipeWriter) -> Result<Pid> {
    let to_strings = |values: &[&str]| -> Result<Vec<CString>> {
        let strings = values.iter().map(|&value| CString::new(value));
        Ok(strings.collect::<Result<_, _>>()?)
    };
    let path = CString::new(program)?;
    let arguments = to_strings(&[&[program], arguments].concat())?;
    let environment = to_strings(ENVIRONMENT)?;
    let pointers = |strings: &[CString]| -> Vec<*mut libc::c_char> {
        let pointers = strings.iter().map(|string| string.as_ptr().cast_mut());
        pointers.chain([ptr::null_mut()]).collect()
    };
    let check = |result: libc::c_int| match result {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    };
    let mut actions = MaybeUninit::uninit();
    let mut attributes = MaybeUninit::uninit();
    let mut signals = MaybeUninit::uninit();
    let mut pid = 0;
    // SAFETY: each object is initialised before it is used, and destroyed once. All strings
    // and arrays live until the child has started, and the arrays end with a null pointer.
    let result = unsafe {
        check(libc::posix_spawn_file_actions_init(actions.as_mut_ptr()))?;
        let actions = actions.assume_init_mut();
        if let Err(error) = check(libc::posix_spawnattr_init(attributes.as_mut_ptr())) {
            libc::posix_spawn_file_actions_destroy(actions);
            return Err(error.into());
        }
        let attributes = attributes.assume_init_mut();
        let null = c"/dev/null".as_ptr();
        let flags = libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK;
        let result = check(libc::posix_spawn_file_actions_addopen(
            actions,
            0,
            null,
            libc::O_RDONLY,
            0,
        ))
        .and_then(|()| {
            check(libc::posix_spawn_file_actions_adddup2(
                actions,
                output.as_raw_fd(),
                1,
            ))
        })
        .and_then(|()| {
            check(libc::posix_spawn_file_actions_addopen(
                actions,
                2,
                null,
                libc::O_WRONLY,
                0,
            ))
        })
        // Rust programs ignore this signal, and the child would inherit that.
        .and_then(|()| {
            libc::sigemptyset(signals.as_mut_ptr());
            check(libc::posix_spawnattr_setsigmask(
                attributes,
                signals.as_ptr(),
            ))?;
            libc::sigaddset(signals.as_mut_ptr(), libc::SIGPIPE);
            check(libc::posix_spawnattr_setsigdefault(
                attributes,
                signals.as_ptr(),
            ))
        })
        .and_then(|()| {
            check(libc::posix_spawnattr_setflags(
                attributes,
                flags as libc::c_short,
            ))
        })
        .and_then(|()| {
            check(libc::posix_spawn(
                &mut pid,
                path.as_ptr(),
                actions,
                attributes,
                pointers(&arguments).as_ptr(),
                pointers(&environment).as_ptr(),
            ))
        });
        libc::posix_spawnattr_destroy(attributes);
        libc::posix_spawn_file_actions_destroy(actions);
        result
    };
    result?;
    Pid::from_raw(pid).context("the child process has no number")
}

/// Reads everything that a program writes, unless that takes too long.
fn read(output: &mut PipeReader, timeout: Duration) -> Result<String> {
    let start = Instant::now();
    let mut answer = Vec::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            bail!("no answer after {} seconds", timeout.as_secs());
        }
        let mut fds = [PollFd::from_borrowed_fd(output.as_fd(), PollFlags::IN)];
        match poll(&mut fds, remaining.try_into().ok().as_ref()) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => {}
            Err(error) => return Err(error.into()),
        }
        match output.read(&mut buffer)? {
            0 => return Ok(String::from_utf8_lossy(&answer).into_owned()),
            len => answer.extend_from_slice(&buffer[..len]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "/nonexistent:/usr/bin:/bin";
    const TIMEOUT: Duration = Duration::from_secs(10);

    fn shell(script: &str, timeout: Duration) -> Result<String> {
        output("sh", &["-c", script], PATH, timeout)
    }

    #[test]
    fn the_output_is_returned() {
        assert_eq!(shell("echo a b; echo c >&2", TIMEOUT).unwrap(), "a b\n");
        // More than fits in a pipe.
        let long = shell(
            "i=0; while [ $i -lt 20000 ]; do echo 1234567890; i=$((i + 1)); done",
            TIMEOUT,
        );
        assert_eq!(long.unwrap().len(), 220_000);
        assert_eq!(
            shell("echo $LC_ALL$HOME; cat", TIMEOUT).unwrap(),
            "C.UTF-8\n"
        );
    }

    #[test]
    fn failures_are_reported() {
        assert!(shell("echo x; exit 3", TIMEOUT).is_err());
        assert!(shell("kill -9 $$", TIMEOUT).is_err());
        assert!(output("no-such-program", &[], PATH, TIMEOUT).is_err());
        let start = Instant::now();
        let error = shell("exec sleep 60", Duration::from_millis(100)).unwrap_err();
        assert!(error.to_string().contains("no answer"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(10));
        // It has closed its output, but does not end.
        let start = Instant::now();
        assert!(shell("exec sleep 60 >&-", Duration::from_millis(100)).is_err());
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
