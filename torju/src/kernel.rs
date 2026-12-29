//! The eBPF programs in the kernel, and the question which inode a file has there.

use std::{
    io,
    os::fd::AsRawFd,
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use aya::{
    Ebpf,
    maps::Array,
    programs::{Lsm, lsm::LsmLinkId},
};
use torju_common::InodeAddress;

const IDENTIFY_HOOK: &str = "file_fcntl";

/// Attaching and detaching a program takes about 0.1 s, and changes often come together.
const IDLE: Duration = Duration::from_secs(1);

pub struct Kernel {
    pub ebpf: Ebpf,
    /// The program for [`Self::inode`], and when it was used the last time.
    identifier: Option<(LsmLinkId, Instant)>,
    /// The value given to the `IDENTIFY_COOKIE` global.
    cookie: u64,
}

impl Kernel {
    pub fn new(ebpf: Ebpf, cookie: u64) -> Self {
        Self {
            ebpf,
            identifier: None,
            cookie,
        }
    }

    /// Finds the kernel address of an inode, with the help of the `file_fcntl` program,
    /// which stays attached for a moment. It also notes which thread is the agent.
    pub fn inode(&mut self, file: &impl AsRawFd) -> Result<InodeAddress> {
        let link = match self.identifier.take() {
            Some((link, _)) => link,
            None => self
                .program()?
                .attach()
                .context("cannot attach the program that identifies inodes")?,
        };
        self.identifier = Some((link, Instant::now()));
        let map = self
            .ebpf
            .map_mut("IDENTIFIED_INODE")
            .context("no IDENTIFIED_INODE map")?;
        let mut identified: Array<_, InodeAddress> = Array::try_from(map)?;
        identified.set(0, &0, 0)?;
        // SAFETY: F_GETFD ignores its argument, which only the program reads.
        let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD, self.cookie) };
        if result < 0 {
            return Err(io::Error::last_os_error()).context("cannot identify an inode");
        }
        let inode = identified.get(&0, 0)?;
        ensure!(inode != 0, "the kernel did not identify an inode");
        Ok(inode)
    }

    /// Detaches that program if it was not needed for a while. Returns whether it is still
    /// attached.
    pub fn detach_if_idle(&mut self) -> bool {
        match self.identifier.take() {
            Some((link, used)) if used.elapsed() >= IDLE => {
                // Without this, each call of fcntl(2) takes a few nanoseconds longer.
                if let Ok(program) = self.program() {
                    let _ = program.detach(link);
                }
            }
            other => self.identifier = other,
        }
        self.identifier.is_some()
    }

    fn program(&mut self) -> Result<&mut Lsm> {
        Ok(self
            .ebpf
            .program_mut(IDENTIFY_HOOK)
            .context("no file_fcntl program")?
            .try_into()?)
    }
}
