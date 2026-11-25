// SPDX-License-Identifier: LGPL-2.1-or-later
//! The sensor's misc device, from drivers/misc/focaltech-fp.c. Power and reset
//! sequencing happen at probe; what is left is the interrupt.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const FF_IOC_RESET_DEVICE: libc::c_ulong = 0x6602;
const FF_IOC_ENABLE_IRQ: libc::c_ulong = 0x6605;
const FF_IOC_DISABLE_IRQ: libc::c_ulong = 0x6606;

pub struct Sensor {
    file: File,
}

impl Sensor {
    pub fn open(path: &Path) -> io::Result<Sensor> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)?;
        Ok(Sensor { file })
    }

    fn ioctl(&self, request: libc::c_ulong) -> io::Result<()> {
        if unsafe { libc::ioctl(self.file.as_raw_fd(), request as libc::Ioctl) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// The kernel requests the IRQ with IRQF_NO_AUTOEN, so it stays masked
    /// until this runs, and a masked line looks exactly like no finger.
    /// Arming also clears the edge latched at power-on.
    pub fn arm(&self) -> io::Result<()> {
        self.ioctl(FF_IOC_ENABLE_IRQ)
    }

    pub fn reset(&self) -> io::Result<()> {
        self.ioctl(FF_IOC_RESET_DEVICE)
    }

    /// The event is a sequence number; reading it is what consumes it.
    fn consume(&self) -> io::Result<()> {
        let mut sequence = [0u8; 4];
        (&self.file).read_exact(&mut sequence)
    }

    /// Drop any queued event so a wait cannot return a stale one.
    pub fn drain(&self) {
        while matches!(poll(&mut [pollfd(self.file.as_raw_fd())], 0), Ok(n) if n > 0)
            && self.consume().is_ok()
        {}
    }

    /// A negative timeout waits forever.
    pub fn wait(&self, timeout_ms: i32, cancel: &Cancel) -> io::Result<Wait> {
        let mut fds = [pollfd(cancel.0.as_raw_fd()), pollfd(self.file.as_raw_fd())];
        if poll(&mut fds, timeout_ms)? == 0 {
            return Ok(Wait::Timeout);
        }
        if fds[0].revents != 0 {
            return Ok(Wait::Cancelled);
        }
        self.consume()?;
        Ok(Wait::Finger)
    }
}

pub enum Wait {
    Finger,
    Timeout,
    Cancelled,
}

fn pollfd(fd: i32) -> libc::pollfd {
    libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }
}

fn poll(fds: &mut [libc::pollfd], timeout_ms: i32) -> io::Result<i32> {
    loop {
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, timeout_ms) };
        if n >= 0 {
            return Ok(n);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Wakes a blocked [`Sensor::wait`] from another thread. Stays set until
/// cleared, so a trigger that lands between touches is not lost.
pub struct Cancel(OwnedFd);

impl Cancel {
    pub fn new() -> io::Result<Cancel> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Cancel(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn trigger(&self) {
        let one = 1u64.to_ne_bytes();
        unsafe { libc::write(self.0.as_raw_fd(), one.as_ptr().cast(), 8) };
    }

    /// Whether a cancel is pending; a zero timeout makes it a peek.
    pub fn wait(&self, timeout_ms: i32) -> bool {
        matches!(poll(&mut [pollfd(self.0.as_raw_fd())], timeout_ms), Ok(n) if n > 0)
    }

    pub fn clear(&self) {
        let mut value = [0u8; 8];
        unsafe { libc::read(self.0.as_raw_fd(), value.as_mut_ptr().cast(), 8) };
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        let _ = self.ioctl(FF_IOC_DISABLE_IRQ);
    }
}
