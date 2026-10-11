// SPDX-License-Identifier: LGPL-2.1-or-later
//! The sensor's misc device, from drivers/misc/focaltech-fp.c. Power and reset
//! sequencing happen at probe; what is left is the interrupt.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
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
        if unsafe { libc::ioctl(self.file.as_raw_fd(), request) } < 0 {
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

    fn poll(&self, timeout_ms: i32) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: self.file.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            match unsafe { libc::poll(&mut pfd, 1, timeout_ms) } {
                n if n >= 0 => return Ok(n > 0),
                _ => {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::Interrupted {
                        return Err(err);
                    }
                }
            }
        }
    }

    /// The event is a sequence number; reading it is what consumes it.
    fn consume(&self) -> io::Result<()> {
        let mut sequence = [0u8; 4];
        (&self.file).read_exact(&mut sequence)
    }

    /// Drop any queued event so a wait cannot return a stale one.
    pub fn drain(&self) {
        while matches!(self.poll(0), Ok(true)) && self.consume().is_ok() {}
    }

    /// True on a finger, false on timeout. A negative timeout waits forever.
    pub fn wait(&self, timeout_ms: i32) -> io::Result<bool> {
        if !self.poll(timeout_ms)? {
            return Ok(false);
        }
        self.consume()?;
        Ok(true)
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        let _ = self.ioctl(FF_IOC_DISABLE_IRQ);
    }
}
