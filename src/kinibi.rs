// SPDX-License-Identifier: LGPL-2.1-or-later
//! A client session on a Trustonic Kinibi trusted application over
//! /dev/mobicore-user.
//!
//! Unlike QSEE, the kernel driver cannot load a trustlet itself: the binary is
//! handed to it per session (MC_IO_OPEN_TRUSTLET), and the registry of them is
//! served by stock's mcDriverDaemon, which has to be running.
//!
//! A session talks through two regions. The TCI is a small struct shared at
//! open time and carries the command and its result; anything larger is a
//! separately mapped buffer, referred to by the secure-world address MC_IO_MAP
//! hands back.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::ptr;

const DEVICE: &str = "/dev/mobicore-user";

const MAGIC: libc::c_ulong = b'M' as libc::c_ulong;
const DIR_WRITE: libc::c_ulong = 1 << 30;
const DIR_READ: libc::c_ulong = 2 << 30;

const fn ioc(dir: libc::c_ulong, nr: libc::c_ulong, size: usize) -> libc::c_ulong {
    dir | ((size as libc::c_ulong) << 16) | (MAGIC << 8) | nr
}

pub const MAP_INPUT_OUTPUT: u32 = 0b11;

#[repr(C)]
#[derive(Default)]
struct OpenTrustlet {
    sid: u32,
    tl: u64,
    tl_len: u32,
    tci: u64,
    tci_len: u32,
}

#[repr(C)]
#[derive(Default)]
struct Wait {
    sid: u32,
    timeout: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Buffer {
    va: u64,
    len: u32,
    sva: u64,
    flags: u32,
    tag: u64,
    handle: u64,
}

#[repr(C)]
#[derive(Default)]
struct Map {
    sid: u32,
    buf: Buffer,
}

fn ioctl<T>(fd: &impl AsRawFd, request: libc::c_ulong, arg: &mut T) -> io::Result<()> {
    if unsafe { libc::ioctl(fd.as_raw_fd(), request as libc::Ioctl, arg as *mut T) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Page-aligned memory to share with the secure world. A Vec would do for the
/// kernel's purposes, but the driver pins whole pages and a reallocation
/// behind its back would be fatal.
pub struct Shared {
    ptr: *mut u8,
    len: usize,
    sva: u32,
}

impl Shared {
    fn alloc(len: usize) -> io::Result<Shared> {
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Shared {
            ptr: ptr.cast(),
            len,
            sva: 0,
        })
    }

    /// The secure-world address, which is what a command puts in the TCI.
    pub fn sva(&self) -> u32 {
        self.sva
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn words(&mut self) -> &mut [u32] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr.cast(), self.len / 4) }
    }

    pub fn bytes(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

pub struct Tee {
    fd: File,
}

/// One trustlet session. The TCI layout is the application's, so it is kept as
/// bytes here and read by whoever knows the protocol.
pub struct Session {
    sid: u32,
    tci: Vec<u8>,
}

impl Tee {
    pub fn open() -> io::Result<Tee> {
        let fd = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(DEVICE)?;
        Ok(Tee { fd })
    }

    /// `tl` is the trustlet binary; `tci_len` the size of the shared control
    /// struct the application expects.
    pub fn open_trustlet(&self, tl: &[u8], tci_len: usize) -> io::Result<Session> {
        // Boxed so the address the driver pins cannot move afterwards.
        let mut tci = vec![0u8; tci_len];
        let mut arg = OpenTrustlet {
            tl: tl.as_ptr() as u64,
            tl_len: tl.len() as u32,
            tci: tci.as_mut_ptr() as u64,
            tci_len: tci_len as u32,
            sid: 0,
        };
        ioctl(
            &self.fd,
            ioc(DIR_WRITE | DIR_READ, 1, size_of::<OpenTrustlet>()),
            &mut arg,
        )?;
        Ok(Session { sid: arg.sid, tci })
    }

    pub fn map(&self, session: &Session, len: usize) -> io::Result<Shared> {
        let mut shared = Shared::alloc(len)?;
        let mut arg = Map {
            sid: session.sid,
            buf: Buffer {
                va: shared.ptr as u64,
                len: len as u32,
                flags: MAP_INPUT_OUTPUT,
                ..Default::default()
            },
        };
        ioctl(
            &self.fd,
            ioc(DIR_WRITE | DIR_READ, 5, size_of::<Map>()),
            &mut arg,
        )?;
        shared.sva = arg.buf.sva as u32;
        Ok(shared)
    }

    /// Kick the application and wait for it to answer.
    pub fn transact(&self, session: &Session, timeout_ms: i32) -> io::Result<()> {
        // NOTIFY is an _IO: the session id is the argument itself, not a
        // pointer to it. Passing a pointer gets ENXIO from the lookup.
        if unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                ioc(0, 3, 0) as libc::Ioctl,
                session.sid as libc::c_ulong,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let mut wait = Wait {
            sid: session.sid,
            timeout: timeout_ms,
        };
        ioctl(&self.fd, ioc(DIR_WRITE, 4, size_of::<Wait>()), &mut wait)
    }
}

impl Session {
    pub fn tci(&mut self) -> &mut [u8] {
        &mut self.tci
    }

    pub fn put_u32(&mut self, at: usize, v: u32) {
        self.tci[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn get_u32(&self, at: usize) -> u32 {
        u32::from_le_bytes(self.tci[at..at + 4].try_into().unwrap())
    }
}
