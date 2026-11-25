// SPDX-License-Identifier: LGPL-2.1-or-later
//! A client session on a QSEECOM trusted application over /dev/teeN.

use crate::proto;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::ptr;

// Out-of-tree QSEECOM driver; not in mainline linux/tee.h.
const TEE_IMPL_ID_QSEECOM: u32 = 5;

const TEE_IOC_VERSION: libc::c_ulong = 0x800c_a400;
const TEE_IOC_SHM_ALLOC: libc::c_ulong = 0xc010_a401;
const TEE_IOC_OPEN_SESSION: libc::c_ulong = 0x8010_a402;
const TEE_IOC_INVOKE: libc::c_ulong = 0x8010_a403;
const TEE_IOC_CLOSE_SESSION: libc::c_ulong = 0x8004_a405;

const ATTR_MEMREF_INPUT: u64 = 5;
const ATTR_MEMREF_OUTPUT: u64 = 6;
const ATTR_MEMREF_INOUT: u64 = 7;

/// What the application is told it may work in, not the message length. It
/// rejects a payload longer than this minus the header.
const REQUEST_CAPACITY: usize = 4096;
/// The application's log. Generous, because when a command never returns what
/// it wrote before dying is the only view into what happened.
const RESPONSE_CAPACITY: usize = 0x40000;

#[repr(C)]
#[derive(Default)]
struct VersionData {
    impl_id: u32,
    impl_caps: u32,
    gen_caps: u32,
}

#[repr(C)]
#[derive(Default)]
struct ShmAllocData {
    size: u64,
    flags: u32,
    id: i32,
}

#[repr(C)]
struct BufData {
    buf_ptr: u64,
    buf_len: u64,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Param {
    attr: u64,
    a: u64,
    b: u64,
    c: u64,
}

#[repr(C)]
#[derive(Default)]
struct OpenSessionArg {
    uuid: [u8; 16],
    clnt_uuid: [u8; 16],
    clnt_login: u32,
    cancel_id: u32,
    session: u32,
    ret: u32,
    ret_origin: u32,
    num_params: u32,
    params: [Param; 1],
}

#[repr(C)]
#[derive(Default)]
struct InvokeArg {
    func: u32,
    session: u32,
    cancel_id: u32,
    ret: u32,
    ret_origin: u32,
    num_params: u32,
    params: [Param; 2],
}

fn ioctl<T>(fd: &impl AsRawFd, request: libc::c_ulong, arg: &mut T) -> io::Result<libc::c_int> {
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), request as libc::Ioctl, arg as *mut T) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

struct Shm {
    id: i32,
    va: *mut u8,
    size: usize,
}

impl Shm {
    fn alloc(tee: &File, size: usize) -> io::Result<Shm> {
        let mut data = ShmAllocData {
            size: size as u64,
            ..Default::default()
        };
        let shm_fd = unsafe { OwnedFd::from_raw_fd(ioctl(tee, TEE_IOC_SHM_ALLOC, &mut data)?) };
        let size = data.size as usize;
        let va = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                shm_fd.as_raw_fd(),
                0,
            )
        };
        if va == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let shm = Shm {
            id: data.id,
            va: va.cast(),
            size,
        };
        shm.bytes().fill(0);
        Ok(shm)
    }

    #[allow(clippy::mut_from_ref)]
    fn bytes(&self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.va, self.size) }
    }
}

impl Drop for Shm {
    fn drop(&mut self) {
        unsafe { libc::munmap(self.va.cast(), self.size) };
    }
}

pub struct Tee {
    request: Shm,
    response: Shm,
    session: u32,
    file: File,
}

fn open_client() -> io::Result<File> {
    // Which /dev/teeN is QSEECOM depends on what bound first, so ask.
    for i in 0..8 {
        let Ok(file) = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(format!("/dev/tee{i}"))
        else {
            continue;
        };
        let mut version = VersionData::default();
        if ioctl(&file, TEE_IOC_VERSION, &mut version).is_ok()
            && version.impl_id == TEE_IMPL_ID_QSEECOM
        {
            return Ok(file);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no QSEECOM TEE device",
    ))
}

impl Tee {
    /// The application must already be loaded: loading is privileged and
    /// belongs to a separate service, while this only opens a session.
    pub fn open(ta_name: &str) -> io::Result<Tee> {
        if ta_name.len() >= 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TA name too long",
            ));
        }
        let file = open_client()?;

        let name = Shm::alloc(&file, 64)?;
        name.bytes()[..ta_name.len()].copy_from_slice(ta_name.as_bytes());

        let mut arg = OpenSessionArg {
            num_params: 1,
            ..Default::default()
        };
        arg.params[0] = Param {
            attr: ATTR_MEMREF_INPUT,
            a: 0,
            b: ta_name.len() as u64 + 1,
            c: name.id as u64,
        };
        let mut data = BufData {
            buf_ptr: &mut arg as *mut _ as u64,
            buf_len: size_of::<OpenSessionArg>() as u64,
        };
        ioctl(&file, TEE_IOC_OPEN_SESSION, &mut data)?;
        if arg.ret != 0 {
            return Err(io::Error::other(format!(
                "open session on '{ta_name}' returned {:#x}",
                arg.ret
            )));
        }
        drop(name);

        let close = |file: &File| {
            let mut session = arg.session;
            let _ = ioctl(file, TEE_IOC_CLOSE_SESSION, &mut session);
        };
        // One region per session, not per command: the application keeps
        // pointers into it across commands, and a capture asserts it is
        // handed the same region as last time.
        let request = Shm::alloc(&file, REQUEST_CAPACITY).inspect_err(|_| close(&file))?;
        let response = Shm::alloc(&file, RESPONSE_CAPACITY).inspect_err(|_| close(&file))?;

        Ok(Tee {
            request,
            response,
            session: arg.session,
            file,
        })
    }

    /// What the application wrote into its log region during the last
    /// command. The result word says that something failed, never what.
    pub fn log(&self) -> &[u8] {
        self.response.bytes()
    }

    /// Send `payload` and copy the answer back over it. Returns the
    /// application's result word.
    pub fn invoke(&mut self, command: u32, payload: &mut [u8]) -> io::Result<i32> {
        let size = payload.len();
        self.invoke_full(command, payload, size)
    }

    /// For a command whose answer is longer than what it was sent. The header
    /// length must be the send length, which the application checks per
    /// command; it writes the answer into the region regardless.
    pub fn invoke_full(
        &mut self,
        command: u32,
        payload: &mut [u8],
        send_size: usize,
    ) -> io::Result<i32> {
        let staged = send_size.max(payload.len());
        let region = self.request.bytes();
        if proto::HEADER_SIZE + staged > region.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "payload exceeds request region",
            ));
        }

        // Only what this command owns is cleared. What an earlier command left
        // further in stays, as the vendor client does and the application
        // expects, since it reads back what it stored.
        region[..proto::HEADER_SIZE + staged].fill(0);
        self.response.bytes().fill(0);

        proto::put_u32(region, 0, command);
        proto::put_u32(region, 4, send_size as u32);
        region[proto::HEADER_SIZE..proto::HEADER_SIZE + send_size]
            .copy_from_slice(&payload[..send_size]);

        let mut arg = InvokeArg {
            session: self.session,
            num_params: 2,
            ..Default::default()
        };
        // Inout: the application answers in this buffer and the driver only
        // copies it back when asked this way. The length is the capacity.
        arg.params[0] = Param {
            attr: ATTR_MEMREF_INOUT,
            a: 0,
            b: self.request.size as u64,
            c: self.request.id as u64,
        };
        arg.params[1] = Param {
            attr: ATTR_MEMREF_OUTPUT,
            a: 0,
            b: self.response.size as u64,
            c: self.response.id as u64,
        };
        let mut data = BufData {
            buf_ptr: &mut arg as *mut _ as u64,
            buf_len: size_of::<InvokeArg>() as u64,
        };
        ioctl(&self.file, TEE_IOC_INVOKE, &mut data)?;
        if arg.ret != 0 {
            return Err(io::Error::other(format!(
                "invoke {command:#x} returned {:#x}",
                arg.ret
            )));
        }

        let region = self.request.bytes();
        if proto::get_u32(region, 0) & proto::ANSWERED == 0 {
            return Err(io::Error::other(format!(
                "command {command:#x} was not answered"
            )));
        }
        payload.copy_from_slice(&region[proto::HEADER_SIZE..proto::HEADER_SIZE + payload.len()]);
        Ok(proto::get_u32(region, 8) as i32)
    }
}

impl Drop for Tee {
    fn drop(&mut self) {
        let mut session = self.session;
        let _ = ioctl(&self.file, TEE_IOC_CLOSE_SESSION, &mut session);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // _IOC(dir, 0xa4, nr, size) for the structs above.
    fn ioc(dir: u64, nr: u64, size: usize) -> libc::c_ulong {
        ((dir << 30) | ((size as u64) << 16) | (0xa4 << 8) | nr) as libc::c_ulong
    }

    #[test]
    fn ioctl_numbers_match_struct_sizes() {
        assert_eq!(TEE_IOC_VERSION, ioc(2, 0, size_of::<VersionData>()));
        assert_eq!(TEE_IOC_SHM_ALLOC, ioc(3, 1, size_of::<ShmAllocData>()));
        assert_eq!(TEE_IOC_OPEN_SESSION, ioc(2, 2, size_of::<BufData>()));
        assert_eq!(TEE_IOC_INVOKE, ioc(2, 3, size_of::<BufData>()));
        assert_eq!(TEE_IOC_CLOSE_SESSION, ioc(2, 5, size_of::<u32>()));
        assert_eq!(size_of::<OpenSessionArg>(), 56 + 32);
        assert_eq!(size_of::<InvokeArg>(), 24 + 64);
    }
}
