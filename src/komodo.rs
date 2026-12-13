// SPDX-License-Identifier: LGPL-2.1-or-later
//! Qualcomm ultrasonic under-display sensor (Pixel 9 / 9 Pro / 9 Pro XL), driven
//! through qbt-udfps-bridge, which runs the native qbt-udfps stack against the
//! fingerprint TA in Trusty (github.com/Trijal08/komodo-tee).
//!
//! As with the other backends the sensor's SPI bus belongs to the secure
//! world, so nothing here images anything: the TA captures, enrols and
//! matches. All this does is speak the bridge's line protocol on its Unix
//! socket:
//!
//!   -> ENROLL | AUTH | LIST | DELETE <id> | CANCEL
//!   <- READY <x> <y> <r>   on connect
//!      FINGER NEEDED | FINGER DOWN | FINGER UP
//!      ACQUIRED <code> <vendor> | PROGRESS <id> <remaining>
//!      ENROLLED <id> | MATCH <id> | NOMATCH | LIST [<id>...]
//!      DELETED <id> | LOCKOUT <ms> | ERROR <code>   (5: canceled)

use crate::device::{Error, Progress, Result, ENROLL_STAGES};
use crate::sensor::Cancel;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// qbt-udfps-bridge's socket; the second path is where the chroot-era bridge (and
/// the first native packages) served the same protocol.
const SOCKETS: [&str; 2] = ["/run/qbt-udfps/bridge.sock", "/run/komodo-fp/sock/bridge.sock"];
pub const NAME: &str = "Qualcomm ultrasonic under-display sensor (Trusty)";

/// Short enough that a cancel from the daemon is noticed promptly.
const POLL_MS: i32 = 200;
/// Cap on draining replies after a cancel, so a silent bridge cannot wedge us.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

enum Line {
    Text(String),
    Cancelled,
    Closed,
}

pub struct Komodo {
    stream: UnixStream,
    cancel: Arc<Cancel>,
    buf: Vec<u8>,
}

impl Komodo {
    /// None when no bridge is up.
    pub fn probe() -> Option<PathBuf> {
        SOCKETS.iter().map(PathBuf::from).find(|p| p.exists())
    }

    pub fn open(sock: &Path, cancel: Arc<Cancel>) -> Result<Komodo> {
        let stream = UnixStream::connect(sock).map_err(|e| Error::Io("connect bridge", e))?;
        stream
            .set_nonblocking(true)
            .map_err(|e| Error::Io("set nonblocking", e))?;
        let mut dev = Komodo {
            stream,
            cancel,
            buf: Vec::new(),
        };
        // The bridge greets every connection with the sensor geometry; wait
        // for it so a first command cannot race the greeting.
        loop {
            match dev.recv()? {
                Line::Text(l) if l.starts_with("READY") => break,
                Line::Text(_) | Line::Cancelled => {}
                Line::Closed => return Err(Error::Failed("bridge closed before READY".into())),
            }
        }
        Ok(dev)
    }

    fn send(&mut self, cmd: &str) -> Result<()> {
        let mut line = cmd.to_owned();
        line.push('\n');
        self.stream
            .write_all(line.as_bytes())
            .map_err(|e| Error::Io("write command", e))
    }

    fn take_line(&mut self) -> Option<String> {
        let pos = self.buf.iter().position(|&b| b == b'\n')?;
        let line: Vec<u8> = self.buf.drain(..=pos).collect();
        Some(
            String::from_utf8_lossy(&line[..line.len() - 1])
                .trim()
                .to_owned(),
        )
    }

    fn fill(&mut self) -> Result<bool> {
        let mut chunk = [0u8; 512];
        match self.stream.read(&mut chunk) {
            Ok(0) => Ok(false),
            Ok(n) => {
                self.buf.extend_from_slice(&chunk[..n]);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => Ok(true),
            Err(e) => Err(Error::Io("read bridge", e)),
        }
    }

    fn poll_in(&self) -> Result<bool> {
        let mut fds = [libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        loop {
            let n = unsafe { libc::poll(fds.as_mut_ptr(), 1, POLL_MS) };
            if n >= 0 {
                return Ok(n > 0);
            }
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(Error::Io("poll bridge", e));
            }
        }
    }

    /// One reply line, or Cancelled when the daemon asks to stop, or Closed on
    /// EOF. A buffered line is returned before a pending cancel is noticed, so
    /// an operation that already finished is not reported as cancelled.
    fn recv(&mut self) -> Result<Line> {
        loop {
            if let Some(line) = self.take_line() {
                return Ok(Line::Text(line));
            }
            if self.cancel.wait(0) {
                return Ok(Line::Cancelled);
            }
            if self.poll_in()? && !self.fill()? {
                return Ok(Line::Closed);
            }
        }
    }

    /// Send CANCEL and swallow replies up to the operation's terminal line,
    /// ignoring the still-pending cancel so the drain can complete.
    fn cancel_op(&mut self) -> Error {
        let _ = self.send("CANCEL");
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(line) = self.take_line() {
                if is_terminal(&line) {
                    break;
                }
                continue;
            }
            match self.poll_in() {
                Ok(true) => match self.fill() {
                    Ok(true) => {}
                    _ => break,
                },
                Ok(false) => {}
                Err(_) => break,
            }
        }
        Error::Cancelled
    }

    pub fn list(&mut self) -> Result<Vec<u32>> {
        self.send("LIST")?;
        loop {
            match self.recv()? {
                Line::Text(l) if l.starts_with("LIST") => {
                    return Ok(l[4..]
                        .split_whitespace()
                        .filter_map(|t| t.parse().ok())
                        .collect());
                }
                Line::Text(l) if l.starts_with("ERROR") => return Err(bridge_error(&l)),
                Line::Text(_) => {}
                Line::Cancelled => return Err(self.cancel_op()),
                Line::Closed => return Err(closed()),
            }
        }
    }

    pub fn delete(&mut self, finger: u32) -> Result<()> {
        self.send(&format!("DELETE {finger}"))?;
        loop {
            match self.recv()? {
                Line::Text(l) if l.starts_with("DELETED") => return Ok(()),
                Line::Text(l) if l.starts_with("ERROR") => return Err(bridge_error(&l)),
                Line::Text(_) => {}
                Line::Cancelled => return Err(self.cancel_op()),
                Line::Closed => return Err(closed()),
            }
        }
    }

    pub fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<u32> {
        self.send("ENROLL")?;
        loop {
            let line = match self.recv()? {
                Line::Text(l) => l,
                Line::Cancelled => return Err(self.cancel_op()),
                Line::Closed => return Err(closed()),
            };
            if line == "FINGER NEEDED" {
                progress(Progress::FingerNeeded);
            } else if let Some(rest) = line.strip_prefix("PROGRESS ") {
                if let Some(remaining) = rest
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    progress(Progress::Stage(stage_for(remaining)));
                }
            } else if let Some(id) = line.strip_prefix("ENROLLED ") {
                return id
                    .trim()
                    .parse()
                    .map_err(|_| Error::Failed(format!("bad ENROLLED reply: {line}")));
            } else if line.starts_with("ERROR") {
                return Err(bridge_error(&line));
            } else if line.starts_with("LOCKOUT") {
                return Err(lockout(&line));
            }
            // FINGER DOWN/UP, ACQUIRED, READY: nothing to report.
        }
    }

    pub fn identify(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<Option<u32>> {
        self.send("AUTH")?;
        loop {
            let line = match self.recv()? {
                Line::Text(l) => l,
                Line::Cancelled => return Err(self.cancel_op()),
                Line::Closed => return Err(closed()),
            };
            if line == "FINGER NEEDED" {
                progress(Progress::FingerNeeded);
            } else if let Some(id) = line.strip_prefix("MATCH ") {
                return Ok(id.trim().parse().ok());
            } else if line == "NOMATCH" {
                return Ok(None);
            } else if line.starts_with("ERROR") {
                return Err(bridge_error(&line));
            } else if line.starts_with("LOCKOUT") {
                return Err(lockout(&line));
            }
        }
    }
}

fn is_terminal(line: &str) -> bool {
    const HEADS: [&str; 7] = [
        "ENROLLED", "MATCH", "NOMATCH", "ERROR", "LOCKOUT", "DELETED", "LIST",
    ];
    line == "OK" || HEADS.iter().any(|h| line.starts_with(h))
}

/// The HAL's error code 5 is "canceled"; the rest are genuine failures.
fn bridge_error(line: &str) -> Error {
    match line.split_whitespace().nth(1).and_then(|s| s.parse::<i32>().ok()) {
        Some(5) => Error::Cancelled,
        Some(code) => Error::Failed(format!("the fingerprint HAL ended with error {code}")),
        None => Error::Failed(format!("malformed error reply: {line}")),
    }
}

fn lockout(line: &str) -> Error {
    let ms = line.split_whitespace().nth(1).unwrap_or("?");
    Error::Failed(format!("the sensor is locked out ({ms} ms)"))
}

fn closed() -> Error {
    Error::Failed("the fingerprint bridge closed the connection".into())
}

/// Map the bridge's 0-100 remaining count onto a rising enrol stage number.
fn stage_for(remaining: i64) -> u32 {
    let done = (100 - remaining).clamp(0, 100) as u32;
    ((done * ENROLL_STAGES + 50) / 100).clamp(1, ENROLL_STAGES)
}
