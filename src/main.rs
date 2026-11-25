// SPDX-License-Identifier: LGPL-2.1-or-later

use std::process::ExitCode;
use std::sync::OnceLock;

fn debug_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("TEE_FPRINTD_DEBUG").is_some())
}

macro_rules! debug {
    ($($arg:tt)*) => {
        if crate::debug_enabled() {
            eprintln!($($arg)*);
        }
    };
}

mod daemon;
mod device;
mod fpc;
mod kinibi;
mod komodo;
mod proto;
mod sensor;
mod store;
mod tee;

use device::{Device, Progress};

fn print_progress(p: Progress) {
    match p {
        Progress::FingerNeeded => eprintln!("touch the sensor"),
        Progress::Stage(n) => eprintln!("stage {n}/{}", device::ENROLL_STAGES),
        Progress::Retry(r) => eprintln!("retry: {r:?}"),
    }
}

/// Any backend, behind the operations the CLI and the daemon use.
enum Any {
    Focaltech(Device),
    Fpc(fpc::Fpc),
    Komodo(komodo::Komodo),
}

impl Any {
    fn list(&mut self) -> device::Result<Vec<u32>> {
        match self {
            Any::Focaltech(d) => d.list(),
            Any::Fpc(d) => d.list(),
            Any::Komodo(d) => d.list(),
        }
    }
    fn enroll(&mut self, p: &mut dyn FnMut(Progress)) -> device::Result<u32> {
        match self {
            Any::Focaltech(d) => d.enroll(p),
            Any::Fpc(d) => d.enroll(p),
            Any::Komodo(d) => d.enroll(p),
        }
    }
    fn identify(&mut self, p: &mut dyn FnMut(Progress)) -> device::Result<Option<u32>> {
        match self {
            Any::Focaltech(d) => d.identify(p),
            Any::Fpc(d) => d.identify(p),
            Any::Komodo(d) => d.identify(p),
        }
    }
    fn delete(&mut self, finger: u32) -> device::Result<()> {
        match self {
            Any::Focaltech(d) => d.delete(finger),
            Any::Fpc(d) => d.delete(finger),
            Any::Komodo(d) => d.delete(finger),
        }
    }
}

fn run(args: &[String]) -> device::Result<()> {
    let cancel =
        std::sync::Arc::new(sensor::Cancel::new().map_err(|e| device::Error::Io("eventfd", e))?);
    let state_dir = std::env::var_os("STATE_DIRECTORY").map_or(
        std::path::PathBuf::from("/var/lib/tee-fprintd"),
        std::path::PathBuf::from,
    );
    let mut device = if let Some(sock) = komodo::Komodo::probe() {
        Any::Komodo(komodo::Komodo::open(&sock, cancel)?)
    } else if let Some(ta) = fpc::Fpc::probe() {
        Any::Fpc(fpc::Fpc::open(&ta, &state_dir, cancel)?)
    } else if let Some(sysfs) = Device::probe() {
        Any::Focaltech(Device::open(&sysfs, cancel)?)
    } else {
        return Err(device::Error::Failed("no supported sensor found".into()));
    };

    match args.first().map(String::as_str) {
        Some("list") => println!("{:?}", device.list()?),
        Some("enroll") => println!("enrolled finger {}", device.enroll(&mut print_progress)?),
        Some("identify") => match device.identify(&mut print_progress)? {
            Some(f) => println!("matched finger {f}"),
            None => println!("no match"),
        },
        Some("delete") => {
            let finger = args
                .get(1)
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| device::Error::Failed("delete takes a finger id".into()))?;
            device.delete(finger)?;
        }
        Some("open") => println!("brought up"),
        _ => {
            return Err(device::Error::Failed(
                "usage: tee-fprintd [open|list|enroll|identify|delete <id>]".into(),
            ))
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = daemon::run() {
            eprintln!("tee-fprintd: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("tee-fprintd: {e}");
            ExitCode::FAILURE
        }
    }
}
