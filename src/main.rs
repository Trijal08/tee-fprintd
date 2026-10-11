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

fn run(args: &[String]) -> device::Result<()> {
    let sysfs =
        Device::probe().ok_or_else(|| device::Error::Failed("no FocalTech sensor found".into()))?;
    let cancel =
        std::sync::Arc::new(sensor::Cancel::new().map_err(|e| device::Error::Io("eventfd", e))?);
    let mut device = Device::open(&sysfs, cancel)?;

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
