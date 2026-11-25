// SPDX-License-Identifier: LGPL-2.1-or-later
//! FocalTech match-on-chip sensors driven through a QSEE trusted application.
//!
//! The sensor's SPI bus belongs to the secure world, so nothing here images
//! anything: it waits on the interrupt and asks the application to capture,
//! enrol and match. Loading the application and serving its storage are done
//! by a supplicant this code does not talk to.

use crate::proto::{self, EventResult};
use crate::sensor::{Cancel, Sensor, Wait};
use crate::tee::Tee;
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const MISC_NAME: &str = "focaltech_fp";
pub const NAME: &str = "FocalTech match-on-chip sensor (QSEE)";

/// What the active backend calls itself, for the D-Bus `name` property.
pub fn name() -> &'static str {
    if crate::komodo::Komodo::probe().is_some() {
        crate::komodo::NAME
    } else if crate::fpc::Fpc::probe().is_some() {
        crate::fpc::NAME
    } else {
        NAME
    }
}

/// One group until something wants more than one user's fingers.
const GROUP_DEFAULT: u32 = 0;

/// A name inside the application's sealed object store, not a path here.
const STORE_PATH: &str = "/data/vendor_de/0/fpdata";

/// Has to agree with common.max_enrolling_samples, past which the application
/// accepts nothing more and the enrolment cannot finish.
pub const ENROLL_STAGES: u32 = 12;

/// The application refuses as many bad touches as it is given, so enrolment
/// gives up after this many per stage rather than asking forever.
const ENROLL_TOUCHES_PER_STAGE: u32 = 4;

const TOUCH_TIMEOUT_MS: i32 = 20000;

/// The vendor HAL's common.max_authentication_rescan_times and _timing: a
/// touch that matches nothing is imaged again while the finger is still down,
/// since the first frame is often taken with the finger still landing.
const IDENTIFY_RESCANS: u32 = 5;
const IDENTIFY_RESCAN_WINDOW: Duration = Duration::from_millis(1000);
const SPI_SPEED: u32 = 2_000_000;

const CONFIG_PATH: &str = "/etc/focaltech/ff_config.json";

/// Every key is one the application reads with a default of zero, and zero is
/// wrong for all of them.
///
/// enable_trusted_enrollment is off because the application otherwise demands
/// a token signed by Android's Gatekeeper before adding a finger, which
/// nothing on Linux can produce. With it off, whatever can reach the
/// application can enrol: that protection has to come from the daemon.
const DEFAULT_CONFIG: &str = concat!(
    "{",
    "\"driver\":{\"spi_bus_num\":14},",
    "\"device\":{\"preferred_device_id\":\"0x9391\",\"spi_default_bps\":2000000},",
    "\"trustlet\":{\"enable_trusted_enrollment\":false},",
    "\"common\":{\"image_processing_cols\":36,\"image_processing_rows\":144,",
    "\"max_enrolling_fingers\":5,\"max_enrolling_samples\":12},",
    "\"algorithm\":{\"min_enrolling_quality_threshold\":30,",
    "\"min_enrolling_coverage_threshold\":30,",
    "\"min_identify_quality_threshold\":30,",
    "\"min_identify_coverage_threshold\":30}",
    "}"
);

/// A touch worth asking for again, not a device failure.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Retry {
    NoFinger,
    TooShort,
    CenterFinger,
    /// Enrolment took the sample but it covered nothing new.
    RemoveFinger,
}

#[derive(Debug)]
pub enum Error {
    Io(&'static str, io::Error),
    /// A message that never reached the application, as opposed to one it
    /// answered badly. Keeping them apart points the search at the transport.
    NoAnswer(u32, io::Error),
    Ta(u32, i32),
    Retry(Retry),
    Cancelled,
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::Io(what, e) => write!(f, "{what}: {e}"),
            Error::NoAnswer(cmd, e) => write!(
                f,
                "command {cmd:#06x}: the trusted application never answered ({e})"
            ),
            Error::Ta(cmd, r) => write!(
                f,
                "command {cmd:#06x}: the trusted application answered {r}"
            ),
            Error::Retry(r) => write!(f, "retry: {r:?}"),
            Error::Cancelled => f.write_str("cancelled"),
            Error::Failed(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub enum Progress {
    FingerNeeded,
    Stage(u32),
    Retry(Retry),
}

struct Touch {
    result: i32,
    answer: EventResult,
}

pub struct Device {
    // Dropped in this order after Drop::drop hands the bus back.
    sensor: Sensor,
    tee: Tee,
    holds_bus: bool,
    cancel: Arc<Cancel>,
}

fn read_ta_name(sysfs: &Path) -> io::Result<String> {
    let name = std::fs::read_to_string(sysfs.join("firmware_name"))
        .or_else(|_| std::fs::read_to_string(sysfs.join("device/firmware_name")))?;
    let name = name.trim();
    if name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "firmware_name is empty",
        ));
    }
    Ok(name.to_owned())
}

impl Device {
    /// None when no sensor is present.
    pub fn probe() -> Option<std::path::PathBuf> {
        let sysfs = Path::new("/sys/class/misc").join(MISC_NAME);
        sysfs.exists().then_some(sysfs)
    }

    pub fn open(sysfs: &Path, cancel: Arc<Cancel>) -> Result<Device> {
        let ta_name = read_ta_name(sysfs).map_err(|e| Error::Io("read firmware_name", e))?;
        let sensor = Sensor::open(&Path::new("/dev").join(MISC_NAME))
            .map_err(|e| Error::Io("open sensor", e))?;

        // The chip keeps whatever mode the last client left it in, and the
        // application's probe then answers -11, the same as for an
        // unreachable bus. The vendor harness always resets first.
        sensor.reset().map_err(|e| Error::Io("reset sensor", e))?;

        let tee =
            Tee::open(&ta_name).map_err(|e| Error::Io("open session (is the TA loaded?)", e))?;
        let mut device = Device {
            sensor,
            tee,
            holds_bus: false,
            cancel,
        };
        device.bring_up()?;
        Ok(device)
    }

    fn log_ta_output(&self, what: &str) {
        if !crate::debug_enabled() {
            return;
        }
        // Records of a tag then a line naming the function; the tags repeat
        // on every record and say nothing on their own.
        for line in self
            .tee
            .log()
            .split(|b| !b.is_ascii_graphic() && *b != b' ')
        {
            if line.len() > 12 && !line.starts_with(b"focaltech:ta:") {
                debug!("{what} | {}", String::from_utf8_lossy(line));
            }
        }
    }

    fn invoke(&mut self, cmd: u32, payload: &mut [u8]) -> Result<i32> {
        self.tee
            .invoke(cmd, payload)
            .map_err(|e| Error::NoAnswer(cmd, e))
    }

    fn command(&mut self, cmd: u32) -> Result<()> {
        let mut payload = vec![0; proto::payload_size(cmd)];
        match self.invoke(cmd, &mut payload)? {
            0 => Ok(()),
            r => {
                self.log_ta_output("command");
                Err(Error::Ta(cmd, r))
            }
        }
    }

    fn command_arg(&mut self, cmd: u32, arg: u32) -> Result<()> {
        // A word even for PROBE_DEVICE, which the vendor table gives one byte:
        // a word is what it has been seen to accept, and the region is reused
        // so the bytes above a short payload are not reliably zero.
        let mut payload = vec![0; proto::payload_size(cmd).max(4)];
        proto::put_u32(&mut payload, 0, arg);
        match self.invoke(cmd, &mut payload)? {
            0 => Ok(()),
            r => Err(Error::Ta(cmd, r)),
        }
    }

    fn bring_up(&mut self) -> Result<()> {
        let config =
            std::fs::read_to_string(CONFIG_PATH).unwrap_or_else(|_| DEFAULT_CONFIG.to_owned());
        let mut payload = config.into_bytes();
        payload.push(0);
        match self.invoke(proto::CMD_SYNC_CONFIG, &mut payload)? {
            0 => {}
            r => return Err(Error::Ta(proto::CMD_SYNC_CONFIG, r)),
        }

        // A client killed without giving the bus back leaves it held: the
        // application tracks no owner and answers -5 to a second INIT_SPI.
        // Take it back rather than reporting a sensor that is not broken.
        if self.command(proto::CMD_INIT_SPI).is_err() {
            debug!("the bus was still held; freeing it and taking it again");
            self.command(proto::CMD_FREE_SPI)?;
            self.command(proto::CMD_INIT_SPI)?;
        }
        self.holds_bus = true;

        self.command_arg(proto::CMD_SET_SPI_SPEED, SPI_SPEED)?;
        self.command_arg(proto::CMD_PROBE_DEVICE, 1)?;
        self.command(proto::CMD_INIT_DEVICE)?;
        self.command(proto::CMD_INIT)?;
        self.command(proto::CMD_SYNC_STATISTICS)?;
        self.command(proto::CMD_START_SCANNING)?;
        self.command_arg(proto::CMD_WORK_MODE, proto::MODE_DOWN_DETECT)?;

        // A group never enrolled into answers an error while still doing its
        // work, so the result is deliberately ignored.
        let mut payload = proto::build_set_active_group(GROUP_DEFAULT, STORE_PATH);
        self.invoke(proto::CMD_SET_ACTIVE_GROUP, &mut payload)?;
        Ok(())
    }

    /// Wait for a finger, capture, and report it. The report is where the
    /// work happens: an armed enrolment samples, an armed authentication
    /// matches.
    fn touch_cycle(&mut self) -> Result<Touch> {
        // Every touch: the application restores detection after an event it
        // handled, but a touch that ends any other way (a refused capture,
        // mostly) leaves it off and every later touch times out.
        self.command_arg(proto::CMD_WORK_MODE, proto::MODE_DOWN_DETECT)?;

        self.sensor.drain();
        self.sensor
            .arm()
            .map_err(|e| Error::Io("arm interrupt", e))?;
        match self
            .sensor
            .wait(TOUCH_TIMEOUT_MS, &self.cancel)
            .map_err(|e| Error::Io("wait for finger", e))?
        {
            Wait::Finger => {}
            Wait::Timeout => return Err(Error::Retry(Retry::NoFinger)),
            Wait::Cancelled => return Err(Error::Cancelled),
        }
        self.scan()
    }

    /// Capture whatever is on the sensor now and report it.
    fn scan(&mut self) -> Result<Touch> {
        // Capture before reporting, as the vendor does: a report without an
        // image sends enrolment in with nothing to work from.
        let mut capture = [0; 0x24];
        proto::build_capture(&mut capture, false);
        if self.invoke(proto::CMD_CAPTURE_IMAGE, &mut capture)? != 0 {
            return Err(Error::Retry(Retry::TooShort));
        }

        let mut event = [0; 0x2e0];
        proto::build_event(&mut event, proto::EVENT_FINGER_DOWN);
        let result = self.invoke(proto::CMD_REPORT_EVENT, &mut event)?;
        let answer = proto::parse_event(&event);
        debug!(
            "event: result {result}, outcome {}, armed {} (echo {}, reserved {})",
            answer.outcome, answer.armed, answer.event, answer.reserved
        );
        Ok(Touch { result, answer })
    }

    pub fn list(&mut self) -> Result<Vec<u32>> {
        let mut payload = [0; 0x40];
        // The result is the template count, not a status.
        self.tee
            .invoke_full(
                proto::CMD_ENUMERATE,
                &mut payload,
                proto::payload_size(proto::CMD_ENUMERATE),
            )
            .map_err(|e| Error::NoAnswer(proto::CMD_ENUMERATE, e))?;
        let fingers = proto::parse_enumerate(&payload);
        debug!("enumerate: {fingers:?}");
        Ok(fingers)
    }

    pub fn delete(&mut self, finger: u32) -> Result<()> {
        let mut payload = proto::build_remove(GROUP_DEFAULT, finger);
        match self.invoke(proto::CMD_REMOVE, &mut payload)? {
            0 => self.command_arg(proto::CMD_SAVE_DATA, proto::SAVE_ALL),
            r => Err(Error::Ta(proto::CMD_REMOVE, r)),
        }
    }

    /// Leave the application unarmed after a cancelled touch.
    fn disarm(&mut self) -> Error {
        let _ = self.command(proto::CMD_CANCEL);
        Error::Cancelled
    }

    /// Returns the id the application allocated for the new finger.
    pub fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<u32> {
        let before = self.list()?;

        // Enrolment state lives in application globals that outlive clients;
        // a second enrolment on top of a stale one builds an unusable template
        // and takes the earlier finger with it.
        if self.command(proto::CMD_CANCEL).is_err() {
            debug!("the application had no enrolment to cancel");
        }

        // The application allocates the id itself and stages samples in a
        // template its log always calls finger_id 0.
        self.command(proto::CMD_PRE_ENROLL)?;
        self.command(proto::CMD_ENROLL)?;

        let mut remaining = u32::MAX;
        let mut touches = 0;
        while remaining != 0 {
            if touches >= ENROLL_STAGES * ENROLL_TOUCHES_PER_STAGE {
                return Err(Error::Failed(format!(
                    "the application still wanted {remaining} more of the finger after {touches} touches; \
                     it only counts touches covering new ground, so move the finger between them"
                )));
            }
            touches += 1;

            progress(Progress::FingerNeeded);
            let touch = match self.touch_cycle() {
                Err(Error::Cancelled) => return Err(self.disarm()),
                Err(Error::Retry(r)) => {
                    progress(Progress::Retry(r));
                    continue;
                }
                other => other?,
            };
            // Enrolling, a non-zero result is a touch that missed one of the
            // application's floors, and it does not say which.
            if touch.result != 0 {
                progress(Progress::Retry(Retry::CenterFinger));
                continue;
            }
            if touch.answer.remaining >= remaining {
                debug!("sample taken, still {} to go", touch.answer.remaining);
                progress(Progress::Retry(Retry::RemoveFinger));
                continue;
            }
            remaining = touch.answer.remaining;
            progress(Progress::Stage(
                ENROLL_STAGES.saturating_sub(remaining).max(1),
            ));
        }

        self.command_arg(proto::CMD_SAVE_DATA, proto::SAVE_ALL)?;
        self.command(proto::CMD_POST_ENROLL)?;

        self.list()?
            .into_iter()
            .find(|f| !before.contains(f))
            .ok_or_else(|| Error::Failed("the enrolment stored no new finger".into()))
    }

    /// The matched finger, or None when the application does not know it.
    pub fn identify(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<Option<u32>> {
        let stored = self.list()?;
        // fprintd identifies before enrolling to check for duplicates; on an
        // empty store that is answerable without a touch.
        if stored.is_empty() {
            return Ok(None);
        }

        // AUTHENTICATE only arms; the match happens on the event.
        self.command(proto::CMD_AUTHENTICATE)?;
        progress(Progress::FingerNeeded);
        let mut touch = match self.touch_cycle() {
            Err(Error::Cancelled) => return Err(self.disarm()),
            other => other?,
        };

        let deadline = Instant::now() + IDENTIFY_RESCAN_WINDOW;
        for _ in 0..IDENTIFY_RESCANS {
            if touch.result == 0 || Instant::now() >= deadline {
                break;
            }
            self.log_ta_output("no match");
            // Armed again as a fresh identify would, since nothing says the
            // application stays armed after an event it did not match.
            self.command(proto::CMD_AUTHENTICATE)?;
            match self.scan() {
                Ok(t) => touch = t,
                // The finger left; the last answer stands.
                Err(Error::Retry(_)) => break,
                Err(e) => return Err(e),
            }
        }
        let Touch { result, answer } = touch;

        let matching = answer.armed == proto::ARMED_IDENTIFY;
        if result != 0 {
            // -11 with UNKNOWN is the answer "not a finger I know"; reporting
            // it as a retry is how enrolling a second finger used to hang.
            if matching && answer.outcome == proto::IDENTIFY_UNKNOWN {
                return Ok(None);
            }
            return Err(Error::Retry(Retry::CenterFinger));
        }
        if !matching || answer.outcome != proto::IDENTIFY_MATCHED {
            return Err(Error::Failed(format!(
                "the application took the touch without saying what it matched (outcome {} while armed for {})",
                answer.outcome, answer.armed
            )));
        }
        // A word read from the wrong place must not become a match against a
        // finger that does not exist.
        if !stored.contains(&answer.finger) {
            debug!(
                "the application matched finger {}, which it does not list",
                answer.finger
            );
            return Ok(None);
        }
        Ok(Some(answer.finger))
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // The application outlives every client, so a bus left open here
        // is one the next client has to wrestle back.
        if self.holds_bus && self.command(proto::CMD_FREE_SPI).is_err() {
            debug!("the application would not take the bus back");
        }
    }
}
