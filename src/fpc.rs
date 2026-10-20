// SPDX-License-Identifier: LGPL-2.1-or-later
//! FPC1560 match-on-chip sensors driven through the stock FPC trusted
//! application under Trustonic Kinibi.
//!
//! The sensor's SPI bus belongs to the secure world, so nothing here images
//! anything. Two differences from the QSEE/FocalTech path in device.rs:
//!
//! * the application will not enrol without a HardwareAuthToken, and unlike
//!   FocalTech's there is no switch to turn that off (3.06 answers PARAMETER),
//!   so a gatekeeper trustlet is opened alongside it to mint one. Nothing
//!   secret is being protected here: the password is a constant, and the
//!   gatekeeper user it enrols is read by nothing else. It is a gate the
//!   application insists on, not a check we rely on.
//! * it has no storage of its own. The whole template database is handed
//!   out as one encrypted blob (~680 KB for a single finger) which we keep in
//!   the state directory and load back at every open.
//!
//! The protocol is written up in the nixos-moto-g17 HANDOVER, under
//! 2026-10-19.

use crate::device::{Error, Progress, Result, Retry};
use crate::kinibi::{Session, Shared, Tee};
use crate::sensor::Cancel;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const NAME: &str = "FPC1560 match-on-chip sensor (Kinibi)";

const FPC_TA: &str = "/etc/tee-fprintd/fpc.tlbin";
const GK_TA: &str = "/etc/tee-fprintd/gk.tlbin";
const KINIBI_DEVICE: &str = "/dev/mobicore-user";
const DB_FILE: &str = "fpc-db.bin";

/// cmd u8, then status, sva, len, result as unaligned words.
const TCI_LEN: usize = 17;
const TCI_CMD: usize = 0;
const TCI_SVA: usize = 5;
const TCI_LEN_AT: usize = 9;
const TCI_RESULT: usize = 13;

const CMD_OPEN: u8 = 1;
const CMD_INVOKE: u8 = 2;

const BUF_LEN: usize = 0x418;
/// Chunks are capped at 0xfef88 and stock allocates chunk + 0x70; the loop
/// copes with any blob size, so this only sets how many passes it takes.
const DB_BUF_LEN: usize = 0x10000;
const DB_SLACK: usize = 0x70;

const TIMEOUT_MS: i32 = 30000;

// group.cmd pairs, named as the stock HAL's wrappers are.
const SENSOR_INIT: (u32, u32) = (0xa, 0x00);
const WAIT_FINGER_DOWN: (u32, u32) = (0xa, 0x03);
const CAPTURE_IMAGE: (u32, u32) = (0xa, 0x04);
const INIT_HW_AUTH: (u32, u32) = (0x3, 0x05);
const GET_ENROL_CHALLENGE: (u32, u32) = (0x3, 0x02);
const BIO_INIT: (u32, u32) = (0xb, 0x00);
const LOAD_EMPTY_DB: (u32, u32) = (0xb, 0x08);
const SET_GID: (u32, u32) = (0xb, 0x0b);
const BEGIN_ENROL: (u32, u32) = (0xb, 0x01);
const DO_ENROL: (u32, u32) = (0xb, 0x02);
const END_ENROL: (u32, u32) = (0xb, 0x03);
const BEGIN_IDENTIFY: (u32, u32) = (0xb, 0x04);
const DO_IDENTIFY: (u32, u32) = (0xb, 0x05);
const GET_FINGER_IDS: (u32, u32) = (0xb, 0x09);
const DELETE_TEMPLATE: (u32, u32) = (0xb, 0x0a);
const DB_SIZE: (u32, u32) = (0x4, 0x07);
const DB_BEGIN: (u32, u32) = (0x4, 0x0f);
const DB_READ: (u32, u32) = (0x4, 0x11);
const DB_END: (u32, u32) = (0x4, 0x10);
const DB_WRITE: (u32, u32) = (0x4, 0x12);

/// A result of zero means the application had nothing to report, i.e. success;
/// small values are statuses rather than errors.
const ST_FINGER_PRESENT: u32 = 2;
const ST_FINGER_LOST: u32 = 3;
const ST_ENROLL_PROGRESS: u32 = 6;
const ERR_FINGER_NOT_STABLE: u32 = 0x85b183ea;
/// do_enrol's answer to a frame that cleared capture but not its own floors.
const ERR_PARAMETER_MASK: u32 = 0x0fff_ffff;
const ERR_PARAMETER: u32 = 0x0afc069 & ERR_PARAMETER_MASK;

/// The application allocates ids itself; one group is enough until something
/// wants to keep users' fingers apart inside it.
const GROUP_DEFAULT: u32 = 0;

/// Its own enrolment target is 20 samples, but the D-Bus stage count is one
/// constant for every backend, so progress is scaled onto it.
const FPC_SAMPLES: u32 = 20;

/// How many touches to accept before giving up, rather than asking forever.
const MAX_TOUCHES: u32 = 120;
/// 60 ms a poll, so this is how long a touch is waited for.
const CAPTURE_POLLS: u32 = 400;

const GK_TCI_LEN: usize = 0x1000;
const GK_PASSWORD: &[u8; 4] = b"0000";
const GK_HANDLE_LEN: usize = 58;
const GK_TOKEN_LEN: usize = 69;

fn is_error(result: u32) -> bool {
    // Statuses live in the low numbers; everything the application reports as
    // a failure has the top bits set.
    result > 0xffff
}

pub struct Fpc {
    tee: Tee,
    fpc: Session,
    buf: Shared,
    db: Shared,
    db_path: PathBuf,
    gk: PathBuf,
    cancel: Arc<Cancel>,
    /// Set once a touch has armed finger detect, so it is armed exactly once
    /// per sequence: re-arming drops the sensor into finger-detect sleep and
    /// no capture lands again.
    armed: bool,
}

impl Fpc {
    /// None when this is not an FPC/Kinibi machine.
    pub fn probe() -> Option<PathBuf> {
        let ta = PathBuf::from(FPC_TA);
        (Path::new(KINIBI_DEVICE).exists() && ta.exists()).then_some(ta)
    }

    pub fn open(ta: &Path, state_dir: &Path, cancel: Arc<Cancel>) -> Result<Fpc> {
        let tee = Tee::open().map_err(|e| Error::Io("open /dev/mobicore-user", e))?;
        let binary = std::fs::read(ta).map_err(|e| Error::Io("read the FPC trustlet", e))?;
        let mut fpc = tee
            .open_trustlet(&binary, TCI_LEN)
            .map_err(|e| Error::Io("open the FPC trustlet (is mcDriverDaemon up?)", e))?;
        debug!("session open, trustlet {} bytes", binary.len());

        // The first message is the application's own open, before any buffer
        // is mapped; sva is a placeholder it does not read.
        fpc.tci()[TCI_CMD] = CMD_OPEN;
        fpc.put_u32(TCI_SVA, 1);
        tee.transact(&fpc, TIMEOUT_MS)
            .map_err(|e| Error::Io("open the FPC session", e))?;

        let buf = tee
            .map(&fpc, BUF_LEN)
            .map_err(|e| Error::Io("map the command buffer", e))?;
        debug!("command buffer sva {:#x}", buf.sva());
        let db = tee
            .map(&fpc, DB_BUF_LEN)
            .map_err(|e| Error::Io("map the database buffer", e))?;
        debug!("database buffer sva {:#x}", db.sva());

        let mut device = Fpc {
            tee,
            fpc,
            buf,
            db,
            db_path: state_dir.join(DB_FILE),
            gk: PathBuf::from(GK_TA),
            cancel,
            armed: false,
        };
        device.bring_up()?;
        Ok(device)
    }

    /// One command on the small buffer. `arg` lands in the word the
    /// application reads its single parameter from.
    fn cmd(&mut self, (group, command): (u32, u32), arg: u32) -> Result<u32> {
        self.buf.bytes()[..BUF_LEN].fill(0);
        let words = self.buf.words();
        words[0] = group;
        words[1] = command;
        words[2] = arg;
        self.invoke(self.buf.sva(), BUF_LEN as u32, (group, command))
    }

    /// The application writes the result slot only when it has something to
    /// report, so it has to be cleared first or the previous command's status
    /// is read back as this one's.
    fn invoke(&mut self, sva: u32, len: u32, cmd: (u32, u32)) -> Result<u32> {
        self.fpc.tci()[TCI_CMD] = CMD_INVOKE;
        self.fpc.put_u32(TCI_SVA, sva);
        self.fpc.put_u32(TCI_LEN_AT, len);
        self.fpc.put_u32(TCI_RESULT, 0);
        let id = (cmd.0 << 8) | cmd.1;
        self.tee
            .transact(&self.fpc, TIMEOUT_MS)
            .map_err(|e| Error::NoAnswer(id, e))?;
        let result = self.fpc.get_u32(TCI_RESULT);
        debug!("fpc {:x}.{:02x} -> {result:#x}", cmd.0, cmd.1);
        Ok(result)
    }

    fn expect(&mut self, cmd: (u32, u32), arg: u32) -> Result<()> {
        match self.cmd(cmd, arg)? {
            0 => Ok(()),
            r => Err(Error::Ta((cmd.0 << 8) | cmd.1, r as i32)),
        }
    }

    fn bring_up(&mut self) -> Result<()> {
        self.expect(SENSOR_INIT, 0)?;
        // Without init_hw_auth the enrol authorisation is refused later even
        // with a good token.
        self.expect(INIT_HW_AUTH, 0)?;
        self.expect(BIO_INIT, 0)?;

        // The application has no storage: either replay ours or start empty.
        if self.db_path.exists() {
            self.load_db()?;
        } else {
            self.expect(LOAD_EMPTY_DB, 0)?;
        }
        self.expect(SET_GID, GROUP_DEFAULT)?;
        Ok(())
    }

    // ---- template database ----

    fn db_chunk(&self, left: usize) -> usize {
        left.min(self.db.len() - DB_SLACK)
    }

    fn db_invoke(&mut self, cmd: (u32, u32)) -> Result<u32> {
        let words = self.db.words();
        words[0] = cmd.0;
        words[1] = cmd.1;
        let (sva, len) = (self.db.sva(), self.db.len() as u32);
        self.invoke(sva, len, cmd)
    }

    fn store_db(&mut self) -> Result<()> {
        let size = {
            let r = self.db_invoke(DB_SIZE)?;
            if is_error(r) {
                return Err(Error::Ta(0x407, r as i32));
            }
            self.db.words()[2] as usize
        };
        if size == 0 {
            return Err(Error::Failed(
                "the application has no database to store".into(),
            ));
        }

        self.db.words()[3] = 0; // 0 stores, 1 loads
        self.db.words()[4] = size as u32;
        let r = self.db_invoke(DB_BEGIN)?;
        if r != 0 {
            return Err(Error::Ta(0x40f, r as i32));
        }

        let mut blob = Vec::with_capacity(size);
        let mut left = size;
        while left > 0 {
            let chunk = self.db_chunk(left);
            self.db.words()[2] = chunk as u32;
            let r = self.db_invoke(DB_READ)? as usize;
            if r != left - chunk {
                return Err(Error::Failed(format!(
                    "database chunk: expected {} bytes left, got {r}",
                    left - chunk
                )));
            }
            blob.extend_from_slice(&self.db.bytes()[0xc..0xc + chunk]);
            left = r;
        }
        self.db_invoke(DB_END)?;

        // Atomically, so a kill mid-write cannot leave a half blob that the
        // next open would feed to the application.
        let tmp = self.db_path.with_extension("tmp");
        std::fs::write(&tmp, &blob).map_err(|e| Error::Io("write the database", e))?;
        std::fs::rename(&tmp, &self.db_path).map_err(|e| Error::Io("store the database", e))?;
        debug!("stored {size} bytes of templates");
        Ok(())
    }

    fn load_db(&mut self) -> Result<()> {
        let blob = std::fs::read(&self.db_path).map_err(|e| Error::Io("read the database", e))?;

        self.db.words()[2] = 0;
        self.db.words()[3] = 1;
        self.db.words()[4] = blob.len() as u32;
        let r = self.db_invoke(DB_BEGIN)?;
        if r != 0 {
            return Err(Error::Ta(0x40f, r as i32));
        }

        let mut done = 0;
        while done < blob.len() {
            let chunk = self.db_chunk(blob.len() - done);
            self.db.bytes()[0xc..0xc + chunk].copy_from_slice(&blob[done..done + chunk]);
            self.db.words()[2] = chunk as u32;
            let left = blob.len() - done - chunk;
            let r = self.db_invoke(DB_WRITE)? as usize;
            if r != left {
                return Err(Error::Failed(format!(
                    "database chunk: expected {left} bytes left, got {r}"
                )));
            }
            done += chunk;
        }
        self.db_invoke(DB_END)?;
        debug!("loaded {} bytes of templates", blob.len());
        Ok(())
    }

    // ---- touches ----

    /// Arm finger detect, once. Stock then blocks on the sensor's own IRQ
    /// line; we have no node for it, so the capture below polls instead.
    fn arm(&mut self) -> Result<()> {
        if !self.armed {
            self.expect(WAIT_FINGER_DOWN, 0)?;
            self.armed = true;
        }
        Ok(())
    }

    /// Poll until a frame the application calls good, and leave the result of
    /// the capture behind for the caller's enrol or identify.
    fn capture(&mut self) -> Result<()> {
        self.arm()?;
        for _ in 0..CAPTURE_POLLS {
            if self.cancel.wait(0) {
                return Err(Error::Cancelled);
            }
            match self.cmd(CAPTURE_IMAGE, 0)? {
                0 | ST_FINGER_PRESENT => return Ok(()),
                ST_FINGER_LOST | ERR_FINGER_NOT_STABLE => {}
                // A frame that reached the application but missed one of its
                // floors; it does not say which.
                _ => return Err(Error::Retry(Retry::CenterFinger)),
            }
            std::thread::sleep(std::time::Duration::from_millis(60));
        }
        Err(Error::Retry(Retry::NoFinger))
    }

    /// Wait for the finger to come off, so the next capture is a new touch,
    /// then re-arm.
    fn wait_lift(&mut self) {
        for _ in 0..CAPTURE_POLLS {
            match self.cmd(CAPTURE_IMAGE, 0) {
                Ok(0) | Ok(ST_FINGER_PRESENT) => {}
                _ => break,
            }
            std::thread::sleep(std::time::Duration::from_millis(40));
        }
        self.armed = false;
    }

    // ---- the operations the daemon asks for ----

    pub fn list(&mut self) -> Result<Vec<u32>> {
        // buf[2] carries the capacity in and the count out; zero in is
        // answered with PARAMETER.
        let r = self.cmd(GET_FINGER_IDS, 25)?;
        if r != 0 {
            return Err(Error::Ta(0xb09, r as i32));
        }
        let words = self.buf.words();
        let count = words[2].min(25) as usize;
        let fingers = words[3..3 + count].to_vec();
        debug!("templates: {fingers:?}");
        Ok(fingers)
    }

    pub fn delete(&mut self, finger: u32) -> Result<()> {
        self.expect(DELETE_TEMPLATE, finger)?;
        self.store_db()
    }

    /// A HardwareAuthToken from the gatekeeper trustlet, which the application
    /// demands before it will add a finger.
    fn authorise_enrol(&mut self) -> Result<()> {
        let challenge = {
            let r = self.cmd(GET_ENROL_CHALLENGE, 0)?;
            if r != 0 {
                return Err(Error::Ta(0x302, r as i32));
            }
            let b = self.buf.bytes();
            u64::from_le_bytes(b[8..16].try_into().unwrap())
        };

        let binary = std::fs::read(&self.gk).map_err(|e| Error::Io("read the gatekeeper", e))?;
        let mut gk = self
            .tee
            .open_trustlet(&binary, GK_TCI_LEN)
            .map_err(|e| Error::Io("open the gatekeeper trustlet", e))?;
        let mut password = self
            .tee
            .map(&gk, 4096)
            .map_err(|e| Error::Io("map the password", e))?;
        password.bytes()[..4].copy_from_slice(GK_PASSWORD);
        let mut handle_buf = self
            .tee
            .map(&gk, 4096)
            .map_err(|e| Error::Io("map the handle", e))?;

        let run = |tee: &Tee, gk: &mut Session, what: &'static str| -> Result<()> {
            tee.transact(gk, TIMEOUT_MS)
                .map_err(|e| Error::Io(what, e))?;
            match gk.get_u32(4) {
                0 => Ok(()),
                r => Err(Error::Failed(format!("{what}: gatekeeper answered {r:#x}"))),
            }
        };

        // enroll(password) -> handle
        gk.tci()[..GK_TCI_LEN].fill(0);
        gk.put_u32(0, 1);
        gk.put_u32(0x20, password.sva());
        gk.put_u32(0x24, 4);
        run(&self.tee, &mut gk, "gatekeeper enroll")?;
        let handle: Vec<u8> = gk.tci()[0xc..0xc + GK_HANDLE_LEN].to_vec();

        // verify(uid, challenge, handle, password) -> token
        handle_buf.bytes()[..GK_HANDLE_LEN].copy_from_slice(&handle);
        gk.tci()[..GK_TCI_LEN].fill(0);
        gk.put_u32(0, 2);
        gk.tci()[0x10..0x18].copy_from_slice(&challenge.to_le_bytes());
        gk.put_u32(0x18, handle_buf.sva());
        gk.put_u32(0x1c, GK_HANDLE_LEN as u32);
        gk.put_u32(0x20, password.sva());
        gk.put_u32(0x24, 4);
        run(&self.tee, &mut gk, "gatekeeper verify")?;
        let token: Vec<u8> = gk.tci()[0x11..0x11 + GK_TOKEN_LEN].to_vec();

        // authorize_enrol(token): the application wants the buffer length cut
        // to the header plus the token, not the whole mapping.
        self.buf.bytes()[..BUF_LEN].fill(0);
        {
            let words = self.buf.words();
            words[0] = 3;
            words[1] = 3;
            words[2] = GK_TOKEN_LEN as u32;
        }
        self.buf.bytes()[0xc..0xc + GK_TOKEN_LEN].copy_from_slice(&token);
        let sva = self.buf.sva();
        match self.invoke(sva, (0xc + GK_TOKEN_LEN) as u32, (3, 3))? {
            0 => Ok(()),
            r => Err(Error::Ta(0x303, r as i32)),
        }
    }

    pub fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<u32> {
        let before = self.list()?;
        self.authorise_enrol()?;
        self.expect(BEGIN_ENROL, 0)?;

        let mut taken = 0;
        let mut touches = 0;
        let mut stage = 0;
        loop {
            if touches >= MAX_TOUCHES {
                return Err(Error::Failed(format!(
                    "the application took {taken} of the finger in {touches} touches \
                     and wanted more; it only counts touches covering new ground, \
                     so move the finger between them"
                )));
            }
            touches += 1;

            progress(Progress::FingerNeeded);
            match self.capture() {
                Ok(()) => {}
                Err(Error::Retry(r)) => {
                    progress(Progress::Retry(r));
                    continue;
                }
                Err(e) => return Err(e),
            }

            let r = self.cmd(DO_ENROL, 0)?;
            self.wait_lift();
            match r {
                // The last sample answers 0, not ENROLL_PROGRESS, and any
                // call after that is refused with STATE.
                0 => break,
                ST_ENROLL_PROGRESS => {
                    taken += 1;
                    let n = (taken * crate::device::ENROLL_STAGES / FPC_SAMPLES).max(1);
                    if n > stage {
                        stage = n;
                        progress(Progress::Stage(n));
                    }
                }
                r if r & ERR_PARAMETER_MASK == ERR_PARAMETER => {
                    progress(Progress::Retry(Retry::CenterFinger))
                }
                _ => progress(Progress::Retry(Retry::RemoveFinger)),
            }
        }

        self.expect(END_ENROL, 0)?;
        self.store_db()?;

        self.list()?
            .into_iter()
            .find(|f| !before.contains(f))
            .ok_or_else(|| Error::Failed("the enrolment stored no new finger".into()))
    }

    /// The matched finger, or None when the application knows none of them.
    pub fn identify(&mut self, progress: &mut dyn FnMut(Progress)) -> Result<Option<u32>> {
        let stored = self.list()?;
        // fprintd identifies before enrolling to look for duplicates; with an
        // empty store that needs no touch.
        if stored.is_empty() {
            return Ok(None);
        }

        self.expect(BEGIN_IDENTIFY, 0)?;
        progress(Progress::FingerNeeded);
        self.capture()?;
        let r = self.cmd(DO_IDENTIFY, 0)?;
        let (finger, update) = {
            let words = self.buf.words();
            (words[2], words[6])
        };
        self.wait_lift();
        if r != 0 {
            return Err(Error::Ta(0xb05, r as i32));
        }
        if finger == 0 {
            return Ok(None);
        }
        // A word read from the wrong place must not pass as a match against a
        // finger that is not there.
        if !stored.contains(&finger) {
            debug!("the application matched {finger:#x}, which it does not list");
            return Ok(None);
        }
        // The application asks for the database back when a match improved a
        // template; dropping it only loses the improvement.
        if update != 0 {
            if let Err(e) = self.store_db() {
                debug!("the improved template was not stored: {e}");
            }
        }
        Ok(Some(finger))
    }
}
