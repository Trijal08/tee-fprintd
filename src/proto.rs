// SPDX-License-Identifier: LGPL-2.1-or-later
//! The FocalTech trusted application's message protocol.
//!
//! Every message is a 16-byte header followed by a payload of a length the
//! application fixes per command:
//!
//! ```text
//! +0x00  u32  command
//! +0x04  u32  payload length
//! +0x08  8 bytes the client leaves zero
//! +0x10  payload
//! ```
//!
//! The application answers in the same buffer: it writes its result at +0x08
//! of the header and sets bit 31 of the command to say it did. Its log arrives
//! in a second, output-only buffer.

pub const HEADER_SIZE: usize = 0x10;
pub const ANSWERED: u32 = 0x8000_0000;

pub const CMD_INIT: u32 = 0x1004;
pub const CMD_INIT_SPI: u32 = 0x1006;
/// The bus stays open for as long as the application is loaded, which
/// outlives any client, and a second INIT_SPI answers -5. A client that opened
/// the bus has to give it back, or it is the last one that ever gets it.
pub const CMD_FREE_SPI: u32 = 0x1007;
pub const CMD_SET_SPI_SPEED: u32 = 0x1008;
pub const CMD_PROBE_DEVICE: u32 = 0x100a;
pub const CMD_INIT_DEVICE: u32 = 0x100b;
pub const CMD_SYNC_CONFIG: u32 = 0x100d;
/// Not optional: the only caller of the application's statistics setup, and
/// enrolment writes into that object unconditionally. Without it the first
/// enrol touch is a null write and the application takes a data abort.
pub const CMD_SYNC_STATISTICS: u32 = 0x100e;
pub const CMD_START_SCANNING: u32 = 0x1012;
pub const CMD_CAPTURE_IMAGE: u32 = 0x1013;
pub const CMD_SAVE_DATA: u32 = 0x1014;
pub const CMD_REPORT_EVENT: u32 = 0x1017;
pub const CMD_WORK_MODE: u32 = 0x101f;

pub const CMD_PRE_ENROLL: u32 = 0x2000;
pub const CMD_ENROLL: u32 = 0x2001;
pub const CMD_POST_ENROLL: u32 = 0x2002;
pub const CMD_CANCEL: u32 = 0x2004;
pub const CMD_ENUMERATE: u32 = 0x2005;
pub const CMD_REMOVE: u32 = 0x2006;
pub const CMD_SET_ACTIVE_GROUP: u32 = 0x2007;
pub const CMD_AUTHENTICATE: u32 = 0x2008;

/// Payload lengths, as the vendor client's own table gives them. The
/// application checks the header length against this, so a command has to be
/// sent at exactly this length however much room its answer needs.
/// SYNC_CONFIG and SET_ACTIVE_GROUP are sized by their caller.
pub fn payload_size(command: u32) -> usize {
    match command {
        CMD_SET_SPI_SPEED | CMD_SAVE_DATA | CMD_WORK_MODE | CMD_ENUMERATE => 4,
        CMD_PROBE_DEVICE => 1,
        CMD_SYNC_STATISTICS => 0x230,
        CMD_START_SCANNING => 0x30,
        CMD_CAPTURE_IMAGE => 0x24,
        CMD_REPORT_EVENT => 0x2e0,
        CMD_ENROLL => 0x4a,
        CMD_REMOVE => 8,
        CMD_AUTHENTICATE => 0x0e,
        _ => 0,
    }
}

/// Chip modes for WORK_MODE. After START_SCANNING the sensor images but does
/// not detect; the interrupt never moves until DOWN_DETECT is set.
pub const MODE_DOWN_DETECT: u32 = 1;

/// REPORT_EVENT tells the application what happened. The matching or
/// enrolment sampling happens inside this call, not in the capture.
pub const EVENT_FINGER_DOWN: u32 = 5;

pub const IDENTIFY_MATCHED: u32 = 0;
/// Comes with invoke result -11, which on the matching path means "not a
/// finger I know", not an error.
pub const IDENTIFY_UNKNOWN: u32 = 2;
pub const ARMED_IDENTIFY: u32 = 2;

/// SAVE_DATA takes a mask. Zero saves only calibration and silently drops the
/// templates, which looks like success until the next boot.
pub const SAVE_ALL: u32 = 0x6000_0000;

pub fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
    buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
}

pub fn get_u32(buf: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(buf[offset..offset + 4].try_into().unwrap())
}

pub fn build_event(payload: &mut [u8; 0x2e0], event: u32) {
    payload.fill(0);
    put_u32(payload, 0x04, event);
    // A flag word the vendor's event thread always fills; meaning unknown.
    put_u32(payload, 0x2d8, 4);
}

/// What the application writes back over a REPORT_EVENT payload.
///
/// Not the `fid, gid, rem` triple the vendor HAL logs: read against a live
/// application, the outcome has to be interpreted against `armed`:
///
/// ```text
/// armed 1 (enrolling)      outcome 1, result 0     sample taken
/// armed 2 (authenticating) outcome 0, result 0     matched
/// armed 2 (authenticating) outcome 2, result -11   no match
/// ```
///
/// `remaining` (+0x24) is how much of the finger enrolment still wants. It
/// only falls for touches covering new ground; stopping before zero saves an
/// unfinished template that matches nothing. `finger` (+0x10) is written only
/// on a match. From +0x38 sits the hw_auth_token; never read or log it.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct EventResult {
    pub outcome: u32,
    pub event: u32,
    pub armed: u32,
    pub reserved: u32,
    pub finger: u32,
    pub remaining: u32,
}

pub fn parse_event(payload: &[u8]) -> EventResult {
    if payload.len() < 0x28 {
        return EventResult::default();
    }
    EventResult {
        outcome: get_u32(payload, 0x00),
        event: get_u32(payload, 0x04),
        armed: get_u32(payload, 0x08),
        reserved: get_u32(payload, 0x0c),
        finger: get_u32(payload, 0x10),
        remaining: get_u32(payload, 0x24),
    }
}

/// CAPTURE_IMAGE's descriptor. `hw_reset` resets and recalibrates before
/// scanning, which takes long enough that a finger placed at a prompt is gone
/// before the sensor samples.
pub fn build_capture(payload: &mut [u8; 0x24], hw_reset: bool) {
    payload.fill(0);
    put_u32(payload, 0x00, hw_reset as u32);
    put_u32(payload, 0x0c, 1); // frames to acquire
    put_u32(payload, 0x10, 1);
    put_u32(payload, 0x1c, 0xc004_0002); // a fixed constant in .rodata
}

/// A group id, then the store path the application names its objects under.
/// Nothing can be enumerated or enrolled until a group is active.
pub fn build_set_active_group(group: u32, path: &str) -> Vec<u8> {
    let mut payload = group.to_ne_bytes().to_vec();
    payload.extend_from_slice(path.as_bytes());
    payload.push(0);
    payload
}

/// REMOVE names the group first, then the finger. With the finger alone in the
/// first word the application answers -200 and deletes nothing.
pub fn build_remove(group: u32, finger: u32) -> [u8; 8] {
    let mut payload = [0; 8];
    put_u32(&mut payload, 0, group);
    put_u32(&mut payload, 4, finger);
    payload
}

/// A count, then eight bytes per entry: the id, then a word left zero. A
/// stride of four survives every test with one finger enrolled and reads the
/// second finger's id out of the first one's padding.
pub fn parse_enumerate(payload: &[u8]) -> Vec<u32> {
    if payload.len() < 8 {
        return Vec::new();
    }
    let count = get_u32(payload, 0) as usize;
    (0..count)
        .map(|i| 8 + i * 8)
        .take_while(|&offset| offset + 4 <= payload.len())
        .map(|offset| get_u32(payload, offset))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerate_uses_eight_byte_stride() {
        let mut p = [0u8; 0x40];
        put_u32(&mut p, 0, 2);
        put_u32(&mut p, 8, 111);
        put_u32(&mut p, 16, 222);
        assert_eq!(parse_enumerate(&p), vec![111, 222]);
    }

    #[test]
    fn enumerate_stops_at_buffer_end() {
        let mut p = [0u8; 0x18];
        put_u32(&mut p, 0, 100);
        assert_eq!(parse_enumerate(&p).len(), 2);
    }

    #[test]
    fn event_round_trip() {
        let mut p = [0u8; 0x2e0];
        build_event(&mut p, EVENT_FINGER_DOWN);
        assert_eq!(get_u32(&p, 0x2d8), 4);
        put_u32(&mut p, 0x08, ARMED_IDENTIFY);
        put_u32(&mut p, 0x10, 42);
        put_u32(&mut p, 0x24, 3);
        let r = parse_event(&p);
        assert_eq!((r.event, r.armed, r.finger, r.remaining), (5, 2, 42, 3));
    }

    #[test]
    fn active_group_layout() {
        let p = build_set_active_group(7, "/x");
        assert_eq!(p, [7, 0, 0, 0, b'/', b'x', 0]);
    }
}
