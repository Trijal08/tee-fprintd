// SPDX-License-Identifier: LGPL-2.1-or-later
//! net.reactivated.Fprint, as fprintd serves it.
//!
//! The main thread owns the bus. One worker thread owns the device, since
//! every device call blocks, and reports back over a channel the main loop
//! drains. The application enrols without proof of authentication (see
//! device::DEFAULT_CONFIG), so the polkit checks here are the only gate.

use crate::device::{self, Device, Progress, Retry};
use crate::sensor::Cancel;
use crate::store::Store;
use dbus::arg::Variant;
use dbus::blocking::Connection;
use dbus::channel::MatchingReceiver;
use dbus::message::MatchRule;
use dbus::{Message, MethodErr};
use dbus_crossroads::{Context, Crossroads};
use std::collections::HashMap;
use std::error::Error;
use std::ffi::{CStr, CString};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const BUS_NAME: &str = "net.reactivated.Fprint";
const MANAGER_PATH: &str = "/net/reactivated/Fprint/Manager";
const DEVICE_PATH: &str = "/net/reactivated/Fprint/Device/0";
const DEVICE_IFACE: &str = "net.reactivated.Fprint.Device";

const LOGIND: &str = "org.freedesktop.login1";
const LOGIND_PATH: &str = "/org/freedesktop/login1";
const LOGIND_MANAGER: &str = "org.freedesktop.login1.Manager";

const VERIFY: &str = "net.reactivated.fprint.device.verify";
const ENROLL: &str = "net.reactivated.fprint.device.enroll";
const SETUSERNAME: &str = "net.reactivated.fprint.device.setusername";

const FINGERS: [&str; 10] = [
    "left-thumb",
    "left-index-finger",
    "left-middle-finger",
    "left-ring-finger",
    "left-little-finger",
    "right-thumb",
    "right-index-finger",
    "right-middle-finger",
    "right-ring-finger",
    "right-little-finger",
];

enum Cmd {
    Open,
    Close,
    Delete(Vec<u32>),
    Enroll { replace: Option<u32> },
    Verify(Vec<u32>),
}

enum Event {
    Verify(String, bool),
    Enroll(String, bool),
    Enrolled(u32),
    /// Exactly one per command, after everything else it sends.
    Done(Result<(), String>),
}

fn retry_name(r: Retry) -> &'static str {
    match r {
        Retry::NoFinger => "retry-scan",
        Retry::TooShort => "swipe-too-short",
        Retry::CenterFinger => "finger-not-centered",
        Retry::RemoveFinger => "remove-and-retry",
    }
}

/// What the worker needs from a sensor; a fake stands in for it in tests.
pub trait Backend {
    fn delete(&mut self, id: u32) -> device::Result<()>;
    fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> device::Result<u32>;
    fn identify(&mut self) -> device::Result<Option<u32>>;
}

impl Backend for Device {
    fn delete(&mut self, id: u32) -> device::Result<()> {
        Device::delete(self, id)
    }
    fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> device::Result<u32> {
        Device::enroll(self, progress)
    }
    fn identify(&mut self) -> device::Result<Option<u32>> {
        Device::identify(self, &mut |_| {})
    }
}

impl Backend for crate::fpc::Fpc {
    fn delete(&mut self, id: u32) -> device::Result<()> {
        crate::fpc::Fpc::delete(self, id)
    }
    fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> device::Result<u32> {
        crate::fpc::Fpc::enroll(self, progress)
    }
    fn identify(&mut self) -> device::Result<Option<u32>> {
        crate::fpc::Fpc::identify(self, &mut |_| {})
    }
}

impl Backend for crate::komodo::Komodo {
    fn delete(&mut self, id: u32) -> device::Result<()> {
        crate::komodo::Komodo::delete(self, id)
    }
    fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> device::Result<u32> {
        crate::komodo::Komodo::enroll(self, progress)
    }
    fn identify(&mut self) -> device::Result<Option<u32>> {
        crate::komodo::Komodo::identify(self, &mut |_| {})
    }
}

pub type Opener = Box<dyn FnMut() -> device::Result<Box<dyn Backend>> + Send>;

fn worker(mut open: Opener, cmds: Receiver<Cmd>, events: Sender<Event>) {
    let mut device: Option<Box<dyn Backend>> = None;
    let send = |e| {
        let _ = events.send(e);
    };

    for cmd in cmds {
        let result = match (cmd, device.as_mut()) {
            (Cmd::Open, _) => {
                device = None;
                open().map(|d| device = Some(d))
            }
            (Cmd::Close, _) => {
                device = None;
                Ok(())
            }
            (_, None) => Err(device::Error::Failed("device is not open".into())),
            (Cmd::Delete(ids), Some(d)) => ids.into_iter().try_for_each(|id| d.delete(id)),
            (Cmd::Enroll { replace }, Some(d)) => {
                let mut stages = 0;
                let outcome = d.enroll(&mut |p| match p {
                    // The application's progress can jump several stages on
                    // one touch; clients count signals.
                    Progress::Stage(n) => {
                        for _ in stages..n {
                            send(Event::Enroll("enroll-stage-passed".into(), false));
                        }
                        stages = stages.max(n);
                    }
                    Progress::Retry(Retry::NoFinger) | Progress::FingerNeeded => {}
                    Progress::Retry(r) => {
                        send(Event::Enroll(format!("enroll-{}", retry_name(r)), false))
                    }
                });
                match outcome {
                    Ok(id) => {
                        send(Event::Enrolled(id));
                        // Drop the template this one replaces before saying
                        // the enrolment is complete: clients release the
                        // device on "enroll-completed", and a release
                        // cancels whatever is still running, which left the
                        // old template behind in the application, matching
                        // but owned by no finger.
                        let replaced = match replace {
                            Some(old) if old != id => d.delete(old),
                            _ => Ok(()),
                        };
                        send(Event::Enroll("enroll-completed".into(), true));
                        replaced
                    }
                    Err(device::Error::Cancelled) => Ok(()),
                    Err(e) => {
                        send(Event::Enroll("enroll-failed".into(), true));
                        Err(e)
                    }
                }
            }
            (Cmd::Verify(allowed), Some(d)) => loop {
                match d.identify() {
                    Ok(Some(id)) if allowed.contains(&id) => {
                        send(Event::Verify("verify-match".into(), true));
                        break Ok(());
                    }
                    Ok(_) => {
                        send(Event::Verify("verify-no-match".into(), true));
                        break Ok(());
                    }
                    Err(device::Error::Retry(Retry::NoFinger)) => {}
                    Err(device::Error::Retry(r)) => {
                        send(Event::Verify(format!("verify-{}", retry_name(r)), false))
                    }
                    Err(device::Error::Cancelled) => break Ok(()),
                    Err(e) => {
                        send(Event::Verify("verify-unknown-error".into(), true));
                        break Err(e);
                    }
                }
            },
        };
        if let Err(e) = &result {
            eprintln!("tee-fprintd: {e}");
        }
        send(Event::Done(result.map_err(|e| e.to_string())));
    }
}

enum Action {
    /// The template ids that count as a match, kept to restart after resume.
    Verify(Vec<u32>),
    Enroll {
        finger: String,
    },
}

struct Claim {
    sender: String,
    user: String,
}

struct State {
    store: Store,
    claim: Option<Claim>,
    action: Option<Action>,
    busy: bool,
    /// The current action has sent its final status.
    finished: bool,
    worker: Sender<Cmd>,
    events: Receiver<Event>,
    cancel: Arc<Cancel>,
    /// For calls made while handling a message on the main connection.
    bus: Connection,
}

fn fprint_err(name: &str, msg: impl Into<String>) -> MethodErr {
    (format!("net.reactivated.Fprint.Error.{name}"), msg.into()).into()
}

fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out = std::ptr::null_mut();
    unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut out) };
    if out.is_null() {
        return None;
    }
    Some(
        unsafe { CStr::from_ptr(pwd.pw_name) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn user_exists(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut out = std::ptr::null_mut();
    unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr(),
            buf.len(),
            &mut out,
        )
    };
    !out.is_null()
}

fn sender(ctx: &Context) -> String {
    ctx.message()
        .sender()
        .map(|s| s.to_string())
        .unwrap_or_default()
}

impl State {
    fn caller_uid(&self, sender: &str) -> Result<u32, MethodErr> {
        let (uid,): (u32,) = self
            .bus
            .with_proxy(
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                Duration::from_secs(5),
            )
            .method_call("org.freedesktop.DBus", "GetConnectionUnixUser", (sender,))?;
        Ok(uid)
    }

    fn authorized(&self, sender: &str, action: &str) -> bool {
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Variant(sender))]),
        );
        // ponytail: blocks the bus while polkit asks for a password; move to an
        // async call if a second client ever needs service during that.
        type Reply = ((bool, bool, HashMap<String, String>),);
        let reply: Result<Reply, _> = self
            .bus
            .with_proxy(
                "org.freedesktop.PolicyKit1",
                "/org/freedesktop/PolicyKit1/Authority",
                Duration::from_secs(300),
            )
            .method_call(
                "org.freedesktop.PolicyKit1.Authority",
                "CheckAuthorization",
                (subject, action, HashMap::<&str, &str>::new(), 1u32, ""),
            );
        matches!(reply, Ok(((true, _, _),)))
    }

    /// Passes if the caller holds any one of `actions`.
    fn check(&self, sender: &str, actions: &[&str]) -> Result<(), MethodErr> {
        if self.caller_uid(sender)? == 0 || actions.iter().any(|a| self.authorized(sender, a)) {
            return Ok(());
        }
        Err(fprint_err(
            "PermissionDenied",
            format!("not authorized for {}", actions.join(" or ")),
        ))
    }

    /// An empty name, or the caller's own, means the caller.
    fn resolve_user(&self, sender: &str, username: &str) -> Result<String, MethodErr> {
        let own = user_name(self.caller_uid(sender)?)
            .ok_or_else(|| fprint_err("Internal", "caller has no user name"))?;
        if username.is_empty() || username == own {
            return Ok(own);
        }
        self.check(sender, &[SETUSERNAME])?;
        if !user_exists(username) {
            return Err(fprint_err("Internal", format!("no user {username}")));
        }
        Ok(username.to_owned())
    }

    fn claimed_user(&self, sender: &str) -> Result<String, MethodErr> {
        match &self.claim {
            Some(c) if c.sender == sender => Ok(c.user.clone()),
            _ => Err(fprint_err(
                "ClaimDevice",
                "device was not claimed by this client",
            )),
        }
    }

    fn start(&mut self, cmd: Cmd) {
        self.busy = true;
        if matches!(cmd, Cmd::Verify(_) | Cmd::Enroll { .. }) {
            self.finished = false;
        }
        let _ = self.worker.send(cmd);
    }

    fn run(&mut self, cmd: Cmd) -> Result<(), String> {
        self.start(cmd);
        self.wait_done(None)
    }

    /// Without a connection, status signals arriving meanwhile are dropped:
    /// whoever was listening has stopped, or never started anything.
    fn wait_done(&mut self, conn: Option<&Connection>) -> Result<(), String> {
        let result = loop {
            match self.events.recv() {
                Ok(Event::Done(r)) => break r,
                Ok(event @ (Event::Verify(..) | Event::Enroll(..))) => {
                    if let Some(conn) = conn {
                        self.dispatch(event, conn);
                    }
                }
                Ok(Event::Enrolled(id)) => self.enrolled(id),
                Err(_) => break Err("worker is gone".into()),
            }
        };
        self.busy = false;
        result
    }

    fn stop(&mut self) {
        if self.busy {
            self.cancel.trigger();
            let _ = self.wait_done(None);
        }
        // The operation may have finished on its own before the trigger.
        self.cancel.clear();
        self.action = None;
    }

    fn release(&mut self) {
        self.stop();
        if self.claim.take().is_some() {
            let _ = self.run(Cmd::Close);
        }
    }

    fn enrolled(&mut self, id: u32) {
        if let (Some(claim), Some(Action::Enroll { finger })) = (&self.claim, &self.action) {
            self.store.set(&claim.user, finger, id);
            if let Err(e) = self.store.save() {
                eprintln!("tee-fprintd: saving the print store: {e}");
            }
        }
    }

    /// Forget the fingers and delete their templates, opening the device for
    /// the purpose if nobody holds it.
    fn delete(&mut self, sender: &str, user: &str, finger: Option<&str>) -> Result<(), MethodErr> {
        self.idle()?;
        let claimed_by_other = self.claim.as_ref().is_some_and(|c| c.sender != sender);
        if claimed_by_other {
            return Err(fprint_err(
                "AlreadyInUse",
                "device is claimed by another client",
            ));
        }
        let ids = self.store.remove(user, finger);
        if let Some(finger) = finger.filter(|_| ids.is_empty()) {
            return Err(fprint_err(
                "NoEnrolledPrints",
                format!("{finger} is not enrolled"),
            ));
        }
        if let Err(e) = self.store.save() {
            return Err(fprint_err("PrintsNotDeleted", e.to_string()));
        }
        if ids.is_empty() {
            return Ok(());
        }
        let result = if self.claim.is_some() {
            self.run(Cmd::Delete(ids))
        } else {
            let r = self.run(Cmd::Open).and_then(|_| self.run(Cmd::Delete(ids)));
            let _ = self.run(Cmd::Close);
            r
        };
        result.map_err(|e| fprint_err("PrintsNotDeletedFromDevice", e))
    }

    fn idle(&self) -> Result<(), MethodErr> {
        match self.action {
            Some(_) => Err(fprint_err(
                "AlreadyInUse",
                "an action is already in progress",
            )),
            None => Ok(()),
        }
    }

    fn dispatch(&mut self, event: Event, conn: &Connection) {
        match event {
            Event::Verify(r, done) => {
                self.finished |= done;
                emit(conn, "VerifyStatus", r, done)
            }
            Event::Enroll(r, done) => {
                self.finished |= done;
                emit(conn, "EnrollStatus", r, done)
            }
            Event::Enrolled(id) => self.enrolled(id),
            Event::Done(_) => self.busy = false,
        }
    }

    /// The sensor may lose power across a suspend, so a claimed device is
    /// closed before it and brought up again after.
    fn suspend(&mut self, conn: &Connection) {
        if self.busy {
            self.cancel.trigger();
            // A result that beat the suspend still goes out.
            let _ = self.wait_done(Some(conn));
        }
        self.cancel.clear();
        if self.claim.is_some() {
            let _ = self.run(Cmd::Close);
        }
    }

    /// A verification picks up where it was; an enrolment cannot, since its
    /// staged template lived in the application across the suspend.
    fn resume(&mut self, conn: &Connection) {
        if self.claim.is_none() {
            return;
        }
        let interrupted = !self.finished;
        let opened = self.run(Cmd::Open);
        match (&self.action, opened) {
            _ if !interrupted => {}
            (Some(Action::Verify(ids)), Ok(())) => {
                let ids = ids.clone();
                self.start(Cmd::Verify(ids));
            }
            (Some(Action::Verify(_)), Err(_)) => {
                emit(conn, "VerifyStatus", "verify-unknown-error".into(), true)
            }
            (Some(Action::Enroll { .. }), _) => {
                emit(conn, "EnrollStatus", "enroll-failed".into(), true)
            }
            (None, _) => {}
        }
    }
}

fn emit(conn: &Connection, name: &str, result: String, done: bool) {
    let msg = Message::signal(&DEVICE_PATH.into(), &DEVICE_IFACE.into(), &name.into())
        .append2(result, done);
    let _ = dbus::channel::Sender::send(conn, msg);
}

/// A logind delay lock, so the device is closed before the system sleeps.
/// Closing the fd lets the suspend go ahead.
fn inhibit(bus: &Connection) -> Option<dbus::arg::OwnedFd> {
    bus.with_proxy(LOGIND, LOGIND_PATH, Duration::from_secs(5))
        .method_call(
            LOGIND_MANAGER,
            "Inhibit",
            (
                "sleep",
                "tee-fprintd",
                "Close the fingerprint sensor",
                "delay",
            ),
        )
        .map(|(fd,): (dbus::arg::OwnedFd,)| fd)
        .ok()
}

type Shared = Arc<Mutex<State>>;

fn valid_finger(finger: &str) -> Result<&str, MethodErr> {
    FINGERS
        .iter()
        .find(|f| **f == finger)
        .copied()
        .ok_or_else(|| {
            fprint_err(
                "InvalidFingername",
                format!("invalid finger name '{finger}'"),
            )
        })
}

fn register_device(cr: &mut Crossroads, state: Shared) {
    let iface = cr.register(DEVICE_IFACE, |b| {
        b.signal::<(String,), _>("VerifyFingerSelected", ("finger_name",));
        b.signal::<(String, bool), _>("VerifyStatus", ("result", "done"));
        b.signal::<(String, bool), _>("EnrollStatus", ("result", "done"));

        b.property("name")
            .get(|_, _: &mut Shared| Ok(device::name().to_owned()));
        b.property("num-enroll-stages").get(|_, s: &mut Shared| {
            let claimed = s.lock().unwrap().claim.is_some();
            Ok(if claimed {
                device::ENROLL_STAGES as i32
            } else {
                -1
            })
        });
        b.property("scan-type").get(|_, _| Ok("press".to_owned()));
        // ponytail: never reported; wire to Progress::FingerNeeded with
        // PropertiesChanged if a client turns out to rely on them.
        b.property("finger-present").get(|_, _| Ok(false));
        b.property("finger-needed").get(|_, _| Ok(false));

        b.method(
            "Claim",
            ("username",),
            (),
            |ctx, s: &mut Shared, (username,): (String,)| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                if s.claim.is_some() {
                    return Err(fprint_err("AlreadyInUse", "device is already claimed"));
                }
                let user = s.resolve_user(&sender, &username)?;
                s.check(&sender, &[VERIFY, ENROLL])?;
                s.run(Cmd::Open).map_err(|e| fprint_err("Internal", e))?;
                s.claim = Some(Claim { sender, user });
                Ok(())
            },
        );

        b.method("Release", (), (), |ctx, s: &mut Shared, (): ()| {
            let mut s = s.lock().unwrap();
            s.claimed_user(&sender(ctx))?;
            s.release();
            Ok(())
        });

        b.method(
            "ListEnrolledFingers",
            ("username",),
            ("enrolled_fingers",),
            |ctx, s: &mut Shared, (username,): (String,)| {
                let sender = sender(ctx);
                let s = s.lock().unwrap();
                let user = s.resolve_user(&sender, &username)?;
                s.check(&sender, &[VERIFY])?;
                let fingers: Vec<String> =
                    s.store.fingers(&user).map(|e| e.finger.clone()).collect();
                if fingers.is_empty() {
                    return Err(fprint_err(
                        "NoEnrolledPrints",
                        format!("{user} has no prints"),
                    ));
                }
                Ok((fingers,))
            },
        );

        b.method(
            "DeleteEnrolledFingers",
            ("username",),
            (),
            |ctx, s: &mut Shared, (username,): (String,)| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                let user = s.resolve_user(&sender, &username)?;
                s.check(&sender, &[ENROLL])?;
                s.delete(&sender, &user, None)
            },
        );

        b.method(
            "DeleteEnrolledFingers2",
            (),
            (),
            |ctx, s: &mut Shared, (): ()| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                let user = s.claimed_user(&sender)?;
                s.check(&sender, &[ENROLL])?;
                s.delete(&sender, &user, None)
            },
        );

        b.method(
            "DeleteEnrolledFinger",
            ("finger_name",),
            (),
            |ctx, s: &mut Shared, (finger,): (String,)| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                let user = s.claimed_user(&sender)?;
                s.check(&sender, &[ENROLL])?;
                let finger = valid_finger(&finger)?;
                s.delete(&sender, &user, Some(finger))
            },
        );

        b.method(
            "VerifyStart",
            ("finger_name",),
            (),
            |ctx, s: &mut Shared, (finger,): (String,)| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                let user = s.claimed_user(&sender)?;
                s.check(&sender, &[VERIFY])?;
                s.idle()?;
                let any = finger.is_empty() || finger == "any";
                let finger = if any { "any" } else { valid_finger(&finger)? };
                let ids: Vec<u32> = s
                    .store
                    .fingers(&user)
                    .filter(|e| any || e.finger == finger)
                    .map(|e| e.id)
                    .collect();
                if ids.is_empty() {
                    return Err(fprint_err(
                        "NoEnrolledPrints",
                        format!("{user} has no prints to verify"),
                    ));
                }
                ctx.push_msg(ctx.make_signal("VerifyFingerSelected", (finger,)));
                s.start(Cmd::Verify(ids.clone()));
                s.action = Some(Action::Verify(ids));
                Ok(())
            },
        );

        b.method("VerifyStop", (), (), |ctx, s: &mut Shared, (): ()| {
            let sender = sender(ctx);
            let mut s = s.lock().unwrap();
            s.claimed_user(&sender)?;
            s.check(&sender, &[VERIFY])?;
            if !matches!(s.action, Some(Action::Verify(_))) {
                return Err(fprint_err(
                    "NoActionInProgress",
                    "no verification in progress",
                ));
            }
            s.stop();
            Ok(())
        });

        b.method(
            "EnrollStart",
            ("finger_name",),
            (),
            |ctx, s: &mut Shared, (finger,): (String,)| {
                let sender = sender(ctx);
                let mut s = s.lock().unwrap();
                let user = s.claimed_user(&sender)?;
                s.check(&sender, &[ENROLL])?;
                let finger = valid_finger(&finger)?;
                s.idle()?;
                let replace = s.store.id(&user, finger);
                s.start(Cmd::Enroll { replace });
                s.action = Some(Action::Enroll {
                    finger: finger.to_owned(),
                });
                Ok(())
            },
        );

        b.method("EnrollStop", (), (), |ctx, s: &mut Shared, (): ()| {
            let sender = sender(ctx);
            let mut s = s.lock().unwrap();
            s.claimed_user(&sender)?;
            s.check(&sender, &[ENROLL])?;
            if !matches!(s.action, Some(Action::Enroll { .. })) {
                return Err(fprint_err(
                    "NoActionInProgress",
                    "no enrollment in progress",
                ));
            }
            s.stop();
            Ok(())
        });
    });
    cr.insert(DEVICE_PATH, &[iface], state);
}

fn register_manager(cr: &mut Crossroads, present: bool) {
    let iface = cr.register("net.reactivated.Fprint.Manager", |b| {
        b.method(
            "GetDevices",
            (),
            ("devices",),
            |_, present: &mut bool, (): ()| {
                let devices: Vec<dbus::Path> = if *present {
                    vec![DEVICE_PATH.into()]
                } else {
                    vec![]
                };
                Ok((devices,))
            },
        );
        b.method(
            "GetDefaultDevice",
            (),
            ("device",),
            |_, present: &mut bool, (): ()| {
                if !*present {
                    return Err(fprint_err("NoSuchDevice", "no devices available"));
                }
                Ok((dbus::Path::from(DEVICE_PATH),))
            },
        );
    });
    cr.insert(MANAGER_PATH, &[iface], present);
}

pub fn run() -> Result<(), Box<dyn Error>> {
    let cancel = Arc::new(Cancel::new()?);
    let state_dir =
        std::env::var_os("STATE_DIRECTORY").map_or("/var/lib/tee-fprintd".into(), PathBuf::from);

    let open: Option<Opener> = if let Some(sock) = crate::komodo::Komodo::probe() {
        let cancel = cancel.clone();
        Some(Box::new(move || {
            crate::komodo::Komodo::open(&sock, cancel.clone())
                .map(|d| Box::new(d) as Box<dyn Backend>)
        }) as Opener)
    } else if let Some(ta) = crate::fpc::Fpc::probe() {
        let cancel = cancel.clone();
        let dir = state_dir.clone();
        Some(Box::new(move || {
            crate::fpc::Fpc::open(&ta, &dir, cancel.clone())
                .map(|d| Box::new(d) as Box<dyn Backend>)
        }) as Opener)
    } else if let Some(sysfs) = Device::probe() {
        let cancel = cancel.clone();
        Some(Box::new(move || {
            Device::open(&sysfs, cancel.clone()).map(|d| Box::new(d) as Box<dyn Backend>)
        }) as Opener)
    } else {
        None
    };
    serve(Connection::new_system, open, cancel, &state_dir)
}

/// `open` is None when there is no sensor; the manager then lists nothing.
fn serve(
    connect: impl Fn() -> Result<Connection, dbus::Error>,
    open: Option<Opener>,
    cancel: Arc<Cancel>,
    state_dir: &Path,
) -> Result<(), Box<dyn Error>> {
    let conn = connect()?;
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let (event_tx, event_rx) = mpsc::channel();

    let mut cr = Crossroads::new();
    register_manager(&mut cr, open.is_some());

    let state = Arc::new(Mutex::new(State {
        store: Store::load(state_dir.join("prints")),
        claim: None,
        action: None,
        busy: false,
        finished: false,
        worker: cmd_tx,
        events: event_rx,
        cancel,
        bus: connect()?,
    }));

    if let Some(open) = open {
        std::thread::spawn(move || worker(open, cmd_rx, event_tx));
        register_device(&mut cr, state.clone());
    }

    // A claimer that drops off the bus releases the device.
    let watched = state.clone();
    conn.add_match(
        MatchRule::new_signal("org.freedesktop.DBus", "NameOwnerChanged")
            .with_sender("org.freedesktop.DBus"),
        move |(name, _old, new): (String, String, String), _, _| {
            let mut s = watched.lock().unwrap();
            if new.is_empty() && s.claim.as_ref().is_some_and(|c| c.sender == name) {
                s.release();
            }
            true
        },
    )?;

    // Handled from the main loop: suspending blocks on the worker, and
    // re-arming calls out on the connection being dispatched.
    let sleep: Arc<Mutex<Option<bool>>> = Arc::default();
    let seen = sleep.clone();
    conn.add_match(
        MatchRule::new_signal(LOGIND_MANAGER, "PrepareForSleep")
            .with_path(LOGIND_PATH)
            .with_sender(LOGIND),
        move |(start,): (bool,), _, _| {
            *seen.lock().unwrap() = Some(start);
            true
        },
    )?;
    let mut inhibitor = inhibit(&conn);

    conn.start_receive(
        MatchRule::new_method_call(),
        Box::new(move |msg, conn| {
            let _ = cr.handle_message(msg, conn);
            true
        }),
    );
    conn.request_name(BUS_NAME, false, true, true)?;

    loop {
        // ponytail: polls the worker channel every 100ms; wake the loop from
        // the worker if status latency ever matters.
        conn.process(Duration::from_millis(100))?;
        let mut s = state.lock().unwrap();
        while let Ok(event) = s.events.try_recv() {
            s.dispatch(event, &conn);
        }
        match sleep.lock().unwrap().take() {
            Some(true) => {
                s.suspend(&conn);
                drop(inhibitor.take());
            }
            Some(false) => {
                s.resume(&conn);
                inhibitor = inhibit(&conn);
            }
            None => {}
        }
    }
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;
