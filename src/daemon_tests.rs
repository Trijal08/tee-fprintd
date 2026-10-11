// SPDX-License-Identifier: LGPL-2.1-or-later
//! The daemon end to end on a private bus, with a scripted sensor and a polkit
//! that answers from a set of granted actions.

use super::*;
use dbus::arg::{AppendAll, PropMap, ReadAll};
use dbus::channel::Channel;
use dbus::message::MessageType;
use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

const TIMEOUT: Duration = Duration::from_secs(5);

fn scratch_dir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tee-fprintd-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Bus {
    child: Child,
    address: String,
    dir: PathBuf,
}

impl Bus {
    fn new() -> Bus {
        let dir = scratch_dir();
        let config = dir.join("bus.conf");
        std::fs::write(
            &config,
            format!(
                r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <listen>unix:path={}/bus</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>"#,
                dir.display()
            ),
        )
        .unwrap();
        let mut child = Command::new("dbus-daemon")
            .arg(format!("--config-file={}", config.display()))
            .args(["--nofork", "--print-address=1"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("dbus-daemon must be on PATH to run these tests");
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        Bus {
            child,
            address: address.trim().to_owned(),
            dir,
        }
    }

    fn connector(&self) -> impl Fn() -> Result<Connection, dbus::Error> + Send + 'static {
        let address = self.address.clone();
        move || {
            let mut channel = Channel::open_private(&address)?;
            channel.register()?;
            Ok(Connection::from(channel))
        }
    }
}

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

enum Touch {
    Match(Option<u32>),
    Retry(Retry),
    Stage(u32),
    Fail,
}

#[derive(Default)]
struct Script {
    stored: Vec<u32>,
    next_id: u32,
    touches: VecDeque<Touch>,
    deleted: Vec<u32>,
    opens: u32,
    open_fails: bool,
    closes: u32,
}

struct Fake {
    script: Arc<Mutex<Script>>,
    cancel: Arc<Cancel>,
}

impl Fake {
    /// Waits for the test to script a touch, as the sensor waits for a finger.
    fn touch(&self) -> device::Result<Touch> {
        loop {
            if let Some(t) = self.script.lock().unwrap().touches.pop_front() {
                return Ok(t);
            }
            if self.cancel.wait(10) {
                return Err(device::Error::Cancelled);
            }
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.script.lock().unwrap().closes += 1;
    }
}

impl Backend for Fake {
    fn delete(&mut self, id: u32) -> device::Result<()> {
        let mut s = self.script.lock().unwrap();
        s.stored.retain(|&i| i != id);
        s.deleted.push(id);
        Ok(())
    }

    fn enroll(&mut self, progress: &mut dyn FnMut(Progress)) -> device::Result<u32> {
        loop {
            match self.touch()? {
                Touch::Stage(n) => {
                    progress(Progress::Stage(n));
                    if n >= device::ENROLL_STAGES {
                        let mut s = self.script.lock().unwrap();
                        s.next_id += 1;
                        let id = s.next_id;
                        s.stored.push(id);
                        return Ok(id);
                    }
                }
                Touch::Retry(r) => progress(Progress::Retry(r)),
                Touch::Fail => return Err(device::Error::Failed("scripted failure".into())),
                Touch::Match(_) => panic!("a match scripted during enrolment"),
            }
        }
    }

    fn identify(&mut self) -> device::Result<Option<u32>> {
        match self.touch()? {
            Touch::Match(id) => Ok(id),
            Touch::Retry(r) => Err(device::Error::Retry(r)),
            Touch::Fail => Err(device::Error::Failed("scripted failure".into())),
            Touch::Stage(_) => panic!("a stage scripted during verification"),
        }
    }
}

fn fake_polkit(bus: &Bus, granted: Arc<Mutex<HashSet<String>>>) {
    let conn = bus.connector()().unwrap();
    conn.request_name("org.freedesktop.PolicyKit1", false, true, true)
        .unwrap();
    let mut cr = Crossroads::new();
    let iface = cr.register("org.freedesktop.PolicyKit1.Authority", |b| {
        b.method(
            "CheckAuthorization",
            (
                "subject",
                "action_id",
                "details",
                "flags",
                "cancellation_id",
            ),
            ("result",),
            |_,
             granted: &mut Arc<Mutex<HashSet<String>>>,
             (_, action, _, _, _): (
                (String, PropMap),
                String,
                HashMap<String, String>,
                u32,
                String,
            )| {
                let yes = granted.lock().unwrap().contains(&action);
                Ok(((yes, false, HashMap::<String, String>::new()),))
            },
        );
    });
    cr.insert("/org/freedesktop/PolicyKit1/Authority", &[iface], granted);
    std::thread::spawn(move || cr.serve(&conn));
}

/// Hands out one end of a pipe per inhibitor, keeping the other to see when
/// the daemon lets go of it. Sleep signals are queued for its own thread to
/// send, since they must come from the connection owning the name.
struct Logind {
    inhibitors: Arc<Mutex<Vec<std::fs::File>>>,
    sleep: Sender<bool>,
}

impl Logind {
    fn new(bus: &Bus) -> Logind {
        let conn = bus.connector()().unwrap();
        conn.request_name(LOGIND, false, true, true).unwrap();
        let inhibitors: Arc<Mutex<Vec<std::fs::File>>> = Arc::default();
        let mut cr = Crossroads::new();
        let iface = cr.register(LOGIND_MANAGER, |b| {
            b.method(
                "Inhibit",
                ("what", "who", "why", "mode"),
                ("fd",),
                |_,
                 kept: &mut Arc<Mutex<Vec<std::fs::File>>>,
                 (what, _, _, mode): (String, String, String, String)| {
                    assert_eq!((what.as_str(), mode.as_str()), ("sleep", "delay"));
                    let mut fds = [0; 2];
                    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
                    use std::os::fd::FromRawFd;
                    kept.lock()
                        .unwrap()
                        .push(unsafe { std::fs::File::from_raw_fd(fds[0]) });
                    Ok((unsafe { dbus::arg::OwnedFd::new(fds[1]) },))
                },
            );
        });
        cr.insert(LOGIND_PATH, &[iface], inhibitors.clone());
        let (sleep, sleeps) = mpsc::channel::<bool>();
        conn.start_receive(
            MatchRule::new_method_call(),
            Box::new(move |msg, conn| {
                let _ = cr.handle_message(msg, conn);
                true
            }),
        );
        std::thread::spawn(move || loop {
            if conn.process(Duration::from_millis(10)).is_err() {
                return;
            }
            while let Ok(start) = sleeps.try_recv() {
                let msg = Message::signal(
                    &LOGIND_PATH.into(),
                    &LOGIND_MANAGER.into(),
                    &"PrepareForSleep".into(),
                )
                .append1(start);
                let _ = dbus::channel::Sender::send(&conn, msg);
            }
        });
        Logind { inhibitors, sleep }
    }

    fn held(&self) -> Vec<bool> {
        use std::os::fd::AsRawFd;
        self.inhibitors
            .lock()
            .unwrap()
            .iter()
            .map(|f| {
                let mut fds = [libc::pollfd {
                    fd: f.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                }];
                // The writer's close shows as a hangup.
                unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) == 0 }
            })
            .collect()
    }
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

struct Harness {
    logind: Logind,
    bus: Bus,
    script: Arc<Mutex<Script>>,
    granted: Arc<Mutex<HashSet<String>>>,
    state_dir: PathBuf,
    me: String,
}

impl Harness {
    fn new() -> Harness {
        Harness::with(true, "")
    }

    /// `prints` seeds the store file before the daemon reads it.
    fn with(present: bool, prints: &str) -> Harness {
        let bus = Bus::new();
        let granted = Arc::new(Mutex::new(HashSet::from(
            [VERIFY, ENROLL, SETUSERNAME].map(String::from),
        )));
        fake_polkit(&bus, granted.clone());
        let logind = Logind::new(&bus);

        let me = user_name(unsafe { libc::getuid() }).unwrap();
        let state_dir = scratch_dir();
        std::fs::write(state_dir.join("prints"), prints.replace("$me", &me)).unwrap();

        let script = Arc::new(Mutex::new(Script::default()));
        let cancel = Arc::new(Cancel::new().unwrap());
        let open = present.then(|| {
            let (script, cancel) = (script.clone(), cancel.clone());
            Box::new(move || {
                let mut s = script.lock().unwrap();
                if s.open_fails {
                    return Err(device::Error::Failed("scripted open failure".into()));
                }
                s.opens += 1;
                Ok(Box::new(Fake {
                    script: script.clone(),
                    cancel: cancel.clone(),
                }) as Box<dyn Backend>)
            }) as Opener
        });
        let connect = bus.connector();
        let dir = state_dir.clone();
        std::thread::spawn(move || {
            let _ = serve(connect, open, cancel, &dir);
        });

        let h = Harness {
            logind,
            bus,
            script,
            granted,
            state_dir,
            me,
        };
        let probe = h.client();
        let deadline = Instant::now() + TIMEOUT;
        while !probe.has_owner(BUS_NAME) {
            assert!(Instant::now() < deadline, "daemon never took its name");
            std::thread::sleep(Duration::from_millis(10));
        }
        h
    }

    fn client(&self) -> Client {
        let conn = self.bus.connector()().unwrap();
        let signals = Arc::new(Mutex::new(Vec::new()));
        let sink = signals.clone();
        let rule = MatchRule::new()
            .with_type(MessageType::Signal)
            .with_interface(DEVICE_IFACE);
        conn.add_match(rule, move |(): (), _, msg: &Message| {
            let (result, done): (Option<String>, Option<bool>) = msg.get2();
            sink.lock().unwrap().push((
                msg.member().unwrap().to_string(),
                result.unwrap_or_default(),
                done.unwrap_or(false),
            ));
            true
        })
        .unwrap();
        Client { conn, signals }
    }

    fn deny(&self, action: &str) {
        self.granted.lock().unwrap().remove(action);
    }

    fn touch(&self, t: Touch) {
        self.script.lock().unwrap().touches.push_back(t);
    }

    fn prints(&self) -> String {
        std::fs::read_to_string(self.state_dir.join("prints")).unwrap()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.state_dir);
    }
}

type Signal = (String, String, bool);

struct Client {
    conn: Connection,
    signals: Arc<Mutex<Vec<Signal>>>,
}

impl Client {
    fn call<A: AppendAll, R: ReadAll + 'static>(
        &self,
        method: &str,
        args: A,
    ) -> Result<R, dbus::Error> {
        self.conn
            .with_proxy(BUS_NAME, DEVICE_PATH, TIMEOUT)
            .method_call(DEVICE_IFACE, method, args)
    }

    fn manager<R: ReadAll + 'static>(&self, method: &str) -> Result<R, dbus::Error> {
        self.conn
            .with_proxy(BUS_NAME, MANAGER_PATH, TIMEOUT)
            .method_call("net.reactivated.Fprint.Manager", method, ())
    }

    fn has_owner(&self, name: &str) -> bool {
        let r: Result<(bool,), _> = self
            .conn
            .with_proxy("org.freedesktop.DBus", "/org/freedesktop/DBus", TIMEOUT)
            .method_call("org.freedesktop.DBus", "NameHasOwner", (name,));
        matches!(r, Ok((true,)))
    }

    fn property<T: for<'b> dbus::arg::Get<'b> + 'static>(&self, name: &str) -> T {
        use dbus::blocking::stdintf::org_freedesktop_dbus::Properties;
        self.conn
            .with_proxy(BUS_NAME, DEVICE_PATH, TIMEOUT)
            .get(DEVICE_IFACE, name)
            .unwrap()
    }

    fn ok(&self, method: &str, arg: &str) {
        let r: Result<(), _> =
            if method.ends_with("Start") || method == "Claim" || method == "DeleteEnrolledFinger" {
                self.call(method, (arg,))
            } else {
                self.call(method, ())
            };
        r.unwrap_or_else(|e| panic!("{method}({arg}): {e:?}"));
    }

    fn err(&self, method: &str, arg: Option<&str>) -> String {
        let r: Result<(), _> = match arg {
            Some(a) => self.call(method, (a,)),
            None => self.call(method, ()),
        };
        let e = r.expect_err(&format!("{method} should have failed"));
        e.name()
            .unwrap()
            .trim_start_matches("net.reactivated.Fprint.Error.")
            .to_owned()
    }

    fn fingers(&self, user: &str) -> Result<Vec<String>, dbus::Error> {
        self.call("ListEnrolledFingers", (user,))
            .map(|(f,): (Vec<String>,)| f)
    }

    /// Waits for the signals named `member`, in order, and returns them.
    fn expect(&self, member: &str, expected: &[(&str, bool)]) {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            self.conn.process(Duration::from_millis(20)).unwrap();
            let got: Vec<(String, bool)> = self
                .signals
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.0 == member)
                .map(|s| (s.1.clone(), s.2))
                .collect();
            let want: Vec<(String, bool)> =
                expected.iter().map(|(r, d)| (r.to_string(), *d)).collect();
            if got == want {
                return;
            }
            if Instant::now() > deadline {
                panic!("{member}: expected {want:?}, got {got:?}");
            }
        }
    }

    fn clear(&self) {
        self.signals.lock().unwrap().clear();
    }
}

fn is_root() -> bool {
    unsafe { libc::getuid() == 0 }
}

/// Enrols `finger` for the claiming client in one go.
fn enroll(h: &Harness, c: &Client, finger: &str) {
    c.clear();
    c.ok("EnrollStart", finger);
    h.touch(Touch::Stage(device::ENROLL_STAGES));
    c.expect(
        "EnrollStatus",
        &[&[("enroll-stage-passed", false)][..]; 12]
            .concat()
            .into_iter()
            .chain([("enroll-completed", true)])
            .collect::<Vec<_>>(),
    );
    c.ok("EnrollStop", "");
    c.clear();
}

#[test]
fn manager_lists_the_device() {
    let h = Harness::new();
    let c = h.client();
    let (devices,): (Vec<dbus::Path>,) = c.manager("GetDevices").unwrap();
    assert_eq!(devices, vec![dbus::Path::from(DEVICE_PATH)]);
    let (default,): (dbus::Path,) = c.manager("GetDefaultDevice").unwrap();
    assert_eq!(default, dbus::Path::from(DEVICE_PATH));
    assert_eq!(c.property::<String>("name"), device::NAME);
    assert_eq!(c.property::<String>("scan-type"), "press");
    assert_eq!(c.property::<i32>("num-enroll-stages"), -1);
    c.ok("Claim", "");
    assert_eq!(c.property::<i32>("num-enroll-stages"), 12);
}

#[test]
fn manager_without_a_sensor() {
    let h = Harness::with(false, "");
    let c = h.client();
    let (devices,): (Vec<dbus::Path>,) = c.manager("GetDevices").unwrap();
    assert!(devices.is_empty());
    let e = c.manager::<(dbus::Path,)>("GetDefaultDevice").unwrap_err();
    assert_eq!(e.name(), Some("net.reactivated.Fprint.Error.NoSuchDevice"));
}

#[test]
fn claim_is_exclusive_and_needs_the_claimer() {
    let h = Harness::new();
    let (a, b) = (h.client(), h.client());
    assert_eq!(a.err("Release", None), "ClaimDevice");
    a.ok("Claim", "");
    assert_eq!(b.err("Claim", Some("")), "AlreadyInUse");
    assert_eq!(b.err("Release", None), "ClaimDevice");
    assert_eq!(b.err("VerifyStart", Some("any")), "ClaimDevice");
    assert_eq!(b.err("EnrollStart", Some("left-thumb")), "ClaimDevice");
    a.ok("Release", "");
    b.ok("Claim", "");
    assert_eq!(h.script.lock().unwrap().opens, 2);
}

#[test]
fn claim_fails_when_the_device_will_not_open() {
    let h = Harness::new();
    h.script.lock().unwrap().open_fails = true;
    let c = h.client();
    assert_eq!(c.err("Claim", Some("")), "Internal");
    h.script.lock().unwrap().open_fails = false;
    c.ok("Claim", "");
}

#[test]
fn a_claimer_that_disconnects_releases_the_device() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let a = h.client();
    a.ok("Claim", "");
    a.ok("VerifyStart", "any");
    drop(a);

    let b = h.client();
    let deadline = Instant::now() + TIMEOUT;
    while b.call::<_, ()>("Claim", ("",)).is_err() {
        assert!(Instant::now() < deadline, "the device stayed claimed");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn enrol_reports_every_stage_and_stores_the_finger() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    c.ok("EnrollStart", "right-index-finger");
    assert_eq!(c.err("VerifyStart", Some("any")), "AlreadyInUse");
    assert_eq!(c.err("EnrollStart", Some("left-thumb")), "AlreadyInUse");

    h.touch(Touch::Stage(4));
    h.touch(Touch::Retry(Retry::CenterFinger));
    h.touch(Touch::Retry(Retry::NoFinger));
    h.touch(Touch::Stage(4));
    h.touch(Touch::Retry(Retry::RemoveFinger));
    h.touch(Touch::Stage(12));

    let mut want = vec![("enroll-stage-passed", false); 4];
    want.push(("enroll-finger-not-centered", false));
    want.push(("enroll-remove-and-retry", false));
    want.extend([("enroll-stage-passed", false); 8]);
    want.push(("enroll-completed", true));
    c.expect("EnrollStatus", &want);
    c.ok("EnrollStop", "");

    assert_eq!(c.fingers("").unwrap(), vec!["right-index-finger"]);
    assert_eq!(h.prints(), format!("{} right-index-finger 1\n", h.me));
}

#[test]
fn enrol_failure_is_reported_and_stores_nothing() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    c.ok("EnrollStart", "left-thumb");
    h.touch(Touch::Stage(3));
    h.touch(Touch::Fail);
    let mut want = vec![("enroll-stage-passed", false); 3];
    want.push(("enroll-failed", true));
    c.expect("EnrollStatus", &want);
    c.ok("EnrollStop", "");
    assert_eq!(
        c.fingers("").unwrap_err().name(),
        Some("net.reactivated.Fprint.Error.NoEnrolledPrints")
    );
}

#[test]
fn enrol_rejects_bad_finger_names() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    assert_eq!(c.err("EnrollStart", Some("any")), "InvalidFingername");
    assert_eq!(c.err("EnrollStart", Some("left-toe")), "InvalidFingername");
    assert_eq!(c.err("EnrollStop", None), "NoActionInProgress");
}

#[test]
fn re_enrolling_a_finger_replaces_its_template() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    enroll(&h, &c, "left-thumb");
    enroll(&h, &c, "left-thumb");
    assert_eq!(h.prints(), format!("{} left-thumb 2\n", h.me));
    let s = h.script.lock().unwrap();
    assert_eq!(s.deleted, vec![1]);
    assert_eq!(s.stored, vec![2]);
}

#[test]
fn enrol_stop_cancels_a_waiting_enrolment() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    c.ok("EnrollStart", "left-thumb");
    let start = Instant::now();
    c.ok("EnrollStop", "");
    assert!(start.elapsed() < Duration::from_secs(1));
    // The cancellation must not leak into the next operation.
    enroll(&h, &c, "left-thumb");
}

#[test]
fn verify_matches_the_users_finger() {
    let h = Harness::with(true, "$me left-thumb 5\n$me right-thumb 6\n");
    h.script.lock().unwrap().stored = vec![5, 6];
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(6)));
    c.expect("VerifyFingerSelected", &[("any", false)]);
    c.expect("VerifyStatus", &[("verify-match", true)]);
    c.ok("VerifyStop", "");
}

#[test]
fn verify_of_one_finger_does_not_accept_another() {
    let h = Harness::with(true, "$me left-thumb 5\n$me right-thumb 6\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "left-thumb");
    h.touch(Touch::Match(Some(6)));
    c.expect("VerifyFingerSelected", &[("left-thumb", false)]);
    c.expect("VerifyStatus", &[("verify-no-match", true)]);
    c.ok("VerifyStop", "");
}

#[test]
fn verify_does_not_accept_another_users_finger() {
    let h = Harness::with(true, "$me left-thumb 5\nroot left-thumb 77\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(77)));
    c.expect("VerifyStatus", &[("verify-no-match", true)]);
    c.ok("VerifyStop", "");
}

#[test]
fn verify_reports_retries_and_keeps_going() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Retry(Retry::TooShort));
    h.touch(Touch::Retry(Retry::NoFinger));
    h.touch(Touch::Retry(Retry::CenterFinger));
    h.touch(Touch::Match(None));
    c.expect(
        "VerifyStatus",
        &[
            ("verify-swipe-too-short", false),
            ("verify-finger-not-centered", false),
            ("verify-no-match", true),
        ],
    );
    c.ok("VerifyStop", "");
}

#[test]
fn verify_device_error_ends_the_verification() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Fail);
    c.expect("VerifyStatus", &[("verify-unknown-error", true)]);
    c.ok("VerifyStop", "");
    c.clear();
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
}

#[test]
fn verify_needs_enrolled_prints() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    assert_eq!(
        c.err("VerifyStart", Some("right-thumb")),
        "NoEnrolledPrints"
    );
    assert_eq!(c.err("VerifyStart", Some("left-toe")), "InvalidFingername");
    assert_eq!(c.err("VerifyStop", None), "NoActionInProgress");
}

#[test]
fn verify_stop_cancels_a_waiting_verification() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    let start = Instant::now();
    c.ok("VerifyStop", "");
    assert!(start.elapsed() < Duration::from_secs(1));

    // Stopping right after a verification finished on its own must not leave
    // a cancellation armed for the next one.
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
    c.ok("VerifyStop", "");
    c.clear();
    c.ok("VerifyStart", "any");
    std::thread::sleep(Duration::from_millis(50));
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
}

#[test]
fn release_during_verification_stops_it() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    c.ok("Release", "");
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
}

#[test]
fn list_shows_only_the_users_fingers() {
    let h = Harness::with(
        true,
        "$me left-thumb 5\nroot right-thumb 6\n$me right-index-finger 7\n",
    );
    let c = h.client();
    let mut fingers = c.fingers("").unwrap();
    fingers.sort();
    assert_eq!(fingers, vec!["left-thumb", "right-index-finger"]);
    assert_eq!(c.fingers(&h.me).unwrap().len(), 2);
    assert_eq!(c.fingers("root").unwrap(), vec!["right-thumb"]);
}

#[test]
fn delete_one_finger() {
    let h = Harness::with(true, "$me left-thumb 5\n$me right-thumb 6\n");
    let c = h.client();
    assert_eq!(
        c.err("DeleteEnrolledFinger", Some("left-thumb")),
        "ClaimDevice"
    );
    c.ok("Claim", "");
    assert_eq!(
        c.err("DeleteEnrolledFinger", Some("any")),
        "InvalidFingername"
    );
    assert_eq!(
        c.err("DeleteEnrolledFinger", Some("left-little-finger")),
        "NoEnrolledPrints"
    );
    c.ok("DeleteEnrolledFinger", "left-thumb");
    assert_eq!(c.fingers("").unwrap(), vec!["right-thumb"]);
    assert_eq!(h.script.lock().unwrap().deleted, vec![5]);
}

#[test]
fn delete_all_of_the_claimers_fingers() {
    let h = Harness::with(
        true,
        "$me left-thumb 5\nroot left-thumb 9\n$me right-thumb 6\n",
    );
    let c = h.client();
    c.ok("Claim", "");
    c.ok("DeleteEnrolledFingers2", "");
    assert!(c.fingers("").is_err());
    assert_eq!(h.prints(), "root left-thumb 9\n");
    assert_eq!(h.script.lock().unwrap().deleted, vec![5, 6]);
}

#[test]
fn delete_by_username_opens_the_device_when_unclaimed() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.call::<_, ()>("DeleteEnrolledFingers", ("",)).unwrap();
    assert_eq!(h.prints(), "");
    let s = h.script.lock().unwrap();
    assert_eq!((s.opens, s.deleted.clone()), (1, vec![5]));
}

#[test]
fn delete_by_username_refuses_while_someone_else_holds_the_device() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let (a, b) = (h.client(), h.client());
    a.ok("Claim", "");
    let e = b.call::<_, ()>("DeleteEnrolledFingers", ("",)).unwrap_err();
    assert_eq!(e.name(), Some("net.reactivated.Fprint.Error.AlreadyInUse"));
    assert_eq!(h.prints(), format!("{} left-thumb 5\n", h.me));
    assert!(h.script.lock().unwrap().deleted.is_empty());
}

#[test]
fn permissions_gate_each_action() {
    if is_root() {
        return;
    }
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();

    h.deny(ENROLL);
    c.ok("Claim", "");
    assert_eq!(
        c.err("EnrollStart", Some("right-thumb")),
        "PermissionDenied"
    );
    assert_eq!(
        c.err("DeleteEnrolledFinger", Some("left-thumb")),
        "PermissionDenied"
    );
    assert_eq!(c.err("DeleteEnrolledFingers2", None), "PermissionDenied");
    c.ok("VerifyStart", "any");
    c.ok("VerifyStop", "");

    h.deny(VERIFY);
    assert_eq!(c.err("VerifyStart", Some("any")), "PermissionDenied");
    assert_eq!(
        c.fingers("").unwrap_err().name(),
        Some("net.reactivated.Fprint.Error.PermissionDenied")
    );
    c.ok("Release", "");
    assert_eq!(c.err("Claim", Some("")), "PermissionDenied");
}

#[test]
fn other_users_need_setusername() {
    if is_root() {
        return;
    }
    let h = Harness::with(true, "root left-thumb 9\n");
    let c = h.client();
    h.deny(SETUSERNAME);
    assert_eq!(c.err("Claim", Some("root")), "PermissionDenied");
    assert_eq!(
        c.fingers("root").unwrap_err().name(),
        Some("net.reactivated.Fprint.Error.PermissionDenied")
    );
    let e = c
        .call::<_, ()>("DeleteEnrolledFingers", ("root",))
        .unwrap_err();
    assert_eq!(
        e.name(),
        Some("net.reactivated.Fprint.Error.PermissionDenied")
    );
    assert_eq!(h.prints(), "root left-thumb 9\n");
    // Naming yourself is not naming someone else.
    c.ok("Claim", &h.me);
}

#[test]
fn claiming_for_another_user_enrols_for_them() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "root");
    enroll(&h, &c, "right-thumb");
    assert_eq!(h.prints(), "root right-thumb 1\n");
    assert!(c.fingers("").is_err());
}

#[test]
fn unknown_users_are_refused() {
    let h = Harness::new();
    let c = h.client();
    assert_eq!(c.err("Claim", Some("no-such-user-tee-fprintd")), "Internal");
}

#[test]
fn suspend_closes_the_device_and_resume_restarts_verification() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    wait_until("the first inhibitor", || h.logind.held() == [true]);
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");

    h.logind.sleep.send(true).unwrap();
    wait_until("the inhibitor to be released", || {
        h.logind.held() == [false]
    });
    assert_eq!(
        h.script.lock().unwrap().closes,
        1,
        "released before the device closed"
    );

    h.logind.sleep.send(false).unwrap();
    wait_until("a new inhibitor", || h.logind.held() == [false, true]);
    assert_eq!(h.script.lock().unwrap().opens, 2);
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
}

#[test]
fn a_finished_verification_is_not_restarted_by_resume() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    h.touch(Touch::Match(Some(5)));
    c.expect("VerifyStatus", &[("verify-match", true)]);
    h.logind.sleep.send(true).unwrap();
    h.logind.sleep.send(false).unwrap();
    wait_until("resume", || h.script.lock().unwrap().opens == 2);

    h.touch(Touch::Match(Some(5)));
    std::thread::sleep(Duration::from_millis(300));
    c.expect("VerifyStatus", &[("verify-match", true)]);
    assert_eq!(
        h.script.lock().unwrap().touches.len(),
        1,
        "verification restarted after it finished"
    );
}

#[test]
fn suspend_during_enrolment_fails_it() {
    let h = Harness::new();
    let c = h.client();
    c.ok("Claim", "");
    c.ok("EnrollStart", "left-thumb");
    h.touch(Touch::Stage(4));
    c.expect("EnrollStatus", &[("enroll-stage-passed", false); 4]);
    h.logind.sleep.send(true).unwrap();
    h.logind.sleep.send(false).unwrap();
    let mut want = vec![("enroll-stage-passed", false); 4];
    want.push(("enroll-failed", true));
    c.expect("EnrollStatus", &want);
    c.ok("EnrollStop", "");
    assert!(c.fingers("").is_err());
}

#[test]
fn suspend_leaves_an_unclaimed_device_alone() {
    let h = Harness::new();
    wait_until("the first inhibitor", || h.logind.held() == [true]);
    h.logind.sleep.send(true).unwrap();
    wait_until("the inhibitor to be released", || {
        h.logind.held() == [false]
    });
    h.logind.sleep.send(false).unwrap();
    wait_until("a new inhibitor", || h.logind.held().len() == 2);
    let s = h.script.lock().unwrap();
    assert_eq!((s.opens, s.closes), (0, 0));
}

#[test]
fn delete_refuses_while_an_action_runs() {
    let h = Harness::with(true, "$me left-thumb 5\n");
    let c = h.client();
    c.ok("Claim", "");
    c.ok("VerifyStart", "any");
    assert_eq!(
        c.err("DeleteEnrolledFinger", Some("left-thumb")),
        "AlreadyInUse"
    );
    assert_eq!(c.err("DeleteEnrolledFingers2", None), "AlreadyInUse");
    assert_eq!(c.fingers("").unwrap(), vec!["left-thumb"]);
}
