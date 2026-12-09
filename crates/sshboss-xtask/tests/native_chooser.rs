//! Unit and wire-protocol tests for `sshboss_xtask::native_chooser` and
//! `sshboss_xtask::atspi`, replacing `tools/tests/test_native_chooser.py`.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;

use sshboss_xtask::atspi::{
    marshal_message, parse_dbus_unix_address, read_message, role_name_from_id,
    sasl_authenticate_external, sasl_external_hex, state_set_contains, AtspiRef, DbusMessage,
    DbusReader, DbusUnixAddr, DbusWriter, MSG_METHOD_CALL, MSG_METHOD_RETURN, STATE_FOCUSED,
    STATE_SENSITIVE, STATE_SHOWING,
};
use sshboss_xtask::native_chooser::{
    enter_verified_path, focused_location_entry, location_diagnostics, select_existing_file,
    wait_for_location, ChooserError, ChooserNode,
};

fn run_selection(
    path: &Path,
    failures: usize,
) -> (Result<std::path::PathBuf, ChooserError>, Vec<String>) {
    let events: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let ev_open = Rc::clone(&events);
    let ev_enter = Rc::clone(&events);
    let ev_wait = Rc::clone(&events);
    let ev_dismiss = Rc::clone(&events);
    let ev_notice = Rc::clone(&events);

    let res = select_existing_file(
        path,
        2,
        || {
            ev_open.borrow_mut().push("open".into());
            Ok(())
        },
        |value| {
            ev_enter.borrow_mut().push(value.to_string());
            Ok(())
        },
        || {
            let mut log = ev_wait.borrow_mut();
            log.push("wait".into());
            let waits = log.iter().filter(|e| e.as_str() == "wait").count();
            if waits <= failures {
                Err("timeout with diagnostic dump".into())
            } else {
                Ok(())
            }
        },
        || {
            ev_dismiss.borrow_mut().push("dismiss".into());
            Ok(())
        },
        |_message| {
            ev_notice.borrow_mut().push("notice".into());
        },
    );
    let recorded = events.borrow().clone();
    (res, recorded)
}

#[test]
fn test_success_enters_canonical_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("backup with spaces.sshbossbak");
    std::fs::write(&target, b"").unwrap();
    let canonical = std::fs::canonicalize(&target).unwrap();

    #[cfg(unix)]
    let input = {
        let link = dir.path().join("alias");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let input = target.clone();

    let (res, events) = run_selection(&input, 0);
    assert_eq!(res.unwrap(), canonical);
    assert_eq!(
        events,
        vec![
            "open".to_string(),
            canonical.to_str().unwrap().to_string(),
            "wait".to_string(),
        ]
    );
}

#[test]
fn test_timeout_reopens_and_reenters_instead_of_only_cancelling() {
    let target = tempfile::NamedTempFile::new().unwrap();
    let canonical = std::fs::canonicalize(target.path()).unwrap();
    let expected = canonical.to_str().unwrap().to_string();

    let (res, events) = run_selection(target.path(), 1);
    assert_eq!(res.unwrap(), canonical);
    assert_eq!(
        events,
        vec![
            "open".to_string(),
            expected.clone(),
            "wait".to_string(),
            "notice".to_string(),
            "dismiss".to_string(),
            "open".to_string(),
            expected,
            "wait".to_string(),
        ]
    );
}

#[test]
fn test_second_failure_is_not_absorbed() {
    let target = tempfile::NamedTempFile::new().unwrap();
    let (res, events) = run_selection(target.path(), 2);
    let err = res.expect_err("second failure must propagate");
    assert!(
        err.to_string().contains("diagnostic dump"),
        "unexpected error: {err}"
    );
    assert_eq!(events.iter().filter(|e| e.as_str() == "open").count(), 2);
    assert_eq!(events.iter().filter(|e| e.as_str() == "notice").count(), 1);
}

#[test]
fn test_verified_entry_observes_focus_and_value_before_acceptance() {
    let events = RefCell::new(Vec::<String>::new());
    let widget_id = 42usize;
    let path = "/fixture/backup with spaces.sshbossbak";

    enter_verified_path(
        path,
        || {
            events.borrow_mut().push("focus".into());
            Ok(())
        },
        || {
            events.borrow_mut().push("reveal".into());
            Ok(())
        },
        || {
            events.borrow_mut().push("wait-location".into());
            Ok(Some(widget_id))
        },
        |obj, value| {
            assert_eq!(*obj, widget_id);
            assert_eq!(value, path);
            events.borrow_mut().push("set".into());
            Ok(true)
        },
        |obj| {
            assert_eq!(*obj, widget_id);
            events.borrow_mut().push("read".into());
            Ok(path.to_string())
        },
        || {
            events.borrow_mut().push("accept".into());
            Ok(())
        },
    )
    .unwrap();

    assert_eq!(
        *events.borrow(),
        vec!["focus", "reveal", "wait-location", "set", "read", "accept"]
    );
}

#[test]
fn test_verified_entry_never_accepts_missing_refused_or_mismatched_input() {
    for (missing, writable, actual) in [
        (true, true, "/backup"),
        (false, false, "/backup"),
        (false, true, "/wrong"),
    ] {
        let mut accepted = false;
        let err = enter_verified_path(
            "/backup",
            || Ok(()),
            || Ok(()),
            || Ok(if missing { None } else { Some(7usize) }),
            |_, _| Ok(writable),
            |_| Ok(actual.to_string()),
            || {
                accepted = true;
                Ok(())
            },
        )
        .expect_err("must reject invalid location entry");
        assert!(
            err.contains("chooser location widget"),
            "unexpected error for ({missing}, {writable}, {actual}): {err}"
        );
        assert!(!accepted);
    }
}

#[test]
fn test_failed_verified_entry_retries_full_selection_without_accepting_wrong_path() {
    let target = tempfile::NamedTempFile::new().unwrap();
    let expected_path = std::fs::canonicalize(target.path()).unwrap();
    let expected = expected_path.to_str().unwrap().to_string();

    let events = RefCell::new(Vec::<String>::new());
    let mut reads = vec!["/wrong".to_string(), expected.clone()].into_iter();

    let selected = select_existing_file(
        target.path(),
        2,
        || {
            events.borrow_mut().push("open".into());
            Ok(())
        },
        |value| {
            enter_verified_path(
                value,
                || {
                    events.borrow_mut().push("focus".into());
                    Ok(())
                },
                || {
                    events.borrow_mut().push("reveal".into());
                    Ok(())
                },
                || Ok(Some(1usize)),
                |_, _| Ok(true),
                |_| Ok(reads.next().unwrap()),
                || {
                    events.borrow_mut().push("accept".into());
                    Ok(())
                },
            )
        },
        || {
            events.borrow_mut().push("closed".into());
            Ok(())
        },
        || {
            events.borrow_mut().push("dismiss".into());
            Ok(())
        },
        |_| {
            events.borrow_mut().push("notice".into());
        },
    )
    .unwrap();

    assert_eq!(selected, expected_path);
    assert_eq!(
        *events.borrow(),
        vec![
            "open", "focus", "reveal", "notice", "dismiss", "open", "focus", "reveal", "accept",
            "closed"
        ]
    );
}

#[derive(Clone)]
struct MockNode {
    id: usize,
    name: String,
    role: String,
    focused: bool,
    editable: bool,
    stale: bool,
    queries: Rc<RefCell<usize>>,
    asserted_state: Rc<RefCell<Option<u32>>>,
}

impl MockNode {
    fn new(id: usize, name: &str, role: &str, focused: bool, editable: bool, stale: bool) -> Self {
        Self {
            id,
            name: name.to_string(),
            role: role.to_string(),
            focused,
            editable,
            stale,
            queries: Rc::new(RefCell::new(0)),
            asserted_state: Rc::new(RefCell::new(None)),
        }
    }

    fn default_location(id: usize) -> Self {
        Self::new(id, "Location:", "entry", true, true, false)
    }
}

impl ChooserNode for MockNode {
    fn role_name(&mut self) -> Result<String, String> {
        if self.stale {
            return Err("defunct node".into());
        }
        Ok(self.role.clone())
    }

    fn name(&mut self) -> Result<String, String> {
        Ok(self.name.clone())
    }

    fn has_state(&mut self, state: u32) -> Result<bool, String> {
        *self.asserted_state.borrow_mut() = Some(state);
        Ok(self.focused)
    }

    fn query_editable_text(&mut self) -> Result<(), String> {
        *self.queries.borrow_mut() += 1;
        if !self.editable {
            return Err("not editable".into());
        }
        Ok(())
    }
}

#[test]
fn test_location_selector_rejects_unrelated_stale_and_ambiguous_fields() {
    let password = MockNode::new(1, "Location:", "password text", true, true, false);
    let search = MockNode::new(2, "Search", "entry", true, true, false);
    let unfocused = MockNode::new(3, "Location:", "entry", false, true, false);
    let stale = MockNode::new(4, "Location:", "entry", true, true, true);
    let readonly = MockNode::new(5, "Location:", "entry", true, false, false);
    let distractors = vec![
        password.clone(),
        search.clone(),
        unfocused.clone(),
        stale.clone(),
        readonly.clone(),
    ];

    assert!(focused_location_entry(distractors.clone(), STATE_FOCUSED).is_none());
    for obj in [&password, &search, &unfocused, &stale] {
        assert_eq!(*obj.queries.borrow(), 0);
    }

    for name in ["Location", "Location:", " Location: "] {
        let valid = MockNode::new(99, name, "text", true, true, false);
        let mut all = distractors.clone();
        all.push(valid.clone());
        let found = focused_location_entry(all, STATE_FOCUSED).expect("must match valid node");
        assert_eq!(found.id, 99);
        assert_eq!(*valid.asserted_state.borrow(), Some(STATE_FOCUSED));
    }

    assert!(
        focused_location_entry(
            vec![MockNode::default_location(10), MockNode::default_location(11)],
            STATE_FOCUSED
        )
        .is_none()
    );

    // Actual GTK CI shape: Ctrl+L input has role `text` and no name.
    let unnamed = MockNode::new(20, "", "text", true, true, false);
    assert_eq!(
        focused_location_entry(vec![unnamed.clone()], STATE_FOCUSED)
            .unwrap()
            .id,
        20
    );
    assert!(
        focused_location_entry(
            vec![MockNode::default_location(21), unnamed.clone()],
            STATE_FOCUSED
        )
        .is_none()
    );
    assert!(
        focused_location_entry(
            vec![
                unnamed,
                MockNode::new(22, "", "text", true, true, false)
            ],
            STATE_FOCUSED
        )
        .is_none()
    );

    for invalid in [
        MockNode::new(30, "", "entry", true, true, false),
        MockNode::new(31, "", "password text", true, true, false),
        MockNode::new(32, "", "text", false, true, false),
        MockNode::new(33, "", "text", true, false, false),
        MockNode::new(34, "Search", "text", true, true, false),
    ] {
        assert!(focused_location_entry(vec![invalid], STATE_FOCUSED).is_none());
    }
    assert!(focused_location_entry(Vec::<MockNode>::new(), STATE_FOCUSED).is_none());
}

#[test]
fn test_location_diagnostics_are_bounded_and_do_not_disclose_values_or_names() {
    let password = MockNode::new(
        1,
        "/private/backup-secret.sshbossbak",
        "password text",
        true,
        true,
        false,
    );
    let entry = MockNode::new(
        2,
        "/private/backup-secret.sshbossbak",
        "autocomplete",
        true,
        true,
        false,
    );
    let lines = location_diagnostics(
        vec![password.clone(), entry.clone(), entry.clone()],
        STATE_FOCUSED,
        2,
    );
    assert_eq!(lines.len(), 2);
    assert_eq!(*password.queries.borrow(), 0);
    assert_eq!(*entry.queries.borrow(), 1);
    let joined = lines.join(" ");
    assert!(!joined.contains("backup-secret"), "{joined}");
    assert!(lines[1].contains("label=other"), "{:?}", lines[1]);
    assert!(lines[1].contains("role=autocomplete"), "{:?}", lines[1]);
    assert!(location_diagnostics(vec![entry], STATE_FOCUSED, 0).is_empty());
}

#[test]
fn test_location_wait_is_bounded_and_reports_only_supplied_metadata() {
    let now = RefCell::new(0.0f64);
    let sleeps = RefCell::new(Vec::<f64>::new());
    let reports = RefCell::new(Vec::<Vec<String>>::new());

    let err = wait_for_location(
        || Option::<usize>::None,
        || vec!["role=entry, label=other".into()],
        |r| reports.borrow_mut().push(r),
        0.5,
        0.2,
        || *now.borrow(),
        |delay| {
            sleeps.borrow_mut().push(delay);
            *now.borrow_mut() += delay;
        },
    )
    .expect_err("must time out");

    assert!(
        err.to_string()
            .contains("timeout: focused chooser location input"),
        "{err}"
    );
    assert_eq!(
        *reports.borrow(),
        vec![vec!["role=entry, label=other".to_string()]]
    );
    let total_slept: f64 = sleeps.borrow().iter().sum();
    assert!((total_slept - 0.5).abs() < 1e-9, "slept {total_slept}");
    assert_eq!(sleeps.borrow().len(), 3);
}

#[test]
fn test_location_wait_returns_widget_without_dumping_on_success() {
    let mut candidates = vec![None, Some(77usize)].into_iter();
    let got = wait_for_location(
        || candidates.next().unwrap(),
        || panic!("successful wait must not collect diagnostics"),
        |_| panic!("successful wait must not report diagnostics"),
        45.0,
        0.2,
        || 0.0,
        |_| {},
    )
    .unwrap();
    assert_eq!(got, 77);

    for (timeout, interval) in [(0.0, 1.0), (1.0, 0.0), (-1.0, 1.0)] {
        let err = wait_for_location(
            || Option::<usize>::None,
            || panic!("invalid args must fail before diagnostics"),
            |_| panic!("invalid args must fail before report"),
            timeout,
            interval,
            || 0.0,
            |_| {},
        )
        .expect_err("non-positive timeout/interval must fail");
        assert!(matches!(err, ChooserError::InvalidArguments(_)));
    }
}

#[test]
fn test_missing_or_directory_target_never_opens_chooser() {
    let dir = tempfile::tempdir().unwrap();
    let (res_missing, events_missing) = run_selection(&dir.path().join("absent"), 0);
    assert!(matches!(res_missing, Err(ChooserError::Io(_))));
    assert!(events_missing.is_empty());

    let (res_dir, events_dir) = run_selection(dir.path(), 0);
    let err = res_dir.expect_err("directory must be rejected");
    assert!(err.to_string().contains("regular file"), "{err}");
    assert!(events_dir.is_empty());
}

#[test]
fn test_dbus_address_parsing_and_sasl_hex_encoding() {
    assert_eq!(sasl_external_hex("0"), "30");
    assert_eq!(sasl_external_hex("1000"), "31303030");

    assert_eq!(
        parse_dbus_unix_address("unix:path=/run/user/1000/at-spi/bus_0,guid=0123456789abcdef")
            .unwrap(),
        DbusUnixAddr::Path("/run/user/1000/at-spi/bus_0".into())
    );
    assert_eq!(
        parse_dbus_unix_address("tcp:host=127.0.0.1;unix:path=/tmp/my%20bus,guid=abcd").unwrap(),
        DbusUnixAddr::Path("/tmp/my bus".into())
    );
    assert_eq!(
        parse_dbus_unix_address("unix:abstract=/tmp/dbus-xyz123,guid=abcd").unwrap(),
        DbusUnixAddr::Abstract(b"/tmp/dbus-xyz123".to_vec())
    );

    let mut server_rx = Vec::new();
    let mut server_tx = std::io::Cursor::new(b"OK 0123456789abcdef0123456789abcdef\r\n".to_vec());
    sasl_authenticate_external(&mut server_tx, &mut server_rx, "1000").unwrap();
    assert_eq!(
        String::from_utf8(server_rx).unwrap(),
        "\0AUTH EXTERNAL 31303030\r\nBEGIN\r\n"
    );
}

#[test]
fn test_dbus_message_roundtrip_and_empty_struct_array_alignment() {
    let mut w = DbusWriter::new();
    // Empty `a(so)` followed by `u32` exercises the D-Bus spec rule that an
    // empty array of 8-byte-aligned structs still pads to 8 bytes after length!
    w.write_array(8, |_| {});
    w.write_u32(0xdead_beef);

    let msg = DbusMessage {
        msg_type: MSG_METHOD_CALL,
        flags: 0,
        serial: 7,
        path: Some("/org/a11y/atspi/accessible/root".into()),
        interface: Some("org.a11y.atspi.Accessible".into()),
        member: Some("GetChildren".into()),
        error_name: None,
        reply_serial: None,
        destination: Some("org.a11y.atspi.Registry".into()),
        sender: None,
        signature: "a(so)u".into(),
        endian: b'l',
        body: w.into_bytes(),
    };

    let wire = marshal_message(&msg);
    let mut cursor = std::io::Cursor::new(wire);
    let decoded = read_message(&mut cursor).unwrap();
    assert_eq!(decoded.serial, 7);
    assert_eq!(
        decoded.path.as_deref(),
        Some("/org/a11y/atspi/accessible/root")
    );
    assert_eq!(decoded.signature, "a(so)u");

    let mut r = DbusReader::new(&decoded.body, decoded.endian);
    let empty_children: Vec<(String, String)> = r
        .read_array(8, |ar| {
            ar.align(8)?;
            Ok((ar.read_str()?, ar.read_str()?))
        })
        .unwrap();
    assert!(empty_children.is_empty());
    assert_eq!(r.position(), 8);
    assert_eq!(r.read_u32().unwrap(), 0xdead_beef);

    let reply = DbusMessage {
        msg_type: MSG_METHOD_RETURN,
        flags: 1,
        serial: 1,
        path: None,
        interface: None,
        member: None,
        error_name: None,
        reply_serial: Some(7),
        destination: Some(":1.1".into()),
        sender: Some("org.a11y.atspi.Registry".into()),
        signature: "".into(),
        endian: b'l',
        body: Vec::new(),
    };
    let wire_reply = marshal_message(&reply);
    let decoded_reply = read_message(&mut std::io::Cursor::new(wire_reply)).unwrap();
    assert_eq!(decoded_reply.reply_serial, Some(7));
}

#[test]
fn test_atspi_role_and_state_bitmask_tables_match_libatspi() {
    assert_eq!(role_name_from_id(0), Some("invalid"));
    assert_eq!(role_name_from_id(7), Some("check box"));
    assert_eq!(role_name_from_id(11), Some("combo box"));
    assert_eq!(role_name_from_id(16), Some("dialog"));
    assert_eq!(role_name_from_id(19), Some("file chooser"));
    assert_eq!(role_name_from_id(29), Some("label"));
    assert_eq!(role_name_from_id(35), Some("menu item"));
    assert_eq!(role_name_from_id(40), Some("password text"));
    assert_eq!(role_name_from_id(43), Some("push button"));
    assert_eq!(role_name_from_id(61), Some("text"));
    assert_eq!(role_name_from_id(70), None); // ATSPI_ROLE_EXTENDED falls back to GetRoleName
    assert_eq!(role_name_from_id(76), Some("autocomplete"));
    assert_eq!(role_name_from_id(79), Some("entry"));
    assert_eq!(role_name_from_id(130), Some("switch"));
    assert_eq!(role_name_from_id(999), None);

    let words = [(1u32 << STATE_FOCUSED) | (1u32 << STATE_SHOWING), 0u32];
    assert!(state_set_contains(&words, STATE_FOCUSED));
    assert!(state_set_contains(&words, STATE_SHOWING));
    assert!(!state_set_contains(&words, STATE_SENSITIVE));
    assert!(!state_set_contains(&words, 45));
    assert!(!AtspiRef::desktop_root().is_null());
    assert!(
        AtspiRef {
            bus_name: ":1.2".into(),
            path: "/org/a11y/atspi/null".into()
        }
        .is_null()
    );
}

#[cfg(unix)]
#[test]
fn test_atspi_client_over_mock_unix_dbus_server_traverses_tree_and_drives_chooser() {
    use sshboss_xtask::atspi::{AtspiClient, MSG_ERROR, MSG_SIGNAL};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("mock-a11y.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Read `\0AUTH EXTERNAL ...\r\n`
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        loop {
            stream.read_exact(&mut b).unwrap();
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        assert!(line.starts_with(b"\0AUTH EXTERNAL "));
        stream
            .write_all(b"OK fedcba9876543210fedcba9876543210\r\n")
            .unwrap();
        // Read `BEGIN\r\n`
        line.clear();
        loop {
            stream.read_exact(&mut b).unwrap();
            line.push(b[0]);
            if line.ends_with(b"\r\n") {
                break;
            }
        }
        assert_eq!(line, b"BEGIN\r\n");

        let mut stored_text = String::new();
        let mut open_clicked = false;

        while let Ok(req) = read_message(&mut stream) {
            let member = req.member.as_deref().unwrap_or("");
            let path = req.path.as_deref().unwrap_or("");
            let iface = req.interface.as_deref().unwrap_or("");

            // Emit an unsolicited SIGNAL before Hello's reply to prove the client skips signals.
            if member == "Hello" {
                let mut sig_body = DbusWriter::new();
                sig_body.write_str(":1.99");
                let sig = DbusMessage {
                    msg_type: MSG_SIGNAL,
                    flags: 1,
                    serial: 500,
                    path: Some("/org/freedesktop/DBus".into()),
                    interface: Some("org.freedesktop.DBus".into()),
                    member: Some("NameAcquired".into()),
                    error_name: None,
                    reply_serial: None,
                    destination: Some(":1.99".into()),
                    sender: Some("org.freedesktop.DBus".into()),
                    signature: "s".into(),
                    endian: b'l',
                    body: sig_body.into_bytes(),
                };
                stream.write_all(&marshal_message(&sig)).unwrap();

                let mut w = DbusWriter::new();
                w.write_str(":1.99");
                let reply = DbusMessage {
                    msg_type: MSG_METHOD_RETURN,
                    flags: 1,
                    serial: 1,
                    path: None,
                    interface: None,
                    member: None,
                    error_name: None,
                    reply_serial: Some(req.serial),
                    destination: Some(":1.99".into()),
                    sender: Some("org.freedesktop.DBus".into()),
                    signature: "s".into(),
                    endian: b'l',
                    body: w.into_bytes(),
                };
                stream.write_all(&marshal_message(&reply)).unwrap();
                continue;
            }

            let send_reply = |stream: &mut std::os::unix::net::UnixStream,
                              sig: &str,
                              body: Vec<u8>| {
                let reply = DbusMessage {
                    msg_type: MSG_METHOD_RETURN,
                    flags: 1,
                    serial: req.serial + 1000,
                    path: None,
                    interface: None,
                    member: None,
                    error_name: None,
                    reply_serial: Some(req.serial),
                    destination: Some(":1.99".into()),
                    sender: req.destination.clone(),
                    signature: sig.to_string(),
                    endian: b'l',
                    body,
                };
                stream.write_all(&marshal_message(&reply)).unwrap();
            };

            match (iface, member, path) {
                // Desktop root: non-showing (`[0, 0]`), child `:1.10` `/app`
                ("org.a11y.atspi.Accessible", "GetState", "/org/a11y/atspi/accessible/root") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| {
                        aw.write_u32(0);
                        aw.write_u32(0);
                    });
                    send_reply(&mut stream, "au", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetChildren", "/org/a11y/atspi/accessible/root") => {
                    let mut w = DbusWriter::new();
                    w.write_array(8, |aw| {
                        aw.align(8);
                        aw.write_str(":1.10");
                        aw.write_str("/app");
                        aw.align(8);
                        aw.write_str(":1.10");
                        aw.write_str("/org/a11y/atspi/null");
                    });
                    send_reply(&mut stream, "a(so)", w.into_bytes());
                }
                // `/app`: non-showing, exercises `GetChildAtIndex` fallback when `GetChildren` errors!
                ("org.a11y.atspi.Accessible", "GetState", "/app") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| aw.write_u32(0));
                    send_reply(&mut stream, "au", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetChildren", "/app") => {
                    let mut w = DbusWriter::new();
                    w.write_str("exceeds maximum");
                    let err = DbusMessage {
                        msg_type: MSG_ERROR,
                        flags: 1,
                        serial: req.serial + 1000,
                        path: None,
                        interface: None,
                        member: None,
                        error_name: Some("org.freedesktop.DBus.Error.InvalidArgs".into()),
                        reply_serial: Some(req.serial),
                        destination: Some(":1.99".into()),
                        sender: Some(":1.10".into()),
                        signature: "s".into(),
                        endian: b'l',
                        body: w.into_bytes(),
                    };
                    stream.write_all(&marshal_message(&err)).unwrap();
                }
                ("org.freedesktop.DBus.Properties", "Get", _) => {
                    let mut r = DbusReader::new(&req.body, req.endian);
                    let _p_iface = r.read_str().unwrap();
                    let prop = r.read_str().unwrap();
                    if prop == "ChildCount" && path == "/app" {
                        let mut w = DbusWriter::new();
                        w.write_signature("i");
                        w.write_i32(1);
                        send_reply(&mut stream, "v", w.into_bytes());
                    } else if prop == "Name" {
                        let val = match path {
                            "/chooser" => "Select File",
                            "/chooser/loc" => "",
                            "/chooser/open" => "Open",
                            _ => "",
                        };
                        let mut w = DbusWriter::new();
                        w.write_signature("s");
                        w.write_str(val);
                        send_reply(&mut stream, "v", w.into_bytes());
                    }
                }
                ("org.a11y.atspi.Accessible", "GetChildAtIndex", "/app") => {
                    let mut w = DbusWriter::new();
                    w.align(8);
                    w.write_str("");
                    w.write_str("/chooser");
                    send_reply(&mut stream, "(so)", w.into_bytes());
                }
                // `/chooser`: showing, role 19 ("file chooser"), children `/chooser/loc` + `/chooser/open`
                ("org.a11y.atspi.Accessible", "GetState", "/chooser") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| aw.write_u32(1u32 << STATE_SHOWING));
                    send_reply(&mut stream, "au", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetRole", "/chooser") => {
                    let mut w = DbusWriter::new();
                    w.write_u32(19);
                    send_reply(&mut stream, "u", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetChildren", "/chooser") => {
                    let mut w = DbusWriter::new();
                    w.write_array(8, |aw| {
                        aw.align(8);
                        aw.write_str(":1.10");
                        aw.write_str("/chooser/loc");
                        aw.align(8);
                        aw.write_str(":1.10");
                        aw.write_str("/chooser/open");
                    });
                    send_reply(&mut stream, "a(so)", w.into_bytes());
                }
                // `/chooser/loc`: showing + focused, unnamed `text` (role 61), EditableText
                ("org.a11y.atspi.Accessible", "GetState", "/chooser/loc") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| {
                        aw.write_u32((1u32 << STATE_SHOWING) | (1u32 << STATE_FOCUSED));
                    });
                    send_reply(&mut stream, "au", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetRole", "/chooser/loc") => {
                    let mut w = DbusWriter::new();
                    w.write_u32(61);
                    send_reply(&mut stream, "u", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetChildren", "/chooser/loc")
                | ("org.a11y.atspi.Accessible", "GetChildren", "/chooser/open") => {
                    let mut w = DbusWriter::new();
                    w.write_array(8, |_| {});
                    send_reply(&mut stream, "a(so)", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetInterfaces", "/chooser/loc") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| {
                        aw.write_str("org.a11y.atspi.Accessible");
                        aw.write_str("org.a11y.atspi.Text");
                        aw.write_str("org.a11y.atspi.EditableText");
                    });
                    send_reply(&mut stream, "as", w.into_bytes());
                }
                ("org.a11y.atspi.Component", "GrabFocus", "/chooser/loc") => {
                    let mut w = DbusWriter::new();
                    w.write_bool(true);
                    send_reply(&mut stream, "b", w.into_bytes());
                }
                ("org.a11y.atspi.EditableText", "SetTextContents", "/chooser/loc") => {
                    let mut r = DbusReader::new(&req.body, req.endian);
                    stored_text = r.read_str().unwrap();
                    let mut w = DbusWriter::new();
                    w.write_bool(true);
                    send_reply(&mut stream, "b", w.into_bytes());
                }
                ("org.a11y.atspi.Text", "GetText", "/chooser/loc") => {
                    let mut w = DbusWriter::new();
                    w.write_str(&stored_text);
                    send_reply(&mut stream, "s", w.into_bytes());
                }
                // `/chooser/open`: showing + sensitive, role 70 (ROLE_EXTENDED -> GetRoleName -> "push button")
                ("org.a11y.atspi.Accessible", "GetState", "/chooser/open") => {
                    let mut w = DbusWriter::new();
                    w.write_array(4, |aw| {
                        aw.write_u32((1u32 << STATE_SHOWING) | (1u32 << STATE_SENSITIVE));
                    });
                    send_reply(&mut stream, "au", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetRole", "/chooser/open") => {
                    let mut w = DbusWriter::new();
                    w.write_u32(70); // ATSPI_ROLE_EXTENDED
                    send_reply(&mut stream, "u", w.into_bytes());
                }
                ("org.a11y.atspi.Accessible", "GetRoleName", "/chooser/open") => {
                    let mut w = DbusWriter::new();
                    w.write_str("push button");
                    send_reply(&mut stream, "s", w.into_bytes());
                }
                ("org.a11y.atspi.Action", "DoAction", "/chooser/open") => {
                    open_clicked = true;
                    let mut w = DbusWriter::new();
                    w.write_bool(true);
                    send_reply(&mut stream, "b", w.into_bytes());
                }
                other => panic!("unexpected mock AT-SPI call: {other:?}"),
            }
        }
        (stored_text, open_clicked)
    });

    let addr = format!("unix:path={}", sock_path.display());
    let mut client = AtspiClient::connect_address(&addr).unwrap();
    let desktop = client.desktop();
    let showing = client.showing_nodes(&desktop);
    assert_eq!(
        showing,
        vec![
            AtspiRef {
                bus_name: ":1.10".into(),
                path: "/chooser".into()
            },
            AtspiRef {
                bus_name: ":1.10".into(),
                path: "/chooser/loc".into()
            },
            AtspiRef {
                bus_name: ":1.10".into(),
                path: "/chooser/open".into()
            },
        ]
    );
    assert_eq!(client.name(&showing[0]).unwrap(), "Select File");
    assert_eq!(client.role_name(&showing[0]).unwrap(), "file chooser");
    assert_eq!(client.role_name(&showing[2]).unwrap(), "push button");
    assert!(client.grab_focus(&showing[1]).unwrap());
    assert!(client.has_editable_text(&showing[1]).unwrap());
    assert!(
        client
            .set_text_contents(&showing[1], "/tmp/my backup.sshbossbak")
            .unwrap()
    );
    assert_eq!(
        client.get_text(&showing[1], 0, -1).unwrap(),
        "/tmp/my backup.sshbossbak"
    );
    assert!(client.do_action(&showing[2], 0).unwrap());

    drop(client);
    let (final_text, clicked) = server.join().unwrap();
    assert_eq!(final_text, "/tmp/my backup.sshbossbak");
    assert!(clicked);
}
