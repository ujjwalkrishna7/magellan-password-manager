//! Drives the real `magellan-host` binary with Chrome's native-messaging wire format against a
//! mock Magellan app (same handler + PQ channel the GUI uses).

use magellan_core::crypto::KdfParams;
use magellan_core::ipc::{self, proto_msg::*};
use magellan_core::model::Item;
use magellan_core::secretkey::SecretKey;
use magellan_core::service;
use magellan_core::vault::{Credentials, Vault};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

fn frame(body: &str) -> Vec<u8> {
    let mut v = (body.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(body.as_bytes());
    v
}

fn read_reply(out: &mut impl Read) -> Response {
    let mut len = [0u8; 4];
    out.read_exact(&mut len).unwrap();
    let mut buf = vec![0u8; u32::from_le_bytes(len) as usize];
    out.read_exact(&mut buf).unwrap();
    serde_json::from_slice(&buf).unwrap()
}

fn spawn_host(dir: &std::path::Path) -> std::process::Child {
    Command::new(env!("CARGO_BIN_EXE_magellan-host")).env("MAGELLAN_HOME", dir).env("MAGELLAN_NO_LAUNCH", "1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap()
}

#[test]
fn host_relays_requests_to_the_app_and_enforces_schema() {
    let dir = tempfile::tempdir().unwrap();
    let sk = SecretKey::generate();
    let mut v = Vault::create(&Credentials { username: "u", password: "p", secret_key: &sk }, KdfParams::insecure_fast(), "d").unwrap();
    let id = v.put(Item::login("GitHub", "octocat", "hunter2", "https://github.com")).unwrap();

    let psk = ipc::load_or_create_psk(dir.path()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ipc::write_endpoint(dir.path(), listener.local_addr().unwrap().port()).unwrap();
    let app = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        let mut ch = ipc::accept(s, &psk).unwrap();
        let mut seen = vec![];
        while let Ok(m) = ch.recv() {
            seen.push(String::from_utf8_lossy(&m).to_string());
            let req: Request = serde_json::from_slice(&m).unwrap();
            let (resp, _) = service::handle(Some(&v), req, 59);
            ch.send(&serde_json::to_vec(&resp).unwrap()).unwrap();
        }
        seen
    });

    let mut host = spawn_host(dir.path());
    let mut stdin = host.stdin.take().unwrap();
    let mut stdout = host.stdout.take().unwrap();

    stdin.write_all(&frame(r#"{"t":"status"}"#)).unwrap();
    assert!(matches!(read_reply(&mut stdout), Response::Status { locked: false, .. }));

    stdin.write_all(&frame(r#"{"t":"query","url":"https://github.com/login"}"#)).unwrap();
    let Response::Matches { items } = read_reply(&mut stdout) else { panic!() };
    assert_eq!(items[0].id, id);

    stdin.write_all(&frame(&format!(r#"{{"t":"fill","id":"{id}","url":"https://github.com/login"}}"#))).unwrap();
    let Response::Fill { username, password, .. } = read_reply(&mut stdout) else { panic!() };
    assert_eq!((username.as_str(), password.as_str()), ("octocat", "hunter2"));

    // Phishing origin is refused by the app, through the host.
    stdin.write_all(&frame(&format!(r#"{{"t":"fill","id":"{id}","url":"https://github.com.evil.io"}}"#))).unwrap();
    assert!(matches!(read_reply(&mut stdout), Response::Error { .. }));

    // Malformed / unknown / extra-field requests never reach the app.
    for bad in [r#"{"t":"rm_rf"}"#, "not json", r#"{"t":"query","url":"https://a.com","evil":1}"#, "{}"] {
        stdin.write_all(&frame(bad)).unwrap();
        match read_reply(&mut stdout) {
            Response::Error { code, .. } => assert_eq!(code, "bad_request", "{bad}"),
            other => panic!("{other:?}"),
        }
    }

    drop(stdin);
    assert!(host.wait().unwrap().success());
    let seen = app.join().unwrap();
    assert_eq!(seen.len(), 4, "only the 4 valid requests may reach the app: {seen:?}");
}

#[test]
fn host_reports_no_app_when_nothing_is_listening() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = spawn_host(dir.path());
    let mut stdin = host.stdin.take().unwrap();
    let mut stdout = host.stdout.take().unwrap();
    stdin.write_all(&frame(r#"{"t":"status"}"#)).unwrap();
    match read_reply(&mut stdout) {
        Response::Error { code, .. } => assert_eq!(code, "no_app"),
        other => panic!("{other:?}"),
    }
    drop(stdin);
    assert!(host.wait().unwrap().success());
}

#[test]
fn host_exits_cleanly_on_oversized_message() {
    let dir = tempfile::tempdir().unwrap();
    let mut host = spawn_host(dir.path());
    let mut stdin = host.stdin.take().unwrap();
    stdin.write_all(&(10_000_000u32).to_le_bytes()).unwrap();
    drop(stdin);
    assert!(host.wait().unwrap().success());
}

#[test]
fn host_relays_the_extension_version_report() {
    let dir = tempfile::tempdir().unwrap();
    let psk = ipc::load_or_create_psk(dir.path()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ipc::write_endpoint(dir.path(), listener.local_addr().unwrap().port()).unwrap();
    let app = std::thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        let mut ch = ipc::accept(s, &psk).unwrap();
        let mut seen = vec![];
        while let Ok(m) = ch.recv() {
            let req: Request = serde_json::from_slice(&m).unwrap();
            seen.push(req.clone());
            let (resp, _) = service::handle(None, req, 59);
            ch.send(&serde_json::to_vec(&resp).unwrap()).unwrap();
        }
        seen
    });
    let mut host = spawn_host(dir.path());
    let mut stdin = host.stdin.take().unwrap();
    let mut stdout = host.stdout.take().unwrap();

    stdin.write_all(&frame(r#"{"t":"hello","version":"0.2.0"}"#)).unwrap();
    assert!(matches!(read_reply(&mut stdout), Response::Status { locked: true, .. }), "a valid version report is answered with the status");
    stdin.write_all(&frame(r#"{"t":"hello","version":"not-a-version"}"#)).unwrap();
    match read_reply(&mut stdout) {
        Response::Error { code, .. } => assert_eq!(code, "bad_request"),
        other => panic!("{other:?}"),
    }
    drop(stdin);
    assert!(host.wait().unwrap().success());
    let seen = app.join().unwrap();
    assert_eq!(seen[0], Request::Hello { version: "0.2.0".into() });
}

#[test]
fn background_lookups_never_start_the_app() {
    // No app is listening. If the host tried to launch one for these, the test would still pass
    // here (MAGELLAN_NO_LAUNCH is unset), so instead assert they fail fast with `no_app`: a launch
    // attempt waits ~8 s for the app to come up.
    let dir = tempfile::tempdir().unwrap();
    let mut host = Command::new(env!("CARGO_BIN_EXE_magellan-host")).env("MAGELLAN_HOME", dir.path()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut stdin = host.stdin.take().unwrap();
    let mut stdout = host.stdout.take().unwrap();
    for req in [r#"{"t":"peek","url":"https://github.com"}"#, r#"{"t":"lock"}"#, r#"{"t":"hello","version":"0.4.0"}"#, r#"{"t":"save_preview","url":"https://a.com","username":"u","password":"p"}"#] {
        let t = std::time::Instant::now();
        stdin.write_all(&frame(req)).unwrap();
        match read_reply(&mut stdout) {
            Response::Error { code, .. } => assert_eq!(code, "no_app", "{req}"),
            other => panic!("{req}: {other:?}"),
        }
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{req} tried to start the app");
    }
    drop(stdin);
    assert!(host.wait().unwrap().success());
}
