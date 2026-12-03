//! End-to-end functional tests: real files on disk, two simulated devices sharing a "Google Drive"
//! folder, Bitwarden import, and the browser-extension path over a real TCP + ML-KEM channel.

use magellan_core::crypto::KdfParams;
use magellan_core::generator::{generate_password, PasswordOptions};
use magellan_core::import;
use magellan_core::ipc::{self, proto_msg::*};
use magellan_core::model::*;
use magellan_core::secretkey::SecretKey;
use magellan_core::service;
use magellan_core::vault::{write_atomic, Credentials, Vault};
use std::path::Path;

const BITWARDEN_EXPORT: &str = r#"{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[
 {"type":1,"folderId":"f1","name":"GitHub","favorite":true,"login":{"username":"octocat","password":"hunter2","totp":"otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub","uris":[{"uri":"https://github.com/login","match":null}]}},
 {"type":1,"name":"Bank","login":{"username":"alice","password":"s3cr3t!","uris":[{"uri":"https://bank.example","match":1}]}},
 {"type":2,"name":"Recovery codes","notes":"1111 2222 3333"},
 {"type":3,"name":"Visa","card":{"cardholderName":"Alice","number":"4111111111111111","code":"123","expMonth":"1","expYear":"2031","brand":"Visa"}}]}"#;

struct Device<'a> {
    name: &'static str,
    local: std::path::PathBuf,
    sk: &'a SecretKey,
}

impl<'a> Device<'a> {
    fn creds(&self) -> Credentials<'a> {
        Credentials { username: "alice", password: "a long master passphrase", secret_key: self.sk }
    }
    fn open(&self) -> Vault {
        Vault::open(&std::fs::read(&self.local).unwrap(), &self.creds(), self.name).unwrap()
    }
    fn save(&self, v: &mut Vault) {
        write_atomic(&self.local, &v.save().unwrap()).unwrap();
    }
    /// What the app's "Sync now" does against the shared file (e.g. in Google Drive).
    fn sync(&self, v: &mut Vault, shared: &Path, last_sync: u64) -> magellan_core::vault::MergeReport {
        let rep = if shared.exists() { v.merge_from_bytes(&std::fs::read(shared).unwrap(), last_sync, true).unwrap() } else { Default::default() };
        let bytes = v.save().unwrap();
        write_atomic(&self.local, &bytes).unwrap();
        write_atomic(shared, &bytes).unwrap();
        rep
    }
}

#[test]
fn bitwarden_import_to_two_device_sync_roundtrip() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("drive").join("magellan.mgv");
    std::fs::create_dir_all(drive.parent().unwrap()).unwrap();
    let sk = SecretKey::generate();

    // --- PC 1: create vault, import from Bitwarden, first sync to "Google Drive".
    let pc1 = Device { name: "pc1", local: tmp.path().join("pc1.mgv"), sk: &sk };
    let mut v1 = Vault::create(&pc1.creds(), KdfParams::insecure_fast(), "pc1").unwrap();
    let parsed = import::parse(BITWARDEN_EXPORT.as_bytes()).unwrap();
    let summary = v1.import_items(parsed.items, true).unwrap();
    assert_eq!((summary.added, summary.folders_created), (4, 1));
    pc1.save(&mut v1);
    pc1.sync(&mut v1, &drive, 0);

    // --- PC 2: starts from the dump (needs master password + Secret Key), then diverges.
    let pc2 = Device { name: "pc2", local: tmp.path().join("pc2.mgv"), sk: &sk };
    std::fs::copy(&drive, &pc2.local).unwrap();
    let mut v2 = pc2.open();
    assert_eq!(v2.counts().total, 4);
    let github = v2.live().into_iter().find(|m| m.name == "GitHub").unwrap().id.clone();
    assert_eq!(v2.totp_code(&github, 59).unwrap().code.len(), 6);
    let last_sync = now_ms();
    std::thread::sleep(std::time::Duration::from_millis(10));

    // PC 2 edits GitHub's password and adds a new login.
    let mut it = v2.get(&github).unwrap();
    it.secrets.password = generate_password(&PasswordOptions::default()).unwrap().to_string();
    let new_pw = it.secrets.password.clone();
    v2.put(it).unwrap();
    let added = v2.put(Item::login("Netflix", "alice", "nf-pass", "https://netflix.com")).unwrap();
    pc2.save(&mut v2);

    // PC 1 meanwhile trashes the note and adds another login.
    let note = v1.live().into_iter().find(|m| m.name == "Recovery codes").unwrap().id.clone();
    v1.trash(&note).unwrap();
    let added1 = v1.put(Item::login("Reddit", "alice", "rd-pass", "https://reddit.com")).unwrap();

    // PC 2 syncs first, then PC 1, then PC 2 again -> everything converges.
    let r2 = pc2.sync(&mut v2, &drive, last_sync);
    assert!(r2.conflicts.is_empty());
    let r1 = pc1.sync(&mut v1, &drive, last_sync);
    assert!(r1.conflicts.is_empty(), "{r1:?}");
    pc2.sync(&mut v2, &drive, now_ms());

    for v in [&v1, &v2] {
        assert_eq!(v.get(&github).unwrap().secrets.password, new_pw);
        assert_eq!(v.get(&github).unwrap().secrets.history[0].password, "hunter2");
        assert!(v.get(&added).is_ok() && v.get(&added1).is_ok());
        assert_eq!(v.trashed().len(), 1);
        assert_eq!(v.live().len(), 5);
        assert_eq!(v.folders().len(), 1);
    }

    // The shared file reopens on a brand-new device and contains no plaintext.
    let raw = std::fs::read(&drive).unwrap();
    let hay = String::from_utf8_lossy(&raw);
    for needle in ["GitHub", "octocat", "hunter2", "bank.example", "4111111111111111", "Recovery"] {
        assert!(!hay.contains(needle), "plaintext '{needle}' found in the cloud dump");
    }
    let pc3 = Vault::open(&raw, &pc1.creds(), "pc3").unwrap();
    assert_eq!(pc3.live().len(), 5);

    // Wrong Secret Key (e.g. attacker who stole the Drive file and guessed the password) fails.
    let other = SecretKey::generate();
    assert!(Vault::open(&raw, &Credentials { username: "alice", password: "a long master passphrase", secret_key: &other }, "x").is_err());
}

#[test]
fn local_file_persists_across_open_save_cycles() {
    let tmp = tempfile::tempdir().unwrap();
    let sk = SecretKey::generate();
    let dev = Device { name: "pc", local: tmp.path().join("v.mgv"), sk: &sk };
    let mut v = Vault::create(&dev.creds(), KdfParams::insecure_fast(), "pc").unwrap();
    dev.save(&mut v);
    for i in 0..5 {
        let mut v = dev.open();
        v.put(Item::login(format!("site{i}"), "u", format!("pw{i}"), "")).unwrap();
        dev.save(&mut v);
    }
    let v = dev.open();
    assert_eq!(v.live().len(), 5);
    assert_eq!(v.header().vault_id.len(), 32);
}

#[test]
fn master_password_change_then_sync_to_stale_device() {
    let tmp = tempfile::tempdir().unwrap();
    let drive = tmp.path().join("shared.mgv");
    let sk = SecretKey::generate();
    let a = Device { name: "a", local: tmp.path().join("a.mgv"), sk: &sk };
    let mut va = Vault::create(&a.creds(), KdfParams::insecure_fast(), "a").unwrap();
    va.put(Item::note("n", "x")).unwrap();
    a.sync(&mut va, &drive, 0);
    let mut vb = Vault::open(&std::fs::read(&drive).unwrap(), &a.creds(), "b").unwrap();

    // Device A rotates both master password and Secret Key, then syncs.
    let sk2 = SecretKey::generate();
    let new = Credentials { username: "alice", password: "new passphrase!", secret_key: &sk2 };
    va.change_credentials(&new, KdfParams::insecure_fast()).unwrap();
    write_atomic(&drive, &va.save().unwrap()).unwrap();

    // Device B (still unlocked with the old credentials in memory) cannot read the re-keyed file
    // until the user enters the new credentials there; then it adopts the new key and merges.
    let remote = std::fs::read(&drive).unwrap();
    assert!(matches!(vb.merge_from_bytes(&remote, now_ms(), true), Err(magellan_core::error::Error::CredentialsChanged)));
    vb.adopt_remote_credentials(&remote, &new).unwrap();
    vb.merge_from_bytes(&remote, now_ms(), true).unwrap();
    let bytes = vb.save().unwrap();
    assert!(Vault::open(&bytes, &new, "b").is_ok());
    assert!(Vault::open(&bytes, &a.creds(), "b").is_err());
}

#[test]
fn browser_extension_path_over_real_tcp_with_mlkem_channel() {
    let sk = SecretKey::generate();
    let mut v = Vault::create(&Credentials { username: "alice", password: "pw", secret_key: &sk }, KdfParams::insecure_fast(), "pc").unwrap();
    let mut gh = Item::login("GitHub", "octocat", "hunter2", "https://github.com");
    gh.secrets.totp = "JBSWY3DPEHPK3PXP".into();
    let id = v.put(gh).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let psk = ipc::load_or_create_psk(dir.path()).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    ipc::write_endpoint(dir.path(), listener.local_addr().unwrap().port()).unwrap();

    // The "app": accepts connections and answers via the same handler the GUI uses.
    let app = std::thread::spawn(move || {
        let mut pending = vec![];
        // Connection 1: an attacker without the PSK must fail the handshake.
        let (s, _) = listener.accept().unwrap();
        assert!(ipc::accept(s, &psk).is_err(), "server must reject a client that lacks the PSK");
        // Connection 2: the legitimate native host.
        let (s, _) = listener.accept().unwrap();
        let mut ch = ipc::accept(s, &psk).unwrap();
        while let Ok(msg) = ch.recv() {
            let req: Request = match serde_json::from_slice(&msg) {
                Ok(r) => r,
                Err(_) => {
                    ch.send(serde_json::to_string(&Response::err("bad_request", "malformed")).unwrap().as_bytes()).unwrap();
                    continue;
                }
            };
            let (resp, p) = service::handle(Some(&v), req, 59);
            if let Some(p) = p {
                pending.push(p);
            }
            ch.send(serde_json::to_string(&resp).unwrap().as_bytes()).unwrap();
        }
        pending.len()
    });

    // Attacker: connects and talks garbage / wrong key.
    {
        let port = ipc::read_endpoint(dir.path()).unwrap();
        let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        assert!(ipc::connect(s, &[0x55; 32]).is_err());
    }

    let mut ch = ipc::connect_to_app(dir.path(), std::time::Duration::from_secs(5)).unwrap();
    let mut call = |r: Request| -> Response {
        ch.send(serde_json::to_string(&r).unwrap().as_bytes()).unwrap();
        serde_json::from_slice(&ch.recv().unwrap()).unwrap()
    };
    assert!(matches!(call(Request::Status), Response::Status { locked: false, .. }));
    let Response::Matches { items } = call(Request::Query { url: "https://github.com/login".into() }) else { panic!() };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, id);
    let Response::Fill { username, password, totp } = call(Request::Fill { id: id.clone(), url: "https://github.com/login".into() }) else { panic!() };
    assert_eq!((username.as_str(), password.as_str()), ("octocat", "hunter2"));
    assert_eq!(totp.unwrap().len(), 6);
    // Phishing page asking for GitHub's credentials is refused by the app.
    assert!(matches!(call(Request::Fill { id, url: "https://github.com.evil.example".into() }), Response::Error { .. }));
    assert!(matches!(call(Request::SaveLogin { url: "https://new.example".into(), username: "me".into(), password: "pw".into(), approved: false }), Response::Queued));
    drop(call);
    drop(ch);
    assert_eq!(app.join().unwrap(), 1);
}
