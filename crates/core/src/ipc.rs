//! Post-quantum authenticated channel between the Magellan app and the browser native host.
//!
//! Handshake (one round trip, over any `Read + Write` stream, in practice loopback TCP):
//! ```text
//! S -> C : "MGLN-IPC1" | nonce_s(32) | ML-KEM-1024 encapsulation key (1568 B)
//! C -> S : nonce_c(32) | ML-KEM ciphertext (1568 B) | HMAC-SHA256(psk, "client" | transcript)
//! S -> C : HMAC-SHA256(psk, "server" | transcript)
//! ```
//! * ML-KEM-1024 (FIPS 203, formally verified libcrux implementation) gives a post-quantum,
//!   forward-secret shared secret; no RSA/ECC anywhere.
//! * The 256-bit pre-shared key (`host.key`, readable only by the current OS user) authenticates
//!   both sides, so another local process that merely finds the port cannot talk to the vault.
//! * Session keys = HKDF-SHA512(ss || psk, SHA-256(transcript)); one key per direction.
//! * Every frame is XChaCha20-Poly1305 with the direction and a strictly increasing counter bound
//!   in as AAD: tampering, replay, reordering, and reflection are all rejected.

use crate::crypto;
use crate::error::{Error, Result};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use libcrux_ml_kem::mlkem1024 as kem;
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAGIC: &[u8] = b"MGLN-IPC1";
pub const MAX_FRAME: usize = 1 << 20;
const EK_LEN: usize = 1568;
const CT_LEN: usize = 1568;
const HELLO_LEN: usize = 9 + 32 + EK_LEN;
const REPLY_LEN: usize = 32 + CT_LEN + 32;

pub type Psk = Zeroizing<[u8; 32]>;

fn proto(msg: &str) -> Error {
    Error::Protocol(msg.to_string())
}

fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> Result<()> {
    if data.len() > MAX_FRAME {
        return Err(proto("frame too large"));
    }
    w.write_all(&(data.len() as u32).to_be_bytes())?;
    w.write_all(data)?;
    w.flush()?;
    Ok(())
}

fn read_frame<R: Read>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(proto("frame exceeds size limit"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn tag(psk: &[u8; 32], label: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(psk).expect("HMAC accepts any key length");
    m.update(label);
    m.update(transcript);
    m.finalize().into_bytes().into()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Server,
    Client,
}

pub struct SecureChannel<S> {
    stream: S,
    k_send: Zeroizing<[u8; 32]>,
    k_recv: Zeroizing<[u8; 32]>,
    n_send: u64,
    n_recv: u64,
    role: Role,
}

fn session_keys(ss: &[u8], psk: &[u8; 32], transcript: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss);
    ikm.extend_from_slice(psk);
    let salt = Sha256::digest(transcript);
    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(b"magellan/ipc/v1", &mut *okm).expect("64 bytes is a valid HKDF-SHA512 length");
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&okm[..32]);
    b.copy_from_slice(&okm[32..]);
    (a, b) // (client->server, server->client)
}

/// Server side of the handshake (the Magellan app).
pub fn accept<S: Read + Write>(mut stream: S, psk: &[u8; 32]) -> Result<SecureChannel<S>> {
    let nonce_s: [u8; 32] = crypto::random();
    let kp = kem::generate_key_pair(crypto::random::<64>());
    let mut hello = Vec::with_capacity(HELLO_LEN);
    hello.extend_from_slice(MAGIC);
    hello.extend_from_slice(&nonce_s);
    hello.extend_from_slice(kp.public_key().as_slice());
    write_frame(&mut stream, &hello)?;

    let reply = read_frame(&mut stream, REPLY_LEN)?;
    if reply.len() != REPLY_LEN {
        return Err(proto("malformed client reply"));
    }
    let (nonce_c, rest) = reply.split_at(32);
    let (ct, tag_c) = rest.split_at(CT_LEN);
    let mut transcript = hello;
    transcript.extend_from_slice(nonce_c);
    transcript.extend_from_slice(ct);
    if !crypto::ct_eq(&tag(psk, b"client", &transcript), tag_c) {
        return Err(proto("client authentication failed"));
    }
    let ct_arr: [u8; CT_LEN] = ct.try_into().map_err(|_| proto("bad ciphertext"))?;
    let ss = Zeroizing::new(kem::decapsulate(kp.private_key(), &kem::MlKem1024Ciphertext::from(ct_arr)));
    let (c2s, s2c) = session_keys(&*ss, psk, &transcript);
    write_frame(&mut stream, &tag(psk, b"server", &transcript))?;
    Ok(SecureChannel { stream, k_send: s2c, k_recv: c2s, n_send: 0, n_recv: 0, role: Role::Server })
}

/// Client side of the handshake (the native-messaging host).
pub fn connect<S: Read + Write>(mut stream: S, psk: &[u8; 32]) -> Result<SecureChannel<S>> {
    let hello = read_frame(&mut stream, HELLO_LEN)?;
    if hello.len() != HELLO_LEN || &hello[..MAGIC.len()] != MAGIC {
        return Err(proto("not a Magellan server"));
    }
    let ek: [u8; EK_LEN] = hello[MAGIC.len() + 32..].try_into().map_err(|_| proto("bad encapsulation key"))?;
    let pk = kem::MlKem1024PublicKey::from(ek);
    if !kem::validate_public_key(&pk) {
        return Err(proto("invalid ML-KEM public key"));
    }
    let (ct, ss) = kem::encapsulate(&pk, crypto::random::<32>());
    let ss = Zeroizing::new(ss);
    let nonce_c: [u8; 32] = crypto::random();
    let mut transcript = hello;
    transcript.extend_from_slice(&nonce_c);
    transcript.extend_from_slice(ct.as_slice());
    let mut reply = Vec::with_capacity(REPLY_LEN);
    reply.extend_from_slice(&nonce_c);
    reply.extend_from_slice(ct.as_slice());
    reply.extend_from_slice(&tag(psk, b"client", &transcript));
    write_frame(&mut stream, &reply)?;
    let tag_s = read_frame(&mut stream, 32)?;
    if !crypto::ct_eq(&tag(psk, b"server", &transcript), &tag_s) {
        return Err(proto("server authentication failed"));
    }
    let (c2s, s2c) = session_keys(&*ss, psk, &transcript);
    Ok(SecureChannel { stream, k_send: c2s, k_recv: s2c, n_send: 0, n_recv: 0, role: Role::Client })
}

fn aad(dir: u8, counter: u64) -> [u8; 9] {
    let mut a = [0u8; 9];
    a[0] = dir;
    a[1..].copy_from_slice(&counter.to_be_bytes());
    a
}

impl<S: Read + Write> SecureChannel<S> {
    fn dir_send(&self) -> u8 {
        if self.role == Role::Client {
            0
        } else {
            1
        }
    }

    pub fn send(&mut self, plaintext: &[u8]) -> Result<()> {
        let ct = crypto::seal_x(&self.k_send, &aad(self.dir_send(), self.n_send), plaintext);
        write_frame(&mut self.stream, &ct)?;
        self.n_send += 1;
        Ok(())
    }

    pub fn recv(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let frame = read_frame(&mut self.stream, MAX_FRAME + 64)?;
        let peer_dir = 1 - self.dir_send();
        let pt = crypto::open_x(&self.k_recv, &aad(peer_dir, self.n_recv), &frame).map_err(|_| proto("message authentication failed"))?;
        self.n_recv += 1;
        Ok(pt)
    }

    pub fn into_inner(self) -> S {
        self.stream
    }
    pub fn get_ref(&self) -> &S {
        &self.stream
    }
}

// ------------------------------------------------------------------------------------------
// Discovery files
// ------------------------------------------------------------------------------------------

/// Where Magellan keeps its non-vault files. `MAGELLAN_HOME` overrides (used by tests).
pub fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("MAGELLAN_HOME") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    {
        if let Some(a) = std::env::var_os("APPDATA") {
            return PathBuf::from(a).join("Magellan");
        }
    }
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(x).join("magellan");
    }
    if let Some(h) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(h).join(".local").join("share").join("magellan");
    }
    PathBuf::from(".magellan")
}

pub fn load_or_create_psk(dir: &Path) -> Result<Psk> {
    let path = dir.join("host.key");
    if let Ok(bytes) = std::fs::read(&path) {
        if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
            return Ok(Zeroizing::new(arr));
        }
    }
    std::fs::create_dir_all(dir)?;
    let psk: Psk = Zeroizing::new(crypto::random());
    crate::vault::write_atomic(&path, &*psk)?;
    restrict_permissions(&path);
    Ok(psk)
}

#[cfg(unix)]
fn restrict_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}
#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) {} // %APPDATA% is private to the user by default ACLs

pub fn write_endpoint(dir: &Path, port: u16) -> Result<()> {
    let body = serde_json::json!({"port": port, "pid": std::process::id()});
    crate::vault::write_atomic(&dir.join("ipc.json"), body.to_string().as_bytes())
}

pub fn read_endpoint(dir: &Path) -> Result<u16> {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("ipc.json"))?)?;
    v.get("port").and_then(|p| p.as_u64()).and_then(|p| u16::try_from(p).ok()).ok_or_else(|| proto("bad endpoint file"))
}

pub fn remove_endpoint(dir: &Path) {
    let _ = std::fs::remove_file(dir.join("ipc.json"));
}

/// Connect to the running app (loopback only) and complete the handshake.
pub fn connect_to_app(dir: &Path, timeout: std::time::Duration) -> Result<SecureChannel<std::net::TcpStream>> {
    let port = read_endpoint(dir)?;
    let psk = load_or_create_psk(dir)?;
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let s = std::net::TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.set_nodelay(true)?;
    connect(s, &psk)
}

// ------------------------------------------------------------------------------------------
// Application protocol
// ------------------------------------------------------------------------------------------

pub mod proto_msg {
    use crate::model::ItemKind;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Request {
        Status,
        /// The browser extension reports its own version so the app can tell the user when a newer
        /// extension is bundled. Carries no secrets and never launches the app.
        Hello {
            version: String,
        },
        /// Logins matching a page URL (metadata only; never secrets).
        Query {
            url: String,
        },
        /// Same answer as `Query`, but the native host never starts the app for it: used for
        /// background lookups (toolbar badge, field hints, context menu) the user did not ask for.
        Peek {
            url: String,
        },
        /// Credentials for one item on one page; the app re-verifies the URL match.
        Fill {
            id: String,
            url: String,
        },
        /// Payment card fields for a user-chosen card, to fill into a checkout form on `url`.
        FillCard {
            id: String,
            url: String,
        },
        /// Identity (name, address, contact) fields for a user-chosen identity, to fill on `url`.
        /// Government numbers (SSN, passport, licence) are never released for filling.
        FillIdentity {
            id: String,
            url: String,
        },
        /// Vault browsing for the toolbar popup: metadata of items matching `query`, optionally of
        /// the given kinds only. Never secrets.
        List {
            #[serde(default)]
            query: String,
            #[serde(default)]
            kinds: Vec<ItemKind>,
        },
        /// Display details of one item for the popup. Secret values are masked; they can only be
        /// copied through the app (`Copy`).
        Item {
            id: String,
        },
        /// The current authenticator code of one item.
        Totp {
            id: String,
        },
        /// Put one field of one item on the clipboard. The app does the copying (excluded from
        /// clipboard history and cloud sync, cleared after the user's timeout), so the secret never
        /// passes through the browser.
        Copy {
            id: String,
            field: String,
        },
        /// Put text the extension already holds (a freshly generated password) on the clipboard
        /// through the app, with the same history exclusion and auto-clear.
        CopyText {
            text: String,
        },
        Generate {
            #[serde(default)]
            length: Option<usize>,
            #[serde(default)]
            symbols: Option<bool>,
            #[serde(default)]
            digits: Option<bool>,
            #[serde(default)]
            uppercase: Option<bool>,
            #[serde(default)]
            avoid_ambiguous: Option<bool>,
            /// Diceware passphrase instead of a character password.
            #[serde(default)]
            passphrase: Option<bool>,
            #[serde(default)]
            words: Option<usize>,
            #[serde(default)]
            separator: Option<String>,
            #[serde(default)]
            capitalize: Option<bool>,
            #[serde(default)]
            number: Option<bool>,
        },
        /// What saving this login would do (`new`, `update` or `exists`), so the extension can
        /// offer the right prompt. Stores nothing.
        SavePreview {
            url: String,
            username: String,
            password: String,
        },
        /// A login the user just submitted on a page. Without `approved` the app asks the user
        /// before storing; `approved` means the user already chose "Save" in the extension's own
        /// prompt (never honoured for items that require the master password).
        SaveLogin {
            url: String,
            username: String,
            password: String,
            #[serde(default)]
            approved: bool,
        },
        /// Bring the Magellan window to the front (e.g. to unlock it). (Empty struct variants, unlike
        /// unit variants, reject unknown fields.)
        ShowApp {},
        /// Lock the vault now.
        Lock {},
        /// WebAuthn registration. All binary fields are base64url. The user must approve in the app.
        PasskeyCreate {
            url: String,
            #[serde(default)]
            rp_id: Option<String>,
            #[serde(default)]
            rp_name: String,
            user_id: String,
            #[serde(default)]
            user_name: String,
            #[serde(default)]
            user_display_name: String,
            challenge: String,
            /// COSE algorithm ids the site accepts (empty = browser defaults).
            #[serde(default)]
            algs: Vec<i32>,
            #[serde(default)]
            exclude: Vec<String>,
        },
        /// WebAuthn sign-in. `allow` empty = any discoverable credential for the site.
        PasskeyGet {
            url: String,
            #[serde(default)]
            rp_id: Option<String>,
            challenge: String,
            #[serde(default)]
            allow: Vec<String>,
        },
        /// Ask whether the user has answered a pending passkey prompt.
        PasskeyPoll {
            ticket: String,
        },
        PasskeyCancel {
            ticket: String,
        },
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct MatchInfo {
        pub id: String,
        pub name: String,
        pub username: String,
        pub has_totp: bool,
        #[serde(default)]
        pub favorite: bool,
        /// Needs the master password: the browser cannot fill it.
        #[serde(default)]
        pub reprompt: bool,
        #[serde(default)]
        pub has_passkey: bool,
    }

    /// One vault item as the popup lists it (no secrets).
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct ItemInfo {
        pub id: String,
        pub kind: ItemKind,
        pub name: String,
        /// Second line: username, card brand and last digits, identity name...
        pub sub: String,
        /// Host of the first website, for display.
        #[serde(default)]
        pub host: String,
        #[serde(default)]
        pub favorite: bool,
        #[serde(default)]
        pub reprompt: bool,
        #[serde(default)]
        pub has_passkey: bool,
    }

    /// One row of the popup's item view. `secret` values arrive masked; `copy` says whether the
    /// field can be copied with `Request::Copy { field: key }`.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    pub struct DetailField {
        pub key: String,
        pub label: String,
        pub value: String,
        #[serde(default)]
        pub secret: bool,
        #[serde(default)]
        pub copy: bool,
    }

    // One short-lived reply per message: the size of the largest variant (an identity's fields)
    // does not matter, and boxing would complicate the wire format's serde mapping.
    #[allow(clippy::large_enum_variant)]
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case")]
    pub enum Response {
        Status {
            locked: bool,
            version: String,
            /// The connected extension is older than the one bundled with this app.
            #[serde(default)]
            ext_update: bool,
        },
        Matches {
            items: Vec<MatchInfo>,
        },
        Items {
            items: Vec<ItemInfo>,
            /// More items matched than were returned: narrow the search.
            #[serde(default)]
            truncated: bool,
        },
        ItemDetail {
            item: ItemInfo,
            fields: Vec<DetailField>,
            /// Websites as openable `https://` / `http://` URLs.
            #[serde(default)]
            urls: Vec<String>,
            #[serde(default)]
            has_totp: bool,
        },
        Fill {
            username: String,
            password: String,
            totp: Option<String>,
        },
        Card {
            holder: String,
            brand: String,
            number: String,
            exp_month: String,
            exp_year: String,
            code: String,
        },
        Identity {
            title: String,
            first_name: String,
            middle_name: String,
            last_name: String,
            company: String,
            email: String,
            phone: String,
            username: String,
            address1: String,
            address2: String,
            address3: String,
            city: String,
            state: String,
            postal_code: String,
            country: String,
        },
        Totp {
            code: String,
            remaining: u64,
            period: u64,
        },
        Generated {
            password: String,
            /// Theoretical strength of the generator settings used.
            #[serde(default)]
            bits: f64,
        },
        /// `action`: `new` (no such login), `update` (same site and username, different
        /// password: `name` is the existing item) or `exists` (already stored as is).
        SavePreview {
            action: String,
            #[serde(default)]
            name: String,
        },
        Queued,
        /// A passkey prompt is waiting for the user; poll with this ticket.
        PasskeyPending {
            ticket: String,
        },
        PasskeyWaiting,
        PasskeyCreated {
            credential_id: String,
            client_data_json: String,
            attestation_object: String,
            authenticator_data: String,
            public_key: String,
            public_key_alg: i32,
        },
        PasskeyAsserted {
            credential_id: String,
            client_data_json: String,
            authenticator_data: String,
            signature: String,
            user_handle: String,
        },
        /// The app will not handle this request. `fallback`: let the browser's own flow proceed;
        /// otherwise the user said no and the page should see "not allowed".
        PasskeyDeclined {
            fallback: bool,
        },
        Error {
            code: String,
            message: String,
        },
    }

    impl Response {
        pub fn err(code: &str, message: &str) -> Self {
            Response::Error { code: code.into(), message: message.into() }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver, Sender};

    /// In-memory duplex stream for deterministic handshake tests.
    struct Pipe {
        tx: Sender<Vec<u8>>,
        rx: Receiver<Vec<u8>>,
        buf: Vec<u8>,
        corrupt_at: Option<usize>,
        written: usize,
        pending: Vec<u8>,
    }

    impl Read for Pipe {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.buf.is_empty() {
                match self.rx.recv_timeout(std::time::Duration::from_secs(5)) {
                    Ok(v) => self.buf = v,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Ok(0),
                    Err(_) => return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "test pipe timeout")),
                }
            }
            let n = out.len().min(self.buf.len());
            out[..n].copy_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
            Ok(n)
        }
    }

    impl Write for Pipe {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            let mut d = data.to_vec();
            if let Some(at) = self.corrupt_at {
                if at >= self.written && at < self.written + d.len() {
                    d[at - self.written] ^= 0x01;
                }
            }
            self.written += d.len();
            self.pending.extend_from_slice(&d);
            Ok(data.len())
        }
        // One flush == one message, so a whole frame is delivered atomically.
        fn flush(&mut self) -> std::io::Result<()> {
            if !self.pending.is_empty() {
                let _ = self.tx.send(std::mem::take(&mut self.pending));
            }
            Ok(())
        }
    }

    fn duplex() -> (Pipe, Pipe) {
        let (t1, r1) = channel();
        let (t2, r2) = channel();
        (Pipe { tx: t1, rx: r2, buf: vec![], corrupt_at: None, written: 0, pending: vec![] }, Pipe { tx: t2, rx: r1, buf: vec![], corrupt_at: None, written: 0, pending: vec![] })
    }

    fn psk() -> [u8; 32] {
        crypto::random()
    }

    fn connected() -> (SecureChannel<Pipe>, SecureChannel<Pipe>) {
        let (a, b) = duplex();
        let k = psk();
        let t = std::thread::spawn(move || accept(a, &k).unwrap());
        let c = connect(b, &k).unwrap();
        (t.join().unwrap(), c)
    }

    #[test]
    fn handshake_and_bidirectional_messages() {
        let (mut s, mut c) = connected();
        c.send(b"hello server").unwrap();
        assert_eq!(&*s.recv().unwrap(), b"hello server");
        s.send(b"hello client").unwrap();
        s.send(b"second").unwrap();
        assert_eq!(&*c.recv().unwrap(), b"hello client");
        assert_eq!(&*c.recv().unwrap(), b"second");
        for i in 0..50u32 {
            c.send(&i.to_le_bytes()).unwrap();
            assert_eq!(&*s.recv().unwrap(), &i.to_le_bytes());
        }
        c.send(b"").unwrap();
        assert_eq!(s.recv().unwrap().len(), 0);
    }

    #[test]
    fn wrong_psk_is_rejected_by_both_sides() {
        let (a, b) = duplex();
        let (k1, k2) = (psk(), psk());
        let t = std::thread::spawn(move || accept(a, &k1).map(|_| ()));
        let c = connect(b, &k2);
        assert!(c.is_err());
        assert!(matches!(t.join().unwrap(), Err(Error::Protocol(_))));
    }

    #[test]
    fn rogue_server_without_psk_cannot_impersonate() {
        // A rogue server completes the KEM step but cannot produce a valid server tag.
        let (a, b) = duplex();
        let real = psk();
        let t = std::thread::spawn(move || accept(a, &psk()).map(|_| ()));
        assert!(connect(b, &real).is_err());
        let _ = t.join();
    }

    #[test]
    fn sessions_derive_distinct_keys() {
        let (s1, _c1) = connected();
        let (s2, _c2) = connected();
        assert_ne!(*s1.k_send, *s2.k_send);
        assert_ne!(*s1.k_recv, *s2.k_recv);
        assert_ne!(*s1.k_send, *s1.k_recv);
    }

    #[test]
    fn tampered_frame_is_rejected() {
        let (mut s, mut c) = connected();
        c.stream.corrupt_at = Some(c.stream.written + 4 + 30); // inside the next ciphertext
        c.send(b"secret request").unwrap();
        assert!(s.recv().is_err());
    }

    #[test]
    fn replayed_and_reordered_frames_are_rejected() {
        let (mut s, mut c) = connected();
        c.send(b"one").unwrap();
        c.send(b"two").unwrap();
        // Capture the two raw frames from the pipe, then deliver them out of order / twice.
        let f1 = s.stream.rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let f2 = s.stream.rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        let (tx, rx) = channel();
        tx.send(f2.clone()).unwrap();
        s.stream.rx = rx;
        s.stream.buf.clear();
        assert!(s.recv().is_err(), "reordered frame must fail (counter mismatch)");
        // A failed frame does not advance the counter; in-order delivery still works.
        let (tx, rx) = channel();
        tx.send(f1.clone()).unwrap();
        tx.send(f2).unwrap();
        tx.send(f1).unwrap(); // replay of frame 1
        s.stream.rx = rx;
        s.stream.buf.clear();
        assert_eq!(&*s.recv().unwrap(), b"one");
        assert_eq!(&*s.recv().unwrap(), b"two");
        assert!(s.recv().is_err(), "replayed frame must fail");
    }

    #[test]
    fn reflection_is_rejected() {
        // A client frame echoed back to the client must not decrypt (direction bound in AAD, distinct keys).
        let (s, mut c) = connected();
        c.send(b"ping").unwrap();
        let raw = s.stream.rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        c.stream.buf.clear();
        let (tx, rx) = channel();
        tx.send(raw).unwrap();
        c.stream.rx = rx;
        assert!(c.recv().is_err());
    }

    #[test]
    fn oversized_and_garbage_input_rejected() {
        let (a, mut b) = duplex();
        let k = psk();
        // Garbage "hello" from a non-Magellan server.
        write_frame(&mut b, b"HTTP/1.1 200 OK").unwrap();
        let (a2, b2) = (a, b);
        drop(b2.tx.clone());
        let r = connect(a2, &k);
        assert!(r.is_err());
        // Oversized frame length.
        let (mut x, y) = duplex();
        x.write_all(&(u32::MAX).to_be_bytes()).unwrap();
        x.flush().unwrap();
        let mut y = y;
        assert!(read_frame(&mut y, 100).is_err());
        // Truncated frame.
        let (mut x, mut y) = duplex();
        x.write_all(&[0, 0, 0, 10, 1, 2]).unwrap();
        x.flush().unwrap();
        drop(x);
        assert!(read_frame(&mut y, 100).is_err());
    }

    #[test]
    fn server_rejects_malformed_client_reply() {
        let (a, mut b) = duplex();
        let k = psk();
        let t = std::thread::spawn(move || accept(a, &k).map(|_| ()));
        let _hello = read_frame(&mut b, HELLO_LEN).unwrap();
        write_frame(&mut b, &[0u8; 10]).unwrap();
        assert!(t.join().unwrap().is_err());
    }

    #[test]
    fn works_over_real_tcp() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let k = psk();
        let t = std::thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            let mut ch = accept(s, &k).unwrap();
            let m = ch.recv().unwrap();
            ch.send(&m).unwrap();
        });
        let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let mut c = connect(s, &k).unwrap();
        c.send(b"echo me").unwrap();
        assert_eq!(&*c.recv().unwrap(), b"echo me");
        t.join().unwrap();
    }

    #[test]
    fn psk_file_is_stable_and_endpoint_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let a = load_or_create_psk(dir.path()).unwrap();
        let b = load_or_create_psk(dir.path()).unwrap();
        assert_eq!(*a, *b);
        write_endpoint(dir.path(), 4242).unwrap();
        assert_eq!(read_endpoint(dir.path()).unwrap(), 4242);
        remove_endpoint(dir.path());
        assert!(read_endpoint(dir.path()).is_err());
        // A corrupt key file is replaced rather than trusted.
        std::fs::write(dir.path().join("host.key"), b"short").unwrap();
        assert_eq!(load_or_create_psk(dir.path()).unwrap().len(), 32);
    }

    #[test]
    fn request_schema_is_strict() {
        use proto_msg::*;
        let r: Request = serde_json::from_str(r#"{"t":"query","url":"https://a.com"}"#).unwrap();
        assert_eq!(r, Request::Query { url: "https://a.com".into() });
        assert!(serde_json::from_str::<Request>(r#"{"t":"query","url":"x","extra":1}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"t":"rm_rf"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"t":"fill","id":"a"}"#).is_err());
        let g: Request = serde_json::from_str(r#"{"t":"generate"}"#).unwrap();
        assert_eq!(
            g,
            Request::Generate { length: None, symbols: None, digits: None, uppercase: None, avoid_ambiguous: None, passphrase: None, words: None, separator: None, capitalize: None, number: None }
        );
        // Older extensions omit `approved`: it defaults to "ask in the app".
        let s: Request = serde_json::from_str(r#"{"t":"save_login","url":"https://a.com","username":"u","password":"p"}"#).unwrap();
        assert!(matches!(s, Request::SaveLogin { approved: false, .. }));
        assert!(serde_json::from_str::<Request>(r#"{"t":"show_app","x":1}"#).is_err());
        assert_eq!(serde_json::from_str::<Request>(r#"{"t":"show_app"}"#).unwrap(), Request::ShowApp {});
        assert_eq!(serde_json::to_string(&Request::Lock {}).unwrap(), r#"{"t":"lock"}"#);
        assert!(serde_json::from_str::<Request>(r#"{"t":"copy","id":"a"}"#).is_err());
        // Older apps' replies (no new optional fields) still parse in this version.
        let m: Response = serde_json::from_str(r#"{"t":"matches","items":[{"id":"a","name":"n","username":"u","has_totp":false}]}"#).unwrap();
        assert!(matches!(m, Response::Matches { items } if !items[0].reprompt));
        let resp = Response::err("locked", "vault is locked");
        let j = serde_json::to_string(&resp).unwrap();
        assert_eq!(serde_json::from_str::<Response>(&j).unwrap(), resp);
    }
}
