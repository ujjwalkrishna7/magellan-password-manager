//! WebAuthn authenticator logic: credential creation (registration) and assertions (sign-in).
//!
//! Magellan acts as a *platform authenticator*. The browser extension only marshals bytes; this
//! module (running inside the app) does everything that matters for trust:
//! * the page origin comes from the browser, and the requested RP ID is validated against it;
//! * `clientDataJSON` is built here from that verified origin;
//! * the private key never leaves the vault - only the signature does.
//!
//! Algorithm: ES256 (ECDSA P-256 + SHA-256), the one every relying party supports. Attestation is
//! `none`. Credentials are flagged backup-eligible/backed-up because they sync between your PCs.
//! The signature counter stays 0 (permitted for synced credentials, and it avoids sync conflicts).

use crate::error::{Error, Result};
use crate::model::{now_ms, Passkey};
use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use sha2::{Digest, Sha256};
use url::Host;

pub const ALG_ES256: i32 = -7;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

pub fn b64u(b: &[u8]) -> String {
    BASE64URL_NOPAD.encode(b)
}

/// Decode base64url *or* standard base64, with or without padding.
pub fn unb64u(s: &str) -> Result<Vec<u8>> {
    let norm: String = s.trim().trim_end_matches('=').chars().map(|c| match c {
        '+' => '-',
        '/' => '_',
        c => c,
    }).collect();
    BASE64URL_NOPAD.decode(norm.as_bytes()).map_err(|_| Error::Invalid("bad base64".into()))
}

// ---------------------------------------------------------------------------------------------
// Origin / RP ID validation
// ---------------------------------------------------------------------------------------------

/// Validate a WebAuthn request against the page the browser says it came from.
/// Returns `(origin, rp_id)`. `rp_id: None` means "use the page's own host".
pub fn resolve_rp(page_url: &str, rp_id: Option<&str>) -> Result<(String, String)> {
    let url = crate::uri::parse_page(page_url).ok_or_else(|| Error::Invalid("this page cannot use passkeys".into()))?;
    let Some(Host::Domain(host)) = url.host() else {
        return Err(Error::Invalid("passkeys need a domain name, not an IP address".into()));
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let rp = match rp_id {
        None => host.clone(),
        Some(r) => r.trim().trim_end_matches('.').to_ascii_lowercase(),
    };
    if rp.is_empty() || rp.len() > 253 || !rp.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') || rp.starts_with('.') || rp.contains("..") {
        return Err(Error::Invalid("invalid relying-party id".into()));
    }
    if rp.parse::<std::net::IpAddr>().is_ok() {
        return Err(Error::Invalid("invalid relying-party id".into()));
    }
    let is_host_or_parent = host == rp || host.ends_with(&format!(".{rp}"));
    if !is_host_or_parent {
        return Err(Error::Invalid("the site is not allowed to use that relying-party id".into()));
    }
    if rp != "localhost" {
        // An RP ID may not be a public suffix (e.g. "com", "co.uk"): it would cover unrelated sites.
        let is_suffix = psl::suffix(rp.as_bytes()).map(|s| s.as_bytes() == rp.as_bytes()).unwrap_or(true);
        if is_suffix {
            return Err(Error::Invalid("the relying-party id is a public suffix".into()));
        }
    }
    Ok((url.origin().ascii_serialization(), rp))
}

// ---------------------------------------------------------------------------------------------
// Minimal CBOR encoding (exactly what WebAuthn needs)
// ---------------------------------------------------------------------------------------------

fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    if n < 24 {
        out.push(m | n as u8);
    } else if n <= 0xff {
        out.extend([m | 24, n as u8]);
    } else if n <= 0xffff {
        out.push(m | 25);
        out.extend((n as u16).to_be_bytes());
    } else if n <= 0xffff_ffff {
        out.push(m | 26);
        out.extend((n as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend(n.to_be_bytes());
    }
}
fn cbor_uint(out: &mut Vec<u8>, n: u64) {
    cbor_head(out, 0, n)
}
/// Encode the negative integer `n` (n < 0).
fn cbor_nint(out: &mut Vec<u8>, n: i64) {
    cbor_head(out, 1, (-1 - n) as u64)
}
fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
    cbor_head(out, 2, b.len() as u64);
    out.extend(b);
}
fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, s.len() as u64);
    out.extend(s.as_bytes());
}
fn cbor_map(out: &mut Vec<u8>, n: u64) {
    cbor_head(out, 5, n)
}

// ---------------------------------------------------------------------------------------------
// Credential creation and assertion
// ---------------------------------------------------------------------------------------------

fn signing_key(pk: &Passkey) -> Result<SigningKey> {
    let der = zeroize::Zeroizing::new(unb64u(&pk.private_key)?);
    SigningKey::from_pkcs8_der(&der).map_err(|_| Error::Invalid("stored passkey is damaged".into()))
}

/// True if `private_key` (base64url PKCS#8) is a usable P-256 key.
pub fn valid_private_key(private_key_b64: &str) -> bool {
    unb64u(private_key_b64).ok().map(|d| SigningKey::from_pkcs8_der(&d).is_ok()).unwrap_or(false)
}

/// Bitwarden stores credential ids as a GUID string (16 raw bytes) or `b64.<base64url>`.
pub fn credential_id_from_bitwarden(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix("b64.") {
        return unb64u(rest).ok().filter(|b| !b.is_empty());
    }
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if s.len() == 36 && hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return data_encoding::HEXLOWER_PERMISSIVE.decode(hex.as_bytes()).ok();
    }
    None
}

pub fn credential_id_to_bitwarden(raw: &[u8]) -> String {
    if raw.len() == 16 {
        let h = data_encoding::HEXLOWER.encode(raw);
        format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
    } else {
        format!("b64.{}", b64u(raw))
    }
}

/// Generate a new ES256 credential bound to `rp_id`.
pub fn generate(rp_id: &str, rp_name: &str, user_handle: &[u8], user_name: &str, user_display_name: &str) -> Result<Passkey> {
    let sk = loop {
        let bytes = zeroize::Zeroizing::new(crate::crypto::random::<32>());
        if let Ok(k) = SigningKey::from_slice(&bytes[..]) {
            break k;
        }
    };
    let der = sk.to_pkcs8_der().map_err(|_| Error::Crypto)?;
    Ok(Passkey {
        credential_id: b64u(&crate::crypto::random::<16>()),
        rp_id: rp_id.to_string(),
        rp_name: rp_name.to_string(),
        user_handle: b64u(user_handle),
        user_name: user_name.to_string(),
        user_display_name: user_display_name.to_string(),
        private_key: b64u(der.as_bytes()),
        counter: 0,
        discoverable: true,
        created_ms: now_ms(),
    })
}

fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":{},"crossOrigin":false}}"#,
        b64u(challenge),
        serde_json::to_string(origin).unwrap_or_else(|_| "\"\"".into())
    )
    .into_bytes()
}

fn rp_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// COSE_Key for an ES256 public key.
fn cose_key(sk: &SigningKey) -> Vec<u8> {
    let point = sk.verifying_key().to_sec1_point(false);
    let (x, y) = (point.x().expect("uncompressed point"), point.y().expect("uncompressed point"));
    let mut o = Vec::with_capacity(77);
    cbor_map(&mut o, 5);
    cbor_uint(&mut o, 1); // kty
    cbor_uint(&mut o, 2); //   EC2
    cbor_uint(&mut o, 3); // alg
    cbor_nint(&mut o, ALG_ES256 as i64);
    cbor_nint(&mut o, -1); // crv
    cbor_uint(&mut o, 1); //   P-256
    cbor_nint(&mut o, -2); // x
    cbor_bytes(&mut o, x);
    cbor_nint(&mut o, -3); // y
    cbor_bytes(&mut o, y);
    o
}

pub struct Created {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub public_key_spki: Vec<u8>,
    pub public_key_alg: i32,
}

/// Build the registration response for a freshly generated credential.
pub fn create_response(pk: &Passkey, origin: &str, challenge: &[u8]) -> Result<Created> {
    let sk = signing_key(pk)?;
    let cred_id = unb64u(&pk.credential_id)?;
    let mut auth = Vec::new();
    auth.extend(rp_hash(&pk.rp_id));
    auth.push(FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS | FLAG_AT);
    auth.extend(pk.counter.to_be_bytes());
    auth.extend([0u8; 16]); // AAGUID: all zeros (no attestation)
    auth.extend((cred_id.len() as u16).to_be_bytes());
    auth.extend(&cred_id);
    auth.extend(cose_key(&sk));
    // attestationObject = {"fmt":"none","attStmt":{},"authData":h'..'}   (canonical key order)
    let mut att = Vec::new();
    cbor_map(&mut att, 3);
    cbor_text(&mut att, "fmt");
    cbor_text(&mut att, "none");
    cbor_text(&mut att, "attStmt");
    cbor_map(&mut att, 0);
    cbor_text(&mut att, "authData");
    cbor_bytes(&mut att, &auth);
    let spki = sk.verifying_key().to_public_key_der().map_err(|_| Error::Crypto)?;
    Ok(Created {
        credential_id: cred_id,
        client_data_json: client_data("webauthn.create", challenge, origin),
        attestation_object: att,
        authenticator_data: auth,
        public_key_spki: spki.as_bytes().to_vec(),
        public_key_alg: ALG_ES256,
    })
}

pub struct Asserted {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER-encoded ECDSA signature.
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

/// Sign a WebAuthn assertion with a stored credential.
pub fn assert(pk: &Passkey, origin: &str, challenge: &[u8]) -> Result<Asserted> {
    let sk = signing_key(pk)?;
    let mut auth = Vec::with_capacity(37);
    auth.extend(rp_hash(&pk.rp_id));
    auth.push(FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS);
    auth.extend(pk.counter.to_be_bytes());
    let cdj = client_data("webauthn.get", challenge, origin);
    let mut msg = auth.clone();
    msg.extend(Sha256::digest(&cdj));
    let sig: Signature = sk.sign(&msg);
    Ok(Asserted {
        credential_id: unb64u(&pk.credential_id)?,
        client_data_json: cdj,
        authenticator_data: auth,
        signature: sig.to_der().as_bytes().to_vec(),
        user_handle: unb64u(&pk.user_handle)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use p256::pkcs8::DecodePublicKey;

    fn pk() -> Passkey {
        generate("example.com", "Example", b"user-1", "alice", "Alice A.").unwrap()
    }

    #[test]
    fn rp_resolution_rules() {
        let ok = |u: &str, r: Option<&str>| resolve_rp(u, r);
        assert_eq!(ok("https://login.example.com/x?y", None).unwrap(), ("https://login.example.com".into(), "login.example.com".into()));
        assert_eq!(ok("https://login.example.com", Some("example.com")).unwrap().1, "example.com");
        assert_eq!(ok("https://EXAMPLE.com:8443/", Some("Example.COM")).unwrap(), ("https://example.com:8443".into(), "example.com".into()));
        assert_eq!(ok("http://localhost:3000/", Some("localhost")).unwrap(), ("http://localhost:3000".into(), "localhost".into()));
        // not a parent of the page host
        assert!(ok("https://example.com", Some("evil.com")).is_err());
        assert!(ok("https://notexample.com", Some("example.com")).is_err(), "suffix match must be on a label boundary");
        assert!(ok("https://example.com", Some("sub.example.com")).is_err(), "a parent page may not claim a child domain");
        // public suffixes and nonsense
        assert!(ok("https://example.co.uk", Some("co.uk")).is_err());
        assert!(ok("https://example.com", Some("com")).is_err());
        assert!(ok("https://example.com", Some("")).is_err());
        assert!(ok("https://example.com", Some("exa mple.com")).is_err());
        assert!(ok("https://example.com", Some(".example.com")).is_err());
        // pages that can never use passkeys
        assert!(ok("http://example.com", None).is_err(), "plain http");
        assert!(ok("https://127.0.0.1", None).is_err(), "IP host");
        assert!(ok("http://127.0.0.1:8000", Some("127.0.0.1")).is_err());
        assert!(ok("ftp://example.com", None).is_err());
        assert!(ok("chrome://settings", None).is_err());
        assert!(ok("not a url", None).is_err());
    }

    #[test]
    fn base64_is_tolerant() {
        assert_eq!(unb64u("-_8").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(unb64u("+/8=").unwrap(), vec![0xfb, 0xff]);
        assert_eq!(unb64u("").unwrap(), Vec::<u8>::new());
        assert!(unb64u("!!!").is_err());
    }

    #[test]
    fn registration_response_is_well_formed() {
        let p = pk();
        let c = create_response(&p, "https://example.com", b"0123456789abcdef").unwrap();
        // authData layout
        let a = &c.authenticator_data;
        assert_eq!(&a[..32], &Sha256::digest(b"example.com")[..]);
        assert_eq!(a[32], 0x5d, "UP|UV|BE|BS|AT");
        assert_eq!(&a[33..37], &[0, 0, 0, 0]);
        assert_eq!(&a[37..53], &[0u8; 16]);
        let id_len = u16::from_be_bytes([a[53], a[54]]) as usize;
        assert_eq!(id_len, 16);
        assert_eq!(&a[55..55 + id_len], &c.credential_id[..]);
        // attestation object decodes with an independent CBOR library
        let v: ciborium::Value = ciborium::from_reader(&c.attestation_object[..]).unwrap();
        let m = v.as_map().unwrap();
        let get = |k: &str| m.iter().find(|(kk, _)| kk.as_text() == Some(k)).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(get("fmt").as_text(), Some("none"));
        assert!(get("attStmt").as_map().unwrap().is_empty());
        assert_eq!(get("authData").as_bytes().unwrap(), a);
        // COSE key at the tail decodes to a P-256 key equal to the SPKI we return
        let cose: ciborium::Value = ciborium::from_reader(&a[55 + id_len..]).unwrap();
        let cm = cose.as_map().unwrap();
        let int = |k: i64| cm.iter().find(|(kk, _)| kk.as_integer().map(|i| i128::from(i) == k as i128).unwrap_or(false)).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(i128::from(int(1).as_integer().unwrap()), 2);
        assert_eq!(i128::from(int(3).as_integer().unwrap()), -7);
        assert_eq!(i128::from(int(-1).as_integer().unwrap()), 1);
        let (x, y) = (int(-2).as_bytes().unwrap().clone(), int(-3).as_bytes().unwrap().clone());
        let vk = VerifyingKey::from_public_key_der(&c.public_key_spki).unwrap();
        let pt = vk.to_sec1_point(false);
        assert_eq!(pt.x().unwrap().as_slice(), &x[..]);
        assert_eq!(pt.y().unwrap().as_slice(), &y[..]);
        // clientDataJSON
        let cd: serde_json::Value = serde_json::from_slice(&c.client_data_json).unwrap();
        assert_eq!(cd["type"], "webauthn.create");
        assert_eq!(cd["origin"], "https://example.com");
        assert_eq!(cd["crossOrigin"], false);
        assert_eq!(unb64u(cd["challenge"].as_str().unwrap()).unwrap(), b"0123456789abcdef");
    }

    #[test]
    fn assertion_signature_verifies_like_a_relying_party_would() {
        let p = pk();
        let created = create_response(&p, "https://example.com", b"c1c1c1c1c1c1c1c1").unwrap();
        let a = assert(&p, "https://example.com", b"challenge-challenge").unwrap();
        // RP side: verify DER signature over authData || SHA256(clientDataJSON) with the registered key.
        let vk = VerifyingKey::from_public_key_der(&created.public_key_spki).unwrap();
        let mut msg = a.authenticator_data.clone();
        msg.extend(Sha256::digest(&a.client_data_json));
        let sig = Signature::from_der(&a.signature).unwrap();
        vk.verify(&msg, &sig).unwrap();
        // ... and fails for any tampering
        let mut bad = msg.clone();
        bad[0] ^= 1;
        assert!(vk.verify(&bad, &sig).is_err());
        // authData: rpIdHash | flags | counter, with no attested-credential-data
        assert_eq!(a.authenticator_data.len(), 37);
        assert_eq!(a.authenticator_data[32], 0x1d);
        assert_eq!(a.credential_id, created.credential_id);
        assert_eq!(a.user_handle, b"user-1");
        let cd: serde_json::Value = serde_json::from_slice(&a.client_data_json).unwrap();
        assert_eq!(cd["type"], "webauthn.get");
    }

    #[test]
    fn origin_in_client_data_is_json_escaped() {
        let cd = client_data("webauthn.get", b"x", "https://ex\"ample.com");
        let v: serde_json::Value = serde_json::from_slice(&cd).expect("must stay valid JSON");
        assert_eq!(v["origin"], "https://ex\"ample.com");
    }

    #[test]
    fn credentials_are_unique_and_keys_are_distinct() {
        let (a, b) = (pk(), pk());
        assert_ne!(a.credential_id, b.credential_id);
        assert_ne!(a.private_key, b.private_key);
        assert_eq!(unb64u(&a.credential_id).unwrap().len(), 16);
    }

    #[test]
    fn damaged_key_is_rejected_not_panicked() {
        let mut p = pk();
        p.private_key = b64u(b"not a key");
        assert!(assert(&p, "https://example.com", b"x").is_err());
        assert!(create_response(&p, "https://example.com", b"x").is_err());
    }

    #[test]
    fn bitwarden_credential_id_forms() {
        let raw: Vec<u8> = (0u8..16).collect();
        let g = credential_id_to_bitwarden(&raw);
        assert_eq!(g, "00010203-0405-0607-0809-0a0b0c0d0e0f");
        assert_eq!(credential_id_from_bitwarden(&g).unwrap(), raw);
        assert_eq!(credential_id_from_bitwarden(&g.to_uppercase()).unwrap(), raw);
        let long: Vec<u8> = (0u8..40).collect();
        let b = credential_id_to_bitwarden(&long);
        assert!(b.starts_with("b64."));
        assert_eq!(credential_id_from_bitwarden(&b).unwrap(), long);
        assert!(credential_id_from_bitwarden("garbage").is_none());
        assert!(credential_id_from_bitwarden("b64.").is_none());
    }

    #[test]
    fn debug_output_hides_the_key() {
        let p = pk();
        assert!(!format!("{p:?}").contains(&p.private_key));
    }
}
