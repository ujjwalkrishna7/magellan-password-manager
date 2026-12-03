//! Cryptographic primitives.
//!
//! * KDF: Argon2id (memory-hard) keyed with a 256-bit Secret Key.
//! * Cipher: **cascade** of AES-256-GCM-SIV (inner) and XChaCha20-Poly1305 (outer)
//!   under independent keys. Breaking the data requires breaking both.
//! * All keys are 256-bit symmetric: Grover's algorithm leaves >=128-bit security,
//!   so no RSA/ECC (or any asymmetric primitive) protects vault data at rest.

use crate::error::{Error, Result};
use crate::secretkey::SecretKey;
use aes_gcm_siv::Aes256GcmSiv;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const NONCE_X: usize = 24;
pub const NONCE_SIV: usize = 12;
pub const TAG: usize = 16;

pub fn fill_random(buf: &mut [u8]) {
    // An unavailable OS RNG is unrecoverable; refusing to continue is the only safe option.
    getrandom::fill(buf).expect("operating system RNG unavailable");
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill_random(&mut b);
    b
}

/// Uniformly random integer in `0..n` (rejection sampling, no modulo bias).
pub fn uniform(n: usize) -> usize {
    assert!(n > 0);
    let n = n as u64;
    let zone = u64::MAX - (u64::MAX % n);
    loop {
        let v = getrandom::u64().expect("operating system RNG unavailable");
        if v < zone {
            return (v % n) as usize;
        }
    }
}

/// Argon2id cost parameters (stored in the vault header).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// Default for real vaults: 256 MiB, 3 passes, 4 lanes (~1s on a modern desktop).
    pub const fn strong() -> Self {
        Self { m_kib: 256 * 1024, t: 3, p: 4 }
    }
    /// Paranoid: 1 GiB, 4 passes.
    pub const fn paranoid() -> Self {
        Self { m_kib: 1024 * 1024, t: 4, p: 4 }
    }
    /// ONLY for tests: trivially cheap and therefore insecure.
    pub const fn insecure_fast() -> Self {
        Self { m_kib: 64, t: 1, p: 1 }
    }
    /// Bounds-check parameters read from an untrusted file (prevents memory-bomb headers).
    pub fn validate(&self) -> Result<()> {
        if self.m_kib < 8 * self.p.max(1) || self.m_kib > 4 * 1024 * 1024 || self.t == 0 || self.t > 64 || self.p == 0 || self.p > 32 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}

/// Two independent 256-bit keys, one per cascade layer.
pub struct Keys {
    pub inner: Zeroizing<[u8; 32]>, // AES-256-GCM-SIV
    pub outer: Zeroizing<[u8; 32]>, // XChaCha20-Poly1305
}

impl Keys {
    pub fn random() -> Self {
        Self { inner: Zeroizing::new(random()), outer: Zeroizing::new(random()) }
    }
    pub fn from_bytes(b: &[u8; 64]) -> Self {
        // Copy straight into the zeroizing buffers: no un-wiped key copies left on the stack.
        let mut i = Zeroizing::new([0u8; 32]);
        let mut o = Zeroizing::new([0u8; 32]);
        i.copy_from_slice(&b[..32]);
        o.copy_from_slice(&b[32..]);
        Self { inner: i, outer: o }
    }
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut b = Zeroizing::new([0u8; 64]);
        b[..32].copy_from_slice(&*self.inner);
        b[32..].copy_from_slice(&*self.outer);
        b
    }
    pub fn duplicate(&self) -> Self {
        Self { inner: self.inner.clone(), outer: self.outer.clone() }
    }
}

/// HKDF-SHA512 expansion into a pair of cascade keys.
pub fn derive_keys(ikm: &[u8], salt: &[u8], info: &[u8]) -> Keys {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut okm = Zeroizing::new([0u8; 64]);
    hk.expand(info, &mut *okm).expect("64 bytes is a valid HKDF-SHA512 length");
    Keys::from_bytes(&okm)
}

fn normalize(s: &str) -> Zeroizing<String> {
    Zeroizing::new(s.nfkc().collect::<String>())
}

/// Stretch (username, password, Secret Key) into a 256-bit master secret.
pub fn stretch(password: &str, username: &str, secret: &SecretKey, salt: &[u8], p: &KdfParams) -> Result<Zeroizing<[u8; 32]>> {
    p.validate()?;
    let pw = normalize(password);
    let un = normalize(username);
    let un_norm = Zeroizing::new(un.trim().to_lowercase());
    let mut input = Zeroizing::new(Vec::with_capacity(pw.len() + un_norm.len() + 1));
    input.extend_from_slice(pw.as_bytes());
    input.push(0);
    input.extend_from_slice(un_norm.as_bytes());
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| Error::Crypto)?;
    let a2 = Argon2::new_with_secret(secret.as_bytes(), Algorithm::Argon2id, Version::V0x13, params).map_err(|_| Error::Crypto)?;
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(&input, salt, &mut *out).map_err(|_| Error::Crypto)?;
    Ok(out)
}

fn inner_cipher(keys: &Keys) -> Aes256GcmSiv {
    Aes256GcmSiv::new_from_slice(&*keys.inner).expect("32-byte key")
}
fn outer_cipher(keys: &Keys) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new_from_slice(&*keys.outer).expect("32-byte key")
}

fn layer_aad(tag: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(tag.len() + aad.len());
    v.extend_from_slice(tag);
    v.extend_from_slice(aad);
    v
}

/// Cascade-encrypt. Output: `nonce24 || XChaCha( nonce12 || AesGcmSiv(plaintext) )`.
pub fn seal(keys: &Keys, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let n_in: [u8; NONCE_SIV] = random();
    let n_out: [u8; NONCE_X] = random();
    let inner_ct = inner_cipher(keys)
        .encrypt(&n_in.into(), Payload { msg: plaintext, aad: &layer_aad(b"MGLN/in/", aad) })
        .expect("AES-GCM-SIV encryption cannot fail for in-memory buffers");
    let mut mid = Zeroizing::new(Vec::with_capacity(NONCE_SIV + inner_ct.len()));
    mid.extend_from_slice(&n_in);
    mid.extend_from_slice(&inner_ct);
    let outer_ct = outer_cipher(keys)
        .encrypt(&n_out.into(), Payload { msg: &mid, aad: &layer_aad(b"MGLN/out/", aad) })
        .expect("XChaCha20-Poly1305 encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(NONCE_X + outer_ct.len());
    out.extend_from_slice(&n_out);
    out.extend_from_slice(&outer_ct);
    out
}

/// Cascade-decrypt. Any failure (wrong key, tampering, truncation) yields `Error::Crypto`.
pub fn open(keys: &Keys, aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_X + TAG + NONCE_SIV + TAG {
        return Err(Error::Crypto);
    }
    let (n_out, rest) = blob.split_at(NONCE_X);
    let n_out: [u8; NONCE_X] = n_out.try_into().map_err(|_| Error::Crypto)?;
    let mid = Zeroizing::new(
        outer_cipher(keys)
            .decrypt(&n_out.into(), Payload { msg: rest, aad: &layer_aad(b"MGLN/out/", aad) })
            .map_err(|_| Error::Crypto)?,
    );
    if mid.len() < NONCE_SIV + TAG {
        return Err(Error::Crypto);
    }
    let (n_in, ct) = mid.split_at(NONCE_SIV);
    let n_in: [u8; NONCE_SIV] = n_in.try_into().map_err(|_| Error::Crypto)?;
    let pt = inner_cipher(keys)
        .decrypt(&n_in.into(), Payload { msg: ct, aad: &layer_aad(b"MGLN/in/", aad) })
        .map_err(|_| Error::Crypto)?;
    Ok(Zeroizing::new(pt))
}

/// Single-layer XChaCha20-Poly1305 used for short-lived in-RAM sealing and IPC frames.
pub fn seal_x(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_X] = random();
    let ct = XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .encrypt(&nonce.into(), Payload { msg: plaintext, aad })
        .expect("encryption cannot fail for in-memory buffers");
    let mut out = Vec::with_capacity(NONCE_X + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

pub fn open_x(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_X + TAG {
        return Err(Error::Crypto);
    }
    let (n, ct) = blob.split_at(NONCE_X);
    let n: [u8; NONCE_X] = n.try_into().map_err(|_| Error::Crypto)?;
    XChaCha20Poly1305::new_from_slice(key)
        .expect("32-byte key")
        .decrypt(&n.into(), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::Crypto)
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// A `Vec<u8>` writer that never leaves un-zeroed copies behind when it grows.
pub struct ZeroVec {
    buf: Zeroizing<Vec<u8>>,
}

impl ZeroVec {
    pub fn with_capacity(c: usize) -> Self {
        Self { buf: Zeroizing::new(Vec::with_capacity(c.max(256))) }
    }
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.buf
    }
}

impl std::io::Write for ZeroVec {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.capacity() - self.buf.len() < data.len() {
            let new_cap = (self.buf.capacity() * 2).max(self.buf.len() + data.len());
            let mut bigger = Zeroizing::new(Vec::with_capacity(new_cap));
            bigger.extend_from_slice(&self.buf);
            self.buf.zeroize(); // wipes the old allocation before it is freed
            self.buf = bigger;
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::random()
    }

    #[test]
    fn cascade_roundtrip() {
        let k = keys();
        let ct = seal(&k, b"aad", b"hello world");
        assert_eq!(&*open(&k, b"aad", &ct).unwrap(), b"hello world");
    }

    #[test]
    fn cascade_empty_plaintext() {
        let k = keys();
        let ct = seal(&k, b"", b"");
        assert_eq!(open(&k, b"", &ct).unwrap().len(), 0);
    }

    #[test]
    fn cascade_is_randomised() {
        let k = keys();
        assert_ne!(seal(&k, b"a", b"same"), seal(&k, b"a", b"same"));
    }

    #[test]
    fn cascade_rejects_wrong_key_aad_and_tamper() {
        let k = keys();
        let ct = seal(&k, b"aad", b"secret");
        assert!(open(&keys(), b"aad", &ct).is_err());
        assert!(open(&k, b"other", &ct).is_err());
        for i in [0, NONCE_X, ct.len() / 2, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert!(open(&k, b"aad", &bad).is_err(), "flip at {i}");
        }
        assert!(open(&k, b"aad", &ct[..ct.len() - 1]).is_err());
        assert!(open(&k, b"aad", &[]).is_err());
        assert!(open(&k, b"aad", &ct[..10]).is_err());
    }

    #[test]
    fn cascade_layers_use_independent_keys() {
        let k = keys();
        let ct = seal(&k, b"", b"x");
        // Same outer key but a different inner key must fail.
        let k2 = Keys { inner: Zeroizing::new(random()), outer: k.outer.clone() };
        assert!(open(&k2, b"", &ct).is_err());
        let k3 = Keys { inner: k.inner.clone(), outer: Zeroizing::new(random()) };
        assert!(open(&k3, b"", &ct).is_err());
    }

    #[test]
    fn single_layer_roundtrip_and_tamper() {
        let key: [u8; 32] = random();
        let ct = seal_x(&key, b"ctx", b"data");
        assert_eq!(&*open_x(&key, b"ctx", &ct).unwrap(), b"data");
        assert!(open_x(&key, b"bad", &ct).is_err());
        let mut bad = ct.clone();
        *bad.last_mut().unwrap() ^= 0x80;
        assert!(open_x(&key, b"ctx", &bad).is_err());
        assert!(open_x(&key, b"ctx", &[0u8; 5]).is_err());
    }

    #[test]
    fn stretch_depends_on_every_factor() {
        let sk = SecretKey::generate();
        let sk2 = SecretKey::generate();
        let salt = [7u8; 32];
        let p = KdfParams::insecure_fast();
        let base = stretch("pw", "alice", &sk, &salt, &p).unwrap();
        assert_eq!(*base, *stretch("pw", "alice", &sk, &salt, &p).unwrap());
        assert_ne!(*base, *stretch("pw2", "alice", &sk, &salt, &p).unwrap());
        assert_ne!(*base, *stretch("pw", "bob", &sk, &salt, &p).unwrap());
        assert_ne!(*base, *stretch("pw", "alice", &sk2, &salt, &p).unwrap());
        assert_ne!(*base, *stretch("pw", "alice", &sk, &[8u8; 32], &p).unwrap());
    }

    #[test]
    fn stretch_normalises_username_and_unicode() {
        let sk = SecretKey::generate();
        let salt = [1u8; 32];
        let p = KdfParams::insecure_fast();
        let a = stretch("pw", "Alice ", &sk, &salt, &p).unwrap();
        let b = stretch("pw", "alice", &sk, &salt, &p).unwrap();
        assert_eq!(*a, *b);
        // "é" precomposed vs. decomposed must derive the same key (NFKC).
        let c = stretch("caf\u{e9}", "u", &sk, &salt, &p).unwrap();
        let d = stretch("cafe\u{301}", "u", &sk, &salt, &p).unwrap();
        assert_eq!(*c, *d);
    }

    #[test]
    fn kdf_validation_blocks_memory_bombs() {
        assert!(KdfParams { m_kib: u32::MAX, t: 1, p: 1 }.validate().is_err());
        assert!(KdfParams { m_kib: 64, t: 0, p: 1 }.validate().is_err());
        assert!(KdfParams { m_kib: 64, t: 1, p: 0 }.validate().is_err());
        assert!(KdfParams { m_kib: 64, t: 1000, p: 1 }.validate().is_err());
        assert!(KdfParams::strong().validate().is_ok());
        assert!(KdfParams::paranoid().validate().is_ok());
    }

    #[test]
    fn uniform_is_in_range_and_covers_all_values() {
        let mut seen = [false; 7];
        for _ in 0..2000 {
            let v = uniform(7);
            assert!(v < 7);
            seen[v] = true;
        }
        assert!(seen.iter().all(|s| *s));
        assert_eq!(uniform(1), 0);
    }

    #[test]
    fn zerovec_grows_correctly() {
        use std::io::Write;
        let mut z = ZeroVec::with_capacity(1);
        let data: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        for chunk in data.chunks(97) {
            z.write_all(chunk).unwrap();
        }
        assert_eq!(z.as_slice(), &data[..]);
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }

    #[test]
    fn keys_roundtrip_bytes() {
        let k = keys();
        let k2 = Keys::from_bytes(&k.to_bytes());
        assert_eq!(*k.inner, *k2.inner);
        assert_eq!(*k.outer, *k2.outer);
    }
}
