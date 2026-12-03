//! The 256-bit Secret Key: a high-entropy third factor that never leaves your devices.
//! Even if the vault dump in cloud storage is stolen and the master password is weak,
//! brute force is infeasible because the attacker would also need 256 random bits.

use crate::crypto;
use crate::error::{Error, Result};
use data_encoding::BASE32_NOPAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const PREFIX: &str = "MGLN";

#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl SecretKey {
    pub fn generate() -> Self {
        Self(Zeroizing::new(crypto::random()))
    }

    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn checksum(key: &[u8; 32]) -> [u8; 2] {
        let mut h = Sha256::new();
        h.update(b"magellan-secret-key-checksum");
        h.update(key);
        let d = h.finalize();
        [d[0], d[1]]
    }

    /// `MGLN-XXXXX-XXXXX-...` (key + 16-bit checksum, Base32, grouped for easy transcription).
    pub fn to_display(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(Vec::with_capacity(34));
        raw.extend_from_slice(&*self.0);
        raw.extend_from_slice(&Self::checksum(&self.0));
        let enc = Zeroizing::new(BASE32_NOPAD.encode(&raw));
        let mut out = String::from(PREFIX);
        for chunk in enc.as_bytes().chunks(5) {
            out.push('-');
            out.push_str(std::str::from_utf8(chunk).expect("base32 is ascii"));
        }
        Zeroizing::new(out)
    }

    pub fn parse(s: &str) -> Result<Self> {
        let cleaned: Zeroizing<String> =
            Zeroizing::new(s.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_uppercase());
        // The prefix letters are valid Base32, so disambiguate by length (55 data chars).
        let data = if cleaned.len() == 55 + PREFIX.len() && cleaned.starts_with(PREFIX) {
            &cleaned[PREFIX.len()..]
        } else {
            &cleaned[..]
        };
        if data.len() != 55 {
            return Err(Error::BadSecretKey);
        }
        let raw = Zeroizing::new(BASE32_NOPAD.decode(data.as_bytes()).map_err(|_| Error::BadSecretKey)?);
        if raw.len() != 34 {
            return Err(Error::BadSecretKey);
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw[..32]);
        if !crypto::ct_eq(&Self::checksum(&key), &raw[32..]) {
            key.fill(0);
            return Err(Error::BadSecretKey);
        }
        Ok(Self::from_bytes(key))
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_parse_roundtrip() {
        for _ in 0..50 {
            let k = SecretKey::generate();
            let s = k.to_display();
            assert!(s.starts_with("MGLN-"));
            assert_eq!(s.split('-').count(), 12);
            let p = SecretKey::parse(&s).unwrap();
            assert_eq!(k.as_bytes(), p.as_bytes());
        }
    }

    #[test]
    fn parse_is_forgiving_about_format() {
        let k = SecretKey::generate();
        let s = k.to_display();
        let lower = s.to_lowercase();
        assert_eq!(SecretKey::parse(&lower).unwrap().as_bytes(), k.as_bytes());
        let spaced = s.replace('-', " ");
        assert_eq!(SecretKey::parse(&spaced).unwrap().as_bytes(), k.as_bytes());
        let no_prefix = s.strip_prefix("MGLN-").unwrap();
        assert_eq!(SecretKey::parse(no_prefix).unwrap().as_bytes(), k.as_bytes());
        assert_eq!(SecretKey::parse(&format!("  {}\n", s.as_str())).unwrap().as_bytes(), k.as_bytes());
    }

    #[test]
    fn typos_are_detected() {
        let k = SecretKey::generate();
        let s = k.to_display().to_string();
        let mut caught = 0;
        let bytes: Vec<char> = s.chars().collect();
        for i in 5..bytes.len() {
            if bytes[i] == '-' {
                continue;
            }
            let mut c = bytes.clone();
            c[i] = if c[i] == 'A' { 'B' } else { 'A' };
            let t: String = c.into_iter().collect();
            if SecretKey::parse(&t).is_err() {
                caught += 1;
            }
        }
        // 16-bit checksum: every single-character substitution must be caught.
        assert_eq!(caught, 55);
    }

    #[test]
    fn malformed_inputs_rejected() {
        assert!(SecretKey::parse("").is_err());
        assert!(SecretKey::parse("MGLN-AAAAA").is_err());
        assert!(SecretKey::parse(&"1".repeat(55)).is_err());
        assert!(SecretKey::parse(&"A".repeat(60)).is_err());
        assert!(SecretKey::parse("not a key at all").is_err());
    }

    #[test]
    fn debug_never_leaks() {
        let k = SecretKey::generate();
        assert_eq!(format!("{k:?}"), "SecretKey(<redacted>)");
    }
}
