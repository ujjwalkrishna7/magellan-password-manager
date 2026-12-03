//! Decryption of Bitwarden's **password-protected** JSON export (`passwordProtected: true`).
//!
//! Format (as produced by Bitwarden clients):
//! ```text
//! { "encrypted": true, "passwordProtected": true, "salt": "...", "kdfType": 0|1,
//!   "kdfIterations": n, "kdfMemory": MiB, "kdfParallelism": p,
//!   "encKeyValidation_DO_NOT_EDIT": "2.iv|ct|mac", "data": "2.iv|ct|mac" }
//! ```
//! * master key: PBKDF2-HMAC-SHA256(password, salt, iterations) or, for Argon2id,
//!   Argon2id(password, SHA-256(salt), t = iterations, m = memory MiB, p = parallelism)
//! * stretched with HKDF-Expand-SHA256 (info `"enc"` / `"mac"`) into an AES key and a MAC key
//! * each EncString is type 2: AES-256-CBC (PKCS#7) with HMAC-SHA256 over `iv || ciphertext`
//!
//! Account-restricted exports (no `passwordProtected`) are encrypted with the account's own key,
//! which never leaves Bitwarden's clients; they cannot be opened here.
//!
//! This is an *import-only* compatibility path for data that is already protected with classical
//! password-based crypto (it is symmetric, so not quantum-weakened beyond Grover). Magellan never
//! writes this format.

use crate::error::{Error, Result};
use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, KeyIvInit};
use data_encoding::BASE64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const MAX_PBKDF2_ITERS: u64 = 10_000_000;
const MAX_ARGON_MEM_MIB: u64 = 2048;
const MAX_ARGON_ITERS: u64 = 64;
const MAX_ARGON_LANES: u64 = 16;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Kind {
    /// Not an encrypted Bitwarden export.
    Plain,
    /// Encrypted with an export password: can be imported with that password.
    PasswordProtected,
    /// Encrypted with the Bitwarden account key: cannot be imported.
    AccountRestricted,
}

pub fn detect(bytes: &[u8]) -> Kind {
    let t = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if !t.iter().find(|b| !b.is_ascii_whitespace()).map(|b| *b == b'{').unwrap_or(false) {
        return Kind::Plain;
    }
    let Ok(v) = serde_json::from_slice::<Value>(t) else { return Kind::Plain };
    if v.get("encrypted").and_then(|x| x.as_bool()) != Some(true) {
        return Kind::Plain;
    }
    if v.get("passwordProtected").and_then(|x| x.as_bool()) == Some(true) {
        Kind::PasswordProtected
    } else {
        Kind::AccountRestricted
    }
}

struct EncKeys {
    enc: Zeroizing<[u8; 32]>,
    mac: Zeroizing<[u8; 32]>,
}

fn bad(msg: &str) -> Error {
    Error::Import(msg.into())
}

fn num(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

fn derive(password: &str, root: &Value) -> Result<EncKeys> {
    let salt = root.get("salt").and_then(|v| v.as_str()).ok_or_else(|| bad("export is missing its salt"))?;
    let kdf = num(root, "kdfType").unwrap_or(0);
    let mut master = Zeroizing::new([0u8; 32]);
    match kdf {
        0 => {
            let iters = num(root, "kdfIterations").ok_or_else(|| bad("export is missing kdfIterations"))?;
            if iters == 0 || iters > MAX_PBKDF2_ITERS {
                return Err(bad("export uses an unreasonable PBKDF2 iteration count"));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iters as u32, &mut *master);
        }
        1 => {
            let t = num(root, "kdfIterations").ok_or_else(|| bad("export is missing kdfIterations"))?;
            let m = num(root, "kdfMemory").ok_or_else(|| bad("export is missing kdfMemory"))?;
            let p = num(root, "kdfParallelism").ok_or_else(|| bad("export is missing kdfParallelism"))?;
            if t == 0 || t > MAX_ARGON_ITERS || m == 0 || m > MAX_ARGON_MEM_MIB || p == 0 || p > MAX_ARGON_LANES {
                return Err(bad("export uses unreasonable Argon2 parameters"));
            }
            let salt_hash = Sha256::digest(salt.as_bytes());
            let params = Params::new((m * 1024) as u32, t as u32, p as u32, Some(32)).map_err(|_| bad("invalid Argon2 parameters"))?;
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt_hash, &mut *master)
                .map_err(|_| bad("Argon2 failed"))?;
        }
        _ => return Err(bad("export uses an unknown key-derivation type")),
    }
    let hk = Hkdf::<Sha256>::from_prk(&*master).map_err(|_| Error::Crypto)?;
    let mut enc = Zeroizing::new([0u8; 32]);
    let mut mac = Zeroizing::new([0u8; 32]);
    hk.expand(b"enc", &mut *enc).map_err(|_| Error::Crypto)?;
    hk.expand(b"mac", &mut *mac).map_err(|_| Error::Crypto)?;
    Ok(EncKeys { enc, mac })
}

/// Decrypt one `2.iv|ct|mac` EncString. A wrong key and a tampered string are indistinguishable.
fn dec_string(s: &str, keys: &EncKeys) -> Result<Zeroizing<Vec<u8>>> {
    let rest = s.strip_prefix("2.").ok_or_else(|| bad("unsupported encryption type in export"))?;
    let mut parts = rest.split('|');
    let (iv, ct, tag) = (parts.next(), parts.next(), parts.next());
    let (Some(iv), Some(ct), Some(tag)) = (iv, ct, tag) else { return Err(bad("malformed encrypted field")) };
    if parts.next().is_some() {
        return Err(bad("malformed encrypted field"));
    }
    let dec = |x: &str| BASE64.decode(x.as_bytes()).map_err(|_| bad("malformed encrypted field"));
    let (iv, ct, tag) = (dec(iv)?, dec(ct)?, dec(tag)?);
    if iv.len() != 16 || ct.is_empty() || ct.len() % 16 != 0 {
        return Err(bad("malformed encrypted field"));
    }
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*keys.mac).map_err(|_| Error::Crypto)?;
    mac.update(&iv);
    mac.update(&ct);
    // verify_slice is constant-time
    mac.verify_slice(&tag).map_err(|_| bad("wrong export password (or the file is damaged)"))?;
    let mut buf = Zeroizing::new(ct);
    let cipher = cbc::Decryptor::<Aes256>::new_from_slices(&*keys.enc, &iv).map_err(|_| Error::Crypto)?;
    let n = cipher.decrypt_padded::<Pkcs7>(&mut buf).map_err(|_| bad("wrong export password (or the file is damaged)"))?.len();
    buf.truncate(n);
    Ok(buf)
}

/// Decrypt a password-protected export into the plain Bitwarden JSON bytes.
pub fn decrypt(bytes: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>> {
    let t = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let root: Value = serde_json::from_slice(t).map_err(|e| bad(&format!("not valid JSON: {e}")))?;
    match detect(t) {
        Kind::PasswordProtected => {}
        Kind::AccountRestricted => {
            return Err(bad(
                "this export is encrypted with your Bitwarden ACCOUNT key, which only Bitwarden's own apps hold. Re-export choosing 'Password protected' (or unencrypted .json) and try again",
            ))
        }
        Kind::Plain => return Err(bad("this export is not encrypted")),
    }
    let keys = derive(password, &root)?;
    // The validation string proves the password before we touch the (large) payload.
    if let Some(v) = root.get("encKeyValidation_DO_NOT_EDIT").and_then(|v| v.as_str()) {
        let mut chk = dec_string(v, &keys)?;
        chk.zeroize();
    }
    let data = root.get("data").and_then(|v| v.as_str()).ok_or_else(|| bad("export has no data"))?;
    dec_string(data, &keys)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use cbc::cipher::BlockModeEncrypt;
    use hmac::Mac;

    fn enc_string(plain: &[u8], keys: &EncKeys, iv: [u8; 16]) -> String {
        let mut ct = plain.to_vec();
        ct.resize(plain.len() + 16, 0);
        let n = cbc::Encryptor::<Aes256>::new_from_slices(&*keys.enc, &iv).unwrap().encrypt_padded::<Pkcs7>(&mut ct, plain.len()).unwrap().len();
        ct.truncate(n);
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&*keys.mac).unwrap();
        mac.update(&iv);
        mac.update(&ct);
        let tag = mac.finalize().into_bytes();
        format!("2.{}|{}|{}", BASE64.encode(&iv), BASE64.encode(&ct), BASE64.encode(&tag))
    }

    /// Build an export the way Bitwarden does (independent of the decrypt path's helpers apart from
    /// key derivation, which is the thing both sides must agree on).
    pub(crate) fn make_export(plain: &str, password: &str, kdf_type: u64, iterations: u64) -> Vec<u8> {
        let salt = "c2FsdHNhbHRzYWx0c2FsdA==";
        let mut root = serde_json::json!({
            "encrypted": true, "passwordProtected": true, "salt": salt,
            "kdfType": kdf_type, "kdfIterations": iterations,
        });
        if kdf_type == 1 {
            root["kdfMemory"] = 1.into();
            root["kdfParallelism"] = 1.into();
        } else {
            root["kdfMemory"] = Value::Null;
            root["kdfParallelism"] = Value::Null;
        }
        let keys = derive(password, &root).unwrap();
        root["encKeyValidation_DO_NOT_EDIT"] = enc_string(b"00000000-0000-0000-0000-000000000000", &keys, [7; 16]).into();
        root["data"] = enc_string(plain.as_bytes(), &keys, [9; 16]).into();
        serde_json::to_vec(&root).unwrap()
    }

    #[test]
    fn pbkdf2_roundtrip_and_wrong_password() {
        let f = make_export(r#"{"items":[]}"#, "correct horse", 0, 1000);
        assert_eq!(detect(&f), Kind::PasswordProtected);
        assert_eq!(&**decrypt(&f, "correct horse").unwrap(), br#"{"items":[]}"#);
        let e = decrypt(&f, "wrong").unwrap_err();
        assert!(e.to_string().contains("wrong export password"), "{e}");
    }

    #[test]
    fn argon2_roundtrip() {
        let f = make_export("hello", "pw", 1, 2);
        assert_eq!(&**decrypt(&f, "pw").unwrap(), b"hello");
        assert!(decrypt(&f, "PW").is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let f = make_export("secret data", "pw", 0, 1000);
        let mut v: Value = serde_json::from_slice(&f).unwrap();
        let data = v["data"].as_str().unwrap().to_string();
        // flip one character inside the ciphertext part
        let mut parts: Vec<String> = data.split('|').map(String::from).collect();
        let mut ct = BASE64.decode(parts[1].as_bytes()).unwrap();
        ct[0] ^= 1;
        parts[1] = BASE64.encode(&ct);
        v["data"] = parts.join("|").into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").is_err());
    }

    #[test]
    fn rejects_resource_bombs_and_garbage() {
        let mut v: Value = serde_json::from_slice(&make_export("x", "pw", 0, 1000)).unwrap();
        v["kdfIterations"] = 4_000_000_000u64.into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").unwrap_err().to_string().contains("unreasonable"));
        let mut v: Value = serde_json::from_slice(&make_export("x", "pw", 1, 2)).unwrap();
        v["kdfMemory"] = 1_000_000u64.into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").unwrap_err().to_string().contains("unreasonable"));
        let mut v: Value = serde_json::from_slice(&make_export("x", "pw", 0, 1000)).unwrap();
        v["data"] = "2.AAAA|BBBB".into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").is_err());
        v["data"] = "0.AAAA|BBBB|CCCC".into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").is_err());
        v["kdfType"] = 9.into();
        assert!(decrypt(&serde_json::to_vec(&v).unwrap(), "pw").is_err());
    }

    #[test]
    fn account_restricted_is_explained() {
        let f = br#"{"encrypted":true,"encKeyValidation_DO_NOT_EDIT":"2.a|b|c","data":"2.a|b|c"}"#;
        assert_eq!(detect(f), Kind::AccountRestricted);
        assert!(decrypt(f, "x").unwrap_err().to_string().contains("ACCOUNT key"));
        assert_eq!(detect(br#"{"encrypted":false,"items":[]}"#), Kind::Plain);
        assert_eq!(detect(b"a,b,c\n1,2,3"), Kind::Plain);
    }
}
