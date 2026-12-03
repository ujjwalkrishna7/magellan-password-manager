//! TOTP (RFC 6238) two-factor codes: SHA-1/256/512, 6-8 digits, custom periods,
//! `otpauth://` URIs, bare Base32 seeds and Steam Guard (`steam://`).
//! HMAC-based, so unaffected by quantum attacks beyond Grover's square-root speedup.

use crate::error::{Error, Result};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::sync::OnceLock;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Sha1,
    Sha256,
    Sha512,
}

pub struct Totp {
    secret: Zeroizing<Vec<u8>>,
    pub algo: Algo,
    pub digits: u32,
    pub period: u64,
    pub steam: bool,
    pub issuer: Option<String>,
    pub account: Option<String>,
}

const STEAM_ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";

fn base32() -> &'static data_encoding::Encoding {
    static ENC: OnceLock<data_encoding::Encoding> = OnceLock::new();
    ENC.get_or_init(|| {
        let mut spec = data_encoding::Specification::new();
        spec.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
        spec.check_trailing_bits = false; // authenticator seeds in the wild are often non-canonical
        spec.encoding().expect("valid base32 spec")
    })
}

fn decode_seed(s: &str) -> Result<Zeroizing<Vec<u8>>> {
    let cleaned: Zeroizing<String> = Zeroizing::new(
        s.chars().filter(|c| !c.is_whitespace() && *c != '-' && *c != '=').collect::<String>().to_uppercase(),
    );
    if cleaned.is_empty() {
        return Err(Error::Invalid("empty authenticator key".into()));
    }
    base32()
        .decode(cleaned.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| Error::Invalid("authenticator key is not valid Base32".into()))
        .and_then(|v| if v.is_empty() { Err(Error::Invalid("empty authenticator key".into())) } else { Ok(v) })
}

impl Totp {
    pub fn parse(input: &str) -> Result<Totp> {
        let s = input.trim();
        if s.is_empty() {
            return Err(Error::Invalid("empty authenticator key".into()));
        }
        if let Some(rest) = s.strip_prefix("steam://") {
            return Ok(Totp { secret: decode_seed(rest)?, algo: Algo::Sha1, digits: 5, period: 30, steam: true, issuer: Some("Steam".into()), account: None });
        }
        if s.len() >= 10 && s[..10].eq_ignore_ascii_case("otpauth://") {
            let url = url::Url::parse(s).map_err(|_| Error::Invalid("malformed otpauth URI".into()))?;
            if !url.host_str().map(|h| h.eq_ignore_ascii_case("totp")).unwrap_or(false) {
                return Err(Error::Invalid("only time-based (totp) codes are supported".into()));
            }
            let mut secret = None;
            let mut algo = Algo::Sha1;
            let mut digits = 6;
            let mut period = 30;
            let mut issuer = None;
            for (k, v) in url.query_pairs() {
                match k.to_ascii_lowercase().as_str() {
                    "secret" => secret = Some(decode_seed(&v)?),
                    "algorithm" => {
                        algo = match v.to_ascii_uppercase().as_str() {
                            "SHA1" => Algo::Sha1,
                            "SHA256" => Algo::Sha256,
                            "SHA512" => Algo::Sha512,
                            _ => return Err(Error::Invalid("unsupported otpauth algorithm".into())),
                        }
                    }
                    "digits" => {
                        digits = v.parse().map_err(|_| Error::Invalid("bad digits".into()))?;
                        if !(6..=8).contains(&digits) {
                            return Err(Error::Invalid("digits must be 6-8".into()));
                        }
                    }
                    "period" => {
                        period = v.parse().map_err(|_| Error::Invalid("bad period".into()))?;
                        if period == 0 || period > 3600 {
                            return Err(Error::Invalid("period must be 1-3600 seconds".into()));
                        }
                    }
                    "issuer" => issuer = Some(v.to_string()),
                    _ => {}
                }
            }
            let secret = secret.ok_or_else(|| Error::Invalid("otpauth URI has no secret".into()))?;
            let label = percent_decode(url.path().trim_start_matches('/'));
            let (label_issuer, account) = match label.split_once(':') {
                Some((i, a)) => (Some(i.trim().to_string()), a.trim().to_string()),
                None => (None, label.trim().to_string()),
            };
            return Ok(Totp {
                secret,
                algo,
                digits,
                period,
                steam: false,
                issuer: issuer.or(label_issuer).filter(|s| !s.is_empty()),
                account: Some(account).filter(|s| !s.is_empty()),
            });
        }
        Ok(Totp { secret: decode_seed(s)?, algo: Algo::Sha1, digits: 6, period: 30, steam: false, issuer: None, account: None })
    }

    fn hmac(&self, counter: u64) -> Zeroizing<Vec<u8>> {
        let msg = counter.to_be_bytes();
        macro_rules! run {
            ($h:ty) => {{
                let mut m = <Hmac<$h> as KeyInit>::new_from_slice(&self.secret).expect("HMAC accepts any key length");
                m.update(&msg);
                Zeroizing::new(m.finalize().into_bytes().to_vec())
            }};
        }
        match self.algo {
            Algo::Sha1 => run!(Sha1),
            Algo::Sha256 => run!(Sha256),
            Algo::Sha512 => run!(Sha512),
        }
    }

    pub fn code_at(&self, unix_secs: u64) -> String {
        let mac = self.hmac(unix_secs / self.period);
        let off = (mac[mac.len() - 1] & 0x0f) as usize;
        let bin = u32::from_be_bytes([mac[off] & 0x7f, mac[off + 1], mac[off + 2], mac[off + 3]]);
        if self.steam {
            let mut c = bin;
            (0..5)
                .map(|_| {
                    let ch = STEAM_ALPHABET[(c % STEAM_ALPHABET.len() as u32) as usize] as char;
                    c /= STEAM_ALPHABET.len() as u32;
                    ch
                })
                .collect()
        } else {
            let modulus = 10u32.pow(self.digits.min(9));
            format!("{:0width$}", bin % modulus, width = self.digits as usize)
        }
    }

    pub fn seconds_remaining(&self, unix_secs: u64) -> u64 {
        self.period - (unix_secs % self.period)
    }
}

fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secret: &[u8], algo: Algo, digits: u32) -> Totp {
        Totp { secret: Zeroizing::new(secret.to_vec()), algo, digits, period: 30, steam: false, issuer: None, account: None }
    }

    // RFC 6238 Appendix B test vectors (8 digits).
    #[test]
    fn rfc6238_sha1() {
        let k = t(b"12345678901234567890", Algo::Sha1, 8);
        for (time, want) in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"), (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")] {
            assert_eq!(k.code_at(time), want, "t={time}");
        }
    }

    #[test]
    fn rfc6238_sha256() {
        let k = t(b"12345678901234567890123456789012", Algo::Sha256, 8);
        for (time, want) in [(59, "46119246"), (1111111109, "68084774"), (1234567890, "91819424"), (20000000000, "77737706")] {
            assert_eq!(k.code_at(time), want, "t={time}");
        }
    }

    #[test]
    fn rfc6238_sha512() {
        let k = t(b"1234567890123456789012345678901234567890123456789012345678901234", Algo::Sha512, 8);
        for (time, want) in [(59, "90693936"), (1111111109, "25091201"), (1234567890, "93441116"), (20000000000, "47863826")] {
            assert_eq!(k.code_at(time), want, "t={time}");
        }
    }

    #[test]
    fn six_digit_codes_are_zero_padded() {
        let k = t(b"12345678901234567890", Algo::Sha1, 6);
        assert_eq!(k.code_at(59), "287082");
        assert_eq!(k.code_at(1111111109), "081804"); // leading zero preserved
    }

    #[test]
    fn parse_bare_base32_with_noise() {
        let a = Totp::parse("JBSWY3DPEHPK3PXP").unwrap();
        let b = Totp::parse("  jbsw y3dp-ehpk 3pxp ==\n").unwrap();
        assert_eq!(a.code_at(1_000_000), b.code_at(1_000_000));
        assert_eq!(a.digits, 6);
        assert_eq!(a.period, 30);
    }

    #[test]
    fn parse_otpauth_uri() {
        let u = "otpauth://totp/GitHub:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub&algorithm=SHA256&digits=8&period=60";
        let k = Totp::parse(u).unwrap();
        assert_eq!(k.algo, Algo::Sha256);
        assert_eq!(k.digits, 8);
        assert_eq!(k.period, 60);
        assert_eq!(k.issuer.as_deref(), Some("GitHub"));
        assert_eq!(k.account.as_deref(), Some("alice@example.com"));
        assert_eq!(k.code_at(59).len(), 8);
        assert_eq!(k.seconds_remaining(59), 1);
        assert_eq!(k.seconds_remaining(60), 60);
    }

    #[test]
    fn parse_otpauth_issuer_from_label_only() {
        let k = Totp::parse("otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(k.issuer.as_deref(), Some("Acme"));
        assert_eq!(k.account.as_deref(), Some("bob"));
    }

    #[test]
    fn parse_rejects_bad_input() {
        for bad in [
            "",
            "   ",
            "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=!!!!",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
            "not base32 !!",
            "otpauth://",
        ] {
            assert!(Totp::parse(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn steam_codes_use_steam_alphabet() {
        let k = Totp::parse("steam://JBSWY3DPEHPK3PXP").unwrap();
        assert!(k.steam);
        let start = 1_700_000_010; // multiple of 30
        let c = k.code_at(start);
        assert_eq!(c.len(), 5);
        assert!(c.bytes().all(|b| STEAM_ALPHABET.contains(&b)));
        assert_eq!(c, k.code_at(start + 29)); // same 30s window
        assert_ne!(c, k.code_at(start + 30));
    }

    #[test]
    fn code_changes_between_windows() {
        let k = Totp::parse("JBSWY3DPEHPK3PXP").unwrap();
        let mut distinct = std::collections::HashSet::new();
        for w in 0..20 {
            distinct.insert(k.code_at(1_000_000 + w * 30));
        }
        assert!(distinct.len() > 15);
    }
}
