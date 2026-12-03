//! Breached-password checking with k-anonymity (Have I Been Pwned "Pwned Passwords" range API).
//!
//! Only the first **5 hex characters** of a password's SHA-1 are ever sent; the service replies with
//! every known breached hash suffix sharing that prefix and the comparison happens locally. The
//! password itself, its full hash, the username, the site and the item name never leave the machine.
//! (SHA-1 is used here only because the public dataset is keyed by it - not for any protection.)
//!
//! This module contains no networking: callers pass a [`RangeFetcher`], so the logic is fully
//! testable offline.

use crate::error::Result;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const RANGE_URL: &str = "https://api.pwnedpasswords.com/range/";

pub trait RangeFetcher {
    /// Return the raw response body for a 5-character uppercase-hex prefix.
    fn fetch(&mut self, prefix: &str) -> Result<String>;
}

/// `(prefix5, suffix35)` of the uppercase-hex SHA-1 of `password`.
pub fn split_hash(password: &str) -> (String, Zeroizing<String>) {
    let digest = Sha1::digest(password.as_bytes());
    let hex = data_encoding::HEXUPPER.encode(&digest);
    (hex[..5].to_string(), Zeroizing::new(hex[5..].to_string()))
}

/// Number of times `suffix` appears in a range response (0 if absent).
/// Lines look like `SUFFIX:COUNT`. Padding entries (`Add-Padding: true`) have count 0.
pub fn count_in_range(body: &str, suffix: &str) -> u64 {
    for line in body.lines() {
        let Some((sfx, n)) = line.trim().split_once(':') else { continue };
        if sfx.len() == 35 && sfx.eq_ignore_ascii_case(suffix) {
            return n.trim().parse().unwrap_or(0);
        }
    }
    0
}

/// Check many passwords with as few requests as possible (one per distinct prefix).
/// Returns `(key, breach_count)` for passwords found in a breach. Empty passwords are skipped.
/// `on_progress(done, total)` is called after each request.
pub fn check_all<K: Clone>(
    passwords: &[(K, Zeroizing<String>)],
    fetcher: &mut dyn RangeFetcher,
    mut on_progress: impl FnMut(usize, usize),
) -> Result<Vec<(K, u64)>> {
    let mut by_prefix: HashMap<String, Vec<(K, Zeroizing<String>)>> = HashMap::new();
    for (k, pw) in passwords {
        if pw.is_empty() {
            continue;
        }
        let (prefix, suffix) = split_hash(pw);
        by_prefix.entry(prefix).or_default().push((k.clone(), suffix));
    }
    let total = by_prefix.len();
    let mut found = Vec::new();
    for (i, (prefix, entries)) in by_prefix.into_iter().enumerate() {
        let body = fetcher.fetch(&prefix)?;
        for (k, suffix) in entries {
            let n = count_in_range(&body, &suffix);
            if n > 0 {
                found.push((k, n));
            }
        }
        on_progress(i + 1, total);
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_sha1_split() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (p, s) = split_hash("password");
        assert_eq!(p, "5BAA6");
        assert_eq!(&**s, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        assert_eq!(s.len(), 35);
    }

    #[test]
    fn range_parsing() {
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n00D4F6E8FA6EECAD2A3AA415EEC418D38EC:0\r\ngarbage line\r\n";
        assert_eq!(count_in_range(body, "1E4C9B93F3F0682250B6CF8331B7EE68FD8"), 9545824);
        assert_eq!(count_in_range(body, "1e4c9b93f3f0682250b6cf8331b7ee68fd8"), 9545824);
        assert_eq!(count_in_range(body, "00D4F6E8FA6EECAD2A3AA415EEC418D38EC"), 0, "padding entries are not breaches");
        assert_eq!(count_in_range(body, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), 0);
        assert_eq!(count_in_range("", "x"), 0);
    }

    struct Fake {
        asked: Vec<String>,
    }
    impl RangeFetcher for Fake {
        fn fetch(&mut self, prefix: &str) -> Result<String> {
            self.asked.push(prefix.to_string());
            Ok(if prefix == "5BAA6" { "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\n".into() } else { "0000000000000000000000000000000000A:3\r\n".into() })
        }
    }

    #[test]
    fn check_all_dedupes_prefixes_and_only_sends_prefixes() {
        let pws = vec![
            (1, Zeroizing::new("password".to_string())),
            (2, Zeroizing::new("password".to_string())),
            (3, Zeroizing::new("Tr0ub4dor&3 unique".to_string())),
            (4, Zeroizing::new(String::new())),
        ];
        let mut f = Fake { asked: vec![] };
        let mut last = (0, 0);
        let found = check_all(&pws, &mut f, |d, t| last = (d, t)).unwrap();
        let mut ids: Vec<_> = found.iter().map(|(k, n)| (*k, *n)).collect();
        ids.sort();
        assert_eq!(ids, vec![(1, 42), (2, 42)]);
        assert_eq!(f.asked.len(), 2, "two distinct prefixes -> two requests");
        assert!(f.asked.iter().all(|p| p.len() == 5));
        assert_eq!(last, (2, 2));
    }

    #[test]
    fn fetch_errors_propagate() {
        struct Boom;
        impl RangeFetcher for Boom {
            fn fetch(&mut self, _: &str) -> Result<String> {
                Err(crate::error::Error::Io(std::io::Error::other("offline")))
            }
        }
        let pws = vec![(1, Zeroizing::new("x".to_string()))];
        assert!(check_all(&pws, &mut Boom, |_, _| {}).is_err());
    }
}
