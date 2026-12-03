//! Vault health reports: weak, reused, old, empty and insecure-URL logins.
//! Everything is computed locally; no password or hash ever leaves the machine.

use crate::error::Result;
use crate::generator::{self, Strength};
use crate::model::*;
use crate::vault::Vault;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const DAY_MS: u64 = 24 * 3600 * 1000;

#[derive(Debug, Default, Clone, PartialEq)]
pub struct HealthReport {
    pub logins_checked: usize,
    pub weak: Vec<String>,
    /// Groups of item ids that share the same password.
    pub reused: Vec<Vec<String>>,
    pub insecure_uri: Vec<String>,
    pub old: Vec<String>,
    pub empty_password: Vec<String>,
    /// Logins with no authenticator key stored (informational).
    pub no_totp: Vec<String>,
}

impl HealthReport {
    pub fn reused_count(&self) -> usize {
        self.reused.iter().map(|g| g.len()).sum()
    }

    /// 0-100 headline score. Weak/reused/empty passwords weigh most.
    pub fn score(&self) -> u8 {
        if self.logins_checked == 0 {
            return 100;
        }
        let n = self.logins_checked as f64;
        let penalty =
            (self.weak.len() as f64 * 3.0 + self.reused_count() as f64 * 2.0 + self.empty_password.len() as f64 * 3.0 + self.insecure_uri.len() as f64 * 1.0 + self.old.len() as f64 * 0.5) / (n * 3.0);
        ((1.0 - penalty.min(1.0)) * 100.0).round() as u8
    }
}

pub fn analyze(vault: &Vault, now: u64, old_after_days: u64) -> Result<HealthReport> {
    let mut r = HealthReport::default();
    let mut by_hash: HashMap<[u8; 32], Vec<String>> = HashMap::new();
    for it in vault.all_items()?.into_iter().filter(|i| !i.meta.purged && i.meta.deleted_ms.is_none() && i.meta.kind == ItemKind::Login) {
        r.logins_checked += 1;
        let id = it.meta.id.clone();
        if it.secrets.password.is_empty() {
            r.empty_password.push(id.clone());
        } else {
            if generator::strength(&it.secrets.password) <= Strength::Weak {
                r.weak.push(id.clone());
            }
            let h: [u8; 32] = Sha256::digest(it.secrets.password.as_bytes()).into();
            by_hash.entry(h).or_default().push(id.clone());
            if now.saturating_sub(it.meta.password_changed_ms) > old_after_days * DAY_MS {
                r.old.push(id.clone());
            }
        }
        if it.meta.uris.iter().any(|u| u.uri.trim().to_ascii_lowercase().starts_with("http://")) {
            r.insecure_uri.push(id.clone());
        }
        if it.secrets.totp.trim().is_empty() {
            r.no_totp.push(id);
        }
    }
    r.reused = by_hash.into_values().filter(|g| g.len() > 1).collect();
    for g in &mut r.reused {
        g.sort();
    }
    r.reused.sort();
    for v in [&mut r.weak, &mut r.insecure_uri, &mut r.old, &mut r.empty_password, &mut r.no_totp] {
        v.sort();
    }
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::secretkey::SecretKey;
    use crate::vault::Credentials;

    fn vault() -> Vault {
        let sk = SecretKey::generate();
        Vault::create(&Credentials { username: "u", password: "p", secret_key: &sk }, KdfParams::insecure_fast(), "d").unwrap()
    }

    #[test]
    fn empty_vault_scores_100() {
        let r = analyze(&vault(), now_ms(), 365).unwrap();
        assert_eq!(r.score(), 100);
        assert_eq!(r.logins_checked, 0);
    }

    #[test]
    fn detects_each_problem() {
        let mut v = vault();
        let strong = "kX9#mQ2$vL7!zR4&wB6*";
        let weak = v.put(Item::login("weak", "u", "password1", "https://a.com")).unwrap();
        let r1 = v.put(Item::login("r1", "u", strong, "https://b.com")).unwrap();
        let r2 = v.put(Item::login("r2", "u", strong, "https://c.com")).unwrap();
        let insecure = v.put(Item::login("insecure", "u", "tY8^nB3&cV5@xZ1!qW", "http://d.com")).unwrap();
        let empty = v.put(Item::login("empty", "u", "", "https://e.com")).unwrap();
        let mut old_item = Item::login("old", "u", "mN4%bV7@cX2!zL9^qR", "https://f.com");
        old_item.meta.password_changed_ms = now_ms() - 400 * DAY_MS;
        let old = v.put(old_item).unwrap();
        let mut with_totp = Item::login("2fa", "u", "hG5&jK8*lP3#oI6@uY", "https://g.com");
        with_totp.secrets.totp = "JBSWY3DPEHPK3PXP".into();
        let twofa = v.put(with_totp).unwrap();
        v.put(Item::note("note ignored", "x")).unwrap();
        let trashed = v.put(Item::login("trashed", "u", "password1", "")).unwrap();
        v.trash(&trashed).unwrap();

        let r = analyze(&v, now_ms(), 365).unwrap();
        assert_eq!(r.logins_checked, 7);
        assert_eq!(r.weak, vec![weak.clone()]);
        let mut expect = vec![r1.clone(), r2.clone()];
        expect.sort();
        assert_eq!(r.reused, vec![expect]);
        assert_eq!(r.insecure_uri, vec![insecure]);
        assert_eq!(r.empty_password, vec![empty]);
        assert_eq!(r.old, vec![old]);
        assert!(!r.no_totp.contains(&twofa));
        assert_eq!(r.no_totp.len(), 6);
        assert!(r.score() < 100 && r.score() > 0);
    }

    #[test]
    fn score_drops_with_problems() {
        let mut v = vault();
        for i in 0..4 {
            v.put(Item::login(format!("s{i}"), "u", "password", "")).unwrap();
        }
        let bad = analyze(&v, now_ms(), 365).unwrap().score();
        let mut v2 = vault();
        for i in 0..4 {
            v2.put(Item::login(format!("s{i}"), "u", format!("uNique-Str0ng!pass#{i}Qz9"), "https://x.com")).unwrap();
        }
        let good = analyze(&v2, now_ms(), 365).unwrap().score();
        assert!(bad < 30, "{bad}");
        assert_eq!(good, 100);
    }
}
