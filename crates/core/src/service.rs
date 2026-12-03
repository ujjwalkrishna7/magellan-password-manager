//! Request handling for the browser extension. Pure logic (no I/O, no GUI) so it is fully testable.
//!
//! Security rules enforced here, never delegated to the extension:
//! * every request fails with `locked` while the vault is locked;
//! * `Fill` re-verifies the URL match against the stored URIs (an extension bug or a hostile
//!   page cannot obtain credentials for another site);
//! * items flagged *reprompt* are never released to the browser silently;
//! * `SaveLogin` never writes by itself: it yields a [`PendingSave`] that the user must approve.

use crate::generator::{self, PasswordOptions};
use crate::ipc::proto_msg::{MatchInfo, Request, Response};
use crate::model::ItemKind;
use crate::uri;
use crate::vault::Vault;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct PendingSave {
    pub url: String,
    pub username: String,
    pub password: Zeroizing<String>,
    /// `Some(id)` if a login for this site+username already exists (offer an update).
    pub existing_id: Option<String>,
}

/// Parse a Chrome-style extension version (`1.2.3`, one to four numeric parts) for comparison.
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    if s.is_empty() || s.len() > 32 {
        return None;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    parts.iter().map(|p| if !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit()) { p.parse().ok() } else { None }).collect()
}

/// True when the extension reports a version older than the one bundled with the app. Anything that
/// cannot be parsed, and any extension that is newer, is not flagged.
pub fn extension_outdated(reported: &str, bundled: &str) -> bool {
    match (parse_version(reported), parse_version(bundled)) {
        (Some(mut r), Some(mut b)) => {
            let n = r.len().max(b.len());
            r.resize(n, 0);
            b.resize(n, 0);
            r < b
        }
        _ => false,
    }
}

pub fn handle(vault: Option<&Vault>, req: Request, unix_now: u64) -> (Response, Option<PendingSave>) {
    let version = env!("CARGO_PKG_VERSION").to_string();
    if let Request::Status = req {
        return (Response::Status { locked: vault.is_none(), version, ext_update: false }, None);
    }
    if let Request::Hello { version: reported } = &req {
        // The app (which tracks the connected extension) fills in `ext_update`; here we only validate.
        return match parse_version(reported) {
            Some(_) => (Response::Status { locked: vault.is_none(), version, ext_update: false }, None),
            None => (Response::err("bad_request", "Invalid version."), None),
        };
    }
    if let Request::Generate { length, symbols } = &req {
        // Generating needs no vault access, so it works even while locked.
        let o = PasswordOptions { length: length.unwrap_or(20).clamp(8, 128), symbols: symbols.unwrap_or(true), ..Default::default() };
        return match generator::generate_password(&o) {
            Ok(p) => (Response::Generated { password: p.to_string() }, None),
            Err(e) => (Response::err("bad_request", &e.to_string()), None),
        };
    }
    let Some(v) = vault else {
        return (Response::err("locked", "Magellan is locked. Unlock it to autofill."), None);
    };
    match req {
        Request::Query { url } => {
            let items = v
                .find_logins(&url)
                .into_iter()
                .map(|m| MatchInfo { id: m.id.clone(), name: m.name.clone(), username: m.username.clone(), has_totp: v.get(&m.id).map(|i| !i.secrets.totp.trim().is_empty()).unwrap_or(false) })
                .collect();
            (Response::Matches { items }, None)
        }
        Request::Fill { id, url } => {
            if v.meta(&id).map(|m| m.reprompt).unwrap_or(false) {
                return (Response::err("reprompt", "This item requires your master password. Open Magellan to copy it."), None);
            }
            match v.fill_data(&id, &url, unix_now) {
                Ok(f) => (Response::Fill { username: f.username, password: f.password.to_string(), totp: f.totp }, None),
                Err(_) => (Response::err("not_found", "No matching login for this page."), None),
            }
        }
        Request::SaveLogin { url, username, password } => {
            if uri::parse_page(&url).is_none() || password.is_empty() || password.len() > 4096 || username.len() > 1024 {
                return (Response::err("bad_request", "Invalid login to save."), None);
            }
            let existing = v.find_logins(&url).into_iter().find(|m| m.kind == ItemKind::Login && m.username.eq_ignore_ascii_case(&username));
            if let Some(m) = existing {
                if v.get(&m.id).map(|i| i.secrets.password == password).unwrap_or(false) {
                    return (Response::Queued, None); // already stored with this exact password
                }
            }
            let existing_id = existing.map(|m| m.id.clone());
            (Response::Queued, Some(PendingSave { url, username, password: Zeroizing::new(password), existing_id }))
        }
        Request::PasskeyCreate { .. } | Request::PasskeyGet { .. } | Request::PasskeyPoll { .. } | Request::PasskeyCancel { .. } => {
            (Response::err("bad_request", "passkey requests are handled by passkey_flow"), None)
        }
        Request::Status | Request::Hello { .. } | Request::Generate { .. } => unreachable!("handled above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::model::Item;
    use crate::secretkey::SecretKey;
    use crate::vault::Credentials;

    fn vault() -> (Vault, String) {
        let sk = SecretKey::generate();
        let mut v = Vault::create(&Credentials { username: "u", password: "p", secret_key: &sk }, KdfParams::insecure_fast(), "d").unwrap();
        let mut it = Item::login("GitHub", "octocat", "hunter2", "https://github.com");
        it.secrets.totp = "JBSWY3DPEHPK3PXP".into();
        let id = v.put(it).unwrap();
        (v, id)
    }

    fn q(url: &str) -> Request {
        Request::Query { url: url.into() }
    }

    #[test]
    fn status_reflects_lock_state() {
        let (v, _) = vault();
        assert!(matches!(handle(None, Request::Status, 0).0, Response::Status { locked: true, .. }));
        assert!(matches!(handle(Some(&v), Request::Status, 0).0, Response::Status { locked: false, .. }));
    }

    #[test]
    fn extension_version_comparison() {
        assert!(extension_outdated("0.2.0", "0.2.1"));
        assert!(extension_outdated("0.1.9", "0.2.0"));
        assert!(extension_outdated("0.2", "0.2.1"), "missing parts count as zero");
        assert!(!extension_outdated("0.2.1", "0.2.1"));
        assert!(!extension_outdated("0.2.1.0", "0.2.1"));
        assert!(!extension_outdated("0.3.0", "0.2.1"), "a newer extension is not flagged");
        assert!(!extension_outdated("1.0.0", "0.9.9"));
        for junk in ["", "abc", "1..2", "1.2.3.4.5", "-1.0.0", "1.2.3-beta", "99999999999.0.0", &"1.".repeat(40)] {
            assert!(!extension_outdated(junk, "0.2.1"), "{junk:?}");
            assert!(parse_version(junk).is_none(), "{junk:?}");
        }
    }

    #[test]
    fn hello_validates_the_version_and_works_while_locked() {
        let (v, _) = vault();
        assert!(matches!(handle(None, Request::Hello { version: "0.2.1".into() }, 0).0, Response::Status { locked: true, ext_update: false, .. }));
        assert!(matches!(handle(Some(&v), Request::Hello { version: "0.2.1".into() }, 0).0, Response::Status { locked: false, .. }));
        for bad in ["", "x", "1.2.3.4.5", "<script>"] {
            assert!(matches!(handle(None, Request::Hello { version: bad.into() }, 0).0, Response::Error { .. }), "{bad:?}");
        }
        let r: Request = serde_json::from_str(r#"{"t":"hello","version":"0.2.1"}"#).unwrap();
        assert_eq!(r, Request::Hello { version: "0.2.1".into() });
        assert!(serde_json::from_str::<Request>(r#"{"t":"hello","version":"1","x":1}"#).is_err());
    }

    #[test]
    fn locked_vault_refuses_everything_sensitive() {
        for r in [
            q("https://github.com"),
            Request::Fill { id: "x".into(), url: "https://github.com".into() },
            Request::SaveLogin { url: "https://a.com".into(), username: "u".into(), password: "p".into() },
        ] {
            match handle(None, r, 0).0 {
                Response::Error { code, .. } => assert_eq!(code, "locked"),
                other => panic!("expected locked error, got {other:?}"),
            }
        }
    }

    #[test]
    fn query_returns_metadata_only() {
        let (v, id) = vault();
        let (r, p) = handle(Some(&v), q("https://github.com/login"), 0);
        assert!(p.is_none());
        let Response::Matches { items } = &r else { panic!("{r:?}") };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, id);
        assert!(items[0].has_totp);
        assert!(!serde_json::to_string(&r).unwrap().contains("hunter2"));
        assert!(matches!(handle(Some(&v), q("https://evil.com"), 0).0, Response::Matches { items } if items.is_empty()));
        assert!(matches!(handle(Some(&v), q("http://github.com"), 0).0, Response::Matches { items } if items.is_empty()));
    }

    #[test]
    fn fill_returns_credentials_with_totp() {
        let (v, id) = vault();
        let (r, _) = handle(Some(&v), Request::Fill { id, url: "https://github.com/login".into() }, 59);
        let Response::Fill { username, password, totp } = r else { panic!() };
        assert_eq!((username.as_str(), password.as_str()), ("octocat", "hunter2"));
        assert_eq!(totp.unwrap().len(), 6);
    }

    #[test]
    fn fill_refuses_wrong_site_even_with_valid_id() {
        let (v, id) = vault();
        for url in ["https://evil.com", "https://github.com.evil.com", "http://github.com", "https://sub.github.com", "javascript:alert(1)", ""] {
            match handle(Some(&v), Request::Fill { id: id.clone(), url: url.into() }, 0).0 {
                Response::Error { code, .. } => assert_eq!(code, "not_found", "{url}"),
                other => panic!("leaked credentials to {url}: {other:?}"),
            }
        }
        assert!(matches!(handle(Some(&v), Request::Fill { id: "nope".into(), url: "https://github.com".into() }, 0).0, Response::Error { .. }));
    }

    #[test]
    fn reprompt_items_are_not_released() {
        let (mut v, id) = vault();
        let mut it = v.get(&id).unwrap();
        it.meta.reprompt = true;
        v.put(it).unwrap();
        match handle(Some(&v), Request::Fill { id, url: "https://github.com".into() }, 0).0 {
            Response::Error { code, .. } => assert_eq!(code, "reprompt"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn trashed_items_are_not_filled() {
        let (mut v, id) = vault();
        v.trash(&id).unwrap();
        assert!(matches!(handle(Some(&v), Request::Fill { id, url: "https://github.com".into() }, 0).0, Response::Error { .. }));
    }

    #[test]
    fn generate_works_while_locked_and_clamps() {
        let (r, _) = handle(None, Request::Generate { length: Some(1000), symbols: Some(false) }, 0);
        let Response::Generated { password } = r else { panic!() };
        assert_eq!(password.len(), 128);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
        let Response::Generated { password } = handle(None, Request::Generate { length: Some(2), symbols: None }, 0).0 else { panic!() };
        assert_eq!(password.len(), 8);
        let Response::Generated { password } = handle(None, Request::Generate { length: None, symbols: None }, 0).0 else { panic!() };
        assert_eq!(password.len(), 20);
    }

    #[test]
    fn save_login_queues_new_and_detects_update() {
        let (v, id) = vault();
        let (r, p) = handle(Some(&v), Request::SaveLogin { url: "https://new.example/login".into(), username: "me".into(), password: "pw".into() }, 0);
        assert!(matches!(r, Response::Queued));
        let p = p.unwrap();
        assert!(p.existing_id.is_none());
        assert_eq!(&*p.password, "pw");
        // Same site + username, different password -> offer an update of the existing item.
        let (_, p) = handle(Some(&v), Request::SaveLogin { url: "https://github.com".into(), username: "OctoCat".into(), password: "changed".into() }, 0);
        assert_eq!(p.unwrap().existing_id.as_deref(), Some(id.as_str()));
        // Identical credentials are already stored: nothing to ask the user.
        let (r, p) = handle(Some(&v), Request::SaveLogin { url: "https://github.com".into(), username: "octocat".into(), password: "hunter2".into() }, 0);
        assert!(matches!(r, Response::Queued) && p.is_none());
    }

    #[test]
    fn save_login_rejects_junk() {
        let (v, _) = vault();
        for (url, user, pw) in [("http://plain.example", "u", "p"), ("chrome://x", "u", "p"), ("https://a.com", "u", ""), ("nonsense", "u", "p")] {
            let (r, p) = handle(Some(&v), Request::SaveLogin { url: url.into(), username: user.into(), password: pw.into() }, 0);
            assert!(matches!(r, Response::Error { .. }), "{url}");
            assert!(p.is_none());
        }
        let huge = "x".repeat(5000);
        assert!(matches!(handle(Some(&v), Request::SaveLogin { url: "https://a.com".into(), username: "u".into(), password: huge }, 0).0, Response::Error { .. }));
    }
}
