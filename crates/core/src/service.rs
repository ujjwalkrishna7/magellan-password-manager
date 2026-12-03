//! Request handling for the browser extension. Pure logic (no I/O, no GUI) so it is fully testable.
//!
//! Security rules enforced here, never delegated to the extension:
//! * every vault request fails with `locked` while the vault is locked;
//! * `Fill` re-verifies the URL match against the stored URIs (an extension bug or a hostile
//!   page cannot obtain credentials for another site);
//! * cards and identities are released only to fill-eligible pages (https, or loopback http);
//! * items flagged *reprompt* are never released to the browser, in any form (fill, copy, code);
//! * secrets shown in the popup are always masked; copying goes through the app's clipboard
//!   (an [`Effect::Copy`]), so a copied secret never travels through the browser;
//! * government numbers of identities are never released for filling;
//! * `SaveLogin` never writes by itself: it yields an [`Effect::Save`] that is either approved
//!   by the user in the app, or was approved in the extension's own prompt for a plain login.

use crate::generator::{self, PassphraseOptions, PasswordOptions};
use crate::ipc::proto_msg::{DetailField, ItemInfo, MatchInfo, Request, Response};
use crate::model::{FieldKind, Item, ItemKind, ItemMeta};
use crate::uri;
use crate::vault::Vault;
use zeroize::Zeroizing;

/// Most items one `List` answer carries (the popup narrows with its search box).
pub const LIST_LIMIT: usize = 200;
const MASK: &str = "••••••••";

#[derive(Debug, Clone)]
pub struct PendingSave {
    pub url: String,
    pub username: String,
    pub password: Zeroizing<String>,
    /// `Some(id)` if a login for this site+username already exists (offer an update).
    pub existing_id: Option<String>,
    /// The user already chose "Save" / "Update" in the browser: apply without asking again.
    pub approved: bool,
}

/// Something the app must do after answering a request (the handler itself has no access to
/// the window, the clipboard or the vault file).
#[derive(Debug, Clone)]
pub enum Effect {
    Save(PendingSave),
    /// Put this on the clipboard (history-excluded, auto-cleared). `label` names it in the toast.
    Copy {
        text: Zeroizing<String>,
        label: String,
    },
    ShowApp,
    Lock,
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

/// Card network from the number's prefix (display only).
pub fn card_brand(number: &str) -> &'static str {
    let d: String = number.chars().filter(|c| c.is_ascii_digit()).collect();
    let p = |n: usize| d.get(..n).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    if d.starts_with('4') {
        "Visa"
    } else if (51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4)) {
        "Mastercard"
    } else if p(2) == 34 || p(2) == 37 {
        "Amex"
    } else if d.starts_with("6011") || d.starts_with("65") || (644..=649).contains(&p(3)) {
        "Discover"
    } else if (3528..=3589).contains(&p(4)) {
        "JCB"
    } else if p(2) == 36 || p(2) == 38 || (300..=305).contains(&p(3)) {
        "Diners Club"
    } else if p(2) == 62 {
        "UnionPay"
    } else if d.starts_with("60") || d.starts_with("65") || d.starts_with("81") || d.starts_with("82") || d.starts_with("508") {
        "RuPay"
    } else {
        "Card"
    }
}

fn last4(number: &str) -> String {
    let d: Vec<char> = number.chars().filter(|c| c.is_ascii_digit()).collect();
    d[d.len().saturating_sub(4)..].iter().collect()
}

fn join_nonempty(parts: &[&str], sep: &str) -> String {
    parts.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(sep)
}

/// Every copyable / displayable field of an item: `(key, label, value, secret)`. The single source
/// for both the popup's (masked) item view and `Copy`, so the two can never disagree.
fn item_fields(it: &Item, unix_now: u64) -> Vec<(String, String, Zeroizing<String>, bool)> {
    let mut out: Vec<(String, String, Zeroizing<String>, bool)> = vec![];
    let mut add = |key: &str, label: &str, value: &str, secret: bool| {
        if !value.trim().is_empty() {
            out.push((key.to_string(), label.to_string(), Zeroizing::new(value.to_string()), secret));
        }
    };
    let s = &it.secrets;
    match it.meta.kind {
        ItemKind::Login => {
            add("username", "Username", &it.meta.username, false);
            add("password", "Password", &s.password, true);
            if !s.totp.trim().is_empty() {
                if let Ok(t) = crate::totp::Totp::parse(&s.totp) {
                    add("totp", "Verification code", &t.code_at(unix_now), false);
                }
            }
        }
        ItemKind::Card => {
            if let Some(c) = &s.card {
                add("card_holder", "Cardholder", &c.holder, false);
                add("card_number", "Number", &c.number, true);
                let exp = match (c.exp_month.trim(), c.exp_year.trim()) {
                    ("", "") => String::new(),
                    (m, "") => m.to_string(),
                    ("", y) => y.to_string(),
                    (m, y) => format!("{:0>2} / {y}", m),
                };
                add("card_exp", "Expires", &exp, false);
                add("card_code", "Security code", &c.code, true);
            }
        }
        ItemKind::Identity => {
            if let Some(i) = &s.identity {
                add("id_name", "Name", &join_nonempty(&[&i.title, &i.first_name, &i.middle_name, &i.last_name], " "), false);
                add("id_username", "Username", &i.username, false);
                add("id_company", "Company", &i.company, false);
                add("id_email", "Email", &i.email, false);
                add("id_phone", "Phone", &i.phone, false);
                let region = join_nonempty(&[&i.city, &i.state, &i.postal_code], ", ");
                add("id_address", "Address", &join_nonempty(&[&i.address1, &i.address2, &i.address3, &region, &i.country], "\n"), false);
                add("id_ssn", "National ID / SSN", &i.ssn, true);
                add("id_passport", "Passport", &i.passport_number, true);
                add("id_license", "Licence", &i.license_number, true);
            }
        }
        ItemKind::Note => {}
    }
    for (n, f) in s.fields.iter().enumerate() {
        if f.kind == FieldKind::Boolean {
            continue;
        }
        let label = if f.name.trim().is_empty() { "Field".to_string() } else { f.name.chars().filter(|c| !c.is_control()).take(64).collect() };
        add(&format!("field:{n}"), &label, &f.value, f.kind == FieldKind::Hidden);
    }
    add("notes", "Notes", &s.notes, true);
    out
}

fn mask(key: &str, value: &str) -> String {
    match key {
        "card_number" => format!("•••• {}", last4(value)),
        "card_code" => "•••".into(),
        _ => MASK.into(),
    }
}

fn info(v: &Vault, m: &ItemMeta) -> ItemInfo {
    let host = m.uris.first().map(|u| uri::display_host(&u.uri)).unwrap_or_default();
    let sub = match m.kind {
        ItemKind::Login => {
            if m.username.is_empty() {
                host.clone()
            } else {
                m.username.clone()
            }
        }
        ItemKind::Note => "Secure note".into(),
        // Cards and identities keep their descriptive fields sealed: open just this one.
        ItemKind::Card => v
            .get(&m.id)
            .ok()
            .and_then(|it| {
                it.secrets.card.as_ref().map(|c| {
                    let brand = if c.brand.trim().is_empty() { card_brand(&c.number).to_string() } else { c.brand.trim().to_string() };
                    let l4 = last4(&c.number);
                    if l4.is_empty() {
                        brand
                    } else {
                        format!("{brand} •••• {l4}")
                    }
                })
            })
            .unwrap_or_else(|| "Card".into()),
        ItemKind::Identity => v
            .get(&m.id)
            .ok()
            .and_then(|it| {
                it.secrets.identity.as_ref().map(|i| {
                    let name = join_nonempty(&[&i.first_name, &i.last_name], " ");
                    if name.is_empty() {
                        i.email.clone()
                    } else {
                        name
                    }
                })
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Identity".into()),
    };
    ItemInfo { id: m.id.clone(), kind: m.kind, name: m.name.clone(), sub, host, favorite: m.favorite, reprompt: m.reprompt, has_passkey: m.has_passkey }
}

/// The existing login a save for `url` + `username` would update: same site and username, or,
/// when the form had no username field (a change-password form), the only login for the site.
fn save_target<'a>(v: &'a Vault, url: &str, username: &str) -> Option<&'a ItemMeta> {
    let logins: Vec<&ItemMeta> = v.find_logins(url).into_iter().filter(|m| m.kind == ItemKind::Login).collect();
    if username.trim().is_empty() {
        return if logins.len() == 1 { logins.into_iter().next() } else { logins.into_iter().find(|m| m.username.is_empty()) };
    }
    logins.into_iter().find(|m| m.username.eq_ignore_ascii_case(username.trim()))
}

fn valid_save(url: &str, username: &str, password: &str) -> bool {
    uri::parse_page(url).is_some() && !password.is_empty() && password.len() <= 4096 && username.len() <= 1024 && !username.chars().any(|c| c.is_control())
}

/// A live (not trashed) item of the given kind, or `None`.
fn live_item(v: &Vault, id: &str, kind: Option<ItemKind>) -> Option<Item> {
    let m = v.meta(id)?;
    if m.deleted_ms.is_some() || kind.map(|k| k != m.kind).unwrap_or(false) {
        return None;
    }
    v.get(id).ok()
}

fn reprompt_err() -> Response {
    Response::err("reprompt", "This item requires your master password. Open Magellan to use it.")
}

fn generate(req: &Request) -> Response {
    let Request::Generate { length, symbols, digits, uppercase, avoid_ambiguous, passphrase, words, separator, capitalize, number } = req else {
        return Response::err("bad_request", "not a generate request");
    };
    if passphrase.unwrap_or(false) {
        let sep = separator.clone().unwrap_or_else(|| "-".into());
        if sep.chars().count() > 3 || sep.chars().any(|c| c.is_control()) {
            return Response::err("bad_request", "Separator must be at most 3 characters.");
        }
        let o = PassphraseOptions { words: words.unwrap_or(6).clamp(3, 20), separator: sep, capitalize: capitalize.unwrap_or(true), include_number: number.unwrap_or(true) };
        return match generator::generate_passphrase(&o) {
            Ok(p) => Response::Generated { password: p.to_string(), bits: generator::passphrase_entropy_bits(&o) },
            Err(e) => Response::err("bad_request", &e.to_string()),
        };
    }
    let o = PasswordOptions {
        length: length.unwrap_or(20).clamp(8, 128),
        symbols: symbols.unwrap_or(true),
        digits: digits.unwrap_or(true),
        uppercase: uppercase.unwrap_or(true),
        avoid_ambiguous: avoid_ambiguous.unwrap_or(false),
        ..Default::default()
    };
    match generator::generate_password(&o) {
        Ok(p) => Response::Generated { password: p.to_string(), bits: generator::password_entropy_bits(&o) },
        Err(e) => Response::err("bad_request", &e.to_string()),
    }
}

pub fn handle(vault: Option<&Vault>, req: Request, unix_now: u64) -> (Response, Option<Effect>) {
    let version = env!("CARGO_PKG_VERSION").to_string();
    match &req {
        Request::Status => return (Response::Status { locked: vault.is_none(), version, ext_update: false }, None),
        Request::Hello { version: reported } => {
            // The app (which tracks the connected extension) fills in `ext_update`; here we only validate.
            return match parse_version(reported) {
                Some(_) => (Response::Status { locked: vault.is_none(), version, ext_update: false }, None),
                None => (Response::err("bad_request", "Invalid version."), None),
            };
        }
        // Generating needs no vault access, so it works even while locked.
        Request::Generate { .. } => return (generate(&req), None),
        // Showing the window is how the user unlocks, so it must work while locked.
        Request::ShowApp {} => return (Response::Queued, Some(Effect::ShowApp)),
        Request::Lock {} => return (Response::Queued, vault.map(|_| Effect::Lock)),
        Request::CopyText { text } => {
            if text.is_empty() || text.len() > 4096 {
                return (Response::err("bad_request", "Nothing to copy."), None);
            }
            return (Response::Queued, Some(Effect::Copy { text: Zeroizing::new(text.clone()), label: "Password".into() }));
        }
        _ => {}
    }
    let Some(v) = vault else {
        return (Response::err("locked", "Magellan is locked. Unlock it to autofill."), None);
    };
    match req {
        Request::Query { url } | Request::Peek { url } => {
            let items = v
                .find_logins(&url)
                .into_iter()
                .map(|m| MatchInfo {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    username: m.username.clone(),
                    has_totp: v.get(&m.id).map(|i| !i.secrets.totp.trim().is_empty()).unwrap_or(false),
                    favorite: m.favorite,
                    reprompt: m.reprompt,
                    has_passkey: m.has_passkey,
                })
                .collect();
            (Response::Matches { items }, None)
        }
        Request::Fill { id, url } => {
            if v.meta(&id).map(|m| m.reprompt).unwrap_or(false) {
                return (reprompt_err(), None);
            }
            match v.fill_data(&id, &url, unix_now) {
                Ok(f) => (Response::Fill { username: f.username, password: f.password.to_string(), totp: f.totp }, None),
                Err(_) => (Response::err("not_found", "No matching login for this page."), None),
            }
        }
        Request::FillCard { id, url } => {
            if uri::parse_page(&url).is_none() {
                return (Response::err("bad_request", "Cards are only filled on secure (https) pages."), None);
            }
            let Some(it) = live_item(v, &id, Some(ItemKind::Card)) else { return (Response::err("not_found", "Card not found."), None) };
            if it.meta.reprompt {
                return (reprompt_err(), None);
            }
            let c = it.secrets.card.clone().unwrap_or_default();
            let brand = if c.brand.trim().is_empty() { card_brand(&c.number).to_string() } else { c.brand.clone() };
            let number: String = c.number.chars().filter(|ch| !ch.is_whitespace() && *ch != '-').collect();
            (Response::Card { holder: c.holder.clone(), brand, number, exp_month: c.exp_month.clone(), exp_year: c.exp_year.clone(), code: c.code.clone() }, None)
        }
        Request::FillIdentity { id, url } => {
            if uri::parse_page(&url).is_none() {
                return (Response::err("bad_request", "Identities are only filled on secure (https) pages."), None);
            }
            let Some(it) = live_item(v, &id, Some(ItemKind::Identity)) else { return (Response::err("not_found", "Identity not found."), None) };
            if it.meta.reprompt {
                return (reprompt_err(), None);
            }
            let i = it.secrets.identity.clone().unwrap_or_default();
            (
                Response::Identity {
                    title: i.title.clone(),
                    first_name: i.first_name.clone(),
                    middle_name: i.middle_name.clone(),
                    last_name: i.last_name.clone(),
                    company: i.company.clone(),
                    email: i.email.clone(),
                    phone: i.phone.clone(),
                    username: i.username.clone(),
                    address1: i.address1.clone(),
                    address2: i.address2.clone(),
                    address3: i.address3.clone(),
                    city: i.city.clone(),
                    state: i.state.clone(),
                    postal_code: i.postal_code.clone(),
                    country: i.country.clone(),
                },
                None,
            )
        }
        Request::List { query, kinds } => {
            if query.len() > 256 || kinds.len() > 4 {
                return (Response::err("bad_request", "Search is too long."), None);
            }
            let mut metas: Vec<&ItemMeta> = v.search(&query).into_iter().filter(|m| kinds.is_empty() || kinds.contains(&m.kind)).collect();
            metas.sort_by_key(|m| !m.favorite); // stable: favourites first, then by name
            let truncated = metas.len() > LIST_LIMIT;
            let items = metas.into_iter().take(LIST_LIMIT).map(|m| info(v, m)).collect();
            (Response::Items { items, truncated }, None)
        }
        Request::Item { id } => {
            let Some(it) = live_item(v, &id, None) else { return (Response::err("not_found", "Item not found."), None) };
            let info = info(v, &it.meta);
            let urls = it.meta.uris.iter().filter_map(|u| uri::launch_url(&u.uri)).take(16).collect();
            let has_totp = it.meta.kind == ItemKind::Login && !it.secrets.totp.trim().is_empty();
            let fields = item_fields(&it, unix_now)
                .into_iter()
                .filter(|(k, ..)| k != "totp") // shown live through `Totp`
                .map(|(key, label, value, secret)| {
                    // A reprompt item shows only that something is there.
                    let masked = secret || (it.meta.reprompt && key != "username");
                    let shown = if masked { mask(&key, &value) } else { value.to_string() };
                    DetailField { copy: !it.meta.reprompt, secret: masked, value: shown, label, key }
                })
                .collect();
            (Response::ItemDetail { item: info, fields, urls, has_totp }, None)
        }
        Request::Totp { id } => {
            let Some(m) = v.meta(&id).filter(|m| m.deleted_ms.is_none()) else { return (Response::err("not_found", "Item not found."), None) };
            if m.reprompt {
                return (reprompt_err(), None);
            }
            match v.totp_code(&id, unix_now) {
                Ok(t) => (Response::Totp { code: t.code, remaining: t.remaining, period: t.period }, None),
                Err(_) => (Response::err("not_found", "This item has no authenticator key."), None),
            }
        }
        Request::Copy { id, field } => {
            let Some(it) = live_item(v, &id, None) else { return (Response::err("not_found", "Item not found."), None) };
            if it.meta.reprompt {
                return (reprompt_err(), None);
            }
            match item_fields(&it, unix_now).into_iter().find(|(k, ..)| *k == field) {
                Some((_, label, value, _)) => (Response::Queued, Some(Effect::Copy { text: value, label })),
                None => (Response::err("not_found", "That field is empty."), None),
            }
        }
        Request::SavePreview { url, username, password } => {
            if !valid_save(&url, &username, &password) {
                return (Response::err("bad_request", "Invalid login to save."), None);
            }
            match save_target(v, &url, &username) {
                Some(m) if v.get(&m.id).map(|i| i.secrets.password == password).unwrap_or(false) => (Response::SavePreview { action: "exists".into(), name: m.name.clone() }, None),
                Some(m) => (Response::SavePreview { action: "update".into(), name: m.name.clone() }, None),
                None => (Response::SavePreview { action: "new".into(), name: uri::display_host(&url) }, None),
            }
        }
        Request::SaveLogin { url, username, password, approved } => {
            if !valid_save(&url, &username, &password) {
                return (Response::err("bad_request", "Invalid login to save."), None);
            }
            let existing = save_target(v, &url, &username);
            if let Some(m) = existing {
                if v.get(&m.id).map(|i| i.secrets.password == password).unwrap_or(false) {
                    return (Response::Queued, None); // already stored with this exact password
                }
            }
            // An item that needs the master password is never changed on the browser's word alone.
            let approved = approved && !existing.map(|m| m.reprompt).unwrap_or(false);
            let existing_id = existing.map(|m| m.id.clone());
            (Response::Queued, Some(Effect::Save(PendingSave { url, username: username.trim().to_string(), password: Zeroizing::new(password), existing_id, approved })))
        }
        Request::PasskeyCreate { .. } | Request::PasskeyGet { .. } | Request::PasskeyPoll { .. } | Request::PasskeyCancel { .. } => {
            (Response::err("bad_request", "passkey requests are handled by passkey_flow"), None)
        }
        Request::Status | Request::Hello { .. } | Request::Generate { .. } | Request::ShowApp {} | Request::Lock {} | Request::CopyText { .. } => unreachable!("handled above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::model::{Card, CustomField, Identity, Item};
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

    fn gen(length: Option<usize>, symbols: Option<bool>) -> Request {
        Request::Generate { length, symbols, digits: None, uppercase: None, avoid_ambiguous: None, passphrase: None, words: None, separator: None, capitalize: None, number: None }
    }

    fn save(url: &str, user: &str, pw: &str, approved: bool) -> Request {
        Request::SaveLogin { url: url.into(), username: user.into(), password: pw.into(), approved }
    }

    fn pending(e: Option<Effect>) -> Option<PendingSave> {
        match e {
            Some(Effect::Save(p)) => Some(p),
            None => None,
            Some(other) => panic!("unexpected effect {other:?}"),
        }
    }

    fn copied(e: Option<Effect>) -> String {
        match e {
            Some(Effect::Copy { text, .. }) => text.to_string(),
            other => panic!("expected a copy, got {other:?}"),
        }
    }

    fn with_card_and_identity(v: &mut Vault) -> (String, String) {
        let card = v
            .put(Item::card(
                "Chase",
                Card { holder: "Ada Lovelace".into(), brand: String::new(), number: "4111 1111 1111 1234".into(), exp_month: "7".into(), exp_year: "2031".into(), code: "987".into() },
            ))
            .unwrap();
        let ident = v
            .put(Item::identity(
                "Home",
                Identity {
                    first_name: "Ada".into(),
                    last_name: "Lovelace".into(),
                    email: "ada@example.com".into(),
                    city: "London".into(),
                    ssn: "123-45-6789".into(),
                    passport_number: "P123".into(),
                    ..Default::default()
                },
            ))
            .unwrap();
        (card, ident)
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
            Request::Peek { url: "https://github.com".into() },
            Request::Fill { id: "x".into(), url: "https://github.com".into() },
            Request::FillCard { id: "x".into(), url: "https://shop.example".into() },
            Request::FillIdentity { id: "x".into(), url: "https://shop.example".into() },
            Request::List { query: String::new(), kinds: vec![] },
            Request::Item { id: "x".into() },
            Request::Totp { id: "x".into() },
            Request::Copy { id: "x".into(), field: "password".into() },
            Request::SavePreview { url: "https://a.com".into(), username: "u".into(), password: "p".into() },
            save("https://a.com", "u", "p", true),
        ] {
            let (resp, effect) = handle(None, r, 0);
            assert!(effect.is_none());
            match resp {
                Response::Error { code, .. } => assert_eq!(code, "locked"),
                other => panic!("expected locked error, got {other:?}"),
            }
        }
        // Locking an already locked vault does nothing; showing the window (to unlock) works.
        assert!(handle(None, Request::Lock {}, 0).1.is_none());
        assert!(matches!(handle(None, Request::ShowApp {}, 0).1, Some(Effect::ShowApp)));
    }

    #[test]
    fn query_returns_metadata_only() {
        let (v, id) = vault();
        for req in [q("https://github.com/login"), Request::Peek { url: "https://github.com/login".into() }] {
            let (r, p) = handle(Some(&v), req, 0);
            assert!(p.is_none());
            let Response::Matches { items } = &r else { panic!("{r:?}") };
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].id, id);
            assert!(items[0].has_totp);
            assert!(!items[0].reprompt);
            assert!(!serde_json::to_string(&r).unwrap().contains("hunter2"));
        }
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
    fn reprompt_items_are_never_released() {
        let (mut v, id) = vault();
        let mut it = v.get(&id).unwrap();
        it.meta.reprompt = true;
        it.secrets.fields.push(CustomField { name: "pin".into(), value: "4321".into(), kind: FieldKind::Hidden });
        v.put(it).unwrap();
        for req in [
            Request::Fill { id: id.clone(), url: "https://github.com".into() },
            Request::Totp { id: id.clone() },
            Request::Copy { id: id.clone(), field: "password".into() },
            Request::Copy { id: id.clone(), field: "username".into() },
        ] {
            let (resp, effect) = handle(Some(&v), req.clone(), 0);
            assert!(effect.is_none(), "{req:?}");
            match resp {
                Response::Error { code, .. } => assert_eq!(code, "reprompt", "{req:?}"),
                other => panic!("{req:?}: {other:?}"),
            }
        }
        // The item view shows that fields exist, but every value except the username is masked.
        let (r, _) = handle(Some(&v), Request::Item { id: id.clone() }, 0);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("hunter2") && !json.contains("4321"), "{json}");
        let Response::ItemDetail { fields, .. } = r else { panic!() };
        assert!(fields.iter().all(|f| !f.copy));
        // A save that would update a reprompt item is never auto-approved: the app must ask.
        let p = pending(handle(Some(&v), save("https://github.com", "octocat", "new-pw", true), 0).1).unwrap();
        assert!(!p.approved);
        // It is listed (so the user knows it exists), flagged as needing the app.
        let Response::Matches { items } = handle(Some(&v), q("https://github.com"), 0).0 else { panic!() };
        assert!(items[0].reprompt);
    }

    #[test]
    fn trashed_items_are_not_filled_listed_or_copied() {
        let (mut v, id) = vault();
        v.trash(&id).unwrap();
        assert!(matches!(handle(Some(&v), Request::Fill { id: id.clone(), url: "https://github.com".into() }, 0).0, Response::Error { .. }));
        assert!(matches!(handle(Some(&v), Request::Copy { id: id.clone(), field: "password".into() }, 0), (Response::Error { .. }, None)));
        assert!(matches!(handle(Some(&v), Request::Item { id: id.clone() }, 0).0, Response::Error { .. }));
        assert!(matches!(handle(Some(&v), Request::Totp { id }, 0).0, Response::Error { .. }));
        assert!(matches!(handle(Some(&v), Request::List { query: String::new(), kinds: vec![] }, 0).0, Response::Items { items, .. } if items.is_empty()));
    }

    #[test]
    fn generate_works_while_locked_and_clamps() {
        let (r, _) = handle(None, gen(Some(1000), Some(false)), 0);
        let Response::Generated { password, bits } = r else { panic!() };
        assert_eq!(password.len(), 128);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
        assert!(bits > 700.0);
        let Response::Generated { password, .. } = handle(None, gen(Some(2), None), 0).0 else { panic!() };
        assert_eq!(password.len(), 8);
        let Response::Generated { password, .. } = handle(None, gen(None, None), 0).0 else { panic!() };
        assert_eq!(password.len(), 20);
    }

    #[test]
    fn generate_options_and_passphrases() {
        let req = Request::Generate {
            length: Some(30),
            symbols: Some(false),
            digits: Some(false),
            uppercase: Some(false),
            avoid_ambiguous: Some(true),
            passphrase: None,
            words: None,
            separator: None,
            capitalize: None,
            number: None,
        };
        let Response::Generated { password, .. } = handle(None, req, 0).0 else { panic!() };
        assert!(password.len() == 30 && password.chars().all(|c| c.is_ascii_lowercase() && c != 'l' && c != 'o'), "{password}");
        let req = Request::Generate {
            length: None,
            symbols: None,
            digits: None,
            uppercase: None,
            avoid_ambiguous: None,
            passphrase: Some(true),
            words: Some(99),
            separator: Some("_".into()),
            capitalize: Some(false),
            number: Some(false),
        };
        let Response::Generated { password, bits } = handle(None, req, 0).0 else { panic!() };
        assert_eq!(password.split('_').count(), 20, "word count is clamped: {password}");
        assert!(bits > 200.0);
        let bad = Request::Generate {
            length: None,
            symbols: None,
            digits: None,
            uppercase: None,
            avoid_ambiguous: None,
            passphrase: Some(true),
            words: None,
            separator: Some("\n\n".into()),
            capitalize: None,
            number: None,
        };
        assert!(matches!(handle(None, bad, 0).0, Response::Error { .. }));
        let r: Request = serde_json::from_str(r#"{"t":"generate","passphrase":true,"words":5}"#).unwrap();
        assert!(matches!(r, Request::Generate { passphrase: Some(true), words: Some(5), .. }));
    }

    #[test]
    fn save_login_queues_new_and_detects_update() {
        let (v, id) = vault();
        let (r, p) = handle(Some(&v), save("https://new.example/login", "me", "pw", false), 0);
        assert!(matches!(r, Response::Queued));
        let p = pending(p).unwrap();
        assert!(p.existing_id.is_none() && !p.approved);
        assert_eq!(&*p.password, "pw");
        // Same site + username, different password -> offer an update of the existing item.
        let p = pending(handle(Some(&v), save("https://github.com", "OctoCat", "changed", true), 0).1).unwrap();
        assert_eq!(p.existing_id.as_deref(), Some(id.as_str()));
        assert!(p.approved);
        // Identical credentials are already stored: nothing to ask the user.
        let (r, p) = handle(Some(&v), save("https://github.com", "octocat", "hunter2", false), 0);
        assert!(matches!(r, Response::Queued) && p.is_none());
        // A change-password form with no username field updates the site's only login.
        let p = pending(handle(Some(&v), save("https://github.com/settings", "", "rotated", true), 0).1).unwrap();
        assert_eq!(p.existing_id.as_deref(), Some(id.as_str()));
    }

    #[test]
    fn save_preview_says_what_would_happen_and_stores_nothing() {
        let (v, _) = vault();
        let pv = |url: &str, u: &str, p: &str| handle(Some(&v), Request::SavePreview { url: url.into(), username: u.into(), password: p.into() }, 0);
        assert!(matches!(pv("https://new.example", "me", "x"), (Response::SavePreview { action, .. }, None) if action == "new"));
        assert!(matches!(pv("https://github.com", "octocat", "other"), (Response::SavePreview { action, name }, None) if action == "update" && name == "GitHub"));
        assert!(matches!(pv("https://github.com", "octocat", "hunter2"), (Response::SavePreview { action, .. }, None) if action == "exists"));
        assert!(matches!(pv("http://plain.example", "u", "p").0, Response::Error { .. }));
    }

    #[test]
    fn save_login_rejects_junk() {
        let (v, _) = vault();
        for (url, user, pw) in [("http://plain.example", "u", "p"), ("chrome://x", "u", "p"), ("https://a.com", "u", ""), ("nonsense", "u", "p"), ("https://a.com", "line\nbreak", "p")] {
            let (r, p) = handle(Some(&v), save(url, user, pw, true), 0);
            assert!(matches!(r, Response::Error { .. }), "{url}");
            assert!(p.is_none());
        }
        let huge = "x".repeat(5000);
        assert!(matches!(handle(Some(&v), save("https://a.com", "u", &huge, false), 0).0, Response::Error { .. }));
    }

    #[test]
    fn cards_and_identities_fill_only_on_secure_pages_and_never_leak_government_ids() {
        let (mut v, login) = vault();
        let (card, ident) = with_card_and_identity(&mut v);
        let Response::Card { number, code, brand, exp_month, .. } = handle(Some(&v), Request::FillCard { id: card.clone(), url: "https://shop.example/checkout".into() }, 0).0 else { panic!() };
        assert_eq!((number.as_str(), code.as_str(), brand.as_str(), exp_month.as_str()), ("4111111111111234", "987", "Visa", "7"));
        for url in ["http://shop.example", "javascript:x", "file:///c:/x", ""] {
            assert!(matches!(handle(Some(&v), Request::FillCard { id: card.clone(), url: url.into() }, 0).0, Response::Error { .. }), "{url}");
            assert!(matches!(handle(Some(&v), Request::FillIdentity { id: ident.clone(), url: url.into() }, 0).0, Response::Error { .. }), "{url}");
        }
        // Kind confusion: a login id is not a card, a card id is not an identity.
        assert!(matches!(handle(Some(&v), Request::FillCard { id: login, url: "https://shop.example".into() }, 0).0, Response::Error { .. }));
        assert!(matches!(handle(Some(&v), Request::FillIdentity { id: card, url: "https://shop.example".into() }, 0).0, Response::Error { .. }));
        let r = handle(Some(&v), Request::FillIdentity { id: ident, url: "https://shop.example".into() }, 0).0;
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("ada@example.com") && json.contains("London"));
        assert!(!json.contains("123-45-6789") && !json.contains("P123"), "{json}");
    }

    #[test]
    fn list_and_item_views_never_contain_secrets() {
        let (mut v, id) = vault();
        let (card, ident) = with_card_and_identity(&mut v);
        let mut it = v.get(&id).unwrap();
        it.meta.favorite = true;
        it.secrets.notes = "the vault is under the floor".into();
        v.put(it).unwrap();
        v.put(Item::login("Another", "a", "pw-other", "a.example")).unwrap();
        let (r, e) = handle(Some(&v), Request::List { query: String::new(), kinds: vec![] }, 0);
        assert!(e.is_none());
        let json = serde_json::to_string(&r).unwrap();
        for secret in ["hunter2", "pw-other", "4111 1111", "\"987\"", "123-45-6789", "floor"] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
        }
        let Response::Items { items, truncated } = r else { panic!() };
        assert!(!truncated);
        assert_eq!(items[0].id, id, "favourites first");
        assert_eq!(items.iter().find(|i| i.id == card).unwrap().sub, "Visa •••• 1234");
        assert_eq!(items.iter().find(|i| i.id == ident).unwrap().sub, "Ada Lovelace");
        let Response::Items { items, .. } = handle(Some(&v), Request::List { query: String::new(), kinds: vec![ItemKind::Card] }, 0).0 else { panic!() };
        assert_eq!(items.len(), 1);
        let Response::Items { items, .. } = handle(Some(&v), Request::List { query: "octo".into(), kinds: vec![] }, 0).0 else { panic!() };
        assert_eq!(items.len(), 1);

        for target in [&id, &card, &ident] {
            let r = handle(Some(&v), Request::Item { id: target.clone() }, 0).0;
            let json = serde_json::to_string(&r).unwrap();
            for secret in ["hunter2", "4111 1111", "\"987\"", "123-45-6789", "P123", "floor"] {
                assert!(!json.contains(secret), "{secret} leaked: {json}");
            }
        }
        let Response::ItemDetail { fields, urls, has_totp, .. } = handle(Some(&v), Request::Item { id: id.clone() }, 0).0 else { panic!() };
        assert!(has_totp);
        assert_eq!(urls, vec!["https://github.com/".to_string()]);
        assert_eq!(fields.iter().find(|f| f.key == "username").unwrap().value, "octocat");
        assert!(fields.iter().find(|f| f.key == "password").unwrap().secret);
        let Response::ItemDetail { fields, .. } = handle(Some(&v), Request::Item { id: card }, 0).0 else { panic!() };
        assert_eq!(fields.iter().find(|f| f.key == "card_number").unwrap().value, "•••• 1234");
        assert!(serde_json::from_str::<Request>(r#"{"t":"list","query":"x","kinds":["spaceship"]}"#).is_err());
        assert!(matches!(handle(Some(&v), Request::List { query: "x".repeat(300), kinds: vec![] }, 0).0, Response::Error { .. }));
    }

    #[test]
    fn copy_goes_through_the_app_and_matches_the_item_view() {
        let (mut v, id) = vault();
        let (card, ident) = with_card_and_identity(&mut v);
        let copy = |id: &str, f: &str| handle(Some(&v), Request::Copy { id: id.into(), field: f.into() }, 59);
        let (r, e) = copy(&id, "password");
        assert!(matches!(r, Response::Queued), "the secret is not in the reply");
        assert!(!serde_json::to_string(&r).unwrap().contains("hunter2"));
        assert_eq!(copied(e), "hunter2");
        assert_eq!(copied(copy(&id, "username").1), "octocat");
        assert_eq!(copied(copy(&id, "totp").1).len(), 6);
        assert_eq!(copied(copy(&card, "card_number").1), "4111 1111 1111 1234");
        assert_eq!(copied(copy(&card, "card_exp").1), "07 / 2031");
        assert_eq!(copied(copy(&ident, "id_ssn").1), "123-45-6789");
        for (i, f) in [(&id, "notes"), (&id, "card_number"), (&card, "password"), (&id, "../password"), (&id, "field:9")] {
            assert!(matches!(copy(i, f), (Response::Error { .. }, None)), "{f}");
        }
        assert!(matches!(copy("nope", "password"), (Response::Error { .. }, None)));
        // Generated passwords are copied through the app too.
        assert_eq!(copied(handle(None, Request::CopyText { text: "Gen-pw-1".into() }, 0).1), "Gen-pw-1");
        assert!(handle(None, Request::CopyText { text: String::new() }, 0).1.is_none());
    }

    #[test]
    fn totp_code_for_the_popup() {
        let (v, id) = vault();
        let Response::Totp { code, remaining, period } = handle(Some(&v), Request::Totp { id }, 59).0 else { panic!() };
        assert_eq!(code.len(), 6);
        assert_eq!(period, 30);
        assert_eq!(remaining, 1);
    }

    #[test]
    fn card_brands() {
        for (n, b) in [
            ("4111 1111 1111 1111", "Visa"),
            ("5500 0000 0000 0004", "Mastercard"),
            ("2223000048400011", "Mastercard"),
            ("3782 822463 10005", "Amex"),
            ("6011111111111117", "Discover"),
            ("3530111333300000", "JCB"),
            ("", "Card"),
        ] {
            assert_eq!(card_brand(n), b, "{n}");
        }
    }
}
