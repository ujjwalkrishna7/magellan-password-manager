//! Vault data model. Inspired by Bitwarden: Login / Secure Note / Card / Identity items,
//! folders, favourites, custom fields, per-URI match modes, password history, trash.
//!
//! Items are split into `ItemMeta` (searchable, kept in RAM in the clear while unlocked) and
//! `Secrets` (passwords, TOTP seeds, notes, card numbers... kept *sealed* in RAM and only
//! decrypted for the instant they are needed).

use crate::crypto;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn new_id() -> String {
    data_encoding::HEXLOWER.encode(&crypto::random::<16>())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    Login,
    Note,
    Card,
    Identity,
}

impl ItemKind {
    pub fn label(&self) -> &'static str {
        match self {
            ItemKind::Login => "Login",
            ItemKind::Note => "Secure note",
            ItemKind::Card => "Card",
            ItemKind::Identity => "Identity",
        }
    }
}

/// How a stored URL is compared against the page the user is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UriMatch {
    /// Same hostname (and port). The safest useful default.
    #[default]
    Host,
    /// Same registrable domain (eTLD+1): `a.example.com` matches `b.example.com`.
    Domain,
    StartsWith,
    Exact,
    /// Never autofill on this URI.
    Never,
}

impl UriMatch {
    pub fn label(&self) -> &'static str {
        match self {
            UriMatch::Host => "Host",
            UriMatch::Domain => "Base domain",
            UriMatch::StartsWith => "Starts with",
            UriMatch::Exact => "Exact",
            UriMatch::Never => "Never",
        }
    }
    pub const ALL: [UriMatch; 5] = [UriMatch::Host, UriMatch::Domain, UriMatch::StartsWith, UriMatch::Exact, UriMatch::Never];
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct LoginUri {
    pub uri: String,
    #[serde(default)]
    pub mode: UriMatch,
}

impl LoginUri {
    pub fn new(uri: impl Into<String>) -> Self {
        Self { uri: uri.into(), mode: UriMatch::default() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    #[default]
    Text,
    Hidden,
    Boolean,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize, Zeroize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    #[zeroize(skip)]
    pub kind: FieldKind,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize, Zeroize)]
pub struct Card {
    #[serde(default)]
    pub holder: String,
    #[serde(default)]
    pub brand: String,
    #[serde(default)]
    pub number: String,
    #[serde(default)]
    pub exp_month: String,
    #[serde(default)]
    pub exp_year: String,
    #[serde(default)]
    pub code: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize, Zeroize)]
pub struct Identity {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub middle_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub address1: String,
    #[serde(default)]
    pub address2: String,
    #[serde(default)]
    pub address3: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub company: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub phone: String,
    #[serde(default)]
    pub ssn: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub passport_number: String,
    #[serde(default)]
    pub license_number: String,
}

#[derive(Clone, Debug, PartialEq, Default, Serialize, Deserialize, Zeroize)]
pub struct HistoryEntry {
    pub password: String,
    pub changed_ms: u64,
}

pub const HISTORY_LIMIT: usize = 5;

/// Everything sensitive about an item. Wiped from memory on drop.
#[derive(Clone, PartialEq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Secrets {
    #[serde(default)]
    pub password: String,
    /// `otpauth://` URI, `steam://SECRET`, or a bare Base32 seed.
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub card: Option<Card>,
    #[serde(default)]
    pub identity: Option<Identity>,
    #[serde(default)]
    pub fields: Vec<CustomField>,
    #[serde(default)]
    pub history: Vec<HistoryEntry>,
    /// WebAuthn / FIDO2 passkeys stored on this login (private keys live here, sealed like every secret).
    #[serde(default)]
    pub passkeys: Vec<Passkey>,
}

/// A discoverable WebAuthn credential (ES256 / ECDSA P-256).
///
/// Note: passkeys are a *website-facing* classical-signature scheme (browsers and sites only support
/// ES256/RS256/EdDSA today). The private key is protected at rest by the same symmetric cascade as
/// everything else in the vault, but the signatures presented to websites are not post-quantum.
#[derive(Clone, PartialEq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    /// Raw credential id, base64url without padding.
    pub credential_id: String,
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: String,
    /// User handle, base64url without padding.
    pub user_handle: String,
    #[serde(default)]
    pub user_name: String,
    #[serde(default)]
    pub user_display_name: String,
    /// PKCS#8 DER private key, base64url without padding.
    pub private_key: String,
    #[serde(default)]
    pub counter: u32,
    #[serde(default = "yes")]
    pub discoverable: bool,
    #[serde(default)]
    pub created_ms: u64,
}

fn yes() -> bool {
    true
}

impl std::fmt::Debug for Passkey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Passkey({} / {}, <key redacted>)", self.rp_id, self.user_name)
    }
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(<redacted>)")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ItemMeta {
    pub id: String,
    pub kind: ItemKind,
    pub name: String,
    #[serde(default)]
    pub folder: Option<String>,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
    #[serde(default)]
    pub username: String,
    pub created_ms: u64,
    pub updated_ms: u64,
    /// `Some` while the item sits in the trash.
    #[serde(default)]
    pub deleted_ms: Option<u64>,
    /// Permanently deleted: a content-free tombstone kept so deletions propagate through sync.
    #[serde(default)]
    pub purged: bool,
    /// Device that made the latest change (tie-breaker for sync).
    #[serde(default)]
    pub device: String,
    /// Require re-entering the master password before revealing/filling.
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub password_changed_ms: u64,
    /// True when `secrets.passkeys` is non-empty (lets lookups skip decrypting other items).
    #[serde(default)]
    pub has_passkey: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Item {
    pub meta: ItemMeta,
    pub secrets: Secrets,
}

impl Item {
    pub fn new(kind: ItemKind, name: impl Into<String>) -> Self {
        let now = now_ms();
        Self {
            meta: ItemMeta {
                id: new_id(),
                kind,
                name: name.into(),
                folder: None,
                favorite: false,
                uris: vec![],
                username: String::new(),
                created_ms: now,
                updated_ms: now,
                deleted_ms: None,
                purged: false,
                device: String::new(),
                reprompt: false,
                password_changed_ms: now,
                has_passkey: false,
            },
            secrets: Secrets::default(),
        }
    }

    pub fn login(name: impl Into<String>, username: impl Into<String>, password: impl Into<String>, url: &str) -> Self {
        let mut it = Self::new(ItemKind::Login, name);
        it.meta.username = username.into();
        it.secrets.password = password.into();
        if !url.trim().is_empty() {
            it.meta.uris.push(LoginUri::new(url.trim()));
        }
        it
    }

    pub fn note(name: impl Into<String>, notes: impl Into<String>) -> Self {
        let mut it = Self::new(ItemKind::Note, name);
        it.secrets.notes = notes.into();
        it
    }

    pub fn card(name: impl Into<String>, card: Card) -> Self {
        let mut it = Self::new(ItemKind::Card, name);
        it.secrets.card = Some(card);
        it
    }

    pub fn identity(name: impl Into<String>, id: Identity) -> Self {
        let mut it = Self::new(ItemKind::Identity, name);
        it.secrets.identity = Some(id);
        it
    }

    /// Value used to detect identical items during import (not a security boundary).
    pub fn dedupe_key(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update([self.meta.kind as u8]);
        for part in [
            self.meta.name.as_str(),
            self.meta.username.as_str(),
            self.meta.uris.first().map(|u| u.uri.as_str()).unwrap_or(""),
            self.secrets.password.as_str(),
            self.secrets.totp.as_str(),
            self.secrets.notes.as_str(),
            self.secrets.card.as_ref().map(|c| c.number.as_str()).unwrap_or(""),
            self.secrets.identity.as_ref().map(|i| i.email.as_str()).unwrap_or(""),
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part.as_bytes());
        }
        data_encoding::HEXLOWER.encode(&h.finalize())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Folder {
    pub id: String,
    pub name: String,
    pub updated_ms: u64,
    #[serde(default)]
    pub deleted: bool,
}

impl Folder {
    pub fn new(name: impl Into<String>) -> Self {
        Self { id: new_id(), name: name.into(), updated_ms: now_ms(), deleted: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_hex() {
        let a = new_id();
        let b = new_id();
        assert_ne!(a, b);
        assert_eq!(a.len(), 32);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn item_json_roundtrip() {
        let mut it = Item::login("GitHub", "me", "hunter2", "https://github.com");
        it.secrets.totp = "JBSWY3DPEHPK3PXP".into();
        it.secrets.fields.push(CustomField { name: "pin".into(), value: "1234".into(), kind: FieldKind::Hidden });
        let json = serde_json::to_string(&it).unwrap();
        let back: Item = serde_json::from_str(&json).unwrap();
        assert_eq!(it, back);
    }

    #[test]
    fn missing_optional_fields_use_defaults() {
        let json = r#"{"meta":{"id":"a","kind":"login","name":"n","created_ms":1,"updated_ms":2},"secrets":{}}"#;
        let it: Item = serde_json::from_str(json).unwrap();
        assert!(it.meta.uris.is_empty());
        assert!(!it.meta.purged);
        assert_eq!(it.secrets.password, "");
    }

    #[test]
    fn secrets_debug_is_redacted() {
        let it = Item::login("n", "u", "SuperSecret", "");
        assert!(!format!("{it:?}").contains("SuperSecret"));
    }

    #[test]
    fn dedupe_key_is_sensitive_to_content_and_boundaries() {
        let a = Item::login("ab", "c", "p", "");
        let b = Item::login("a", "bc", "p", "");
        assert_ne!(a.dedupe_key(), b.dedupe_key());
        let mut a2 = a.clone();
        a2.meta.id = "different".into();
        a2.meta.updated_ms += 5;
        assert_eq!(a.dedupe_key(), a2.dedupe_key());
    }

    #[test]
    fn login_helper_skips_blank_url() {
        assert!(Item::login("n", "u", "p", "  ").meta.uris.is_empty());
        assert_eq!(Item::login("n", "u", "p", " https://x.com ").meta.uris[0].uri, "https://x.com");
    }
}
