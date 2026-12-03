//! The encrypted vault: file format, key hierarchy, in-memory store, CRUD, and two-way merge.
//!
//! ## File format (`.mgv`)
//! ```text
//! "MGLNVLT1" | u32-le header_len | header (JSON, authenticated, not secret) | payload blob
//! ```
//! * Header: format version, random vault id, Argon2id parameters + salt, the **vault key**
//!   wrapped under a key derived from *(username, master password, Secret Key)*, and a fresh
//!   per-save salt.
//! * Payload: padded JSON of every item and folder, encrypted with the cascade
//!   (AES-256-GCM-SIV inside XChaCha20-Poly1305) under keys derived from the vault key and the
//!   per-save salt; the whole header is bound in as AAD. **No metadata (names, URLs, counts,
//!   timestamps) is stored in the clear**, and the plaintext is padded to 32 KiB buckets.
//! * The vault key is random and independent of the password. Changing the master password or
//!   Secret Key generates a *new* vault key (so a copy of the old file plus the old credentials
//!   cannot read anything written afterwards) and bumps the header `epoch`. Sync merges operate
//!   on decrypted records using the vault key.

use crate::crypto::{self, KdfParams, Keys, ZeroVec};
use crate::error::{Error, Result};
use crate::model::*;
use crate::secretkey::SecretKey;
use crate::totp::Totp;
use crate::uri;
use data_encoding::{BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"MGLNVLT1";
const FORMAT_VERSION: u32 = 1;
const PAD_BUCKET: usize = 32 * 1024;
const MAX_HEADER: usize = 64 * 1024;

pub struct Credentials<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub secret_key: &'a SecretKey,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Header {
    pub v: u32,
    pub vault_id: String,
    /// Bumped whenever credentials change; the highest epoch wins during sync.
    pub epoch: u64,
    pub kdf: KdfParams,
    pub salt: String,
    pub wrapped_key: String,
    pub file_salt: String,
    pub created_ms: u64,
    pub modified_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct Payload {
    v: u32,
    items: Vec<Item>,
    folders: Vec<Folder>,
}

#[derive(Serialize)]
struct PayloadRef<'a> {
    v: u32,
    items: &'a [Item],
    folders: Vec<&'a Folder>,
}

struct Slot {
    meta: ItemMeta,
    sealed: Vec<u8>,
}

pub struct Vault {
    header: Header,
    vault_key: Keys,
    session: Zeroizing<[u8; 32]>,
    slots: BTreeMap<String, Slot>,
    folders: BTreeMap<String, Folder>,
    device: String,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct MergeReport {
    /// Items only the other copy had (added here).
    pub pulled_new: usize,
    /// Items where the other copy was newer (replaced here).
    pub pulled_updated: usize,
    /// Items only this copy had (will be added to the other file).
    pub pushed_new: usize,
    /// Items where this copy is newer (will replace the other file's version).
    pub pushed_updated: usize,
    /// Names of items edited on both sides since the last sync; the losing edit was kept
    /// as a "(conflict copy)" so nothing is lost.
    pub conflicts: Vec<String>,
    pub folders_pulled: usize,
    pub folders_pushed: usize,
    /// The other copy has a newer master password / Secret Key; it was adopted.
    pub remote_credentials_newer: bool,
}

impl MergeReport {
    pub fn changed_locally(&self) -> bool {
        self.pulled_new + self.pulled_updated + self.folders_pulled > 0 || !self.conflicts.is_empty() || self.remote_credentials_newer
    }
    pub fn changed_remotely(&self) -> bool {
        self.pushed_new + self.pushed_updated + self.folders_pushed > 0 || !self.conflicts.is_empty()
    }
    pub fn is_in_sync(&self) -> bool {
        !self.changed_locally() && !self.changed_remotely()
    }
}

// ------------------------------------------------------------------------------------------
// File framing
// ------------------------------------------------------------------------------------------

fn split_file(bytes: &[u8]) -> Result<(Header, &[u8], &[u8])> {
    if bytes.len() < MAGIC.len() + 4 || &bytes[..MAGIC.len()] != MAGIC {
        return Err(Error::Corrupt);
    }
    let hl = u32::from_le_bytes(bytes[8..12].try_into().map_err(|_| Error::Corrupt)?) as usize;
    if hl == 0 || hl > MAX_HEADER || bytes.len() < 12 + hl {
        return Err(Error::Corrupt);
    }
    let hdr_bytes = &bytes[12..12 + hl];
    let header: Header = serde_json::from_slice(hdr_bytes).map_err(|_| Error::Corrupt)?;
    if header.v != FORMAT_VERSION {
        return Err(Error::Version(header.v));
    }
    header.kdf.validate()?;
    Ok((header, hdr_bytes, &bytes[12 + hl..]))
}

/// Read just the (non-secret) header, e.g. to show KDF settings or compare vault ids.
pub fn peek_header(bytes: &[u8]) -> Result<Header> {
    split_file(bytes).map(|(h, _, _)| h)
}

fn dec64(s: &str) -> Result<Vec<u8>> {
    BASE64.decode(s.as_bytes()).map_err(|_| Error::Corrupt)
}

fn wrap_aad(h: &Header) -> Vec<u8> {
    let mut v = b"MGLN/wrap/".to_vec();
    v.extend_from_slice(h.vault_id.as_bytes());
    v.extend_from_slice(&h.epoch.to_le_bytes());
    v.extend_from_slice(&h.kdf.m_kib.to_le_bytes());
    v.extend_from_slice(&h.kdf.t.to_le_bytes());
    v.extend_from_slice(&h.kdf.p.to_le_bytes());
    v.extend_from_slice(h.salt.as_bytes());
    v
}

fn master_keys(c: &Credentials, h: &Header) -> Result<Keys> {
    let salt = dec64(&h.salt)?;
    let ikm = crypto::stretch(c.password, c.username, c.secret_key, &salt, &h.kdf)?;
    Ok(crypto::derive_keys(&*ikm, h.vault_id.as_bytes(), b"magellan/master-wrap/v1"))
}

fn payload_keys(vault_key: &Keys, file_salt: &[u8]) -> Keys {
    crypto::derive_keys(&*vault_key.to_bytes(), file_salt, b"magellan/payload/v1")
}

fn stamp(prev: u64) -> u64 {
    now_ms().max(prev + 1)
}

fn pad_payload(json: &[u8]) -> ZeroVec {
    let body = 4 + json.len();
    let total = body.div_ceil(PAD_BUCKET).max(1) * PAD_BUCKET;
    let mut out = ZeroVec::with_capacity(total);
    out.write_all(&(json.len() as u32).to_le_bytes()).expect("vec write");
    out.write_all(json).expect("vec write");
    let zeros = vec![0u8; total - body];
    out.write_all(&zeros).expect("vec write");
    out
}

impl Vault {
    // --------------------------------------------------------------------------------------
    // Create / open / save
    // --------------------------------------------------------------------------------------

    pub fn create(c: &Credentials, kdf: KdfParams, device: &str) -> Result<Vault> {
        if c.username.trim().is_empty() {
            return Err(Error::Invalid("username is required".into()));
        }
        if c.password.is_empty() {
            return Err(Error::Invalid("master password is required".into()));
        }
        kdf.validate()?;
        let now = now_ms();
        let mut header = Header {
            v: FORMAT_VERSION,
            vault_id: HEXLOWER.encode(&crypto::random::<16>()),
            epoch: 1,
            kdf,
            salt: BASE64.encode(&crypto::random::<32>()),
            wrapped_key: String::new(),
            file_salt: BASE64.encode(&crypto::random::<32>()),
            created_ms: now,
            modified_ms: now,
        };
        let vault_key = Keys::random();
        let mk = master_keys(c, &header)?;
        header.wrapped_key = BASE64.encode(&crypto::seal(&mk, &wrap_aad(&header), &*vault_key.to_bytes()));
        Ok(Vault { header, vault_key, session: Zeroizing::new(crypto::random()), slots: BTreeMap::new(), folders: BTreeMap::new(), device: device.to_string() })
    }

    fn unwrap_vault_key(h: &Header, c: &Credentials) -> Result<Keys> {
        let mk = master_keys(c, h)?;
        let wrapped = dec64(&h.wrapped_key)?;
        let raw = crypto::open(&mk, &wrap_aad(h), &wrapped).map_err(|_| Error::Auth)?;
        let arr: &[u8; 64] = raw.as_slice().try_into().map_err(|_| Error::Corrupt)?;
        Ok(Keys::from_bytes(arr))
    }

    fn decrypt_payload(vault_key: &Keys, h: &Header, hdr_bytes: &[u8], blob: &[u8]) -> Result<Payload> {
        let file_salt = dec64(&h.file_salt)?;
        let keys = payload_keys(vault_key, &file_salt);
        let pt = crypto::open(&keys, hdr_bytes, blob).map_err(|_| Error::Corrupt)?;
        if pt.len() < 4 {
            return Err(Error::Corrupt);
        }
        let len = u32::from_le_bytes(pt[..4].try_into().map_err(|_| Error::Corrupt)?) as usize;
        if 4 + len > pt.len() {
            return Err(Error::Corrupt);
        }
        let p: Payload = serde_json::from_slice(&pt[4..4 + len]).map_err(|_| Error::Corrupt)?;
        if p.v != FORMAT_VERSION {
            return Err(Error::Version(p.v));
        }
        Ok(p)
    }

    pub fn open(bytes: &[u8], c: &Credentials, device: &str) -> Result<Vault> {
        let (header, hdr_bytes, blob) = split_file(bytes)?;
        let vault_key = Self::unwrap_vault_key(&header, c)?;
        let payload = Self::decrypt_payload(&vault_key, &header, hdr_bytes, blob)?;
        let mut v = Vault { header, vault_key, session: Zeroizing::new(crypto::random()), slots: BTreeMap::new(), folders: BTreeMap::new(), device: device.to_string() };
        for f in payload.folders {
            v.folders.insert(f.id.clone(), f);
        }
        for it in payload.items {
            v.insert_raw(it)?;
        }
        Ok(v)
    }

    /// Serialise and encrypt the whole vault. A new per-save salt is generated every time.
    pub fn save(&mut self) -> Result<Vec<u8>> {
        self.header.file_salt = BASE64.encode(&crypto::random::<32>());
        self.header.modified_ms = now_ms();
        let hdr_bytes = serde_json::to_vec(&self.header)?;
        let items = self.all_items()?;
        let folders: Vec<&Folder> = self.folders.values().collect();
        let mut json = ZeroVec::with_capacity(items.len() * 512 + 1024);
        serde_json::to_writer(&mut json, &PayloadRef { v: FORMAT_VERSION, items: &items, folders })?;
        drop(items);
        let padded = pad_payload(json.as_slice());
        drop(json);
        let keys = payload_keys(&self.vault_key, &dec64(&self.header.file_salt)?);
        let blob = crypto::seal(&keys, &hdr_bytes, padded.as_slice());
        let mut out = Vec::with_capacity(12 + hdr_bytes.len() + blob.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(hdr_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&hdr_bytes);
        out.extend_from_slice(&blob);
        Ok(out)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn device(&self) -> &str {
        &self.device
    }
    pub fn set_device(&mut self, d: &str) {
        self.device = d.to_string();
    }

    /// Re-check credentials against the header (used for "re-enter master password" prompts).
    pub fn verify_credentials(&self, c: &Credentials) -> bool {
        match Self::unwrap_vault_key(&self.header, c) {
            Ok(k) => crypto::ct_eq(&*k.to_bytes(), &*self.vault_key.to_bytes()),
            Err(_) => false,
        }
    }

    /// Change master password / username / Secret Key (and optionally the KDF cost).
    ///
    /// The vault key itself is **rotated**: a fresh random key replaces it and the next save
    /// re-encrypts the payload under it. Merely re-wrapping the old key would let anyone who ever
    /// unwrapped it (an old dump or a cloud revision plus the old, possibly leaked, credentials)
    /// keep decrypting every future dump. Other devices adopt the new key through
    /// [`Vault::adopt_remote_credentials`] once the user enters the new credentials there.
    pub fn change_credentials(&mut self, new: &Credentials, kdf: KdfParams) -> Result<()> {
        if new.username.trim().is_empty() || new.password.is_empty() {
            return Err(Error::Invalid("username and master password are required".into()));
        }
        kdf.validate()?;
        let new_key = Keys::random();
        let mut h = self.header.clone();
        h.epoch += 1;
        h.kdf = kdf;
        h.salt = BASE64.encode(&crypto::random::<32>());
        let mk = master_keys(new, &h)?;
        h.wrapped_key = BASE64.encode(&crypto::seal(&mk, &wrap_aad(&h), &*new_key.to_bytes()));
        self.header = h;
        self.vault_key = new_key;
        Ok(())
    }

    /// Another device changed the credentials (and so rotated the vault key). With the *new*
    /// credentials, unwrap the remote key, authenticate the remote file with it, and switch this
    /// vault over to the remote key and header. Items held here are kept; call
    /// [`Vault::merge_from_bytes`] afterwards to merge, then save.
    pub fn adopt_remote_credentials(&mut self, bytes: &[u8], c: &Credentials) -> Result<()> {
        let (rh, hdr_bytes, blob) = split_file(bytes)?;
        if rh.vault_id != self.header.vault_id {
            return Err(Error::WrongVault);
        }
        // Never move back to an older credential generation.
        if rh.epoch < self.header.epoch {
            return Err(Error::Invalid("that file uses older credentials than this vault".into()));
        }
        let key = Self::unwrap_vault_key(&rh, c)?;
        // Proves the file is intact and really encrypted under that key before anything changes.
        Self::decrypt_payload(&key, &rh, hdr_bytes, blob)?;
        self.header.epoch = rh.epoch;
        self.header.kdf = rh.kdf;
        self.header.salt = rh.salt;
        self.header.wrapped_key = rh.wrapped_key;
        self.vault_key = key;
        Ok(())
    }

    // --------------------------------------------------------------------------------------
    // Sealed in-RAM storage
    // --------------------------------------------------------------------------------------

    fn seal_secrets(&self, id: &str, s: &Secrets) -> Result<Vec<u8>> {
        let mut json = ZeroVec::with_capacity(512);
        serde_json::to_writer(&mut json, s)?;
        Ok(crypto::seal_x(&self.session, id.as_bytes(), json.as_slice()))
    }

    fn unseal_secrets(&self, id: &str, sealed: &[u8]) -> Result<Secrets> {
        let pt = crypto::open_x(&self.session, id.as_bytes(), sealed).map_err(|_| Error::Corrupt)?;
        Ok(serde_json::from_slice(&pt)?)
    }

    fn insert_raw(&mut self, mut it: Item) -> Result<()> {
        it.meta.has_passkey = !it.secrets.passkeys.is_empty();
        let sealed = self.seal_secrets(&it.meta.id, &it.secrets)?;
        let meta = std::mem::replace(&mut it.meta, empty_meta());
        self.slots.insert(meta.id.clone(), Slot { meta, sealed });
        Ok(())
    }

    fn unseal_item(&self, slot: &Slot) -> Result<Item> {
        Ok(Item { meta: slot.meta.clone(), secrets: self.unseal_secrets(&slot.meta.id, &slot.sealed)? })
    }

    // --------------------------------------------------------------------------------------
    // Reads
    // --------------------------------------------------------------------------------------

    pub fn get(&self, id: &str) -> Result<Item> {
        let slot = self.slots.get(id).filter(|s| !s.meta.purged).ok_or(Error::NotFound)?;
        self.unseal_item(slot)
    }

    pub fn meta(&self, id: &str) -> Option<&ItemMeta> {
        self.slots.get(id).map(|s| &s.meta).filter(|m| !m.purged)
    }

    fn sorted(mut v: Vec<&ItemMeta>) -> Vec<&ItemMeta> {
        v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.id.cmp(&b.id)));
        v
    }

    /// Active (not trashed, not purged) items, sorted by name.
    pub fn live(&self) -> Vec<&ItemMeta> {
        Self::sorted(self.slots.values().map(|s| &s.meta).filter(|m| !m.purged && m.deleted_ms.is_none()).collect())
    }

    pub fn trashed(&self) -> Vec<&ItemMeta> {
        Self::sorted(self.slots.values().map(|s| &s.meta).filter(|m| !m.purged && m.deleted_ms.is_some()).collect())
    }

    pub fn search(&self, query: &str) -> Vec<&ItemMeta> {
        let q = query.trim().to_lowercase();
        let all = self.live();
        if q.is_empty() {
            return all;
        }
        all.into_iter().filter(|m| m.name.to_lowercase().contains(&q) || m.username.to_lowercase().contains(&q) || m.uris.iter().any(|u| u.uri.to_lowercase().contains(&q))).collect()
    }

    /// Logins whose URIs authorise filling on `page_url`.
    pub fn find_logins(&self, page_url: &str) -> Vec<&ItemMeta> {
        Self::sorted(self.slots.values().map(|s| &s.meta).filter(|m| !m.purged && m.deleted_ms.is_none() && m.kind == ItemKind::Login && uri::any_match(&m.uris, page_url)).collect())
    }

    /// Fully decrypted copies of every non-purged item (used for save/export/reports).
    pub fn all_items(&self) -> Result<Vec<Item>> {
        self.slots.values().map(|s| self.unseal_item(s)).collect()
    }

    pub fn folders(&self) -> Vec<&Folder> {
        let mut v: Vec<&Folder> = self.folders.values().filter(|f| !f.deleted).collect();
        v.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| a.id.cmp(&b.id)));
        v
    }

    pub fn folder_name(&self, id: &str) -> Option<&str> {
        self.folders.get(id).filter(|f| !f.deleted).map(|f| f.name.as_str())
    }

    pub fn totp_code(&self, id: &str, unix_secs: u64) -> Result<TotpCode> {
        let it = self.get(id)?;
        if it.secrets.totp.trim().is_empty() {
            return Err(Error::Invalid("this item has no authenticator key".into()));
        }
        let t = Totp::parse(&it.secrets.totp)?;
        Ok(TotpCode { code: t.code_at(unix_secs), remaining: t.seconds_remaining(unix_secs), period: t.period })
    }

    /// Credentials for autofill. Re-verifies the URL match here (defence in depth: the
    /// browser extension is never trusted to have matched correctly).
    pub fn fill_data(&self, id: &str, page_url: &str, unix_secs: u64) -> Result<FillData> {
        let it = self.get(id)?;
        if it.meta.kind != ItemKind::Login || it.meta.deleted_ms.is_some() || !uri::any_match(&it.meta.uris, page_url) {
            return Err(Error::NotFound);
        }
        let totp = if it.secrets.totp.trim().is_empty() { None } else { Totp::parse(&it.secrets.totp).ok().map(|t| t.code_at(unix_secs)) };
        Ok(FillData { username: it.meta.username.clone(), password: Zeroizing::new(it.secrets.password.clone()), totp })
    }

    pub fn counts(&self) -> VaultCounts {
        let mut c = VaultCounts::default();
        for m in self.slots.values().map(|s| &s.meta).filter(|m| !m.purged) {
            if m.deleted_ms.is_some() {
                c.trashed += 1;
                continue;
            }
            c.total += 1;
            if m.favorite {
                c.favorites += 1;
            }
            match m.kind {
                ItemKind::Login => c.logins += 1,
                ItemKind::Note => c.notes += 1,
                ItemKind::Card => c.cards += 1,
                ItemKind::Identity => c.identities += 1,
            }
        }
        c
    }

    // --------------------------------------------------------------------------------------
    // Writes
    // --------------------------------------------------------------------------------------

    /// Insert or update an item. Handles history, timestamps and validation.
    pub fn put(&mut self, mut item: Item) -> Result<String> {
        if item.meta.purged {
            return Err(Error::Invalid("cannot store a purged item".into()));
        }
        if item.meta.name.trim().is_empty() {
            item.meta.name = "(untitled)".into();
        }
        if !item.secrets.totp.trim().is_empty() {
            Totp::parse(&item.secrets.totp)?;
        }
        if let Some(f) = &item.meta.folder {
            if self.folder_name(f).is_none() {
                return Err(Error::Invalid("folder does not exist".into()));
            }
        }
        item.meta.uris.retain(|u| !u.uri.trim().is_empty());
        item.meta.has_passkey = !item.secrets.passkeys.is_empty();
        let id = item.meta.id.clone();
        let now = now_ms();
        match self.slots.get(&id) {
            Some(existing) => {
                if existing.meta.purged {
                    return Err(Error::NotFound);
                }
                let old = self.unseal_secrets(&id, &existing.sealed)?;
                item.meta.created_ms = existing.meta.created_ms;
                item.meta.updated_ms = stamp(existing.meta.updated_ms);
                if item.meta.kind == ItemKind::Login && old.password != item.secrets.password {
                    item.meta.password_changed_ms = now;
                    if !old.password.is_empty() {
                        item.secrets.history.insert(0, HistoryEntry { password: old.password.clone(), changed_ms: existing.meta.password_changed_ms });
                        item.secrets.history.truncate(HISTORY_LIMIT);
                    }
                } else {
                    item.meta.password_changed_ms = existing.meta.password_changed_ms;
                }
            }
            None => {
                item.meta.updated_ms = now.max(item.meta.created_ms);
                if item.meta.password_changed_ms == 0 {
                    item.meta.password_changed_ms = now;
                }
            }
        }
        item.meta.device = self.device.clone();
        self.insert_raw(item)?;
        Ok(id)
    }

    fn touch(&mut self, id: &str, f: impl FnOnce(&mut ItemMeta)) -> Result<()> {
        let dev = self.device.clone();
        let slot = self.slots.get_mut(id).filter(|s| !s.meta.purged).ok_or(Error::NotFound)?;
        f(&mut slot.meta);
        slot.meta.updated_ms = stamp(slot.meta.updated_ms);
        slot.meta.device = dev;
        Ok(())
    }

    pub fn set_favorite(&mut self, id: &str, fav: bool) -> Result<()> {
        self.touch(id, |m| m.favorite = fav)
    }

    pub fn move_to_folder(&mut self, id: &str, folder: Option<&str>) -> Result<()> {
        if let Some(f) = folder {
            if self.folder_name(f).is_none() {
                return Err(Error::Invalid("folder does not exist".into()));
            }
        }
        let folder = folder.map(|s| s.to_string());
        self.touch(id, |m| m.folder = folder)
    }

    pub fn trash(&mut self, id: &str) -> Result<()> {
        self.touch(id, |m| {
            if m.deleted_ms.is_none() {
                m.deleted_ms = Some(now_ms());
            }
        })
    }

    pub fn restore(&mut self, id: &str) -> Result<()> {
        self.touch(id, |m| m.deleted_ms = None)
    }

    /// Permanently delete: wipes all content, keeping only a tombstone so the deletion syncs.
    pub fn purge(&mut self, id: &str) -> Result<()> {
        let sealed = self.seal_secrets(id, &Secrets::default())?;
        self.touch(id, |m| {
            m.purged = true;
            m.name.clear();
            m.username.clear();
            m.uris.clear();
            m.folder = None;
            m.favorite = false;
            m.reprompt = false;
            m.deleted_ms = Some(m.deleted_ms.unwrap_or_else(now_ms));
        })?;
        if let Some(s) = self.slots.get_mut(id) {
            s.sealed = sealed;
        }
        Ok(())
    }

    pub fn empty_trash(&mut self) -> Result<usize> {
        let ids: Vec<String> = self.trashed().iter().map(|m| m.id.clone()).collect();
        for id in &ids {
            self.purge(id)?;
        }
        Ok(ids.len())
    }

    /// Purge trashed items older than `max_age_ms` (Bitwarden-style 30-day trash).
    pub fn purge_expired_trash(&mut self, max_age_ms: u64, now: u64) -> Result<usize> {
        let ids: Vec<String> = self.trashed().iter().filter(|m| m.deleted_ms.map(|d| now.saturating_sub(d) >= max_age_ms).unwrap_or(false)).map(|m| m.id.clone()).collect();
        for id in &ids {
            self.purge(id)?;
        }
        Ok(ids.len())
    }

    // Folders ------------------------------------------------------------------------------

    pub fn add_folder(&mut self, name: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid("folder name is required".into()));
        }
        if let Some(f) = self.folders().into_iter().find(|f| f.name.eq_ignore_ascii_case(name)) {
            return Ok(f.id.clone());
        }
        let f = Folder::new(name);
        let id = f.id.clone();
        self.folders.insert(id.clone(), f);
        Ok(id)
    }

    pub fn rename_folder(&mut self, id: &str, name: &str) -> Result<()> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Error::Invalid("folder name is required".into()));
        }
        let f = self.folders.get_mut(id).filter(|f| !f.deleted).ok_or(Error::NotFound)?;
        f.name = name.to_string();
        f.updated_ms = stamp(f.updated_ms);
        Ok(())
    }

    /// Delete a folder; its items are kept and become unfiled.
    pub fn delete_folder(&mut self, id: &str) -> Result<()> {
        {
            let f = self.folders.get_mut(id).filter(|f| !f.deleted).ok_or(Error::NotFound)?;
            f.deleted = true;
            f.updated_ms = stamp(f.updated_ms);
        }
        let ids: Vec<String> = self.slots.values().filter(|s| s.meta.folder.as_deref() == Some(id)).map(|s| s.meta.id.clone()).collect();
        for i in ids {
            self.touch(&i, |m| m.folder = None)?;
        }
        Ok(())
    }

    // --------------------------------------------------------------------------------------
    // Import support
    // --------------------------------------------------------------------------------------

    /// Add imported items. `meta.folder` on each item holds a folder *name* (or `None`); names
    /// are mapped to (possibly new) folders. Items already present (identical content) are
    /// skipped when `skip_duplicates` is set.
    pub fn import_items(&mut self, items: Vec<Item>, skip_duplicates: bool) -> Result<ImportSummary> {
        let mut seen: std::collections::HashSet<String> =
            if skip_duplicates { self.slots.values().filter(|s| !s.meta.purged).map(|s| self.unseal_item(s).map(|i| i.dedupe_key())).collect::<Result<_>>()? } else { Default::default() };
        let before_folders = self.folders().len();
        let mut summary = ImportSummary::default();
        for mut it in items {
            if skip_duplicates && !seen.insert(it.dedupe_key()) {
                summary.skipped_duplicates += 1;
                continue;
            }
            it.meta.folder = match it.meta.folder.take() {
                Some(name) if !name.trim().is_empty() => Some(self.add_folder(&name)?),
                _ => None,
            };
            it.meta.id = new_id();
            it.meta.device = self.device.clone();
            if !it.secrets.totp.trim().is_empty() && Totp::parse(&it.secrets.totp).is_err() {
                summary.warnings.push(format!("'{}': authenticator key could not be parsed and was kept as a hidden field", it.meta.name));
                let bad = std::mem::take(&mut it.secrets.totp);
                it.secrets.fields.push(CustomField { name: "totp (unparsed)".into(), value: bad.clone(), kind: FieldKind::Hidden });
            }
            self.insert_raw(it)?;
            summary.added += 1;
        }
        summary.folders_created = self.folders().len() - before_folders;
        Ok(summary)
    }

    // --------------------------------------------------------------------------------------
    // Two-way sync
    // --------------------------------------------------------------------------------------

    /// Merge another copy of this vault (same vault id) into this one.
    ///
    /// * Records are matched by id; the newest `(updated_ms, device)` wins.
    /// * Deletions propagate through tombstones.
    /// * If a record was changed on *both* sides after `last_sync_ms` and the contents differ,
    ///   the losing version is preserved as a deterministic "(conflict copy)".
    /// * With `apply == false` nothing is modified (preview).
    pub fn merge_from_bytes(&mut self, bytes: &[u8], last_sync_ms: u64, apply: bool) -> Result<MergeReport> {
        let (rh, hdr_bytes, blob) = split_file(bytes)?;
        if rh.vault_id != self.header.vault_id {
            return Err(Error::WrongVault);
        }
        let remote = match Self::decrypt_payload(&self.vault_key, &rh, hdr_bytes, blob) {
            Ok(p) => p,
            // A different wrapped key at the same or a newer generation means the other device
            // rotated the vault key; anything else is damage or tampering.
            Err(Error::Corrupt) if rh.epoch >= self.header.epoch && rh.wrapped_key != self.header.wrapped_key => return Err(Error::CredentialsChanged),
            Err(e) => return Err(e),
        };
        let mut report = MergeReport::default();
        let mut remote_ids = std::collections::HashSet::new();
        let mut to_insert: Vec<Item> = vec![];
        let mut copies: Vec<Item> = vec![];

        for ritem in remote.items {
            remote_ids.insert(ritem.meta.id.clone());
            let Some(local_slot) = self.slots.get(&ritem.meta.id) else {
                report.pulled_new += 1;
                to_insert.push(ritem);
                continue;
            };
            let lm = &local_slot.meta;
            if lm.updated_ms == ritem.meta.updated_ms && lm.device == ritem.meta.device {
                continue;
            }
            let remote_wins = (ritem.meta.updated_ms, ritem.meta.device.as_str()) > (lm.updated_ms, lm.device.as_str());
            let both_changed = last_sync_ms > 0 && lm.updated_ms > last_sync_ms && ritem.meta.updated_ms > last_sync_ms;
            if both_changed {
                let litem = self.unseal_item(local_slot)?;
                if !same_content(&litem, &ritem) {
                    let loser = if remote_wins { &litem } else { &ritem };
                    if !loser.meta.purged {
                        copies.push(conflict_copy(loser));
                        report.conflicts.push(loser.meta.name.clone());
                    }
                }
            }
            if remote_wins {
                report.pulled_updated += 1;
                to_insert.push(ritem);
            } else {
                report.pushed_updated += 1;
            }
        }
        report.pushed_new = self.slots.keys().filter(|id| !remote_ids.contains(*id)).count();

        // Folders: last-writer-wins.
        let mut folder_updates: Vec<Folder> = vec![];
        let mut remote_folder_ids = std::collections::HashSet::new();
        for rf in remote.folders {
            remote_folder_ids.insert(rf.id.clone());
            match self.folders.get(&rf.id) {
                None => {
                    report.folders_pulled += 1;
                    folder_updates.push(rf);
                }
                Some(lf) if rf.updated_ms > lf.updated_ms => {
                    report.folders_pulled += 1;
                    folder_updates.push(rf);
                }
                Some(lf) if rf.updated_ms < lf.updated_ms => report.folders_pushed += 1,
                _ => {}
            }
        }
        report.folders_pushed += self.folders.keys().filter(|id| !remote_folder_ids.contains(*id)).count();

        let remote_hdr_newer = (rh.epoch, rh.modified_ms) > (self.header.epoch, self.header.modified_ms) && rh.epoch > self.header.epoch;
        report.remote_credentials_newer = remote_hdr_newer;

        if apply {
            for it in to_insert.into_iter().chain(copies) {
                self.insert_raw(it)?;
            }
            for f in folder_updates {
                self.folders.insert(f.id.clone(), f);
            }
            if remote_hdr_newer {
                self.header.epoch = rh.epoch;
                self.header.kdf = rh.kdf;
                self.header.salt = rh.salt.clone();
                self.header.wrapped_key = rh.wrapped_key.clone();
            }
        }
        Ok(report)
    }
}

fn empty_meta() -> ItemMeta {
    Item::new(ItemKind::Note, "").meta
}

fn same_content(a: &Item, b: &Item) -> bool {
    let norm = |i: &Item| {
        let mut m = i.meta.clone();
        m.updated_ms = 0;
        m.device.clear();
        (m, i.secrets.clone())
    };
    norm(a) == norm(b)
}

fn conflict_copy(loser: &Item) -> Item {
    let mut h = Sha256::new();
    h.update(b"magellan-conflict-copy");
    h.update(loser.meta.id.as_bytes());
    h.update(loser.meta.updated_ms.to_le_bytes());
    h.update(loser.meta.device.as_bytes());
    let d = h.finalize();
    let mut c = loser.clone();
    c.meta.id = HEXLOWER.encode(&d[..16]);
    c.meta.name = format!("{} (conflict copy)", loser.meta.name);
    c
}

#[derive(Debug, Clone, PartialEq)]
pub struct TotpCode {
    pub code: String,
    pub remaining: u64,
    pub period: u64,
}

pub struct FillData {
    pub username: String,
    pub password: Zeroizing<String>,
    pub totp: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct VaultCounts {
    pub total: usize,
    pub logins: usize,
    pub notes: usize,
    pub cards: usize,
    pub identities: usize,
    pub favorites: usize,
    pub trashed: usize,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ImportSummary {
    pub added: usize,
    pub skipped_duplicates: usize,
    pub folders_created: usize,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------------------------------------
// Atomic file helpers
// ------------------------------------------------------------------------------------------

/// Write via a temp file in the same directory, fsync, then rename over the target, so a
/// crash or a cloud-sync race can never leave a half-written vault.
pub fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.{}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("vault"), HEXLOWER.encode(&crypto::random::<4>())));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

/// What the UI needs to show about a stored passkey (never the key itself).
#[derive(Debug, Clone, PartialEq)]
pub struct PasskeyCandidate {
    pub item_id: String,
    pub item_name: String,
    pub credential_id: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    pub created_ms: u64,
    pub reprompt: bool,
}

impl Vault {
    fn passkey_items(&self) -> impl Iterator<Item = &Slot> {
        self.slots.values().filter(|s| s.meta.kind == ItemKind::Login && s.meta.has_passkey && s.meta.deleted_ms.is_none() && !s.meta.purged)
    }

    /// Passkeys stored for `rp_id`. If `allow` is non-empty only those credential ids are returned.
    pub fn passkey_candidates(&self, rp_id: &str, allow: &[Vec<u8>]) -> Vec<PasskeyCandidate> {
        let mut out = Vec::new();
        for slot in self.passkey_items() {
            let Ok(sec) = self.unseal_secrets(&slot.meta.id, &slot.sealed) else { continue };
            for pk in &sec.passkeys {
                if !pk.rp_id.eq_ignore_ascii_case(rp_id) {
                    continue;
                }
                if !allow.is_empty() {
                    let Ok(raw) = crate::passkey::unb64u(&pk.credential_id) else { continue };
                    if !allow.iter().any(|a| a == &raw) {
                        continue;
                    }
                }
                out.push(PasskeyCandidate {
                    item_id: slot.meta.id.clone(),
                    item_name: slot.meta.name.clone(),
                    credential_id: pk.credential_id.clone(),
                    rp_id: pk.rp_id.clone(),
                    user_name: pk.user_name.clone(),
                    user_display_name: pk.user_display_name.clone(),
                    created_ms: pk.created_ms,
                    reprompt: slot.meta.reprompt,
                });
            }
        }
        out.sort_by(|a, b| b.created_ms.cmp(&a.created_ms).then_with(|| a.credential_id.cmp(&b.credential_id)));
        out
    }

    /// Fetch one passkey (including its private key) for signing.
    pub fn passkey_get(&self, item_id: &str, credential_id: &str) -> Result<Passkey> {
        let slot = self.slots.get(item_id).filter(|s| !s.meta.purged && s.meta.deleted_ms.is_none()).ok_or(Error::NotFound)?;
        let sec = self.unseal_secrets(item_id, &slot.sealed)?;
        sec.passkeys.iter().find(|p| p.credential_id == credential_id).cloned().ok_or(Error::NotFound)
    }

    /// The existing login a new passkey for (`rp_id`, `user_name`) would be attached to, if any.
    pub fn passkey_target(&self, rp_id: &str, user_name: &str) -> Option<(String, String)> {
        let page = format!("https://{rp_id}");
        self.slots
            .values()
            .find(|s| {
                s.meta.kind == ItemKind::Login
                    && s.meta.deleted_ms.is_none()
                    && !s.meta.purged
                    && s.meta.username.eq_ignore_ascii_case(user_name)
                    && !user_name.is_empty()
                    && uri::any_match(&s.meta.uris, &page)
            })
            .map(|s| (s.meta.id.clone(), s.meta.name.clone()))
    }

    /// Store a passkey. A passkey for the same relying party and user handle is replaced; otherwise
    /// it is attached to the user's existing login for that site and username, or a new login is
    /// created. Returns `(item id, attached_to_existing_login)`.
    pub fn store_passkey(&mut self, pk: Passkey) -> Result<(String, bool)> {
        // 1. replace the same (rp, user) credential wherever it lives
        let replace: Option<String> = self
            .passkey_items()
            .filter(|s| self.unseal_secrets(&s.meta.id, &s.sealed).map(|sec| sec.passkeys.iter().any(|p| p.rp_id.eq_ignore_ascii_case(&pk.rp_id) && p.user_handle == pk.user_handle)).unwrap_or(false))
            .map(|s| s.meta.id.clone())
            .next();
        if let Some(id) = replace {
            let mut it = self.get(&id)?;
            it.secrets.passkeys.retain(|p| !(p.rp_id.eq_ignore_ascii_case(&pk.rp_id) && p.user_handle == pk.user_handle));
            it.secrets.passkeys.push(pk);
            self.put(it)?;
            return Ok((id, true));
        }
        // 2. attach to an existing login for this site + username
        if let Some((id, _)) = self.passkey_target(&pk.rp_id, &pk.user_name) {
            let mut it = self.get(&id)?;
            it.secrets.passkeys.push(pk);
            self.put(it)?;
            return Ok((id, true));
        }
        // 3. new login
        let name = if pk.rp_name.trim().is_empty() { pk.rp_id.clone() } else { pk.rp_name.clone() };
        let mut it = Item::login(name, pk.user_name.clone(), "", &format!("https://{}", pk.rp_id));
        it.secrets.passkeys.push(pk);
        let id = self.put(it)?;
        Ok((id, false))
    }

    pub fn remove_passkey(&mut self, item_id: &str, credential_id: &str) -> Result<()> {
        let mut it = self.get(item_id)?;
        let before = it.secrets.passkeys.len();
        it.secrets.passkeys.retain(|p| p.credential_id != credential_id);
        if it.secrets.passkeys.len() == before {
            return Err(Error::NotFound);
        }
        self.put(it)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds<'a>(sk: &'a SecretKey) -> Credentials<'a> {
        Credentials { username: "alice", password: "correct horse", secret_key: sk }
    }

    fn new_vault() -> (Vault, SecretKey) {
        let sk = SecretKey::generate();
        let v = Vault::create(&creds(&sk), KdfParams::insecure_fast(), "dev-a").unwrap();
        (v, sk)
    }

    #[test]
    fn create_save_open_roundtrip() {
        let (mut v, sk) = new_vault();
        let id = v.put(Item::login("GitHub", "alice", "pw1", "https://github.com")).unwrap();
        v.add_folder("Work").unwrap();
        let bytes = v.save().unwrap();
        let v2 = Vault::open(&bytes, &creds(&sk), "dev-b").unwrap();
        let it = v2.get(&id).unwrap();
        assert_eq!(it.secrets.password, "pw1");
        assert_eq!(it.meta.username, "alice");
        assert_eq!(v2.folders().len(), 1);
        assert_eq!(v2.header().vault_id, v.header().vault_id);
    }

    #[test]
    fn wrong_factor_is_rejected_with_auth_error() {
        let (mut v, sk) = new_vault();
        let bytes = v.save().unwrap();
        let other = SecretKey::generate();
        for c in [
            Credentials { username: "alice", password: "wrong", secret_key: &sk },
            Credentials { username: "mallory", password: "correct horse", secret_key: &sk },
            Credentials { username: "alice", password: "correct horse", secret_key: &other },
        ] {
            assert!(matches!(Vault::open(&bytes, &c, "d"), Err(Error::Auth)));
        }
    }

    #[test]
    fn file_contains_no_plaintext() {
        let (mut v, _) = new_vault();
        v.put(Item::login("VerySecretSiteName", "uniqueusername123", "p4ssw0rdMARKER", "https://marker-host.example")).unwrap();
        v.add_folder("FolderMarker").unwrap();
        let bytes = v.save().unwrap();
        let hay = String::from_utf8_lossy(&bytes).to_string();
        for needle in ["VerySecretSiteName", "uniqueusername123", "p4ssw0rdMARKER", "marker-host", "FolderMarker"] {
            assert!(!hay.contains(needle), "{needle} leaked");
        }
    }

    #[test]
    fn saves_are_randomised_and_padded() {
        let (mut v, _) = new_vault();
        let a = v.save().unwrap();
        let b = v.save().unwrap();
        assert_ne!(a, b);
        // Empty vault and a vault with a handful of items have the same file size (bucket padding).
        for i in 0..5 {
            v.put(Item::login(format!("site{i}"), "u", "p", "https://x.com")).unwrap();
        }
        assert_eq!(v.save().unwrap().len(), a.len());
    }

    #[test]
    fn tampering_anywhere_is_detected() {
        let (mut v, sk) = new_vault();
        v.put(Item::login("x", "u", "p", "")).unwrap();
        let bytes = v.save().unwrap();
        let hl = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        // Flip bytes in magic, header JSON, and payload.
        for idx in [0usize, 12 + 10, 12 + hl / 2, 12 + hl + 5, bytes.len() / 2, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[idx] ^= 0x01;
            assert!(Vault::open(&bad, &creds(&sk), "d").is_err(), "flip at {idx} not detected");
        }
        assert!(Vault::open(&bytes[..bytes.len() - 1], &creds(&sk), "d").is_err());
        assert!(Vault::open(&[], &creds(&sk), "d").is_err());
        assert!(Vault::open(b"MGLNVLT1", &creds(&sk), "d").is_err());
    }

    #[test]
    fn header_swap_attack_is_detected() {
        // An attacker swaps in the header of another vault (same creds) or an older header.
        let (mut v, sk) = new_vault();
        let old = v.save().unwrap();
        let new = v.save().unwrap(); // different file_salt in header
        let hl_old = u32::from_le_bytes(old[8..12].try_into().unwrap()) as usize;
        let hl_new = u32::from_le_bytes(new[8..12].try_into().unwrap()) as usize;
        let mut franken = old[..12 + hl_old].to_vec();
        franken.extend_from_slice(&new[12 + hl_new..]);
        assert!(Vault::open(&franken, &creds(&sk), "d").is_err());
    }

    #[test]
    fn peek_header_does_not_need_credentials() {
        let (mut v, _) = new_vault();
        let h = peek_header(&v.save().unwrap()).unwrap();
        assert_eq!(h.vault_id, v.header().vault_id);
        assert_eq!(h.kdf, KdfParams::insecure_fast());
    }

    #[test]
    fn malicious_header_kdf_is_rejected_before_allocating() {
        let (mut v, sk) = new_vault();
        let bytes = v.save().unwrap();
        let hl = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let mut h: Header = serde_json::from_slice(&bytes[12..12 + hl]).unwrap();
        h.kdf.m_kib = u32::MAX;
        let hb = serde_json::to_vec(&h).unwrap();
        let mut evil = MAGIC.to_vec();
        evil.extend_from_slice(&(hb.len() as u32).to_le_bytes());
        evil.extend_from_slice(&hb);
        evil.extend_from_slice(&bytes[12 + hl..]);
        let t = std::time::Instant::now();
        assert!(Vault::open(&evil, &creds(&sk), "d").is_err());
        assert!(t.elapsed().as_secs() < 2);
    }

    #[test]
    fn unsupported_version_reported() {
        let (mut v, sk) = new_vault();
        let bytes = v.save().unwrap();
        let hl = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        let mut h: Header = serde_json::from_slice(&bytes[12..12 + hl]).unwrap();
        h.v = 99;
        let hb = serde_json::to_vec(&h).unwrap();
        let mut f = MAGIC.to_vec();
        f.extend_from_slice(&(hb.len() as u32).to_le_bytes());
        f.extend_from_slice(&hb);
        f.extend_from_slice(&bytes[12 + hl..]);
        assert!(matches!(Vault::open(&f, &creds(&sk), "d"), Err(Error::Version(99))));
    }

    #[test]
    fn change_credentials_rewraps_only() {
        let (mut v, sk) = new_vault();
        let id = v.put(Item::login("a", "u", "pw", "")).unwrap();
        let sk2 = SecretKey::generate();
        let new = Credentials { username: "alice2", password: "new pass", secret_key: &sk2 };
        v.change_credentials(&new, KdfParams::insecure_fast()).unwrap();
        assert_eq!(v.header().epoch, 2);
        let bytes = v.save().unwrap();
        assert!(Vault::open(&bytes, &creds(&sk), "d").is_err());
        let v2 = Vault::open(&bytes, &new, "d").unwrap();
        assert_eq!(v2.get(&id).unwrap().secrets.password, "pw");
        assert!(v.verify_credentials(&new));
        assert!(!v.verify_credentials(&creds(&sk)));
        assert!(v.change_credentials(&Credentials { username: " ", password: "x", secret_key: &sk2 }, KdfParams::insecure_fast()).is_err());
    }

    #[test]
    fn create_validates_inputs() {
        let sk = SecretKey::generate();
        assert!(Vault::create(&Credentials { username: "", password: "x", secret_key: &sk }, KdfParams::insecure_fast(), "d").is_err());
        assert!(Vault::create(&Credentials { username: "u", password: "", secret_key: &sk }, KdfParams::insecure_fast(), "d").is_err());
        assert!(Vault::create(&creds(&sk), KdfParams { m_kib: 1, t: 1, p: 1 }, "d").is_err());
    }

    #[test]
    fn crud_history_and_timestamps() {
        let (mut v, _) = new_vault();
        let mut it = Item::login("Site", "me", "pw0", "https://site.com");
        let id = v.put(it.clone()).unwrap();
        let t0 = v.meta(&id).unwrap().updated_ms;
        for n in 1..=7 {
            it = v.get(&id).unwrap();
            it.secrets.password = format!("pw{n}");
            v.put(it.clone()).unwrap();
        }
        let got = v.get(&id).unwrap();
        assert_eq!(got.secrets.password, "pw7");
        assert_eq!(got.secrets.history.len(), HISTORY_LIMIT);
        assert_eq!(got.secrets.history[0].password, "pw6");
        assert!(v.meta(&id).unwrap().updated_ms > t0);
        assert!(v.meta(&id).unwrap().password_changed_ms >= v.meta(&id).unwrap().created_ms);
        // Editing something other than the password adds no history.
        let mut e = v.get(&id).unwrap();
        e.meta.name = "Renamed".into();
        v.put(e).unwrap();
        assert_eq!(v.get(&id).unwrap().secrets.history.len(), HISTORY_LIMIT);
        assert_eq!(v.get(&id).unwrap().meta.name, "Renamed");
    }

    #[test]
    fn put_validates() {
        let (mut v, _) = new_vault();
        let mut bad_totp = Item::login("x", "u", "p", "");
        bad_totp.secrets.totp = "not base32!!".into();
        assert!(v.put(bad_totp).is_err());
        let mut bad_folder = Item::login("x", "u", "p", "");
        bad_folder.meta.folder = Some("nope".into());
        assert!(v.put(bad_folder).is_err());
        let id = v.put(Item::login("  ", "u", "p", "")).unwrap();
        assert_eq!(v.get(&id).unwrap().meta.name, "(untitled)");
        let mut blank_uri = Item::login("x", "u", "p", "");
        blank_uri.meta.uris.push(LoginUri::new("   "));
        let id = v.put(blank_uri).unwrap();
        assert!(v.get(&id).unwrap().meta.uris.is_empty());
        assert!(v.get("missing").is_err());
    }

    #[test]
    fn trash_restore_purge() {
        let (mut v, sk) = new_vault();
        let id = v.put(Item::login("Doomed", "u", "SECRETPW", "https://d.com")).unwrap();
        v.trash(&id).unwrap();
        assert!(v.live().is_empty());
        assert_eq!(v.trashed().len(), 1);
        assert!(v.find_logins("https://d.com").is_empty());
        assert_eq!(v.counts().trashed, 1);
        v.restore(&id).unwrap();
        assert_eq!(v.live().len(), 1);
        v.trash(&id).unwrap();
        v.purge(&id).unwrap();
        assert!(v.get(&id).is_err());
        assert!(v.meta(&id).is_none());
        assert!(v.trashed().is_empty());
        // Tombstone survives a save/open cycle but holds no content.
        let bytes = v.save().unwrap();
        let v2 = Vault::open(&bytes, &creds(&sk), "d").unwrap();
        assert!(v2.get(&id).is_err());
        let all = v2.all_items().unwrap();
        assert_eq!(all.len(), 1);
        assert!(all[0].meta.purged && all[0].meta.name.is_empty() && all[0].secrets.password.is_empty());
        assert!(v.put(Item { meta: all[0].meta.clone(), secrets: Secrets::default() }).is_err());
        assert!(v.trash("missing").is_err());
    }

    #[test]
    fn empty_trash_and_expiry() {
        let (mut v, _) = new_vault();
        let a = v.put(Item::note("a", "n")).unwrap();
        let b = v.put(Item::note("b", "n")).unwrap();
        let _c = v.put(Item::note("c", "n")).unwrap();
        v.trash(&a).unwrap();
        v.trash(&b).unwrap();
        let far_future = now_ms() + 40 * 24 * 3600 * 1000;
        assert_eq!(v.purge_expired_trash(30 * 24 * 3600 * 1000, now_ms()).unwrap(), 0);
        assert_eq!(v.purge_expired_trash(30 * 24 * 3600 * 1000, far_future).unwrap(), 2);
        assert_eq!(v.live().len(), 1);
        let d = v.put(Item::note("d", "n")).unwrap();
        v.trash(&d).unwrap();
        assert_eq!(v.empty_trash().unwrap(), 1);
    }

    #[test]
    fn favorites_folders() {
        let (mut v, _) = new_vault();
        let id = v.put(Item::login("a", "u", "p", "")).unwrap();
        let f = v.add_folder("  Banking ").unwrap();
        assert_eq!(v.add_folder("banking").unwrap(), f); // case-insensitive reuse
        assert!(v.add_folder("  ").is_err());
        v.move_to_folder(&id, Some(&f)).unwrap();
        assert_eq!(v.meta(&id).unwrap().folder.as_deref(), Some(f.as_str()));
        assert!(v.move_to_folder(&id, Some("bogus")).is_err());
        v.set_favorite(&id, true).unwrap();
        assert_eq!(v.counts().favorites, 1);
        v.rename_folder(&f, "Money").unwrap();
        assert_eq!(v.folder_name(&f), Some("Money"));
        v.delete_folder(&f).unwrap();
        assert!(v.folders().is_empty());
        assert!(v.meta(&id).unwrap().folder.is_none()); // item survives, unfiled
        assert!(v.delete_folder(&f).is_err());
        assert!(v.rename_folder(&f, "x").is_err());
    }

    #[test]
    fn search_and_find_logins() {
        let (mut v, _) = new_vault();
        v.put(Item::login("GitHub", "octocat", "p", "https://github.com/login")).unwrap();
        v.put(Item::login("Bank", "alice@bank.com", "p", "https://bank.example")).unwrap();
        v.put(Item::note("Wifi", "pass")).unwrap();
        assert_eq!(v.search("git").len(), 1);
        assert_eq!(v.search("OCTO").len(), 1);
        assert_eq!(v.search("bank.example").len(), 1);
        assert_eq!(v.search("").len(), 3);
        assert_eq!(v.search("zzz").len(), 0);
        assert_eq!(v.find_logins("https://github.com/x").len(), 1);
        assert_eq!(v.find_logins("https://gist.github.com").len(), 0);
        assert_eq!(v.find_logins("http://github.com").len(), 0); // cleartext refused
        assert_eq!(v.find_logins("https://evil.com").len(), 0);
    }

    #[test]
    fn fill_data_reverifies_match() {
        let (mut v, _) = new_vault();
        let mut it = Item::login("GH", "me", "pw", "https://github.com");
        it.secrets.totp = "JBSWY3DPEHPK3PXP".into();
        let id = v.put(it).unwrap();
        let f = v.fill_data(&id, "https://github.com/login", 1000).unwrap();
        assert_eq!(f.username, "me");
        assert_eq!(&*f.password, "pw");
        assert_eq!(f.totp.as_ref().unwrap().len(), 6);
        assert!(v.fill_data(&id, "https://evil.com", 1000).is_err());
        assert!(v.fill_data(&id, "http://github.com", 1000).is_err());
        v.trash(&id).unwrap();
        assert!(v.fill_data(&id, "https://github.com", 1000).is_err());
        let note = v.put(Item::note("n", "x")).unwrap();
        assert!(v.fill_data(&note, "https://github.com", 1000).is_err());
    }

    #[test]
    fn totp_code_for_item() {
        let (mut v, _) = new_vault();
        let mut it = Item::login("x", "u", "p", "");
        it.secrets.totp = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
        let id = v.put(it).unwrap();
        let c = v.totp_code(&id, 59).unwrap();
        assert_eq!(c.code, "287082");
        assert_eq!(c.remaining, 1);
        assert_eq!(c.period, 30);
        let none = v.put(Item::login("y", "u", "p", "")).unwrap();
        assert!(v.totp_code(&none, 59).is_err());
    }

    #[test]
    fn import_items_maps_folders_and_dedupes() {
        let (mut v, _) = new_vault();
        let mk = |n: &str, f: Option<&str>| {
            let mut i = Item::login(n, "u", "p", "https://x.com");
            i.meta.folder = f.map(|s| s.to_string());
            i
        };
        let s = v.import_items(vec![mk("a", Some("F1")), mk("b", Some("f1")), mk("c", None), mk("a", Some("F1"))], true).unwrap();
        assert_eq!(s.added, 3);
        assert_eq!(s.skipped_duplicates, 1);
        assert_eq!(s.folders_created, 1);
        // Re-import: everything is a duplicate.
        let s2 = v.import_items(vec![mk("a", Some("F1")), mk("c", None)], true).unwrap();
        assert_eq!(s2.added, 0);
        assert_eq!(s2.skipped_duplicates, 2);
        let s3 = v.import_items(vec![mk("a", None)], false).unwrap();
        assert_eq!(s3.added, 1);
    }

    #[test]
    fn import_keeps_unparseable_totp_as_field() {
        let (mut v, _) = new_vault();
        let mut it = Item::login("x", "u", "p", "");
        it.secrets.totp = "garbage!!".into();
        let s = v.import_items(vec![it], false).unwrap();
        assert_eq!(s.added, 1);
        assert_eq!(s.warnings.len(), 1);
        let got = &v.all_items().unwrap()[0];
        assert!(got.secrets.totp.is_empty());
        assert_eq!(got.secrets.fields[0].value, "garbage!!");
    }

    #[test]
    fn counts_by_kind() {
        let (mut v, _) = new_vault();
        v.put(Item::login("a", "u", "p", "")).unwrap();
        v.put(Item::note("n", "")).unwrap();
        v.put(Item::card("c", Card::default())).unwrap();
        v.put(Item::identity("i", Identity::default())).unwrap();
        let c = v.counts();
        assert_eq!((c.total, c.logins, c.notes, c.cards, c.identities), (4, 1, 1, 1, 1));
    }

    #[test]
    fn card_and_identity_roundtrip() {
        let (mut v, sk) = new_vault();
        let card = Card { holder: "A B".into(), brand: "Visa".into(), number: "4111111111111111".into(), exp_month: "12".into(), exp_year: "2030".into(), code: "123".into() };
        let id = v.put(Item::card("Visa", card.clone())).unwrap();
        let ident = Identity { first_name: "A".into(), ssn: "123-45-6789".into(), ..Default::default() };
        let id2 = v.put(Item::identity("Me", ident.clone())).unwrap();
        let bytes = v.save().unwrap();
        let v2 = Vault::open(&bytes, &creds(&sk), "d").unwrap();
        assert_eq!(v2.get(&id).unwrap().secrets.card.clone().unwrap(), card);
        assert_eq!(v2.get(&id2).unwrap().secrets.identity.clone().unwrap(), ident);
    }

    #[test]
    fn large_vault_roundtrip() {
        let (mut v, sk) = new_vault();
        for i in 0..2000 {
            v.put(Item::login(format!("site-{i}"), format!("user{i}"), format!("pw-{i}-xxxxxxxx"), &format!("https://site{i}.example"))).unwrap();
        }
        let bytes = v.save().unwrap();
        assert!(bytes.len() > PAD_BUCKET);
        let v2 = Vault::open(&bytes, &creds(&sk), "d").unwrap();
        assert_eq!(v2.live().len(), 2000);
        assert_eq!(v2.search("site-1999").len(), 1);
    }

    #[test]
    fn unicode_everywhere() {
        let (mut v, sk) = new_vault();
        let id = v.put(Item::login("日本語サイト 🔐", "ユーザー", "pässwörd-🚀", "https://bücher.example")).unwrap();
        let bytes = v.save().unwrap();
        let v2 = Vault::open(&bytes, &creds(&sk), "d").unwrap();
        let it = v2.get(&id).unwrap();
        assert_eq!(it.meta.name, "日本語サイト 🔐");
        assert_eq!(it.secrets.password, "pässwörd-🚀");
    }

    // -------------------------------------- sync -------------------------------------------

    fn pair() -> (Vault, Vault, SecretKey) {
        let sk = SecretKey::generate();
        let mut a = Vault::create(&creds(&sk), KdfParams::insecure_fast(), "dev-a").unwrap();
        let bytes = a.save().unwrap();
        let b = Vault::open(&bytes, &creds(&sk), "dev-b").unwrap();
        (a, b, sk)
    }

    /// Full sync as the app performs it: merge remote into local, then both sides get the result.
    fn sync(local: &mut Vault, remote: &mut Vault, sk: &SecretKey, last: u64) -> MergeReport {
        let rb = remote.save().unwrap();
        let rep = local.merge_from_bytes(&rb, last, true).unwrap();
        let merged = local.save().unwrap();
        *remote = Vault::open(&merged, &creds(sk), remote.device()).unwrap();
        rep
    }

    #[test]
    fn passkeys_sync_between_devices_and_still_sign() {
        let (mut a, mut b, sk) = pair();
        let pk = crate::passkey::generate("example.com", "Example", b"u1", "alice", "").unwrap();
        let cred = pk.credential_id.clone();
        let (id, _) = a.store_passkey(pk).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let c = b.passkey_candidates("example.com", &[]);
        assert_eq!(c.len(), 1, "device B can see the passkey (has_passkey flag merged)");
        let key = b.passkey_get(&c[0].item_id, &cred).unwrap();
        crate::passkey::assert(&key, "https://example.com", b"challenge").unwrap();
        // removing it on B propagates back to A
        std::thread::sleep(std::time::Duration::from_millis(3));
        b.remove_passkey(&id, &cred).unwrap();
        sync(&mut a, &mut b, &sk, now_ms().saturating_sub(1));
        assert!(a.passkey_candidates("example.com", &[]).is_empty());
        assert!(!a.meta(&id).unwrap().has_passkey);
    }

    #[test]
    fn sync_union_of_disjoint_additions() {
        let (mut a, mut b, sk) = pair();
        let ia = a.put(Item::login("on-a", "u", "pa", "")).unwrap();
        let ib = b.put(Item::login("on-b", "u", "pb", "")).unwrap();
        let rep = sync(&mut a, &mut b, &sk, 0);
        assert_eq!((rep.pulled_new, rep.pushed_new), (1, 1));
        assert!(rep.conflicts.is_empty());
        for v in [&a, &b] {
            assert_eq!(v.get(&ia).unwrap().secrets.password, "pa");
            assert_eq!(v.get(&ib).unwrap().secrets.password, "pb");
        }
        // Second sync is a no-op.
        let rep2 = sync(&mut a, &mut b, &sk, now_ms());
        assert!(rep2.is_in_sync(), "{rep2:?}");
    }

    #[test]
    fn sync_newer_edit_wins_both_directions() {
        let (mut a, mut b, sk) = pair();
        let id1 = a.put(Item::login("one", "u", "v1", "")).unwrap();
        let id2 = a.put(Item::login("two", "u", "v1", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut x = b.get(&id1).unwrap();
        x.secrets.password = "from-b".into();
        b.put(x).unwrap();
        let mut y = a.get(&id2).unwrap();
        y.secrets.password = "from-a".into();
        a.put(y).unwrap();
        let rep = sync(&mut a, &mut b, &sk, last);
        assert_eq!((rep.pulled_updated, rep.pushed_updated), (1, 1));
        for v in [&a, &b] {
            assert_eq!(v.get(&id1).unwrap().secrets.password, "from-b");
            assert_eq!(v.get(&id2).unwrap().secrets.password, "from-a");
            assert_eq!(v.live().len(), 2);
        }
    }

    #[test]
    fn sync_propagates_trash_and_purge() {
        let (mut a, mut b, sk) = pair();
        let id1 = a.put(Item::note("t", "x")).unwrap();
        let id2 = a.put(Item::note("p", "x")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.trash(&id1).unwrap();
        b.purge(&id2).unwrap();
        sync(&mut a, &mut b, &sk, last);
        assert!(a.live().is_empty());
        assert_eq!(a.trashed().len(), 1);
        assert!(a.get(&id2).is_err());
        // A stale device that still holds the old record must not resurrect it.
    }

    #[test]
    fn purged_item_is_not_resurrected_by_stale_copy() {
        let (mut a, mut b, sk) = pair();
        let id = a.put(Item::note("t", "x")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let stale = b.save().unwrap(); // b's old copy (still has the item)
        std::thread::sleep(std::time::Duration::from_millis(5));
        a.purge(&id).unwrap();
        let rep = a.merge_from_bytes(&stale, 0, true).unwrap();
        assert!(a.get(&id).is_err(), "{rep:?}");
        assert_eq!(rep.pulled_updated, 0);
    }

    #[test]
    fn sync_conflict_keeps_both_versions() {
        let (mut a, mut b, sk) = pair();
        let id = a.put(Item::login("Site", "u", "base", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut x = a.get(&id).unwrap();
        x.secrets.password = "edit-a".into();
        a.put(x).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut y = b.get(&id).unwrap();
        y.secrets.password = "edit-b".into();
        b.put(y).unwrap();
        let rep = sync(&mut a, &mut b, &sk, last);
        assert_eq!(rep.conflicts, vec!["Site".to_string()]);
        for v in [&a, &b] {
            assert_eq!(v.live().len(), 2);
            assert_eq!(v.get(&id).unwrap().secrets.password, "edit-b"); // later edit wins
            let copy = v.live().into_iter().find(|m| m.name.contains("conflict copy")).unwrap().id.clone();
            assert_eq!(v.get(&copy).unwrap().secrets.password, "edit-a"); // loser preserved
        }
        // Idempotent: syncing again creates no further copies.
        let rep2 = sync(&mut a, &mut b, &sk, now_ms());
        assert!(rep2.is_in_sync(), "{rep2:?}");
        assert_eq!(a.live().len(), 2);
    }

    #[test]
    fn sync_conflict_copy_is_deterministic_across_devices() {
        let (mut a, mut b, sk) = pair();
        let id = a.put(Item::login("Site", "u", "base", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut x = a.get(&id).unwrap();
        x.secrets.password = "A".into();
        a.put(x).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut y = b.get(&id).unwrap();
        y.secrets.password = "B".into();
        b.put(y).unwrap();
        // Both devices independently merge the other's file (no write-back in between).
        let (ab, bb) = (a.save().unwrap(), b.save().unwrap());
        a.merge_from_bytes(&bb, last, true).unwrap();
        b.merge_from_bytes(&ab, last, true).unwrap();
        let ids = |v: &Vault| v.live().iter().map(|m| m.id.clone()).collect::<Vec<_>>();
        let (mut ia, mut ib) = (ids(&a), ids(&b));
        ia.sort();
        ib.sort();
        assert_eq!(ia, ib);
        assert_eq!(ia.len(), 2);
    }

    #[test]
    fn identical_concurrent_edits_do_not_conflict() {
        let (mut a, mut b, sk) = pair();
        let id = a.put(Item::login("Site", "u", "base", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        for v in [&mut a, &mut b] {
            let mut x = v.get(&id).unwrap();
            x.secrets.notes = "same".into();
            v.put(x).unwrap();
        }
        let rep = sync(&mut a, &mut b, &sk, last);
        assert!(rep.conflicts.is_empty());
        assert_eq!(a.live().len(), 1);
    }

    #[test]
    fn edit_vs_delete_conflict_preserves_edit() {
        let (mut a, mut b, sk) = pair();
        let id = a.put(Item::login("Site", "u", "base", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let last = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let mut x = a.get(&id).unwrap();
        x.secrets.password = "edited".into();
        a.put(x).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.purge(&id).unwrap(); // later: delete wins, but the edit must survive as a copy
        let rep = sync(&mut a, &mut b, &sk, last);
        assert_eq!(rep.conflicts.len(), 1);
        assert!(a.get(&id).is_err());
        let copy = a.live().into_iter().next().unwrap().id.clone();
        assert_eq!(a.get(&copy).unwrap().secrets.password, "edited");
    }

    #[test]
    fn preview_does_not_modify() {
        let (mut a, mut b, _sk) = pair();
        a.put(Item::note("only-a", "")).unwrap();
        b.put(Item::note("only-b", "")).unwrap();
        let bb = b.save().unwrap();
        let before = a.live().len();
        let rep = a.merge_from_bytes(&bb, 0, false).unwrap();
        assert_eq!((rep.pulled_new, rep.pushed_new), (1, 1));
        assert_eq!(a.live().len(), before);
    }

    #[test]
    fn merge_rejects_foreign_vault_and_wrong_key() {
        let (mut a, _b, _) = pair();
        let (mut other, _, _) = pair();
        let ob = other.save().unwrap();
        assert!(matches!(a.merge_from_bytes(&ob, 0, true), Err(Error::WrongVault)));
        assert!(a.merge_from_bytes(b"garbage", 0, true).is_err());
        // Same vault id but forged content cannot decrypt under the real vault key.
        let mut forged = a.save().unwrap();
        let n = forged.len();
        forged[n - 5] ^= 1;
        assert!(a.merge_from_bytes(&forged, 0, true).is_err());
    }

    #[test]
    fn sync_folders_and_deletions() {
        let (mut a, mut b, sk) = pair();
        let f = a.add_folder("Shared").unwrap();
        sync(&mut a, &mut b, &sk, 0);
        assert_eq!(b.folders().len(), 1);
        std::thread::sleep(std::time::Duration::from_millis(5));
        b.rename_folder(&f, "Renamed").unwrap();
        let nf = b.add_folder("OnlyB").unwrap();
        let rep = sync(&mut a, &mut b, &sk, 0);
        assert_eq!(rep.folders_pulled, 2);
        assert_eq!(a.folder_name(&f), Some("Renamed"));
        assert_eq!(a.folder_name(&nf), Some("OnlyB"));
        std::thread::sleep(std::time::Duration::from_millis(5));
        a.delete_folder(&f).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        assert!(b.folder_name(&f).is_none());
    }

    #[test]
    fn password_change_on_other_device_is_adopted_with_the_new_credentials() {
        let (mut a, mut b, sk) = pair();
        a.put(Item::note("n", "")).unwrap();
        sync(&mut a, &mut b, &sk, 0);
        let only_a = a.put(Item::note("made on A before it learned of the change", "")).unwrap();
        let sk2 = SecretKey::generate();
        let new = Credentials { username: "alice", password: "brand new", secret_key: &sk2 };
        b.change_credentials(&new, KdfParams::insecure_fast()).unwrap();
        let rb = b.save().unwrap();
        // A still holds the old vault key: it must not be able to read B's re-keyed file.
        assert!(matches!(a.merge_from_bytes(&rb, now_ms(), true), Err(Error::CredentialsChanged)));
        assert!(matches!(a.merge_from_bytes(&rb, now_ms(), false), Err(Error::CredentialsChanged)));
        // The OLD credentials cannot be used to adopt it, the new ones can.
        assert!(matches!(a.adopt_remote_credentials(&rb, &creds(&sk)), Err(Error::Auth)));
        a.adopt_remote_credentials(&rb, &new).unwrap();
        a.merge_from_bytes(&rb, now_ms(), true).unwrap();
        let merged = a.save().unwrap();
        // The merged file opens with the NEW credentials and not the old, and kept A's own edit.
        let reopened = Vault::open(&merged, &new, "d").unwrap();
        assert!(reopened.get(&only_a).is_ok());
        assert!(Vault::open(&merged, &creds(&sk), "d").is_err());
        assert!(a.verify_credentials(&new));
        // And the side that changed first syncs normally with the result.
        let rep2 = b.merge_from_bytes(&merged, now_ms(), true).unwrap();
        assert!(!rep2.remote_credentials_newer);
        assert!(b.get(&only_a).is_ok());
    }

    #[test]
    fn credential_change_rotates_the_vault_key() {
        // Attack: the old master password + Secret Key leaked, and the attacker has any old copy of
        // the dump (e.g. a cloud-drive revision). After the user changes credentials, the attacker
        // must not be able to read the NEW dumps with the vault key unwrapped from the old copy.
        let (mut v, sk) = new_vault();
        v.put(Item::login("Bank", "me", "old-secret", "https://bank.example")).unwrap();
        let old_dump = v.save().unwrap();
        let attacker = Vault::open(&old_dump, &creds(&sk), "attacker").unwrap();
        let sk2 = SecretKey::generate();
        let new = Credentials { username: "alice", password: "rotated passphrase", secret_key: &sk2 };
        v.change_credentials(&new, KdfParams::insecure_fast()).unwrap();
        v.put(Item::login("New bank", "me", "new-secret", "https://newbank.example")).unwrap();
        let new_dump = v.save().unwrap();
        let mut attacker = attacker;
        assert!(attacker.merge_from_bytes(&new_dump, 0, false).is_err(), "old vault key must not decrypt new dumps");
        assert!(Vault::open(&new_dump, &creds(&sk), "attacker").is_err());
        // An older-generation file can never be adopted over a newer one.
        let mut fresh = Vault::open(&new_dump, &new, "x").unwrap();
        assert!(fresh.adopt_remote_credentials(&old_dump, &creds(&sk)).is_err());
    }

    #[test]
    fn damaged_file_is_not_mistaken_for_a_credential_change() {
        let (mut a, _b, _) = pair();
        let mut bytes = a.save().unwrap();
        let n = bytes.len();
        bytes[n - 3] ^= 1; // same header (same wrapped key), broken payload
        assert!(matches!(a.merge_from_bytes(&bytes, 0, true), Err(Error::Corrupt)));
    }

    #[test]
    fn write_atomic_replaces_and_cleans_up() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.mgv");
        write_atomic(&p, b"one").unwrap();
        write_atomic(&p, b"two-longer").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"two-longer");
        let leftovers: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".tmp")).collect();
        assert!(leftovers.is_empty());
    }
}
