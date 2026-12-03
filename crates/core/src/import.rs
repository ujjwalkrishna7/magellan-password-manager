//! Importers and exporter.
//!
//! * Bitwarden unencrypted **JSON** (logins, secure notes, cards, identities, SSH keys, folders,
//!   custom fields, TOTP, per-URI match modes, original timestamps).
//! * Bitwarden **CSV**, plus Chrome / Edge / Brave / Firefox / LastPass-style CSVs through one
//!   tolerant, header-driven parser.
//! * Plaintext Bitwarden-format JSON export (for leaving Magellan or round-trip testing).
//!
//! Imported items carry the source *folder name* in `meta.folder`; `Vault::import_items` maps
//! those names onto real folders.

use crate::error::{Error, Result};
use crate::model::*;
use serde_json::{json, Value};
use zeroize::Zeroizing;

#[derive(Default, Debug)]
pub struct Parsed {
    pub source: &'static str,
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
}

/// Detect the format (JSON vs CSV) and parse.
pub fn parse(bytes: &[u8]) -> Result<Parsed> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Import("file is not valid UTF-8 text".into()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let t = text.trim_start();
    if t.starts_with('{') {
        parse_bitwarden_json(text.as_bytes())
    } else if t.is_empty() {
        Err(Error::Import("the file is empty".into()))
    } else {
        parse_csv(text.as_bytes())
    }
}

fn s(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn parse_date(v: &Value, key: &str) -> Option<u64> {
    let raw = v.get(key)?.as_str()?;
    let dt = time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()?;
    u64::try_from(dt.unix_timestamp_nanos() / 1_000_000).ok()
}

fn uri_mode(n: Option<u64>, warnings: &mut Vec<String>, name: &str) -> UriMatch {
    match n {
        None | Some(0) => UriMatch::Domain, // Bitwarden's default; preserved for fidelity
        Some(1) => UriMatch::Host,
        Some(2) => UriMatch::StartsWith,
        Some(3) => UriMatch::Exact,
        Some(5) => UriMatch::Never,
        Some(4) => {
            warnings.push(format!("'{name}': regular-expression URL match is not supported; using Host match"));
            UriMatch::Host
        }
        Some(_) => UriMatch::Host,
    }
}

/// Import a Bitwarden export that is protected with an export password.
pub fn parse_encrypted(bytes: &[u8], password: &str) -> Result<Parsed> {
    let plain = crate::bwexport::decrypt(bytes, password)?;
    parse_bitwarden_json(&plain)
}

fn parse_fido2(c: &Value) -> std::result::Result<Passkey, String> {
    use crate::passkey::{b64u, credential_id_from_bitwarden, unb64u, valid_private_key};
    let alg = s(c, "keyAlgorithm");
    let curve = s(c, "keyCurve");
    if !(alg.eq_ignore_ascii_case("ECDSA") && curve.eq_ignore_ascii_case("P-256")) {
        return Err(format!("unsupported key type {alg}/{curve}"));
    }
    let id = credential_id_from_bitwarden(&s(c, "credentialId")).ok_or("unreadable credential id")?;
    let key = unb64u(&s(c, "keyValue")).map_err(|_| "unreadable key")?;
    let key = b64u(&key);
    if !valid_private_key(&key) {
        return Err("the private key is not a valid P-256 key".into());
    }
    let rp_id = s(c, "rpId");
    if rp_id.is_empty() {
        return Err("no relying-party id".into());
    }
    let handle = unb64u(&s(c, "userHandle")).map(|h| b64u(&h)).unwrap_or_default();
    Ok(Passkey {
        credential_id: b64u(&id),
        rp_id,
        rp_name: s(c, "rpName"),
        user_handle: handle,
        user_name: s(c, "userName"),
        user_display_name: s(c, "userDisplayName"),
        private_key: key,
        counter: s(c, "counter").parse().unwrap_or(0),
        discoverable: !s(c, "discoverable").eq_ignore_ascii_case("false"),
        created_ms: parse_date(c, "creationDate").unwrap_or_else(now_ms),
    })
}

pub fn parse_bitwarden_json(bytes: &[u8]) -> Result<Parsed> {
    let root: Value = serde_json::from_slice(bytes).map_err(|e| Error::Import(format!("not valid JSON: {e}")))?;
    if root.get("encrypted").and_then(|v| v.as_bool()) == Some(true) {
        return Err(Error::Import(
            "this is an ENCRYPTED Bitwarden export: use the password-protected import path (or export unencrypted .json)".into(),
        ));
    }
    let items = root.get("items").and_then(|v| v.as_array()).ok_or_else(|| Error::Import("no 'items' array - is this a Bitwarden JSON export?".into()))?;
    let mut folder_names = std::collections::HashMap::new();
    if let Some(fs) = root.get("folders").and_then(|v| v.as_array()) {
        for f in fs {
            folder_names.insert(s(f, "id"), s(f, "name"));
        }
    }
    let mut out = Parsed { source: "Bitwarden JSON", ..Default::default() };
    for raw in items {
        let kind_n = raw.get("type").and_then(|v| v.as_u64()).unwrap_or(1);
        let name = s(raw, "name");
        let mut it = match kind_n {
            1 => Item::new(ItemKind::Login, name.clone()),
            2 => Item::new(ItemKind::Note, name.clone()),
            3 => Item::new(ItemKind::Card, name.clone()),
            4 => Item::new(ItemKind::Identity, name.clone()),
            5 => Item::new(ItemKind::Note, name.clone()),
            other => {
                out.warnings.push(format!("'{name}': unknown item type {other}, imported as a secure note"));
                Item::new(ItemKind::Note, name.clone())
            }
        };
        it.secrets.notes = s(raw, "notes");
        it.meta.favorite = raw.get("favorite").and_then(|v| v.as_bool()).unwrap_or(false);
        it.meta.reprompt = raw.get("reprompt").and_then(|v| v.as_u64()).unwrap_or(0) == 1;
        it.meta.folder = raw.get("folderId").and_then(|v| v.as_str()).and_then(|id| folder_names.get(id)).cloned().filter(|n| !n.is_empty());
        if let Some(c) = parse_date(raw, "creationDate") {
            it.meta.created_ms = c;
            it.meta.updated_ms = c;
        }
        if let Some(r) = parse_date(raw, "revisionDate") {
            it.meta.updated_ms = r.max(it.meta.created_ms);
        }
        if let Some(fields) = raw.get("fields").and_then(|v| v.as_array()) {
            for f in fields {
                let kind = match f.get("type").and_then(|v| v.as_u64()).unwrap_or(0) {
                    1 => FieldKind::Hidden,
                    2 => FieldKind::Boolean,
                    _ => FieldKind::Text,
                };
                it.secrets.fields.push(CustomField { name: s(f, "name"), value: s(f, "value"), kind });
            }
        }
        match kind_n {
            1 => {
                if let Some(l) = raw.get("login") {
                    it.meta.username = s(l, "username");
                    it.secrets.password = s(l, "password");
                    it.secrets.totp = s(l, "totp");
                    if let Some(c) = parse_date(l, "passwordRevisionDate") {
                        it.meta.password_changed_ms = c;
                    } else {
                        it.meta.password_changed_ms = it.meta.updated_ms;
                    }
                    if let Some(creds) = l.get("fido2Credentials").and_then(|v| v.as_array()) {
                        for c in creds {
                            match parse_fido2(c) {
                                Ok(pk) => it.secrets.passkeys.push(pk),
                                Err(why) => out.warnings.push(format!("'{name}': passkey skipped ({why})")),
                            }
                        }
                    }
                    if let Some(uris) = l.get("uris").and_then(|v| v.as_array()) {
                        for u in uris {
                            let uri = s(u, "uri");
                            if uri.trim().is_empty() {
                                continue;
                            }
                            let mode = uri_mode(u.get("match").and_then(|v| v.as_u64()), &mut out.warnings, &name);
                            it.meta.uris.push(LoginUri { uri, mode });
                        }
                    }
                }
            }
            3 => {
                if let Some(c) = raw.get("card") {
                    it.secrets.card = Some(Card {
                        holder: s(c, "cardholderName"),
                        brand: s(c, "brand"),
                        number: s(c, "number"),
                        exp_month: s(c, "expMonth"),
                        exp_year: s(c, "expYear"),
                        code: s(c, "code"),
                    });
                }
            }
            4 => {
                if let Some(i) = raw.get("identity") {
                    it.secrets.identity = Some(Identity {
                        title: s(i, "title"),
                        first_name: s(i, "firstName"),
                        middle_name: s(i, "middleName"),
                        last_name: s(i, "lastName"),
                        address1: s(i, "address1"),
                        address2: s(i, "address2"),
                        address3: s(i, "address3"),
                        city: s(i, "city"),
                        state: s(i, "state"),
                        postal_code: s(i, "postalCode"),
                        country: s(i, "country"),
                        company: s(i, "company"),
                        email: s(i, "email"),
                        phone: s(i, "phone"),
                        ssn: s(i, "ssn"),
                        username: s(i, "username"),
                        passport_number: s(i, "passportNumber"),
                        license_number: s(i, "licenseNumber"),
                    });
                }
            }
            5 => {
                if let Some(k) = raw.get("sshKey") {
                    it.secrets.fields.push(CustomField { name: "private key".into(), value: s(k, "privateKey"), kind: FieldKind::Hidden });
                    it.secrets.fields.push(CustomField { name: "public key".into(), value: s(k, "publicKey"), kind: FieldKind::Text });
                    it.secrets.fields.push(CustomField { name: "fingerprint".into(), value: s(k, "keyFingerprint"), kind: FieldKind::Text });
                }
            }
            _ => {}
        }
        out.items.push(it);
    }
    Ok(out)
}

fn col(headers: &[String], names: &[&str]) -> Option<usize> {
    headers.iter().position(|h| names.iter().any(|n| h == n))
}

pub fn parse_csv(bytes: &[u8]) -> Result<Parsed> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).trim(csv::Trim::None).from_reader(bytes);
    let headers: Vec<String> = rdr.headers().map_err(|e| Error::Import(format!("bad CSV header: {e}")))?.iter().map(|h| h.trim().trim_start_matches('\u{feff}').to_lowercase()).collect();
    let c_name = col(&headers, &["name", "title"]);
    let c_url = col(&headers, &["login_uri", "url", "website", "uri", "web site"]);
    let c_user = col(&headers, &["login_username", "username", "user", "login", "user name"]);
    let c_pass = col(&headers, &["login_password", "password"]);
    let c_note = col(&headers, &["notes", "note", "extra", "comments"]);
    let c_totp = col(&headers, &["login_totp", "totp", "otp"]);
    let c_folder = col(&headers, &["folder", "grouping", "group"]);
    let c_fav = col(&headers, &["favorite", "fav"]);
    let c_type = col(&headers, &["type"]);
    let c_fields = col(&headers, &["fields"]);
    if c_pass.is_none() && c_note.is_none() {
        return Err(Error::Import("CSV has no password or notes column - unrecognised format".into()));
    }
    if c_url.is_none() && c_user.is_none() && c_name.is_none() {
        return Err(Error::Import("CSV has no name/url/username column - unrecognised format".into()));
    }
    let source = if headers.iter().any(|h| h == "login_uri") { "Bitwarden CSV" } else if headers.iter().any(|h| h == "httprealm") { "Firefox CSV" } else { "CSV (browser / generic)" };
    let mut out = Parsed { source, ..Default::default() };
    for (n, rec) in rdr.records().enumerate() {
        let rec = rec.map_err(|e| Error::Import(format!("CSV row {}: {e}", n + 2)))?;
        let g = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        let mut name = g(c_name);
        let urls = g(c_url);
        let username = g(c_user);
        let password = g(c_pass);
        let notes = g(c_note);
        if name.trim().is_empty() && urls.trim().is_empty() && username.trim().is_empty() && password.is_empty() && notes.is_empty() {
            continue; // blank row
        }
        if name.trim().is_empty() {
            name = if urls.trim().is_empty() { "(untitled)".into() } else { crate::uri::display_host(urls.lines().next().unwrap_or("")) };
        }
        let is_note = c_type.map(|c| g(Some(c)).eq_ignore_ascii_case("note")).unwrap_or(false);
        let mut it = Item::new(if is_note { ItemKind::Note } else { ItemKind::Login }, name);
        it.secrets.notes = notes;
        if !is_note {
            it.meta.username = username;
            it.secrets.password = password;
            it.secrets.totp = g(c_totp);
            for u in urls.lines().map(str::trim).filter(|u| !u.is_empty()) {
                it.meta.uris.push(LoginUri { uri: u.to_string(), mode: UriMatch::Domain });
            }
        }
        it.meta.folder = Some(g(c_folder)).filter(|f| !f.trim().is_empty());
        let fav = g(c_fav);
        it.meta.favorite = fav == "1" || fav.eq_ignore_ascii_case("true");
        for line in g(c_fields).lines().filter(|l| !l.trim().is_empty()) {
            let (k, v) = line.split_once(": ").unwrap_or((line, ""));
            it.secrets.fields.push(CustomField { name: k.trim().to_string(), value: v.to_string(), kind: FieldKind::Text });
        }
        out.items.push(it);
    }
    Ok(out)
}

/// Plaintext export in Bitwarden's JSON schema. **Contains every secret in the clear**:
/// the caller must warn the user.
pub fn export_bitwarden_json(items: &[Item], folders: &[Folder]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out_items = vec![];
    for it in items.iter().filter(|i| !i.meta.purged && i.meta.deleted_ms.is_none()) {
        let fields: Vec<Value> = it
            .secrets
            .fields
            .iter()
            .map(|f| json!({"name": f.name, "value": f.value, "type": match f.kind { FieldKind::Text => 0, FieldKind::Hidden => 1, FieldKind::Boolean => 2 }}))
            .collect();
        let mut v = json!({
            "id": it.meta.id,
            "organizationId": null,
            "folderId": it.meta.folder,
            "type": match it.meta.kind { ItemKind::Login => 1, ItemKind::Note => 2, ItemKind::Card => 3, ItemKind::Identity => 4 },
            "reprompt": if it.meta.reprompt { 1 } else { 0 },
            "name": it.meta.name,
            "notes": if it.secrets.notes.is_empty() { Value::Null } else { Value::String(it.secrets.notes.clone()) },
            "favorite": it.meta.favorite,
            "fields": fields,
            "collectionIds": null,
            "creationDate": rfc3339(it.meta.created_ms),
            "revisionDate": rfc3339(it.meta.updated_ms),
        });
        match it.meta.kind {
            ItemKind::Login => {
                let uris: Vec<Value> = it
                    .meta
                    .uris
                    .iter()
                    .map(|u| json!({"match": match u.mode { UriMatch::Domain => Value::Null, UriMatch::Host => json!(1), UriMatch::StartsWith => json!(2), UriMatch::Exact => json!(3), UriMatch::Never => json!(5) }, "uri": u.uri}))
                    .collect();
                v["login"] = json!({"uris": uris, "username": it.meta.username, "password": it.secrets.password, "totp": if it.secrets.totp.is_empty() { Value::Null } else { Value::String(it.secrets.totp.clone()) }});
                if !it.secrets.passkeys.is_empty() {
                    use crate::passkey::{credential_id_to_bitwarden, unb64u};
                    let creds: Vec<Value> = it
                        .secrets
                        .passkeys
                        .iter()
                        .map(|p| {
                            json!({
                                "credentialId": credential_id_to_bitwarden(&unb64u(&p.credential_id).unwrap_or_default()),
                                "keyType": "public-key", "keyAlgorithm": "ECDSA", "keyCurve": "P-256",
                                "keyValue": p.private_key, "rpId": p.rp_id, "rpName": p.rp_name,
                                "userHandle": p.user_handle, "userName": p.user_name, "userDisplayName": p.user_display_name,
                                "counter": p.counter.to_string(), "discoverable": p.discoverable.to_string(),
                                "creationDate": rfc3339(p.created_ms),
                            })
                        })
                        .collect();
                    v["login"]["fido2Credentials"] = Value::Array(creds);
                }
            }
            ItemKind::Note => v["secureNote"] = json!({"type": 0}),
            ItemKind::Card => {
                let c = it.secrets.card.clone().unwrap_or_default();
                v["card"] = json!({"cardholderName": c.holder, "brand": c.brand, "number": c.number, "expMonth": c.exp_month, "expYear": c.exp_year, "code": c.code});
            }
            ItemKind::Identity => {
                let i = it.secrets.identity.clone().unwrap_or_default();
                v["identity"] = json!({"title": i.title, "firstName": i.first_name, "middleName": i.middle_name, "lastName": i.last_name, "address1": i.address1, "address2": i.address2, "address3": i.address3,
                    "city": i.city, "state": i.state, "postalCode": i.postal_code, "country": i.country, "company": i.company, "email": i.email, "phone": i.phone, "ssn": i.ssn,
                    "username": i.username, "passportNumber": i.passport_number, "licenseNumber": i.license_number});
            }
        }
        out_items.push(v);
    }
    let fs: Vec<Value> = folders.iter().filter(|f| !f.deleted).map(|f| json!({"id": f.id, "name": f.name})).collect();
    let root = json!({"encrypted": false, "folders": fs, "items": out_items});
    let mut w = crate::crypto::ZeroVec::with_capacity(4096);
    serde_json::to_writer_pretty(&mut w, &root)?;
    Ok(w.into_inner())
}

fn rfc3339(ms: u64) -> String {
    time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .ok()
        .and_then(|d| d.format(&time::format_description::well_known::Rfc3339).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const BW_JSON: &str = r#"{
      "encrypted": false,
      "folders": [{"id":"f1","name":"Work"},{"id":"f2","name":"Personal"}],
      "items": [
        {"id":"1","organizationId":null,"folderId":"f1","type":1,"reprompt":1,"name":"GitHub","notes":"my note","favorite":true,
         "fields":[{"name":"pin","value":"1234","type":1},{"name":"flag","value":"true","type":2},{"name":"plain","value":"x","type":0}],
         "login":{"uris":[{"match":null,"uri":"https://github.com/login"},{"match":1,"uri":"https://gist.github.com"},{"match":5,"uri":"https://never.example"},{"match":4,"uri":"^re.*"}],
                  "username":"octocat","password":"hunter2","totp":"otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"},
         "collectionIds":null,"creationDate":"2020-01-02T03:04:05.000Z","revisionDate":"2021-06-07T08:09:10.000Z"},
        {"id":"2","folderId":null,"type":2,"name":"WiFi","notes":"ssid: home\npass: secret","favorite":false,"secureNote":{"type":0}},
        {"id":"3","folderId":"f2","type":3,"name":"Visa","card":{"cardholderName":"A B","brand":"Visa","number":"4111111111111111","expMonth":"12","expYear":"2030","code":"123"}},
        {"id":"4","folderId":null,"type":4,"name":"Me","identity":{"firstName":"Ann","lastName":"Lee","email":"a@b.c","ssn":"123-45-6789","address1":"1 Main"}},
        {"id":"5","type":5,"name":"deploy key","sshKey":{"privateKey":"-----BEGIN-----","publicKey":"ssh-ed25519 AAA","keyFingerprint":"SHA256:xyz"}},
        {"id":"6","type":99,"name":"mystery"}
      ]}"#;

    #[test]
    fn bitwarden_json_full_mapping() {
        let p = parse_bitwarden_json(BW_JSON.as_bytes()).unwrap();
        assert_eq!(p.items.len(), 6);
        let gh = &p.items[0];
        assert_eq!(gh.meta.name, "GitHub");
        assert_eq!(gh.meta.username, "octocat");
        assert_eq!(gh.secrets.password, "hunter2");
        assert!(gh.secrets.totp.starts_with("otpauth://totp/GitHub"));
        assert_eq!(gh.meta.folder.as_deref(), Some("Work"));
        assert!(gh.meta.favorite && gh.meta.reprompt);
        assert_eq!(gh.secrets.notes, "my note");
        assert_eq!(gh.meta.uris.len(), 4);
        assert_eq!(gh.meta.uris[0].mode, UriMatch::Domain);
        assert_eq!(gh.meta.uris[1].mode, UriMatch::Host);
        assert_eq!(gh.meta.uris[2].mode, UriMatch::Never);
        assert_eq!(gh.meta.uris[3].mode, UriMatch::Host);
        assert_eq!(gh.secrets.fields.len(), 3);
        assert_eq!(gh.secrets.fields[0].kind, FieldKind::Hidden);
        assert_eq!(gh.secrets.fields[1].kind, FieldKind::Boolean);
        assert_eq!(gh.meta.created_ms, 1_577_934_245_000);
        assert_eq!(gh.meta.updated_ms, 1_623_053_350_000);
        assert_eq!(p.warnings.len(), 2); // regex match + unknown type
        let note = &p.items[1];
        assert_eq!(note.meta.kind, ItemKind::Note);
        assert_eq!(note.secrets.notes, "ssid: home\npass: secret");
        assert!(note.meta.folder.is_none());
        let card = p.items[2].secrets.card.as_ref().unwrap();
        assert_eq!((card.number.as_str(), card.code.as_str(), card.holder.as_str()), ("4111111111111111", "123", "A B"));
        assert_eq!(p.items[2].meta.folder.as_deref(), Some("Personal"));
        let id = p.items[3].secrets.identity.as_ref().unwrap();
        assert_eq!((id.first_name.as_str(), id.ssn.as_str(), id.address1.as_str()), ("Ann", "123-45-6789", "1 Main"));
        assert_eq!(p.items[4].secrets.fields.len(), 3);
        assert_eq!(p.items[5].meta.kind, ItemKind::Note);
    }

    #[test]
    fn bitwarden_json_rejections() {
        assert!(parse_bitwarden_json(b"{not json").is_err());
        assert!(parse_bitwarden_json(br#"{"folders":[]}"#).is_err());
        let e = parse_bitwarden_json(br#"{"encrypted":true,"data":"x"}"#).unwrap_err();
        assert!(e.to_string().contains("ENCRYPTED"));
        assert_eq!(parse_bitwarden_json(br#"{"items":[]}"#).unwrap().items.len(), 0);
    }

    #[test]
    fn passkeys_roundtrip_through_bitwarden_json() {
        let mut it = Item::login("Example", "alice", "", "https://example.com");
        it.secrets.passkeys.push(crate::passkey::generate("example.com", "Example", b"h", "alice", "Alice").unwrap());
        let long = {
            let mut p = crate::passkey::generate("other.example", "Other", b"h2", "bob", "").unwrap();
            p.credential_id = crate::passkey::b64u(&[7u8; 40]);
            p
        };
        it.secrets.passkeys.push(long);
        let json = export_bitwarden_json(&[it.clone()], &[]).unwrap();
        let text = String::from_utf8(json.to_vec()).unwrap();
        assert!(text.contains("fido2Credentials") && text.contains("\"keyCurve\": \"P-256\""));
        let p = parse_bitwarden_json(&json).unwrap();
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
        let got = &p.items[0].secrets.passkeys;
        assert_eq!(got.len(), 2);
        for (a, b) in got.iter().zip(it.secrets.passkeys.iter()) {
            assert_eq!(a.credential_id, b.credential_id);
            assert_eq!(a.private_key, b.private_key);
            assert_eq!((&a.rp_id, &a.user_handle, &a.user_name), (&b.rp_id, &b.user_handle, &b.user_name));
        }
        // the imported key still signs
        crate::passkey::assert(&got[0], "https://example.com", b"x").unwrap();
    }

    #[test]
    fn bad_passkeys_are_skipped_with_a_warning() {
        let j = r#"{"items":[{"type":1,"name":"S","login":{"username":"u","fido2Credentials":[
          {"credentialId":"00010203-0405-0607-0809-0a0b0c0d0e0f","keyAlgorithm":"RSA","keyCurve":"x","keyValue":"AAAA","rpId":"a.com"},
          {"credentialId":"00010203-0405-0607-0809-0a0b0c0d0e0f","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"AAAA","rpId":"a.com"},
          {"credentialId":"zzz","keyAlgorithm":"ECDSA","keyCurve":"P-256","keyValue":"AAAA","rpId":"a.com"}]}}]}"#;
        let p = parse_bitwarden_json(j.as_bytes()).unwrap();
        assert_eq!(p.items[0].secrets.passkeys.len(), 0);
        assert_eq!(p.warnings.len(), 3);
        assert!(p.warnings.iter().all(|w| w.contains("passkey skipped")));
    }

    #[test]
    fn password_protected_export_imports_items() {
        let plain = r#"{"encrypted":false,"folders":[],"items":[{"type":1,"name":"Site","login":{"username":"u","password":"p","uris":[{"uri":"https://a.example","match":null}]}}]}"#;
        let f = crate::bwexport::tests::make_export(plain, "export pw", 0, 1000);
        let p = parse_encrypted(&f, "export pw").unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].meta.name, "Site");
        assert!(parse_encrypted(&f, "nope").is_err());
        // the plain parser must not mistake it for an unencrypted file
        assert!(parse_bitwarden_json(&f).is_err());
    }

    #[test]
    fn bitwarden_json_tolerates_nulls_and_missing_sections() {
        let p = parse_bitwarden_json(br#"{"items":[{"type":1,"name":null,"login":null,"fields":null,"notes":null},{"type":1,"name":"x","login":{"uris":[{"uri":null},{"uri":"  "}],"username":null,"password":null}}]}"#).unwrap();
        assert_eq!(p.items.len(), 2);
        assert!(p.items[1].meta.uris.is_empty());
    }

    #[test]
    fn bitwarden_csv() {
        let csv = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
Work,1,login,GitHub,\"line1\nline2\",\"pin: 1234\nteam: x\",0,\"https://github.com\nhttps://gist.github.com\",octocat,hunter2,JBSWY3DPEHPK3PXP\n\
,,note,WiFi,secret note,,0,,,,\n";
        let p = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(p.source, "Bitwarden CSV");
        assert_eq!(p.items.len(), 2);
        let g = &p.items[0];
        assert_eq!(g.meta.folder.as_deref(), Some("Work"));
        assert!(g.meta.favorite);
        assert_eq!(g.meta.uris.len(), 2);
        assert_eq!(g.secrets.notes, "line1\nline2");
        assert_eq!(g.secrets.fields.len(), 2);
        assert_eq!(g.secrets.fields[0].name, "pin");
        assert_eq!(g.secrets.fields[0].value, "1234");
        assert_eq!(g.secrets.totp, "JBSWY3DPEHPK3PXP");
        assert_eq!(p.items[1].meta.kind, ItemKind::Note);
        assert_eq!(p.items[1].secrets.notes, "secret note");
        assert!(p.items[1].secrets.password.is_empty());
    }

    #[test]
    fn chrome_csv() {
        let csv = "name,url,username,password,note\nexample.com,https://example.com/login,me@x.com,\"p,w\"\"d\",\n,https://nameless.org,u2,pw2,\n";
        let p = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(p.items.len(), 2);
        assert_eq!(p.items[0].secrets.password, "p,w\"d");
        assert_eq!(p.items[1].meta.name, "nameless.org"); // derived from host
    }

    #[test]
    fn firefox_csv() {
        let csv = "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://a.com,u,p,,https://a.com,{x},1,2,3\n";
        let p = parse_csv(csv.as_bytes()).unwrap();
        assert_eq!(p.source, "Firefox CSV");
        assert_eq!(p.items[0].meta.name, "a.com");
    }

    #[test]
    fn lastpass_style_csv() {
        let csv = "url,username,password,totp,extra,name,grouping,fav\nhttps://x.com,u,p,JBSWY3DPEHPK3PXP,my extra,X,Shopping,1\n";
        let p = parse_csv(csv.as_bytes()).unwrap();
        let i = &p.items[0];
        assert_eq!((i.meta.name.as_str(), i.meta.folder.as_deref(), i.meta.favorite), ("X", Some("Shopping"), true));
        assert_eq!(i.secrets.notes, "my extra");
    }

    #[test]
    fn csv_rejections_and_blank_rows() {
        assert!(parse_csv(b"a,b,c\n1,2,3\n").is_err());
        assert!(parse_csv(b"").is_err());
        let p = parse_csv(b"name,url,username,password\n,,,\nx,https://x.com,u,p\n").unwrap();
        assert_eq!(p.items.len(), 1);
    }

    #[test]
    fn autodetect_and_bom() {
        assert_eq!(parse(BW_JSON.as_bytes()).unwrap().source, "Bitwarden JSON");
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(b"name,url,username,password\nx,https://x.com,u,p\n");
        assert_eq!(parse(&with_bom).unwrap().items.len(), 1);
        assert!(parse(b"   \n").is_err());
        assert!(parse(&[0xff, 0xfe, 0x00]).is_err());
    }

    #[test]
    fn export_then_import_roundtrip() {
        let p = parse_bitwarden_json(BW_JSON.as_bytes()).unwrap();
        let folders = vec![Folder { id: "Work".into(), name: "Work".into(), updated_ms: 0, deleted: false }, Folder { id: "Personal".into(), name: "Personal".into(), updated_ms: 0, deleted: false }];
        // Items carry folder *names* from the importer; the exporter expects folder ids, so use names as ids here.
        let json = export_bitwarden_json(&p.items, &folders).unwrap();
        let again = parse_bitwarden_json(&json).unwrap();
        assert_eq!(again.items.len(), p.items.len());
        for (a, b) in p.items.iter().zip(again.items.iter()) {
            assert_eq!(a.meta.name, b.meta.name);
            assert_eq!(a.meta.kind, b.meta.kind);
            assert_eq!(a.meta.username, b.meta.username);
            assert_eq!(a.meta.folder, b.meta.folder);
            assert_eq!(a.meta.favorite, b.meta.favorite);
            assert_eq!(a.meta.uris, b.meta.uris);
            assert_eq!(a.secrets.password, b.secrets.password);
            assert_eq!(a.secrets.totp, b.secrets.totp);
            assert_eq!(a.secrets.notes, b.secrets.notes);
            assert_eq!(a.secrets.card, b.secrets.card);
            assert_eq!(a.secrets.identity, b.secrets.identity);
            assert_eq!(a.secrets.fields, b.secrets.fields);
        }
    }

    #[test]
    fn export_excludes_trash_and_purged() {
        let mut live = Item::login("live", "u", "p", "");
        let mut trashed = Item::login("trashed", "u", "p", "");
        trashed.meta.deleted_ms = Some(1);
        let mut purged = Item::login("", "", "", "");
        purged.meta.purged = true;
        live.meta.id = "a".into();
        let json = export_bitwarden_json(&[live, trashed, purged], &[]).unwrap();
        assert_eq!(parse_bitwarden_json(&json).unwrap().items.len(), 1);
    }

    #[test]
    fn rfc3339_roundtrip() {
        let ms = 1_700_000_123_456;
        let s = rfc3339(ms);
        let v = json!({ "d": s });
        assert_eq!(parse_date(&v, "d"), Some(ms));
        assert_eq!(parse_date(&json!({"d":"garbage"}), "d"), None);
        assert_eq!(parse_date(&json!({}), "d"), None);
    }
}
