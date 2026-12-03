//! Passkey requests from the browser: validation, user-approval queue, and completion.
//!
//! A browser request never signs anything by itself. It is validated, turned into an [`Ask`] and
//! parked in the [`Broker`]. The app shows the ask to the user; only an explicit approval in the
//! Magellan window calls [`approve_create`] / [`approve_get`], which do the cryptography and park
//! the answer for the extension to pick up by polling its ticket.

use crate::error::{Error, Result};
use crate::ipc::proto_msg::{Request, Response};
use crate::passkey::{self, b64u, unb64u};
use crate::vault::{PasskeyCandidate, Vault};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long an unanswered prompt stays alive.
pub const ASK_TTL: Duration = Duration::from_secs(120);
const MAX_OPEN_ASKS: usize = 4;

#[derive(Debug, Clone)]
pub struct CreateAsk {
    pub origin: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub user_display_name: String,
    pub challenge: Vec<u8>,
    /// An existing login this passkey would be added to: `(item id, item name)`.
    pub target: Option<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct GetAsk {
    pub origin: String,
    pub rp_id: String,
    pub challenge: Vec<u8>,
    pub candidates: Vec<PasskeyCandidate>,
}

#[derive(Debug, Clone)]
pub enum Ask {
    Create(CreateAsk),
    Get(GetAsk),
}

enum State {
    Waiting(Ask),
    Done(Response),
}

struct Job {
    ticket: String,
    started: Instant,
    state: State,
}

#[derive(Default)]
pub struct Broker {
    jobs: Mutex<Vec<Job>>,
}

impl Broker {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Job>> {
        let mut g = self.jobs.lock().unwrap_or_else(|p| p.into_inner());
        g.retain(|j| j.started.elapsed() < ASK_TTL);
        g
    }

    pub fn submit(&self, ask: Ask) -> Result<String> {
        let mut g = self.lock();
        if g.iter().filter(|j| matches!(j.state, State::Waiting(_))).count() >= MAX_OPEN_ASKS {
            return Err(Error::Invalid("too many passkey requests are waiting".into()));
        }
        let ticket = data_encoding::HEXLOWER.encode(&crate::crypto::random::<16>());
        g.push(Job { ticket: ticket.clone(), started: Instant::now(), state: State::Waiting(ask) });
        Ok(ticket)
    }

    /// Prompts the user has not answered yet, oldest first.
    pub fn awaiting(&self) -> Vec<(String, Ask)> {
        self.lock().iter().filter_map(|j| if let State::Waiting(a) = &j.state { Some((j.ticket.clone(), a.clone())) } else { None }).collect()
    }

    pub fn ask(&self, ticket: &str) -> Option<Ask> {
        self.lock().iter().find(|j| j.ticket == ticket).and_then(|j| if let State::Waiting(a) = &j.state { Some(a.clone()) } else { None })
    }

    /// The extension's poll. A finished answer is handed out exactly once.
    pub fn poll(&self, ticket: &str) -> Response {
        let mut g = self.lock();
        let Some(pos) = g.iter().position(|j| j.ticket == ticket) else {
            // Expired or already collected: treat as "the user did not allow it".
            return Response::PasskeyDeclined { fallback: false };
        };
        match &g[pos].state {
            State::Waiting(_) => Response::PasskeyWaiting,
            State::Done(_) => match g.remove(pos).state {
                State::Done(r) => r,
                State::Waiting(_) => unreachable!(),
            },
        }
    }

    pub fn cancel(&self, ticket: &str) {
        self.lock().retain(|j| j.ticket != ticket);
    }

    pub fn finish(&self, ticket: &str, resp: Response) {
        let mut g = self.lock();
        if let Some(j) = g.iter_mut().find(|j| j.ticket == ticket) {
            j.state = State::Done(resp);
        }
    }

    pub fn decline(&self, ticket: &str, fallback: bool) {
        self.finish(ticket, Response::PasskeyDeclined { fallback });
    }

    /// Used when the vault locks: everything waiting is declined and the browser may fall back.
    pub fn decline_all(&self, fallback: bool) {
        let mut g = self.lock();
        for j in g.iter_mut() {
            if matches!(j.state, State::Waiting(_)) {
                j.state = State::Done(Response::PasskeyDeclined { fallback });
            }
        }
    }
}

const MAX_B64: usize = 4096;

fn bytes(field: &str, v: &str, min: usize, max: usize) -> Result<Vec<u8>> {
    if v.len() > MAX_B64 {
        return Err(Error::Invalid(format!("{field} is too long")));
    }
    let b = unb64u(v)?;
    if b.len() < min || b.len() > max {
        return Err(Error::Invalid(format!("{field} has an invalid length")));
    }
    Ok(b)
}

fn text(field: &str, v: &str, max: usize) -> Result<String> {
    if v.chars().count() > max {
        return Err(Error::Invalid(format!("{field} is too long")));
    }
    // Names are shown to the user: strip control characters so a site cannot forge extra lines.
    Ok(v.chars().filter(|c| !c.is_control()).collect())
}

fn bad(e: Error) -> Response {
    Response::err("bad_request", &e.to_string())
}

/// Handle a passkey request, or return `None` if `req` is not one.
pub fn handle(vault: Option<&Vault>, broker: &Broker, req: &Request) -> Option<Response> {
    Some(match req {
        Request::PasskeyPoll { ticket } => broker.poll(ticket),
        Request::PasskeyCancel { ticket } => {
            broker.cancel(ticket);
            Response::Queued
        }
        Request::PasskeyCreate { url, rp_id, rp_name, user_id, user_name, user_display_name, challenge, algs, exclude } => {
            let Some(v) = vault else { return Some(Response::err("locked", "Magellan is locked. Unlock it to use passkeys.")) };
            match begin_create(v, broker, url, rp_id.as_deref(), rp_name, user_id, user_name, user_display_name, challenge, algs, exclude) {
                Ok(r) => r,
                Err(e) => bad(e),
            }
        }
        Request::PasskeyGet { url, rp_id, challenge, allow } => {
            let Some(v) = vault else { return Some(Response::err("locked", "Magellan is locked. Unlock it to use passkeys.")) };
            match begin_get(v, broker, url, rp_id.as_deref(), challenge, allow) {
                Ok(r) => r,
                Err(e) => bad(e),
            }
        }
        _ => return None,
    })
}

#[allow(clippy::too_many_arguments)]
fn begin_create(
    v: &Vault,
    broker: &Broker,
    url: &str,
    rp_id: Option<&str>,
    rp_name: &str,
    user_id: &str,
    user_name: &str,
    display: &str,
    challenge: &str,
    algs: &[i32],
    exclude: &[String],
) -> Result<Response> {
    let (origin, rp) = passkey::resolve_rp(url, rp_id)?;
    let user_handle = bytes("user id", user_id, 1, 64)?;
    let challenge = bytes("challenge", challenge, 1, 1024)?;
    if exclude.len() > 64 {
        return Err(Error::Invalid("too many excluded credentials".into()));
    }
    // We only make ES256 credentials; if the site accepts a list without it, let the browser handle it.
    if !algs.is_empty() && !algs.contains(&passkey::ALG_ES256) {
        return Ok(Response::PasskeyDeclined { fallback: true });
    }
    let exclude: Vec<Vec<u8>> = exclude.iter().map(|e| bytes("excluded credential", e, 1, 1023)).collect::<Result<_>>()?;
    if !exclude.is_empty() && !v.passkey_candidates(&rp, &exclude).is_empty() {
        return Ok(Response::err("excluded", "A passkey for this account already exists."));
    }
    let user_name = text("user name", user_name, 256)?;
    let ask = CreateAsk {
        target: v.passkey_target(&rp, &user_name),
        origin,
        rp_id: rp,
        rp_name: text("site name", rp_name, 256)?,
        user_handle,
        user_display_name: text("display name", display, 256)?,
        user_name,
        challenge,
    };
    Ok(Response::PasskeyPending { ticket: broker.submit(Ask::Create(ask))? })
}

fn begin_get(v: &Vault, broker: &Broker, url: &str, rp_id: Option<&str>, challenge: &str, allow: &[String]) -> Result<Response> {
    let (origin, rp) = passkey::resolve_rp(url, rp_id)?;
    let challenge = bytes("challenge", challenge, 1, 1024)?;
    if allow.len() > 64 {
        return Err(Error::Invalid("too many allowed credentials".into()));
    }
    let allow: Vec<Vec<u8>> = allow.iter().map(|e| bytes("allowed credential", e, 1, 1023)).collect::<Result<_>>()?;
    let candidates = v.passkey_candidates(&rp, &allow);
    if candidates.is_empty() {
        // Nothing of ours matches: no prompt, let the browser offer its own options.
        return Ok(Response::PasskeyDeclined { fallback: true });
    }
    Ok(Response::PasskeyPending { ticket: broker.submit(Ask::Get(GetAsk { origin, rp_id: rp, challenge, candidates }))? })
}

/// The user approved a registration prompt. Creates and stores the credential and parks the answer.
/// The caller must persist the vault afterwards.
pub fn approve_create(broker: &Broker, v: &mut Vault, ticket: &str) -> Result<()> {
    let Some(Ask::Create(ask)) = broker.ask(ticket) else { return Err(Error::NotFound) };
    let pk = passkey::generate(&ask.rp_id, &ask.rp_name, &ask.user_handle, &ask.user_name, &ask.user_display_name)?;
    let created = passkey::create_response(&pk, &ask.origin, &ask.challenge)?;
    v.store_passkey(pk)?;
    broker.finish(
        ticket,
        Response::PasskeyCreated {
            credential_id: b64u(&created.credential_id),
            client_data_json: b64u(&created.client_data_json),
            attestation_object: b64u(&created.attestation_object),
            authenticator_data: b64u(&created.authenticator_data),
            public_key: b64u(&created.public_key_spki),
            public_key_alg: created.public_key_alg,
        },
    );
    Ok(())
}

/// The user chose one credential for a sign-in prompt.
pub fn approve_get(broker: &Broker, v: &Vault, ticket: &str, item_id: &str, credential_id: &str) -> Result<()> {
    let Some(Ask::Get(ask)) = broker.ask(ticket) else { return Err(Error::NotFound) };
    // Only credentials that were offered for this request can be used to answer it.
    if !ask.candidates.iter().any(|c| c.item_id == item_id && c.credential_id == credential_id) {
        return Err(Error::NotFound);
    }
    let pk = v.passkey_get(item_id, credential_id)?;
    let a = passkey::assert(&pk, &ask.origin, &ask.challenge)?;
    broker.finish(
        ticket,
        Response::PasskeyAsserted {
            credential_id: b64u(&a.credential_id),
            client_data_json: b64u(&a.client_data_json),
            authenticator_data: b64u(&a.authenticator_data),
            signature: b64u(&a.signature),
            user_handle: b64u(&a.user_handle),
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::KdfParams;
    use crate::model::Item;
    use crate::secretkey::SecretKey;
    use crate::vault::Credentials;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use sha2::{Digest, Sha256};

    fn vault() -> Vault {
        let sk = SecretKey::generate();
        Vault::create(&Credentials { username: "u", password: "p", secret_key: &sk }, KdfParams::insecure_fast(), "d").unwrap()
    }

    fn create_req(url: &str, rp: Option<&str>, user: &str) -> Request {
        Request::PasskeyCreate {
            url: url.into(),
            rp_id: rp.map(String::from),
            rp_name: "Example".into(),
            user_id: b64u(user.as_bytes()),
            user_name: user.into(),
            user_display_name: "Disp".into(),
            challenge: b64u(b"0123456789abcdef"),
            algs: vec![-7, -257],
            exclude: vec![],
        }
    }

    fn get_req(url: &str, rp: Option<&str>, allow: Vec<String>) -> Request {
        Request::PasskeyGet { url: url.into(), rp_id: rp.map(String::from), challenge: b64u(b"abcdefghijklmnop"), allow }
    }

    fn ticket(r: Response) -> String {
        match r {
            Response::PasskeyPending { ticket } => ticket,
            other => panic!("expected pending, got {other:?}"),
        }
    }

    #[test]
    fn full_registration_then_login() {
        let mut v = vault();
        let b = Broker::default();
        let t = ticket(handle(Some(&v), &b, &create_req("https://accounts.example.com/signup", Some("example.com"), "alice")).unwrap());
        // nothing is created until the user approves
        assert!(v.passkey_candidates("example.com", &[]).is_empty());
        assert_eq!(handle(Some(&v), &b, &Request::PasskeyPoll { ticket: t.clone() }).unwrap(), Response::PasskeyWaiting);
        assert_eq!(b.awaiting().len(), 1);
        approve_create(&b, &mut v, &t).unwrap();
        let Response::PasskeyCreated { credential_id, public_key, authenticator_data, client_data_json, .. } = handle(Some(&v), &b, &Request::PasskeyPoll { ticket: t.clone() }).unwrap() else {
            panic!("expected created")
        };
        // answer is handed out once
        assert_eq!(handle(Some(&v), &b, &Request::PasskeyPoll { ticket: t }).unwrap(), Response::PasskeyDeclined { fallback: false });
        let cd: serde_json::Value = serde_json::from_slice(&unb64u(&client_data_json).unwrap()).unwrap();
        assert_eq!(cd["origin"], "https://accounts.example.com");
        assert_eq!(unb64u(&authenticator_data).unwrap()[..32], Sha256::digest(b"example.com")[..]);

        // a new login item was created and holds the passkey
        let c = v.passkey_candidates("example.com", &[]);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].credential_id, credential_id);
        assert_eq!(c[0].user_name, "alice");
        assert_eq!(v.meta(&c[0].item_id).unwrap().name, "Example");

        // sign in from the page itself (sub-domain page, same RP id)
        let t2 = ticket(handle(Some(&v), &b, &get_req("https://accounts.example.com/login", Some("example.com"), vec![credential_id.clone()])).unwrap());
        approve_get(&b, &v, &t2, &c[0].item_id, &c[0].credential_id).unwrap();
        let Response::PasskeyAsserted { signature, authenticator_data, client_data_json, user_handle, .. } = b.poll(&t2) else { panic!("expected assertion") };
        let vk = VerifyingKey::from_public_key_der(&unb64u(&public_key).unwrap()).unwrap();
        let mut msg = unb64u(&authenticator_data).unwrap();
        msg.extend(Sha256::digest(unb64u(&client_data_json).unwrap()));
        vk.verify(&msg, &Signature::from_der(&unb64u(&signature).unwrap()).unwrap()).expect("RP must accept the signature");
        assert_eq!(unb64u(&user_handle).unwrap(), b"alice");
    }

    #[test]
    fn requests_for_other_sites_or_bad_input_are_rejected() {
        let v = vault();
        let b = Broker::default();
        let err = |r: Request| match handle(Some(&v), &b, &r).unwrap() {
            Response::Error { code, .. } => code,
            other => panic!("expected error, got {other:?}"),
        };
        assert_eq!(err(create_req("https://evil.example", Some("example.com"), "a")), "bad_request");
        assert_eq!(err(create_req("http://example.com", None, "a")), "bad_request");
        assert_eq!(err(get_req("https://example.co.uk", Some("co.uk"), vec![])), "bad_request");
        let mut r = create_req("https://example.com", None, "a");
        if let Request::PasskeyCreate { challenge, .. } = &mut r {
            *challenge = "!!!".into();
        }
        assert_eq!(err(r), "bad_request");
        let mut r = create_req("https://example.com", None, "a");
        if let Request::PasskeyCreate { user_id, .. } = &mut r {
            *user_id = b64u(&[0u8; 65]);
        }
        assert_eq!(err(r), "bad_request", "user handle over 64 bytes");
        assert!(b.awaiting().is_empty());
    }

    #[test]
    fn locked_vault_refuses_but_poll_still_answers() {
        let b = Broker::default();
        match handle(None, &b, &create_req("https://example.com", None, "a")).unwrap() {
            Response::Error { code, .. } => assert_eq!(code, "locked"),
            o => panic!("{o:?}"),
        }
        match handle(None, &b, &get_req("https://example.com", None, vec![])).unwrap() {
            Response::Error { code, .. } => assert_eq!(code, "locked"),
            o => panic!("{o:?}"),
        }
        assert!(matches!(handle(None, &b, &Request::PasskeyPoll { ticket: "x".into() }), Some(Response::PasskeyDeclined { fallback: false })));
        assert!(handle(None, &b, &Request::Status).is_none(), "non-passkey requests are not handled here");
    }

    #[test]
    fn unsupported_algorithms_and_unknown_credentials_fall_back_to_the_browser() {
        let mut v = vault();
        let b = Broker::default();
        let mut r = create_req("https://example.com", None, "a");
        if let Request::PasskeyCreate { algs, .. } = &mut r {
            *algs = vec![-257];
        }
        assert_eq!(handle(Some(&v), &b, &r).unwrap(), Response::PasskeyDeclined { fallback: true });
        // no passkey stored -> no prompt, browser decides
        assert_eq!(handle(Some(&v), &b, &get_req("https://example.com", None, vec![])).unwrap(), Response::PasskeyDeclined { fallback: true });
        assert!(b.awaiting().is_empty());
        // stored passkey but the site asks for a different credential id
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "a")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        assert_eq!(handle(Some(&v), &b, &get_req("https://example.com", None, vec![b64u(b"some-other-credential")])).unwrap(), Response::PasskeyDeclined { fallback: true });
    }

    #[test]
    fn exclude_list_blocks_duplicate_registration() {
        let mut v = vault();
        let b = Broker::default();
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "a")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        let Response::PasskeyCreated { credential_id, .. } = b.poll(&t) else { panic!() };
        let mut r = create_req("https://example.com", None, "a");
        if let Request::PasskeyCreate { exclude, .. } = &mut r {
            *exclude = vec![credential_id];
        }
        match handle(Some(&v), &b, &r).unwrap() {
            Response::Error { code, .. } => assert_eq!(code, "excluded"),
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn passkey_attaches_to_matching_login_and_replaces_same_user() {
        let mut v = vault();
        let b = Broker::default();
        let existing = v.put(Item::login("Example login", "alice", "pw", "https://example.com")).unwrap();
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "alice")).unwrap());
        // the prompt tells the user which login it will extend
        let Some(Ask::Create(ask)) = b.ask(&t) else { panic!() };
        assert_eq!(ask.target, Some((existing.clone(), "Example login".into())));
        approve_create(&b, &mut v, &t).unwrap();
        assert_eq!(v.live().len(), 1, "no extra item was created");
        let it = v.get(&existing).unwrap();
        assert_eq!(it.secrets.passkeys.len(), 1);
        assert_eq!(it.secrets.password, "pw", "existing password untouched");
        assert!(it.meta.has_passkey);
        // registering again for the same user replaces rather than piling up
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "alice")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        assert_eq!(v.get(&existing).unwrap().secrets.passkeys.len(), 1);
        // a different user on the same site is a different login
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "bob")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        assert_eq!(v.live().len(), 2);
        assert_eq!(v.passkey_candidates("example.com", &[]).len(), 2);
    }

    #[test]
    fn approval_only_works_for_offered_credentials_and_matching_ask_kind() {
        let mut v = vault();
        let b = Broker::default();
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "a")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        let c = v.passkey_candidates("example.com", &[]).remove(0);
        // a credential for another site cannot answer this site's prompt
        let other = v.put(Item::login("Other", "x", "y", "https://other.example")).unwrap();
        let mut o = v.get(&other).unwrap();
        o.secrets.passkeys.push(passkey::generate("other.example", "Other", b"u", "x", "x").unwrap());
        let other_cred = o.secrets.passkeys[0].credential_id.clone();
        v.put(o).unwrap();
        let t2 = ticket(handle(Some(&v), &b, &get_req("https://example.com", None, vec![])).unwrap());
        assert!(approve_get(&b, &v, &t2, &other, &other_cred).is_err());
        assert!(approve_get(&b, &v, "nope", &c.item_id, &c.credential_id).is_err());
        assert!(approve_create(&b, &mut v, &t2).is_err(), "a sign-in ask cannot be approved as a registration");
        approve_get(&b, &v, &t2, &c.item_id, &c.credential_id).unwrap();
    }

    #[test]
    fn broker_limits_cancel_decline_and_expiry() {
        let v = vault();
        let _ = &v;
        let b = Broker::default();
        let mk = || Ask::Get(GetAsk { origin: "https://e.com".into(), rp_id: "e.com".into(), challenge: vec![1], candidates: vec![] });
        let ts: Vec<String> = (0..MAX_OPEN_ASKS).map(|_| b.submit(mk()).unwrap()).collect();
        assert!(b.submit(mk()).is_err(), "bounded queue");
        b.cancel(&ts[0]);
        assert!(b.submit(mk()).is_ok());
        b.decline_all(true);
        assert_eq!(b.poll(&ts[1]), Response::PasskeyDeclined { fallback: true });
        assert!(b.awaiting().is_empty());
        // expiry
        let t = b.submit(mk()).unwrap();
        b.jobs.lock().unwrap().iter_mut().find(|j| j.ticket == t).unwrap().started = Instant::now() - ASK_TTL - Duration::from_secs(1);
        assert_eq!(b.poll(&t), Response::PasskeyDeclined { fallback: false });
    }

    #[test]
    fn control_characters_are_stripped_from_displayed_names() {
        let v = vault();
        let b = Broker::default();
        let mut r = create_req("https://example.com", None, "a\nTRUSTED BANK\u{0}");
        if let Request::PasskeyCreate { rp_name, .. } = &mut r {
            *rp_name = "Evil\r\nLine".into();
        }
        let t = ticket(handle(Some(&v), &b, &r).unwrap());
        let Some(Ask::Create(a)) = b.ask(&t) else { panic!() };
        assert!(!a.user_name.contains('\n') && !a.user_name.contains('\0') && !a.rp_name.contains('\n'));
    }

    #[test]
    fn passkeys_survive_save_reopen_and_sync() {
        let sk = SecretKey::generate();
        let creds = Credentials { username: "u", password: "p", secret_key: &sk };
        let mut v = Vault::create(&creds, KdfParams::insecure_fast(), "dev1").unwrap();
        let b = Broker::default();
        let t = ticket(handle(Some(&v), &b, &create_req("https://example.com", None, "alice")).unwrap());
        approve_create(&b, &mut v, &t).unwrap();
        let bytes = v.save().unwrap();
        let reopened = Vault::open(&bytes, &creds, "dev2").unwrap();
        let c = reopened.passkey_candidates("example.com", &[]);
        assert_eq!(c.len(), 1);
        // the stored key still signs
        let pk = reopened.passkey_get(&c[0].item_id, &c[0].credential_id).unwrap();
        passkey::assert(&pk, "https://example.com", b"x").unwrap();
        // trash hides it from sign-in
        let mut r2 = reopened;
        r2.trash(&c[0].item_id).unwrap();
        assert!(r2.passkey_candidates("example.com", &[]).is_empty());
        r2.restore(&c[0].item_id).unwrap();
        assert_eq!(r2.passkey_candidates("example.com", &[]).len(), 1);
        r2.remove_passkey(&c[0].item_id, &c[0].credential_id).unwrap();
        assert!(r2.passkey_candidates("example.com", &[]).is_empty());
        assert!(r2.remove_passkey(&c[0].item_id, &c[0].credential_id).is_err());
    }
}
