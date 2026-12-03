//! Local IPC server: lets the browser native host talk to the unlocked vault over the
//! post-quantum authenticated channel. Binds loopback only, on an ephemeral port.

use magellan_core::ipc::{self, proto_msg::*};
use magellan_core::passkey_flow::{self, Broker};
use magellan_core::service::{self, PendingSave};
use magellan_core::vault::Vault;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_CONNECTIONS: usize = 8;

#[derive(Default)]
pub struct Shared {
    pub vault: Mutex<Option<Vault>>,
    pub pending: Mutex<Vec<PendingSave>>,
    /// Passkey prompts awaiting the user, and a flag telling the UI to come to the front.
    pub broker: Broker,
    pub passkey_alert: std::sync::atomic::AtomicBool,
    pub repaint: Mutex<Option<eframe::egui::Context>>,
    pub conns: AtomicUsize,
    /// Unix seconds of the last time a browser host completed the handshake or sent a request (0 = never).
    pub last_host_seen: AtomicU64,
    /// Version the connected browser extension last reported (`Hello`).
    pub ext_version: Mutex<Option<String>>,
}

impl Shared {
    /// `Some(reported version)` when the connected extension is older than the bundled one.
    pub fn outdated_extension(&self) -> Option<String> {
        let reported = self.ext_version.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
        service::extension_outdated(&reported, env!("CARGO_PKG_VERSION")).then_some(reported)
    }

    /// Seconds since a browser host last talked to us, if it ever did.
    pub fn host_seen_ago(&self) -> Option<u64> {
        match self.last_host_seen.load(Ordering::Relaxed) {
            0 => None,
            t => Some(unix_now().saturating_sub(t)),
        }
    }

    pub fn wake(&self) {
        if let Ok(g) = self.repaint.lock() {
            if let Some(c) = g.as_ref() {
                c.request_repaint();
            }
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn start(shared: Arc<Shared>, dir: PathBuf) -> Result<(), String> {
    let psk = ipc::load_or_create_psk(&dir).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    ipc::write_endpoint(&dir, port).map_err(|e| e.to_string())?;
    std::thread::Builder::new()
        .name("ipc-accept".into())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                if shared.conns.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    continue; // drop: too many concurrent clients
                }
                shared.conns.fetch_add(1, Ordering::SeqCst);
                let shared = shared.clone();
                let psk = psk.clone();
                let _ = std::thread::Builder::new().name("ipc-conn".into()).spawn(move || {
                    serve(&shared, stream, &psk);
                    shared.conns.fetch_sub(1, Ordering::SeqCst);
                });
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn serve(shared: &Shared, stream: std::net::TcpStream, psk: &[u8; 32]) {
    let _ = stream.set_nodelay(true);
    // Handshake must finish quickly; afterwards an idle connection may wait for the next request.
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(mut ch) = ipc::accept(stream, psk) else { return };
    shared.last_host_seen.store(unix_now(), Ordering::Relaxed);
    shared.wake();
    let _ = ch.get_ref().set_read_timeout(Some(Duration::from_secs(300)));
    while let Ok(msg) = ch.recv() {
        shared.last_host_seen.store(unix_now(), Ordering::Relaxed);
        let (mut resp, pending) = match serde_json::from_slice::<Request>(&msg) {
            Ok(req) => {
                if let Request::Hello { version } = &req {
                    if service::parse_version(version).is_some() {
                        let changed = shared.ext_version.lock().map(|mut g| g.replace(version.clone()).as_deref() != Some(version.as_str())).unwrap_or(false);
                        if changed {
                            shared.wake(); // let the UI show or clear the "extension update" alert
                        }
                    }
                }
                let guard = shared.vault.lock().unwrap_or_else(|p| p.into_inner());
                match passkey_flow::handle(guard.as_ref(), &shared.broker, &req) {
                    Some(resp) => {
                        if matches!(resp, Response::PasskeyPending { .. }) {
                            shared.passkey_alert.store(true, Ordering::SeqCst);
                            shared.wake();
                        }
                        (resp, None)
                    }
                    None => service::handle(guard.as_ref(), req, unix_now()),
                }
            }
            Err(_) => (Response::err("bad_request", "malformed request"), None),
        };
        if let Response::Status { ext_update, .. } = &mut resp {
            *ext_update = shared.outdated_extension().is_some();
        }
        if let Some(p) = pending {
            if let Ok(mut q) = shared.pending.lock() {
                if q.len() < 20 {
                    q.push(p);
                }
            }
            shared.wake();
        }
        let Ok(body) = serde_json::to_vec(&resp) else { break };
        if ch.send(&body).is_err() {
            break;
        }
    }
}
