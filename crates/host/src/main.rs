//! Chrome native-messaging host. Chrome starts this process and speaks length-prefixed JSON on
//! stdin/stdout; every request is validated against the strict typed schema and relayed to the
//! running Magellan app over the ML-KEM-1024 authenticated channel. The host holds no secrets.

use magellan_core::ipc::{self, proto_msg::*, SecureChannel};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_IN: usize = 64 * 1024;

fn read_native<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_IN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn write_native<W: Write>(w: &mut W, body: &[u8]) -> io::Result<()> {
    w.write_all(&(body.len() as u32).to_le_bytes())?;
    w.write_all(body)?;
    w.flush()
}

fn error_body(code: &str, msg: &str) -> Vec<u8> {
    serde_json::to_vec(&Response::err(code, msg)).unwrap_or_default()
}

fn app_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe.with_file_name(if cfg!(windows) { "magellan.exe" } else { "magellan" });
    p.exists().then_some(p)
}

fn launch_app() {
    if let Some(p) = app_exe() {
        let mut c = std::process::Command::new(p);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            c.creation_flags(0x0000_0008 | 0x0000_0200); // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        }
        let _ = c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    }
}

fn connect(dir: &Path, allow_launch: bool) -> Option<SecureChannel<TcpStream>> {
    if let Ok(c) = ipc::connect_to_app(dir, Duration::from_secs(3)) {
        return Some(c);
    }
    if !allow_launch || std::env::var_os("MAGELLAN_NO_LAUNCH").is_some() {
        return None;
    }
    launch_app();
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(300));
        if let Ok(c) = ipc::connect_to_app(dir, Duration::from_secs(3)) {
            return Some(c);
        }
    }
    None
}

fn relay(dir: &Path, chan: &mut Option<SecureChannel<TcpStream>>, msg: &[u8]) -> Vec<u8> {
    let req: Request = match serde_json::from_slice(msg) {
        Ok(r) => r,
        Err(_) => return error_body("bad_request", "malformed request"),
    };
    let canonical = match serde_json::to_vec(&req) {
        Ok(b) => b,
        Err(_) => return error_body("bad_request", "malformed request"),
    };
    // Only something the user asked for may start the app. A version report, a background lookup
    // (toolbar badge, field hint, context menu, "save this login?" check after a form submit) or a
    // lock request must never do so, e.g. merely because the user browsed to a page or signed in to
    // a site while Magellan is closed.
    let may_launch = !matches!(req, Request::Hello { .. } | Request::Peek { .. } | Request::SavePreview { .. } | Request::Lock {});
    for attempt in 0..2 {
        if chan.is_none() {
            *chan = connect(dir, attempt == 0 && may_launch);
        }
        let Some(ch) = chan.as_mut() else { break };
        if ch.send(&canonical).is_ok() {
            if let Ok(resp) = ch.recv() {
                return resp.to_vec();
            }
        }
        *chan = None; // stale connection (app restarted?): reconnect once
    }
    error_body("no_app", "Magellan is not running. Open Magellan and unlock it.")
}

fn main() {
    let dir = ipc::data_dir();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut chan: Option<SecureChannel<TcpStream>> = None;
    while let Ok(Some(msg)) = read_native(&mut stdin) {
        let reply = relay(&dir, &mut chan, &msg);
        if write_native(&mut stdout, &reply).is_err() {
            break;
        }
    }
}
