//! Developer-only helpers (compiled out of release builds): demo data and framebuffer screenshots,
//! used to check the UI without a human. Controlled by environment variables:
//!   MAGELLAN_DEBUG_DEMO=1            start with an unlocked in-memory demo vault
//!   MAGELLAN_DEBUG_NAV=<page>        generator | health | sync | import | settings | trash | edit | totp |
//!                                    browser | browserdone | card | identity | note | locked | newlogin |
//!                                    modal | modalkey | pkcreate | pkget
//!   MAGELLAN_DEBUG_SCREEN=<screen>   welcome | create | unlock | kit  (no demo vault needed)
//!   MAGELLAN_DEBUG_NOPENDING=1       do not queue the demo "save this login" banner
//!   MAGELLAN_DEBUG_EMPTY=1           demo vault with no items (empty state)
//!   MAGELLAN_DEBUG_THEME=light|dark  force the theme
//!   MAGELLAN_DEBUG_SIZE=WxH          initial window size (e.g. 860x540)
//!   MAGELLAN_DEBUG_TOAST=<text>      show a toast ("!text" for an error toast)
//!   MAGELLAN_DEBUG_SHOT=<path>       save a screenshot (<path>.rgba + <path>.txt) and exit

use crate::app::*;
use eframe::egui;
use magellan_core::crypto::KdfParams;
use magellan_core::model::*;
use magellan_core::secretkey::SecretKey;
use magellan_core::service::PendingSave;
use magellan_core::vault::{Credentials, Vault};
use std::sync::atomic::{AtomicU32, Ordering};
use zeroize::Zeroizing;

static FRAMES: AtomicU32 = AtomicU32::new(0);

/// Debug-only: force a scroll offset (MAGELLAN_DEBUG_SCROLL=<logical px>) so lower parts of a page can be screenshotted.
pub fn scroll_offset() -> Option<f32> {
    std::env::var("MAGELLAN_DEBUG_SCROLL").ok()?.parse().ok()
}

pub fn window_size() -> Option<[f32; 2]> {
    let v = std::env::var("MAGELLAN_DEBUG_SIZE").ok()?;
    let (w, h) = v.split_once('x')?;
    Some([w.parse().ok()?, h.parse().ok()?])
}

fn debug_screen(app: &mut App) -> bool {
    let Ok(scr) = std::env::var("MAGELLAN_DEBUG_SCREEN") else { return false };
    match scr.as_str() {
        "welcome" => app.screen = Screen::Welcome,
        "create" => {
            app.screen = Screen::Create;
            if std::env::var_os("MAGELLAN_DEBUG_FILLED").is_some() {
                app.form.username = "magellan".into();
                app.form.password = "correct horse battery staple".into();
                app.form.confirm = "correct horse battery staple".into();
            }
        }
        "unlock" => {
            app.screen = Screen::Unlock;
            app.form.username = "magellan".into();
            if let Some(n) = std::env::var("MAGELLAN_DEBUG_FAILS").ok().and_then(|v| v.parse::<u32>().ok()) {
                app.fails = n;
                app.locked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(30));
                app.form.error = Some("Wrong username, password or Secret Key.  (next attempt in 30s)".into());
            }
        }
        "kit" => {
            app.screen = Screen::Kit;
            let sk = SecretKey::generate();
            app.kit = Some(("magellan".into(), sk.to_display()));
        }
        _ => return false,
    }
    true
}

pub fn demo(app: &mut App, ctx: &egui::Context) {
    if let Ok(t) = std::env::var("MAGELLAN_DEBUG_THEME") {
        app.cfg.theme = if t == "light" { crate::theme::ThemeMode::Light } else { crate::theme::ThemeMode::Dark };
        crate::theme::set_mode(ctx, app.cfg.theme);
    }
    if let Ok(t) = std::env::var("MAGELLAN_DEBUG_TOAST") {
        let err = t.starts_with('!');
        app.toast(t.trim_start_matches('!').to_string(), err);
    }
    if debug_screen(app) {
        return;
    }
    if std::env::var_os("MAGELLAN_DEBUG_DEMO").is_none() {
        return;
    }
    let empty = std::env::var_os("MAGELLAN_DEBUG_EMPTY").is_some();
    let sk = SecretKey::generate();
    let mut v = Vault::create(&Credentials { username: "demo", password: "demo password", secret_key: &sk }, KdfParams::insecure_fast(), "demo").unwrap();
    let mut gh_id = String::new();
    let (mut card_id, mut ident_id, mut note_id, mut lock_id) = (String::new(), String::new(), String::new(), String::new());
    if !empty {
        let work = v.add_folder("Work").unwrap();
        let fin = v.add_folder("Finance").unwrap();
        let mut gh = Item::login("GitHub", "octocat", "kX9#mQ2$vL7!zR4&wB6*", "https://github.com");
        gh.secrets.totp = "JBSWY3DPEHPK3PXP".into();
        gh.meta.folder = Some(work.clone());
        gh.meta.favorite = true;
        gh.secrets.notes = "Personal access token lives in the CI vault.".into();
        gh.secrets.fields.push(CustomField { name: "recovery pin".into(), value: "4821".into(), kind: FieldKind::Hidden });
        gh_id = v.put(gh).unwrap();
        let mut gh2 = v.get(&gh_id).unwrap();
        gh2.secrets.password = "tY8^nB3&cV5@xZ1!qW".into();
        v.put(gh2).unwrap();
        let mut bank = Item::login("Acme Bank", "alice@example.com", "password1", "http://bank.example");
        bank.meta.folder = Some(fin);
        v.put(bank).unwrap();
        v.put(Item::login("Netflix", "alice@example.com", "password1", "https://netflix.com")).unwrap();
        v.put(Item::login("Reddit", "alice", "mN4%bV7@cX2!zL9^qR", "https://reddit.com")).unwrap();
        let mut pin = Item::login("Vault door PIN", "", "7-4-1-9-2", "");
        pin.meta.reprompt = true;
        lock_id = v.put(pin).unwrap();
        card_id = v
            .put(Item::card(
                "Visa Platinum",
                Card { holder: "Alice Example".into(), brand: "Visa".into(), number: "4111111111111111".into(), exp_month: "12".into(), exp_year: "2030".into(), code: "123".into() },
            ))
            .unwrap();
        ident_id = v
            .put(Item::identity(
                "Me",
                Identity { first_name: "Alice".into(), last_name: "Example".into(), email: "alice@example.com".into(), ssn: "123-45-6789".into(), city: "Lisbon".into(), ..Default::default() },
            ))
            .unwrap();
        note_id = v
            .put(Item::note(
                "Wi-Fi",
                "SSID: home
Password: correct horse battery staple",
            ))
            .unwrap();
        let trash = v.put(Item::login("Old forum", "bob", "oldpw", "https://forum.example")).unwrap();
        v.trash(&trash).unwrap();
    }
    *app.shared.vault.lock().unwrap() = Some(v);
    let mut s = Session::new("demo".into(), sk);
    let nav = std::env::var("MAGELLAN_DEBUG_NAV").unwrap_or_default();
    s.nav = match nav.as_str() {
        "generator" => Nav::Generator,
        "health" => Nav::Health,
        "sync" => Nav::Sync,
        "import" => Nav::ImportExport,
        "settings" => Nav::Settings,
        "browser" | "browserdone" => Nav::Browser,
        "trash" => Nav::Trash,
        _ => Nav::All,
    };
    app.session = Some(s);
    app.screen = Screen::Main;
    app.rebuild_rows();
    if matches!(nav.as_str(), "health") {
        app.run_health();
        if std::env::var_os("MAGELLAN_DEBUG_BREACH").is_some() {
            app.start_breach_check();
        }
    }
    if nav == "browserdone" {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        app.shared.last_host_seen.store(now - 3, std::sync::atomic::Ordering::Relaxed);
        if let Some(s) = app.session.as_mut() {
            s.browser.files_msg = None;
        }
    }
    if let Ok(q) = std::env::var("MAGELLAN_DEBUG_SEARCH") {
        if let Some(s) = app.session.as_mut() {
            s.search = q;
            s.dirty = true;
        }
        app.rebuild_rows();
    }
    match nav.as_str() {
        "card" => app.select(Some(card_id.clone())),
        "identity" => app.select(Some(ident_id.clone())),
        "note" => app.select(Some(note_id.clone())),
        "locked" => app.select(Some(lock_id.clone())),
        "newlogin" => {
            if let Some(s) = app.session.as_mut() {
                let mut it = Item::new(ItemKind::Login, "");
                it.meta.uris.push(LoginUri { uri: String::new(), mode: UriMatch::Host });
                s.edit = Some(EditState { item: it, is_new: true, show_pw: false, show_gen: false, error: None });
            }
        }
        "modal" => {
            if let Some(s) = app.session.as_mut() {
                s.modal = Some(Modal::Ask { title: "Delete forever?".into(), body: "This cannot be undone and the deletion syncs to your other devices.".into(), action: ConfirmAction::EmptyTrash });
            }
        }
        "modalkey" => {
            if let Some(s) = app.session.as_mut() {
                s.modal = Some(Modal::Confirm { purpose: Purpose::ShowKey, pw: String::new(), err: Some("Incorrect master password".into()) });
            }
        }
        _ => {}
    }
    if matches!(nav.as_str(), "" | "totp" | "edit") && !gh_id.is_empty() {
        app.select(Some(gh_id));
        if nav == "edit" {
            if let Some(s) = app.session.as_mut() {
                if let Some(it) = s.item.clone() {
                    s.edit = Some(EditState { item: it, is_new: false, show_pw: true, show_gen: true, error: None });
                }
            }
        }
    }
    // Passkey prompt previews: MAGELLAN_DEBUG_NAV=pkcreate | pkget
    if matches!(nav.as_str(), "pkcreate" | "pkget") {
        use magellan_core::ipc::proto_msg::Request;
        use magellan_core::passkey::b64u;
        let mut guard = app.shared.vault.lock().unwrap();
        let v = guard.as_mut().unwrap();
        let mut it = Item::login("Demo Site", "alice@demo.example", "", "https://demo.example");
        it.secrets.passkeys.push(magellan_core::passkey::generate("demo.example", "Demo Site", b"u1", "alice@demo.example", "Alice").unwrap());
        v.put(it).unwrap();
        let req = if nav == "pkget" {
            Request::PasskeyGet { url: "https://login.demo.example/".into(), rp_id: Some("demo.example".into()), challenge: b64u(b"0123456789abcdef"), allow: vec![] }
        } else {
            Request::PasskeyCreate {
                url: "https://login.demo.example/".into(),
                rp_id: Some("demo.example".into()),
                rp_name: "Demo Site".into(),
                user_id: b64u(b"u2"),
                user_name: "bob@demo.example".into(),
                user_display_name: "Bob".into(),
                challenge: b64u(b"0123456789abcdef"),
                algs: vec![-7],
                exclude: vec![],
            }
        };
        let r = magellan_core::passkey_flow::handle(Some(&*v), &app.shared.broker, &req);
        assert!(matches!(r, Some(magellan_core::ipc::proto_msg::Response::PasskeyPending { .. })), "{r:?}");
    }
    if std::env::var_os("MAGELLAN_DEBUG_NOPENDING").is_none() {
        app.shared.pending.lock().unwrap().push(PendingSave {
            url: "https://new-site.example/login".into(),
            username: "alice".into(),
            password: Zeroizing::new("pw".into()),
            existing_id: None,
            approved: false,
        });
    }
}

/// Tray self-test: `MAGELLAN_DEBUG_TRAYLOG=<file>` hides the window after a few frames (as the close
/// button would), keeps a 300 ms repaint going and logs every frame and every tray "show".
pub fn tray_probe(ctx: &egui::Context, event: &str) {
    let Some(path) = std::env::var_os("MAGELLAN_DEBUG_TRAYLOG") else { return };
    use std::io::Write;
    static T0: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let t = T0.get_or_init(std::time::Instant::now).elapsed().as_millis();
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{t} {event}");
    }
    if event == "frame" {
        ctx.request_repaint_after(std::time::Duration::from_millis(300));
        if FRAMES.fetch_add(1, Ordering::SeqCst) == 5 {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::env::var_os("MAGELLAN_DEBUG_TRAYLOG").unwrap()) {
                let _ = writeln!(f, "{t} HIDE_SENT");
            }
        }
    }
}

/// Call once per frame. Requests a screenshot after the UI has settled and writes it out.
pub fn shot_tick(ctx: &egui::Context) {
    let Some(path) = std::env::var_os("MAGELLAN_DEBUG_SHOT") else { return };
    let n = FRAMES.fetch_add(1, Ordering::SeqCst);
    ctx.request_repaint();
    let at: u32 = std::env::var("MAGELLAN_DEBUG_SHOT_FRAMES").ok().and_then(|v| v.parse().ok()).unwrap_or(12);
    if n == at {
        let base = std::path::PathBuf::from(path);
        let cb = egui::ScreenshotCallback::new(move |img| {
            let [w, h] = img.resolution();
            let bytes: Vec<u8> = img.pixels().iter().flat_map(|p| p.to_array()).collect();
            let _ = std::fs::write(base.with_extension("rgba"), bytes);
            let _ = std::fs::write(base.with_extension("txt"), format!("{w} {h}"));
            std::process::exit(0);
        });
        ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(cb));
    }
}
