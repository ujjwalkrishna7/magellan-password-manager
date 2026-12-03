//! Application state machine, background tasks, persistence, sync, clipboard and auto-lock.

use crate::config::Config;
use crate::platform;
use crate::server::Shared;
use crate::theme;
use eframe::egui;
use magellan_core::generator::{self, PassphraseOptions, PasswordOptions, Strength};
use magellan_core::health::HealthReport;
use magellan_core::import::Parsed;
use magellan_core::model::*;
use magellan_core::secretkey::SecretKey;
use magellan_core::service::PendingSave;
use magellan_core::totp::Totp;
use magellan_core::vault::{peek_header, write_atomic, Credentials, ImportSummary, MergeReport, Vault};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

pub const WINDOW_TITLE: &str = "Magellan";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Welcome,
    Create,
    Unlock,
    Kit,
    Main,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Nav {
    All,
    Favorites,
    Kind(ItemKind),
    Folder(String),
    Trash,
    Generator,
    Health,
    Sync,
    ImportExport,
    Browser,
    Settings,
}

impl Nav {
    pub fn is_item_view(&self) -> bool {
        matches!(self, Nav::All | Nav::Favorites | Nav::Kind(_) | Nav::Folder(_) | Nav::Trash)
    }
}

#[derive(Default)]
pub struct LockForm {
    pub username: String,
    pub password: String,
    pub confirm: String,
    pub secret_key: String,
    pub remember: bool,
    pub error: Option<String>,
    pub kit_ack: bool,
    /// Auto-lock chosen while creating a vault (minutes, 0 = on restart). Starts on "On restart";
    /// `None` (never set by the UI now) would make creation ask for a choice.
    pub autolock: Option<u32>,
}

impl LockForm {
    pub fn wipe_secrets(&mut self) {
        use zeroize::Zeroize;
        self.password.zeroize();
        self.confirm.zeroize();
        self.secret_key.zeroize();
    }
}

pub struct Row {
    pub id: String,
    pub name: String,
    pub sub: String,
    pub kind: ItemKind,
    pub has_passkey: bool,
    pub favorite: bool,
    pub haystack: String,
}

pub struct EditState {
    pub item: Item,
    pub is_new: bool,
    pub show_pw: bool,
    pub show_gen: bool,
    pub error: Option<String>,
}

pub struct GenState {
    pub passphrase: bool,
    pub pw: PasswordOptions,
    pub pp: PassphraseOptions,
    pub out: Zeroizing<String>,
}

impl Default for GenState {
    fn default() -> Self {
        let mut g = Self { passphrase: false, pw: PasswordOptions::default(), pp: PassphraseOptions::default(), out: Zeroizing::new(String::new()) };
        g.regenerate();
        g
    }
}

impl GenState {
    pub fn regenerate(&mut self) {
        let r = if self.passphrase { generator::generate_passphrase(&self.pp) } else { generator::generate_password(&self.pw) };
        self.out = r.unwrap_or_else(|_| Zeroizing::new(String::new()));
    }
    pub fn bits(&self) -> f64 {
        if self.passphrase {
            generator::passphrase_entropy_bits(&self.pp)
        } else {
            generator::password_entropy_bits(&self.pw)
        }
    }
}

#[derive(Default)]
pub struct SyncUi {
    pub preview: Option<MergeReport>,
    pub last_report: Option<MergeReport>,
    pub error: Option<String>,
    pub remote_mtime: Option<SystemTime>,
    pub last_poll: Option<Instant>,
    /// The sync file was re-keyed on another device; the user must enter the new credentials.
    pub needs_creds: bool,
    pub adopt_user: String,
    pub adopt_pw: Zeroizing<String>,
    pub adopt_sk: Zeroizing<String>,
    pub adopt_err: Option<String>,
}

pub enum BreachMsg {
    Progress(usize, usize),
    Done(Vec<(String, u64)>),
    Failed(String),
}

#[derive(Default)]
pub struct BreachUi {
    pub rx: Option<Receiver<BreachMsg>>,
    pub progress: (usize, usize),
    /// `(item id, times seen in breaches)`; `None` until a check has completed.
    pub found: Option<Vec<(String, u64)>>,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct ImportUi {
    pub path: Option<PathBuf>,
    pub parsed: Option<Parsed>,
    pub skip_dupes: bool,
    pub summary: Option<ImportSummary>,
    pub secure_delete: bool,
    pub error: Option<String>,
    /// A password-protected Bitwarden export waiting for its password.
    pub locked_file: Option<Vec<u8>>,
    pub export_pw: Zeroizing<String>,
}

#[derive(Clone)]
pub enum Purpose {
    ShowKey,
    ExportPlain,
}

#[derive(Clone)]
pub enum ConfirmAction {
    Purge(String),
    EmptyTrash,
    DeleteFolder(String),
    DeleteLocalVault,
    DeletePasskey(String, String),
}

pub enum Modal {
    Confirm { purpose: Purpose, pw: String, err: Option<String> },
    ShowKey(Zeroizing<String>),
    Ask { title: String, body: String, action: ConfirmAction },
    Info { title: String, body: String },
}

/// State of the "Browser setup" wizard page.
#[derive(Default)]
pub struct BrowserUi {
    pub files_msg: Option<(String, bool)>,
    pub opened_page: bool,
    pub connect_msg: Option<(String, bool)>,
}

#[derive(Default)]
pub struct SettingsUi {
    pub cur_pw: String,
    pub new_user: String,
    pub new_pw: String,
    pub new_pw2: String,
    pub rotate_key: bool,
    pub msg: Option<(String, bool)>,
    pub ext_id: String,
}

pub struct Session {
    pub username: String,
    pub secret_key: SecretKey,
    pub nav: Nav,
    pub search: String,
    pub rows: Vec<Row>,
    pub folders: Vec<(String, String)>,
    pub dirty: bool,
    pub selected: Option<String>,
    pub item: Option<Item>,
    pub totp: Option<Totp>,
    pub reveal: bool,
    pub reveal_fields: HashSet<usize>,
    pub reveal_history: HashSet<usize>,
    pub edit: Option<EditState>,
    pub new_folder: String,
    pub rename: Option<(String, String)>,
    pub gen: GenState,
    pub health: Option<HealthReport>,
    pub breach: BreachUi,
    pub health_names: Vec<(String, String)>,
    pub sync: SyncUi,
    pub import: ImportUi,
    pub settings: SettingsUi,
    pub browser: BrowserUi,
    pub adding_folder: bool,
    pub unlocked_items: HashSet<String>,
    pub reprompt_pw: String,
    pub reprompt_err: Option<String>,
    pub modal: Option<Modal>,
    pub counts: magellan_core::vault::VaultCounts,
}

impl Session {
    pub fn new(username: String, secret_key: SecretKey) -> Self {
        Session {
            username,
            secret_key,
            nav: Nav::All,
            search: String::new(),
            rows: vec![],
            folders: vec![],
            dirty: true,
            selected: None,
            item: None,
            totp: None,
            reveal: false,
            reveal_fields: HashSet::new(),
            reveal_history: HashSet::new(),
            edit: None,
            new_folder: String::new(),
            rename: None,
            gen: GenState::default(),
            health: None,
            breach: BreachUi::default(),
            health_names: vec![],
            sync: SyncUi::default(),
            import: ImportUi { skip_dupes: true, ..Default::default() },
            settings: SettingsUi::default(),
            browser: BrowserUi::default(),
            adding_folder: false,
            unlocked_items: HashSet::new(),
            reprompt_pw: String::new(),
            reprompt_err: None,
            modal: None,
            counts: Default::default(),
        }
    }
}

type Unlocked = Result<(Vault, SecretKey, String), String>;

pub struct Task {
    pub rx: Receiver<Unlocked>,
    pub label: &'static str,
    pub create: bool,
    pub remember: bool,
}

pub struct App {
    pub cfg: Config,
    pub shared: Arc<Shared>,
    pub screen: Screen,
    pub form: LockForm,
    pub task: Option<Task>,
    pub session: Option<Session>,
    pub kit: Option<(String, Zeroizing<String>)>,
    pub toast: Option<(String, Instant, bool)>,
    /// Extension version whose "update available" alert the user closed (shown again for a different one).
    pub ext_update_hidden: Option<String>,
    pub clipboard: Option<arboard::Clipboard>,
    pub clip_clear: Option<(Instant, Zeroizing<String>)>,
    pub last_input: Instant,
    pub fails: u32,
    pub locked_until: Option<Instant>,
    pub capture_applied: Option<bool>,
    pub tray: Option<crate::tray::Tray>,
    pub quitting: bool,
    pub pk_ui: crate::passkeys::PkUi,
    /// The window was hidden to the tray (so a passkey request should pop it up and then re-hide it).
    pub hidden_to_tray: bool,
    pub pk_auto_shown: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, cfg: Config, shared: Arc<Shared>) -> Self {
        theme::install(&cc.egui_ctx, cfg.theme);
        theme::set_reduce_motion(cfg.reduce_motion);
        *shared.repaint.lock().unwrap() = Some(cc.egui_ctx.clone());
        let screen = if cfg.vault_file().exists() { Screen::Unlock } else { Screen::Welcome };
        let mut form = LockForm { username: cfg.username.clone(), remember: platform::can_remember_secret_key(), autolock: Some(0), ..Default::default() };
        if cfg.secret_key_blob.is_none() && platform::can_remember_secret_key() {
            form.remember = true;
        }
        #[cfg_attr(not(debug_assertions), allow(unused_mut))]
        let mut app = App {
            cfg,
            shared,
            screen,
            form,
            task: None,
            session: None,
            kit: None,
            toast: None,
            ext_update_hidden: None,
            clipboard: arboard::Clipboard::new().ok(),
            clip_clear: None,
            tray: crate::tray::start(cc.egui_ctx.clone()),
            quitting: false,
            pk_ui: Default::default(),
            hidden_to_tray: false,
            pk_auto_shown: false,
            last_input: Instant::now(),
            fails: 0,
            locked_until: None,
            capture_applied: None,
        };
        if crate::started_minimized() {
            if app.tray.is_some() {
                app.hidden_to_tray = true;
                cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            } else {
                // No tray icon means no way to reopen a hidden window: show it instead.
                cc.egui_ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            }
        }
        #[cfg(debug_assertions)]
        crate::debug::demo(&mut app, &cc.egui_ctx);
        app
    }

    // ---------------------------------------------------------------------------------------
    // Small helpers
    // ---------------------------------------------------------------------------------------

    pub fn toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast = Some((msg.into(), Instant::now(), is_err));
    }

    pub fn with_vault<R>(&self, f: impl FnOnce(&mut Vault) -> R) -> Option<R> {
        let mut g = self.shared.vault.lock().unwrap_or_else(|p| p.into_inner());
        g.as_mut().map(f)
    }

    pub fn stored_secret_key(&self) -> Option<SecretKey> {
        let blob = data_encoding::BASE64.decode(self.cfg.secret_key_blob.as_ref()?.as_bytes()).ok()?;
        let raw = platform::unprotect(&blob)?;
        let arr: [u8; 32] = raw.as_slice().try_into().ok()?;
        Some(SecretKey::from_bytes(arr))
    }

    pub fn remember_secret_key(&mut self, sk: &SecretKey, on: bool) {
        if on {
            if let Some(blob) = platform::protect(sk.as_bytes()) {
                self.cfg.secret_key_blob = Some(data_encoding::BASE64.encode(&blob));
            }
        } else {
            self.cfg.secret_key_blob = None;
        }
        let _ = self.cfg.save();
    }

    pub fn copy(&mut self, text: &str, label: &str) {
        let Some(cb) = self.clipboard.as_mut() else {
            self.toast("Clipboard unavailable", true);
            return;
        };
        #[cfg(windows)]
        let res = {
            use arboard::SetExtWindows;
            cb.set().exclude_from_history().exclude_from_cloud().text(text.to_string())
        };
        #[cfg(not(windows))]
        let res = cb.set_text(text.to_string());
        if res.is_err() {
            self.toast("Could not access the clipboard", true);
            return;
        }
        let secs = self.cfg.clipboard_clear_secs;
        if secs > 0 {
            self.clip_clear = Some((Instant::now() + Duration::from_secs(secs as u64), Zeroizing::new(text.to_string())));
            self.toast(format!("{label} copied - clears in {secs}s"), false);
        } else {
            self.toast(format!("{label} copied"), false);
        }
    }

    pub fn clear_clipboard_now(&mut self) {
        if let Some((_, text)) = self.clip_clear.take() {
            if let Some(cb) = self.clipboard.as_mut() {
                if cb.get_text().map(|c| c == *text).unwrap_or(false) {
                    let _ = cb.clear();
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Background key derivation (Argon2id is deliberately slow; keep the UI responsive)
    // ---------------------------------------------------------------------------------------

    pub fn start_unlock(&mut self) {
        if let Some(t) = self.locked_until {
            if Instant::now() < t {
                return;
            }
        }
        let username = self.form.username.trim().to_string();
        let password = Zeroizing::new(self.form.password.clone());
        if username.is_empty() || password.is_empty() {
            self.form.error = Some("Enter your username and master password.".into());
            return;
        }
        let sk = match self.stored_secret_key() {
            Some(k) if self.form.secret_key.trim().is_empty() => k,
            _ => match SecretKey::parse(&self.form.secret_key) {
                Ok(k) => k,
                Err(_) => {
                    self.form.error = Some("Enter your Secret Key (MGLN-...). It is in your Emergency Kit.".into());
                    return;
                }
            },
        };
        let path = self.cfg.vault_file();
        let device = self.cfg.device_id.clone();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let r = (|| {
                let bytes = std::fs::read(&path).map_err(|e| format!("Cannot read the vault file: {e}"))?;
                let v = Vault::open(&bytes, &Credentials { username: &username, password: &password, secret_key: &sk }, &device).map_err(|e| e.to_string())?;
                Ok((v, sk, username))
            })();
            let _ = tx.send(r);
        });
        self.form.error = None;
        self.task = Some(Task { rx, label: "Deriving keys (Argon2id)...", create: false, remember: self.form.remember });
    }

    pub fn start_create(&mut self) {
        let username = self.form.username.trim().to_string();
        let password = Zeroizing::new(self.form.password.clone());
        if username.is_empty() {
            self.form.error = Some("Choose a username.".into());
            return;
        }
        if password.chars().count() < 12 {
            self.form.error = Some("Master password must be at least 12 characters.".into());
            return;
        }
        if generator::strength(&password) < Strength::Good {
            self.form.error = Some("That password is too guessable. Use a longer passphrase or the generator.".into());
            return;
        }
        if *password != self.form.confirm {
            self.form.error = Some("Passwords do not match.".into());
            return;
        }
        let Some(autolock) = self.form.autolock else {
            self.form.error = Some("Choose when Magellan should lock itself.".into());
            return;
        };
        self.cfg.autolock_minutes = autolock; // saved with the rest of the config once the vault exists
        let path = self.cfg.vault_file();
        let kdf = self.cfg.kdf.params();
        let device = self.cfg.device_id.clone();
        let sk = SecretKey::generate();
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let r = (|| {
                let mut v = Vault::create(&Credentials { username: &username, password: &password, secret_key: &sk }, kdf, &device).map_err(|e| e.to_string())?;
                let bytes = v.save().map_err(|e| e.to_string())?;
                write_atomic(&path, &bytes).map_err(|e| e.to_string())?;
                Ok((v, sk, username))
            })();
            let _ = tx.send(r);
        });
        self.form.error = None;
        self.task = Some(Task { rx, label: "Creating vault (Argon2id)...", create: true, remember: self.form.remember });
    }

    pub fn poll_task(&mut self) {
        let Some(task) = &self.task else { return };
        let Ok(result) = task.rx.try_recv() else { return };
        let (create, remember) = (task.create, task.remember);
        self.task = None;
        match result {
            Ok((vault, sk, username)) => {
                self.fails = 0;
                self.locked_until = None;
                self.cfg.username = username.clone();
                if self.cfg.vault_path.is_none() {
                    self.cfg.vault_path = Some(self.cfg.vault_file());
                }
                if platform::can_remember_secret_key() {
                    self.remember_secret_key(&sk, remember);
                } else {
                    let _ = self.cfg.save();
                }
                *self.shared.vault.lock().unwrap_or_else(|p| p.into_inner()) = Some(vault);
                let mut sess = Session::new(username.clone(), sk.clone());
                sess.settings.ext_id = self.cfg.extension_id.clone();
                self.session = Some(sess);
                self.form.wipe_secrets();
                self.last_input = Instant::now();
                if create {
                    self.kit = Some((username, sk.to_display()));
                    self.form.kit_ack = false;
                    self.screen = Screen::Kit;
                } else {
                    self.screen = Screen::Main;
                    self.after_unlock();
                }
            }
            Err(e) => {
                self.fails += 1;
                let delay = (1u64 << self.fails.min(5)).min(30);
                self.locked_until = Some(Instant::now() + Duration::from_secs(delay));
                self.form.error = Some(if create { e } else { format!("{e}  (next attempt in {delay}s)") });
                self.form.password.clear();
            }
        }
    }

    fn after_unlock(&mut self) {
        let days = self.cfg.trash_days as u64;
        let purged = self.with_vault(|v| v.purge_expired_trash(days * 24 * 3600 * 1000, now_ms()).unwrap_or(0)).unwrap_or(0);
        if purged > 0 {
            self.persist();
        }
        if self.cfg.auto_sync && self.cfg.sync_path.is_some() {
            if let Err(e) = self.sync_run(true) {
                if let Some(s) = self.session.as_mut() {
                    s.sync.error = Some(e.clone());
                }
                self.toast(format!("Sync failed: {e}"), true);
            }
        }
        if let Some(s) = self.session.as_mut() {
            s.dirty = true;
        }
    }

    /// Tray commands and close-to-tray. While hidden, the window keeps running (browser autofill and
    /// the auto-lock timer both live in this loop) - it is just not visible.
    fn handle_tray(&mut self, ctx: &egui::Context) {
        let cmds: Vec<crate::tray::TrayCmd> = self.tray.as_ref().map(|t| t.rx.try_iter().collect()).unwrap_or_default();
        {
            for cmd in cmds {
                match cmd {
                    crate::tray::TrayCmd::Show => {
                        self.pk_auto_shown = false;
                        self.hidden_to_tray = false;
                        #[cfg(debug_assertions)]
                        crate::debug::tray_probe(ctx, "SHOW");
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.last_input = Instant::now();
                    }
                    crate::tray::TrayCmd::Lock => {
                        if self.screen == Screen::Main {
                            self.lock();
                        }
                    }
                    crate::tray::TrayCmd::Quit => {
                        self.quitting = true;
                        self.clear_clipboard_now(); // never leave a copied password behind after exit
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) {
            if !self.quitting && self.cfg.close_to_tray && self.tray.is_some() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden_to_tray = true;
                self.pk_auto_shown = false;
            } else {
                self.clear_clipboard_now();
            }
        }
    }

    pub fn lock(&mut self) {
        self.shared.broker.decline_all(true);
        self.clear_clipboard_now();
        *self.shared.vault.lock().unwrap_or_else(|p| p.into_inner()) = None;
        self.shared.pending.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.session = None; // drops (and zeroizes) every decrypted item and the Secret Key
        self.kit = None;
        self.form.wipe_secrets();
        self.form.username = self.cfg.username.clone();
        self.screen = Screen::Unlock;
    }

    // ---------------------------------------------------------------------------------------
    // Persistence and sync
    // ---------------------------------------------------------------------------------------

    /// Encrypt and write the vault to disk (keeps one `.bak` generation).
    pub fn persist(&mut self) {
        let path = self.cfg.vault_file();
        let res = self.with_vault(|v| v.save());
        match res {
            Some(Ok(bytes)) => {
                if path.exists() {
                    let _ = std::fs::copy(&path, path.with_extension("mgv.bak"));
                }
                if let Err(e) = write_atomic(&path, &bytes) {
                    self.toast(format!("Could not save vault: {e}"), true);
                    return;
                }
                if self.cfg.auto_sync && self.cfg.sync_path.is_some() {
                    if let Err(e) = self.sync_run(true) {
                        if let Some(s) = self.session.as_mut() {
                            s.sync.error = Some(e.clone());
                        }
                        self.toast(format!("Sync failed: {e}"), true);
                    }
                }
            }
            Some(Err(e)) => self.toast(format!("Could not encrypt vault: {e}"), true),
            None => {}
        }
    }

    /// Two-way sync with the chosen dump file. `apply == false` only previews.
    pub fn sync_run(&mut self, apply: bool) -> Result<MergeReport, String> {
        let path = self.cfg.sync_path.clone().ok_or("Choose a sync file first.")?;
        let local = self.cfg.vault_file();
        let last = self.cfg.last_sync_ms;
        let remote_bytes = if path.exists() { Some(std::fs::read(&path).map_err(|e| format!("Cannot read sync file: {e}"))?) } else { None };
        let remote_epoch = remote_bytes.as_deref().and_then(|b| peek_header(b).ok()).map(|h| h.epoch);
        let mut rekeyed = false;
        let out = self
            .with_vault(|v| -> Result<(MergeReport, Option<Vec<u8>>, bool), String> {
                let report = match &remote_bytes {
                    Some(b) => v.merge_from_bytes(b, last, apply).map_err(|e| match e {
                        magellan_core::error::Error::WrongVault => "That file belongs to a different vault. Open it as its own vault instead.".to_string(),
                        magellan_core::error::Error::Corrupt => "The sync file could not be verified (damaged, or from a different vault).".to_string(),
                        magellan_core::error::Error::CredentialsChanged => {
                            rekeyed = true;
                            "Your master password or Secret Key was changed on another device. Enter the new credentials on the Sync page to keep syncing.".to_string()
                        }
                        other => other.to_string(),
                    })?,
                    None => MergeReport::default(),
                };
                if !apply {
                    return Ok((report, None, false));
                }
                let remote_stale = remote_bytes.is_none() || report.changed_remotely() || remote_epoch.map(|e| e < v.header().epoch).unwrap_or(true);
                let write_local = report.changed_locally();
                let bytes = if remote_stale || write_local { Some(v.save().map_err(|e| e.to_string())?) } else { None };
                Ok((report, bytes, remote_stale))
            })
            .ok_or("Vault is locked.")?;
        if rekeyed {
            if let Some(s) = self.session.as_mut() {
                if !s.sync.needs_creds {
                    s.sync.needs_creds = true;
                    s.sync.adopt_user = s.username.clone();
                }
            }
        }
        let (report, bytes, remote_stale) = out?;
        if apply {
            if let Some(bytes) = bytes {
                if report.changed_locally() {
                    write_atomic(&local, &bytes).map_err(|e| e.to_string())?;
                }
                if remote_stale {
                    write_atomic(&path, &bytes).map_err(|e| format!("Cannot write sync file: {e}"))?;
                }
            }
            self.cfg.last_sync_ms = now_ms();
            let _ = self.cfg.save();
            if let Some(s) = self.session.as_mut() {
                s.sync.remote_mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
                s.sync.last_report = Some(report.clone());
                s.sync.preview = None;
                s.sync.error = None;
                s.dirty = true;
                if report.changed_locally() {
                    s.item = None;
                    s.selected = None;
                }
            }
        }
        Ok(report)
    }

    fn poll_sync(&mut self) {
        let (Some(path), true) = (self.cfg.sync_path.clone(), self.cfg.auto_sync) else { return };
        let Some(s) = self.session.as_mut() else { return };
        if s.sync.last_poll.map(|t| t.elapsed() < Duration::from_secs(20)).unwrap_or(false) {
            return;
        }
        s.sync.last_poll = Some(Instant::now());
        let m = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        if m.is_some() && m != s.sync.remote_mtime {
            match self.sync_run(true) {
                Ok(r) if r.changed_locally() => self.toast("Synced changes from your other device", false),
                Ok(_) => {}
                Err(e) => {
                    if let Some(s) = self.session.as_mut() {
                        s.sync.error = Some(e);
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Session view-model maintenance
    // ---------------------------------------------------------------------------------------

    pub fn rebuild_rows(&mut self) {
        let Some(nav_search) = self.session.as_ref().map(|s| (s.nav.clone(), s.search.trim().to_lowercase())) else { return };
        let (nav, q) = nav_search;
        let built = self.with_vault(|v| {
            let metas = if nav == Nav::Trash { v.trashed() } else { v.live() };
            let rows: Vec<Row> = metas
                .into_iter()
                .filter(|m| match &nav {
                    Nav::Favorites => m.favorite,
                    Nav::Kind(k) => m.kind == *k,
                    Nav::Folder(f) => m.folder.as_deref() == Some(f.as_str()),
                    _ => true,
                })
                .map(|m| {
                    let host = m.uris.first().map(|u| magellan_core::uri::display_host(&u.uri)).unwrap_or_default();
                    let sub = if !m.username.is_empty() {
                        m.username.clone()
                    } else if !host.is_empty() {
                        host.clone()
                    } else {
                        m.kind.label().to_string()
                    };
                    let haystack = format!("{} {} {}", m.name, m.username, m.uris.iter().map(|u| u.uri.as_str()).collect::<Vec<_>>().join(" ")).to_lowercase();
                    Row { id: m.id.clone(), name: m.name.clone(), sub, kind: m.kind, has_passkey: m.has_passkey, favorite: m.favorite, haystack }
                })
                .filter(|r| q.is_empty() || r.haystack.contains(&q))
                .collect();
            let folders = v.folders().into_iter().map(|f| (f.id.clone(), f.name.clone())).collect::<Vec<_>>();
            (rows, folders, v.counts())
        });
        if let (Some((rows, folders, counts)), Some(s)) = (built, self.session.as_mut()) {
            s.rows = rows;
            s.folders = folders;
            s.counts = counts;
            s.dirty = false;
        }
    }

    pub fn select(&mut self, id: Option<String>) {
        let loaded = id.as_ref().and_then(|i| self.with_vault(|v| v.get(i).ok())).flatten();
        let Some(s) = self.session.as_mut() else { return };
        s.selected = loaded.as_ref().map(|i| i.meta.id.clone());
        s.totp = loaded.as_ref().and_then(|i| if i.secrets.totp.trim().is_empty() { None } else { Totp::parse(&i.secrets.totp).ok() });
        s.item = loaded;
        s.reveal = false;
        s.reveal_fields.clear();
        s.reveal_history.clear();
        s.edit = None;
        s.reprompt_pw.clear();
        s.reprompt_err = None;
    }

    pub fn reload_selected(&mut self) {
        let id = self.session.as_ref().and_then(|s| s.selected.clone());
        let (reveal, rf) = self.session.as_ref().map(|s| (s.reveal, s.reveal_fields.clone())).unwrap_or_default();
        self.select(id);
        if let Some(s) = self.session.as_mut() {
            s.reveal = reveal;
            s.reveal_fields = rf;
        }
    }

    /// Run a mutation, then persist and refresh.
    pub fn mutate<R>(&mut self, f: impl FnOnce(&mut Vault) -> magellan_core::error::Result<R>) -> Option<R> {
        match self.with_vault(f) {
            Some(Ok(r)) => {
                self.persist();
                if let Some(s) = self.session.as_mut() {
                    s.dirty = true;
                }
                Some(r)
            }
            Some(Err(e)) => {
                self.toast(e.to_string(), true);
                None
            }
            None => None,
        }
    }

    pub fn verify_password(&self, pw: &str) -> bool {
        let Some(s) = self.session.as_ref() else { return false };
        self.with_vault(|v| v.verify_credentials(&Credentials { username: &s.username, password: pw, secret_key: &s.secret_key })).unwrap_or(false)
    }

    pub fn apply_capture_protection(&mut self) {
        if self.capture_applied != Some(self.cfg.hide_from_capture) && platform::exclude_from_capture(WINDOW_TITLE, self.cfg.hide_from_capture) {
            self.capture_applied = Some(self.cfg.hide_from_capture);
        }
    }

    pub fn accept_pending(&mut self, idx: usize, update: bool) {
        let p = {
            let mut q = self.shared.pending.lock().unwrap_or_else(|p| p.into_inner());
            if idx >= q.len() {
                return;
            }
            q.remove(idx)
        };
        let default_mode = self.cfg.default_uri_match;
        let done = self.mutate(|v| {
            if update {
                if let Some(id) = &p.existing_id {
                    let mut it = v.get(id)?;
                    it.secrets.password = p.password.to_string();
                    v.put(it)?;
                    return Ok(());
                }
            }
            let host = magellan_core::uri::display_host(&p.url);
            let mut it = Item::login(host, p.username.clone(), p.password.to_string(), &p.url);
            for u in &mut it.meta.uris {
                u.mode = default_mode;
            }
            v.put(it)?;
            Ok(())
        });
        if done.is_some() {
            self.toast(if update { "Password updated" } else { "Login saved" }, false);
        }
    }

    pub fn dismiss_pending(&mut self, idx: usize) {
        let mut q = self.shared.pending.lock().unwrap_or_else(|p| p.into_inner());
        if idx < q.len() {
            q.remove(idx);
        }
    }

    /// Act on what the browser extension asked for (see `service::Effect`). Runs on the UI thread
    /// because it owns the window, the clipboard (and its auto-clear timer) and the vault file.
    fn handle_extension_requests(&mut self, ctx: &egui::Context) {
        use std::sync::atomic::Ordering;
        if self.shared.show_request.swap(false, Ordering::SeqCst) {
            self.pk_auto_shown = false;
            self.show_window(ctx);
            self.last_input = Instant::now();
        }
        if self.shared.lock_request.swap(false, Ordering::SeqCst) && self.screen == Screen::Main {
            self.lock();
            self.toast("Locked from the browser", false);
        }
        let clips: Vec<(Zeroizing<String>, String)> = std::mem::take(&mut *self.shared.clip_requests.lock().unwrap_or_else(|p| p.into_inner()));
        if let Some((text, label)) = clips.into_iter().last() {
            self.copy(&text, &label);
        }
        // Saves the user already approved in the browser's own "Save login?" prompt.
        if self.screen == Screen::Main {
            while let Some((idx, update)) = {
                let q = self.shared.pending.lock().unwrap_or_else(|p| p.into_inner());
                q.iter().position(|p| p.approved).map(|i| (i, q[i].existing_id.is_some()))
            } {
                self.accept_pending(idx, update);
            }
        }
    }

    pub fn pending_snapshot(&self) -> Vec<PendingSave> {
        self.shared.pending.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }
}

// ------------------------------------------------------------------------------------------
// Frame loop
// ------------------------------------------------------------------------------------------

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame(ui);
    }
}

impl App {
    fn frame(&mut self, root: &mut egui::Ui) {
        let ctx = &root.ctx().clone();
        #[cfg(debug_assertions)]
        crate::debug::shot_tick(ctx);
        #[cfg(debug_assertions)]
        crate::debug::tray_probe(ctx, "frame");
        theme::sync(ctx);
        // --- housekeeping -------------------------------------------------------------------
        if !self.cfg.browser_connected && self.shared.host_seen_ago().is_some() {
            self.cfg.browser_connected = true;
            let _ = self.cfg.save();
        }
        if ctx.input(|i| !i.events.is_empty() || i.pointer.any_down()) {
            self.last_input = Instant::now();
        }
        self.poll_task();
        self.handle_tray(ctx);
        self.handle_extension_requests(ctx);
        self.apply_capture_protection();
        if let Some((at, _)) = &self.clip_clear {
            if Instant::now() >= *at {
                self.clear_clipboard_now();
            }
        }
        if self.screen == Screen::Main {
            let minutes = self.cfg.autolock_minutes;
            let idle_lock = minutes > 0 && self.last_input.elapsed() >= Duration::from_secs(minutes as u64 * 60);
            let minimized = self.cfg.lock_on_minimize && ctx.input(|i| i.viewport().minimized == Some(true));
            if idle_lock || minimized {
                self.lock();
            } else {
                self.poll_sync();
                if self.session.as_ref().map(|s| s.dirty).unwrap_or(false) {
                    self.rebuild_rows();
                }
            }
        }

        // --- screens ------------------------------------------------------------------------
        match self.screen {
            Screen::Main => self.main_ui(root),
            _ => self.lock_ui(root),
        }

        // --- toast --------------------------------------------------------------------------
        if let Some((msg, at, err)) = self.toast.clone() {
            if at.elapsed() > Duration::from_secs(4) {
                self.toast = None;
            } else {
                crate::widgets::toast(ctx, &msg, err, at.elapsed().as_secs_f32(), 4.0);
            }
        }

        // --- repaint scheduling: stay idle unless something time-based is on screen -----------
        let mut next = Duration::from_secs(10);
        if self.task.is_some() {
            next = next.min(Duration::from_millis(50));
        }
        if let Some((_, at, _)) = &self.toast {
            next = next.min(Duration::from_secs(4).saturating_sub(at.elapsed()) + Duration::from_millis(20));
        }
        if let Some((at, _)) = &self.clip_clear {
            next = next.min(at.saturating_duration_since(Instant::now()) + Duration::from_millis(20));
        }
        if self.screen == Screen::Main {
            if self.cfg.autolock_minutes > 0 {
                let left = Duration::from_secs(self.cfg.autolock_minutes as u64 * 60).saturating_sub(self.last_input.elapsed());
                next = next.min(left + Duration::from_millis(50));
            }
            if self.session.as_ref().map(|s| s.totp.is_some() && s.item.is_some() && s.nav.is_item_view()).unwrap_or(false) {
                next = next.min(Duration::from_millis(500));
            }
            // Browser setup page: poll the connection status; tick faster while waiting (spinner).
            if self.session.as_ref().map(|s| s.nav == Nav::Browser).unwrap_or(false) {
                let connected = self.shared.host_seen_ago().map(|a| a < 60).unwrap_or(false);
                next = next.min(Duration::from_millis(if connected { 1000 } else { 250 }));
            }
        }
        if let Some(t) = self.locked_until {
            if Instant::now() < t {
                next = next.min(Duration::from_millis(250));
            }
        }
        ctx.request_repaint_after(next.max(Duration::from_millis(16)));
    }
}
